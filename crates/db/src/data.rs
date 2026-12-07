//! The data API, `/v1` (`docs/db/SPEC.md` §6.2). Each request that touches user data runs in
//! one transaction set up for its caller (§4.1). Values bound for locked columns are checked
//! before any SQL carries them (§4.4).

use crate::access::Access;
use crate::auth::{caller, Caller};
use crate::catalog::{self, quote_ident, Table};
use crate::error::ApiError;
use crate::pg;
use crate::pg::act_as;
use crate::query::{self, known, Param, RowQuery, Sql};
use crate::sync::{self, Op};
use crate::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use haystash_core::locked::{form, Origin, CHECK_LOCKED, CHECK_LOCKED_OFFLINE};
use serde_json::{json, Map, Value};
use std::sync::{Arc, LazyLock};
use tokio_postgres::error::SqlState;
use tokio_postgres::Transaction;

/// Request bodies are limited to 8 MiB (§6).
pub const MAX_BODY: usize = 8 << 20;
/// Largest response body (§6).
pub const MAX_RESPONSE: usize = 32 << 20;
/// Rows in one insert, and entries in one settle (§6.2).
pub const MAX_ROWS: usize = 1000;
/// The precondition header on writes and the freshness header on every response (§3.2).
pub const MANIFEST_HEADER: &str = "x-haystash-manifest";
/// How long cancelling an over-size query may take; the connection is closed either way.
const CANCEL_WAIT: std::time::Duration = std::time::Duration::from_secs(2);
/// How long a connection whose client went away may take to finish what it was running after
/// the cancel (longer than the service key's 60 s statement timeout); then it is closed anyway.
const ABANDON_WAIT: std::time::Duration = std::time::Duration::from_secs(65);

type St = State<Arc<AppState>>;

pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/manifest", get(manifest))
        .route("/schema", get(schema))
        .route(
            "/rows/:table",
            get(select_rows)
                .post(insert_rows)
                .patch(update_rows)
                .delete(delete_rows),
        )
        .route("/settle/:table", post(settle))
        .route("/changes/stream", get(crate::stream::stream))
        .route("/changes/:table", get(sync::changes))
        .with_state(st)
}

/// Read a request body of at most `MAX_BODY` bytes as JSON.
pub async fn read_json(body: Body) -> Result<Value, ApiError> {
    let bytes = axum::body::to_bytes(body, MAX_BODY).await.map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "request bodies are limited to 8 MiB",
        )
    })?;
    serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::bad("invalid_json", "the request body is not valid JSON"))
}

static DEVICE_CELL: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(CHECK_LOCKED).expect("CHECK_LOCKED is a valid regex"));

/// A well-formed Device cell (§2.1).
pub fn is_device_cell(s: &str) -> bool {
    form(s) == Some(Origin::Device) && DEVICE_CELL.is_match(s)
}

static OFFLINE_CELL: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(CHECK_LOCKED_OFFLINE).expect("CHECK_LOCKED_OFFLINE is a valid regex")
});

/// A well-formed Offline cell (§2.1, §6.4.4).
pub fn is_offline_cell(s: &str) -> bool {
    form(s) == Some(Origin::Offline) && OFFLINE_CELL.is_match(s)
}

/// `{"rows": [...]}` from rows Postgres already encoded as JSON text, so numbers are passed
/// through exactly as Postgres printed them.
fn rows_response(status: StatusCode, rows: &[String]) -> Response {
    let body = format!("{{\"rows\":[{}]}}", rows.join(","));
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn result(r: Result<Response, ApiError>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

/// §3.2 precondition: a write made against an older manifest is refused before its body is
/// read. A session caller that sends no header is taken to have seen none.
fn check_manifest_header(st: &AppState, headers: &HeaderMap, who: &Caller) -> Result<(), ApiError> {
    let given = match headers.get(MANIFEST_HEADER) {
        None => None,
        Some(v) => Some(
            v.to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    ApiError::bad(
                        "invalid_manifest_header",
                        "x-haystash-manifest must be a version number",
                    )
                })?,
        ),
    };
    let current = st.manifest_version();
    let stale = match who {
        Caller::User(_) => given.unwrap_or(0) < current,
        _ => given.is_some_and(|g| g < current),
    };
    if stale {
        Err(ApiError::manifest_stale())
    } else {
        Ok(())
    }
}

/// The table, if this caller may reach it this way. Tables outside `public`, and tables the
/// caller may not reach, are `404` as if they did not exist; anonymous writes are `401`.
///
/// Access is checked twice. First on the access mode and row-level security flag, read without
/// touching the table, so a caller who could not reach it gets `404` at once, without waiting
/// on (or learning of) a lock on it. Then, inside the
/// request's transaction, the table is locked `ACCESS SHARE` (waiting at most 5 s, else
/// `409 busy`) and the catalog read again: that second read decides access, row-level security
/// and the locked columns, and no schema change can land between it and the statement.
pub(crate) async fn reachable(
    st: &AppState,
    tx: &Transaction<'_>,
    who: &Caller,
    name: &str,
    write: bool,
) -> Result<Table, ApiError> {
    if write && *who == Caller::Anon {
        return Err(ApiError::unauthorized("sign in to change data"));
    }
    let missing = || ApiError::not_found(format!("no table named {name:?}"));
    let mode_allows = |access: Access| {
        if write {
            access.writable_by(who)
        } else {
            access.readable_by(who)
        }
    };
    // Before anything that could wait on a lock, even on `haystash.tables`.
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    match catalog::access_of(tx, name).await? {
        Some((access, rls)) if mode_allows(access) && (rls || *who == Caller::Service) => {}
        _ => return Err(missing()),
    }
    let lock = format!(
        "LOCK TABLE public.{} IN ACCESS SHARE MODE",
        quote_ident(name)
    );
    if let Err(e) = tx.batch_execute(&lock).await {
        // Dropped since the check above, or not the server's to read: as if absent.
        return Err(match e.code() {
            Some(c)
                if *c == SqlState::UNDEFINED_TABLE || *c == SqlState::INSUFFICIENT_PRIVILEGE =>
            {
                missing()
            }
            _ => e.into(),
        });
    }
    match catalog::table(tx, name, st.manifest_body().as_ref()).await? {
        Some(t) if visible(&t, who, write) => Ok(t),
        Some(t) => {
            warn_if_policies_altered(st, &t);
            Err(missing())
        }
        None => Err(missing()),
    }
}

/// A table users should reach by its mode but do not, because its row-level security is off
/// or its restrictive policies were altered (§4.3): say so in the log, once per table, until
/// its policies are rebuilt (`PUT /admin/tables/{t}/access`, or a restart).
fn warn_if_policies_altered(st: &AppState, t: &Table) {
    if t.access == Access::Private || crate::admin::policies_intact(t) {
        return;
    }
    if st.policy_warned.lock().unwrap().insert(t.name.clone()) {
        tracing::warn!(
            "table {:?} is {} but its row-level security policies are not the server's; users \
             get 404 until they are rebuilt (PUT /admin/tables/{}/access with its mode)",
            t.name,
            t.access.as_str(),
            t.name
        );
    }
}

/// Whether `who` may reach `t` (for writing if `write`). A user or anonymous caller never
/// reaches a table whose row-level security is off, or which lacks the server's restrictive
/// policies for its mode, whatever its mode says (§4.3).
fn visible(t: &Table, who: &Caller, write: bool) -> bool {
    let mode = if write {
        t.access.writable_by(who)
    } else {
        t.access.readable_by(who)
    };
    mode && (*who == Caller::Service || (t.rls && t.restrictive_in_place()))
}

/// Check one row bound for a write: known columns, values for locked columns (§6.2) and the
/// owner column (a session caller cannot set it to anyone else).
fn check_row(
    t: &Table,
    who: &Caller,
    row: &Map<String, Value>,
    insert: bool,
) -> Result<(), ApiError> {
    for (k, v) in row {
        let c = known(t, k)?;
        if c.lock.is_some() && !v.is_null() {
            match who {
                Caller::Service => {
                    return Err(ApiError::forbidden(
                        "locked_column",
                        format!("column {k:?} is locked: a service key may write only null to it"),
                    ))
                }
                _ => {
                    let cell = v.as_str().unwrap_or_default();
                    if is_offline_cell(cell) {
                        // Sealed by the owner's own device while offline (§6.4.4): only on an
                        // offline table, and only into the caller's own rows (the owner rule).
                        if !t.offline {
                            return Err(ApiError::bad(
                                "not_offline",
                                format!(
                                    "table {:?} is not offline: write Device cells to {k:?}",
                                    t.name
                                ),
                            ));
                        }
                    } else if !is_device_cell(cell) {
                        return Err(ApiError::manifest_stale());
                    }
                }
            }
        }
        if k == "owner" {
            if let Caller::User(uid) = who {
                if !insert || v.as_str() != Some(uid.as_str()) {
                    return Err(ApiError::forbidden(
                        "owner_column",
                        "the owner column is set by the server and cannot be changed",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Run `sql` for `who` in one transaction on table `name` and return the rows (JSON text).
/// Rows are read one at a time; past `MAX_RESPONSE` bytes the request is refused, the query
/// cancelled in Postgres and its connection closed. Errors are as `who` may see them
/// ([`ApiError::for_caller`]).
async fn run(
    st: &AppState,
    who: &Caller,
    name: &str,
    build: impl FnOnce(&Table) -> Result<Sql, ApiError>,
) -> Result<Vec<String>, ApiError> {
    run_unfiltered(st, who, name, None, build)
        .await
        .map(|d| d.rows)
        .map_err(|e| e.for_caller(who))
}

/// What kind of write a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Insert,
    Update,
    Delete,
}

/// A write: its kind and its operation id (§6.4.4).
pub(crate) struct Write {
    kind: Kind,
    op: Option<Op>,
    /// Made against an older manifest (§3.2). With an operation id this is answered only once
    /// the id is known not to be recorded: a retry of an operation already applied gets its
    /// recorded outcome, not `manifest_stale` (which would have the device rewrite it, and the
    /// rewrite be refused as `op_reused`).
    stale: bool,
}

/// Run write `build` for `who` and answer it: the rows written; on an offline table, `404
/// row_gone` for an update or delete with an operation id that matched nothing, and pings to
/// the streams of the rows' owners (§6.4.4); a recorded outcome for an operation already
/// applied.
async fn run_write(
    st: &AppState,
    who: &Caller,
    name: &str,
    write: Write,
    build: impl FnOnce(&Table) -> Result<Sql, ApiError>,
) -> Result<Response, ApiError> {
    let done = run_unfiltered(st, who, name, Some(&write), build)
        .await
        .map_err(|e| e.for_caller(who))?;
    if let Some((status, body)) = done.replay {
        return Ok(sync::replay(status, body));
    }
    let t = done.table;
    if t.offline && !done.rows.is_empty() {
        st.sync.hub.ping(&t.name, &owners_of(who, &done.rows));
    }
    let (status, body) = outcome(write.kind, &t, write.op.is_some(), &done.rows);
    if status == StatusCode::NOT_FOUND {
        return Err(sync::row_gone());
    }
    Ok((status, [(header::CONTENT_TYPE, "application/json")], body).into_response())
}

/// The owners of rows written: the signed-in caller, or each row's `owner` for the service key.
fn owners_of(who: &Caller, rows: &[String]) -> Vec<String> {
    match who {
        Caller::User(uid) => vec![uid.clone()],
        _ => {
            let mut owners: Vec<String> = rows
                .iter()
                .filter_map(|r| serde_json::from_str::<Value>(r).ok())
                .filter_map(|r| r.get("owner").and_then(Value::as_str).map(str::to_string))
                .collect();
            owners.sort();
            owners.dedup();
            owners
        }
    }
}

/// The status and body of a write that ran: `404 row_gone` for an update or delete carrying an
/// operation id that matched nothing on an offline table (§6.4.4), else the rows.
fn outcome(kind: Kind, t: &Table, op: bool, rows: &[String]) -> (StatusCode, String) {
    if op && rows.is_empty() && kind != Kind::Insert && t.offline {
        let e = sync::row_gone();
        return (
            e.status,
            json!({ "error": e.code, "message": e.message }).to_string(),
        );
    }
    let status = if kind == Kind::Insert {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (status, format!("{{\"rows\":[{}]}}", rows.join(",")))
}

/// What a request's transaction gave.
struct Done {
    rows: Vec<String>,
    table: Table,
    /// The recorded outcome of an operation already applied (§6.4.4).
    replay: Option<(StatusCode, String)>,
}

/// A `/v1` request's connection, while the request uses it. If the request is dropped meanwhile
/// (its client went away), the query running is cancelled in the background, the connection is
/// waited for and closed, and only then is the request's in-flight place (§6) freed: a client
/// cannot free its places early by hanging up (H1).
pub(crate) struct RequestConn {
    conn: Option<deadpool_postgres::Object>,
    token: tokio_postgres::CancelToken,
    database_url: String,
    place: Option<Arc<crate::InFlightSlot>>,
}

impl RequestConn {
    pub(crate) async fn get(st: &AppState) -> Result<RequestConn, ApiError> {
        let conn = pg::conn(&st.pool).await?;
        Ok(RequestConn {
            token: conn.cancel_token(),
            conn: Some(conn),
            database_url: st.cfg.database_url.clone(),
            place: crate::current_place(),
        })
    }

    pub(crate) fn conn(&mut self) -> &mut deadpool_postgres::Object {
        self.conn.as_mut().expect("a connection until done")
    }

    /// The work has ended: the connection, as any other (back to the pool when dropped).
    pub(crate) fn done(mut self) -> deadpool_postgres::Object {
        self.conn.take().expect("a connection until done")
    }
}

impl Drop for RequestConn {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let (token, url, place) = (
            self.token.clone(),
            std::mem::take(&mut self.database_url),
            self.place.take(),
        );
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                abandon(&url, conn, &token).await;
                drop(place);
            });
        }
    }
}

/// The client went away mid-request: cancel what the connection runs, wait until Postgres has
/// finished with it, and close it (a late cancel could hit whatever it ran next, so it is not
/// returned to the pool).
async fn abandon(
    database_url: &str,
    conn: deadpool_postgres::Object,
    token: &tokio_postgres::CancelToken,
) {
    if let Ok(Err(e)) = tokio::time::timeout(CANCEL_WAIT, pg::cancel(database_url, token)).await {
        tracing::warn!("cannot cancel the query of a request whose client went away: {e:#}");
    }
    // Answered once everything sent before it (the query, the rollback) is done.
    if tokio::time::timeout(ABANDON_WAIT, conn.simple_query("SELECT 1"))
        .await
        .is_err()
    {
        tracing::warn!("a connection of a request whose client went away is still busy; closed");
    }
    drop(deadpool_postgres::Object::take(conn));
}

async fn run_unfiltered(
    st: &AppState,
    who: &Caller,
    name: &str,
    write: Option<&Write>,
    build: impl FnOnce(&Table) -> Result<Sql, ApiError>,
) -> Result<Done, ApiError> {
    let mut guard = RequestConn::get(st).await?;
    let rows = rows_in(st, guard.conn(), who, name, write, build).await;
    let conn = guard.done();
    match rows? {
        Some(done) => Ok(done),
        None => {
            // The cancel signal may arrive after the query ended and hit whatever the connection
            // runs next, so the connection is closed rather than returned to the pool.
            drop(deadpool_postgres::Object::take(conn));
            Err(ApiError::bad(
                "response_too_large",
                "the response would exceed 32 MiB; select fewer rows or columns",
            ))
        }
    }
}

/// [`run_unfiltered`]'s transaction: the rows, or `None` when they would exceed `MAX_RESPONSE`
/// (the query is then cancelled).
async fn rows_in(
    st: &AppState,
    conn: &mut deadpool_postgres::Object,
    who: &Caller,
    name: &str,
    write: Option<&Write>,
    build: impl FnOnce(&Table) -> Result<Sql, ApiError>,
) -> Result<Option<Done>, ApiError> {
    let tx = conn.transaction().await?;
    let t = reachable(st, &tx, who, name, write.is_some()).await?;
    act_as(&tx, &st.roles, who, st.cfg.statement_timeout).await?;
    let op = match (write.and_then(|w| w.op.as_ref()), who) {
        (Some(op), Caller::User(uid)) => Some((op, uid)),
        _ => None,
    };
    // A recorded operation is answered before anything about the request is checked again: the
    // manifest, the values (the lock state may have changed since it was applied).
    if let Some((op, uid)) = op {
        if let Some(recorded) = sync::recorded(&tx, uid, op).await? {
            tx.commit().await?;
            return Ok(Some(Done {
                rows: Vec::new(),
                table: t,
                replay: Some(recorded),
            }));
        }
    }
    if write.is_some_and(|w| w.stale) {
        return Err(ApiError::manifest_stale());
    }
    let sql = build(&t)?;
    let stream = tx.query_raw(&sql.text, sql.refs()).await?;
    futures::pin_mut!(stream);
    let (mut rows, mut size) = (Vec::new(), 0usize);
    while let Some(row) = stream.next().await {
        let text: String = row?.get(0);
        size += text.len() + 1;
        if size > MAX_RESPONSE {
            // Stop Postgres producing the rest, rather than only stop reading it.
            let token = tx.cancel_token();
            let cancel = pg::cancel(&st.cfg.database_url, &token);
            if let Ok(Err(e)) = tokio::time::timeout(CANCEL_WAIT, cancel).await {
                tracing::warn!("cannot cancel an over-size query: {e:#}");
            }
            return Ok(None);
        }
        rows.push(text);
    }
    if let (Some((op, uid)), Some(w)) = (op, write) {
        let (status, body) = outcome(w.kind, &t, true, &rows);
        sync::record(&tx, uid, op, status, &body).await?;
    }
    tx.commit().await?;
    Ok(Some(Done {
        rows,
        table: t,
        replay: None,
    }))
}

async fn manifest(State(st): St) -> Json<Value> {
    let m = st.manifest();
    Json(json!({ "project": st.project, "gate_key": st.gate.public_key(), "claim": m.claim }))
}

async fn schema(State(st): St, headers: HeaderMap) -> Response {
    result(schema_inner(&st, &headers).await)
}

async fn schema_inner(st: &AppState, headers: &HeaderMap) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let mut guard = RequestConn::get(st).await?;
    // Reading a table's definitions waits on a schema change holding it: 5 s at most.
    let conn = guard.conn();
    let read = async {
        let tx = conn.transaction().await?;
        tx.batch_execute(pg::LOCK_TIMEOUT).await?;
        let tables = catalog::tables(&*tx, st.manifest_body().as_ref()).await?;
        tx.commit().await?;
        Ok::<_, ApiError>(tables)
    };
    let tables = read.await;
    drop(guard.done());
    let tables = tables?;
    let mut out = Map::new();
    for t in tables {
        if !visible(&t, &who, false) {
            if t.access.readable_by(&who) {
                warn_if_policies_altered(st, &t);
            }
            continue;
        }
        let columns: Vec<Value> = t
            .columns
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "type": c.logical_type.clone().unwrap_or_else(|| c.pg_type.clone()),
                    "nullable": c.nullable,
                    "locked": c.lock.map(|l| l.as_str()),
                })
            })
            .collect();
        out.insert(
            t.name.clone(),
            json!({
                "access": t.access.as_str(),
                "pk": t.single_pk(),
                "offline": t.offline_ready(),
                "columns": columns,
            }),
        );
    }
    Ok(Json(json!({ "tables": out })).into_response())
}

async fn select_rows(
    State(st): St,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    result(select_inner(&st, &name, &headers, &params).await)
}

async fn select_inner(
    st: &AppState,
    name: &str,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let q = RowQuery::parse(params)?;
    let rows = run(st, &who, name, |t| {
        q.check(t)?;
        let mut sql = Sql::default();
        let filters = query::where_clause(t, &q.filters, "t", &mut sql);
        let (limit, offset) = (sql.bind(Param::Int(q.limit)), sql.bind(Param::Int(q.offset)));
        let r = t.row_alias();
        sql.text = format!(
            "SELECT to_json({r})::text FROM (SELECT {} FROM {} AS t{filters}{} LIMIT {limit}::int8 OFFSET {offset}::int8) AS {r}",
            query::projection(t, q.select.as_deref(), "t"),
            t.sql_name(),
            query::order_clause(&q.order, "t"),
        );
        Ok(sql)
    })
    .await?;
    Ok(rows_response(StatusCode::OK, &rows))
}

/// Caller, then the manifest precondition, then the body: in that order (§3.2). Also the
/// operation id, if any (§6.4.4). A write carrying an operation id is not refused for an older
/// manifest here: it may be the retry of one already applied (see [`Write::stale`]).
async fn write_prelude(
    st: &AppState,
    req: Request,
) -> Result<(Caller, Value, Option<String>, bool), ApiError> {
    let (parts, body) = req.into_parts();
    let who = caller(st, &parts.headers).await?;
    let (op, stale) = write_checks(st, &parts.headers, &who)?;
    Ok((who, read_json(body).await?, op, stale))
}

/// The checks every write starts with: the manifest precondition (§3.2), deferred to
/// [`rows_in`] when the write carries an operation id; a caller; the operation id, if any
/// (§6.4.4).
fn write_checks(
    st: &AppState,
    headers: &HeaderMap,
    who: &Caller,
) -> Result<(Option<String>, bool), ApiError> {
    // Only a valid id from a session defers it (any other is refused below, as before).
    let has_op = matches!(sync::op_id(headers, who), Ok(Some(_)));
    let stale = match check_manifest_header(st, headers, who) {
        Ok(()) => false,
        Err(e) if e.code == "manifest_stale" && has_op => true,
        Err(e) => return Err(e),
    };
    if *who == Caller::Anon {
        return Err(ApiError::unauthorized("sign in to change data"));
    }
    Ok((sync::op_id(headers, who)?, stale))
}

/// The write's operation, fingerprinted (§6.4.4).
fn write_op(
    id: Option<String>,
    method: &str,
    table: &str,
    params: &[(String, String)],
    body: &Value,
) -> Option<Op> {
    id.map(|id| Op {
        fingerprint: sync::fingerprint(method, table, params, &body.to_string()),
        id,
    })
}

async fn insert_rows(State(st): St, Path(name): Path<String>, req: Request) -> Response {
    result(insert_inner(&st, &name, req).await)
}

async fn insert_inner(st: &AppState, name: &str, req: Request) -> Result<Response, ApiError> {
    let (who, body, op, stale) = write_prelude(st, req).await?;
    let op = write_op(op, "POST", name, &[], &body);
    let mut rows: Vec<Map<String, Value>> = match body {
        Value::Object(o) => vec![o],
        Value::Array(a) if !a.is_empty() && a.len() <= MAX_ROWS => a
            .into_iter()
            .map(|v| match v {
                Value::Object(o) => Ok(o),
                _ => Err(ApiError::bad(
                    "invalid_body",
                    "every row must be a JSON object",
                )),
            })
            .collect::<Result<_, _>>()?,
        _ => {
            return Err(ApiError::bad(
                "invalid_body",
                format!("send a row object or an array of 1 to {MAX_ROWS} row objects"),
            ))
        }
    };
    let write = Write {
        kind: Kind::Insert,
        op,
        stale,
    };
    run_write(st, &who, name, write, |t| {
        if let Caller::User(uid) = &who {
            if t.has_owner() {
                for r in &mut rows {
                    if !r.contains_key("owner") {
                        r.insert("owner".into(), Value::String(uid.clone()));
                    }
                }
            }
        }
        let keys: Vec<String> = rows[0].keys().cloned().collect();
        for r in &rows {
            if r.len() != keys.len() || !keys.iter().all(|k| r.contains_key(k)) {
                return Err(ApiError::bad(
                    "inconsistent_rows",
                    "every row in one insert must have the same columns",
                ));
            }
            check_row(t, &who, r, true)?;
        }
        let mut sql = Sql::default();
        let p = sql.bind(Param::Json(Value::Array(
            rows.iter().cloned().map(Value::Object).collect(),
        )));
        let table = t.sql_name();
        let insert = if keys.is_empty() {
            format!("INSERT INTO {table} AS t SELECT FROM jsonb_array_elements({p}::jsonb)")
        } else {
            let cols = keys.iter().map(|k| quote_ident(k)).collect::<Vec<_>>().join(", ");
            format!(
                "INSERT INTO {table} AS t ({cols}) SELECT {cols} FROM jsonb_populate_recordset(NULL::{table}, {p}::jsonb)"
            )
        };
        let r = t.row_alias();
        sql.text = format!(
            "WITH {r} AS ({insert} RETURNING {}) SELECT to_json({r})::text FROM {r}",
            t.star("t")
        );
        Ok(sql)
    })
    .await
}

fn filters_required(q: &RowQuery) -> Result<(), ApiError> {
    if q.filters.is_empty() {
        Err(ApiError::bad(
            "filter_required",
            "updates and deletes need at least one filter",
        ))
    } else {
        Ok(())
    }
}

async fn update_rows(
    State(st): St,
    Path(name): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
    req: Request,
) -> Response {
    result(update_inner(&st, &name, &params, req).await)
}

async fn update_inner(
    st: &AppState,
    name: &str,
    params: &[(String, String)],
    req: Request,
) -> Result<Response, ApiError> {
    let (who, body, op, stale) = write_prelude(st, req).await?;
    let op = write_op(op, "PATCH", name, params, &body);
    let q = RowQuery::parse(params)?;
    filters_required(&q)?;
    let Value::Object(set) = body else {
        return Err(ApiError::bad(
            "invalid_body",
            "send an object of the columns to set",
        ));
    };
    if set.is_empty() {
        return Err(ApiError::bad(
            "invalid_body",
            "send at least one column to set",
        ));
    }
    let write = Write {
        kind: Kind::Update,
        op,
        stale,
    };
    run_write(st, &who, name, write, |t| {
        q.check(t)?;
        if let (Caller::User(_), Some(k)) = (&who, set.keys().find(|k| t.pk.contains(k))) {
            return Err(ApiError::bad(
                "immutable_column",
                format!("column {k:?} is the primary key: a row's key cannot be changed"),
            ));
        }
        check_row(t, &who, &set, false)?;
        let mut sql = Sql::default();
        let p = sql.bind(Param::Json(Value::Object(set.clone())));
        let filters = query::where_clause(t, &q.filters, "t", &mut sql);
        let assignments = set
            .keys()
            .map(|k| format!("{0} = s.{0}", quote_ident(k)))
            .collect::<Vec<_>>()
            .join(", ");
        let (table, r) = (t.sql_name(), t.row_alias());
        sql.text = format!(
            "WITH s AS (SELECT * FROM jsonb_populate_record(NULL::{table}, {p}::jsonb)), \
             {r} AS (UPDATE {table} AS t SET {assignments} FROM s{filters} RETURNING {star}) \
             SELECT to_json({r})::text FROM {r}",
            star = t.star("t")
        );
        Ok(sql)
    })
    .await
}

async fn delete_rows(
    State(st): St,
    Path(name): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
    req: Request,
) -> Response {
    result(delete_inner(&st, &name, &params, req.headers()).await)
}

async fn delete_inner(
    st: &AppState,
    name: &str,
    params: &[(String, String)],
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let (op, stale) = write_checks(st, headers, &who)?;
    let op = write_op(
        op,
        "DELETE",
        name,
        params,
        &Value::Null,
    );
    let q = RowQuery::parse(params)?;
    filters_required(&q)?;
    let write = Write {
        kind: Kind::Delete,
        op,
        stale,
    };
    run_write(st, &who, name, write, |t| {
        q.check(t)?;
        let mut sql = Sql::default();
        let filters = query::where_clause(t, &q.filters, "t", &mut sql);
        let r = t.row_alias();
        sql.text = format!(
            "WITH {r} AS (DELETE FROM {} AS t{filters} RETURNING {}) SELECT to_json({r})::text FROM {r}",
            t.sql_name(),
            t.star("t")
        );
        Ok(sql)
    })
    .await
}

async fn settle(State(st): St, Path(name): Path<String>, req: Request) -> Response {
    result(settle_inner(&st, &name, req).await)
}

/// `POST /v1/settle/{table}` (§2.5, §6.2): replace the caller's own Sealed, Offline or Waiting
/// cells with Device cells, each only while it is still the exact cell the device opened
/// (compare-and-swap). A cell in any other form is left as it is.
async fn settle_inner(st: &AppState, name: &str, req: Request) -> Result<Response, ApiError> {
    let (who, body, _, stale) = write_prelude(st, req).await?;
    if stale {
        // A settle is never an outbox operation: an older manifest is refused at once.
        return Err(ApiError::manifest_stale());
    }
    let Caller::User(_) = &who else {
        return Err(ApiError::forbidden(
            "session_required",
            "only a signed-in user settles cells",
        ));
    };
    let entries = match body {
        Value::Array(a) if a.len() <= MAX_ROWS => a,
        _ => {
            return Err(ApiError::bad(
                "invalid_body",
                format!("send an array of at most {MAX_ROWS} {{pk, set}} entries"),
            ))
        }
    };
    let mut guard = RequestConn::get(st).await?;
    let settled = settle_in(st, guard.conn(), &who, name, &entries).await;
    drop(guard.done());
    // Errors as the caller may see them, the commit's too (a deferred constraint).
    let (settled, offline) = settled.map_err(|e| e.for_caller(&who))?;
    if offline && settled > 0 {
        if let Caller::User(uid) = &who {
            st.sync.hub.ping(name, std::slice::from_ref(uid));
        }
    }
    Ok(Json(json!({ "settled": settled })).into_response())
}

/// [`settle_inner`]'s transaction: how many rows were settled, and whether the table is offline.
async fn settle_in(
    st: &AppState,
    conn: &mut deadpool_postgres::Object,
    who: &Caller,
    name: &str,
    entries: &[Value],
) -> Result<(u64, bool), ApiError> {
    let tx = conn.transaction().await?;
    let t = reachable(st, &tx, who, name, true).await?;
    if t.access != Access::Owner {
        return Err(ApiError::bad(
            "not_locked",
            format!("table {name:?} has no locked columns"),
        ));
    }
    if t.key_is_locked() {
        return Err(ApiError::bad(
            "locked_primary_key",
            format!("table {name:?} is keyed on a locked column, so its cells cannot be settled"),
        ));
    }
    let pk = t.single_pk().ok_or_else(|| {
        ApiError::bad(
            "no_primary_key",
            format!("table {name:?} has no single-column primary key"),
        )
    })?;
    let mut statements = Vec::new();
    for e in entries {
        let (Some(pk_value), Some(Value::Object(set))) = (e.get("pk"), e.get("set")) else {
            return Err(ApiError::bad(
                "invalid_body",
                "each entry is {\"pk\": <value>, \"set\": {<column>: <cell>}}",
            ));
        };
        if set.is_empty() || pk_value.is_null() {
            return Err(ApiError::bad(
                "invalid_body",
                "each entry needs a pk and at least one column",
            ));
        }
        let mut sql = Sql::default();
        let key = sql.bind(Param::Json(json!({ pk: pk_value })));
        let (mut assignments, mut settleable) = (Vec::new(), Vec::new());
        for (column, cell) in set {
            if known(&t, column)?.lock.is_none() {
                return Err(ApiError::bad(
                    "not_locked",
                    format!("column {column:?} is not locked"),
                ));
            }
            let (Some(new), Some(was)) = (
                cell.get("cell").and_then(Value::as_str),
                cell.get("was").and_then(Value::as_str),
            ) else {
                return Err(ApiError::bad(
                    "invalid_cell",
                    format!(
                        "the value for {column:?} is not {{\"cell\": <Device cell>, \"was\": \
                         <digest of the cell opened>}}"
                    ),
                ));
            };
            if !is_device_cell(new) {
                return Err(ApiError::bad(
                    "invalid_cell",
                    format!("the value for {column:?} is not a Device cell"),
                ));
            }
            if was.len() != 64 || !was.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(ApiError::bad(
                    "invalid_cell",
                    format!("\"was\" for {column:?} is not a SHA-256 in lowercase hex"),
                ));
            }
            let c = quote_ident(column);
            let p = sql.bind(Param::Text(new.into()));
            let was = sql.bind(Param::Text(was.into()));
            // Compare-and-swap (§2.5): only the exact cell the device opened is replaced.
            let upgradable = format!(
                "((left({c}, 6) IN ('hs1.s.', 'hs1.o.') OR left({c}, 4) = 'hs0.') \
                 AND encode(sha256(convert_to({c}, 'UTF8')), 'hex') = {was}::text)"
            );
            assignments.push(format!(
                "{c} = CASE WHEN {upgradable} THEN {p}::text ELSE {c} END"
            ));
            settleable.push(upgradable);
        }
        let table = t.sql_name();
        let pkc = quote_ident(pk);
        sql.text = format!(
            "UPDATE {table} SET {} WHERE {pkc} = (jsonb_populate_record(NULL::{table}, {key}::jsonb)).{pkc} \
             AND \"owner\" = nullif(current_setting('hs.uid', true), '') AND ({})",
            assignments.join(", "),
            settleable.join(" OR ")
        );
        statements.push(sql);
    }
    act_as(&tx, &st.roles, who, st.cfg.statement_timeout).await?;
    let mut settled = 0u64;
    for sql in &statements {
        settled += tx.execute(&sql.text, &sql.refs()).await?;
    }
    tx.commit().await?;
    Ok((settled, t.offline))
}
