//! The data API, `/v1` (`docs/db/SPEC.md` §6.2). Each request that touches user data runs in
//! one transaction set up for its caller (§4.1). Values bound for locked columns are checked
//! before any SQL carries them (§4.4).
//!
//! Reads are here; writes are in [`write`], settling in [`settle`], and the connection a
//! request holds in [`conn`].

mod conn;
mod settle;
mod write;

pub(crate) use conn::RequestConn;

use crate::access::Access;
use crate::auth::{caller, Caller};
use crate::catalog::{self, quote_ident, Table};
use crate::error::{respond, ApiError};
use crate::pg::{self, act_as};
use crate::query::{self, Param, RowQuery, Sql};
use crate::sync;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Path, Query, State};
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
use write::{outcome, Write};

/// Request bodies are limited to 8 MiB (§6).
pub const MAX_BODY: usize = 8 << 20;
/// Largest response body (§6).
pub const MAX_RESPONSE: usize = 32 << 20;
/// Rows in one insert, and entries in one settle (§6.2).
pub const MAX_ROWS: usize = 1000;
/// The precondition header on writes and the freshness header on every response (§3.2).
pub const MANIFEST_HEADER: &str = "x-haystash-manifest";

type St = State<Arc<AppState>>;

pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/manifest", get(manifest))
        .route("/schema", get(schema))
        .route(
            "/rows/:table",
            get(select_rows)
                .post(write::insert_rows)
                .patch(write::update_rows)
                .delete(write::delete_rows),
        )
        .route("/settle/:table", post(settle::settle))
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

/// A JSON response whose body is already JSON text.
pub(crate) fn json_text(status: StatusCode, body: String) -> Response {
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// `{"rows": [...]}` from rows Postgres already encoded as JSON text, so numbers are passed
/// through exactly as Postgres printed them.
fn rows_body(rows: &[String]) -> String {
    format!("{{\"rows\":[{}]}}", rows.join(","))
}

/// The answer to an anonymous write.
fn sign_in_to_write() -> ApiError {
    ApiError::unauthorized("sign in to change data")
}

/// The table, if this caller may reach it this way. Tables outside `public`, and tables the
/// caller may not reach, are `404` as if they did not exist; anonymous writes are `401`.
///
/// Access is checked twice. First on the access mode and row-level security flag, read without
/// touching the table, so a caller who could not reach it gets `404` at once, without waiting
/// on (or learning of) a lock on it. Then, inside the request's transaction, the table is
/// locked `ACCESS SHARE` (waiting at most 5 s, else `409 busy`) and the catalog read again:
/// that second read decides access, row-level security and the locked columns, and no schema
/// change can land between it and the statement.
pub(crate) async fn reachable(
    st: &AppState,
    tx: &Transaction<'_>,
    who: &Caller,
    name: &str,
    write: bool,
) -> Result<Table, ApiError> {
    if write && *who == Caller::Anon {
        return Err(sign_in_to_write());
    }
    let missing = || ApiError::not_found(format!("no table named {name:?}"));
    // Before anything that could wait on a lock, even on `haystash.tables`.
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    match catalog::access_of(tx, name).await? {
        Some((access, rls))
            if mode_allows(access, who, write) && (rls || *who == Caller::Service) => {}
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

/// Whether a table in mode `access` lets `who` read it (or write to it, if `write`).
fn mode_allows(access: Access, who: &Caller, write: bool) -> bool {
    if write {
        access.writable_by(who)
    } else {
        access.readable_by(who)
    }
}

/// Whether `who` may reach `t` (for writing if `write`). A user or anonymous caller never
/// reaches a table whose row-level security is off, or which lacks the server's restrictive
/// policies for its mode, whatever its mode says (§4.3).
fn visible(t: &Table, who: &Caller, write: bool) -> bool {
    mode_allows(t.access, who, write)
        && (*who == Caller::Service || (t.rls && t.restrictive_in_place()))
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

/// What a request's transaction gave.
struct Done {
    rows: Vec<String>,
    table: Table,
    /// The recorded outcome of an operation already applied (§6.4.4).
    replay: Option<(StatusCode, String)>,
}

/// [`run`], or a write ([`write::run_write`]), with errors as Postgres gave them.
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
    let Some(rows) = read_rows(st, &tx, &sql).await? else {
        return Ok(None);
    };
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

/// The rows `sql` gives, one at a time, or `None` once they pass `MAX_RESPONSE` bytes: the
/// query is then cancelled in Postgres, so it stops producing the rest rather than only
/// being read no further.
async fn read_rows(
    st: &AppState,
    tx: &Transaction<'_>,
    sql: &Sql,
) -> Result<Option<Vec<String>>, ApiError> {
    let stream = tx.query_raw(&sql.text, sql.refs()).await?;
    futures::pin_mut!(stream);
    let (mut rows, mut size) = (Vec::new(), 0usize);
    while let Some(row) = stream.next().await {
        let text: String = row?.get(0);
        size += text.len() + 1;
        if size > MAX_RESPONSE {
            let token = tx.cancel_token();
            let cancel = pg::cancel(&st.cfg.database_url, &token);
            if let Ok(Err(e)) = tokio::time::timeout(conn::CANCEL_WAIT, cancel).await {
                tracing::warn!("cannot cancel an over-size query: {e:#}");
            }
            return Ok(None);
        }
        rows.push(text);
    }
    Ok(Some(rows))
}

/// `GET /v1/manifest`.
async fn manifest(State(st): St) -> Json<Value> {
    let m = st.manifest();
    Json(json!({ "project": st.project, "gate_key": st.gate.public_key(), "claim": m.claim }))
}

/// `GET /v1/schema`: the tables the caller can reach, with their columns.
async fn schema(State(st): St, headers: HeaderMap) -> Response {
    respond(schema_inner(&st, &headers).await)
}

async fn schema_inner(st: &AppState, headers: &HeaderMap) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    // Reading a table's definitions waits on a schema change holding it: 5 s at most.
    let tables = RequestConn::with(st, async |conn| {
        let tx = conn.transaction().await?;
        tx.batch_execute(pg::LOCK_TIMEOUT).await?;
        let tables = catalog::tables(&*tx, st.manifest_body().as_ref()).await?;
        tx.commit().await?;
        Ok(tables)
    })
    .await?;
    let mut out = Map::new();
    for t in tables {
        if !visible(&t, &who, false) {
            if t.access.readable_by(&who) {
                warn_if_policies_altered(st, &t);
            }
            continue;
        }
        out.insert(t.name.clone(), describe(&t));
    }
    Ok(Json(json!({ "tables": out })).into_response())
}

/// A table as `GET /v1/schema` lists it.
fn describe(t: &Table) -> Value {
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
    json!({
        "access": t.access.as_str(),
        "pk": t.single_pk(),
        "offline": t.offline_ready(),
        "columns": columns,
    })
}

/// `GET /v1/rows/{table}`.
async fn select_rows(
    State(st): St,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    respond(select_inner(&st, &name, &headers, &params).await)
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
    Ok(json_text(StatusCode::OK, rows_body(&rows)))
}
