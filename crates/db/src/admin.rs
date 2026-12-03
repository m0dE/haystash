//! The admin API, `/admin` (`docs/db/SPEC.md` §6.3), for the console and the CLI. Every route
//! needs the admin token (`x-admin-token`). No CORS headers, and outside the `/v1` rate limit,
//! but failed token attempts are limited per client address (`429 rate_limited`).
//!
//! Every route that changes the schema, the policies or the manifest takes the schema-change
//! lock ([`schema_guard`], `409 busy` after 5 s) and first reconciles the manifest, so a change
//! an earlier request left half done is finished before new work.

use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::data::{read_json, MAX_RESPONSE};
use crate::error::ApiError;
use crate::lock::{self, Begin};
use crate::manifest::{advance_manifest, schema_guard};
use crate::schema::{
    check_new_name, complete_pending, create_table_locked, put_lock_constraint, rebuild_policies,
    set_access_locked, ColumnSpec,
};
use crate::{keys, pg, AppState};
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use haystash_core::locked::ManifestBody;
use haystash_gate::ratelimit::{self, RateLimiter};
use haystash_gate::ImportUser;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_postgres::GenericClient;
use tower::ServiceExt;

type St = State<Arc<AppState>>;

/// Rows one admin bulk insert may carry (§6.3).
pub const MAX_INSERT_ROWS: usize = 5000;
/// Rows one admin row view may return (§6.3).
pub const MAX_VIEW_ROWS: i64 = 200;
const DEFAULT_VIEW_ROWS: i64 = 50;
/// Users one import request may carry.
pub const MAX_IMPORT_USERS: usize = 10_000;

/// Failed admin-token attempts allowed per client address: a burst, then one per 2 s.
const FAIL_BURST: f64 = 10.0;
const FAIL_RATE: f64 = 0.5;
/// How long an address that used up its failures is refused outright, right token or not.
const BLOCK: Duration = Duration::from_secs(2);
const BLOCKED_CAP: usize = 50_000;

/// Limits guessing of the admin token: failures are counted per client address with the shared
/// limiter, and an address over its limit is refused before its token is even checked, so a
/// right guess is no more visible than a wrong one.
pub struct AdminGuard {
    failures: RateLimiter,
    blocked: Mutex<HashMap<IpAddr, Instant>>,
}

impl Default for AdminGuard {
    fn default() -> Self {
        AdminGuard {
            failures: RateLimiter::new(FAIL_RATE, FAIL_BURST, ratelimit::DEFAULT_CAPACITY),
            blocked: Mutex::new(HashMap::new()),
        }
    }
}

impl AdminGuard {
    fn is_blocked(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut b = self.blocked.lock().unwrap();
        match b.get(&ip) {
            Some(until) if *until > now => true,
            Some(_) => {
                b.remove(&ip);
                false
            }
            None => false,
        }
    }

    /// Count a failure; `true` when the address is now over its limit.
    fn failed(&self, ip: IpAddr) -> bool {
        if self.failures.allow(ip) {
            return false;
        }
        let now = Instant::now();
        let mut b = self.blocked.lock().unwrap();
        if b.len() >= BLOCKED_CAP {
            b.retain(|_, until| *until > now);
            if b.len() >= BLOCKED_CAP {
                b.clear();
            }
        }
        b.insert(ip, now + BLOCK);
        true
    }
}

fn rate_limited() -> Response {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "too many failed admin token attempts from this address; wait and try again",
    )
    .into_response()
}

async fn admin_auth(State(st): St, req: Request, next: Next) -> Response {
    let ip = ratelimit::client_key(ratelimit::request_ip(&req, st.cfg.trust_proxy));
    if st.admin_guard.is_blocked(ip) {
        return rate_limited();
    }
    if st.gate.require_admin(req.headers()).is_err() {
        if st.admin_guard.failed(ip) {
            return rate_limited();
        }
        return ApiError::unauthorized("the admin token is missing or wrong").into_response();
    }
    next.run(req).await
}

/// The `/admin` routes, behind the admin token.
pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/overview", get(overview))
        .route("/tables", get(list_tables).post(create_table))
        .route("/tables/:t", get(get_table).delete(delete_table))
        .route("/tables/:t/columns", post(add_column))
        .route("/tables/:t/columns/:c", axum::routing::delete(drop_column))
        .route("/tables/:t/access", put(set_access))
        .route("/tables/:t/columns/:c/lock", post(lock_column))
        .route("/tables/:t/columns/:c/purge", post(purge))
        .route("/tables/:t/scrub", post(scrub))
        .route("/tables/:t/rows", get(view_rows).post(insert_rows))
        .route("/import/users", post(import_users))
        .route("/keys", get(get_keys))
        .route("/keys/rotate", post(rotate_key))
        .route("/manifest", get(manifest))
        .fallback(|| async { ApiError::not_found("no such admin route").into_response() })
        .layer(middleware::from_fn_with_state(st.clone(), admin_auth))
        .with_state(st)
}

fn done(r: Result<Response, ApiError>) -> Response {
    r.unwrap_or_else(IntoResponse::into_response)
}

/// The body as JSON; an empty body is `{}`.
async fn body_or_empty(body: Body) -> Result<Value, ApiError> {
    let bytes = axum::body::to_bytes(body, crate::data::MAX_BODY)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "request bodies are limited to 8 MiB",
            )
        })?;
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(json!({}));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::bad("invalid_json", "the request body is not valid JSON"))
}

fn parse<T: for<'de> Deserialize<'de>>(v: Value, shape: &str) -> Result<T, ApiError> {
    serde_json::from_value(v).map_err(|_| ApiError::bad("invalid_body", format!("send {shape}")))
}

/// A typed confirmation (§6.3): `{"confirm": "<expected>"}`.
fn confirmed(body: &Value, expected: &str) -> Result<(), ApiError> {
    if body.get("confirm").and_then(Value::as_str) == Some(expected) {
        Ok(())
    } else {
        Err(ApiError::bad(
            "confirm_required",
            format!("this cannot be undone; send {{\"confirm\": \"{expected}\"}} to confirm"),
        ))
    }
}

fn no_table(name: &str) -> ApiError {
    ApiError::not_found(format!("no table named {name:?}"))
}

fn no_column(table: &str, column: &str) -> ApiError {
    ApiError::not_found(format!("table {table:?} has no column named {column:?}"))
}

// ---- Table shape -----------------------------------------------------------------------------

/// `Table = {name, access, pk, row_count, columns, policies_intact}` (§6.3), counting rows and
/// each locked column's cells by form, in `client`'s transaction.
async fn table_json<C: GenericClient>(
    client: &C,
    t: &Table,
    m: Option<&ManifestBody>,
) -> Result<Value, ApiError> {
    let locked: Vec<&catalog::Column> = t.locked_columns().collect();
    let mut select = vec!["count(*)::int8".to_string()];
    for c in &locked {
        let q = quote_ident(&c.name);
        select.push(format!(
            "count(*) FILTER (WHERE left({q}, 4) = 'hs0.')::int8"
        ));
        select.push(format!(
            "count(*) FILTER (WHERE left({q}, 6) = 'hs1.s.')::int8"
        ));
        select.push(format!(
            "count(*) FILTER (WHERE left({q}, 6) = 'hs1.k.')::int8"
        ));
    }
    let row = client
        .query_one(
            &format!("SELECT {} FROM {}", select.join(", "), t.sql_name()),
            &[],
        )
        .await?;
    let since = |c: &str| {
        m.and_then(|m| {
            m.columns
                .iter()
                .find(|e| e.table == t.name && e.column == c)
                .map(|e| e.since)
        })
    };
    let mut i = 1;
    let columns: Vec<Value> = t
        .columns
        .iter()
        .map(|c| {
            let lock = c.lock.map(|state| {
                let n = |k: usize| row.get::<_, i64>(k);
                let v = json!({
                    "state": state.as_str(),
                    "since": since(&c.name),
                    "waiting_rows": n(i),
                    "sealed_rows": n(i + 1),
                    "device_rows": n(i + 2),
                });
                i += 3;
                v
            });
            json!({
                "name": c.name,
                "type": c.logical_type.clone().unwrap_or_else(|| c.pg_type.clone()),
                "nullable": c.nullable,
                "default": c.default,
                "lock": lock,
            })
        })
        .collect();
    Ok(json!({
        "name": t.name,
        "access": t.access.as_str(),
        "pk": t.single_pk(),
        "row_count": row.get::<_, i64>(0),
        "columns": columns,
        "policies_intact": policies_intact(t),
    }))
}

/// Whether users and anonymous callers are served the table as its mode says: a table the
/// server manages has row-level security on and its restrictive policies unaltered (§4.3).
pub(crate) fn policies_intact(t: &Table) -> bool {
    !t.managed() || (t.rls && t.restrictive_in_place())
}

/// One table as JSON, in a fresh transaction waiting at most 5 s for its lock.
async fn read_table(st: &AppState, name: &str) -> Result<Value, ApiError> {
    let mut conn = pg::conn(&st.pool).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, name, "ACCESS SHARE").await? {
        return Err(no_table(name));
    }
    let m = st.manifest_body();
    let t = catalog::table(&*tx, name, m.as_ref())
        .await?
        .ok_or_else(|| no_table(name))?;
    let v = table_json(&*tx, &t, m.as_ref()).await?;
    tx.commit().await?;
    Ok(v)
}

async fn list_tables(State(st): St) -> Response {
    done(
        async {
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            catalog::lock_all_shared(&tx).await?;
            let m = st.manifest_body();
            let mut out = Vec::new();
            for t in catalog::tables(&*tx, m.as_ref()).await? {
                out.push(table_json(&*tx, &t, m.as_ref()).await?);
            }
            tx.commit().await?;
            Ok(Json(json!({ "tables": out })).into_response())
        }
        .await,
    )
}

async fn get_table(State(st): St, Path(t): Path<String>) -> Response {
    done(read_table(&st, &t).await.map(|v| Json(v).into_response()))
}

// ---- Overview and manifest -------------------------------------------------------------------

/// A Key Gate admin route, called in-process with the server's admin token and counted against
/// the caller's address like any other gate request.
async fn gate_admin(
    st: &AppState,
    path: &str,
    peer: Option<SocketAddr>,
) -> Result<Value, ApiError> {
    let mut req = Request::builder()
        .uri(path)
        .header("x-admin-token", &st.admin_token)
        .body(Body::empty())
        .map_err(ApiError::internal)?;
    if let Some(p) = peer {
        req.extensions_mut().insert(ConnectInfo(p));
    }
    let res = st
        .gate
        .clone()
        .router()
        .oneshot(req)
        .await
        .map_err(ApiError::internal)?;
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .map_err(ApiError::internal)?;
    if !status.is_success() {
        return Err(ApiError::new(
            status,
            "gate",
            "the Key Gate did not answer; try again shortly",
        ));
    }
    serde_json::from_slice(&bytes).map_err(ApiError::internal)
}

async fn overview(State(st): St, req: Request) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    done(
        async {
            let gate = gate_admin(&st, "/admin/overview", peer).await?;
            let imports = gate_admin(&st, "/admin/imports", peer).await?;
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            let version: String = tx
                .query_one("SELECT current_setting('server_version')", &[])
                .await?
                .get(0);
            catalog::lock_all_shared(&tx).await?;
            let m = st.manifest_body();
            let tables = catalog::tables(&*tx, m.as_ref()).await?;
            let (mut locked, mut locking, mut waiting) = (0, 0, 0i64);
            for t in &tables {
                for c in t.locked_columns() {
                    match c.lock {
                        Some(LockState::Locked) => locked += 1,
                        Some(LockState::Locking) => {
                            locking += 1;
                            let q = quote_ident(&c.name);
                            waiting += tx
                                .query_one(
                                    &format!(
                                        "SELECT count(*)::int8 FROM {} WHERE left({q}, 4) = 'hs0.'",
                                        t.sql_name()
                                    ),
                                    &[],
                                )
                                .await?
                                .get::<_, i64>(0);
                        }
                        None => {}
                    }
                }
            }
            tx.commit().await?;
            Ok(Json(json!({
                "project": st.project,
                "postgres": version.split_whitespace().next().unwrap_or(&version),
                "tables": tables.len(),
                "locked_columns": locked,
                "locking_columns": locking,
                "waiting_cells": waiting,
                "users": gate["users"],
                "imported_unclaimed": imports["count"],
                "manifest_version": st.manifest_version(),
            }))
            .into_response())
        }
        .await,
    )
}

async fn manifest(State(st): St) -> Response {
    // `claim` is the signed claim as devices receive it (its `body` is base64url); `manifest`
    // is that body, already verified, for display.
    let m = st.manifest();
    Json(json!({ "version": m.version(), "claim": m.claim, "manifest": m.body })).into_response()
}

// ---- Creating and changing tables ------------------------------------------------------------

#[derive(Deserialize)]
struct NewColumn {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    nullable: Option<bool>,
    #[serde(default)]
    locked: bool,
    #[serde(default)]
    primary_key: bool,
}

impl NewColumn {
    fn spec(&self) -> ColumnSpec {
        ColumnSpec {
            name: self.name.clone(),
            ty: self.ty.clone(),
            nullable: self.nullable.unwrap_or(true),
            locked: self.locked,
            primary_key: self.primary_key,
        }
    }
}

#[derive(Deserialize)]
struct NewTable {
    name: String,
    access: Option<String>,
    #[serde(default)]
    columns: Vec<NewColumn>,
    #[serde(default)]
    bare: bool,
}

async fn create_table(State(st): St, req: Request) -> Response {
    done(
        async {
            let spec: NewTable = parse(
                read_json(req.into_body()).await?,
                "{name, access?, columns: [{name, type, nullable?, locked?, primary_key?}], bare?}",
            )?;
            let access = Access::parse(spec.access.as_deref().unwrap_or("private"))?;
            let columns: Vec<ColumnSpec> = spec.columns.iter().map(NewColumn::spec).collect();
            let guard = schema_guard(&st).await?;
            create_table_locked(&st, &guard, &spec.name, access, &columns, spec.bare).await?;
            drop(guard);
            let t = read_table(&st, &spec.name).await?;
            Ok((StatusCode::CREATED, Json(t)).into_response())
        }
        .await,
    )
}

async fn delete_table(State(st): St, Path(name): Path<String>, req: Request) -> Response {
    done(
        async {
            let body = body_or_empty(req.into_body()).await?;
            confirmed(&body, &name)?;
            let guard = schema_guard(&st).await?;
            complete_pending(&st, &guard).await;
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &name, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&name));
            }
            let t = catalog::table(&*tx, &name, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&name))?;
            let retired = lock::retired_by_drop(&st, &t);
            tx.batch_execute(&format!("DROP TABLE {}", t.sql_name()))
                .await?;
            tx.execute("DELETE FROM haystash.tables WHERE name = $1", &[&name])
                .await?;
            tx.commit().await?;
            drop(conn);
            let version = if retired.is_empty() {
                st.manifest_version()
            } else {
                lock::retire(&st, &name, &retired)
                    .await
                    .map_err(|e| lock::manifest_pending(&st, "table deleted", e))?
            };
            tracing::warn!("table {name:?} was deleted through the admin API");
            Ok(Json(json!({ "ok": true, "manifest_version": version })).into_response())
        }
        .await,
    )
}

async fn add_column(State(st): St, Path(table): Path<String>, req: Request) -> Response {
    done(
        async {
            let spec: NewColumn = parse(
                read_json(req.into_body()).await?,
                "{name, type, nullable?, locked?}",
            )?;
            check_new_name(&spec.name)?;
            if !catalog::LOGICAL_TYPES.contains(&spec.ty.as_str()) {
                return Err(ApiError::bad(
                    "invalid_type",
                    format!(
                        "type {:?} is not one of: {}",
                        spec.ty,
                        catalog::LOGICAL_TYPES.join(", ")
                    ),
                ));
            }
            if spec.primary_key {
                return Err(ApiError::bad(
                    "invalid_primary_key",
                    "a primary key column cannot be added to an existing table",
                ));
            }
            let guard = schema_guard(&st).await?;
            complete_pending(&st, &guard).await;
            if st.manifest_body().is_some_and(|m| {
                m.columns
                    .iter()
                    .any(|e| e.table == table && e.column == spec.name)
            }) {
                return Err(ApiError::conflict(
                    "name_retired",
                    format!(
                        "{table}.{} was a locked column; its name cannot be used again",
                        spec.name
                    ),
                ));
            }
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &table, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&table));
            }
            let t = catalog::table(&*tx, &table, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&table))?;
            if t.column(&spec.name).is_some() {
                return Err(ApiError::conflict(
                    "column_exists",
                    format!("table {table:?} already has a column named {:?}", spec.name),
                ));
            }
            if spec.locked {
                if t.access == Access::PublicRead {
                    return Err(ApiError::bad(
                        "access_public_read",
                        "a table with a locked column must be private or owner",
                    ));
                }
                if !t
                    .column("owner")
                    .is_some_and(|o| o.pg_type == "text" && o.lock.is_none())
                {
                    return Err(ApiError::bad(
                        "no_owner_column",
                        "a locked column needs a text column \"owner\" holding user ids",
                    ));
                }
                if t.single_pk().is_none() {
                    return Err(ApiError::bad(
                        "no_primary_key",
                        "a locked column needs a single-column primary key",
                    ));
                }
            }
            let ty = if spec.locked {
                "text"
            } else {
                spec.ty.as_str()
            };
            let not_null = if spec.nullable == Some(false) && !spec.locked {
                " NOT NULL"
            } else {
                ""
            };
            tx.batch_execute(&format!(
                "ALTER TABLE {} ADD COLUMN {} {ty}{not_null}",
                t.sql_name(),
                quote_ident(&spec.name)
            ))
            .await?;
            if spec.locked {
                put_lock_constraint(&tx, &table, &spec.name, &spec.ty, LockState::Locked).await?;
                rebuild_policies(&tx, &table).await?;
            }
            tx.commit().await?;
            drop(conn);
            if spec.locked {
                let e = lock::entry(&table, &spec.name, &spec.ty, "locked");
                advance_manifest(&st, &[e])
                    .await
                    .map_err(|e| lock::manifest_pending(&st, "locked column added", e))?;
            }
            drop(guard);
            let t = read_table(&st, &table).await?;
            Ok((StatusCode::CREATED, Json(t)).into_response())
        }
        .await,
    )
}

async fn drop_column(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Response {
    done(
        async {
            let body = body_or_empty(req.into_body()).await?;
            let guard = schema_guard(&st).await?;
            complete_pending(&st, &guard).await;
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &table, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&table));
            }
            let t = catalog::table(&*tx, &table, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&table))?;
            let c = t
                .column(&column)
                .ok_or_else(|| no_column(&table, &column))?;
            if t.pk.contains(&column) {
                return Err(ApiError::bad(
                    "column_is_primary_key",
                    "the primary key cannot be dropped",
                ));
            }
            if column == "owner" && t.access != Access::Private {
                return Err(ApiError::bad(
                    "owner_column_required",
                    "owner and public_read tables need their owner column; make the table private first",
                ));
            }
            let retired: Vec<(String, String, String)> = lock::retired_by_drop(&st, &t)
                .into_iter()
                .filter(|(c, _, _)| *c == column)
                .collect();
            if c.lock.is_some() || !retired.is_empty() {
                confirmed(&body, &format!("{table}.{column}"))?;
            }
            let q = quote_ident(&column);
            if c.constraint.is_some() {
                // The server's policies name every locked column; take this one out of them
                // first, or Postgres refuses the drop.
                tx.batch_execute(&format!(
                    "ALTER TABLE {} DROP CONSTRAINT {}",
                    t.sql_name(),
                    quote_ident(&format!("hs_lock_{column}"))
                ))
                .await?;
                if t.registered {
                    rebuild_policies(&tx, &table).await?;
                }
            }
            tx.batch_execute(&format!("ALTER TABLE {} DROP COLUMN {q}", t.sql_name()))
                .await?;
            tx.commit().await?;
            drop(conn);
            let version = if retired.is_empty() {
                st.manifest_version()
            } else {
                lock::retire(&st, &table, &retired)
                    .await
                    .map_err(|e| lock::manifest_pending(&st, "locked column dropped", e))?
            };
            drop(guard);
            let mut t = read_table(&st, &table).await?;
            t["manifest_version"] = json!(version);
            Ok(Json(t).into_response())
        }
        .await,
    )
}

async fn set_access(State(st): St, Path(table): Path<String>, req: Request) -> Response {
    done(
        async {
            #[derive(Deserialize)]
            struct Body {
                access: String,
            }
            let b: Body = parse(read_json(req.into_body()).await?, "{\"access\": <mode>}")?;
            let access = Access::parse(&b.access)?;
            let guard = schema_guard(&st).await?;
            set_access_locked(&st, &guard, &table, access).await?;
            drop(guard);
            Ok(Json(read_table(&st, &table).await?).into_response())
        }
        .await,
    )
}

// ---- Locking ---------------------------------------------------------------------------------

async fn lock_column(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Response {
    done(
        async {
            let body = body_or_empty(req.into_body()).await?;
            let dry_run = match body.get("dry_run") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(ApiError::bad(
                        "invalid_body",
                        "dry_run must be true or false",
                    ))
                }
            };
            if dry_run {
                let r = lock::dry_run(&st, &table, &column).await?;
                return Ok(Json(r).into_response());
            }
            let guard = schema_guard(&st).await?;
            complete_pending(&st, &guard).await;
            let (state, logical) = match lock::begin_locked(&st, &guard, &table, &column).await? {
                Begin::Blocked(report) => {
                    return Ok((
                        StatusCode::CONFLICT,
                        Json(json!({
                            "error": "lock_blocked",
                            "message": "the column cannot be locked yet; see blockers",
                            "blockers": report.blockers,
                            "report": report,
                        })),
                    )
                        .into_response())
                }
                Begin::Started {
                    state,
                    logical_type,
                } => (state, logical_type),
            };
            tracing::info!("{table}.{column}: lock started ({})", state.as_str());
            let entry = lock::entry(&table, &column, &logical, state.as_str());
            let version = advance_manifest(&st, &[entry])
                .await
                .map_err(|e| lock::manifest_pending(&st, "lock started", e))?;
            drop(guard);
            if state == LockState::Locking {
                st.sealer.lock_started();
            }
            Ok(
                Json(json!({ "state": state.as_str(), "manifest_version": version }))
                    .into_response(),
            )
        }
        .await,
    )
}

async fn purge(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Response {
    done(
        async {
            let body = body_or_empty(req.into_body()).await?;
            confirmed(&body, &format!("{table}.{column}"))?;
            let guard = schema_guard(&st).await?;
            complete_pending(&st, &guard).await;
            match lock::finish_locked(&st, &guard, &table, &column, true).await? {
                Some((purged, version)) => {
                    tracing::warn!("{table}.{column}: {purged} Waiting cells purged");
                    Ok(Json(json!({
                        "purged": purged,
                        "state": "locked",
                        "manifest_version": version,
                    }))
                    .into_response())
                }
                None => Err(ApiError::conflict(
                    "not_locking",
                    format!("{table}.{column} is not a column being locked"),
                )),
            }
        }
        .await,
    )
}

async fn scrub(State(st): St, Path(table): Path<String>) -> Response {
    done(
        lock::scrub(&st, &table)
            .await
            .map(|()| Json(json!({ "scrubbed": true })).into_response()),
    )
}

// ---- Rows ------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct Page {
    limit: Option<String>,
    offset: Option<String>,
}

async fn view_rows(State(st): St, Path(table): Path<String>, Query(p): Query<Page>) -> Response {
    done(
        async {
            let number = |v: &Option<String>, default: i64, name: &str| {
                v.as_deref().map_or(Ok(default), |s| {
                    s.parse::<i64>()
                        .ok()
                        .filter(|n| *n >= 0)
                        .ok_or_else(|| ApiError::bad("invalid_query", format!("{name} must be a whole number")))
                })
            };
            let limit = number(&p.limit, DEFAULT_VIEW_ROWS, "limit")?.min(MAX_VIEW_ROWS);
            let offset = number(&p.offset, 0, "offset")?.min(crate::query::MAX_OFFSET);
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(&format!(
                "{}; SET LOCAL statement_timeout = '60s'; SET TRANSACTION READ ONLY",
                pg::LOCK_TIMEOUT
            ))
            .await?;
            if !catalog::lock_table(&tx, &table, "ACCESS SHARE").await? {
                return Err(no_table(&table));
            }
            let t = catalog::table(&*tx, &table, None)
                .await?
                .ok_or_else(|| no_table(&table))?;
            let order = if t.pk.is_empty() {
                String::new()
            } else {
                let keys: Vec<String> = t.pk.iter().map(|k| quote_ident(k)).collect();
                format!(" ORDER BY {}", keys.join(", "))
            };
            let total: i64 = tx
                .query_one(&format!("SELECT count(*)::int8 FROM {}", t.sql_name()), &[])
                .await?
                .get(0);
            let rows = tx
                .query(
                    &format!(
                        "SELECT to_json(r)::text FROM (SELECT * FROM {}{order} LIMIT $1 OFFSET $2) AS r",
                        t.sql_name()
                    ),
                    &[&limit, &offset],
                )
                .await?;
            tx.commit().await?;
            let mut size = 0;
            let mut out = Vec::with_capacity(rows.len());
            for r in &rows {
                let text: String = r.get(0);
                size += text.len() + 1;
                if size > MAX_RESPONSE {
                    return Err(ApiError::bad(
                        "response_too_large",
                        "the response would exceed 32 MiB; ask for fewer rows",
                    ));
                }
                out.push(text);
            }
            let body = format!("{{\"rows\":[{}],\"total\":{total}}}", out.join(","));
            Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
        }
        .await,
    )
}

/// Every row of a bulk insert, checked before any SQL carries a value: objects with one set of
/// keys, every key a column, `null` for every locked column.
fn check_rows(t: &Table, rows: &[Map<String, Value>]) -> Result<Vec<String>, ApiError> {
    let keys: Vec<String> = rows[0].keys().cloned().collect();
    for (i, r) in rows.iter().enumerate() {
        if r.len() != keys.len() || !keys.iter().all(|k| r.contains_key(k)) {
            return Err(ApiError::bad(
                "inconsistent_rows",
                format!(
                    "row {i} has different columns from row 0; every row needs the same columns"
                ),
            ));
        }
        for (k, v) in r {
            let c = t.column(k).ok_or_else(|| {
                ApiError::bad(
                    "unknown_column",
                    format!("table {:?} has no column {k:?}", t.name),
                )
            })?;
            if c.lock.is_some() && !v.is_null() {
                return Err(ApiError::forbidden(
                    "locked_column",
                    format!(
                        "row {i}: column {k:?} is locked; an import may write only null to it \
                         (lock the column after importing its values)"
                    ),
                ));
            }
        }
    }
    Ok(keys)
}

async fn insert_rows(State(st): St, Path(table): Path<String>, req: Request) -> Response {
    done(
        async {
            let rows: Vec<Map<String, Value>> = match read_json(req.into_body()).await? {
                Value::Array(a) if !a.is_empty() && a.len() <= MAX_INSERT_ROWS => a
                    .into_iter()
                    .map(|v| match v {
                        Value::Object(o) => Ok(o),
                        _ => Err(ApiError::bad("invalid_body", "every row must be a JSON object")),
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(ApiError::bad(
                        "invalid_body",
                        format!("send an array of 1 to {MAX_INSERT_ROWS} row objects"),
                    ))
                }
            };
            let mut conn = pg::conn(&st.pool).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(&format!(
                "{}; SET LOCAL statement_timeout = '60s'",
                pg::LOCK_TIMEOUT
            ))
            .await?;
            if catalog::access_of(&*tx, &table).await?.is_none() {
                return Err(no_table(&table));
            }
            // Hold the table against a lock starting between the check and the insert.
            tx.batch_execute(&format!(
                "LOCK TABLE public.{} IN ROW EXCLUSIVE MODE",
                quote_ident(&table)
            ))
            .await?;
            let t = catalog::table(&*tx, &table, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&table))?;
            let keys = check_rows(&t, &rows)?;
            let name = t.sql_name();
            let insert = if keys.is_empty() {
                format!("INSERT INTO {name} SELECT FROM jsonb_array_elements($1::jsonb)")
            } else {
                let cols = keys.iter().map(|k| quote_ident(k)).collect::<Vec<_>>().join(", ");
                format!(
                    "INSERT INTO {name} ({cols}) SELECT {cols} FROM jsonb_populate_recordset(NULL::{name}, $1::jsonb)"
                )
            };
            let rows = Value::Array(rows.into_iter().map(Value::Object).collect());
            let n = tx.execute(&insert, &[&rows]).await?;
            tx.commit().await?;
            Ok((StatusCode::CREATED, Json(json!({ "inserted": n }))).into_response())
        }
        .await,
    )
}

// ---- Users and keys --------------------------------------------------------------------------

async fn import_users(State(st): St, req: Request) -> Response {
    done(
        async {
            let Value::Array(items) = read_json(req.into_body()).await? else {
                return Err(ApiError::bad(
                    "invalid_body",
                    "send an array of {id, email, name?, password_hash}",
                ));
            };
            if items.len() > MAX_IMPORT_USERS {
                return Err(ApiError::bad(
                    "invalid_body",
                    format!("send at most {MAX_IMPORT_USERS} users per request"),
                ));
            }
            let mut users = Vec::with_capacity(items.len());
            for (i, v) in items.iter().enumerate() {
                let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
                let name = match v.get("name") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(n)) => Some(n.clone()),
                    Some(_) => None,
                };
                match (s("id"), s("email"), s("password_hash")) {
                    (Some(id), Some(email), Some(password_hash)) => users.push(ImportUser {
                        id,
                        email,
                        name,
                        password_hash,
                    }),
                    _ => {
                        return Err(ApiError::bad(
                            "invalid_body",
                            format!("user {i} needs string fields id, email and password_hash"),
                        ))
                    }
                }
            }
            let gate = st.gate.clone();
            let report = tokio::task::spawn_blocking(move || gate.import_users(users))
                .await
                .map_err(ApiError::internal)?;
            let skipped: Vec<Value> = report
                .skipped
                .iter()
                .map(|(email, reason)| json!({ "email": email, "reason": reason }))
                .collect();
            Ok(Json(json!({ "imported": report.imported, "skipped": skipped })).into_response())
        }
        .await,
    )
}

async fn get_keys(State(st): St) -> Response {
    Json(keys::describe(&st)).into_response()
}

async fn rotate_key(State(st): St) -> Response {
    done(keys::rotate(&st).map(|v| Json(v).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_over_its_failure_limit_is_refused_before_its_token_is_checked() {
        let g = AdminGuard::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        for _ in 0..FAIL_BURST as usize {
            assert!(!g.failed(ip));
        }
        assert!(!g.is_blocked(ip));
        assert!(g.failed(ip));
        assert!(g.is_blocked(ip));
        assert!(!g.is_blocked(other));
    }

    #[test]
    fn confirmation_must_match_exactly() {
        assert!(confirmed(&json!({"confirm": "notes"}), "notes").is_ok());
        for bad in [
            json!({}),
            json!({"confirm": "Notes"}),
            json!({"confirm": 1}),
        ] {
            assert_eq!(
                confirmed(&bad, "notes").unwrap_err().code,
                "confirm_required"
            );
        }
    }
}
