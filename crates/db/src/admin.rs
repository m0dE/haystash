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
use crate::manifest::{advance_manifest, schema_guard, skip_manifest};
use crate::schema::{
    check_new_name, complete_pending, create_table_locked, put_lock_constraint, rebuild_policies,
    rebuild_policies_without, repair_locked, require_lock_constraints, set_access_locked,
    ColumnSpec, Repair,
};
use crate::{keys, pg, sealer, AppState};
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
use tokio_postgres::error::SqlState;
use tokio_postgres::Transaction;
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
/// How long an address that used up its failures gets `429` for every wrong token.
const BLOCK: Duration = Duration::from_secs(2);
const BLOCKED_CAP: usize = 50_000;

/// Limits guessing of the admin token: only failures are counted, per client address, with the
/// shared limiter. An address over its limit gets `429` for wrong tokens, but the right token is
/// always accepted, so guessing from an address cannot lock its owner out.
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
    if st.gate.require_admin(req.headers()).is_ok() {
        return next.run(req).await;
    }
    let ip = ratelimit::client_key(ratelimit::request_ip(&req, st.cfg.trust_proxy));
    if st.admin_guard.is_blocked(ip) || st.admin_guard.failed(ip) {
        return rate_limited();
    }
    ApiError::unauthorized("the admin token is missing or wrong").into_response()
}

/// The `/admin` routes, behind the admin token.
pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/overview", get(overview))
        .route("/tables", get(list_tables).post(create_table))
        .route(
            "/tables/:t",
            get(get_table).delete(delete_table).patch(patch_table),
        )
        .route("/tables/:t/columns", post(add_column))
        .route("/tables/:t/columns/:c", axum::routing::delete(drop_column))
        .route("/tables/:t/access", put(set_access))
        .route("/tables/:t/policies/repair", post(repair_policies))
        .route("/tables/:t/columns/:c/lock", post(lock_column))
        .route("/tables/:t/columns/:c/purge", post(purge))
        .route("/tables/:t/scrub", post(scrub))
        .route("/tables/:t/rows", get(view_rows).post(insert_rows))
        .route("/import/users", post(import_users))
        .route("/keys", get(get_keys))
        .route("/keys/rotate", post(rotate_key))
        .route("/manifest", get(manifest))
        .route("/manifest/skip", post(skip))
        .route("/whoami", get(whoami))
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

/// Run counting query `sql` in `tx` with what is left before `deadline` as its statement timeout.
/// `None` when the time runs out (the transaction carries on, through a savepoint).
async fn count_within(
    tx: &Transaction<'_>,
    sql: &str,
    deadline: Instant,
) -> Result<Option<tokio_postgres::Row>, ApiError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Ok(None);
    }
    tx.batch_execute(&format!(
        "SAVEPOINT hs_count; SET LOCAL statement_timeout = {}",
        left.as_millis().max(1)
    ))
    .await?;
    match tx.query_one(sql, &[]).await {
        Ok(row) => {
            tx.batch_execute("RELEASE SAVEPOINT hs_count; SET LOCAL statement_timeout = DEFAULT")
                .await?;
            Ok(Some(row))
        }
        Err(e) if e.code() == Some(&SqlState::QUERY_CANCELED) => {
            tx.batch_execute("ROLLBACK TO SAVEPOINT hs_count; RELEASE SAVEPOINT hs_count")
                .await?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// `Table = {name, access, pk, row_count, columns, policies_intact}` (§6.3), counting rows and
/// each locked column's cells by form, in `tx`. The counts share a time budget ending at
/// `deadline`; past it they are `null` (`row_count: number | null`, and the same for the cell
/// counts).
async fn table_json(
    tx: &Transaction<'_>,
    t: &Table,
    m: Option<&ManifestBody>,
    deadline: Instant,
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
        select.push(format!(
            "count(*) FILTER (WHERE left({q}, 6) = 'hs1.o.')::int8"
        ));
    }
    let row = count_within(
        tx,
        &format!("SELECT {} FROM {}", select.join(", "), t.sql_name()),
        deadline,
    )
    .await?;
    if row.is_none() {
        tracing::warn!(
            "counting the rows of table {:?} took too long; the admin API shows its counts as null",
            t.name
        );
    }
    let n = |k: usize| row.as_ref().map(|r| r.get::<_, i64>(k));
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
                let v = json!({
                    "state": state.as_str(),
                    "since": since(&c.name),
                    "waiting_rows": n(i),
                    "sealed_rows": n(i + 1),
                    "device_rows": n(i + 2),
                    "offline_rows": n(i + 3),
                    "constraint_ok": c.constraint_ok(),
                });
                i += 4;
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
        "row_count": n(0),
        "columns": columns,
        "policies_intact": policies_intact(t),
        "offline": t.offline_ready(),
        "offline_building": t.offline && !t.offline_ready(),
    }))
}

/// Whether users and anonymous callers are served the table as its mode says: a table the
/// server manages has row-level security on and its restrictive policies unaltered (§4.3), and
/// every locked column has its lock constraint (§4.4; `t` read with the manifest applied), and
/// the primary key is not a locked column (§2.5).
pub(crate) fn policies_intact(t: &Table) -> bool {
    (!t.managed() || (t.rls && t.restrictive_in_place()))
        && t.broken_constraints().next().is_none()
        && !t.key_is_locked()
}

/// One table as JSON, in a fresh transaction waiting at most 5 s for its lock.
async fn read_table(st: &AppState, name: &str) -> Result<Value, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, name, "ACCESS SHARE").await? {
        return Err(no_table(name));
    }
    let m = st.manifest_body();
    let t = catalog::table(&*tx, name, m.as_ref())
        .await?
        .ok_or_else(|| no_table(name))?;
    let v = table_json(
        &tx,
        &t,
        m.as_ref(),
        Instant::now() + st.cfg.admin_count_budget,
    )
    .await?;
    tx.commit().await?;
    Ok(v)
}

async fn list_tables(State(st): St) -> Response {
    done(
        async {
            let mut conn = pg::admin_conn(&st).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            catalog::lock_all_shared(&tx).await?;
            let m = st.manifest_body();
            let mut out = Vec::new();
            let deadline = Instant::now() + st.cfg.admin_count_budget;
            for t in catalog::tables(&*tx, m.as_ref()).await? {
                out.push(table_json(&tx, &t, m.as_ref(), deadline).await?);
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
            let mut conn = pg::admin_conn(&st).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            let version: String = tx
                .query_one("SELECT current_setting('server_version')", &[])
                .await?
                .get(0);
            catalog::lock_all_shared(&tx).await?;
            let m = st.manifest_body();
            let tables = catalog::tables(&*tx, m.as_ref()).await?;
            let (mut locked, mut locking, mut waiting) = (0, 0, Some(0i64));
            let deadline = Instant::now() + st.cfg.admin_count_budget;
            for t in &tables {
                for c in t.locked_columns() {
                    match c.lock {
                        Some(LockState::Locked) => locked += 1,
                        Some(LockState::Locking) => {
                            locking += 1;
                            let q = quote_ident(&c.name);
                            let sql = format!(
                                "SELECT count(*)::int8 FROM {} WHERE left({q}, 4) = 'hs0.'",
                                t.sql_name()
                            );
                            // Past the budget the total is unknown: `null`.
                            waiting = match (waiting, count_within(&tx, &sql, deadline).await?) {
                                (Some(w), Some(r)) => Some(w + r.get::<_, i64>(0)),
                                _ => None,
                            };
                        }
                        None => {}
                    }
                }
            }
            let sync_lag = crate::sync::lag(&tx).await?;
            let offline_tables = tables.iter().filter(|t| t.offline_ready()).count();
            tx.commit().await?;
            Ok(Json(json!({
                "offline_tables": offline_tables,
                "sync_lag": sync_lag,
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

/// `POST /admin/manifest/skip` (§3, §6.3): `{"by": n, "confirm": "skip"}` → `{manifest_version}`.
async fn skip(State(st): St, req: Request) -> Response {
    done(
        async {
            let body = body_or_empty(req.into_body()).await?;
            confirmed(&body, "skip")?;
            let by = body.get("by").and_then(Value::as_u64).ok_or_else(|| {
                ApiError::bad(
                    "invalid_skip",
                    "by must be a whole number from 1 to 1000000",
                )
            })?;
            let guard = schema_guard(&st).await?;
            let version = skip_manifest(&st, &guard, by).await?;
            Ok(Json(json!({ "manifest_version": version })).into_response())
        }
        .await,
    )
}

/// `GET /admin/whoami` (§6.3): the project. Counts nothing, so it is the cheap way to check a
/// token.
async fn whoami(State(st): St) -> Response {
    Json(json!({ "project": st.project })).into_response()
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
            let mut conn = pg::admin_conn(&st).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &name, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&name));
            }
            let t = catalog::table(&*tx, &name, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&name))?;
            require_lock_constraints(&t)?;
            let retired = lock::retired_by_drop(&st, &t);
            tx.batch_execute(&format!("DROP TABLE {}", t.sql_name()))
                .await?;
            tx.execute("DELETE FROM haystash.tables WHERE name = $1", &[&name])
                .await?;
            crate::sync::forget(&tx, &name).await?;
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
            let mut conn = pg::admin_conn(&st).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &table, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&table));
            }
            let t = catalog::table(&*tx, &table, st.manifest_body().as_ref())
                .await?
                .ok_or_else(|| no_table(&table))?;
            require_lock_constraints(&t)?;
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
            // Existing rows gain the column without a write: devices sync again (§6.4.1).
            crate::sync::bump(&tx, &table).await?;
            if spec.locked {
                // Managed from now on (as `private`, the mode it already has), so reconcile
                // completes the lock if the manifest cannot follow at once (L4).
                tx.execute(
                    "INSERT INTO haystash.tables(name, access) VALUES ($1, 'private')
                     ON CONFLICT (name) DO NOTHING",
                    &[&table],
                )
                .await?;
                put_lock_constraint(&tx, &table, &spec.name, &spec.ty, LockState::Locked).await?;
                rebuild_policies(&tx, &st.roles, st.manifest_body().as_ref(), &table).await?;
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
            let mut conn = pg::admin_conn(&st).await?;
            let tx = conn.transaction().await?;
            tx.batch_execute(pg::LOCK_TIMEOUT).await?;
            if !catalog::lock_table(&tx, &table, "ACCESS EXCLUSIVE").await? {
                return Err(no_table(&table));
            }
            let manifest = st.manifest_body();
            let t = catalog::table(&*tx, &table, manifest.as_ref())
                .await?
                .ok_or_else(|| no_table(&table))?;
            let c = t
                .column(&column)
                .ok_or_else(|| no_column(&table, &column))?;
            require_lock_constraints(&t)?;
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
            if c.lock.is_some() {
                // The server's policies name every locked column; take this one out of them
                // first, or Postgres refuses the drop.
                if c.constraint.is_some() {
                    tx.batch_execute(&format!(
                        "ALTER TABLE {} DROP CONSTRAINT {}",
                        t.sql_name(),
                        quote_ident(&format!("hs_lock_{column}"))
                    ))
                    .await?;
                }
                if t.registered {
                    rebuild_policies_without(
                        &tx,
                        &st.roles,
                        manifest.as_ref(),
                        &table,
                        Some(&column),
                    )
                    .await?;
                }
            }
            tx.batch_execute(&format!("ALTER TABLE {} DROP COLUMN {q}", t.sql_name()))
                .await?;
            crate::sync::bump(&tx, &table).await?;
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

/// `PATCH /admin/tables/{t}` `{"offline": bool}` (§6.4.1): the `Table`, or `409
/// offline_cells_remain` with `{count}` while Offline cells remain.
async fn patch_table(State(st): St, Path(table): Path<String>, req: Request) -> Response {
    done(
        async {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Body {
                offline: bool,
            }
            let b: Body = parse(
                read_json(req.into_body()).await?,
                "{\"offline\": true | false}",
            )?;
            let guard = schema_guard(&st).await?;
            let r = crate::sync::set_offline_locked(&st, &guard, &table, b.offline).await?;
            drop(guard);
            if let crate::sync::Offline::CellsRemain { count, columns, pk } = r {
                let sql_name = format!("public.{}", quote_ident(&table));
                let clear = columns
                    .iter()
                    .map(|c| {
                        let q = quote_ident(c);
                        format!("UPDATE {sql_name} SET {q} = NULL WHERE left({q}, 6) = 'hs1.o.';")
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let nulls = columns
                    .iter()
                    .map(|c| format!("{c:?}: null"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Ok((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "offline_cells_remain",
                        "message": format!(
                            "{} an Offline cell (in {}), written by a device while its keys \
                             were closed; offline stays on until none is left. Each settles when \
                             a device of the row's owner next unlocks and syncs. To give those \
                             values up instead, write null to them: with the service key, PATCH \
                             /v1/rows/{table}?{pk}=eq.<key> with {{{nulls}}} for each such row, \
                             or in SQL: {clear}",
                            rows_have(count),
                            columns
                                .iter()
                                .map(|c| format!("column {c:?}"))
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                        "count": count,
                        "columns": columns,
                    })),
                )
                    .into_response());
            }
            Ok(Json(read_table(&st, &table).await?).into_response())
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

/// `POST /admin/tables/{t}/policies/repair` (§4.4, §6.3): lock constraints put back, access rules
/// installed again; the `Table`. `409 not_cells` (nothing changed) while a locked column holds
/// values that are neither a cell nor null.
async fn repair_policies(State(st): St, Path(table): Path<String>) -> Response {
    done(
        async {
            let guard = schema_guard(&st).await?;
            if let Repair::NotCells(columns) = repair_locked(&st, &guard, &table).await? {
                let count: u64 = columns.iter().map(|(_, n)| n).sum();
                let named: Vec<String> = columns
                    .iter()
                    .map(|(c, n)| format!("{} in {table}.{c}", values(*n)))
                    .collect();
                return Ok((
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "not_cells",
                        "message": format!(
                            "{} neither a cell nor null, so the lock constraint cannot be put back; \
                             set them to null (or restore them from a backup) and repair again",
                            named.join(", ")
                        ),
                        "count": count,
                        "columns": columns
                            .iter()
                            .map(|(c, n)| json!({ "name": c, "count": n }))
                            .collect::<Vec<_>>(),
                    })),
                )
                    .into_response());
            }
            drop(guard);
            Ok(Json(read_table(&st, &table).await?).into_response())
        }
        .await,
    )
}

/// "1 row has", "2 rows have".
fn rows_have(n: u64) -> String {
    if n == 1 {
        "1 row has".into()
    } else {
        format!("{n} rows have")
    }
}

/// "1 value is", "2 values are".
fn values(n: u64) -> String {
    if n == 1 {
        "1 value is".into()
    } else {
        format!("{n} values are")
    }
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
            if body.get("dry_run") == Some(&Value::Bool(true)) {
                let plan = sealer::purge_plan(&st, &table, &column).await?;
                return Ok(Json(plan).into_response());
            }
            confirmed(&body, &format!("{table}.{column}"))?;
            let p = sealer::purge(&st, &table, &column).await?;
            tracing::warn!(
                "{table}.{column}: purge sealed {} values and set {} Waiting cells to NULL",
                p.sealed,
                p.purged
            );
            Ok(Json(json!({
                "sealed": p.sealed,
                "purged": p.purged,
                "state": "locked",
                "manifest_version": p.version,
            }))
            .into_response())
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
            let mut conn = pg::admin_conn(&st).await?;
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
                        "SELECT to_json({r})::text FROM (SELECT {} FROM {} AS t{order} LIMIT $1 OFFSET $2) AS {r}",
                        t.star("t"),
                        t.sql_name(),
                        r = t.row_alias()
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

/// Query options of a bulk insert (§6.3).
#[derive(Deserialize)]
struct InsertOptions {
    /// `skip`: rows whose primary key already exists are left as they are.
    on_conflict: Option<String>,
    /// For a table with an `owner` column, rows whose owner is not a user or imported user in the
    /// Key Gate: refused by default, `skip` leaves them out, `allow` inserts them anyway.
    unknown_owners: Option<String>,
}

/// What a bulk insert does with rows whose owner the Key Gate does not know (§6.3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnknownOwners {
    Refuse,
    Skip,
    Allow,
}

impl UnknownOwners {
    fn parse(value: Option<&str>) -> Result<UnknownOwners, ApiError> {
        match value {
            None => Ok(UnknownOwners::Refuse),
            Some("skip") => Ok(UnknownOwners::Skip),
            Some("allow") => Ok(UnknownOwners::Allow),
            Some(_) => Err(ApiError::bad(
                "invalid_query",
                "unknown_owners may only be \"skip\" or \"allow\"",
            )),
        }
    }
}

/// Owner values a refused bulk insert names as examples.
const UNKNOWN_OWNER_EXAMPLES: usize = 5;

fn skip_option(value: Option<&str>, name: &str) -> Result<bool, ApiError> {
    match value {
        None => Ok(false),
        Some("skip") => Ok(true),
        Some(_) => Err(ApiError::bad(
            "invalid_query",
            format!("{name} may only be \"skip\""),
        )),
    }
}

/// Whether the Key Gate knows `owner` as a user or imported user that still exists.
async fn known_owner(gate: &haystash_gate::Gate, owner: &str) -> bool {
    use haystash_gate::AccountState as S;
    matches!(
        gate.account_state(owner).await,
        S::Active | S::Suspended | S::Pending | S::Imported
    )
}

async fn insert_rows(
    State(st): St,
    Path(table): Path<String>,
    Query(opts): Query<InsertOptions>,
    req: Request,
) -> Response {
    done(
        async {
            let skip_existing = skip_option(opts.on_conflict.as_deref(), "on_conflict")?;
            let unknown_owners = UnknownOwners::parse(opts.unknown_owners.as_deref())?;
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
            let mut conn = pg::admin_conn(&st).await?;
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
            // Every row is checked, the ones an option leaves out included.
            let keys = check_rows(&t, &rows)?;
            let mut rows = rows;
            let mut unknown_owner = 0;
            if t.column("owner").is_none() && opts.unknown_owners.is_some() {
                return Err(ApiError::bad(
                    "no_owner_column",
                    format!("table {table:?} has no owner column; drop unknown_owners"),
                ));
            }
            if t.column("owner").is_some() {
                // Each distinct owner once, in the Key Gate.
                let owners: Vec<String> = rows
                    .iter()
                    .filter_map(|r| r.get("owner").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect::<std::collections::HashSet<_>>()
                    .into_iter()
                    .collect();
                let mut known = std::collections::HashSet::new();
                for o in owners {
                    if known_owner(&st.gate, &o).await {
                        known.insert(o);
                    }
                }
                // A row without an owner, or with one that is not text, has no known owner.
                let is_known = |r: &Map<String, Value>| {
                    r.get("owner")
                        .and_then(Value::as_str)
                        .is_some_and(|o| known.contains(o))
                };
                let unknown: Vec<Value> = rows
                    .iter()
                    .filter(|r| !is_known(r))
                    .map(|r| r.get("owner").cloned().unwrap_or(Value::Null))
                    .collect();
                unknown_owner = unknown.len();
                match unknown_owners {
                    UnknownOwners::Refuse if unknown_owner > 0 => {
                        let mut examples: Vec<Value> = Vec::new();
                        for o in unknown {
                            if examples.len() == UNKNOWN_OWNER_EXAMPLES {
                                break;
                            }
                            if !examples.contains(&o) {
                                examples.push(o);
                            }
                        }
                        return Ok((
                            StatusCode::BAD_REQUEST,
                            Json(json!({
                                "error": "unknown_owner",
                                "message": format!(
                                    "{} an owner that is not a user or imported user in the Key \
                                     Gate, and would block every lock on this table; nothing was \
                                     inserted. Import those users first, or send \
                                     unknown_owners=skip to leave such rows out (or \
                                     unknown_owners=allow to insert them anyway)",
                                    rows_have(unknown_owner as u64)
                                ),
                                "count": unknown_owner,
                                "examples": examples,
                            })),
                        )
                            .into_response());
                    }
                    UnknownOwners::Skip => rows.retain(is_known),
                    UnknownOwners::Refuse | UnknownOwners::Allow => {}
                }
            }
            let conflict = if skip_existing {
                if t.pk.is_empty() {
                    return Err(ApiError::bad(
                        "no_primary_key",
                        format!("table {table:?} has no primary key; drop on_conflict=skip"),
                    ));
                }
                let pk = t.pk.iter().map(|k| quote_ident(k)).collect::<Vec<_>>().join(", ");
                format!(" ON CONFLICT ({pk}) DO NOTHING")
            } else {
                String::new()
            };
            let name = t.sql_name();
            let insert = if keys.is_empty() {
                format!("INSERT INTO {name} SELECT FROM jsonb_array_elements($1::jsonb){conflict}")
            } else {
                let cols = keys.iter().map(|k| quote_ident(k)).collect::<Vec<_>>().join(", ");
                format!(
                    "INSERT INTO {name} ({cols}) SELECT {cols} FROM jsonb_populate_recordset(NULL::{name}, $1::jsonb){conflict}"
                )
            };
            let offered = rows.len() as u64;
            let inserted = if rows.is_empty() {
                0
            } else {
                let rows = Value::Array(rows.into_iter().map(Value::Object).collect());
                tx.execute(&insert, &[&rows]).await?
            };
            tx.commit().await?;
            Ok((
                StatusCode::CREATED,
                Json(json!({
                    "inserted": inserted,
                    "existing": offered - inserted,
                    "unknown_owner": unknown_owner,
                })),
            )
                .into_response())
        }
        .await,
    )
}

// ---- Users and keys --------------------------------------------------------------------------

async fn import_users(State(st): St, req: Request) -> Response {
    done(
        async {
            let Value::Array(items) = read_json(req.into_body()).await? else {
                return Err(ApiError::bad("invalid_body", IMPORT_ROWS));
            };
            if items.len() > MAX_IMPORT_USERS {
                return Err(ApiError::bad(
                    "invalid_body",
                    format!("send at most {MAX_IMPORT_USERS} users per request"),
                ));
            }
            let users = items
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    import_row(v)
                        .map_err(|why| ApiError::bad("invalid_body", format!("user {i} {why}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let shown: Vec<(String, String)> = users
                .iter()
                .map(|u| (shown_in_report(u), u.id.clone()))
                .collect();
            let report = st.gate.import_users(users).await;
            let ids = skipped_ids(&shown, &report.skipped);
            let skipped: Vec<Value> = report
                .skipped
                .iter()
                .zip(ids)
                .map(|((email, reason), id)| json!({ "id": id, "email": email, "reason": reason }))
                .collect();
            Ok(Json(json!({ "imported": report.imported, "skipped": skipped })).into_response())
        }
        .await,
    )
}

/// What `POST /admin/import/users` takes (§7, §7 item 17).
const IMPORT_ROWS: &str =
    "send an array of {id, email, name?, password_hash} or {id, email?, name?, external: true}";

/// One row of `POST /admin/import/users`: `{id, email, name?, password_hash}`, or `{id, email?,
/// name?, "external": true}` for a user the app signs in itself (§7 item 17). Why not, if not.
fn import_row(v: &Value) -> Result<ImportUser, &'static str> {
    let text = |k: &str| match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    };
    let (Ok(Some(id)), Ok(email), Ok(password_hash)) =
        (text("id"), text("email"), text("password_hash"))
    else {
        return Err("needs a string id; email and password_hash must be strings when given");
    };
    let external = match v.get("external") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("has an external that is not true or false"),
    };
    match (external, &password_hash, &email) {
        (true, Some(_), _) => {
            return Err("has both a password_hash and external: true; send one or the other")
        }
        (false, None, _) => {
            return Err(
                "needs a password_hash, or \"external\": true for a user your app signs in itself",
            )
        }
        (false, Some(_), None) => return Err("needs an email with its password_hash"),
        _ => {}
    }
    Ok(ImportUser {
        id,
        email,
        // A name that is not a string is left out, as before.
        name: v.get("name").and_then(Value::as_str).map(str::to_string),
        password_hash,
        external,
    })
}

/// How the Key Gate names a row in its report: the email as stored, or the id of a row without
/// one.
fn shown_in_report(u: &ImportUser) -> String {
    match &u.email {
        Some(e) => e.trim().to_lowercase(),
        None => u.id.clone(),
    }
}

/// The id of each skipped row. The Key Gate reports skips in row order, by [`shown_in_report`];
/// each is matched to the next row after the last match that it names (any earlier unmatched
/// one otherwise), so a repeated email still finds its own row.
fn skipped_ids(rows: &[(String, String)], skipped: &[(String, String)]) -> Vec<Option<String>> {
    let mut used = vec![false; rows.len()];
    let mut next = 0;
    skipped
        .iter()
        .map(|(shown, _)| {
            let fits = |i: &usize| !used[*i] && rows[*i].0 == *shown;
            let i = (next..rows.len())
                .find(fits)
                .or_else(|| (0..next).find(fits))?;
            used[i] = true;
            next = i + 1;
            Some(rows[i].1.clone())
        })
        .collect()
}

async fn get_keys(State(st): St) -> Response {
    Json(keys::describe(&st)).into_response()
}

async fn rotate_key(State(st): St) -> Response {
    done(keys::rotate(&st).await.map(|v| Json(v).into_response()))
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
