//! The project as a whole (§3, §6.3): the overview, the manifest and skipping it, and whoami.

use super::tables::count_within;
use super::{body_or_empty, confirmed, St};
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::error::ApiError;
use crate::manifest::{invalid_skip, schema_guard, skip_manifest};
use crate::{pg, AppState};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Instant;
use tokio_postgres::Transaction;
use tower::ServiceExt;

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

/// How many columns are `locked` and `locking`, and how many Waiting cells the `locking` ones
/// hold: `None` once counting them runs past `deadline`.
struct LockCounts {
    locked: u64,
    locking: u64,
    waiting: Option<i64>,
}

async fn lock_counts(
    tx: &Transaction<'_>,
    tables: &[Table],
    deadline: Instant,
) -> Result<LockCounts, ApiError> {
    let mut n = LockCounts {
        locked: 0,
        locking: 0,
        waiting: Some(0),
    };
    for t in tables {
        for c in t.locked_columns() {
            match c.lock {
                Some(LockState::Locked) => n.locked += 1,
                Some(LockState::Locking) => {
                    n.locking += 1;
                    let sql = format!(
                        "SELECT count(*)::int8 FROM {} WHERE left({}, 4) = 'hs0.'",
                        t.sql_name(),
                        quote_ident(&c.name)
                    );
                    // Past the budget the total is unknown: `null`.
                    n.waiting = match (n.waiting, count_within(tx, &sql, deadline).await?) {
                        (Some(w), Some(r)) => Some(w + r.get::<_, i64>(0)),
                        _ => None,
                    };
                }
                None => {}
            }
        }
    }
    Ok(n)
}

pub(super) async fn overview(State(st): St, req: Request) -> Result<Response, ApiError> {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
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
    let deadline = Instant::now() + st.cfg.admin_count_budget;
    let counts = lock_counts(&tx, &tables, deadline).await?;
    let sync_lag = crate::sync::lag(&tx).await?;
    let offline_tables = tables.iter().filter(|t| t.offline_ready()).count();
    tx.commit().await?;
    Ok(Json(json!({
        "offline_tables": offline_tables,
        "sync_lag": sync_lag,
        "project": st.project,
        "postgres": version.split_whitespace().next().unwrap_or(&version),
        "tables": tables.len(),
        "locked_columns": counts.locked,
        "locking_columns": counts.locking,
        "waiting_cells": counts.waiting,
        "users": gate["users"],
        "imported_unclaimed": imports["count"],
        "manifest_version": st.manifest_version(),
    }))
    .into_response())
}

pub(super) async fn manifest(State(st): St) -> Response {
    // `claim` is the signed claim as devices receive it (its `body` is base64url); `manifest`
    // is that body, already verified, for display.
    let m = st.manifest();
    Json(json!({ "version": m.version(), "claim": m.claim, "manifest": m.body })).into_response()
}

/// `POST /admin/manifest/skip` (§3, §6.3): `{"by": n, "confirm": "skip"}` → `{manifest_version}`.
pub(super) async fn skip(State(st): St, req: Request) -> Result<Response, ApiError> {
    let body = body_or_empty(req.into_body()).await?;
    confirmed(&body, "skip")?;
    let by = body
        .get("by")
        .and_then(Value::as_u64)
        .ok_or_else(invalid_skip)?;
    let guard = schema_guard(&st).await?;
    let version = skip_manifest(&st, &guard, by).await?;
    Ok(Json(json!({ "manifest_version": version })).into_response())
}

/// `GET /admin/whoami` (§6.3): the project. Counts nothing, so it is the cheap way to check a
/// token.
pub(super) async fn whoami(State(st): St) -> Response {
    Json(json!({ "project": st.project })).into_response()
}
