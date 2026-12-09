//! Locking a column, purging what a lock left Waiting, and scrubbing a table (§5, §6.3).

use super::{body_or_empty, confirmed, St};
use crate::catalog::LockState;
use crate::error::ApiError;
use crate::lock::{self, Begin};
use crate::manifest::{advance_manifest, schema_guard};
use crate::schema::complete_pending;
use crate::sealer;
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

/// `POST /admin/tables/{t}/columns/{c}/lock` `{dry_run?}`: the dry-run report, or the lock's
/// first step (`{state, manifest_version}`), or `409 lock_blocked` with its blockers.
pub(super) async fn lock_column(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Result<Response, ApiError> {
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
    Ok(Json(json!({ "state": state.as_str(), "manifest_version": version })).into_response())
}

/// `POST /admin/tables/{t}/columns/{c}/purge` `{dry_run: true}` for the plan, or `{"confirm":
/// "<table>.<column>"}`: seal what can be sealed, set the other Waiting cells to `NULL`.
pub(super) async fn purge(
    State(st): St,
    Path((table, column)): Path<(String, String)>,
    req: Request,
) -> Result<Response, ApiError> {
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

pub(super) async fn scrub(State(st): St, Path(table): Path<String>) -> Result<Response, ApiError> {
    lock::scrub(&st, &table).await?;
    Ok(Json(json!({ "scrubbed": true })).into_response())
}
