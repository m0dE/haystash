//! Anchor mode: an HTTP server over [`NodeCore`]. Routes are listed in `API.md`.
//!
//! The order routes (store, audit, delete) take only requests signed by the coordinator's key,
//! addressed to this node, fresh and not seen before (`auth`). The orders inside are
//! coordinator-signed claims as well; the request signature is what stops a captured order from
//! being sent again (for example a store order replayed after the piece was deleted).

use crate::auth::{parse_header, verify_fresh, ReplayGuard, AUTH_HEADER};
use crate::core::{NodeCore, NodeError};
use crate::wire::*;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_pieces::{Bytes, Piece, H32};
use serde::de::DeserializeOwned;
use std::sync::Arc;

/// Largest request an anchor reads: one piece (at most a few hundred KB in the design) as
/// base64 JSON, with room to spare.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

impl IntoResponse for NodeError {
    fn into_response(self) -> Response {
        let code = match &self {
            NodeError::Refused(_) => StatusCode::BAD_REQUEST,
            NodeError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            NodeError::NotFound => StatusCode::NOT_FOUND,
            NodeError::OverCap => StatusCode::TOO_MANY_REQUESTS,
            NodeError::Dark | NodeError::NoCoordinator => StatusCode::SERVICE_UNAVAILABLE,
            NodeError::Store(_) | NodeError::Other(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            code,
            Json(ErrorBody {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}

#[derive(Clone)]
struct Anchor {
    core: Arc<NodeCore>,
    guard: Arc<ReplayGuard>,
}

type S = State<Anchor>;

/// Check that a request comes from the coordinator, for this node, fresh and new; then parse it.
fn order_request<T: DeserializeOwned>(
    a: &Anchor,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Result<T, NodeError> {
    if a.core.is_dark() {
        return Err(NodeError::Dark);
    }
    let coord = a.core.coordinator_key().ok_or(NodeError::NoCoordinator)?;
    let v = headers
        .get(AUTH_HEADER)
        .ok_or_else(|| NodeError::Unauthorized("missing x-haystash-auth".into()))?
        .to_str()
        .map_err(|_| NodeError::Unauthorized("bad auth header".into()))?;
    let claim = parse_header(v).map_err(NodeError::Unauthorized)?;
    verify_fresh(
        &claim,
        &coord,
        a.core.id(),
        "POST",
        path,
        body,
        a.core.now_ms(),
        &a.guard,
    )
    .map_err(NodeError::Unauthorized)?;
    serde_json::from_slice(body).map_err(|e| NodeError::Refused(format!("bad body: {e}")))
}

async fn put_piece(
    State(a): S,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<StoreReply>, NodeError> {
    let sp: StorePiece = order_request(&a, &headers, routes::ANCHOR_PIECES, &body)?;
    let n = a.core.clone();
    tokio::task::spawn_blocking(move || n.store_piece(&sp))
        .await
        .map_err(|e| NodeError::Other(e.to_string()))?
        .map(Json)
}

async fn get_piece(
    State(a): S,
    Path((blind, index)): Path<(String, u16)>,
) -> Result<Json<PieceReply>, NodeError> {
    let blind = H32::from_b64(&blind).map_err(|_| NodeError::Refused("bad blind id".into()))?;
    let bytes = a.core.serve_piece(&blind, index)?;
    Ok(Json(PieceReply {
        piece: Piece {
            blind_id: blind,
            index,
            bytes: Bytes(bytes),
        },
    }))
}

async fn audit(
    State(a): S,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<AuditReply>, NodeError> {
    let r: AuditRequest = order_request(&a, &headers, routes::ANCHOR_AUDIT, &body)?;
    let n = a.core.clone();
    tokio::task::spawn_blocking(move || n.answer_audit(&r.order))
        .await
        .map_err(|e| NodeError::Other(e.to_string()))?
        .map(|answer| Json(AuditReply { answer }))
}

async fn delete(
    State(a): S,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<DeleteReply>, NodeError> {
    let r: DeleteRequest = order_request(&a, &headers, routes::ANCHOR_DELETE, &body)?;
    a.core
        .delete(&r.order)
        .map(|receipt| Json(DeleteReply { receipt }))
}

async fn status(State(a): S) -> Result<Json<NodeStatusReport>, NodeError> {
    if a.core.is_dark() {
        return Err(NodeError::Dark);
    }
    Ok(Json(a.core.status()))
}

/// The anchor's routes.
pub fn router(core: Arc<NodeCore>) -> Router {
    Router::new()
        .route(routes::ANCHOR_PIECES, post(put_piece))
        .route("/v1/pieces/:blind/:index", get(get_piece))
        .route(routes::ANCHOR_AUDIT, post(audit))
        .route(routes::ANCHOR_DELETE, post(delete))
        .route(routes::ANCHOR_STATUS, get(status))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(Anchor {
            core,
            guard: Arc::new(ReplayGuard::default()),
        })
}

/// Serve the anchor on `listener` until the task is dropped or aborted.
pub async fn serve(core: Arc<NodeCore>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    axum::serve(listener, router(core)).await
}
