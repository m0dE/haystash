//! Anchor mode: an HTTP server over [`NodeCore`]. Routes are listed in `API.md`.

use crate::core::{NodeCore, NodeError};
use crate::wire::*;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_pieces::{Bytes, Piece, H32};
use std::sync::Arc;

impl IntoResponse for NodeError {
    fn into_response(self) -> Response {
        let code = match &self {
            NodeError::Refused(_) => StatusCode::BAD_REQUEST,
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

type S = State<Arc<NodeCore>>;

async fn put_piece(State(n): S, Json(sp): Json<StorePiece>) -> Result<Json<StoreReply>, NodeError> {
    tokio::task::spawn_blocking(move || n.store_piece(&sp))
        .await
        .map_err(|e| NodeError::Other(e.to_string()))?
        .map(Json)
}

async fn get_piece(
    State(n): S,
    Path((blind, index)): Path<(String, u16)>,
) -> Result<Json<PieceReply>, NodeError> {
    let blind = H32::from_b64(&blind).map_err(|_| NodeError::Refused("bad blind id".into()))?;
    let bytes = n.serve_piece(&blind, index)?;
    Ok(Json(PieceReply {
        piece: Piece {
            blind_id: blind,
            index,
            bytes: Bytes(bytes),
        },
    }))
}

async fn audit(State(n): S, Json(r): Json<AuditRequest>) -> Result<Json<AuditReply>, NodeError> {
    tokio::task::spawn_blocking(move || n.answer_audit(&r.order))
        .await
        .map_err(|e| NodeError::Other(e.to_string()))?
        .map(|answer| Json(AuditReply { answer }))
}

async fn delete(State(n): S, Json(r): Json<DeleteRequest>) -> Result<Json<DeleteReply>, NodeError> {
    n.delete(&r.order)
        .map(|receipt| Json(DeleteReply { receipt }))
}

async fn status(State(n): S) -> Result<Json<NodeStatusReport>, NodeError> {
    if n.is_dark() {
        return Err(NodeError::Dark);
    }
    Ok(Json(n.status()))
}

/// The anchor's routes.
pub fn router(core: Arc<NodeCore>) -> Router {
    Router::new()
        .route(routes::ANCHOR_PIECES, post(put_piece))
        .route("/v1/pieces/:blind/:index", get(get_piece))
        .route(routes::ANCHOR_AUDIT, post(audit))
        .route(routes::ANCHOR_DELETE, post(delete))
        .route(routes::ANCHOR_STATUS, get(status))
        .layer(DefaultBodyLimit::max(16 * 1024 * 1024))
        .with_state(core)
}

/// Serve the anchor on `listener` until the task is dropped or aborted.
pub async fn serve(core: Arc<NodeCore>, listener: tokio::net::TcpListener) -> std::io::Result<()> {
    axum::serve(listener, router(core)).await
}
