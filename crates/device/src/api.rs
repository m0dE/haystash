//! The local HTTP API for the app (routes in `API.md`). It binds to a loopback address only
//! (anything else is refused) and every request must carry the token written to `api.token` in
//! the data directory: `Authorization: Bearer <token>`. JSON in and out.

use crate::error::{DeviceError, Result};
use crate::node::{DeviceNode, JoinRequest};
use crate::vault;
use axum::extract::{Path as AxPath, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};
use haystash_space::inbox::Quota;
use haystash_space::{DeviceId, SenderId};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const TOKEN_FILE: &str = "api.token";

#[derive(Clone)]
struct Api {
    node: DeviceNode,
    token: Arc<String>,
}

/// An error as `{error, code}` with a status.
struct ApiError(StatusCode, String, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error": self.1, "code": self.2}))).into_response()
    }
}

impl From<DeviceError> for ApiError {
    fn from(e: DeviceError) -> Self {
        let (s, c) = match &e {
            DeviceError::NotFound(_) => (StatusCode::NOT_FOUND, "not-found"),
            DeviceError::WrongCode => (StatusCode::FORBIDDEN, "wrong-code"),
            DeviceError::Invalid(_) | DeviceError::Json(_) => (StatusCode::BAD_REQUEST, "invalid"),
            DeviceError::Offline => (StatusCode::SERVICE_UNAVAILABLE, "offline"),
            DeviceError::Frozen => (StatusCode::FORBIDDEN, "frozen"),
            DeviceError::Relay(_) => (StatusCode::BAD_GATEWAY, "relay"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        ApiError(s, e.to_string(), c)
    }
}

type ApiResult = std::result::Result<Json<Value>, ApiError>;

/// Read the token from the data directory, creating a random one if there is none.
pub fn token(dir: &Path) -> Result<String> {
    let p = dir.join(TOKEN_FILE);
    if let Ok(t) = std::fs::read_to_string(&p) {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    let t = b64(&crypto::random::<32>());
    vault::write_private(&p, t.as_bytes())?;
    Ok(t)
}

async fn auth(State(api): State<Api>, headers: HeaderMap, req: Request, next: Next) -> Response {
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !crypto::ct_eq(got.as_bytes(), api.token.as_bytes()) {
        return ApiError(
            StatusCode::UNAUTHORIZED,
            "missing or wrong token".into(),
            "unauthorised",
        )
        .into_response();
    }
    next.run(req).await
}

/// The router (with the token check), for embedding.
pub fn router(node: DeviceNode, token: String) -> Router {
    let api = Api {
        node,
        token: Arc::new(token),
    };
    Router::new()
        .route("/v1/status", get(status))
        .route("/v1/collections", get(collections))
        .route("/v1/records/:col", get(list))
        .route(
            "/v1/records/:col/:id",
            get(get_record)
                .put(put_record)
                .patch(patch_record)
                .delete(delete_record),
        )
        .route("/v1/events", get(events))
        .route("/v1/sync", post(sync_now))
        .route("/v1/members", get(members))
        .route("/v1/members/invite", post(invite))
        .route("/v1/members/approve", post(approve))
        .route("/v1/members/:id/retire", post(retire))
        .route("/v1/members/:id/revoke", post(revoke))
        .route("/v1/senders", get(senders).post(add_sender))
        .route("/v1/senders/:id", axum::routing::delete(remove_sender))
        .route("/v1/recovery-kit", post(recovery_kit))
        .route("/v1/export", get(export))
        .route("/v1/segments/close", post(close_segment))
        .route("/v1/snapshot", post(snapshot))
        .layer(middleware::from_fn_with_state(api.clone(), auth))
        // Outermost, so a browser's preflight is answered before the token check. The token is
        // what protects the API; the platform's front-end gets it from its desktop shell.
        .layer(tower_http::cors::CorsLayer::permissive())
        .with_state(api)
}

/// Serve the API on `addr`, which must be a loopback address (127.0.0.1 or ::1): anything else
/// is refused before binding. Returns the bound address and the server task.
pub async fn serve(
    node: DeviceNode,
    addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    if !addr.ip().is_loopback() {
        return Err(DeviceError::Invalid(format!(
            "the local API binds to a loopback address only, not {}",
            addr.ip()
        )));
    }
    let token = token(node.dir())?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let bound = listener.local_addr()?;
    let app = router(node, token);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((bound, task))
}

async fn status(State(a): State<Api>) -> ApiResult {
    Ok(Json(
        serde_json::to_value(a.node.status()).map_err(DeviceError::from)?,
    ))
}

async fn collections(State(a): State<Api>) -> ApiResult {
    Ok(Json(json!(a.node.collections())))
}

async fn list(
    State(a): State<Api>,
    AxPath(col): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult {
    // `?field=x&value=<json or text>`: only records whose field equals the value.
    let filter = match (q.get("field"), q.get("value")) {
        (Some(f), Some(v)) => Some((
            f.clone(),
            serde_json::from_str::<Value>(v).unwrap_or_else(|_| Value::String(v.clone())),
        )),
        _ => None,
    };
    let recs = a
        .node
        .list(&col, filter.as_ref().map(|(f, v)| (f.as_str(), v)));
    let out: Vec<Value> = recs
        .into_iter()
        .map(|(id, f)| json!({"id": id, "fields": f}))
        .collect();
    Ok(Json(json!({ "records": out })))
}

async fn get_record(
    State(a): State<Api>,
    AxPath((col, id)): AxPath<(String, String)>,
) -> ApiResult {
    match a.node.get(&col, &id) {
        Some(f) => Ok(Json(json!({"id": id, "fields": f}))),
        None => Err(DeviceError::NotFound(format!("{col}/{id}")).into()),
    }
}

async fn put_record(
    State(a): State<Api>,
    AxPath((col, id)): AxPath<(String, String)>,
    Json(fields): Json<Map<String, Value>>,
) -> ApiResult {
    let c = a.node.put(&col, &id, fields)?;
    Ok(Json(json!({"change": c.to_b64()})))
}

async fn patch_record(
    State(a): State<Api>,
    AxPath((col, id)): AxPath<(String, String)>,
    Json(fields): Json<Map<String, Value>>,
) -> ApiResult {
    let c = a.node.patch(&col, &id, fields)?;
    Ok(Json(json!({"change": c.to_b64()})))
}

async fn delete_record(
    State(a): State<Api>,
    AxPath((col, id)): AxPath<(String, String)>,
) -> ApiResult {
    let c = a.node.delete(&col, &id)?;
    Ok(Json(json!({"change": c.to_b64()})))
}

#[derive(Deserialize)]
struct EventsQ {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    timeout_ms: u64,
}

async fn events(State(a): State<Api>, Query(q): Query<EventsQ>) -> ApiResult {
    let t = Duration::from_millis(q.timeout_ms.min(30_000));
    let got = a.node.events().wait_after(q.after, 500, t).await;
    let last = got.last().map(|(n, _)| *n).unwrap_or(q.after);
    let evs: Vec<Value> = got
        .into_iter()
        .map(|(n, e)| json!({"n": n, "event": e}))
        .collect();
    Ok(Json(json!({"events": evs, "next": last})))
}

async fn sync_now(State(a): State<Api>) -> ApiResult {
    let r = a.node.sync().await?;
    Ok(Json(json!({
        "relays_ok": r.relays_ok, "relays_failed": r.relays_failed,
        "new_changes": r.new_changes, "new_deliveries": r.new_deliveries, "pushed": r.pushed
    })))
}

async fn members(State(a): State<Api>) -> ApiResult {
    Ok(Json(
        serde_json::to_value(a.node.members()).map_err(DeviceError::from)?,
    ))
}

/// What a new device needs to start joining: the space and its relays and gate.
async fn invite(State(a): State<Api>) -> ApiResult {
    let cfg = a.node.config();
    Ok(Json(json!({
        "space": a.node.space().to_string(),
        "relays": cfg.relays,
        "gate": cfg.gate,
        "escrow": cfg.escrow,
    })))
}

#[derive(Deserialize)]
struct ApproveIn {
    /// The joining device's request (`JoinRequest` as text or as JSON).
    request: Value,
    /// The code the joining device shows, typed by the user.
    code: String,
}

async fn approve(State(a): State<Api>, Json(i): Json<ApproveIn>) -> ApiResult {
    let req: JoinRequest = match &i.request {
        Value::String(s) => JoinRequest::from_text(s)?,
        v => serde_json::from_value(v.clone()).map_err(DeviceError::from)?,
    };
    let id = a.node.approve(&req, &i.code).await?;
    Ok(Json(json!({"device": id.to_string()})))
}

async fn retire(State(a): State<Api>, AxPath(id): AxPath<String>) -> ApiResult {
    a.node.retire(&DeviceId(id)).await?;
    Ok(Json(json!({"ok": true})))
}

async fn revoke(State(a): State<Api>, AxPath(id): AxPath<String>) -> ApiResult {
    a.node.revoke(&DeviceId(id)).await?;
    Ok(Json(json!({"ok": true})))
}

async fn senders(State(a): State<Api>) -> ApiResult {
    Ok(Json(
        serde_json::to_value(a.node.members().senders).map_err(DeviceError::from)?,
    ))
}

#[derive(Deserialize)]
struct SenderIn {
    /// The sender's signing public key, base64url.
    sign_pub: String,
    kinds: Vec<String>,
    #[serde(default)]
    quota: Option<Quota>,
}

async fn add_sender(State(a): State<Api>, Json(i): Json<SenderIn>) -> ApiResult {
    let key = unb64(&i.sign_pub).map_err(|_| DeviceError::Invalid("sign_pub".into()))?;
    let id = a
        .node
        .add_sender(&key, &i.kinds, i.quota.unwrap_or_default())
        .await?;
    Ok(Json(json!({"sender": id.to_string()})))
}

async fn remove_sender(State(a): State<Api>, AxPath(id): AxPath<String>) -> ApiResult {
    a.node.remove_sender(&SenderId(id)).await?;
    Ok(Json(json!({"ok": true})))
}

async fn recovery_kit(State(a): State<Api>) -> ApiResult {
    let k = a.node.create_recovery_kit().await?;
    Ok(Json(serde_json::to_value(k).map_err(DeviceError::from)?))
}

async fn export(State(a): State<Api>) -> ApiResult {
    Ok(Json(a.node.export()))
}

async fn close_segment(State(a): State<Api>) -> ApiResult {
    let id = a.node.close_segment().await?;
    Ok(Json(json!({"segment": id.map(|i| i.to_b64())})))
}

async fn snapshot(State(a): State<Api>) -> ApiResult {
    let id = a.node.make_snapshot().await?;
    Ok(Json(json!({"snapshot": id.to_b64()})))
}
