//! The local HTTP API for the app (routes in `API.md`). It binds to a loopback address only
//! (anything else is refused) and every request must carry the token written to `api.token` in
//! the data directory: `Authorization: Bearer <token>`. JSON in and out.
//!
//! **Browser rules (security review).** A web page open in the user's browser can reach
//! 127.0.0.1 too. So: the `Host` header must be a loopback name (`127.0.0.1`, `localhost`,
//! `[::1]`, any port), which stops DNS rebinding; a request with an `Origin` header is refused
//! unless that origin was explicitly allowed ([`router_with_origins`]), and only an allowed origin
//! gets CORS headers (no permissive CORS); every `POST`/`PUT`/`PATCH`/`DELETE` must say
//! `Content-Type: application/json`, so no "simple" cross-site form or beacon request gets
//! through. Bodies are capped at 1 MiB and at most 8 event long-polls wait at once.

use crate::error::{DeviceError, Result};
use crate::node::{is_rekey_pending, DeviceNode, JoinRequest};
use crate::recovery::RecoveryKit;
use crate::vault;
use axum::extract::{DefaultBodyLimit, Path as AxPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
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
/// Largest request body taken.
pub const MAX_BODY: usize = 1024 * 1024;
/// Event long-polls that may wait at once; more are answered at once (empty).
pub const MAX_LONG_POLLS: usize = 8;

#[derive(Clone)]
struct Api {
    node: DeviceNode,
    token: Arc<String>,
    origins: Arc<Vec<String>>,
    polls: Arc<tokio::sync::Semaphore>,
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
            _ if is_rekey_pending(&e) => (StatusCode::SERVICE_UNAVAILABLE, "rekey-pending"),
            DeviceError::NotFound(_) => (StatusCode::NOT_FOUND, "not-found"),
            DeviceError::WrongCode => (StatusCode::FORBIDDEN, "wrong-code"),
            DeviceError::Invalid(_) | DeviceError::Json(_) => (StatusCode::BAD_REQUEST, "invalid"),
            DeviceError::Offline => (StatusCode::SERVICE_UNAVAILABLE, "offline"),
            DeviceError::Frozen => (StatusCode::FORBIDDEN, "frozen"),
            DeviceError::Waiting(_) => (StatusCode::TOO_EARLY, "waiting"),
            DeviceError::Relay(r) if r.code() == Some(haystash_relay::codes::QUOTA) => {
                (StatusCode::TOO_MANY_REQUESTS, "relay-busy")
            }
            DeviceError::Relay(_) => (StatusCode::BAD_GATEWAY, "relay"),
            DeviceError::Gate(_) => (StatusCode::BAD_GATEWAY, "gate"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        };
        ApiError(s, e.to_string(), c)
    }
}

/// `localhost`, `127.0.0.1` or `[::1]`, with or without a port.
fn loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((h, port)) if port.is_empty() || port.starts_with(':') => h,
            _ => return false,
        }
    } else {
        match host.split_once(':') {
            Some((h, _)) => h,
            None => host,
        }
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

/// Host, Origin and Content-Type rules (module docs), before the token check. Answers CORS
/// preflights only for allowed origins.
async fn guard(State(api): State<Api>, req: Request, next: Next) -> Response {
    let refuse = |s: StatusCode, msg: &str, code: &'static str| {
        ApiError(s, msg.into(), code).into_response()
    };
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !loopback_host(host) {
        return refuse(
            StatusCode::FORBIDDEN,
            "the Host header must be a loopback name",
            "bad-host",
        );
    }
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .map(|v| v.to_str().unwrap_or("?").to_string());
    if let Some(o) = &origin {
        if !api.origins.iter().any(|a| a == o) {
            return refuse(
                StatusCode::FORBIDDEN,
                "requests from this origin are not allowed",
                "bad-origin",
            );
        }
    }
    let method = req.method().clone();
    if method == Method::OPTIONS {
        let Some(o) = origin else {
            return refuse(StatusCode::METHOD_NOT_ALLOWED, "preflight only", "invalid");
        };
        let mut r = StatusCode::NO_CONTENT.into_response();
        let h = r.headers_mut();
        if let Ok(v) = HeaderValue::from_str(&o) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
        }
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        return r;
    }
    if matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
        if !json {
            return refuse(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "writes must be sent as Content-Type: application/json",
                "invalid",
            );
        }
    }
    let mut r = next.run(req).await;
    if let Some(o) = origin {
        if let Ok(v) = HeaderValue::from_str(&o) {
            r.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
            r.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Origin"));
        }
    }
    r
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
    if api.node.is_frozen() {
        return ApiError(
            StatusCode::FORBIDDEN,
            DeviceError::Frozen.to_string(),
            "frozen",
        )
        .into_response();
    }
    next.run(req).await
}

/// The router (with the token check and the browser rules; no origin allowed), for embedding.
pub fn router(node: DeviceNode, token: String) -> Router {
    router_with_origins(node, token, vec![])
}

/// As [`router`], letting requests that carry one of `origins` (exact match, for example
/// `app://hotel-desk` or `http://localhost:5173`) through, with CORS headers for that origin
/// only. A request with any other `Origin` header is refused.
pub fn router_with_origins(node: DeviceNode, token: String, origins: Vec<String>) -> Router {
    let api = Api {
        node,
        token: Arc::new(token),
        origins: Arc::new(origins),
        polls: Arc::new(tokio::sync::Semaphore::new(MAX_LONG_POLLS)),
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
        .route("/v1/recovery-kit/register", post(register_kit))
        .route("/v1/export", get(export))
        .route("/v1/segments/close", post(close_segment))
        .route("/v1/snapshot", post(snapshot))
        .layer(middleware::from_fn_with_state(api.clone(), auth))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        // Outermost: Host, Origin and Content-Type rules, and preflights for allowed origins
        // only, before the token check.
        .layer(middleware::from_fn_with_state(api.clone(), guard))
        .with_state(api)
}

/// Serve the API on `addr`, which must be a loopback address (127.0.0.1 or ::1): anything else
/// is refused before binding. Returns the bound address and the server task.
pub async fn serve(
    node: DeviceNode,
    addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    serve_with_origins(node, addr, vec![]).await
}

/// As [`serve`], allowing browser requests from `origins` (see [`router_with_origins`]).
pub async fn serve_with_origins(
    node: DeviceNode,
    addr: SocketAddr,
    origins: Vec<String>,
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
    let app = router_with_origins(node, token, origins);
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
    // At most MAX_LONG_POLLS wait at once; the others are answered at once.
    let permit = a.polls.clone().try_acquire_owned().ok();
    let t = match permit {
        Some(_) => Duration::from_millis(q.timeout_ms.min(30_000)),
        None => Duration::ZERO,
    };
    let got = a.node.events().wait_after(q.after, 500, t).await;
    drop(permit);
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

/// The code and the kit are shown here once: neither is kept on this device.
async fn recovery_kit(State(a): State<Api>) -> ApiResult {
    let k = a.node.create_recovery_kit().await?;
    let mut v = serde_json::to_value(k).map_err(DeviceError::from)?;
    v["shown_once"] = json!(
        "the code and the kit are not kept on this device: print the code, store the kit file \
         apart from it; they cannot be shown again"
    );
    Ok(Json(v))
}

#[derive(Deserialize)]
struct RegisterKitIn {
    /// The kit file (as text or as JSON).
    kit: Value,
    code: String,
}

/// Register an existing kit again after the device that registered it was revoked.
async fn register_kit(State(a): State<Api>, Json(i): Json<RegisterKitIn>) -> ApiResult {
    let kit: RecoveryKit = match &i.kit {
        Value::String(s) => RecoveryKit::from_text(s)?,
        v => serde_json::from_value(v.clone()).map_err(DeviceError::from)?,
    };
    a.node.register_recovery_kit(&kit, &i.code).await?;
    Ok(Json(json!({"ok": true})))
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
