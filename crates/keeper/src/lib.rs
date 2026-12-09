//! The Keeper (`docs/db/SPEC.md` §13, for §7 item 19): checks a Google or Apple (OIDC) id
//! token and gives back a per-identity secret sealed to a one-time key. Its only state is one
//! master key.
//!
//! - `POST /v1/secret {id_token, key}` → `{sealed}`: `K = HMAC-SHA256(master,
//!   transcript("haystash-keeper:v1", issuer, app, sub))`, sealed to `key` with `box_seal`
//!   (context `haystash-keeper-secret:v1`). Any token failure is the one answer
//!   `401 invalid_token`; a malformed request `400 invalid_request`; beyond 30 requests a minute
//!   per address `429 rate_limited`; `503 issuer_unavailable` when the issuer's keys cannot be
//!   fetched. `issuer` and `app` come from the configuration entry the token matched, never
//!   from the token's spelling of `iss` or the audience it names, so neither the platform the
//!   user signed in on nor the order of the configuration changes `K`.
//! - `GET /v1/info` → `{sealed: false, issuers}`; `GET /health`.
//!
//! **Not sealed:** this runs as an ordinary process, and its operator can derive every secret
//! it gives out. `router` says so in the log every time it starts.
//!
//! Tokens, `key`, `K` and the master key never appear in logs, errors or `Debug` output.

mod config;
mod jwks;
mod jwt;
mod limit;

pub use config::{
    apple, check_issuers, check_jwks_uri, google, load_or_create_master, parse_issuers,
    parse_origins, Settings, DEFAULT_BIND, DEFAULT_PORT,
};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::crypto::{box_seal, ct_eq, hmac, sha256, wipe, BOX_PUB_LEN};
use haystash_core::encoding::{b64, unb64, Transcript};
use haystash_core::tls;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The `box_seal` context of the answer.
pub const SECRET_CONTEXT: &str = "haystash-keeper-secret:v1";
const NONCE_DOMAIN: &[u8] = b"haystash-keeper-nonce:v1";
const K_DOMAIN: &str = "haystash-keeper:v1";
/// The largest request body accepted, in bytes.
pub const MAX_BODY: usize = 16 * 1024;
/// Clock leeway for `exp`, `iat` and `nbf`, in seconds.
const LEEWAY: f64 = 60.0;

/// Logged at every start.
pub const NOT_SEALED_WARNING: &str =
    "this Keeper is NOT sealed: it runs as an ordinary process, and its operator can derive \
     every secret it gives out (docs/db/SPEC.md §13)";

pub struct KeeperConfig {
    pub master: [u8; 32],
    pub issuers: Vec<Issuer>,
    /// Browser origins allowed to call it (CORS); `*` allows any.
    pub origins: Vec<String>,
    /// Count requests under the last `x-forwarded-for` entry (the one a trusted reverse proxy
    /// added) instead of the peer address (`KEEPER_TRUST_PROXY=1`).
    pub trust_proxy: bool,
}

impl std::fmt::Debug for KeeperConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeeperConfig")
            .field("master", &"<hidden>")
            .field("issuers", &self.issuers)
            .field("origins", &self.origins)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

impl Drop for KeeperConfig {
    fn drop(&mut self) {
        wipe(&mut self.master);
    }
}

/// One configuration entry: an app at an identity provider.
/// - `app`: `[a-z0-9-]{1,32}`; `K` is derived from it. It must never change.
/// - `issuer`: the `iss` values accepted. The first is the canonical issuer `K` is derived
///   with, and must never change; only the Google preset lists a second spelling.
/// - `jwks_uri`: where the issuer publishes its keys.
/// - `audiences`: the app's client ids (web, iPhone, Android …); all give the same `K`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issuer {
    pub app: String,
    pub issuer: Vec<String>,
    pub jwks_uri: String,
    pub audiences: Vec<String>,
}

/// The `nonce` an id token must carry to be good for `key`:
/// `base64url(SHA-256("haystash-keeper-nonce:v1" || key))`, no padding.
pub fn nonce_for(key: &[u8]) -> String {
    b64(&sha256(&[NONCE_DOMAIN, key].concat()))
}

struct Master([u8; 32]);

impl Drop for Master {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

struct AppState {
    master: Master,
    issuers: Vec<Issuer>,
    /// Issuer keys, by `jwks_uri` (entries of one issuer share them).
    keys: HashMap<String, jwks::Cache>,
    origins: Vec<String>,
    trust_proxy: bool,
    limiter: limit::Limiter,
    http: reqwest::Client,
}

/// `/v1/secret`, `/v1/info`, `/health`.
///
/// Serve it with `into_make_service_with_connect_info::<SocketAddr>()`: the per-address limit
/// reads the peer address from `ConnectInfo`, and without it every client shares one bucket.
///
/// Panics if the issuer entries break the rules of `check_issuers` (the Keeper refuses to
/// start).
pub fn router(mut cfg: KeeperConfig) -> Router {
    if let Err(e) = check_issuers(&cfg.issuers) {
        panic!("invalid Keeper issuers: {e}");
    }
    tracing::warn!("{NOT_SEALED_WARNING}");
    for i in &cfg.issuers {
        tracing::info!(
            "app {} at {} ({} audiences): K is derived from this issuer and app, so neither may \
             ever change",
            i.app,
            i.issuer[0],
            i.audiences.len()
        );
    }
    let http = tls::http_client_builder()
        .timeout(jwks::FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("an HTTP client for issuer keys");
    let st = Arc::new(AppState {
        master: Master(cfg.master),
        keys: cfg
            .issuers
            .iter()
            .map(|i| (i.jwks_uri.clone(), jwks::Cache::default()))
            .collect(),
        issuers: std::mem::take(&mut cfg.issuers),
        origins: std::mem::take(&mut cfg.origins),
        trust_proxy: cfg.trust_proxy,
        limiter: limit::Limiter::default(),
        http,
    });
    let v1 = Router::new()
        .route("/v1/secret", post(secret))
        .route("/v1/info", get(info))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::from_fn_with_state(st.clone(), rate_limit));
    Router::new()
        .route("/health", get(|| async { Json(json!({ "ok": true })) }))
        .merge(v1)
        .layer(middleware::from_fn_with_state(st.clone(), cors))
        .with_state(st)
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "error": code, "message": message }))).into_response()
}

fn invalid_token() -> Response {
    error(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "the id token was refused",
    )
}

fn invalid_request() -> Response {
    error(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "expected JSON {\"id_token\": \"…\", \"key\": \"<base64url box public key>\"}, at most \
         16 KB",
    )
}

#[derive(Deserialize)]
struct SecretRequest {
    id_token: String,
    key: String,
}

enum Refusal {
    /// Any token failure; the reason is for debug logs only and never names token content.
    Token(&'static str),
    /// The issuer's keys could not be fetched and none fresh are held.
    IssuerUnavailable,
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Self {
        Refusal::Token(reason)
    }
}

/// What `K` is derived from: the matched entry's canonical issuer and app, and the token's sub.
struct Identity {
    issuer: String,
    app: String,
    sub: String,
}

async fn secret(State(st): State<Arc<AppState>>, body: Result<Bytes, BytesRejection>) -> Response {
    let Some(req) = body
        .ok()
        .and_then(|b| serde_json::from_slice::<SecretRequest>(&b).ok())
    else {
        return invalid_request();
    };
    let Some(key) = unb64(&req.key).ok().filter(|k| k.len() == BOX_PUB_LEN) else {
        return invalid_request();
    };
    let id = match check(&st, &req.id_token, &key).await {
        Ok(id) => id,
        Err(Refusal::Token(reason)) => {
            tracing::debug!("id token refused: {reason}");
            return invalid_token();
        }
        Err(Refusal::IssuerUnavailable) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "issuer_unavailable",
                "the sign-in provider's keys could not be fetched; try again shortly",
            )
        }
    };
    let mut t = Transcript::new(K_DOMAIN);
    t.str(&id.issuer).str(&id.app).str(&id.sub);
    let mut transcript = t.into_bytes();
    let mut k = hmac(&st.master.0, &transcript);
    let sealed = box_seal(&key, &k, SECRET_CONTEXT);
    wipe(&mut k);
    wipe(&mut transcript);
    match sealed {
        Ok(sealed) => Json(json!({ "sealed": b64(&sealed) })).into_response(),
        // `key` has the right length but is not a valid box public key.
        Err(_) => invalid_request(),
    }
}

/// Every check of §13 on the id token, for `key`, in this order: the token's shape, its
/// configuration entry, `sub`, its times, its nonce, and last its signature.
async fn check(st: &AppState, token: &str, key: &[u8]) -> Result<Identity, Refusal> {
    let t = jwt::parse(token)?;
    let c = &t.claims;
    let entry = matching_entry(&st.issuers, c)?;
    let sub = c.sub.as_deref().filter(|s| !s.is_empty()).ok_or("no sub")?;
    check_times(c)?;
    let nonce = c.nonce.as_deref().ok_or("no nonce")?;
    if !ct_eq(nonce.as_bytes(), nonce_for(key).as_bytes()) {
        return Err("nonce is not for this key".into());
    }
    let keys = st
        .keys
        .get(&entry.jwks_uri)
        .ok_or("no keys for the issuer")?;
    match keys.key(&st.http, &entry.jwks_uri, &t.kid).await {
        jwks::Lookup::Found(k) => t.verify(&k)?,
        jwks::Lookup::Unknown => return Err("unknown kid".into()),
        jwks::Lookup::Unavailable => return Err(Refusal::IssuerUnavailable),
    }
    Ok(Identity {
        issuer: entry.issuer[0].clone(),
        app: entry.app.clone(),
        sub: sub.to_string(),
    })
}

/// The one entry that accepts the token's `iss` and one of its audiences. A token whose
/// audiences belong to two entries is refused: which app it is for would be a guess.
fn matching_entry<'a>(issuers: &'a [Issuer], c: &jwt::Claims) -> Result<&'a Issuer, Refusal> {
    let iss = c.iss.as_deref().ok_or("no iss")?;
    let aud = c.aud.as_ref().ok_or("no aud")?;
    let mut entries = issuers.iter().filter(|i| i.issuer.iter().any(|v| v == iss));
    let mut matched = entries
        .clone()
        .filter(|i| i.audiences.iter().any(|a| aud.contains(a)));
    if entries.next().is_none() {
        return Err("issuer not configured".into());
    }
    let entry = matched.next().ok_or("audience not configured")?;
    if matched.next().is_some() {
        return Err("audiences of two entries".into());
    }
    Ok(entry)
}

/// `exp` (required), `iat` (required) and `nbf` (if present), each with [`LEEWAY`].
fn check_times(c: &jwt::Claims) -> Result<(), Refusal> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock before 1970")?
        .as_secs_f64();
    if now > c.exp.ok_or("no exp")? + LEEWAY {
        return Err("expired".into());
    }
    if c.iat.ok_or("no iat")? > now + LEEWAY {
        return Err("issued in the future".into());
    }
    if c.nbf.is_some_and(|nbf| nbf > now + LEEWAY) {
        return Err("not yet valid".into());
    }
    Ok(())
}

async fn info(State(st): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let issuers: Vec<_> = st
        .issuers
        .iter()
        .map(|i| json!({ "app": i.app, "issuer": i.issuer[0], "audiences": i.audiences }))
        .collect();
    Json(json!({ "sealed": false, "issuers": issuers }))
}

/// 30 requests a minute per address on `/v1` (§13); `/health` and CORS preflights are not
/// counted. The address is the peer, or with `trust_proxy` the last `x-forwarded-for` entry
/// (see `limit::client_ip`).
async fn rate_limit(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let ip = limit::client_ip(req.headers(), peer, st.trust_proxy);
    if !st.limiter.allow(ip) {
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests from this address; slow down",
        );
    }
    next.run(req).await
}

/// CORS: answer a preflight, and add headers, only for an origin listed in `KEEPER_ORIGINS`
/// (or any, with `*`). Other origins get no CORS headers at all.
async fn cors(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let origin = req.headers().get(header::ORIGIN).cloned();
    let allowed = origin.clone().filter(|o| {
        o.to_str().is_ok_and(|o| {
            st.origins
                .iter()
                .any(|a| a == "*" || a.eq_ignore_ascii_case(o))
        })
    });
    let preflight = req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut res = match &allowed {
        Some(_) if preflight => {
            let mut res = StatusCode::NO_CONTENT.into_response();
            let h = res.headers_mut();
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, OPTIONS"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("content-type"),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("600"),
            );
            res
        }
        _ => next.run(req).await,
    };
    let h = res.headers_mut();
    if let Some(o) = allowed {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, o);
    }
    if origin.is_some() {
        h.append(header::VARY, HeaderValue::from_static("origin"));
    }
    res
}
