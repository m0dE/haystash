//! The gate's HTTP surface: the router a platform embeds, the two layers every request passes
//! (the per-client rate limit and the NUL refusal), and `/info`.

use crate::error::{bad, too_many, ApiError, ApiResult, NUL_REFUSED};
use crate::{admin, approvals, devices, events, imports, login, recovery, sessions, signup};
use crate::{ratelimit, tickets, wraps, Gate};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use haystash_core::crypto;
use serde_json::{json, Value};
use std::sync::Arc;

pub(crate) type G = State<Arc<Gate>>;

/// The largest request body the gate reads (axum's own default for JSON bodies).
const BODY_LIMIT: usize = 2 * 1024 * 1024;

impl Gate {
    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/info", get(info))
            .route("/signup", post(signup::signup))
            .route("/signup/complete", post(signup::signup_complete))
            .route("/login", post(login::login))
            .route("/ticket", post(tickets::redeem))
            .route("/enroll", post(tickets::enroll))
            .route("/logout", post(sessions::logout))
            .route("/me", get(sessions::me))
            .route("/unlock", post(devices::unlock))
            .route("/recover", post(recovery::recover))
            .route("/recovery/new", post(recovery::new_recovery_secret))
            .route("/recovery", put(recovery::replace_recovery))
            .route("/wraps/new", post(wraps::new_half))
            .route(
                "/passkeys",
                get(wraps::list_passkeys).post(wraps::add_passkey),
            )
            .route("/passkeys/open", post(wraps::open_passkey))
            .route("/passkeys/:id", delete(wraps::remove_passkey))
            .route(
                "/keeper",
                get(wraps::keeper_status)
                    .put(wraps::set_keeper)
                    .delete(wraps::remove_keeper),
            )
            .route("/keeper/open", post(wraps::open_keeper))
            .route("/devices", post(devices::register_device))
            .route("/devices/:id/wrap", put(devices::put_wrap))
            .route("/devices/:id", delete(devices::revoke_own_device))
            .route(
                "/pending",
                post(approvals::create_pending).get(approvals::list_pending),
            )
            .route("/pending/:id", get(approvals::get_pending))
            .route("/pending/:id/approve", post(approvals::approve_pending))
            .route("/events", get(events::my_events))
            .route("/admin/overview", get(admin::admin_overview))
            .route("/admin/users", get(admin::admin_users))
            .route(
                "/admin/users/:id",
                get(admin::admin_user).delete(admin::admin_delete_user),
            )
            .route("/admin/users/:id/suspend", post(admin::admin_suspend))
            .route("/admin/users/:id/reactivate", post(admin::admin_reactivate))
            .route("/admin/users/:id/signout", post(admin::admin_signout))
            .route(
                "/admin/devices/:id/revoke",
                post(admin::admin_revoke_device),
            )
            .route("/admin/events", get(admin::admin_events))
            .route(
                "/admin/policy",
                get(admin::admin_get_policy).put(admin::admin_put_policy),
            )
            .route(
                "/admin/invites",
                post(admin::admin_invite).get(admin::admin_invites),
            )
            .route("/admin/imports", get(imports::admin_imports))
            .route("/admin/imports/:id", delete(imports::admin_delete_import))
            .layer(axum::middleware::from_fn(refuse_nul))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                gate_rate_limit,
            ))
            .with_state(self)
    }
}

/// Per-client token bucket for every gate endpoint (sign-in, unlock, recovery...); see
/// [`ratelimit`] for how the client address is found.
async fn gate_rate_limit(
    State(g): G,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Some(limiter) = &g.limiter {
        if !limiter.allow(ratelimit::request_ip(&req, g.trust_forwarded)) {
            return too_many("too many requests; slow down").into_response();
        }
    }
    next.run(req).await
}

/// Refuse, with `400`, any request whose path, query or JSON body holds a NUL character:
/// Postgres cannot store one in text, and no field of the gate needs one.
async fn refuse_nul(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let (parts, body) = req.into_parts();
    if parts.uri.to_string().to_ascii_lowercase().contains("%00") {
        return bad(NUL_REFUSED).into_response();
    }
    let Ok(bytes) = axum::body::to_bytes(body, BODY_LIMIT).await else {
        return ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large".into(),
        )
        .into_response();
    };
    if has_nul(&bytes) {
        return bad(NUL_REFUSED).into_response();
    }
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

/// A raw NUL byte, or a JSON string or key that decodes to one.
fn has_nul(body: &[u8]) -> bool {
    fn in_value(v: &Value) -> bool {
        match v {
            Value::String(s) => s.contains('\0'),
            Value::Array(a) => a.iter().any(in_value),
            Value::Object(o) => o.iter().any(|(k, v)| k.contains('\0') || in_value(v)),
            _ => false,
        }
    }
    if body.contains(&0) {
        return true;
    }
    body.windows(6).any(|w| w.eq_ignore_ascii_case(b"\\u0000"))
        && serde_json::from_slice::<Value>(body).is_ok_and(|v| in_value(&v))
}

/// A JSON body, parsed after the checks that come before it (`/signup` and `/login` answer
/// `password_signin_off` whatever the body). Refused with the status and sentence axum's `Json`
/// extractor gives.
pub(crate) fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    Json::<T>::from_bytes(body)
        .map(|Json(r)| r)
        .map_err(|e| ApiError(e.status(), e.body_text()))
}

/// `GET /info`: the gate's public key and the policy a client needs before signing in.
async fn info(State(g): G) -> Json<Value> {
    let p = g.policy().await;
    // `kt_log`, `witnesses` and `services` are what the removed transparency log and grants
    // answered with no witness or service configured, kept so the answer does not change.
    Json(
        json!({ "gate_key": g.public_key(), "kt_log": crypto::key_id(g.sign.public()), "witnesses": 0, "services": {}, "invite_only": p.invite_only,
                "offline_grace_minutes": p.offline_grace_minutes, "allow_escape_hatch": p.allow_escape_hatch }),
    )
}
