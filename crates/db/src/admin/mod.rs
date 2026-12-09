//! The admin API, `/admin` (`docs/db/SPEC.md` §6.3), for the console and the CLI. Every route
//! needs the admin token (`x-admin-token`). No CORS headers, and outside the `/v1` rate limit,
//! but failed token attempts are limited per client address (`429 rate_limited`).
//!
//! Every route that changes the schema, the policies or the manifest takes the schema-change
//! lock ([`schema_guard`](crate::manifest::schema_guard), `409 busy` after 5 s) and first
//! reconciles the manifest, so a change an earlier request left half done is finished before
//! new work.
//!
//! The routes, by what they act on: [`tables`] (reading, creating, deleting tables, their access
//! and offline modes), [`columns`] (adding and dropping columns), [`locking`] (lock, purge,
//! scrub), [`rows`] (viewing rows, bulk inserts), [`users`] (importing users, the service key)
//! and [`project`] (overview, manifest, whoami).

mod columns;
mod locking;
mod project;
mod rows;
mod tables;
mod users;

pub(crate) use tables::policies_intact;

use crate::error::ApiError;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use haystash_gate::ratelimit::{self, RateLimiter};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type St = State<Arc<AppState>>;

/// Rows one admin bulk insert may carry (§6.3).
pub const MAX_INSERT_ROWS: usize = 5000;
/// Rows one admin row view may return (§6.3).
pub const MAX_VIEW_ROWS: i64 = 200;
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
        .route("/overview", get(project::overview))
        .route(
            "/tables",
            get(tables::list_tables).post(tables::create_table),
        )
        .route(
            "/tables/:t",
            get(tables::get_table)
                .delete(tables::delete_table)
                .patch(tables::patch_table),
        )
        .route("/tables/:t/columns", post(columns::add_column))
        .route("/tables/:t/columns/:c", delete(columns::drop_column))
        .route("/tables/:t/access", put(tables::set_access))
        .route("/tables/:t/policies/repair", post(tables::repair_policies))
        .route("/tables/:t/columns/:c/lock", post(locking::lock_column))
        .route("/tables/:t/columns/:c/purge", post(locking::purge))
        .route("/tables/:t/scrub", post(locking::scrub))
        .route(
            "/tables/:t/rows",
            get(rows::view_rows).post(rows::insert_rows),
        )
        .route("/import/users", post(users::import_users))
        .route("/keys", get(users::get_keys))
        .route("/keys/rotate", post(users::rotate_key))
        .route("/manifest", get(project::manifest))
        .route("/manifest/skip", post(project::skip))
        .route("/whoami", get(project::whoami))
        .fallback(|| async { ApiError::not_found("no such admin route").into_response() })
        .layer(middleware::from_fn_with_state(st.clone(), admin_auth))
        .with_state(st)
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

/// `v` as a `T`, or `400 invalid_body` asking for `shape`.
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

/// "1 row has", "2 rows have".
fn rows_have(n: u64) -> String {
    if n == 1 {
        "1 row has".into()
    } else {
        format!("{n} rows have")
    }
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
