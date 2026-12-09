//! The layers around the routes (`docs/db/SPEC.md` §1, §3.2, §5, §6): `/v1`'s per-address
//! limits, its manifest header and its seal-on-first-request, and CORS.

use crate::error::ApiError;
use crate::{data, sealer, AppState};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use haystash_gate::ratelimit;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// §5: a signed-in user's first `/v1` request after a lock started seals that user's Waiting
/// cells first. Nothing but a manifest read when no column is `locking`.
pub(crate) async fn seal_on_first_request(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    sealer::on_v1_request(&st, req.headers()).await;
    next.run(req).await
}

/// `/v1` requests one client address may have in flight at once (§6).
const V1_IN_FLIGHT: usize = 8;

/// `/v1` requests in flight per client address. An address is listed only while it has some,
/// so the map holds at most as many entries as there are requests in flight.
#[derive(Default)]
pub(crate) struct InFlight {
    by_address: Mutex<HashMap<IpAddr, usize>>,
    /// Woken whenever a place is freed.
    freed: tokio::sync::Notify,
}

impl InFlight {
    /// A place for one more request from `key`, or `None` when it has `V1_IN_FLIGHT` already.
    fn enter(st: &Arc<AppState>, key: IpAddr) -> Option<InFlightSlot> {
        let mut m = st.v1_in_flight.by_address.lock().unwrap();
        let n = m.entry(key).or_insert(0);
        if *n >= V1_IN_FLIGHT {
            return None;
        }
        *n += 1;
        Some(InFlightSlot {
            st: st.clone(),
            key,
        })
    }

    /// Resolves once no `/v1` request holds a place.
    pub(crate) async fn drained(&self) {
        loop {
            let freed = self.freed.notified();
            if self.by_address.lock().unwrap().is_empty() {
                return;
            }
            freed.await;
        }
    }
}

/// A request's place: shared by the request and, if its client goes away while a query runs,
/// by the task that cancels the query and waits for its connection (`data::RequestConn`), so
/// the place is freed only once Postgres has finished with it. Freed when the last holder drops
/// it, also on panic or abort.
pub(crate) struct InFlightSlot {
    st: Arc<AppState>,
    key: IpAddr,
}

impl Drop for InFlightSlot {
    fn drop(&mut self) {
        let of = &self.st.v1_in_flight;
        let mut m = of.by_address.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
        drop(m);
        of.freed.notify_waiters();
    }
}

tokio::task_local! {
    /// The place of the `/v1` request being served.
    static PLACE: Arc<InFlightSlot>;
}

/// The place of the `/v1` request this code serves, if any.
pub(crate) fn current_place() -> Option<Arc<InFlightSlot>> {
    PLACE.try_with(Arc::clone).ok()
}

fn rate_limited(message: &str) -> Response {
    ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message).into_response()
}

/// Per-address limits on `/v1` (§6), `429 rate_limited` beyond either: a token bucket, and at
/// most `V1_IN_FLIGHT` requests in flight, so one address cannot hold every database
/// connection. The address is the peer, or the last `x-forwarded-for` entry behind a trusted
/// proxy (`HAYSTASH_TRUST_PROXY`), IPv6 counted per /64; see `haystash_gate::ratelimit`.
pub(crate) async fn rate_limit(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let ip = ratelimit::request_ip(&req, st.cfg.trust_proxy);
    if !st.v1_limiter.allow(ip) {
        return rate_limited("too many requests from this address; slow down");
    }
    // A change stream stays open for a long time and holds no database connection: counted
    // by the stream limits instead of the in-flight places (§6.4.5).
    if is_stream_path(req.uri().path()) {
        return next.run(req).await;
    }
    let Some(slot) = InFlight::enter(&st, ratelimit::client_key(ip)) else {
        return rate_limited(
            "too many requests from this address at once; wait for some to finish",
        );
    };
    // Shared with a request's connection guard (`data::RequestConn`): if the client goes away
    // mid-query, the place is held until Postgres has finished with the connection (H1).
    PLACE.scope(Arc::new(slot), next.run(req)).await
}

/// `/v1/changes/stream`, as the `/v1` layers see it (with or without the prefix).
fn is_stream_path(path: &str) -> bool {
    path == "/changes/stream" || path == "/v1/changes/stream"
}

/// Freshness (§3.2): every `/v1` response carries the current manifest version.
pub(crate) async fn manifest_header(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        data::MANIFEST_HEADER,
        HeaderValue::from(st.manifest_version()),
    );
    res
}

/// Paths a browser may call cross-origin: `/v1` and the gate's user routes, never an admin route.
fn cors_path(path: &str) -> bool {
    let gate_user = |rest: &str| !(rest == "/admin" || rest.starts_with("/admin/"));
    if path.starts_with("/v1/") {
        return true;
    }
    match path.strip_prefix("/gate/v1") {
        Some(rest) if rest.starts_with('/') => gate_user(rest),
        _ => path
            .strip_prefix("/gate")
            .is_some_and(|rest| rest.starts_with('/') && gate_user(rest)),
    }
}

/// The answer to a CORS preflight (its origin header is added by [`cors`]).
fn preflight() -> Response {
    let mut res = StatusCode::NO_CONTENT.into_response();
    let h = res.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "authorization, apikey, content-type, x-haystash-manifest, x-haystash-op",
        ),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
    res
}

/// CORS (§1): reflect an origin listed in `HAYSTASH_ORIGINS` (or any, with `*`) on `/v1` and
/// the gate's user routes; send no CORS headers at all anywhere else.
pub(crate) async fn cors(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
        .map(str::to_string);
    let allowed = origin.filter(|o| {
        cors_path(req.uri().path())
            && st
                .cfg
                .origins
                .iter()
                .any(|a| a == "*" || a.eq_ignore_ascii_case(o))
    });
    let Some(origin) = allowed.and_then(|o| HeaderValue::from_str(&o).ok()) else {
        return next.run(req).await;
    };
    let is_preflight = req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut res = if is_preflight {
        preflight()
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("x-haystash-manifest, x-haystash-replayed"),
    );
    h.append(header::VARY, HeaderValue::from_static("origin"));
    res
}

#[cfg(test)]
mod tests {
    use super::cors_path;

    #[test]
    fn cors_never_covers_admin_routes() {
        for yes in [
            "/v1/rows/notes",
            "/v1/manifest",
            "/gate/login",
            "/gate/v1/signup",
            "/gate/v1/me",
        ] {
            assert!(cors_path(yes), "{yes}");
        }
        for no in [
            "/admin/tables",
            "/gate/admin/users",
            "/gate/admin",
            "/gate/v1/admin/users",
            "/gatekeeper",
            "/health",
            "/console/",
            "/v1",
        ] {
            assert!(!cors_path(no), "{no}");
        }
    }
}
