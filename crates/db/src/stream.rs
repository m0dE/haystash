//! `GET /v1/changes/stream` (`docs/db/SPEC.md` §6.4.5): server-sent events telling a user's
//! devices that one of their offline tables changed. A ping names a table only, and goes only
//! to the streams of the users whose rows were written. The device then pulls
//! (`GET /v1/changes/{table}`), so row-level security stays the only path to data.

use crate::access::Access;
use crate::auth::{caller, Caller};
use crate::data::{self, RequestConn};
use crate::error::ApiError;
use crate::AppState;
use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use haystash_core::crypto;
use haystash_gate::ratelimit;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};

/// Open streams per session, per client address and per server (§6.4.5).
pub const PER_SESSION: usize = 2;
pub const PER_ADDRESS: usize = 4;
pub const PER_SERVER: usize = 1000;
/// Tables one stream may follow.
pub const MAX_TABLES: usize = 20;
/// Pings waiting for one stream; more are dropped (a ping is only a hint to pull).
const QUEUE: usize = 16;

struct Entry {
    user: String,
    tables: HashSet<String>,
    session: [u8; 32],
    address: IpAddr,
    pings: mpsc::Sender<String>,
}

#[derive(Default)]
struct Streams {
    next: u64,
    open: HashMap<u64, Entry>,
}

/// The open streams of one project, in this process.
pub struct Hub {
    streams: Mutex<Streams>,
    /// Turns true when the server stops: every stream says `closed` and ends.
    stopping: watch::Sender<bool>,
}

impl Default for Hub {
    fn default() -> Self {
        Hub {
            streams: Mutex::new(Streams::default()),
            stopping: watch::channel(false).0,
        }
    }
}

impl Hub {
    /// Tell the open streams of `owners` that follow `table` that it changed. Only the table's
    /// name is sent.
    pub fn ping(&self, table: &str, owners: &[String]) {
        let streams = self.streams.lock().unwrap();
        for e in streams.open.values() {
            if e.tables.contains(table) && owners.contains(&e.user) {
                // Full: the device has pings waiting already and will pull anyway.
                let _ = e.pings.try_send(table.to_string());
            }
        }
    }

    /// How many streams are open.
    pub fn open(&self) -> usize {
        self.streams.lock().unwrap().open.len()
    }

    /// The server is stopping: every stream ends.
    pub fn shutdown(&self) {
        self.stopping.send_replace(true);
    }

    fn register(
        &self,
        user: &str,
        tables: HashSet<String>,
        session: [u8; 32],
        address: IpAddr,
    ) -> Result<(u64, mpsc::Receiver<String>), ApiError> {
        let mut s = self.streams.lock().unwrap();
        let limited = |m: &str| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", m);
        if s.open.len() >= PER_SERVER {
            return Err(limited(
                "too many open change streams on this server; try again later",
            ));
        }
        if s.open.values().filter(|e| e.session == session).count() >= PER_SESSION {
            return Err(limited(
                "this session has as many change streams open as it may",
            ));
        }
        if s.open.values().filter(|e| e.address == address).count() >= PER_ADDRESS {
            return Err(limited(
                "this address has as many change streams open as it may",
            ));
        }
        let (tx, rx) = mpsc::channel(QUEUE);
        s.next += 1;
        let id = s.next;
        s.open.insert(
            id,
            Entry {
                user: user.to_string(),
                tables,
                session,
                address,
                pings: tx,
            },
        );
        Ok((id, rx))
    }
}

/// A stream's place in the hub, given back when the stream ends (also when its client goes
/// away).
struct Registration {
    st: Arc<AppState>,
    id: u64,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.st
            .sync
            .hub
            .streams
            .lock()
            .unwrap()
            .open
            .remove(&self.id);
    }
}

pub(crate) async fn stream(
    State(st): State<Arc<AppState>>,
    Query(params): Query<Vec<(String, String)>>,
    req: Request,
) -> Response {
    let ip = ratelimit::client_key(ratelimit::request_ip(&req, st.cfg.trust_proxy));
    open_stream(st, ip, req.headers().clone(), &params)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// The tables of `?tables=a,b`.
fn tables_param(params: &[(String, String)]) -> Result<HashSet<String>, ApiError> {
    let bad = || {
        ApiError::bad(
            "invalid_query",
            format!("send tables=<name>,<name> with 1 to {MAX_TABLES} offline tables"),
        )
    };
    let mut tables = HashSet::new();
    for (k, v) in params {
        if k != "tables" {
            return Err(bad());
        }
        for t in v.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            tables.insert(t.to_string());
        }
    }
    if tables.is_empty() || tables.len() > MAX_TABLES {
        return Err(bad());
    }
    Ok(tables)
}

async fn open_stream(
    st: Arc<AppState>,
    address: IpAddr,
    headers: HeaderMap,
    params: &[(String, String)],
) -> Result<Response, ApiError> {
    let who = caller(&st, &headers).await?;
    let user = crate::sync::session_user(&who)?.to_string();
    let tables = tables_param(params)?;
    // Each table must be one this user can reach and that is offline. A short transaction:
    // the stream holds no connection while it is open.
    {
        let mut guard = RequestConn::get(&st).await?;
        let checked = async {
            let conn = guard.conn();
            let tx = conn.transaction().await?;
            for name in &tables {
                let t = data::reachable(&st, &tx, &who, name, false).await?;
                if !t.offline_ready() || t.access != Access::Owner {
                    return Err(ApiError::not_found(format!(
                        "no offline table named {name:?}"
                    )));
                }
            }
            tx.commit().await?;
            Ok::<_, ApiError>(())
        }
        .await;
        drop(guard.done());
        checked?;
    }
    let token = headers
        .get("authorization")
        .map(|v| v.as_bytes().to_vec())
        .unwrap_or_default();
    let session = crypto::sha256(&token);
    let (id, pings) = st.sync.hub.register(&user, tables, session, address)?;
    let reg = Registration { st: st.clone(), id };
    let recheck = st.cfg.stream_recheck;
    let state = Live {
        st: st.clone(),
        headers,
        user,
        pings,
        stopping: st.sync.hub.stopping.subscribe(),
        recheck: tokio::time::interval_at(tokio::time::Instant::now() + recheck, recheck),
        ready: false,
        done: false,
        _reg: reg,
    };
    let events = futures::stream::unfold(state, |mut s| async move {
        let ev = s.next().await?;
        Some((Ok::<Event, Infallible>(ev), s))
    });
    let mut res = Sse::new(events)
        .keep_alive(
            KeepAlive::new()
                .interval(st.cfg.stream_keepalive)
                .text("keep-alive"),
        )
        .into_response();
    res.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    Ok(res)
}

/// One open stream.
struct Live {
    st: Arc<AppState>,
    headers: HeaderMap,
    user: String,
    pings: mpsc::Receiver<String>,
    stopping: watch::Receiver<bool>,
    recheck: tokio::time::Interval,
    ready: bool,
    done: bool,
    _reg: Registration,
}

fn closed(code: &str) -> Event {
    Event::default()
        .event("closed")
        .data(serde_json::json!({ "code": code }).to_string())
}

impl Live {
    /// The next event, or `None` once the stream has ended.
    async fn next(&mut self) -> Option<Event> {
        if self.done {
            return None;
        }
        if !self.ready {
            self.ready = true;
            return Some(Event::default().event("ready").data("{}"));
        }
        loop {
            if *self.stopping.borrow() {
                self.done = true;
                return Some(closed("server_stopping"));
            }
            tokio::select! {
                ping = self.pings.recv() => {
                    let table = ping?;
                    return Some(
                        Event::default()
                            .event("changed")
                            .data(serde_json::json!({ "table": table }).to_string()),
                    );
                }
                _ = self.recheck.tick() => {
                    match caller(&self.st, &self.headers).await {
                        Ok(Caller::User(u)) if u == self.user => {}
                        Ok(_) => {
                            self.done = true;
                            return Some(closed("unauthorized"));
                        }
                        // The Key Gate could not tell: not a reason to end the stream.
                        Err(e) if e.code == "gate_unavailable" || e.code == "internal" => {}
                        Err(e) => {
                            self.done = true;
                            return Some(closed(&e.code));
                        }
                    }
                }
                _ = self.stopping.changed() => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_listed_once_and_bounded() {
        let p = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
        let t = tables_param(&p("tables", "a,b, a")).unwrap();
        assert_eq!(t.len(), 2);
        assert!(t.contains("a") && t.contains("b"));
        assert!(tables_param(&[]).is_err());
        assert!(tables_param(&p("tables", "")).is_err());
        assert!(tables_param(&p("other", "a")).is_err());
        let many: Vec<String> = (0..=MAX_TABLES).map(|i| format!("t{i}")).collect();
        assert!(tables_param(&p("tables", &many.join(","))).is_err());
    }
}
