//! Hosted mode: one program serves many projects, each in a compartment (its own [`AppState`],
//! pools and background tasks), loaded on its first request and unloaded when idle.
//!
//! - The host router ([`Compartments::public_router`]) is the only code that picks a compartment:
//!   by the request's host name (`<ref>.<domain>`, [`HostMode::Subdomain`]; `X-Forwarded-Host`
//!   and the path are never consulted) or by the path prefix `/p/<ref>/` ([`HostMode::Path`],
//!   the host is ignored). A project address serves only `/v1`, `/gate`, `/gate/v1`, `/sdk` and
//!   `/health`; never `/admin`, the Key Gate's admin routes or the console.
//! - The admin routes are reached only in-process ([`Compartments::admin`]), with the project's
//!   admin token added there.
//! - Loading is single-flight per project: concurrent first requests wait for one load. A load
//!   that fails or takes longer than the load timeout answers 503 `project_unavailable` and
//!   leaves nothing registered. A load finished after [`Compartments::unload`] was asked for, or
//!   after the directory stopped calling the project active, is shut down, never registered.
//! - Unloading waits for requests in flight, stops the sealer and the owner-index builder,
//!   releases the server lock and closes the pools.
//! - Per project: request rate (per client address, on `/v1` and the Key Gate), requests in
//!   flight, body size and statement timeout, from [`ProjectSettings`].

mod load;
mod routing;

use crate::compartment::{Tasks, DRAIN_WAIT};
use crate::error::ApiError;
use crate::AppState;
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tower::ServiceExt;

pub use haystash_gate::ManifestAnchor;

/// Everything a compartment needs to load one project. `Debug` hides the secrets.
#[derive(Clone)]
pub struct ProjectSpec {
    pub reference: String,
    pub database_url: String,
    pub master_key: [u8; 32],
    pub admin_token: String,
    pub settings: ProjectSettings,
    /// Where the project's Key Gate keeps its manifest anchor, outside the project's database
    /// (Haystash Cloud: the control database).
    pub anchor: Arc<dyn ManifestAnchor>,
}

impl std::fmt::Debug for ProjectSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectSpec")
            .field("reference", &self.reference)
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// A project's per-compartment settings (the control service stores them as JSON).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectSettings {
    /// Allowed app origins (CORS on `/v1` and `/gate`).
    pub origins: Vec<String>,
    /// Password sign-in for app users (off for apps with their own sign-in, using tickets).
    pub password_signin: bool,
    /// Requests per second per client address on `/v1` and the Key Gate (1 to 10000), bursts of
    /// twice that.
    pub rate_per_sec: f64,
    /// Requests the project may have in flight at once; more answer 429.
    pub max_in_flight: usize,
    /// The most a `/v1` statement may run.
    pub statement_timeout_ms: u64,
    /// The largest request body on a project address; larger answer 413.
    pub max_body_bytes: usize,
}

impl Default for ProjectSettings {
    fn default() -> Self {
        ProjectSettings {
            origins: Vec::new(),
            password_signin: true,
            rate_per_sec: 50.0,
            max_in_flight: 32,
            statement_timeout_ms: 10_000,
            max_body_bytes: 1 << 20,
        }
    }
}

#[derive(Debug)]
pub enum Lookup {
    Active(ProjectSpec),
    /// Paused (by its owner, the operator, a limit, or a suspended account): 503 `project_paused`.
    Paused,
    /// No such project, or deleted: 404.
    Unknown,
}

/// Where compartments learn about projects (the control service).
#[async_trait]
pub trait ProjectDirectory: Send + Sync {
    async fn lookup(&self, reference: &str) -> anyhow::Result<Lookup>;
    /// Called on every request a compartment serves, for idle tracking and usage.
    fn touched(&self, reference: &str);
}

/// How project addresses look.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMode {
    /// `<ref>.<domain>`.
    Subdomain { domain: String },
    /// `/p/<ref>/…` on any host (local runs and previews).
    Path,
}

/// How long a load may take (waking a sleeping database included) before the request gets 503.
const LOAD_TIMEOUT: Duration = Duration::from_secs(20);
/// A pooled connection unused this long is closed, so a quiet project's database can sleep.
const IDLE_CONNECTION: Duration = Duration::from_secs(60);
/// How long a load waits for the directory to confirm the project is still active.
const RECHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// Rounds of looking for a compartment (a load or an unload may end in between) before 503.
const ATTEMPTS: usize = 5;

/// One loaded project.
struct Loaded {
    state: Arc<AppState>,
    /// `/v1`, `/gate`, `/gate/v1`, `/sdk`, `/health` (no `/admin`, no console).
    public: Router,
    /// `/admin` and the Key Gate's routes (only `/gate/admin/…` is let through), in-process only.
    admin: Router,
    tasks: tokio::sync::Mutex<Tasks>,
    lost: Arc<AtomicBool>,
    permits: Arc<Semaphore>,
    max_in_flight: u32,
    max_body: usize,
    /// Set (under the registry's lock) when unloading starts; no new request enters after.
    closing: AtomicBool,
    last_used: Mutex<Instant>,
    pools: [deadpool_postgres::Pool; 3],
}

impl Loaded {
    /// Wait for requests in flight (up to `DRAIN_WAIT`), then stop the tasks and close the pools.
    async fn shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let drained = tokio::time::timeout(
            DRAIN_WAIT,
            self.permits.clone().acquire_many_owned(self.max_in_flight),
        )
        .await;
        if drained.is_err() {
            tracing::warn!(
                "project compartment {}: unloading with requests still in flight",
                self.state.project
            );
        }
        self.tasks.lock().await.finish(&self.state).await;
    }

    fn closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// No request in flight, none for `idle`, and no schema change or lock step running.
    fn idle_for(&self, idle: Duration) -> bool {
        self.last_used.lock().unwrap().elapsed() >= idle
            && self.permits.available_permits() == self.max_in_flight as usize
            && self.state.schema_lock.try_lock().is_ok()
    }
}

/// What a load or an unload ended in, for the requests waiting on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Ready,
    Paused,
    Unknown,
    Unavailable,
    /// Look again (the load was cancelled, or an unload finished).
    Retry,
}

enum Entry {
    Loading {
        /// Set by an unload while loading: the load must not be registered.
        cancel: Arc<AtomicBool>,
        done: watch::Receiver<Option<Outcome>>,
    },
    Ready(Arc<Loaded>),
    Unloading(watch::Receiver<Option<Outcome>>),
}

/// What the directory said about a project, and its compartment when it is active.
enum Found {
    Loaded(Loaded),
    Paused,
    Unknown,
}

/// Why a request does not enter a project's compartment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// 503 `project_paused`.
    Paused,
    /// 404 `not_found`.
    Unknown,
    /// 503 `project_unavailable`.
    Unavailable,
    /// 429 `rate_limited`: every place among the project's requests in flight is taken.
    Full,
}

impl From<Outcome> for Refusal {
    fn from(o: Outcome) -> Self {
        match o {
            Outcome::Paused => Refusal::Paused,
            Outcome::Unknown => Refusal::Unknown,
            _ => Refusal::Unavailable,
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Refusal::Paused => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "project_paused",
                "this project is paused",
            )
            .into_response(),
            Refusal::Unknown => not_found(),
            Refusal::Unavailable => unavailable(),
            Refusal::Full => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests to this project at once; wait for some to finish",
            )
            .into_response(),
        }
    }
}

/// The registry of loaded projects, and the router that serves them.
pub struct Compartments {
    me: Weak<Compartments>,
    dir: Arc<dyn ProjectDirectory>,
    idle_unload: Duration,
    load_timeout: Mutex<Duration>,
    /// Compartments take the client's address from `X-Forwarded-For` ([`Self::set_trust_proxy`]).
    trust_proxy: AtomicBool,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Compartments {
    /// Compartments answering from `dir`; one unused for `idle_unload` (no request in flight, no
    /// schema change or lock step running) is unloaded.
    pub fn new(dir: Arc<dyn ProjectDirectory>, idle_unload: Duration) -> Arc<Self> {
        let me = Arc::new_cyclic(|me| Compartments {
            me: me.clone(),
            dir,
            idle_unload,
            load_timeout: Mutex::new(LOAD_TIMEOUT),
            trust_proxy: AtomicBool::new(false),
            entries: Mutex::new(HashMap::new()),
        });
        let weak = Arc::downgrade(&me);
        let tick = (idle_unload / 4).clamp(Duration::from_millis(50), Duration::from_secs(15));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(me) = weak.upgrade() else { break };
                me.reap().await;
            }
        });
        me
    }

    /// How long a load may take before its requests get 503 `project_unavailable` (20 s).
    pub fn set_load_timeout(&self, timeout: Duration) {
        *self.load_timeout.lock().unwrap() = timeout;
    }

    /// Behind a reverse proxy that sets `X-Forwarded-For` (and overwrites what the client sent):
    /// the per-address limits of compartments loaded from now on (request rate, password checks,
    /// sign-ups, change streams) count the address it names, not the proxy's, which would put
    /// every client of a project in one bucket. Off by default (the peer address).
    pub fn set_trust_proxy(&self, on: bool) {
        self.trust_proxy.store(on, Ordering::SeqCst);
    }

    /// The router for project addresses, in `mode`. Serve it with
    /// `into_make_service_with_connect_info::<SocketAddr>()` (per-address limits).
    pub fn public_router(self: &Arc<Self>, mode: HostMode) -> Router {
        let me = self.clone();
        Router::new().fallback(move |req: Request| {
            let me = me.clone();
            let mode = mode.clone();
            async move { me.public(&mode, req).await }
        })
    }

    /// An in-process call to project `reference`'s `/admin/…` or `/gate/admin/…` routes, with its
    /// admin token added (any given is replaced). Loads the compartment when needed.
    pub async fn admin(&self, reference: &str, mut req: Request) -> Response {
        if !routing::admin_path(req.uri().path()) {
            return not_found();
        }
        let (l, permit) = match self.enter(reference).await {
            Ok(entered) => entered,
            Err(refused) => return refused.into_response(),
        };
        let Ok(token) = HeaderValue::from_str(&l.state.admin_token) else {
            return unavailable();
        };
        req.headers_mut().insert("x-admin-token", token);
        let resp = l
            .admin
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|e| match e {});
        drop(permit);
        resp
    }

    /// Unload project `reference` (after a pause, a delete or a settings change): a load in
    /// progress is cancelled (it will not be registered); a loaded compartment takes no new
    /// requests, finishes those in flight, stops its tasks and closes its pools. Returns once
    /// nothing of the project is loaded.
    pub async fn unload(&self, reference: &str) {
        loop {
            let (mut wait, unloading) = {
                let mut m = self.entries.lock().unwrap();
                match m.get(reference) {
                    None => return,
                    Some(Entry::Loading { cancel, done }) => {
                        cancel.store(true, Ordering::SeqCst);
                        (done.clone(), None)
                    }
                    Some(Entry::Unloading(done)) => (done.clone(), None),
                    Some(Entry::Ready(l)) => {
                        let l = l.clone();
                        l.closing.store(true, Ordering::SeqCst);
                        let (tx, rx) = watch::channel(None);
                        m.insert(reference.to_string(), Entry::Unloading(rx.clone()));
                        (rx, Some((l, tx)))
                    }
                }
            };
            let Some((l, tx)) = unloading else {
                // A load or another unload is under way: look again once it has ended.
                let _ = wait.wait_for(Option::is_some).await;
                continue;
            };
            l.shutdown().await;
            self.entries.lock().unwrap().remove(reference);
            tx.send_replace(Some(Outcome::Retry));
            tracing::info!("project {reference}: unloaded");
            return;
        }
    }

    /// The references loaded now.
    pub async fn loaded(&self) -> Vec<String> {
        let m = self.entries.lock().unwrap();
        let mut refs: Vec<String> = m
            .iter()
            .filter(|(_, e)| matches!(e, Entry::Ready(_)))
            .map(|(r, _)| r.clone())
            .collect();
        refs.sort();
        refs
    }

    // ---- Serving --------------------------------------------------------------------------

    async fn public(&self, mode: &HostMode, mut req: Request) -> Response {
        let Some((reference, uri)) = routing::project_target(mode, &req) else {
            return not_found();
        };
        *req.uri_mut() = uri;
        let (l, permit) = match self.enter(&reference).await {
            Ok(entered) => entered,
            Err(refused) => return refused.into_response(),
        };
        self.dir.touched(&reference);
        let Some(req) = limit_body(req, l.max_body).await else {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!("request bodies are limited to {} bytes", l.max_body),
            )
            .into_response();
        };
        let mut resp = l
            .public
            .clone()
            .oneshot(req)
            .await
            .unwrap_or_else(|e| match e {});
        drop(permit);
        if matches!(mode, HostMode::Path) {
            routing::under_prefix(&mut resp, &format!("/p/{reference}"));
        }
        resp
    }

    /// The loaded compartment of `reference` and a place among its requests in flight; or why
    /// not.
    async fn enter(&self, reference: &str) -> Result<(Arc<Loaded>, OwnedSemaphorePermit), Refusal> {
        for _ in 0..ATTEMPTS {
            let l = self.get(reference).await.map_err(Refusal::from)?;
            if l.lost.load(Ordering::SeqCst) {
                // Another server took this database's lock: stop serving it here.
                if let Some(me) = self.me.upgrade() {
                    let r = reference.to_string();
                    tokio::spawn(async move { me.unload(&r).await });
                }
                return Err(Refusal::Unavailable);
            }
            if l.closing() {
                tokio::task::yield_now().await;
                continue;
            }
            match l.permits.clone().try_acquire_owned() {
                Ok(p) if !l.closing() => {
                    *l.last_used.lock().unwrap() = Instant::now();
                    return Ok((l, p));
                }
                Ok(_) => continue,
                Err(_) if l.closing() => continue,
                Err(_) => return Err(Refusal::Full),
            }
        }
        Err(Refusal::Unavailable)
    }

    /// The loaded compartment of `reference`, loading it (once, however many ask) when needed.
    async fn get(&self, reference: &str) -> Result<Arc<Loaded>, Outcome> {
        for _ in 0..ATTEMPTS {
            let mut done = {
                let mut m = self.entries.lock().unwrap();
                match m.get(reference) {
                    Some(Entry::Ready(l)) => return Ok(l.clone()),
                    Some(Entry::Loading { done, .. }) | Some(Entry::Unloading(done)) => {
                        done.clone()
                    }
                    None => {
                        let Some(me) = self.me.upgrade() else {
                            return Err(Outcome::Unavailable);
                        };
                        let (tx, rx) = watch::channel(None);
                        let cancel = Arc::new(AtomicBool::new(false));
                        m.insert(
                            reference.to_string(),
                            Entry::Loading {
                                cancel: cancel.clone(),
                                done: rx.clone(),
                            },
                        );
                        // Its own task: a request that goes away does not abandon the load.
                        tokio::spawn(me.load(reference.to_string(), cancel, tx));
                        rx
                    }
                }
            };
            let outcome = match done.wait_for(Option::is_some).await {
                Ok(o) => o.unwrap_or(Outcome::Retry),
                Err(_) => Outcome::Retry,
            };
            match outcome {
                Outcome::Ready | Outcome::Retry => continue,
                other => return Err(other),
            }
        }
        Err(Outcome::Unavailable)
    }

    // ---- Loading and unloading ------------------------------------------------------------

    /// Remove `reference`'s entry if it is still the load `cancel` belongs to.
    fn forget_load(&self, reference: &str, cancel: &Arc<AtomicBool>) {
        let mut m = self.entries.lock().unwrap();
        if let Some(Entry::Loading { cancel: c, .. }) = m.get(reference) {
            if Arc::ptr_eq(c, cancel) {
                m.remove(reference);
            }
        }
    }

    /// Load `reference` within the load timeout and register it unless cancelled; then tell the
    /// requests waiting on `tx` how it ended.
    async fn load(
        self: Arc<Self>,
        reference: String,
        cancel: Arc<AtomicBool>,
        tx: watch::Sender<Option<Outcome>>,
    ) {
        // Whatever happens (even a panic), the entry does not outlive this task as `Loading`.
        struct Guard<'a>(&'a Compartments, &'a str, &'a Arc<AtomicBool>);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                self.0.forget_load(self.1, self.2);
            }
        }
        let guard = Guard(&self, &reference, &cancel);
        let timeout = *self.load_timeout.lock().unwrap();
        let deadline = Instant::now() + timeout;
        let found = tokio::time::timeout(timeout, self.lookup_and_load(&reference, deadline)).await;
        let outcome = match found {
            Err(_) => {
                tracing::warn!(
                    "project {reference}: not loaded within {}s; its database may be asleep or \
                     unreachable",
                    timeout.as_secs_f32()
                );
                Outcome::Unavailable
            }
            Ok(Err(e)) => {
                tracing::warn!("project {reference}: cannot load: {e:#}");
                Outcome::Unavailable
            }
            Ok(Ok(Found::Paused)) => Outcome::Paused,
            Ok(Ok(Found::Unknown)) => Outcome::Unknown,
            Ok(Ok(Found::Loaded(l))) => self.register(&reference, &cancel, Arc::new(l)).await,
        };
        drop(guard);
        tx.send_replace(Some(outcome));
    }

    async fn lookup_and_load(&self, reference: &str, deadline: Instant) -> anyhow::Result<Found> {
        let spec = match self.dir.lookup(reference).await? {
            Lookup::Active(spec) => spec,
            Lookup::Paused => return Ok(Found::Paused),
            Lookup::Unknown => return Ok(Found::Unknown),
        };
        let trust_proxy = self.trust_proxy.load(Ordering::SeqCst);
        let loaded = load::load_compartment(&spec, deadline, trust_proxy).await?;
        Ok(Found::Loaded(loaded))
    }

    /// Register a finished load, unless the project was deleted or paused while it loaded (the
    /// directory is asked again) or an unload cancelled it: then it is shut down instead.
    async fn register(&self, reference: &str, cancel: &AtomicBool, l: Arc<Loaded>) -> Outcome {
        let again = tokio::time::timeout(RECHECK_TIMEOUT, self.dir.lookup(reference)).await;
        let still = match again {
            Ok(Ok(Lookup::Active(_))) => Outcome::Ready,
            Ok(Ok(Lookup::Paused)) => Outcome::Paused,
            Ok(Ok(Lookup::Unknown)) => Outcome::Unknown,
            _ => Outcome::Unavailable,
        };
        let registered = still == Outcome::Ready && {
            let mut m = self.entries.lock().unwrap();
            // `cancel` is set under this lock, so an unload either saw `Ready` or cancelled this
            // load.
            !cancel.load(Ordering::SeqCst) && {
                m.insert(reference.to_string(), Entry::Ready(l.clone()));
                true
            }
        };
        if registered {
            tracing::info!("project {reference}: loaded");
            return Outcome::Ready;
        }
        l.shutdown().await;
        match still {
            Outcome::Ready => Outcome::Retry,
            other => other,
        }
    }

    /// Unload compartments idle for `idle_unload` (or whose server lock was lost); close pooled
    /// connections idle for a minute.
    async fn reap(&self) {
        let mut idle = Vec::new();
        let mut all = Vec::new();
        {
            let m = self.entries.lock().unwrap();
            for (r, e) in m.iter() {
                let Entry::Ready(l) = e else { continue };
                if l.idle_for(self.idle_unload) || l.lost.load(Ordering::SeqCst) {
                    idle.push(r.clone());
                }
                all.push(l.clone());
            }
        }
        for l in &all {
            for p in &l.pools {
                p.retain(|_, m| m.last_used() < IDLE_CONNECTION);
            }
        }
        drop(all);
        for r in idle {
            self.unload(&r).await;
        }
    }
}

/// The request with its body read, if that is at most `max` bytes (by its declared length, then
/// by what arrives).
async fn limit_body(req: Request, max: usize) -> Option<Request> {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > max) {
        return None;
    }
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, max).await.ok()?;
    Some(Request::from_parts(parts, Body::from(bytes)))
}

fn not_found() -> Response {
    ApiError::not_found("no such project or route").into_response()
}

fn unavailable() -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "project_unavailable",
        "this project cannot be reached right now; try again shortly",
    )
    .into_response()
}
