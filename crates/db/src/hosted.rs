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

use crate::auth::KeyStore;
use crate::compartment::{self, Pools, Secrets, Tasks, DRAIN_WAIT};
use crate::config::Config;
use crate::error::ApiError;
use crate::{admin, pg, AppState};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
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
    pub anchor: Arc<dyn haystash_gate::ManifestAnchor>,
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
/// Connections per compartment: `/v1`, admin API and sealer, Key Gate.
const V1_CONNECTIONS: usize = 4;
const ADMIN_CONNECTIONS: usize = 2;
const GATE_CONNECTIONS: usize = 2;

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
        let path = req.uri().path();
        let allowed = (path.starts_with("/admin/") || path.starts_with("/gate/admin/"))
            && clean_path(path);
        if !allowed {
            return not_found();
        }
        let (l, permit) = match self.enter(reference).await {
            Ok(entered) => entered,
            Err(resp) => return resp,
        };
        let Ok(token) = HeaderValue::from_str(&l.state.admin_token) else {
            return unavailable();
        };
        req.headers_mut().insert("x-admin-token", token);
        let resp = l.admin.clone().oneshot(req).await.unwrap_or_else(|e| match e {});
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
            match unloading {
                Some((l, tx)) => {
                    l.shutdown().await;
                    self.entries.lock().unwrap().remove(reference);
                    tx.send_replace(Some(Outcome::Retry));
                    tracing::info!("project {reference}: unloaded");
                    return;
                }
                None => {
                    let _ = wait.wait_for(Option::is_some).await;
                }
            }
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
        let (reference, path_and_query) = match mode {
            HostMode::Subdomain { domain } => {
                let Some(r) = ref_from_host(&req, domain) else {
                    return not_found();
                };
                let pq = req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str().to_string())
                    .unwrap_or_else(|| "/".into());
                (r, pq)
            }
            HostMode::Path => {
                let Some((r, rest)) = ref_from_path(req.uri()) else {
                    return not_found();
                };
                (r, rest)
            }
        };
        let path = path_and_query.split('?').next().unwrap_or("");
        if !public_path(path) {
            return not_found();
        }
        let Ok(uri) = path_and_query.parse::<Uri>() else {
            return not_found();
        };
        *req.uri_mut() = uri;
        let (l, permit) = match self.enter(&reference).await {
            Ok(entered) => entered,
            Err(resp) => return resp,
        };
        self.dir.touched(&reference);
        let too_large = || {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                format!("request bodies are limited to {} bytes", l.max_body),
            )
            .into_response()
        };
        let declared = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        if declared.is_some_and(|n| n > l.max_body) {
            return too_large();
        }
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, l.max_body).await else {
            return too_large();
        };
        let req = Request::from_parts(parts, Body::from(bytes));
        let mut resp = l.public.clone().oneshot(req).await.unwrap_or_else(|e| match e {});
        drop(permit);
        if matches!(mode, HostMode::Path) {
            under_prefix(&mut resp, &format!("/p/{reference}"));
        }
        resp
    }

    /// The loaded compartment of `reference` and a place among its requests in flight; or the
    /// response saying why not.
    async fn enter(&self, reference: &str) -> Result<(Arc<Loaded>, OwnedSemaphorePermit), Response> {
        for _ in 0..5 {
            let l = self.get(reference).await.map_err(|o| match o {
                Outcome::Paused => ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "project_paused",
                    "this project is paused",
                )
                .into_response(),
                Outcome::Unknown => not_found(),
                _ => unavailable(),
            })?;
            if l.lost.load(Ordering::SeqCst) {
                // Another server took this database's lock: stop serving it here.
                if let Some(me) = self.me.upgrade() {
                    let r = reference.to_string();
                    tokio::spawn(async move { me.unload(&r).await });
                }
                return Err(unavailable());
            }
            if l.closing.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
                continue;
            }
            match l.permits.clone().try_acquire_owned() {
                Ok(p) if !l.closing.load(Ordering::SeqCst) => {
                    *l.last_used.lock().unwrap() = Instant::now();
                    return Ok((l, p));
                }
                Ok(_) => continue,
                Err(_) if l.closing.load(Ordering::SeqCst) => continue,
                Err(_) => {
                    return Err(ApiError::new(
                        StatusCode::TOO_MANY_REQUESTS,
                        "rate_limited",
                        "too many requests to this project at once; wait for some to finish",
                    )
                    .into_response())
                }
            }
        }
        Err(unavailable())
    }

    /// The loaded compartment of `reference`, loading it (once, however many ask) when needed.
    async fn get(&self, reference: &str) -> Result<Arc<Loaded>, Outcome> {
        for _ in 0..5 {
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

    /// Remove `reference`'s entry if it is still the load `cancel` belongs to.
    fn forget_load(&self, reference: &str, cancel: &Arc<AtomicBool>) {
        let mut m = self.entries.lock().unwrap();
        if let Some(Entry::Loading { cancel: c, .. }) = m.get(reference) {
            if Arc::ptr_eq(c, cancel) {
                m.remove(reference);
            }
        }
    }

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
        let loaded = tokio::time::timeout(timeout, self.lookup_and_load(&reference, deadline)).await;
        let outcome = match loaded {
            Err(_) => {
                tracing::warn!(
                    "project {reference}: not loaded within {}s; its database may be asleep or unreachable",
                    timeout.as_secs_f32()
                );
                Outcome::Unavailable
            }
            Ok(Err(e)) => {
                tracing::warn!("project {reference}: cannot load: {e:#}");
                Outcome::Unavailable
            }
            Ok(Ok(None)) => Outcome::Paused,
            Ok(Ok(Some(Err(())))) => Outcome::Unknown,
            Ok(Ok(Some(Ok(l)))) => {
                let l = Arc::new(l);
                // Deleted or paused while loading? Then this load must not serve anything.
                let again =
                    tokio::time::timeout(Duration::from_secs(10), self.dir.lookup(&reference))
                        .await;
                let still = match again {
                    Ok(Ok(Lookup::Active(_))) => Outcome::Ready,
                    Ok(Ok(Lookup::Paused)) => Outcome::Paused,
                    Ok(Ok(Lookup::Unknown)) => Outcome::Unknown,
                    _ => Outcome::Unavailable,
                };
                let registered = still == Outcome::Ready && {
                    let mut m = self.entries.lock().unwrap();
                    // `cancel` is set under this lock, so an unload either saw `Ready` or
                    // cancelled this load.
                    !cancel.load(Ordering::SeqCst) && {
                        m.insert(reference.clone(), Entry::Ready(l.clone()));
                        true
                    }
                };
                if registered {
                    tracing::info!("project {reference}: loaded");
                    Outcome::Ready
                } else {
                    l.shutdown().await;
                    match still {
                        Outcome::Ready => Outcome::Retry,
                        other => other,
                    }
                }
            }
        };
        drop(guard);
        tx.send_replace(Some(outcome));
    }

    /// `None`: paused; `Some(Err(()))`: unknown.
    async fn lookup_and_load(
        &self,
        reference: &str,
        deadline: Instant,
    ) -> anyhow::Result<Option<Result<Loaded, ()>>> {
        let spec = match self.dir.lookup(reference).await? {
            Lookup::Active(spec) => spec,
            Lookup::Paused => return Ok(None),
            Lookup::Unknown => return Ok(Some(Err(()))),
        };
        let trust_proxy = self.trust_proxy.load(Ordering::SeqCst);
        Ok(Some(Ok(load_compartment(&spec, deadline, trust_proxy).await?)))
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
                let quiet = l.last_used.lock().unwrap().elapsed() >= self.idle_unload
                    && l.permits.available_permits() == l.max_in_flight as usize
                    && l.state.schema_lock.try_lock().is_ok();
                if quiet || l.lost.load(Ordering::SeqCst) {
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

/// Load one project: pools (few connections), its database reachable, its server lock, its
/// state ([`compartment::build`]) and tasks. Everything taken is given back on failure.
async fn load_compartment(
    spec: &ProjectSpec,
    deadline: Instant,
    trust_proxy: bool,
) -> anyhow::Result<Loaded> {
    let s = &spec.settings;
    let url = spec.database_url.as_str();
    let mut cfg = Config::new(url);
    cfg.trust_proxy = trust_proxy;
    cfg.origins = s
        .origins
        .iter()
        .map(|o| o.trim().trim_end_matches('/').to_string())
        .filter(|o| !o.is_empty())
        .collect();
    cfg.password_signin = s.password_signin;
    cfg.rate_per_sec = Some(if s.rate_per_sec.is_finite() {
        s.rate_per_sec.clamp(1.0, 10_000.0)
    } else {
        50.0
    });
    cfg.console = false;
    cfg.examples = false;
    cfg.statement_timeout = Some(Duration::from_millis(s.statement_timeout_ms.max(1)));
    cfg.startup_wait = deadline.saturating_duration_since(Instant::now());
    // No data directory: the secrets come from the control service, the service key record
    // lives in `hs_gate.service_key`.
    cfg.data_dir = PathBuf::new();
    if let Some(web) = std::env::var_os("HAYSTASH_WEB_DIR").filter(|w| !w.is_empty()) {
        cfg.web_dir = web.into();
    }
    let pools = Pools {
        pool: pg::sized_pool(url, V1_CONNECTIONS)?,
        admin: pg::sized_pool(url, ADMIN_CONNECTIONS)?,
        gate: pg::sized_pool(url, GATE_CONNECTIONS)?,
    };
    let kept = [pools.pool.clone(), pools.admin.clone(), pools.gate.clone()];
    let close = |kept: &[deadpool_postgres::Pool; 3]| kept.iter().for_each(|p| p.close());
    let ready = async {
        drop(pg::first_connection(&pools.pool, &pg::target(url), cfg.startup_wait).await?);
        take_lock(url, deadline).await
    }
    .await;
    let lock = match ready {
        Ok(lock) => lock,
        Err(e) => {
            close(&kept);
            return Err(e);
        }
    };
    let secrets = Secrets {
        master_key: spec.master_key,
        admin_token: spec.admin_token.clone(),
        key_store: KeyStore::Postgres,
        manifest_anchor: spec.anchor.clone(),
    };
    let state = match compartment::build(cfg, pools, secrets, None).await {
        Ok((state, _)) => state,
        Err(e) => {
            lock.release().await;
            close(&kept);
            return Err(e);
        }
    };
    let tasks = Tasks::spawn(&state, Some(lock));
    let public = crate::routes(state.clone(), false);
    let admin = Router::new()
        .nest("/admin", admin::router(state.clone()))
        .nest("/gate", state.gate.clone().router());
    let max_in_flight = s.max_in_flight.clamp(1, 100_000) as u32;
    Ok(Loaded {
        public,
        admin,
        lost: tasks.lost_flag(),
        tasks: tokio::sync::Mutex::new(tasks),
        permits: Arc::new(Semaphore::new(max_in_flight as usize)),
        max_in_flight,
        max_body: s.max_body_bytes.max(1),
        closing: AtomicBool::new(false),
        last_used: Mutex::new(Instant::now()),
        pools: kept,
        state,
    })
}

/// The project database's server lock (§4.1): one program serves a project at a time. Another
/// may be letting go of it (a restart), so it is tried again until `deadline`.
async fn take_lock(url: &str, deadline: Instant) -> anyhow::Result<pg::ServerLock> {
    loop {
        match pg::ServerLock::acquire(url).await {
            Ok(lock) => return Ok(lock),
            Err(_) if Instant::now() + Duration::from_millis(250) < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => return Err(e),
        }
    }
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

/// A project reference as it may appear in a host name or path: 1 to 63 of `a-z`, `0-9`, `-`.
fn valid_ref(r: &str) -> bool {
    (1..=63).contains(&r.len())
        && r
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `<ref>` of a request to `<ref>.<domain>`: from the `Host` header (or the URI's authority, for
/// HTTP/2), never from `X-Forwarded-Host` or the path.
fn ref_from_host(req: &Request, domain: &str) -> Option<String> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))?;
    let host = host.rsplit_once('@').map_or(host.as_str(), |(_, h)| h);
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let label = name.strip_suffix(&domain)?.strip_suffix('.')?;
    valid_ref(label).then(|| label.to_string())
}

/// `(<ref>, the rest with its query)` of `/p/<ref>/<rest>`.
fn ref_from_path(uri: &Uri) -> Option<(String, String)> {
    let rest = uri.path().strip_prefix("/p/")?;
    let (r, rest) = rest.split_once('/')?;
    if !valid_ref(r) {
        return None;
    }
    let rest = match uri.query() {
        Some(q) => format!("/{rest}?{q}"),
        None => format!("/{rest}"),
    };
    Some((r.to_string(), rest))
}

/// In path mode the project's routes answer below `/p/<ref>`: a redirect to an absolute path of
/// the project (`/sdk` → `/sdk/`) is moved under `prefix`.
fn under_prefix(resp: &mut Response, prefix: &str) {
    if !resp.status().is_redirection() {
        return;
    }
    let Some(loc) = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|l| l.to_str().ok())
        .filter(|l| l.starts_with('/') && !l.starts_with("//"))
    else {
        return;
    };
    if let Ok(v) = HeaderValue::from_str(&format!("{prefix}{loc}")) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
}

/// No `.`/`..` or empty segments, and no escaped dot, slash or backslash.
fn clean_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !(lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || path.contains('\\')
        || path.contains("//")
        || path.split('/').any(|s| s == "." || s == ".."))
}

/// What a project address serves: `/health`, `/v1/…`, `/gate/…` and `/gate/v1/…` (not their
/// admin routes), `/sdk/…`.
fn public_path(path: &str) -> bool {
    let under = |prefix: &str| path == prefix || path.starts_with(&format!("{prefix}/"));
    clean_path(path)
        && !under("/gate/admin")
        && !under("/gate/v1/admin")
        && (path == "/health" || under("/v1") || under("/gate") || under("/sdk"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_project_routes_are_public() {
        for yes in [
            "/health",
            "/v1/rows/notes",
            "/gate/v1/login",
            "/gate/login",
            "/sdk/",
            "/sdk/index.js",
        ] {
            assert!(public_path(yes), "{yes}");
        }
        for no in [
            "/",
            "/admin/overview",
            "/console/",
            "/gate/admin/users",
            "/gate/v1/admin/users",
            "/gate/admin",
            "/v1/../admin/overview",
            "/v1/%2e%2e/admin",
            "/gate//admin/users",
            "/healthz",
            "/journal/",
        ] {
            assert!(!public_path(no), "{no}");
        }
    }

    fn req(host: &str) -> Request {
        Request::builder()
            .uri("/v1/x")
            .header("host", host)
            .header("x-forwarded-host", "bbbb.example.com")
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn the_host_names_the_project() {
        let d = "example.com";
        assert_eq!(ref_from_host(&req("aaaa.example.com"), d).as_deref(), Some("aaaa"));
        assert_eq!(ref_from_host(&req("AAAA.Example.com:443"), d).as_deref(), Some("aaaa"));
        assert_eq!(ref_from_host(&req("aaaa.example.com."), d).as_deref(), Some("aaaa"));
        for none in ["example.com", "x.aaaa.example.com", "aaaaexample.com", "aaaa.other.com", ""] {
            assert_eq!(ref_from_host(&req(none), d), None, "{none}");
        }
    }

    #[test]
    fn path_mode_redirects_stay_under_the_project() {
        let mut r = axum::response::Redirect::permanent("/sdk/").into_response();
        under_prefix(&mut r, "/p/aaaa");
        assert_eq!(r.headers()[header::LOCATION], "/p/aaaa/sdk/");
        let mut r = axum::response::Redirect::permanent("//evil.example/").into_response();
        under_prefix(&mut r, "/p/aaaa");
        assert_eq!(r.headers()[header::LOCATION], "//evil.example/");
    }

    #[test]
    fn the_path_names_the_project_and_is_stripped() {
        let u = |s: &str| s.parse::<Uri>().unwrap();
        assert_eq!(
            ref_from_path(&u("/p/aaaa/v1/rows/x?limit=2")),
            Some(("aaaa".into(), "/v1/rows/x?limit=2".into()))
        );
        assert_eq!(ref_from_path(&u("/p/aaaa")), None);
        assert_eq!(ref_from_path(&u("/p/AA/v1")), None);
        assert_eq!(ref_from_path(&u("/v1/rows")), None);
    }
}
