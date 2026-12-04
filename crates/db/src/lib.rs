//! Haystash DB: a Postgres database with locked columns. See `docs/db/SPEC.md`.
//!
//! One process is one project: stock Postgres plus this server, which embeds the Key Gate
//! (`/gate`) and serves the data API (`/v1`), the admin API (`/admin`), the sealer and the
//! console's static files.

pub mod access;
pub mod admin;
pub mod auth;
pub mod catalog;
pub mod config;
pub mod data;
pub mod error;
pub mod keys;
pub mod lock;
pub mod manifest;
pub mod pg;
pub mod query;
pub mod schema;
pub mod sealer;
pub mod tls;
pub mod web;

pub use access::Access;
pub use auth::{Caller, ServiceKey};
pub use config::Config;
pub use error::ApiError;
pub use manifest::{
    advance_manifest, reconcile, reconcile_locked, schema_guard, Manifest, SchemaGuard,
};
pub use schema::{
    create_table, create_table_locked, rebuild_policies, set_access, set_access_locked, ColumnSpec,
};

use anyhow::Context;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_gate::ratelimit::{self, RateLimiter};
use haystash_gate::{Gate, GateConfig, GateOptions};
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};

/// Per-IP request rate for the Key Gate's routes.
const GATE_RATE_PER_SEC: f64 = 20.0;

/// Shared by every request. The admin API and the sealer add their own fields here.
pub struct AppState {
    pub cfg: Config,
    /// `/v1`'s connections (16).
    pub pool: deadpool_postgres::Pool,
    /// The admin API's and the sealer's connections (4); take them with [`pg::admin_conn`].
    pub admin_pool: deadpool_postgres::Pool,
    pub gate: Arc<Gate>,
    /// `p_…`, from `haystash.meta` (§4.2).
    pub project: String,
    /// This project's API roles, `hs_user_<id>` and `hs_anon_<id>` (§4.1).
    pub roles: pg::ApiRoles,
    pub admin_token: String,
    /// The stored record of the current service key; replaced on rotation.
    pub service_key: RwLock<ServiceKey>,
    /// The verified current manifest. Changed only by `advance_manifest`.
    pub(crate) manifest: RwLock<Manifest>,
    /// The per-address limit on `/v1` (§6).
    pub(crate) v1_limiter: RateLimiter,
    /// `/v1` requests in flight per client address (§6).
    pub(crate) v1_in_flight: InFlight,
    /// Held by every schema change, lock step and reconciliation; take it with
    /// [`schema_guard`].
    pub(crate) schema_lock: tokio::sync::Mutex<()>,
    /// The sealer's state (§5).
    pub sealer: sealer::Sealer,
    /// Failed admin-token attempts per address.
    pub(crate) admin_guard: admin::AdminGuard,
    /// Tables already warned about for altered policies, so the log says it once per table.
    pub(crate) policy_warned: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Wakes the background builder of owner indexes (§6) when one could not be built inline.
    pub(crate) owner_index_wanted: tokio::sync::Notify,
}

/// A started server.
pub struct Running {
    pub base_url: String,
    pub admin_token: String,
    /// The service key, only when it was created by this start (it is never stored).
    pub service_key: Option<String>,
    /// Whether the admin token was created by this start.
    pub new_admin_token: bool,
    pub state: Arc<AppState>,
    /// Set to stop serving: by [`Running::stop`], or when the server lock is lost.
    stop: tokio::sync::watch::Sender<bool>,
    /// Set by [`Running::stop`] once everything has drained: only then is the server lock
    /// released (§4.1).
    release: tokio::sync::watch::Sender<bool>,
    /// Turns true once the listener has stopped serving.
    served: tokio::sync::watch::Receiver<bool>,
    /// Another server took the database's server lock (§4.1).
    lock_lost: Arc<std::sync::atomic::AtomicBool>,
    server: Option<tokio::task::JoinHandle<()>>,
    sealer: Option<tokio::task::JoinHandle<()>>,
    indexes: Option<tokio::task::JoinHandle<()>>,
    lock: Option<tokio::task::JoinHandle<()>>,
}

/// How long [`Running::stop`] waits for `/v1` work whose client went away to end in Postgres.
const DRAIN_WAIT: std::time::Duration = std::time::Duration::from_secs(70);

impl Running {
    /// Stop accepting connections, let requests in flight finish (also `/v1` work whose client
    /// went away), stop the sealer after its current batch and the owner-index builder, and
    /// only then release the server lock (§4.1), so the next server never overlaps with this
    /// one; then close the pools.
    pub async fn stop(mut self) {
        self.stop.send_replace(true);
        self.state.sealer.shutdown();
        if let Some(server) = self.server.take() {
            let _ = server.await;
        }
        let drained = tokio::time::timeout(DRAIN_WAIT, self.state.v1_in_flight.drained()).await;
        if drained.is_err() {
            tracing::warn!("stopping with /v1 work still running in Postgres");
        }
        for task in [self.sealer.take(), self.indexes.take()]
            .into_iter()
            .flatten()
        {
            let _ = task.await;
        }
        self.release.send_replace(true);
        if let Some(lock) = self.lock.take() {
            let _ = lock.await;
        }
        self.state.pool.close();
        self.state.admin_pool.close();
        self.state.gate.close();
    }

    /// Resolves once the server has stopped serving: after [`Running::stop`], or on its own
    /// when the server lock was lost ([`Running::lock_lost`]).
    pub async fn stopped(&self) {
        let mut served = self.served.clone();
        let _ = served.wait_for(|done| *done).await;
    }

    /// Whether the server stopped because another server took the database's lock (§4.1). The
    /// binary then exits.
    pub fn lock_lost(&self) -> bool {
        self.lock_lost.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.state.sealer.shutdown();
        for task in [
            self.server.take(),
            self.sealer.take(),
            self.indexes.take(),
            self.lock.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
        }
    }
}

/// Start the server: the server lock (one server per database, §4.1), data directory and
/// secrets, Key Gate, Postgres bootstrap (§4.1, §4.2), manifest reconciliation (§3), policies
/// on every table (§4.3), then listen.
pub async fn start(cfg: Config) -> anyhow::Result<Running> {
    let pool = pg::pool(&cfg.database_url)?;
    let admin_pool = pg::admin_pool(&cfg.database_url)?;
    // Wait for Postgres (§1), then take the lock before anything is changed.
    drop(pg::first_connection(&pool, &pg::target(&cfg.database_url), cfg.startup_wait).await?);
    pg::warn_if_plain_and_remote(&cfg.database_url).await;
    let lock = pg::ServerLock::acquire(&cfg.database_url).await?;
    let mut running = match start_locked(cfg, pool, admin_pool).await {
        Ok(running) => running,
        Err(e) => {
            // Released now, so a start right after this failed one finds it free.
            lock.release().await;
            return Err(e);
        }
    };
    let (st, stop, lost) = (
        running.state.clone(),
        running.stop.clone(),
        running.lock_lost.clone(),
    );
    let release = running.release.subscribe();
    running.lock = Some(tokio::spawn(async move {
        if lock.hold(release).await == pg::LockEnd::Lost {
            lost.store(true, std::sync::atomic::Ordering::SeqCst);
            st.sealer.shutdown();
            stop.send_replace(true);
        }
    }));
    Ok(running)
}

/// [`start`] once the server lock is held.
async fn start_locked(
    cfg: Config,
    pool: deadpool_postgres::Pool,
    admin_pool: deadpool_postgres::Pool,
) -> anyhow::Result<Running> {
    let dir = cfg.data_dir.clone();
    config::create_data_dir(&dir)?;
    let (master, _) =
        config::load_or_create(
            &dir.join("gate.master.key"),
            || b64(&crypto::random::<32>()),
        )?;
    let master = unb64_fixed::<32>(&master)
        .ok()
        .context("gate.master.key is damaged; restore it from a backup")?;
    let (admin_token, new_admin_token) =
        config::load_or_create(&dir.join("admin.token"), || b64(&crypto::random::<24>()))?;
    let key_path = dir.join("service.key.hash");
    let (service_key, new_service_key) = match ServiceKey::load(&key_path)? {
        Some(record) => (record, None),
        None => {
            let (key, record) = ServiceKey::generate();
            record.save(&key_path)?;
            (record, Some(key))
        }
    };

    // The Key Gate keeps its tables in this database, schema `hs_gate`, sealed under the master
    // key from the data directory (§6). Its own small pool: it uses one connection at a time.
    let gate = Gate::open_with(
        GateConfig {
            pool: pg::gate_pool(&cfg.database_url)?,
            schema: haystash_gate::store::DEFAULT_SCHEMA.into(),
            master_key: master,
            admin_token: admin_token.clone(),
            services: vec![],
            witnesses: vec![],
            rate_per_sec: cfg.rate_per_sec.unwrap_or(GATE_RATE_PER_SEC),
            trust_forwarded: cfg.trust_proxy,
            max_deletes_ceiling: 20,
        },
        GateOptions {
            signups_per_hour: cfg.signups_per_hour,
            password_signin: cfg.password_signin,
            keeper: cfg.keeper,
        },
    )
    .await
    .context("cannot open the Key Gate's tables in Postgres (schema hs_gate)")?;
    // Upgrading from a release that kept the Key Gate in SQLite: its gate.db moves into
    // Postgres once, whole or not at all, and is renamed gate.db.migrated (SPEC §7). A gate.db that
    // cannot be moved stops the start.
    let gate_db = dir.join("gate.db");
    if let Some(report) = haystash_gate::migrate::upgrade_from_file(&gate_db, &gate)
        .await
        .with_context(|| {
            format!(
                "cannot move the Key Gate database {} into Postgres; nothing was changed",
                gate_db.display()
            )
        })?
    {
        tracing::info!(
            "moved the Key Gate from {} into Postgres ({} rows); the file is now gate.db.migrated",
            gate_db.display(),
            report.total()
        );
        if report.sessions_dropped {
            tracing::warn!("sessions from before device-bound sessions ended with the move; users sign in again");
        }
    }

    let (project, roles) =
        pg::bootstrap(&pool, &pg::target(&cfg.database_url), cfg.startup_wait).await?;
    let current = manifest::load(&gate, &project).await?;
    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        pool,
        admin_pool,
        gate,
        project,
        roles,
        admin_token: admin_token.clone(),
        service_key: RwLock::new(service_key),
        manifest: RwLock::new(current),
        v1_limiter: match cfg.rate_per_sec {
            Some(rate) => RateLimiter::new(rate, rate * 2.0, ratelimit::DEFAULT_CAPACITY),
            None => RateLimiter::new(V1_RATE_PER_SEC, V1_BURST, ratelimit::DEFAULT_CAPACITY),
        },
        v1_in_flight: InFlight::default(),
        schema_lock: tokio::sync::Mutex::new(()),
        sealer: sealer::Sealer::new(cfg.sealer_interval),
        admin_guard: admin::AdminGuard::default(),
        policy_warned: Default::default(),
        owner_index_wanted: tokio::sync::Notify::new(),
    });
    manifest::reconcile(&state)
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    schema::rebuild_all(&state).await?;

    let listener = tokio::net::TcpListener::bind((cfg.bind.as_str(), cfg.port))
        .await
        .with_context(|| format!("cannot listen on {}:{}", cfg.bind, cfg.port))?;
    let addr = listener.local_addr()?;
    // Seals what an earlier run left `locking`, then every interval (§5).
    let sealer = tokio::spawn(sealer::run(state.clone()));
    let app = router(state.clone());
    let (stop, mut signal) = tokio::sync::watch::channel(false);
    let (release, _) = tokio::sync::watch::channel(false);
    let (served_tx, served) = tokio::sync::watch::channel(false);
    // Owner indexes missing on tables made before the server indexed `owner`, or whose build
    // failed: built in the background, never before serving (§6).
    let indexes = tokio::spawn(schema::owner_indexes(state.clone(), stop.subscribe()));
    let server = tokio::spawn(async move {
        let serve = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = signal.wait_for(|s| *s).await;
        });
        if let Err(e) = serve.await {
            tracing::error!("server stopped: {e}");
        }
        served_tx.send_replace(true);
    });
    Ok(Running {
        base_url: format!("http://{addr}"),
        admin_token,
        service_key: new_service_key,
        new_admin_token,
        state,
        stop,
        release,
        served,
        lock_lost: Default::default(),
        server: Some(server),
        sealer: Some(sealer),
        indexes: Some(indexes),
        lock: None,
    })
}

/// Every route the server serves, in one place (§1).
///
/// Serve it with `into_make_service_with_connect_info::<SocketAddr>()`: the per-address rate
/// limits read the peer address from `ConnectInfo`, and without it every client shares one
/// bucket.
pub fn router(st: Arc<AppState>) -> Router {
    let gate = st.gate.clone();
    let v1 = data::router(st.clone())
        .merge(auth::router(st.clone()))
        .layer(middleware::from_fn_with_state(
            st.clone(),
            seal_on_first_request,
        ))
        .layer(middleware::from_fn_with_state(st.clone(), rate_limit))
        .layer(middleware::from_fn_with_state(st.clone(), manifest_header));
    Router::new()
        .route("/health", get(|| async { Json(json!({ "ok": true })) }))
        .nest("/v1", v1)
        .nest("/gate", gate.clone().router())
        // The client SDK calls the gate at `/gate/v1/…`, as every other Haystash app mounts it.
        .nest("/gate/v1", gate.router())
        // Behind the admin token, outside the `/v1` limit, never with CORS headers (§1).
        .nest("/admin", admin::router(st.clone()))
        .merge(web::router(st.clone()))
        .layer(middleware::from_fn_with_state(st, cors))
        .layer(middleware::from_fn(web::security_headers))
        .layer(middleware::from_fn(no_gate_directory))
}

/// The Key Gate's user directory hands any signed-in user anyone's public sealing key, and
/// nothing in this product uses it: not served, under either gate prefix (device review L9).
async fn no_gate_directory(req: Request, next: Next) -> Response {
    match req.uri().path() {
        "/gate/directory" | "/gate/v1/directory" => {
            ApiError::not_found("no such route").into_response()
        }
        _ => next.run(req).await,
    }
}

/// §5: a signed-in user's first `/v1` request after a lock started seals that user's Waiting
/// cells first. Nothing but a manifest read when no column is `locking`.
async fn seal_on_first_request(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    sealer::on_v1_request(&st, req.headers()).await;
    next.run(req).await
}

/// Requests per second per client address on `/v1`, and the burst allowed (§6), unless
/// `HAYSTASH_RATE_PER_SEC` sets the rate (bursts of twice that).
const V1_RATE_PER_SEC: f64 = 50.0;
const V1_BURST: f64 = 100.0;

/// `/v1` requests one client address may have in flight at once (§6).
const V1_IN_FLIGHT: usize = 8;

/// `/v1` requests in flight per client address. An address is listed only while it has some,
/// so the map holds at most as many entries as there are requests in flight.
#[derive(Default)]
pub(crate) struct InFlight {
    by_address: std::sync::Mutex<std::collections::HashMap<IpAddr, usize>>,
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
    async fn drained(&self) {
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
async fn rate_limit(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let ip = ratelimit::request_ip(&req, st.cfg.trust_proxy);
    if !st.v1_limiter.allow(ip) {
        return rate_limited("too many requests from this address; slow down");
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

/// Freshness (§3.2): every `/v1` response carries the current manifest version.
async fn manifest_header(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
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

/// CORS (§1): reflect an origin listed in `HAYSTASH_ORIGINS` (or any, with `*`) on `/v1` and
/// the gate's user routes; send no CORS headers at all anywhere else.
async fn cors(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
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
    let preflight = req.method() == Method::OPTIONS
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD);
    let mut res = if preflight {
        let mut res = StatusCode::NO_CONTENT.into_response();
        let h = res.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, apikey, content-type, x-haystash-manifest"),
        );
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        res
    } else {
        next.run(req).await
    };
    let h = res.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static(data::MANIFEST_HEADER),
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
