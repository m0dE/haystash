//! Haystash DB: a Postgres database with locked columns. See `docs/db/SPEC.md`.
//!
//! Self-hosted, one process is one project: stock Postgres plus this server, which embeds the
//! Key Gate (`/gate`) and serves the data API (`/v1`), the admin API (`/admin`), the sealer and
//! the console's static files. Hosted ([`hosted`]), one program serves many projects, each in a
//! compartment ([`compartment`]) loaded on demand.

pub mod access;
pub mod admin;
pub mod auth;
pub mod catalog;
pub mod compartment;
pub mod config;
pub mod data;
pub mod error;
pub mod hosted;
pub mod keys;
pub mod lock;
pub mod manifest;
mod middleware;
pub mod pg;
pub mod query;
pub mod schema;
pub mod sealer;
pub mod stream;
pub mod sync;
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

use middleware::InFlight;

use anyhow::Context;
use axum::middleware::{from_fn, from_fn_with_state};
use axum::routing::get;
use axum::{Json, Router};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_gate::ratelimit::RateLimiter;
use haystash_gate::Gate;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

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
    /// Where that record is stored.
    pub key_store: auth::KeyStore,
    /// Held by a rotation of the service key, so rotations take turns.
    pub(crate) key_rotation: tokio::sync::Mutex<()>,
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
    /// Offline tables: the cursor key and the open ping streams (§6.4).
    pub sync: sync::SyncState,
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
    /// The sealer, the owner-index builder and the server lock.
    tasks: compartment::Tasks,
    /// Turns true once the listener has stopped serving.
    served: tokio::sync::watch::Receiver<bool>,
    server: Option<tokio::task::JoinHandle<()>>,
}

impl Running {
    /// Stop accepting connections, let requests in flight finish (also `/v1` work whose client
    /// went away), stop the sealer after its current batch and the owner-index builder, and
    /// only then release the server lock (§4.1), so the next server never overlaps with this
    /// one; then close the pools.
    pub async fn stop(mut self) {
        self.tasks.stop_serving(&self.state);
        if let Some(server) = self.server.take() {
            let _ = server.await;
        }
        self.tasks.finish(&self.state).await;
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
        self.tasks.lost()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.state.sealer.shutdown();
        if let Some(server) = self.server.take() {
            server.abort();
        }
    }
}

/// Start the server: the server lock (one server per database, §4.1), data directory and
/// secrets, the project's state ([`compartment::build`]), then listen.
pub async fn start(cfg: Config) -> anyhow::Result<Running> {
    let pool = pg::pool(&cfg.database_url)?;
    let admin_pool = pg::admin_pool(&cfg.database_url)?;
    // Wait for Postgres (§1), then take the lock before anything is changed.
    drop(pg::first_connection(&pool, &pg::target(&cfg.database_url), cfg.startup_wait).await?);
    pg::warn_if_plain_and_remote(&cfg.database_url).await;
    let lock = pg::ServerLock::acquire(&cfg.database_url).await?;
    let started = async {
        let (state, service_key, new_admin_token) =
            start_locked(cfg.clone(), pool, admin_pool).await?;
        let listener = tokio::net::TcpListener::bind((cfg.bind.as_str(), cfg.port))
            .await
            .with_context(|| format!("cannot listen on {}:{}", cfg.bind, cfg.port))?;
        anyhow::Ok((state, service_key, new_admin_token, listener))
    }
    .await;
    let (state, service_key, new_admin_token, listener) = match started {
        Ok(started) => started,
        Err(e) => {
            // Released now, so a start right after this failed one finds it free.
            lock.release().await;
            return Err(e);
        }
    };
    let addr = listener.local_addr()?;
    let tasks = compartment::Tasks::spawn(&state, Some(lock));
    let app = router(state.clone());
    let mut signal = tasks.signal();
    let (served_tx, served) = tokio::sync::watch::channel(false);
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
        admin_token: state.admin_token.clone(),
        service_key,
        new_admin_token,
        state,
        tasks,
        served,
        server: Some(server),
    })
}

/// The project's state once the server lock is held, with its secrets from the data directory:
/// the state, the service key when made now, and whether the admin token was made now.
async fn start_locked(
    cfg: Config,
    pool: deadpool_postgres::Pool,
    admin_pool: deadpool_postgres::Pool,
) -> anyhow::Result<(Arc<AppState>, Option<String>, bool)> {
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
    let pools = compartment::Pools {
        gate: pg::gate_pool(&cfg.database_url)?,
        pool,
        admin: admin_pool,
    };
    let secrets = compartment::Secrets {
        master_key: master,
        admin_token,
        key_store: auth::KeyStore::File(dir.join("service.key.hash")),
        // The manifest's rollback anchor lives beside the master key, outside Postgres.
        manifest_anchor: Arc::new(haystash_gate::anchor::FileAnchor::new(
            dir.join("manifest.anchor"),
        )),
    };
    let (state, service_key) =
        compartment::build(cfg, pools, secrets, Some(dir.join("gate.db"))).await?;
    Ok((state, service_key, new_admin_token))
}

/// Every route the server serves, in one place (§1).
///
/// Serve it with `into_make_service_with_connect_info::<SocketAddr>()`: the per-address rate
/// limits read the peer address from `ConnectInfo`, and without it every client shares one
/// bucket.
pub fn router(st: Arc<AppState>) -> Router {
    routes(st, true)
}

/// The routes, with `/admin` or without (a hosted project's public address, whose admin routes
/// are reached only in-process, [`hosted::Compartments::admin`]).
pub(crate) fn routes(st: Arc<AppState>, with_admin: bool) -> Router {
    let gate = st.gate.clone();
    let v1 = data::router(st.clone())
        .merge(auth::router(st.clone()))
        .layer(from_fn_with_state(
            st.clone(),
            middleware::seal_on_first_request,
        ))
        .layer(from_fn_with_state(st.clone(), middleware::rate_limit))
        .layer(from_fn_with_state(st.clone(), middleware::manifest_header));
    let mut r = Router::new()
        .route("/health", get(|| async { Json(json!({ "ok": true })) }))
        .nest("/v1", v1)
        .nest("/gate", gate.clone().router())
        // The client SDK calls the gate at `/gate/v1/…`, as every other Haystash app mounts it.
        .nest("/gate/v1", gate.router());
    if with_admin {
        // Behind the admin token, outside the `/v1` limit, never with CORS headers (§1).
        r = r.nest("/admin", admin::router(st.clone()));
    }
    r.merge(web::router(st.clone()))
        .layer(from_fn_with_state(st, middleware::cors))
        .layer(from_fn(web::security_headers))
}
