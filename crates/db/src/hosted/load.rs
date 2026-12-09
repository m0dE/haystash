//! Loading one project into a compartment: its configuration from [`ProjectSettings`], its
//! pools, its server lock, its state and its tasks.

use super::{Loaded, ProjectSettings, ProjectSpec};
use crate::auth::KeyStore;
use crate::compartment::{self, Pools, Secrets, Tasks};
use crate::config::Config;
use crate::{admin, pg};
use axum::Router;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// Connections per compartment: `/v1`, admin API and sealer, Key Gate.
const V1_CONNECTIONS: usize = 4;
const ADMIN_CONNECTIONS: usize = 2;
const GATE_CONNECTIONS: usize = 2;
/// The request rate used when a project's setting is not a number.
const DEFAULT_RATE_PER_SEC: f64 = 50.0;
/// How long to wait between attempts at a server lock another program is letting go of.
const LOCK_RETRY: Duration = Duration::from_millis(250);

/// A project's configuration: the defaults, with its settings applied (each kept within its
/// bounds), never a console or the examples, and no data directory (the secrets come from the
/// control service; the service key record lives in `hs_gate.service_key`).
fn project_config(spec: &ProjectSpec, deadline: Instant, trust_proxy: bool) -> Config {
    let s = &spec.settings;
    let mut cfg = Config::new(spec.database_url.as_str());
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
        DEFAULT_RATE_PER_SEC
    });
    cfg.console = false;
    cfg.examples = false;
    cfg.statement_timeout = Some(Duration::from_millis(s.statement_timeout_ms.max(1)));
    cfg.startup_wait = deadline.saturating_duration_since(Instant::now());
    cfg.data_dir = PathBuf::new();
    if let Some(web) = std::env::var_os("HAYSTASH_WEB_DIR").filter(|w| !w.is_empty()) {
        cfg.web_dir = web.into();
    }
    cfg
}

/// Load one project: pools (few connections), its database reachable, its server lock, its
/// state ([`compartment::build`]) and tasks. Everything taken is given back on failure.
pub(super) async fn load_compartment(
    spec: &ProjectSpec,
    deadline: Instant,
    trust_proxy: bool,
) -> anyhow::Result<Loaded> {
    let url = spec.database_url.as_str();
    let cfg = project_config(spec, deadline, trust_proxy);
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
    Ok(loaded(state, tasks, &spec.settings, kept))
}

/// A started compartment: its routers and its limits from `settings`.
fn loaded(
    state: Arc<crate::AppState>,
    tasks: Tasks,
    settings: &ProjectSettings,
    pools: [deadpool_postgres::Pool; 3],
) -> Loaded {
    let public = crate::routes(state.clone(), false);
    let admin = Router::new()
        .nest("/admin", admin::router(state.clone()))
        .nest("/gate", state.gate.clone().router());
    let max_in_flight = settings.max_in_flight.clamp(1, 100_000) as u32;
    Loaded {
        public,
        admin,
        lost: tasks.lost_flag(),
        tasks: tokio::sync::Mutex::new(tasks),
        permits: Arc::new(Semaphore::new(max_in_flight as usize)),
        max_in_flight,
        max_body: settings.max_body_bytes.max(1),
        closing: AtomicBool::new(false),
        last_used: Mutex::new(Instant::now()),
        pools,
        state,
    }
}

/// The project database's server lock (§4.1): one program serves a project at a time. Another
/// may be letting go of it (a restart), so it is tried again until `deadline`.
async fn take_lock(url: &str, deadline: Instant) -> anyhow::Result<pg::ServerLock> {
    loop {
        match pg::ServerLock::acquire(url).await {
            Ok(lock) => return Ok(lock),
            Err(_) if Instant::now() + LOCK_RETRY < deadline => {
                tokio::time::sleep(LOCK_RETRY).await;
            }
            Err(e) => return Err(e),
        }
    }
}
