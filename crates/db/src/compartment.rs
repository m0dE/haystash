//! A compartment: one project's state ([`AppState`]) and its background tasks (the sealer, the
//! owner-index builder, the server lock), apart from listening on a port. Self-hosted, one
//! compartment serves on its own port ([`crate::start`]); hosted, many are loaded and unloaded by
//! [`crate::hosted::Compartments`].

use crate::auth::{KeyStore, ServiceKey};
use crate::config::Config;
use crate::{admin, manifest, pg, schema, sealer, AppState, InFlight};
use anyhow::Context;
use haystash_gate::ratelimit::{self, RateLimiter};
use haystash_gate::{Gate, GateConfig, GateOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Per-IP request rate for the Key Gate's routes.
const GATE_RATE_PER_SEC: f64 = 20.0;

/// Requests per second per client address on `/v1`, and the burst allowed (§6), unless
/// `HAYSTASH_RATE_PER_SEC` sets the rate (bursts of twice that).
const V1_RATE_PER_SEC: f64 = 50.0;
const V1_BURST: f64 = 100.0;

/// How long stopping waits for `/v1` work whose client went away to end in Postgres.
pub(crate) const DRAIN_WAIT: Duration = Duration::from_secs(70);

/// A project's secrets, from the data directory (self-hosted) or the control service (hosted).
pub(crate) struct Secrets {
    pub master_key: [u8; 32],
    pub admin_token: String,
    pub key_store: KeyStore,
    /// Where the Key Gate anchors its newest manifest, outside this project's database
    /// (`haystash_gate::anchor`).
    pub manifest_anchor: Arc<dyn haystash_gate::ManifestAnchor>,
}

/// The connections of one compartment.
pub(crate) struct Pools {
    /// `/v1`'s.
    pub pool: deadpool_postgres::Pool,
    /// The admin API's and the sealer's.
    pub admin: deadpool_postgres::Pool,
    /// The Key Gate's.
    pub gate: deadpool_postgres::Pool,
}

/// Build a project's state on Postgres that is reachable, with the server lock held: Key Gate
/// (schema `hs_gate`), the move of an old `gate.db` (`upgrade_from`, self-hosted only), the
/// service key record, Postgres bootstrap (§4.1, §4.2), manifest reconciliation (§3) and the
/// policies on every table (§4.3). Returns the state and the service key when it was made now.
pub(crate) async fn build(
    cfg: Config,
    pools: Pools,
    secrets: Secrets,
    upgrade_from: Option<PathBuf>,
) -> anyhow::Result<(Arc<AppState>, Option<String>)> {
    let gate = open_gate(&cfg, pools.gate, &secrets).await?;
    if let Some(gate_db) = upgrade_from {
        upgrade_gate_db(&gate_db, &gate).await?;
    }
    let (service_key, new_service_key): (ServiceKey, Option<String>) = secrets
        .key_store
        .load_or_create(&pools.admin)
        .await
        .context("cannot read or store the service key record")?;

    let (project, roles) = pg::bootstrap(
        &pools.pool,
        &pg::target(&cfg.database_url),
        cfg.startup_wait,
    )
    .await?;
    let current = manifest::load(&gate, &project).await?;
    let state = Arc::new(AppState {
        cfg: cfg.clone(),
        pool: pools.pool,
        admin_pool: pools.admin,
        gate,
        project,
        roles,
        admin_token: secrets.admin_token,
        service_key: RwLock::new(service_key),
        key_store: secrets.key_store,
        key_rotation: tokio::sync::Mutex::new(()),
        manifest: RwLock::new(current),
        v1_limiter: v1_limiter(&cfg),
        v1_in_flight: InFlight::default(),
        schema_lock: tokio::sync::Mutex::new(()),
        sealer: sealer::Sealer::new(cfg.sealer_interval),
        admin_guard: admin::AdminGuard::default(),
        policy_warned: Default::default(),
        owner_index_wanted: tokio::sync::Notify::new(),
        sync: crate::sync::SyncState::new(&secrets.master_key),
    });
    manifest::reconcile(&state)
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.message))?;
    schema::rebuild_all(&state).await?;
    Ok((state, new_service_key))
}

/// The Key Gate, which keeps its tables in this database, schema `hs_gate`, sealed under the
/// master key (§6). Its own small pool: it uses one connection at a time.
async fn open_gate(
    cfg: &Config,
    pool: deadpool_postgres::Pool,
    secrets: &Secrets,
) -> anyhow::Result<Arc<Gate>> {
    Gate::open_with(
        GateConfig {
            pool,
            schema: haystash_gate::store::DEFAULT_SCHEMA.into(),
            master_key: secrets.master_key,
            admin_token: secrets.admin_token.clone(),
            rate_per_sec: cfg.rate_per_sec.unwrap_or(GATE_RATE_PER_SEC),
            trust_forwarded: cfg.trust_proxy,
            max_deletes_ceiling: 20,
            manifest_anchor: secrets.manifest_anchor.clone(),
        },
        GateOptions {
            signups_per_hour: cfg.signups_per_hour,
            password_signin: cfg.password_signin,
            keeper: cfg.keeper,
        },
    )
    .await
    .context("cannot open the Key Gate's tables in Postgres (schema hs_gate)")
}

/// Upgrading from a release that kept the Key Gate in SQLite: its `gate.db` moves into Postgres
/// once, whole or not at all, and is renamed `gate.db.migrated` (SPEC §7). A `gate.db` that
/// cannot be moved stops the start.
async fn upgrade_gate_db(gate_db: &Path, gate: &Gate) -> anyhow::Result<()> {
    let moved = haystash_gate::migrate::upgrade_from_file(gate_db, gate)
        .await
        .with_context(|| {
            format!(
                "cannot move the Key Gate database {} into Postgres; nothing was changed",
                gate_db.display()
            )
        })?;
    if let Some(report) = moved {
        tracing::info!(
            "moved the Key Gate from {} into Postgres ({} rows); the file is now gate.db.migrated",
            gate_db.display(),
            report.total()
        );
        if report.sessions_dropped {
            tracing::warn!(
                "sessions from before device-bound sessions ended with the move; users sign in \
                 again"
            );
        }
    }
    Ok(())
}

/// `/v1`'s per-address limit (§6): `HAYSTASH_RATE_PER_SEC` with bursts of twice that, else the
/// default rate and burst.
fn v1_limiter(cfg: &Config) -> RateLimiter {
    match cfg.rate_per_sec {
        Some(rate) => RateLimiter::new(rate, rate * 2.0, ratelimit::DEFAULT_CAPACITY),
        None => RateLimiter::new(V1_RATE_PER_SEC, V1_BURST, ratelimit::DEFAULT_CAPACITY),
    }
}

/// A compartment's background tasks: the sealer (§5), the owner-index builder (§6) and, when
/// given one, the server lock (§4.1).
pub(crate) struct Tasks {
    /// Set to stop serving: on [`Tasks::finish`], or when the server lock is lost.
    stop: watch::Sender<bool>,
    /// Set by [`Tasks::finish`] once everything has drained: only then is the server lock
    /// released (§4.1).
    release: watch::Sender<bool>,
    /// Another server took the database's server lock.
    lost: Arc<AtomicBool>,
    sealer: Option<JoinHandle<()>>,
    indexes: Option<JoinHandle<()>>,
    /// Offline tables' maintenance (§6.4.3).
    maintenance: Option<JoinHandle<()>>,
    lock: Option<JoinHandle<()>>,
}

impl Tasks {
    /// Start the sealer, which seals what an earlier run left `locking` and then runs every
    /// interval (§5); the builder of owner indexes missing on tables made before the server
    /// indexed `owner`, or whose build failed, never before serving (§6); and the holder of
    /// `lock`.
    pub(crate) fn spawn(st: &Arc<AppState>, lock: Option<pg::ServerLock>) -> Tasks {
        let (stop, _) = watch::channel(false);
        let (release, _) = watch::channel(false);
        let lost = Arc::new(AtomicBool::new(false));
        let sealer = tokio::spawn(sealer::run(st.clone()));
        let indexes = tokio::spawn(schema::owner_indexes(st.clone(), stop.subscribe()));
        let maintenance = tokio::spawn(crate::sync::maintenance(st.clone(), stop.subscribe()));
        let lock = lock.map(|lock| {
            let (st, stop, lost) = (st.clone(), stop.clone(), lost.clone());
            let release = release.subscribe();
            tokio::spawn(async move {
                if lock.hold(release).await == pg::LockEnd::Lost {
                    lost.store(true, Ordering::SeqCst);
                    st.sealer.shutdown();
                    stop.send_replace(true);
                }
            })
        });
        Tasks {
            stop,
            release,
            lost,
            sealer: Some(sealer),
            indexes: Some(indexes),
            maintenance: Some(maintenance),
            lock,
        }
    }

    /// Turns true when serving must stop.
    pub(crate) fn signal(&self) -> watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// Whether another server took the database's lock (§4.1).
    pub(crate) fn lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// The flag behind [`Tasks::lost`], to check without holding the tasks.
    pub(crate) fn lost_flag(&self) -> Arc<AtomicBool> {
        self.lost.clone()
    }

    /// Stop serving and stop the sealer after its current batch.
    pub(crate) fn stop_serving(&self, st: &AppState) {
        self.stop.send_replace(true);
        st.sealer.shutdown();
        // Open change streams end, so serving can stop.
        st.sync.hub.shutdown();
    }

    /// Once nothing is served any more: let `/v1` work whose client went away end in Postgres,
    /// stop the sealer after its current batch and the owner-index builder, and only then
    /// release the server lock (§4.1), so the next server never overlaps with this one; then
    /// close the pools.
    pub(crate) async fn finish(&mut self, st: &AppState) {
        self.stop_serving(st);
        let drained = tokio::time::timeout(DRAIN_WAIT, st.v1_in_flight.drained()).await;
        if drained.is_err() {
            tracing::warn!("stopping with /v1 work still running in Postgres");
        }
        for task in [
            self.sealer.take(),
            self.indexes.take(),
            self.maintenance.take(),
        ]
        .into_iter()
        .flatten()
        {
            let _ = task.await;
        }
        self.release.send_replace(true);
        if let Some(lock) = self.lock.take() {
            let _ = lock.await;
        }
        st.pool.close();
        st.admin_pool.close();
        st.gate.close();
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in [
            self.sealer.take(),
            self.indexes.take(),
            self.maintenance.take(),
            self.lock.take(),
        ]
        .into_iter()
        .flatten()
        {
            task.abort();
        }
    }
}
