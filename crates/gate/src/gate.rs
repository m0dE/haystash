//! The [`Gate`] itself: what it holds, how it is opened and closed, and the work it runs in the
//! background (the sweep of unfinished sign-ups, the password dummy's first build).

use crate::anchor::ManifestAnchor;
use crate::config::{
    self, GateConfig, GateOptions, FAILURE_FLOOR_MS, SWEEP_EVERY, UNFINISHED_TTL_MS,
};
use crate::error::{internal, ApiResult};
use crate::passwords::Dummy;
use crate::rows::UserRow;
use crate::tickets::TICKET_REDEMPTIONS_PER_MINUTE;
use crate::{integrity, pwlimit, ratelimit, signup, store};
use axum::extract::ConnectInfo;
use axum::http::HeaderMap;
use haystash_core::encoding::b64;
use haystash_core::{crypto, hlc::now_ms};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use store::DbResult;

pub struct Gate {
    pub(crate) pool: deadpool_postgres::Pool,
    /// `SET search_path TO <schema>`, run on every connection the gate takes.
    pub(crate) search_path: String,
    /// One hold of the database at a time (`store`).
    pub(crate) turn: tokio::sync::Mutex<()>,
    pub(crate) master: [u8; 32],
    /// Keys derived from `master` for the rows' integrity checks (`integrity`).
    pub(crate) keys: integrity::Keys,
    /// The manifest's rollback anchor (`anchor`).
    pub(crate) anchor: Arc<dyn ManifestAnchor>,
    /// How long a request waits for the database before `503 gate_unavailable` (`store`).
    pub(crate) db_wait_ms: AtomicU64,
    pub(crate) sign: crypto::SigningKey,
    pub(crate) admin_token: String,
    pub(crate) trust_forwarded: bool,
    /// `None` when `rate_per_sec` is 0 (no limit).
    pub(crate) limiter: Option<ratelimit::RateLimiter>,
    pub(crate) max_deletes_ceiling: i64,
    pub(crate) failure_floor_ms: AtomicU64,
    /// Every password check waits its turn here (SPEC §7 item 15).
    pub(crate) passwords: pwlimit::PasswordLimiter,
    /// What a check is made against when there is nothing to check (`passwords::Dummy`).
    pub(crate) dummy: Mutex<Arc<Dummy>>,
    /// Serialises rebuilds of `dummy` (read the imports, build, store).
    pub(crate) dummy_refresh: tokio::sync::Mutex<()>,
    /// Sign-ups started per client address (SPEC §7 item 16). Always on.
    pub(crate) signups: ratelimit::RateLimiter,
    /// This gate, for work it hands to a task of its own.
    me: OnceLock<Weak<Gate>>,
    /// The longest hashing time the floor was last raised for, in ms (a warning is logged once
    /// each).
    pub(crate) floor_raised_for_ms: AtomicU64,
    /// Set once the dummy has been built from the imports on record at start; password checks
    /// wait for it (review N3).
    pub(crate) dummy_ready: tokio::sync::watch::Sender<bool>,
    /// Test only: extra hashing time every check takes, in ms.
    pub(crate) check_delay_ms: AtomicU64,
    /// A request was counted under the unknown-address fallback (warned once).
    unknown_address_warned: AtomicBool,
    /// `/signup` and `/login` are on ([`GateOptions::password_signin`]).
    pub(crate) password_signin: bool,
    /// Ticket redemptions and enrolments per client address (SPEC §7 item 17). Always on.
    pub(crate) redemptions: ratelimit::RateLimiter,
    /// The Keeper wrap's routes are on ([`GateOptions::keeper`]).
    pub(crate) keeper: bool,
}

/// Marks the start-up dummy as built when dropped, whether the build finished or panicked.
struct Ready<'a>(&'a tokio::sync::watch::Sender<bool>);

impl Drop for Ready<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// A token bucket of `per_hour`-style budgets: `burst` at once, refilled over `window_secs`.
fn budget(burst: f64, window_secs: f64) -> ratelimit::RateLimiter {
    ratelimit::RateLimiter::new(burst / window_secs, burst, ratelimit::DEFAULT_CAPACITY)
}

impl Gate {
    pub async fn open(cfg: GateConfig) -> anyhow::Result<Arc<Self>> {
        Gate::open_with(cfg, GateOptions::default()).await
    }

    /// [`Gate::open`] with the settings of [`GateOptions`]. Makes the gate's schema and tables
    /// if they are not there yet, or checks that they are this build's.
    pub async fn open_with(cfg: GateConfig, opts: GateOptions) -> anyhow::Result<Arc<Self>> {
        config::validate(&cfg, &opts)?;
        let search_path = store::search_path(&cfg.schema)?;
        store::prepare(&cfg.pool, &cfg.schema).await?;
        let gate = Arc::new(Gate::new(cfg, opts, search_path));
        let _ = gate.me.set(Arc::downgrade(&gate));
        gate.check_master_key().await?;
        gate.check_manifest_anchor().await?;
        // Password checks wait until the dummy matches the costliest import on record, so the
        // first ones after a start are not checked against a cheaper one. `Ready` lets the
        // checks through even if building it fails.
        gate.in_background(|g| async move {
            let _ready = Ready(&g.dummy_ready);
            g.refresh_dummy().await;
        });
        gate.remove_unfinished_signups().await?;
        gate.clone().sweep_on_a_timer();
        Ok(gate)
    }

    fn new(cfg: GateConfig, opts: GateOptions, search_path: String) -> Gate {
        Gate {
            pool: cfg.pool,
            search_path,
            turn: tokio::sync::Mutex::new(()),
            master: cfg.master_key,
            keys: integrity::Keys::derive(&cfg.master_key),
            anchor: cfg.manifest_anchor,
            db_wait_ms: AtomicU64::new(store::DATABASE_WAIT_MS),
            sign: crypto::SigningKey::from_seed(&crypto::hkdf32(&cfg.master_key, "gate-sign")),
            admin_token: cfg.admin_token,
            trust_forwarded: cfg.trust_forwarded,
            limiter: (cfg.rate_per_sec > 0.0).then(|| {
                ratelimit::RateLimiter::new(
                    cfg.rate_per_sec,
                    cfg.rate_per_sec * 2.0,
                    ratelimit::DEFAULT_CAPACITY,
                )
            }),
            max_deletes_ceiling: cfg.max_deletes_ceiling,
            failure_floor_ms: FAILURE_FLOOR_MS.into(),
            passwords: pwlimit::PasswordLimiter::per_core(),
            dummy: Mutex::new(Arc::new(Dummy::like(None))),
            dummy_refresh: tokio::sync::Mutex::new(()),
            signups: budget(opts.signups_per_hour, 3600.0),
            me: OnceLock::new(),
            floor_raised_for_ms: AtomicU64::new(0),
            dummy_ready: tokio::sync::watch::Sender::new(false),
            check_delay_ms: AtomicU64::new(0),
            unknown_address_warned: AtomicBool::new(false),
            password_signin: opts.password_signin,
            keeper: opts.keeper,
            redemptions: budget(TICKET_REDEMPTIONS_PER_MINUTE, 60.0),
        }
    }

    /// The schema remembers the public key of the gate that wrote it (derived from the master
    /// key; it is public anyway, `/info`), so a gate started with another master key, which
    /// could open none of the secrets stored, refuses to start instead.
    async fn check_master_key(&self) -> anyhow::Result<()> {
        let db = self.db().await?;
        match store::meta(&*db, "gate_key").await? {
            Some(k) if k == self.public_key() => Ok(()),
            Some(_) => anyhow::bail!(
                "the Key Gate's master key does not match the Key Gate data in Postgres (schema \
                 hs_gate): restore the master key that belongs to it (gate.master.key in the data \
                 directory)"
            ),
            None => {
                db.execute(
                    "INSERT INTO meta(k, v) VALUES('gate_key', $1)",
                    &[&self.public_key()],
                )
                .await?;
                Ok(())
            }
        }
    }

    pub fn public_key(&self) -> String {
        b64(self.sign.public())
    }

    /// Close the gate's connections (a server that stops). Calls after this fail.
    pub fn close(&self) {
        self.pool.close();
    }

    /// Remove every account whose sign-up was never completed, with its devices and sessions,
    /// and every device that never received its wrap (it can unlock nothing), with the sessions
    /// tied to it, once they are older than [`UNFINISHED_TTL_MS`] (SPEC §7 item 16). Revoked
    /// devices are kept, and so is an unfinished claim's import. Access-log events already
    /// recorded under a removed account's id (failed sign-ins) stay, as its audit trail. Runs at
    /// start and every hour; returns how many rows went.
    pub async fn remove_unfinished_signups(&self) -> DbResult<usize> {
        let cutoff = now_ms().saturating_sub(UNFINISHED_TTL_MS) as i64;
        let mut db = self.db().await?;
        let tx = db.transaction().await?;
        let ids = |sql: &'static str| {
            let tx = &tx;
            async move {
                let rows = tx.query(sql, &[&cutoff]).await?;
                DbResult::Ok(rows.iter().map(|r| r.get(0)).collect::<Vec<String>>())
            }
        };
        let users = ids("SELECT id FROM users WHERE status='pending' AND created<$1").await?;
        for user in &users {
            signup::discard_unfinished(&tx, user).await?;
        }
        let devices =
            ids("SELECT id FROM devices WHERE status='active' AND wrap IS NULL AND created<$1")
                .await?;
        for device in &devices {
            tx.execute("DELETE FROM sessions WHERE device_id=$1", &[device])
                .await?;
            tx.execute("DELETE FROM devices WHERE id=$1", &[device])
                .await?;
        }
        tx.commit().await?;
        Ok(users.len() + devices.len())
    }

    /// Run `work` on this gate in a task of its own (it may wait for the database or hash),
    /// while the gate exists.
    pub(crate) fn in_background<F>(&self, work: impl FnOnce(Arc<Gate>) -> F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Some(me) = self.me.get().and_then(Weak::upgrade) {
            tokio::spawn(work(me));
        }
    }

    /// Run [`Gate::remove_unfinished_signups`] every hour while the gate exists.
    fn sweep_on_a_timer(self: Arc<Self>) {
        let gate = Arc::downgrade(&self);
        tokio::spawn(async move {
            let mut every = tokio::time::interval(SWEEP_EVERY);
            every.tick().await; // the first tick is now; start already swept
            loop {
                every.tick().await;
                let Some(g) = gate.upgrade() else { return };
                if let Err(e) = g.remove_unfinished_signups().await {
                    tracing::warn!("removing unfinished sign-ups failed: {e}");
                }
            }
        });
    }

    /// The address a request is counted under by the per-address limits (SPEC §1): the trusted
    /// proxy's entry or the peer. When neither is known every client shares the fallback
    /// address, so one client could exhaust a budget for all; that is logged once.
    pub(crate) fn client_of(&self, h: &HeaderMap, peer: Option<ConnectInfo<SocketAddr>>) -> IpAddr {
        let peer = peer.map(|c| c.0);
        let ip = ratelimit::client_ip(h, peer, self.trust_forwarded);
        if peer.is_none()
            && ip.is_unspecified()
            && !self.unknown_address_warned.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                "the Key Gate cannot see client addresses (serve it with \
                 into_make_service_with_connect_info): every client shares one sign-up budget \
                 and one share of the password-check queue"
            );
        }
        ip
    }

    /// A gate secret sealed under the master key for `id` (a device, `<user>/recovery`, or
    /// `<user>/wrap`).
    pub(crate) fn enc_secret(&self, id: &str, secret: &[u8; 32]) -> Vec<u8> {
        self.seal(secret, &secret_context(id))
    }

    pub(crate) fn dec_secret(&self, id: &str, blob: &[u8]) -> ApiResult<[u8; 32]> {
        if blob.len() < 12 {
            return Err(internal("corrupt secret"));
        }
        let pt = self
            .open_sealed(blob, &secret_context(id))
            .ok_or_else(|| internal("secret failed authentication"))?;
        pt.try_into().map_err(|_| internal("bad secret"))
    }

    /// Whether the master key opens a sealed secret stored for `id` (the migration's check).
    pub(crate) fn opens(&self, id: &str, blob: &[u8]) -> bool {
        self.dec_secret(id, blob).is_ok()
    }

    // ---- test hooks --------------------------------------------------------------------------

    /// Tests only: how long a request waits for the database before `503 gate_unavailable`.
    #[doc(hidden)]
    pub fn set_database_wait_ms(&self, ms: u64) {
        self.db_wait_ms.store(ms, Ordering::Relaxed);
    }

    /// Tests only: hold the database for `time`, as a long import or sweep does.
    #[doc(hidden)]
    pub async fn hold_database_lock(&self, time: Duration) {
        let _db = self.turn.lock().await;
        tokio::time::sleep(time).await;
    }

    /// Tests only: sign `user`'s row as it now stands, after a test changed it in SQL to build
    /// a state the gate itself could hold (not to test the integrity checks).
    #[doc(hidden)]
    pub async fn resign_user_row(&self, user: &str) -> anyhow::Result<()> {
        let db = self.db().await?;
        let r = db
            .query_one(
                "SELECT id, status, pw, sign_pub, box_pub, entry FROM users WHERE id=$1",
                &[&user],
            )
            .await?;
        let u = UserRow {
            id: r.get(0),
            status: r.get(1),
            pw: r.get(2),
            sign_pub: r.get(3),
            box_pub: r.get(4),
            entry: r.get(5),
        };
        db.execute(
            "UPDATE users SET mac=$2 WHERE id=$1",
            &[&u.id, &self.user_mac(&u)],
        )
        .await?;
        Ok(())
    }
}

/// The sealing context of a gate secret stored for `id`.
fn secret_context(id: &str) -> String {
    format!("gate-secret|{id}")
}
