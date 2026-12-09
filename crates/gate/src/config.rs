//! How a host configures the gate ([`GateConfig`], [`GateOptions`]), and the fixed limits it
//! works under.

use crate::anchor::ManifestAnchor;
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct GateConfig {
    /// Connections to the project's Postgres database, for the gate alone: every connection the
    /// gate takes has its `search_path` set to `schema`.
    pub pool: deadpool_postgres::Pool,
    /// Where the gate's tables live in that database (`hs_gate`, [`crate::store::DEFAULT_SCHEMA`]).
    /// Owned by the pool's role; nobody else is given any right on it.
    pub schema: String,
    /// Encrypts gate secrets at rest. Never stored in the database. In production this lives
    /// in an HSM / cloud KMS.
    pub master_key: [u8; 32],
    pub admin_token: String,
    /// Per-IP requests per second (0 = no limit).
    pub rate_per_sec: f64,
    /// Behind a trusted reverse proxy: take the client IP from the last `x-forwarded-for`
    /// entry (the one the proxy appended). Off, the TCP peer address is used.
    pub trust_forwarded: bool,
    /// The highest `max_deletes_per_hour` the admin API may set. Fixed by the operator at start,
    /// so the admin token the deletion guard limits cannot lift its own limit.
    pub max_deletes_ceiling: i64,
    /// Where the newest manifest version is anchored, outside the project's database, so SQL
    /// access cannot roll the manifest back ([`crate::anchor`]). A server:
    /// [`crate::anchor::FileAnchor`] in its data directory.
    pub manifest_anchor: Arc<dyn ManifestAnchor>,
}

/// Settings added after [`GateConfig`] was in use, with their defaults, so that hosts that build
/// a `GateConfig` keep compiling. Pass them with [`crate::Gate::open_with`].
#[derive(Clone, Debug)]
pub struct GateOptions {
    /// Sign-ups one client address may start per hour, 1 to 100,000 (SPEC §7 item 16; the
    /// server's `HAYSTASH_SIGNUPS_PER_HOUR`). Many people behind one shared address may need
    /// more than the default of 100.
    pub signups_per_hour: f64,
    /// Sign-up and sign-in with a password (`/signup`, `/login`). Off when the app has its own
    /// sign-in and uses tickets only (SPEC §7 item 17; the server's `HAYSTASH_PASSWORD_SIGNIN`).
    /// Default on.
    pub password_signin: bool,
    /// The Keeper wrap's routes (`/keeper`, SPEC §7 item 19; the server's `HAYSTASH_KEEPER`).
    /// Default off: every one of them answers `403 keeper_off`.
    pub keeper: bool,
}

impl Default for GateOptions {
    fn default() -> Self {
        GateOptions {
            signups_per_hour: SIGNUPS_PER_HOUR,
            password_signin: true,
            keeper: false,
        }
    }
}

/// Minimum time, from the moment the request's password check starts (after any wait in the
/// queue, `pwlimit`), before `/login` or `/signup` reports a failed or absent password check
/// (including `claim_required`), so the cost of the hash checked does not show whether an email
/// is imported (SPEC §7 items 2 and 15, L7).
pub const FAILURE_FLOOR_MS: u64 = 500;

/// The floor in force never goes above this, however long hashing has taken (SPEC §7 item 15).
pub const MAX_FAILURE_FLOOR_MS: u64 = 2000;

/// An account whose sign-up was never completed, and a device that never received its wrap,
/// are removed this long after they were made (SPEC §7 item 16).
pub const UNFINISHED_TTL_MS: u64 = 24 * 3_600_000;

/// How often the clean-up of unfinished sign-ups runs (it also runs at start).
pub(crate) const SWEEP_EVERY: Duration = Duration::from_secs(3600);

/// Sign-ups one client address may start per hour by default (SPEC §7 item 16); see
/// [`GateOptions::signups_per_hour`].
pub const SIGNUPS_PER_HOUR: f64 = 100.0;

/// Check what [`crate::Gate::open_with`] is given before anything is opened.
pub(crate) fn validate(cfg: &GateConfig, opts: &GateOptions) -> anyhow::Result<()> {
    if cfg.max_deletes_ceiling < 0 {
        anyhow::bail!("Key Gate configuration: max_deletes_ceiling must be 0 or more");
    }
    if !(1.0..=100_000.0).contains(&opts.signups_per_hour) {
        anyhow::bail!("Key Gate configuration: signups_per_hour must be 1 to 100000");
    }
    Ok(())
}
