//! # haystash-gate — the Key Gate
//!
//! The platform's share of each user's split key. A platform embeds this router in its own
//! backend. It gives the platform **control** (who may unlock, from which device, under which
//! policy) without **access** (it never holds anything that decrypts user data on its own).
//!
//! Holds: user accounts (for sign-in), per-device gate secrets (encrypted at rest under the
//! gate master key — an HSM/KMS in production), *wrapped* user roots (useless without the
//! device secret or recovery code), public keys, sealed key shares, consent grants, and a
//! hash-chained, signed access log per user.

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use haystash_core::claim::Claim;
use haystash_core::custody::{event_hash, LogHead, KIND_LOG_HEAD};
use haystash_core::encoding::{b64, unb64};
use haystash_core::kt::{self, Hash};

pub mod custody;
mod imports;
mod manifest;
pub mod pwlimit;
pub mod ratelimit;
mod tickets;
mod wraps;
use custody::DeviceRecord;
use haystash_core::{crypto, hlc::now_ms};
pub use imports::{AccountState, ImportReport, ImportUser};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tickets::TICKET_REDEMPTIONS_PER_MINUTE;
pub use tickets::{MintError, Ticket};

#[derive(Clone)]
pub struct GateConfig {
    pub db_path: PathBuf,
    /// Encrypts gate secrets at rest. In production this lives in an HSM / cloud KMS.
    pub master_key: [u8; 32],
    pub admin_token: String,
    /// Hybrid box public keys of platform services users may grant access to (e.g. "support").
    pub services: Vec<(String, Vec<u8>)>,
    /// Haystash nodes that witness (cosign) the key-transparency log.
    pub witnesses: Vec<String>,
    /// Per-IP requests per second (0 = no limit).
    pub rate_per_sec: f64,
    /// Behind a trusted reverse proxy: take the client IP from the last `x-forwarded-for`
    /// entry (the one the proxy appended). Off, the TCP peer address is used.
    pub trust_forwarded: bool,
    /// The highest `max_deletes_per_hour` the admin API may set. Fixed by the operator at start,
    /// so the admin token the deletion guard limits cannot lift its own limit.
    pub max_deletes_ceiling: i64,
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
const SWEEP_EVERY: std::time::Duration = std::time::Duration::from_secs(3600);

/// Sign-ups one client address may start per hour by default (SPEC §7 item 16); see
/// [`GateOptions::signups_per_hour`].
pub const SIGNUPS_PER_HOUR: f64 = 100.0;

/// Settings added after [`GateConfig`] was in use, with their defaults, so that hosts that build
/// a `GateConfig` keep compiling. Pass them with [`Gate::open_with`].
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

pub struct Gate {
    db: Mutex<Connection>,
    master: [u8; 32],
    sign: crypto::SigningKey,
    admin_token: String,
    services: Vec<(String, Vec<u8>)>,
    kt_leaves: Mutex<Vec<Hash>>,
    kt_sth: Mutex<Option<Claim>>,
    witnesses: Vec<String>,
    witness_lock: tokio::sync::Mutex<()>,
    http: reqwest::Client,
    trust_forwarded: bool,
    /// `None` when `rate_per_sec` is 0 (no limit).
    limiter: Option<ratelimit::RateLimiter>,
    max_deletes_ceiling: i64,
    failure_floor_ms: std::sync::atomic::AtomicU64,
    /// Every password check waits its turn here (SPEC §7 item 15).
    passwords: pwlimit::PasswordLimiter,
    /// What a check is made against when there is nothing to check (`imports::Dummy`).
    dummy: Mutex<Arc<imports::Dummy>>,
    /// Serialises rebuilds of `dummy` (read the imports, build, store).
    dummy_refresh: Mutex<()>,
    /// Sign-ups started per client address (SPEC §7 item 16). Always on.
    signups: ratelimit::RateLimiter,
    /// This gate, for work it hands to the blocking pool.
    me: OnceLock<Weak<Gate>>,
    /// The longest hashing time the floor was last raised for, in ms (a warning is logged once
    /// each).
    floor_raised_for_ms: AtomicU64,
    /// Set once the dummy has been built from the imports on record at start; password checks
    /// wait for it (review N3).
    dummy_ready: tokio::sync::watch::Sender<bool>,
    /// Test only: extra hashing time every check takes, in ms.
    check_delay_ms: AtomicU64,
    /// A request was counted under the unknown-address fallback (warned once).
    unknown_address_warned: AtomicBool,
    /// `/signup` and `/login` are on ([`GateOptions::password_signin`]).
    password_signin: bool,
    /// Ticket redemptions and enrolments per client address (SPEC §7 item 17). Always on.
    redemptions: ratelimit::RateLimiter,
    /// The Keeper wrap's routes are on ([`GateOptions::keeper`]).
    keeper: bool,
}

/// Marks the start-up dummy as built when dropped, whether the build finished or panicked.
struct Ready<'a>(&'a tokio::sync::watch::Sender<bool>);

impl Drop for Ready<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

/// The sentence of every error a client must tell apart, with its stable `code` (SPEC §7 item
/// 12). The code is found from the status and the sentence, so `ApiError` keeps the same two
/// fields for every app that builds one. Every other error carries no code: in particular none
/// of the answers that must not show whether an email exists (§7 items 2 to 4) gains one.
/// Every sentence here is a constant used where the error is raised, so the two cannot drift.
const SESSION_EXPIRED: &str = "session expired";
const EMAIL_TAKEN: &str = "an account with this email already exists";
const UNLOCK_REVOKED: &str = "unlock refused: device revoked";
const UNLOCK_INCOMPLETE: &str = "unlock refused: device setup incomplete";
const PASSWORD_SIGNIN_OFF: &str = "sign-in with a password is turned off on this platform";
const DEVICE_REQUIRED: &str = "finish signing in on this device first";
const CODES: [(StatusCode, &str, &str); 11] = [
    (StatusCode::UNAUTHORIZED, SESSION_EXPIRED, "session_expired"),
    (StatusCode::CONFLICT, EMAIL_TAKEN, "email_taken"),
    (StatusCode::FORBIDDEN, UNLOCK_REVOKED, "device_revoked"),
    (
        StatusCode::FORBIDDEN,
        UNLOCK_INCOMPLETE,
        "device_incomplete",
    ),
    (
        StatusCode::FORBIDDEN,
        PASSWORD_SIGNIN_OFF,
        "password_signin_off",
    ),
    (StatusCode::FORBIDDEN, DEVICE_REQUIRED, "device_required"),
    (
        StatusCode::CONFLICT,
        wraps::PASSKEY_EXISTS,
        "passkey_exists",
    ),
    (
        StatusCode::BAD_REQUEST,
        wraps::TOO_MANY_PASSKEYS,
        "too_many_passkeys",
    ),
    (
        StatusCode::NOT_FOUND,
        wraps::NO_SUCH_PASSKEY,
        "no_such_passkey",
    ),
    (StatusCode::FORBIDDEN, wraps::KEEPER_OFF, "keeper_off"),
    (
        StatusCode::NOT_FOUND,
        wraps::KEEPER_NOT_SET,
        "keeper_not_set",
    ),
];

/// One session, one device (SPEC §7 item 11): a session that belongs to a device cannot unlock
/// another one or enrol a new one.
const OTHER_DEVICE: &str = "this sign-in belongs to another device; sign in again";

/// The sentence for an unlock refused by `custody::decide_unlock` for `reason`.
fn unlock_refusal(reason: &str) -> String {
    match reason {
        custody::DEVICE_REVOKED => UNLOCK_REVOKED.to_string(),
        custody::DEVICE_INCOMPLETE => UNLOCK_INCOMPLETE.to_string(),
        other => format!("unlock refused: {other}"),
    }
}

impl ApiError {
    /// The stable code a client branches on, for the few errors that have one.
    pub fn code(&self) -> Option<&'static str> {
        CODES
            .iter()
            .find(|(status, sentence, _)| *status == self.0 && *sentence == self.1)
            .map(|(_, _, code)| *code)
    }
}

impl ApiError {
    /// The response body: the sentence, and the code when there is one.
    fn body(&self) -> Value {
        match self.code() {
            Some(code) => json!({ "error": self.1, "code": code }),
            None => json!({ "error": self.1 }),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = self.body();
        (self.0, Json(body)).into_response()
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("database: {e}"))
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

pub fn bad(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.into())
}
pub fn unauthorized(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, m.into())
}
pub fn forbidden(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, m.into())
}
pub fn not_found(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, m.into())
}

/// The bearer token of a request, if it carries one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// How a request's session is stored: the hash of its bearer token.
fn session_hash(headers: &HeaderMap) -> Option<Vec<u8>> {
    bearer(headers).map(|t| crypto::sha256(t.as_bytes()).to_vec())
}

/// The live session stored under `hash`, and the device it belongs to (none yet after `/login`),
/// read under the caller's hold of the database lock: a handler that decides on the session and
/// acts on it under that one hold cannot be overtaken by a revocation or sign-out in between.
fn session_in(db: &Connection, hash: &[u8]) -> ApiResult<(Session, Option<String>)> {
    let row: Option<(String, i64, String, Option<String>)> = db
        .query_row("SELECT s.user_id, s.expires, u.status, s.device_id FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash=?1", params![hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?;
    match row {
        Some((user, exp, status, device)) if exp as u64 > now_ms() => {
            if status == "suspended" || status == "deleted" {
                return Err(forbidden(format!("account {status}")));
            }
            db.execute(
                "UPDATE users SET last_seen=?2 WHERE id=?1",
                params![user, now_ms() as i64],
            )?;
            Ok((Session { user }, device))
        }
        _ => Err(unauthorized(SESSION_EXPIRED)),
    }
}

/// The live session of a request that belongs to a device, under the caller's hold of the
/// database lock. A session that belongs to no device yet (after `/login` or `/ticket`, before
/// an unlock or enrolment) cannot revoke devices or grants or send mail: `403 device_required`.
fn device_session_in(db: &Connection, headers: &HeaderMap) -> ApiResult<Session> {
    let hash = session_hash(headers).ok_or_else(|| unauthorized("sign in required"))?;
    match session_in(db, &hash)? {
        (s, Some(_)) => Ok(s),
        (_, None) => Err(forbidden(DEVICE_REQUIRED)),
    }
}

/// Tie a session that belongs to no device yet to `device` (SPEC §7 item 11). Callers have
/// already refused a session that belongs to another device (one session, one device).
fn tie_session(db: &Connection, hash: &[u8], device: &str) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE sessions SET device_id=?2 WHERE hash=?1 AND device_id IS NULL",
        params![hash, device],
    )?;
    Ok(())
}

/// Mark a device revoked and end its sessions, in `db`'s transaction. Returns whether `id` was
/// a device of `user` (any user's when `None`).
fn revoke_device(db: &Connection, id: &str, user: Option<&str>) -> rusqlite::Result<bool> {
    let n = db.execute(
        "UPDATE devices SET status='revoked', secret=NULL, wrap=NULL WHERE id=?1 AND (?2 IS NULL OR user_id=?2)",
        params![id, user],
    )?;
    if n == 1 {
        db.execute("DELETE FROM sessions WHERE device_id=?1", params![id])?;
    }
    Ok(n == 1)
}

fn key_of(s: &str, len: usize) -> Option<Vec<u8>> {
    unb64(s).ok().filter(|k| k.len() == len)
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", b64(&crypto::random::<9>()))
}

#[derive(Clone, Debug, serde::Serialize, Deserialize)]
pub struct Policy {
    /// How long a device may keep the gate secret cached for offline use (0 = never).
    pub offline_grace_minutes: u64,
    pub max_unlocks_per_minute: i64,
    pub max_recoveries_per_day: i64,
    pub invite_only: bool,
    pub session_hours: u64,
    pub lock_after_failed_logins: i64,
    /// Let users keep a platform-independent way in (recovery code + password, stored on
    /// Haystash nodes), so they aren't locked out if this platform disappears.
    #[serde(default = "yes")]
    pub allow_escape_hatch: bool,
    /// Admin user deletions allowed per hour; beyond it deletion answers 429 (a bulk-delete guard).
    #[serde(default = "twenty")]
    pub max_deletes_per_hour: i64,
}

fn yes() -> bool {
    true
}

fn twenty() -> i64 {
    20
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            offline_grace_minutes: 60,
            max_unlocks_per_minute: 30,
            max_recoveries_per_day: 5,
            invite_only: false,
            session_hours: 24 * 7,
            lock_after_failed_logins: 8,
            allow_escape_hatch: true,
            max_deletes_per_hour: twenty(),
        }
    }
}

pub struct Session {
    pub user: String,
}

pub struct GrantRow {
    pub id: String,
    pub user: String,
    pub grantee: String,
    pub label: String,
    pub stream: String,
    pub sealed: String,
    pub expires: i64,
}

impl Gate {
    pub fn open(cfg: GateConfig) -> rusqlite::Result<Arc<Self>> {
        Gate::open_with(cfg, GateOptions::default())
    }

    /// [`Gate::open`] with the settings of [`GateOptions`].
    pub fn open_with(cfg: GateConfig, opts: GateOptions) -> rusqlite::Result<Arc<Self>> {
        if cfg.max_deletes_ceiling < 0 {
            return Err(config_error("max_deletes_ceiling must be 0 or more"));
        }
        if !(1.0..=100_000.0).contains(&opts.signups_per_hour) {
            return Err(config_error("signups_per_hour must be 1 to 100000"));
        }
        let conn = Connection::open(&cfg.db_path)?;
        schema_guard(&conn, 3, "Key Gate")?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;
             CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, pw TEXT NOT NULL, status TEXT NOT NULL,
               created INTEGER NOT NULL, sign_pub TEXT NOT NULL, box_pub TEXT NOT NULL, entry TEXT NOT NULL, recovery_wrap TEXT, recovery_secret BLOB,
               last_seen INTEGER, failed_logins INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, sign_pub TEXT NOT NULL, wrap TEXT, secret BLOB,
               status TEXT NOT NULL, created INTEGER NOT NULL, last_unlock INTEGER, unlocks INTEGER NOT NULL DEFAULT 0);
             CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
             CREATE TABLE IF NOT EXISTS sessions(hash BLOB PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, device_id TEXT);
             CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
             CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, sign_pub TEXT NOT NULL, box_pub TEXT NOT NULL,
               code TEXT NOT NULL, sealed TEXT, status TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS mailbox(seq INTEGER PRIMARY KEY AUTOINCREMENT, to_user TEXT NOT NULL, from_user TEXT NOT NULL, kind TEXT NOT NULL, blob TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS mailbox_to ON mailbox(to_user, seq);
             CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, grantee TEXT NOT NULL, label TEXT NOT NULL, stream TEXT NOT NULL, sealed TEXT NOT NULL,
               expires INTEGER NOT NULL, revoked INTEGER, created INTEGER NOT NULL, uses INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, kind TEXT NOT NULL, risk TEXT NOT NULL, detail TEXT NOT NULL, at INTEGER NOT NULL, hash TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS events_user ON events(user_id, seq);
             CREATE TABLE IF NOT EXISTS invites(code TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT NOT NULL, created INTEGER NOT NULL, used INTEGER);
             CREATE TABLE IF NOT EXISTS policy(k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS kt(idx INTEGER PRIMARY KEY, user_id TEXT NOT NULL, entry BLOB NOT NULL, at INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS imports(id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT, pw TEXT NOT NULL, created INTEGER NOT NULL, deleted INTEGER);
             CREATE TABLE IF NOT EXISTS attempts(email_hash BLOB PRIMARY KEY, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS manifest(version INTEGER PRIMARY KEY, claim TEXT NOT NULL, created INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS tickets(hash BLOB PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, expires INTEGER NOT NULL, created INTEGER NOT NULL);
             CREATE INDEX IF NOT EXISTS tickets_user ON tickets(user_id, kind);
             CREATE TABLE IF NOT EXISTS wraps(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, ref TEXT NOT NULL, name TEXT NOT NULL,
               wrap TEXT NOT NULL, secret BLOB NOT NULL, created INTEGER NOT NULL, last_used INTEGER, UNIQUE(user_id, kind, ref));",
        )?;
        // Columns added after these tables first shipped.
        add_column(&conn, "imports", "deleted", "INTEGER")?;
        add_column(&conn, "attempts", "updated", "INTEGER NOT NULL DEFAULT 0")?;
        // The device a session was unlocked or enrolled on (SPEC §7 item 11); null until then.
        // Sessions from before this column belong to no device, so revoking a device could not
        // end them: they end with the upgrade, once, and everyone signs in again. Both in one
        // transaction, so a start that stops between them leaves the file as it was.
        let tx = conn.unchecked_transaction()?;
        if add_column(&tx, "sessions", "device_id", "TEXT")? {
            tx.execute("DELETE FROM sessions", [])?;
        }
        tx.commit()?;
        conn.execute_batch("CREATE INDEX IF NOT EXISTS sessions_device ON sessions(device_id)")?;
        let sign = crypto::SigningKey::from_seed(&crypto::hkdf32(&cfg.master_key, "gate-sign"));
        let leaves: Vec<Hash> = {
            let mut q = conn.prepare("SELECT entry FROM kt ORDER BY idx")?;
            let rows = q
                .query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows.iter().map(|e| kt::leaf_hash(e)).collect()
        };
        let gate = Arc::new(Gate {
            db: Mutex::new(conn),
            master: cfg.master_key,
            sign,
            admin_token: cfg.admin_token,
            services: cfg.services,
            kt_leaves: Mutex::new(leaves),
            kt_sth: Mutex::new(None),
            witnesses: cfg.witnesses,
            witness_lock: tokio::sync::Mutex::new(()),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap(),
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
            dummy: Mutex::new(Arc::new(imports::Dummy::like(None))),
            dummy_refresh: Mutex::new(()),
            signups: ratelimit::RateLimiter::new(
                opts.signups_per_hour / 3600.0,
                opts.signups_per_hour,
                ratelimit::DEFAULT_CAPACITY,
            ),
            me: OnceLock::new(),
            floor_raised_for_ms: AtomicU64::new(0),
            dummy_ready: tokio::sync::watch::Sender::new(false),
            check_delay_ms: AtomicU64::new(0),
            unknown_address_warned: AtomicBool::new(false),
            password_signin: opts.password_signin,
            keeper: opts.keeper,
            redemptions: ratelimit::RateLimiter::new(
                TICKET_REDEMPTIONS_PER_MINUTE / 60.0,
                TICKET_REDEMPTIONS_PER_MINUTE,
                ratelimit::DEFAULT_CAPACITY,
            ),
        });
        let _ = gate.me.set(Arc::downgrade(&gate));
        // Password checks wait until the dummy matches the costliest import on record, so the
        // first ones after a start are not checked against a cheaper one. Building it may hash,
        // so it runs on the blocking pool; `Ready` lets the checks through even if it fails.
        gate.in_blocking_pool(|g| {
            let _ready = Ready(&g.dummy_ready);
            g.refresh_dummy();
        });
        gate.remove_unfinished_signups()?;
        gate.clone().sweep_on_a_timer();
        Ok(gate)
    }

    /// Remove every account whose sign-up was never completed, with its devices and sessions,
    /// and every device that never received its wrap (it can unlock nothing), with the sessions
    /// tied to it, once they are older than [`UNFINISHED_TTL_MS`] (SPEC §7 item 16). Revoked
    /// devices are kept, and so is an unfinished claim's import. Access-log events already
    /// recorded under a removed account's id (failed sign-ins) stay, as its audit trail. Runs at
    /// start and every hour; returns how many rows went.
    pub fn remove_unfinished_signups(&self) -> rusqlite::Result<usize> {
        let cutoff = now_ms().saturating_sub(UNFINISHED_TTL_MS) as i64;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let users: Vec<String> = tx
            .prepare("SELECT id FROM users WHERE status='pending' AND created<?1")?
            .query_map(params![cutoff], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for user in &users {
            discard_unfinished_signup(&tx, user)?;
        }
        let devices: Vec<String> = tx
            .prepare(
                "SELECT id FROM devices WHERE status='active' AND wrap IS NULL AND created<?1",
            )?
            .query_map(params![cutoff], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        for device in &devices {
            tx.execute("DELETE FROM sessions WHERE device_id=?1", params![device])?;
            tx.execute("DELETE FROM devices WHERE id=?1", params![device])?;
        }
        tx.commit()?;
        Ok(users.len() + devices.len())
    }

    /// Run `work` on the blocking pool when inside a Tokio runtime (it may hash, which must not
    /// hold up an async worker), else right here.
    pub(crate) fn in_blocking_pool(&self, work: impl FnOnce(&Gate) + Send + 'static) {
        let me = self.me.get().and_then(Weak::upgrade);
        match (tokio::runtime::Handle::try_current(), me) {
            (Ok(rt), Some(me)) => {
                rt.spawn_blocking(move || work(&me));
            }
            _ => work(self),
        }
    }

    /// The address a request is counted under by the per-address limits (SPEC §1): the trusted
    /// proxy's entry or the peer. When neither is known every client shares the fallback
    /// address, so one client could exhaust a budget for all; that is logged once.
    fn client_of(&self, h: &HeaderMap, peer: Option<ConnectInfo<SocketAddr>>) -> std::net::IpAddr {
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

    /// Run [`Gate::remove_unfinished_signups`] every hour while the gate exists, when opened
    /// inside a Tokio runtime.
    fn sweep_on_a_timer(self: Arc<Self>) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let gate = Arc::downgrade(&self);
        rt.spawn(async move {
            let mut every = tokio::time::interval(SWEEP_EVERY);
            every.tick().await; // the first tick is now; start already swept
            loop {
                every.tick().await;
                let Some(g) = gate.upgrade() else { return };
                let swept =
                    tokio::task::spawn_blocking(move || g.remove_unfinished_signups()).await;
                if let Ok(Err(e)) = swept {
                    tracing::warn!("removing unfinished sign-ups failed: {e}");
                }
            }
        });
    }

    // ---- key transparency ---------------------------------------------------------------

    /// Verify-then-parse a tree head signed by this gate's log key.
    fn head_of(&self, c: &Claim) -> Option<kt::TreeHead> {
        kt::open_head(c, &crypto::VerifyKey::from_bytes(self.sign.public()).ok()?).ok()
    }

    /// Current signed tree head (re-signed only when the log grows).
    pub fn sth(&self) -> Claim {
        let leaves = self.kt_leaves.lock().unwrap();
        let mut cached = self.kt_sth.lock().unwrap();
        if let Some(c) = cached.as_ref() {
            if self
                .head_of(c)
                .is_some_and(|h| h.size == leaves.len() as u64)
            {
                return c.clone();
            }
        }
        let c = Claim::sign(&self.sign, kt::KIND_STH, &kt::tree_head(&leaves, now_ms()));
        *cached = Some(c.clone());
        c
    }

    /// Write `user`'s key-transparency row in `db`'s transaction, after the `leaves` the caller
    /// holds locked; returns the leaf hash to push once the transaction commits.
    fn kt_insert(
        db: &Connection,
        leaves: &[Hash],
        user: &str,
        entry: &Claim,
    ) -> rusqlite::Result<Hash> {
        let leaf = kt::leaf(user, entry);
        db.execute(
            "INSERT INTO kt(idx, user_id, entry, at) VALUES(?1, ?2, ?3, ?4)",
            params![leaves.len() as i64, user, leaf, now_ms() as i64],
        )?;
        Ok(kt::leaf_hash(&leaf))
    }

    fn kt_proof_for(&self, user: &str) -> Option<Value> {
        let idx: i64 = self
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT idx FROM kt WHERE user_id=?1 ORDER BY idx DESC LIMIT 1",
                params![user],
                |r| r.get(0),
            )
            .ok()?;
        let sth = self.sth();
        let size = self.head_of(&sth)?.size as usize;
        let leaves = self.kt_leaves.lock().unwrap();
        Some(
            json!({ "index": idx, "sth": sth, "inclusion": kt::encode_proof(&kt::inclusion_proof(idx as usize, &leaves[..size])) }),
        )
    }

    pub fn kt_consistency(&self, from: u64, to: u64) -> Option<Vec<String>> {
        let leaves = self.kt_leaves.lock().unwrap();
        if from == 0 || from > to || to as usize > leaves.len() {
            return None;
        }
        Some(kt::encode_proof(&kt::consistency_proof(
            from as usize,
            &leaves[..to as usize],
        )))
    }

    /// Hand the latest tree head to every witness with a consistency proof from what each saw.
    pub async fn sync_witnesses(&self) -> usize {
        let _g = self.witness_lock.lock().await;
        let sth = self.sth();
        let Some(head) = self.head_of(&sth) else {
            return 0;
        };
        if head.size == 0 {
            return 0;
        }
        let log = crypto::key_id(self.sign.public());
        let mut ok = 0;
        for w in &self.witnesses {
            let prev = match self.http.get(format!("{w}/v1/witness/{log}")).send().await {
                Ok(r) => r
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|v| serde_json::from_value::<Claim>(v["sth"].clone()).ok())
                    .and_then(|c| self.head_of(&c)),
                Err(_) => continue,
            };
            let proof = prev
                .filter(|p| p.size > 0 && p.size < head.size)
                .and_then(|p| self.kt_consistency(p.size, head.size))
                .unwrap_or_default();
            let body = json!({ "key": self.public_key(), "sth": sth, "proof": proof });
            if self
                .http
                .post(format!("{w}/v1/witness"))
                .json(&body)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                ok += 1;
            }
        }
        ok
    }

    #[doc(hidden)]
    /// Tests that don't measure the failure floor lower it to stay fast.
    pub fn set_failure_floor_ms(&self, ms: u64) {
        self.failure_floor_ms
            .store(ms, std::sync::atomic::Ordering::Relaxed);
    }

    /// The password-check limiter, for tests and monitoring: its slots, how many checks run now
    /// and the most that ever ran at once.
    #[doc(hidden)]
    pub fn password_limiter(&self) -> &pwlimit::PasswordLimiter {
        &self.passwords
    }

    /// A place in the password-check queue, then a running slot (SPEC §7 item 15). Taken before
    /// anything about the email is looked at, so a full queue answers the same for every email.
    /// One client address holds at most `pwlimit::PLACES_PER_ADDRESS` places; beyond that the
    /// answer is the same 429 as a full queue.
    async fn password_check(&self, client: std::net::IpAddr) -> ApiResult<pwlimit::Check> {
        let ticket = self.passwords.admit(client).ok_or_else(|| {
            ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many sign-in attempts right now; try again in a moment".into(),
            )
        })?;
        // Only right after a start: wait for the dummy (the sender lives as long as `self`).
        let _ = self.dummy_ready.subscribe().wait_for(|ready| *ready).await;
        Ok(ticket.start().await)
    }

    /// The failure floor in force (SPEC §7 item 15): the configured floor, or, once the longest
    /// time one check spent hashing has passed 80% of it, twice that time, never more than
    /// [`MAX_FAILURE_FLOOR_MS`] (logged once each time it grows). Waiting for a place or for the
    /// database is not hashing and never raises it. A floor set to 0, which only tests do,
    /// stays 0.
    #[doc(hidden)]
    pub fn failure_floor_in_force_ms(&self) -> u64 {
        let floor = self.failure_floor_ms.load(Ordering::Relaxed);
        let longest = self.passwords.longest_hashing().as_millis() as u64;
        if floor == 0 || longest * 5 <= floor * 4 {
            return floor;
        }
        let raised = floor.max((2 * longest).min(MAX_FAILURE_FLOOR_MS));
        if self
            .floor_raised_for_ms
            .fetch_max(longest, Ordering::Relaxed)
            < longest
        {
            if 2 * longest > MAX_FAILURE_FLOOR_MS {
                tracing::error!(
                    "a password check spent {longest} ms hashing; failures are held at most \
                     {raised} ms, which may no longer hide the cost of the hash checked (the \
                     host is overloaded or an import's hashes are too costly)"
                );
            } else {
                tracing::warn!(
                    "a password check spent {longest} ms hashing, past 80% of the {floor} ms \
                     failure floor; failures are now held {raised} ms until restart (the host \
                     may be overloaded or its imports costly)"
                );
            }
        }
        raised
    }

    /// `/signup` and `/login` answer `403 password_signin_off` before anything else when
    /// password sign-in is off (SPEC §7 item 17): no budget, no check slot, no attempt counted.
    fn password_signin_on(&self) -> ApiResult<()> {
        match self.password_signin {
            true => Ok(()),
            false => Err(forbidden(PASSWORD_SIGNIN_OFF)),
        }
    }

    /// Hold a failed sign-in or signup until the floor in force has passed since `started`.
    async fn hold_failure(&self, started: tokio::time::Instant) {
        let ms = self.failure_floor_in_force_ms();
        tokio::time::sleep_until(started + Duration::from_millis(ms)).await;
    }

    /// Tests only: hold the database lock for `time`, as a long import or sweep does. Blocks.
    #[doc(hidden)]
    pub fn hold_database_lock(&self, time: Duration) {
        let _db = self.db.lock().unwrap();
        std::thread::sleep(time);
    }

    /// Tests only: make every password check spend `ms` longer hashing.
    #[doc(hidden)]
    pub fn set_check_delay_ms(&self, ms: u64) {
        self.check_delay_ms.store(ms, Ordering::Relaxed);
    }

    /// The test-only delay, counted as hashing by `Gate::check_password`.
    fn test_delay(&self) {
        let ms = self.check_delay_ms.load(Ordering::Relaxed);
        if ms > 0 {
            std::thread::sleep(Duration::from_millis(ms));
        }
    }

    /// Deletion guard (SPEC §7.8): at most `max_deletes_per_hour` user or import deletions per
    /// hour, never more than the operator's ceiling. A refusal is a high-risk event for `id`.
    fn deletion_allowed(&self, db: &Connection, id: &str) -> ApiResult<()> {
        let limit = self
            .policy_in(db)
            .max_deletes_per_hour
            .min(self.max_deletes_ceiling);
        let recent: i64 = db.query_row(
            "SELECT COUNT(*) FROM events WHERE kind='account_deleted' AND at>?1",
            params![(now_ms() - 3_600_000) as i64],
            |r| r.get(0),
        )?;
        if recent < limit {
            return Ok(());
        }
        Gate::log_in(
            db,
            id,
            "account_delete_refused",
            "high",
            json!({ "by": "platform", "reason": "deletion limit reached", "max_deletes_per_hour": limit }),
        )?;
        Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many account deletions in the last hour; try again later".into(),
        ))
    }

    pub fn public_key(&self) -> String {
        b64(self.sign.public())
    }

    fn enc_secret(&self, id: &str, secret: &[u8; 32]) -> Vec<u8> {
        let (iv, ct) = crypto::seal(&self.master, secret, format!("gate-secret|{id}").as_bytes());
        [iv.to_vec(), ct].concat()
    }

    fn dec_secret(&self, id: &str, blob: &[u8]) -> ApiResult<[u8; 32]> {
        if blob.len() < 12 {
            return Err(ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "corrupt secret".into(),
            ));
        }
        let pt = crypto::open(
            &self.master,
            blob[..12].try_into().unwrap(),
            &blob[12..],
            format!("gate-secret|{id}").as_bytes(),
        )
        .map_err(|_| {
            ApiError(
                StatusCode::INTERNAL_SERVER_ERROR,
                "secret failed authentication".into(),
            )
        })?;
        pt.try_into()
            .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "bad secret".into()))
    }

    pub fn policy(&self) -> Policy {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT v FROM policy WHERE k='policy'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
    }

    /// Append to the user's hash-chained access log.
    pub fn log(&self, user: &str, kind: &str, risk: &str, detail: Value) {
        let db = self.db.lock().unwrap();
        let _ = Self::log_in(&db, user, kind, risk, detail);
    }

    fn log_in(
        db: &Connection,
        user: &str,
        kind: &str,
        risk: &str,
        detail: Value,
    ) -> rusqlite::Result<()> {
        let prev: String = db
            .query_row(
                "SELECT hash FROM events WHERE user_id=?1 ORDER BY seq DESC LIMIT 1",
                params![user],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        let at = now_ms();
        let detail = detail.to_string();
        let hash = event_hash(&prev, user, kind, &detail, at);
        db.execute("INSERT INTO events(user_id, kind, risk, detail, at, hash) VALUES(?1, ?2, ?3, ?4, ?5, ?6)", params![user, kind, risk, detail, at as i64, hash])?;
        Ok(())
    }

    // ---- session / admin auth (also used by the host app) ---------------------

    pub fn session(&self, headers: &HeaderMap) -> ApiResult<Session> {
        let hash = session_hash(headers).ok_or_else(|| unauthorized("sign in required"))?;
        let db = self.db.lock().unwrap();
        Ok(session_in(&db, &hash)?.0)
    }

    pub fn require_admin(&self, headers: &HeaderMap) -> ApiResult<()> {
        let given = headers
            .get("x-admin-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !self.admin_token.is_empty()
            && crypto::ct_eq(given.as_bytes(), self.admin_token.as_bytes())
        {
            Ok(())
        } else {
            Err(unauthorized("platform admin token required"))
        }
    }

    /// A new session for `user`, tied to `device` if it already has one (sign-up). A sign-in's
    /// session is tied later, by its first unlock or enrolment.
    fn new_session(
        &self,
        db: &Connection,
        user: &str,
        device: Option<&str>,
    ) -> rusqlite::Result<String> {
        let tok = b64(&crypto::random::<32>());
        let exp = now_ms() + self.policy_in(db).session_hours * 3_600_000;
        db.execute(
            "INSERT INTO sessions(hash, user_id, created, expires, device_id) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![
                crypto::sha256(tok.as_bytes()).to_vec(),
                user,
                now_ms() as i64,
                exp as i64,
                device
            ],
        )?;
        Ok(tok)
    }

    fn policy_in(&self, db: &Connection) -> Policy {
        db.query_row("SELECT v FROM policy WHERE k='policy'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
    }

    pub fn user_status(&self, user: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row("SELECT status FROM users WHERE id=?1", params![user], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
    }

    pub fn user_name(&self, user: &str) -> Option<(String, String)> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT name, email FROM users WHERE id=?1",
                params![user],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Active user id for an email (for host apps adding members by email).
    pub fn find_user(&self, email: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT id FROM users WHERE email=?1 AND status='active'",
                params![email.trim().to_lowercase()],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn active_grant(&self, id: &str) -> ApiResult<GrantRow> {
        let db = self.db.lock().unwrap();
        let g = db
            .query_row("SELECT id, user_id, grantee, label, stream, sealed, expires, revoked FROM grants WHERE id=?1", params![id], |r| {
                Ok((GrantRow { id: r.get(0)?, user: r.get(1)?, grantee: r.get(2)?, label: r.get(3)?, stream: r.get(4)?, sealed: r.get(5)?, expires: r.get(6)? }, r.get::<_, Option<i64>>(7)?))
            })
            .optional()?
            .ok_or_else(|| not_found("no such grant"))?;
        if g.1.is_some() {
            return Err(forbidden("the user revoked this grant"));
        }
        if g.0.expires as u64 <= now_ms() {
            return Err(forbidden("this grant has expired"));
        }
        db.execute("UPDATE grants SET uses = uses + 1 WHERE id=?1", params![id])?;
        Self::log_in(
            &db,
            &g.0.user,
            "grant_used",
            "info",
            json!({ "grant": id, "grantee": g.0.grantee, "label": g.0.label }),
        )?;
        Ok(g.0)
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/info", get(info))
            .route("/signup", post(signup))
            .route("/signup/complete", post(signup_complete))
            .route("/login", post(login))
            .route("/ticket", post(tickets::redeem))
            .route("/enroll", post(tickets::enroll))
            .route("/logout", post(logout))
            .route("/me", get(me))
            .route("/unlock", post(unlock))
            .route("/recover", post(recover))
            .route("/recovery/new", post(new_recovery_secret))
            .route("/recovery", put(replace_recovery))
            .route("/wraps/new", post(wraps::new_half))
            .route(
                "/passkeys",
                get(wraps::list_passkeys).post(wraps::add_passkey),
            )
            .route("/passkeys/open", post(wraps::open_passkey))
            .route("/passkeys/:id", delete(wraps::remove_passkey))
            .route(
                "/keeper",
                get(wraps::keeper_status)
                    .put(wraps::set_keeper)
                    .delete(wraps::remove_keeper),
            )
            .route("/keeper/open", post(wraps::open_keeper))
            .route("/devices", post(register_device))
            .route("/devices/:id/wrap", put(put_wrap))
            .route("/devices/:id", delete(revoke_own_device))
            .route("/pending", post(create_pending).get(list_pending))
            .route("/pending/:id", get(get_pending))
            .route("/pending/:id/approve", post(approve_pending))
            .route("/events", get(my_events))
            .route("/directory", get(directory))
            .route("/kt/sth", get(kt_sth))
            .route("/kt/consistency", get(kt_consistency_route))
            .route("/mailbox", post(send_mail).get(read_mail))
            .route("/grants", post(create_grant).get(my_grants))
            .route("/grants/:id", delete(revoke_grant))
            .route("/admin/overview", get(admin_overview))
            .route("/admin/users", get(admin_users))
            .route(
                "/admin/users/:id",
                get(admin_user).delete(admin_delete_user),
            )
            .route("/admin/users/:id/suspend", post(admin_suspend))
            .route("/admin/users/:id/reactivate", post(admin_reactivate))
            .route("/admin/users/:id/signout", post(admin_signout))
            .route("/admin/devices/:id/revoke", post(admin_revoke_device))
            .route("/admin/events", get(admin_events))
            .route("/admin/policy", get(admin_get_policy).put(admin_put_policy))
            .route("/admin/grants", get(admin_grants))
            .route("/admin/invites", post(admin_invite).get(admin_invites))
            .route("/admin/imports", get(imports::admin_imports))
            .route("/admin/imports/:id", delete(imports::admin_delete_import))
            .layer(axum::middleware::from_fn_with_state(
                self.clone(),
                gate_rate_limit,
            ))
            .with_state(self)
    }
}

/// Per-client token bucket for every gate endpoint (sign-in, unlock, recovery...); see
/// [`ratelimit`] for how the client address is found.
async fn gate_rate_limit(
    State(g): G,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if let Some(limiter) = &g.limiter {
        if !limiter.allow(ratelimit::request_ip(&req, g.trust_forwarded)) {
            return ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many requests; slow down".into(),
            )
            .into_response();
        }
    }
    next.run(req).await
}

async fn kt_sth(State(g): G) -> Json<Claim> {
    Json(g.sth())
}

#[derive(Deserialize)]
struct ConsistencyQuery {
    from: u64,
    to: u64,
}

async fn kt_consistency_route(
    State(g): G,
    Query(q): Query<ConsistencyQuery>,
) -> ApiResult<Json<Value>> {
    let proof = g
        .kt_consistency(q.from, q.to)
        .ok_or_else(|| bad("no such tree sizes"))?;
    Ok(Json(json!({ "from": q.from, "to": q.to, "proof": proof })))
}

type G = State<Arc<Gate>>;

async fn info(State(g): G) -> Json<Value> {
    let p = g.policy();
    let services: serde_json::Map<String, Value> = g
        .services
        .iter()
        .map(|(n, k)| (n.clone(), Value::String(b64(k))))
        .collect();
    Json(
        json!({ "gate_key": g.public_key(), "kt_log": crypto::key_id(g.sign.public()), "witnesses": g.witnesses.len(), "services": services, "invite_only": p.invite_only,
                 "offline_grace_minutes": p.offline_grace_minutes, "allow_escape_hatch": p.allow_escape_hatch }),
    )
}

fn valid_email(e: &str) -> bool {
    let e = e.trim();
    e.len() <= 254
        && e.contains('@')
        && !e.starts_with('@')
        && !e.ends_with('@')
        && !e.contains(char::is_whitespace)
}

#[derive(Deserialize)]
struct SignupDevice {
    name: String,
    key: String,
}

#[derive(Deserialize)]
struct SignupReq {
    email: String,
    name: String,
    password: String,
    sign_pub: String,
    box_pub: String,
    entry: Claim,
    device: SignupDevice,
    invite: Option<String>,
}

/// `/signup`. The per-address budget comes first, then a password-check slot, and only then
/// anything about the email (SPEC §7 items 15 and 16).
async fn signup(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    g.password_signin_on()?;
    let r: SignupReq = parse_body(&body)?;
    let ip = g.client_of(&h, peer);
    if !g.signups.allow(ip) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many sign-ups from this address; try again later".into(),
        ));
    }
    let check = g.password_check(ip).await?;
    // The failure floor counts from the moment this request's check starts (§7 item 15).
    let started = tokio::time::Instant::now();
    let g2 = g.clone();
    let (out, checked) = check
        .run(move || {
            let mut checked = false;
            let out = signup_checked(&g2, r, &mut checked);
            (out, checked)
        })
        .await
        .unwrap_or_else(|| (Err(internal("sign-up failed")), true));
    if out.is_err() && checked {
        g.hold_failure(started).await;
    }
    out
}

/// A JSON body, parsed after the checks that come before it (`/signup` and `/login` answer
/// `password_signin_off` whatever the body). Refused with the status and sentence axum's `Json`
/// extractor gives.
fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    Json::<T>::from_bytes(body)
        .map(|Json(r)| r)
        .map_err(|e| ApiError(e.status(), e.body_text()))
}

fn internal(m: &str) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, m.into())
}

/// An unfinished ordinary sign-up older than this can be started over without its password
/// (SPEC §7 item 10).
const UNFINISHED_SIGNUP_MS: u64 = 15 * 60 * 1000;

/// The account that holds an email at `/signup`.
struct Holder {
    id: String,
    status: String,
    pw: String,
    created: i64,
}

/// Remove an unfinished (pending) ordinary sign-up so it can be started over (SPEC §7 item 10).
/// Nothing is removed if `id` is no longer pending.
fn discard_unfinished_signup(db: &Connection, id: &str) -> rusqlite::Result<()> {
    let pending = db
        .query_row(
            "SELECT 1 FROM users WHERE id=?1 AND status='pending'",
            params![id],
            |_| Ok(()),
        )
        .optional()?;
    if pending.is_some() {
        for sql in [
            "DELETE FROM sessions WHERE user_id=?1",
            "DELETE FROM devices WHERE user_id=?1",
            "DELETE FROM pending WHERE user_id=?1",
            "DELETE FROM grants WHERE user_id=?1",
            "DELETE FROM wraps WHERE user_id=?1",
            "DELETE FROM users WHERE id=?1",
        ] {
            db.execute(sql, params![id])?;
        }
    }
    Ok(())
}

/// Signup proper, run under a password-check slot (it checks and hashes a password, so never
/// under the database lock). Sets `checked` once a password has been verified, after which
/// every refusal is held to the failure floor by `signup`.
fn signup_checked(g: &Gate, r: SignupReq, checked: &mut bool) -> ApiResult<Json<Value>> {
    let email = r.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(bad("enter a valid email address"));
    }
    // An imported email whose password verifies is a claim (SPEC §7.4). Any other attempt at a
    // taken email counts as a failed sign-in and is then answered exactly as for an existing
    // account, so an imported email can't be told from one without its password (§7.5, L7).
    // Every signup does one hash verification, so none of these differ in work done.
    let (import, holder, attempt) = {
        let db = g.db.lock().unwrap();
        let import = imports::import_for(&db, &email)?;
        let holder: Option<Holder> = db
            .query_row(
                "SELECT id, status, pw, created FROM users WHERE email=?1",
                params![email],
                |r| {
                    Ok(Holder {
                        id: r.get(0)?,
                        status: r.get(1)?,
                        pw: r.get(2)?,
                        created: r.get(3)?,
                    })
                },
            )
            .optional()?;
        // An attempt at a taken email is counted before its check (one step with the lockout
        // check), unless it is a restart of an unfinished sign-up old enough to need no
        // password, which never counted. An account without a password (made through tickets,
        // SPEC §7 item 17) is never restarted here: it is simply taken.
        let expired = holder.as_ref().is_some_and(|h| {
            import.is_none()
                && h.status == "pending"
                && !h.pw.is_empty()
                && (h.created.max(0) as u64) + UNFINISHED_SIGNUP_MS < now_ms()
        });
        let attempt = match import.is_some() || holder.is_some() {
            true => Some(
                g.attempt_begin(&db, &email, !expired)?
                    .ok_or_else(imports::too_many_attempts)?,
            ),
            false => None,
        };
        (import, holder, attempt)
    };
    // An unfinished ordinary sign-up (not a claim in progress, which is checked against its
    // import) is checked against its own password: still the one verification (§7 item 10).
    let unfinished = holder
        .as_ref()
        .filter(|h| import.is_none() && h.status == "pending" && !h.pw.is_empty());
    // An import without a password (`''`) is never a claim: checked against the dummy, it is
    // the taken email it looks like.
    let hash = match &import {
        Some(i) => Some(i.pw.as_str()).filter(|pw| !pw.is_empty()),
        None => unfinished.map(|h| h.pw.as_str()),
    };
    let verified = g.check_password(hash, unfinished.is_some(), &r.password);
    *checked = true;
    let claim = import.filter(|_| verified);
    // Start an unfinished sign-up over when the password matches it, or when it is more than
    // 15 minutes old (then the email is as good as free).
    let restart = unfinished
        .filter(|h| verified || (h.created.max(0) as u64) + UNFINISHED_SIGNUP_MS < now_ms())
        .map(|h| h.id.clone());
    if let Some(attempt) = &attempt {
        let db = g.db.lock().unwrap();
        if claim.is_some() || (restart.is_some() && verified) {
            g.attempt_cleared(&db, &email)?;
        } else {
            // Nothing is recorded against an account without a password (§7 item 17).
            g.attempt_failed(
                &db,
                attempt,
                holder
                    .as_ref()
                    .filter(|h| !h.pw.is_empty())
                    .map(|h| h.id.as_str()),
                "signup_refused",
            )?;
        }
    }
    if claim.is_none() && r.password.len() < 10 {
        return Err(bad("password must be at least 10 characters"));
    }
    // A claim keeps the imported name when there is one.
    let name = claim
        .as_ref()
        .and_then(|i| i.name.as_deref())
        .unwrap_or(&r.name)
        .trim();
    if name.is_empty() || name.len() > 80 || r.device.name.len() > 80 {
        return Err(bad("name must be 1-80 characters"));
    }
    let keys = NewKeys {
        sign_pub: &r.sign_pub,
        box_pub: &r.box_pub,
        entry: &r.entry,
        device: &r.device,
    };
    check_new_keys(&email, &keys)?;
    let hash = pwlimit::hashing(|| {
        Argon2::default()
            .hash_password(
                r.password.as_bytes(),
                &SaltString::encode_b64(&crypto::random::<16>()).unwrap(),
            )
            .map(|h| h.to_string())
    })
    .map_err(|e| bad(e.to_string()))?;

    // The account's rows go in one transaction, with the removal of any unfinished sign-up it
    // replaces. Nothing goes to the key-transparency log or the access log until
    // `/signup/complete` (SPEC §7 item 16).
    let mut db = g.db.lock().unwrap();
    let tx = db.transaction()?;
    let policy = g.policy_in(&tx);
    if claim.is_none() && policy.invite_only {
        // A restart may present the invite its unfinished sign-up used.
        let code = r.invite.as_deref().unwrap_or("");
        let ok: Option<String> = tx
            .query_row(
                "SELECT email FROM invites WHERE code=?1 AND (used IS NULL OR ?2)",
                params![code, restart.is_some()],
                |r| r.get(0),
            )
            .optional()?;
        if ok.as_deref().map(str::to_lowercase) != Some(email.clone()) {
            return Err(forbidden(
                "this platform is invite-only; use the invite code sent to this email",
            ));
        }
        tx.execute(
            "UPDATE invites SET used=?2 WHERE code=?1",
            params![code, now_ms() as i64],
        )?;
    }
    let conflict = || ApiError(StatusCode::CONFLICT, EMAIL_TAKEN.into());
    let user = match &claim {
        Some(i) if imports::begin_claim(&tx, &i.id, &email)? => i.id.clone(),
        Some(_) => return Err(conflict()),
        None => {
            // If the unfinished sign-up was finished or replaced meanwhile, nothing is removed
            // and the email is taken.
            if let Some(old) = &restart {
                discard_unfinished_signup(&tx, old)?;
            }
            let taken = tx
                .query_row(
                    "SELECT 1 FROM users WHERE email=?1 UNION ALL SELECT 1 FROM imports WHERE email=?1",
                    params![email],
                    |_| Ok(()),
                )
                .optional()?;
            if taken.is_some() {
                return Err(conflict());
            }
            new_id("u")
        }
    };
    let answer = g.begin_account(&tx, &user, &email, name, &hash, &keys)?;
    tx.commit()?;
    Ok(Json(answer))
}

/// The keys an account is set up with (`/signup`, `/enroll`): made on its first device.
struct NewKeys<'a> {
    sign_pub: &'a str,
    box_pub: &'a str,
    entry: &'a Claim,
    device: &'a SignupDevice,
}

/// The directory entry must be signed by the keys it names and name the account as `identity`
/// (its email, or `id:<user id>` for an account set up through a ticket), and the device key
/// must be a signing key.
fn check_new_keys(identity: &str, k: &NewKeys) -> ApiResult<()> {
    custody::check_signup(identity, k.sign_pub, k.box_pub, k.entry).map_err(bad)?;
    key_of(&k.device.key, crypto::SIGN_PUB_LEN).ok_or_else(|| bad("bad device key"))?;
    Ok(())
}

impl Gate {
    /// The rows of an account that has begun, in the caller's transaction: the user (pending,
    /// with `pw`, which is `''` for an account without a password), its first device with its
    /// gate secret, the recovery gate secret, and a session tied to that device. Returns the
    /// answer of `/signup`; `/signup/complete` finishes it.
    fn begin_account(
        &self,
        tx: &Connection,
        user: &str,
        email: &str,
        name: &str,
        pw: &str,
        k: &NewKeys,
    ) -> rusqlite::Result<Value> {
        let device = new_id("d");
        let dsecret = crypto::random::<32>();
        let rsecret = crypto::random::<32>();
        let now = now_ms() as i64;
        tx.execute(
            "INSERT INTO users(id, email, name, pw, status, created, sign_pub, box_pub, entry, recovery_secret) VALUES(?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?7, ?8, ?9)",
            params![user, email, name, pw, now, k.sign_pub, k.box_pub, serde_json::to_string(k.entry).unwrap(), self.enc_secret(&format!("{user}/recovery"), &rsecret)],
        )?;
        tx.execute("INSERT INTO devices(id, user_id, name, sign_pub, secret, status, created) VALUES(?1, ?2, ?3, ?4, ?5, 'active', ?6)", params![device, user, k.device.name, k.device.key, self.enc_secret(&device, &dsecret), now])?;
        let session = self.new_session(tx, user, Some(&device))?;
        Ok(
            json!({ "user_id": user, "device_id": device, "session": session, "device_gate_secret": b64(&dsecret), "recovery_gate_secret": b64(&rsecret) }),
        )
    }
}

#[derive(Deserialize)]
struct CompleteReq {
    device_id: String,
    device_wrap: String,
    recovery_wrap: String,
}

/// Finish a sign-up or claim. Only the session `/signup` issued for this device can (SPEC §7
/// item 14): it is the only session tied to the device of an account still pending. The
/// account then enters the key-transparency log and its access log (§7 item 16).
async fn signup_complete(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<CompleteReq>,
) -> ApiResult<Json<Value>> {
    let hash = session_hash(&h).ok_or_else(|| unauthorized("sign in required"))?;
    let mut db = g.db.lock().unwrap();
    let (user, tied): (String, Option<String>) = db
        .query_row(
            "SELECT user_id, device_id FROM sessions WHERE hash=?1 AND expires>?2",
            params![hash, now_ms() as i64],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| unauthorized(SESSION_EXPIRED))?;
    unb64(&r.device_wrap).map_err(|_| bad("bad wrap"))?;
    unb64(&r.recovery_wrap).map_err(|_| bad("bad wrap"))?;
    if tied.as_deref() != Some(r.device_id.as_str()) {
        return Err(bad("device already set up"));
    }
    let tx = db.transaction()?;
    let n = tx.execute(
        "UPDATE devices SET wrap=?3 WHERE id=?1 AND user_id=?2 AND wrap IS NULL
           AND EXISTS (SELECT 1 FROM users WHERE id=?2 AND status='pending')",
        params![r.device_id, user, r.device_wrap],
    )?;
    if n != 1 {
        // An identical repeat, from a device that did not hear the answer, gets the same answer
        // (SPEC §7 item 10). Anything else is refused.
        let repeat = tx
            .query_row(
                "SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id
                   WHERE d.id=?1 AND d.user_id=?2 AND d.wrap=?3 AND u.recovery_wrap=?4 AND u.status!='pending'",
                params![r.device_id, user, r.device_wrap, r.recovery_wrap],
                |_| Ok(()),
            )
            .optional()?;
        return match repeat {
            Some(()) => Ok(Json(json!({ "ok": true }))),
            None => Err(bad("device already set up")),
        };
    }
    tx.execute(
        "UPDATE users SET recovery_wrap=?2, status='active' WHERE id=?1 AND status='pending'",
        params![user, r.recovery_wrap],
    )?;
    // A claim is finished: the account is no longer an import (SPEC §7.4).
    let claimed: Option<String> = tx
        .query_row(
            "DELETE FROM imports WHERE id=?1 RETURNING pw",
            params![user],
            |r| r.get(0),
        )
        .optional()?;
    let (entry, device_name): (String, String) = tx.query_row(
        "SELECT u.entry, d.name FROM users u JOIN devices d ON d.user_id=u.id WHERE u.id=?1 AND d.id=?2",
        params![user, r.device_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let entry: Claim = serde_json::from_str(&entry).map_err(|_| internal("stored entry"))?;
    // The account enters the key-transparency log in the transaction that completes it, so a
    // completed account always has its entry; the in-memory leaf follows the commit, under the
    // same locks (database, then leaves) as every append.
    let mut leaves = g.kt_leaves.lock().unwrap();
    let leaf = Gate::kt_insert(&tx, &leaves, &user, &entry)?;
    Gate::log_in(
        &tx,
        &user,
        "account_created",
        "info",
        json!({ "device": r.device_id, "device_name": device_name, "claimed": claimed.is_some() }),
    )?;
    tx.commit()?;
    leaves.push(leaf);
    drop(leaves);
    drop(db);
    if let Some(pw) = claimed {
        g.in_blocking_pool(move |g| g.dummy_after_removal(&pw));
    }
    let g2 = g.clone();
    tokio::spawn(async move {
        g2.sync_witnesses().await;
    });
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

/// What a sign-in's check came to.
enum SignIn {
    Session(String, String),
    ClaimRequired,
    Refused,
}

async fn login(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    g.password_signin_on()?;
    let r: LoginReq = parse_body(&body)?;
    let check = g.password_check(g.client_of(&h, peer)).await?;
    // The failure floor counts from the moment this request's check starts (§7 item 15).
    let started = tokio::time::Instant::now();
    let g2 = g.clone();
    let out = check
        .run(move || login_checked(&g2, &r))
        .await
        .unwrap_or_else(|| Err(internal("sign-in failed")));
    match out? {
        SignIn::Session(user, session) => Ok(Json(json!({ "user_id": user, "session": session }))),
        SignIn::ClaimRequired => {
            g.hold_failure(started).await;
            Ok(Json(json!({ "claim_required": true })))
        }
        SignIn::Refused => {
            g.hold_failure(started).await;
            Err(unauthorized("email or password is incorrect"))
        }
    }
}

/// Sign-in proper, run under a password-check slot. Attempts are counted per email whether or
/// not it exists, every sign-in does one hash verification, and every failure (and
/// `claim_required`) is held to the failure floor, so an unknown or imported email answers like
/// any other (SPEC §7.2-3, L7). An imported email is checked against its imported hash until
/// its claim completes. An account whose sign-up was never completed is refused exactly as a
/// wrong password is (§7 item 14).
fn login_checked(g: &Gate, r: &LoginReq) -> ApiResult<SignIn> {
    let email = r.email.trim().to_lowercase();
    type Target = (Option<String>, Option<String>, Option<String>, bool);
    let (attempt, (user, hash, status, imported)) = {
        let db = g.db.lock().unwrap();
        let attempt = g
            .attempt_begin(&db, &email, true)?
            .ok_or_else(imports::too_many_attempts)?;
        let target: Target = match imports::import_for(&db, &email)? {
            Some(i) => (None, Some(i.pw), None, true),
            None => db
                .query_row(
                    "SELECT id, pw, status FROM users WHERE email=?1",
                    params![email],
                    |r| Ok((Some(r.get(0)?), Some(r.get(1)?), Some(r.get(2)?), false)),
                )
                .optional()?
                .unwrap_or((None, None, None, false)),
        };
        // An account without a password (`''`: made through tickets, or imported without a
        // hash) is answered exactly as an unknown email: the dummy check, and nothing recorded
        // against it (SPEC §7 item 17).
        let target = match target.1.as_deref() {
            Some("") => (None, None, None, false),
            _ => target,
        };
        (attempt, target)
    };
    let own = !imported && hash.is_some();
    let ok = g.check_password(hash.as_deref(), own, &r.password);
    let unfinished = status.as_deref() == Some("pending");
    if ok && unfinished {
        // Refused like a wrong password, at the same cost.
        g.match_dummy_cost(&r.password);
    }
    if !ok || unfinished {
        g.attempt_failed(
            &g.db.lock().unwrap(),
            &attempt,
            user.as_deref(),
            "login_failed",
        )?;
        return Ok(SignIn::Refused);
    }
    g.attempt_cleared(&g.db.lock().unwrap(), &email)?;
    if imported {
        return Ok(SignIn::ClaimRequired);
    }
    let (Some(user), Some(status)) = (user, status) else {
        return Ok(SignIn::Refused); // unreachable: it verified
    };
    if status == "suspended" || status == "deleted" {
        return Err(account_closed(&status));
    }
    let session = g.new_session(&g.db.lock().unwrap(), &user, None)?;
    Ok(SignIn::Session(user, session))
}

/// The refusal of a sign-in (password or ticket) for a suspended or deleted account.
fn account_closed(status: &str) -> ApiError {
    forbidden(format!("this account is {status}; contact the platform"))
}

async fn logout(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    if let Some(hash) = session_hash(&h) {
        g.db.lock()
            .unwrap()
            .execute("DELETE FROM sessions WHERE hash=?1", params![hash])?;
    }
    Ok(Json(json!({ "ok": true })))
}

fn devices_json(db: &Connection, user: &str) -> rusqlite::Result<Vec<Value>> {
    let mut st = db.prepare("SELECT id, name, status, created, last_unlock, unlocks, wrap IS NOT NULL FROM devices WHERE user_id=?1 ORDER BY created")?;
    let rows = st.query_map(params![user], |r| {
        Ok(json!({ "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "status": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?,
                   "last_unlock": r.get::<_, Option<i64>>(4)?, "unlocks": r.get::<_, i64>(5)?, "ready": r.get::<_, bool>(6)? }))
    })?;
    rows.collect()
}

async fn me(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let (email, name, status, created, sign_pub, box_pub): (
        String,
        String,
        String,
        i64,
        String,
        String,
    ) = db.query_row(
        "SELECT email, name, status, created, sign_pub, box_pub FROM users WHERE id=?1",
        params![s.user],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )?;
    let policy = g.policy_in(&db);
    let keeper = g.keeper && wraps::keeper_set_in(&db, &s.user)?;
    Ok(Json(
        json!({ "id": s.user, "email": email, "name": name, "status": status, "created": created, "sign_pub": sign_pub, "box_pub": box_pub,
                    "devices": devices_json(&db, &s.user)?, "policy": { "offline_grace_minutes": policy.offline_grace_minutes },
                    "passkeys": wraps::passkeys_in(&db, &s.user)?, "keeper": keeper }),
    ))
}

#[derive(Deserialize)]
struct UnlockReq {
    device_id: String,
    proof: Claim,
}

/// HTTP around `custody::decide_unlock`, the one place the gate decides to release its factor.
async fn unlock(State(g): G, h: HeaderMap, Json(r): Json<UnlockReq>) -> ApiResult<Json<Value>> {
    let hash = session_hash(&h).ok_or_else(|| unauthorized("sign in required"))?;
    // The session, the decision and the release under one hold of the lock: a revocation or
    // sign-out that lands first wins.
    let db = g.db.lock().unwrap();
    let (s, tied) = session_in(&db, &hash)?;
    if tied.as_deref().is_some_and(|d| d != r.device_id) {
        Gate::log_in(
            &db,
            &s.user,
            "unlock_denied",
            "high",
            json!({ "reason": "session belongs to another device", "device": r.device_id }),
        )?;
        return Err(forbidden(OTHER_DEVICE));
    }
    let policy = g.policy_in(&db);
    let now = now_ms();
    let dev: Option<DeviceRow> = db
        .query_row(
            "SELECT sign_pub, wrap, secret, status, name FROM devices WHERE id=?1 AND user_id=?2",
            params![r.device_id, s.user],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let recent: i64 = db.query_row(
        "SELECT COUNT(*) FROM events WHERE user_id=?1 AND kind='unlock' AND at>?2",
        params![s.user, (now - 60_000) as i64],
        |r| r.get(0),
    )?;
    let record = dev.as_ref().map(|(k, w, sec, st, _)| DeviceRecord {
        key: k,
        active: st == "active",
        ready: w.is_some() && sec.is_some(),
    });
    if let Err(d) = custody::decide_unlock(
        record,
        &r.proof,
        &s.user,
        &r.device_id,
        now,
        recent,
        policy.max_unlocks_per_minute,
    ) {
        Gate::log_in(
            &db,
            &s.user,
            "unlock_denied",
            d.risk,
            json!({ "reason": d.reason, "device": r.device_id, "device_name": dev.as_ref().map(|d| d.4.clone()) }),
        )?;
        if d.reason == custody::DEVICE_REVOKED {
            // A session that presents a revoked device ends with the refusal (SPEC §7 item 11).
            db.execute("DELETE FROM sessions WHERE hash=?1", params![hash])?;
        }
        let code = if d.reason == "rate limited" {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::FORBIDDEN
        };
        return Err(ApiError(code, unlock_refusal(d.reason)));
    }
    let (_, Some(wrap), Some(secret), _, name) = dev.unwrap() else {
        unreachable!("decide_unlock checked readiness")
    };
    let gate_secret = g.dec_secret(&r.device_id, &secret)?;
    db.execute(
        "UPDATE devices SET last_unlock=?2, unlocks = unlocks + 1 WHERE id=?1",
        params![r.device_id, now as i64],
    )?;
    tie_session(&db, &hash, &r.device_id)?;
    Gate::log_in(
        &db,
        &s.user,
        "unlock",
        "info",
        json!({ "device": r.device_id, "device_name": name }),
    )?;
    Ok(Json(
        json!({ "gate_secret": b64(&gate_secret), "wrap": wrap, "offline_grace_minutes": policy.offline_grace_minutes }),
    ))
}

/// Recoveries an account may start per day (`max_recoveries_per_day`), counting the recovery
/// code's, passkeys' and the Keeper wrap's together (SPEC §7 items 18 and 19). Beyond it the
/// refusal is logged and answered `429`.
fn recovery_budget_in(g: &Gate, db: &Connection, user: &str) -> ApiResult<()> {
    let n: i64 = db.query_row(
        "SELECT COUNT(*) FROM events WHERE user_id=?1 AND kind IN ('recovery_started', 'passkey_recovery_started', 'keeper_recovery_started') AND at>?2",
        params![user, (now_ms() - 86_400_000) as i64],
        |r| r.get(0),
    )?;
    if n < g.policy_in(db).max_recoveries_per_day {
        return Ok(());
    }
    Gate::log_in(
        db,
        user,
        "recovery_denied",
        "high",
        json!({ "reason": "rate limited" }),
    )?;
    Err(ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "too many recovery attempts today".into(),
    ))
}

async fn recover(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    recovery_budget_in(&g, &db, &s.user)?;
    let (wrap, secret): (Option<String>, Option<Vec<u8>>) = db.query_row(
        "SELECT recovery_wrap, recovery_secret FROM users WHERE id=?1",
        params![s.user],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (Some(wrap), Some(secret)) = (wrap, secret) else {
        return Err(forbidden("recovery is not available for this account"));
    };
    let rs = g.dec_secret(&format!("{}/recovery", s.user), &secret)?;
    Gate::log_in(&db, &s.user, "recovery_started", "medium", json!({}))?;
    Ok(Json(
        json!({ "recovery_gate_secret": b64(&rs), "recovery_wrap": wrap }),
    ))
}

/// Replacing a recovery code, step 1: a fresh recovery gate secret, plus a ticket (the gate's own
/// sealed copy, bound to this user) to hand back in step 2. Nothing changes yet: the current
/// recovery code keeps working until step 2 succeeds.
async fn new_recovery_secret(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let secret = crypto::random::<32>();
    let ticket = g.enc_secret(&format!("{}/recovery", s.user), &secret);
    Ok(Json(
        json!({ "recovery_gate_secret": b64(&secret), "ticket": b64(&ticket) }),
    ))
}

#[derive(Deserialize)]
struct ReplaceRecoveryReq {
    /// A `recovery` claim by the *user* key, carrying the new wrap and the step-1 ticket.
    proof: Claim,
}

/// Replacing a recovery code, step 2: swap in the new wrap and secret. The old code stops
/// working with the gate at this moment.
async fn replace_recovery(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<ReplaceRecoveryReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let user_pub: String = db.query_row(
        "SELECT sign_pub FROM users WHERE id=?1",
        params![s.user],
        |r| r.get(0),
    )?;
    let Some((wrap, ticket)) =
        custody::check_recovery_replace(&user_pub, &s.user, &r.proof, now_ms())
    else {
        Gate::log_in(
            &db,
            &s.user,
            "recovery_replace_denied",
            "high",
            json!({ "reason": "invalid proof of key possession" }),
        )?;
        return Err(forbidden(
            "only a device holding your keys can replace your recovery code",
        ));
    };
    let ticket = unb64(&ticket).map_err(|_| bad("bad ticket"))?;
    // The ticket must be a secret this gate sealed for this user (step 1).
    g.dec_secret(&format!("{}/recovery", s.user), &ticket)
        .map_err(|_| bad("bad ticket"))?;
    let n = db.execute(
        "UPDATE users SET recovery_wrap=?2, recovery_secret=?3 WHERE id=?1 AND status='active'",
        params![s.user, wrap, ticket],
    )?;
    if n != 1 {
        return Err(forbidden("this account can't change its recovery code"));
    }
    Gate::log_in(&db, &s.user, "recovery_replaced", "medium", json!({}))?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct RegisterDeviceReq {
    name: String,
    key: String,
    /// A `device` claim by the *user* key: proves the caller holds the root.
    proof: Claim,
}

async fn register_device(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<RegisterDeviceReq>,
) -> ApiResult<Json<Value>> {
    let hash = session_hash(&h).ok_or_else(|| unauthorized("sign in required"))?;
    // The session, the decision and the release under one hold of the lock (see `unlock`).
    let mut db = g.db.lock().unwrap();
    let (s, tied) = session_in(&db, &hash)?;
    if r.name.is_empty() || r.name.len() > 80 {
        return Err(bad("device name must be 1-80 characters"));
    }
    if tied.is_some() {
        Gate::log_in(
            &db,
            &s.user,
            "device_denied",
            "high",
            json!({ "reason": "session belongs to another device", "device_name": r.name }),
        )?;
        return Err(forbidden(OTHER_DEVICE));
    }
    let user_pub: String = db.query_row(
        "SELECT sign_pub FROM users WHERE id=?1",
        params![s.user],
        |r| r.get(0),
    )?;
    if !custody::check_device(&user_pub, &s.user, &r.key, &r.proof) {
        Gate::log_in(
            &db,
            &s.user,
            "device_denied",
            "high",
            json!({ "reason": "invalid proof of key possession", "device_name": r.name }),
        )?;
        return Err(forbidden(
            "only a device holding your keys can add a new device",
        ));
    }
    let id = new_id("d");
    let secret = crypto::random::<32>();
    // The sign-in that enrolls this device (after recovery or approval) now belongs to it.
    let tx = db.transaction()?;
    tx.execute("INSERT INTO devices(id, user_id, name, sign_pub, secret, status, created) VALUES(?1, ?2, ?3, ?4, ?5, 'active', ?6)", params![id, s.user, r.name, r.key, g.enc_secret(&id, &secret), now_ms() as i64])?;
    tie_session(&tx, &hash, &id)?;
    Gate::log_in(
        &tx,
        &s.user,
        "device_added",
        "medium",
        json!({ "device": id, "device_name": r.name }),
    )?;
    tx.commit()?;
    Ok(Json(
        json!({ "device_id": id, "gate_secret": b64(&secret) }),
    ))
}

#[derive(Deserialize)]
struct WrapReq {
    wrap: String,
}

async fn put_wrap(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<WrapReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    unb64(&r.wrap).map_err(|_| bad("bad wrap"))?;
    let n = g.db.lock().unwrap().execute("UPDATE devices SET wrap=?3 WHERE id=?1 AND user_id=?2 AND wrap IS NULL AND status='active'", params![id, s.user, r.wrap])?;
    if n != 1 {
        return Err(bad("device not found or already set up"));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn revoke_own_device(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let mut db = g.db.lock().unwrap();
    let s = device_session_in(&db, &h)?;
    let tx = db.transaction()?;
    if !revoke_device(&tx, &id, Some(&s.user))? {
        return Err(not_found("no such device"));
    }
    Gate::log_in(
        &tx,
        &s.user,
        "device_revoked",
        "medium",
        json!({ "device": id, "by": "user" }),
    )?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}

// ---- Device approval (existing device vouches for a new one) -------------------

#[derive(Deserialize)]
struct PendingReq {
    name: String,
    sign_pub: String,
    box_pub: String,
}

async fn create_pending(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<PendingReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let sp = key_of(&r.sign_pub, crypto::SIGN_PUB_LEN).ok_or_else(|| bad("bad key"))?;
    let bp = key_of(&r.box_pub, crypto::BOX_PUB_LEN).ok_or_else(|| bad("bad key"))?;
    if r.name.is_empty() || r.name.len() > 80 {
        return Err(bad("device name must be 1-80 characters"));
    }
    let code = haystash_core::custody::approval_code(&sp, &bp);
    let id = new_id("p");
    let db = g.db.lock().unwrap();
    db.execute("INSERT INTO pending(id, user_id, name, sign_pub, box_pub, code, status, created) VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'waiting', ?7)", params![id, s.user, r.name, r.sign_pub, r.box_pub, code, now_ms() as i64])?;
    Gate::log_in(
        &db,
        &s.user,
        "device_approval_requested",
        "medium",
        json!({ "pending": id, "device_name": r.name }),
    )?;
    Ok(Json(json!({ "id": id, "code": code })))
}

async fn list_pending(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let mut st = db.prepare("SELECT id, name, sign_pub, box_pub, code, created FROM pending WHERE user_id=?1 AND status='waiting' AND created>?2")?;
    let rows = st
        .query_map(params![s.user, (now_ms() - 15 * 60_000) as i64], |r| {
            Ok(json!({ "id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "sign_pub": r.get::<_, String>(2)?, "box_pub": r.get::<_, String>(3)?, "code": r.get::<_, String>(4)?, "created": r.get::<_, i64>(5)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "pending": rows })))
}

async fn get_pending(State(g): G, h: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let row: Option<(String, Option<String>)> = db
        .query_row(
            "SELECT status, sealed FROM pending WHERE id=?1 AND user_id=?2",
            params![id, s.user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (status, sealed) = row.ok_or_else(|| not_found("no such request"))?;
    Ok(Json(json!({ "status": status, "sealed": sealed })))
}

#[derive(Deserialize)]
struct ApproveReq {
    sealed: String,
    proof: Claim,
}

async fn approve_pending(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<ApproveReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let (box_pub, name): (String, String) = db
        .query_row(
            "SELECT box_pub, name FROM pending WHERE id=?1 AND user_id=?2 AND status='waiting'",
            params![id, s.user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| not_found("no such request"))?;
    let user_pub: String = db.query_row(
        "SELECT sign_pub FROM users WHERE id=?1",
        params![s.user],
        |r| r.get(0),
    )?;
    if !custody::check_approval(&user_pub, &id, &box_pub, &r.proof) {
        return Err(forbidden("approval must be signed by one of your devices"));
    }
    unb64(&r.sealed).map_err(|_| bad("bad sealed key"))?;
    db.execute(
        "UPDATE pending SET status='approved', sealed=?2 WHERE id=?1",
        params![id, r.sealed],
    )?;
    Gate::log_in(
        &db,
        &s.user,
        "device_approved",
        "medium",
        json!({ "pending": id, "device_name": name }),
    )?;
    Ok(Json(json!({ "ok": true })))
}

// ---- Access log -------------------------------------------------------------------

fn events_json(db: &Connection, user: &str, limit: i64) -> rusqlite::Result<Vec<Value>> {
    let mut st = db.prepare("SELECT seq, kind, risk, detail, at, hash FROM events WHERE user_id=?1 ORDER BY seq DESC LIMIT ?2")?;
    let mut v = st
        .query_map(params![user, limit], |r| {
            Ok(json!({ "seq": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "risk": r.get::<_, String>(2)?,
                       "detail": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or_default(), "detail_raw": r.get::<_, String>(3)?, "at": r.get::<_, i64>(4)?, "hash": r.get::<_, String>(5)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    v.reverse();
    Ok(v)
}

/// The user's full chain + a gate signature over its head. Clients re-hash the chain and
/// remember the head: any rewrite or deletion of history becomes detectable.
async fn my_events(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let events = events_json(&db, &s.user, 1_000_000)?;
    let head = events
        .last()
        .and_then(|e| e["hash"].as_str())
        .unwrap_or("")
        .to_string();
    let head = Claim::sign(
        &g.sign,
        KIND_LOG_HEAD,
        &LogHead {
            user: s.user.clone(),
            head,
            count: events.len() as u64,
        },
    );
    Ok(Json(
        json!({ "user": s.user, "events": events, "head": head }),
    ))
}

// ---- Directory, mailbox, grants ------------------------------------------------------

#[derive(Deserialize)]
struct DirQuery {
    email: Option<String>,
    id: Option<String>,
}

async fn directory(State(g): G, h: HeaderMap, Query(q): Query<DirQuery>) -> ApiResult<Json<Value>> {
    g.session(&h)?;
    let db = g.db.lock().unwrap();
    let (col, val) = match (&q.email, &q.id) {
        (Some(e), _) => ("email", e.trim().to_lowercase()),
        (_, Some(i)) => ("id", i.clone()),
        _ => return Err(bad("email or id required")),
    };
    let row: Option<(String, String, String, String, String, String)> = db
        // An email finds only an account that signs in with it: one without a password (made
        // through tickets) shows an email for display only, which the app's backend sets, so
        // it is found by id alone, the name its directory entry carries (SPEC §7 item 17).
        .query_row(&format!("SELECT id, email, name, sign_pub, box_pub, entry FROM users WHERE {col}=?1 AND status='active' AND (?2 OR pw!='')"), params![val, col == "id"], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))
        .optional()?;
    let (id, email, name, sp, bp, entry) =
        row.ok_or_else(|| not_found("no active user with that address"))?;
    drop(db);
    let kt = g.kt_proof_for(&id);
    Ok(Json(
        json!({ "id": id, "email": email, "name": name, "sign_pub": sp, "box_pub": bp, "entry": serde_json::from_str::<Value>(&entry).unwrap_or_default(), "kt": kt }),
    ))
}

#[derive(Deserialize)]
struct MailReq {
    to: String,
    kind: String,
    blob: String,
}

async fn send_mail(State(g): G, h: HeaderMap, Json(r): Json<MailReq>) -> ApiResult<Json<Value>> {
    let db = g.db.lock().unwrap();
    let s = device_session_in(&db, &h)?;
    if r.blob.len() > 64 * 1024 || r.kind.len() > 40 {
        return Err(bad("message too large"));
    }
    unb64(&r.blob).map_err(|_| bad("blob must be base64url (sealed)"))?;
    if db
        .query_row(
            "SELECT 1 FROM users WHERE id=?1 AND status='active'",
            params![r.to],
            |_| Ok(()),
        )
        .optional()?
        .is_none()
    {
        return Err(not_found("recipient not found"));
    }
    db.execute(
        "INSERT INTO mailbox(to_user, from_user, kind, blob, created) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![r.to, s.user, r.kind, r.blob, now_ms() as i64],
    )?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct SinceQuery {
    #[serde(default)]
    since: i64,
}

async fn read_mail(
    State(g): G,
    h: HeaderMap,
    Query(q): Query<SinceQuery>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    let mut st = db.prepare("SELECT seq, from_user, kind, blob, created FROM mailbox WHERE to_user=?1 AND seq>?2 ORDER BY seq LIMIT 500")?;
    let rows = st
        .query_map(params![s.user, q.since], |r| Ok(json!({ "seq": r.get::<_, i64>(0)?, "from": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?, "blob": r.get::<_, String>(3)?, "created": r.get::<_, i64>(4)? })))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "messages": rows })))
}

#[derive(Deserialize)]
struct GrantReq {
    grantee: String,
    label: String,
    stream: String,
    sealed: String,
    minutes: u64,
}

async fn create_grant(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<GrantReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    if !g.services.iter().any(|(n, _)| n == &r.grantee) {
        return Err(bad("unknown service"));
    }
    if r.minutes == 0 || r.minutes > 7 * 24 * 60 {
        return Err(bad("grant length must be between 1 minute and 7 days"));
    }
    if !haystash_core::stream::valid_stream_id(&r.stream) || r.label.len() > 120 {
        return Err(bad("bad grant"));
    }
    unb64(&r.sealed).map_err(|_| bad("bad sealed key"))?;
    let id = new_id("g");
    let expires = now_ms() + r.minutes * 60_000;
    let db = g.db.lock().unwrap();
    db.execute("INSERT INTO grants(id, user_id, grantee, label, stream, sealed, expires, created) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)", params![id, s.user, r.grantee, r.label, r.stream, r.sealed, expires as i64, now_ms() as i64])?;
    Gate::log_in(
        &db,
        &s.user,
        "grant_created",
        "info",
        json!({ "grant": id, "grantee": r.grantee, "label": r.label, "minutes": r.minutes }),
    )?;
    Ok(Json(json!({ "id": id, "expires": expires })))
}

fn grants_json(db: &Connection, user: Option<&str>) -> rusqlite::Result<Vec<Value>> {
    let sql = "SELECT g.id, g.user_id, u.name, u.email, g.grantee, g.label, g.stream, g.expires, g.revoked, g.created, g.uses FROM grants g JOIN users u ON u.id=g.user_id WHERE (?1 IS NULL OR g.user_id=?1) ORDER BY g.created DESC LIMIT 500";
    let mut st = db.prepare(sql)?;
    let now = now_ms() as i64;
    let rows = st.query_map(params![user], |r| {
        let expires: i64 = r.get(7)?;
        let revoked: Option<i64> = r.get(8)?;
        let state = if revoked.is_some() { "revoked" } else if expires <= now { "expired" } else { "active" };
        Ok(json!({ "id": r.get::<_, String>(0)?, "user": r.get::<_, String>(1)?, "user_name": r.get::<_, String>(2)?, "user_email": r.get::<_, String>(3)?,
                   "grantee": r.get::<_, String>(4)?, "label": r.get::<_, String>(5)?, "stream": r.get::<_, String>(6)?, "expires": expires,
                   "state": state, "created": r.get::<_, i64>(9)?, "uses": r.get::<_, i64>(10)? }))
    })?;
    rows.collect()
}

async fn my_grants(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h)?;
    let db = g.db.lock().unwrap();
    Ok(Json(json!({ "grants": grants_json(&db, Some(&s.user))? })))
}

async fn revoke_grant(State(g): G, h: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let db = g.db.lock().unwrap();
    let s = device_session_in(&db, &h)?;
    let n = db.execute(
        "UPDATE grants SET revoked=?3 WHERE id=?1 AND user_id=?2 AND revoked IS NULL",
        params![id, s.user, now_ms() as i64],
    )?;
    if n != 1 {
        return Err(not_found("no active grant with that id"));
    }
    Gate::log_in(
        &db,
        &s.user,
        "grant_revoked",
        "info",
        json!({ "grant": id }),
    )?;
    Ok(Json(json!({ "ok": true })))
}

// ---- Platform admin: manage users without access to their data ------------------------

async fn admin_overview(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let q = |sql: &str| -> rusqlite::Result<i64> { db.query_row(sql, [], |r| r.get(0)) };
    let day = (now_ms() - 86_400_000) as i64;
    Ok(Json(json!({
        "users": q("SELECT COUNT(*) FROM users WHERE status!='deleted'")?,
        "active_users": q("SELECT COUNT(*) FROM users WHERE status='active'")?,
        "suspended_users": q("SELECT COUNT(*) FROM users WHERE status='suspended'")?,
        "devices": q("SELECT COUNT(*) FROM devices WHERE status='active'")?,
        "unlocks_24h": db.query_row("SELECT COUNT(*) FROM events WHERE kind='unlock' AND at>?1", params![day], |r| r.get::<_, i64>(0))?,
        "risk_events_24h": db.query_row("SELECT COUNT(*) FROM events WHERE risk IN ('medium','high') AND at>?1", params![day], |r| r.get::<_, i64>(0))?,
        "active_grants": db.query_row("SELECT COUNT(*) FROM grants WHERE revoked IS NULL AND expires>?1", params![now_ms() as i64], |r| r.get::<_, i64>(0))?,
    })))
}

#[derive(Deserialize)]
struct UserQuery {
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// The most users `GET /admin/users` returns at once, and its default (SPEC §7 item 13).
const USERS_PAGE: i64 = 500;

/// `GET /admin/users?q&limit&offset`: `{users, total}`, where `total` counts every user
/// matching `q`. `limit` is clamped to 0..=500 (default 500), `offset` to 0 or more.
async fn admin_users(
    State(g): G,
    h: HeaderMap,
    Query(q): Query<UserQuery>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let pat = format!("%{}%", q.q.unwrap_or_default().to_lowercase());
    let limit = q.limit.unwrap_or(USERS_PAGE).clamp(0, USERS_PAGE);
    let offset = q.offset.unwrap_or(0).max(0);
    let total: i64 = db.query_row(
        "SELECT COUNT(*) FROM users u WHERE (lower(u.email) LIKE ?1 OR lower(u.name) LIKE ?1)",
        params![pat],
        |r| r.get(0),
    )?;
    let mut st = db.prepare(
        "SELECT u.id, u.email, u.name, u.status, u.created, u.last_seen,
                (SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id AND d.status='active'),
                (SELECT COUNT(*) FROM events e WHERE e.user_id=u.id AND e.risk IN ('medium','high') AND e.at>?2)
         FROM users u WHERE (lower(u.email) LIKE ?1 OR lower(u.name) LIKE ?1) ORDER BY u.created DESC, u.id LIMIT ?3 OFFSET ?4",
    )?;
    let rows = st
        .query_map(params![pat, (now_ms() - 7 * 86_400_000) as i64, limit, offset], |r| {
            Ok(json!({ "id": r.get::<_, String>(0)?, "email": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
                       "created": r.get::<_, i64>(4)?, "last_seen": r.get::<_, Option<i64>>(5)?, "devices": r.get::<_, i64>(6)?, "risk_7d": r.get::<_, i64>(7)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "users": rows, "total": total })))
}

async fn admin_user(State(g): G, h: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let row: Option<(String, String, String, i64, Option<i64>)> = db
        .query_row(
            "SELECT email, name, status, created, last_seen FROM users WHERE id=?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let (email, name, status, created, last_seen) = row.ok_or_else(|| not_found("no such user"))?;
    let sessions: i64 = db.query_row(
        "SELECT COUNT(*) FROM sessions WHERE user_id=?1 AND expires>?2",
        params![id, now_ms() as i64],
        |r| r.get(0),
    )?;
    Ok(Json(
        json!({ "id": id, "email": email, "name": name, "status": status, "created": created, "last_seen": last_seen, "sessions": sessions,
                    "devices": devices_json(&db, &id)?, "events": events_json(&db, &id, 200)?, "grants": grants_json(&db, Some(&id))? }),
    ))
}

fn admin_set_status(
    g: &Gate,
    id: &str,
    from: &[&str],
    to: &str,
    kind: &str,
    risk: &str,
) -> ApiResult<()> {
    let db = g.db.lock().unwrap();
    let status: String = db
        .query_row("SELECT status FROM users WHERE id=?1", params![id], |r| {
            r.get(0)
        })
        .optional()?
        .ok_or_else(|| not_found("no such user"))?;
    if status == "pending" {
        // An unfinished signup or claim: it has no usable keys yet, and making it active here
        // would bypass `/signup/complete` (and leave a claim's import behind).
        return Err(ApiError(
            StatusCode::CONFLICT,
            "this account has not finished signing up".into(),
        ));
    }
    if !from.contains(&status.as_str()) {
        return Err(bad(format!("user is {status}")));
    }
    db.execute("UPDATE users SET status=?2 WHERE id=?1", params![id, to])?;
    if to != "active" {
        db.execute("DELETE FROM sessions WHERE user_id=?1", params![id])?;
    }
    Gate::log_in(&db, id, kind, risk, json!({ "by": "platform" }))?;
    Ok(())
}

async fn admin_suspend(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    admin_set_status(
        &g,
        &id,
        &["active"],
        "suspended",
        "account_suspended",
        "high",
    )?;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_reactivate(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    admin_set_status(
        &g,
        &id,
        &["suspended"],
        "active",
        "account_reactivated",
        "medium",
    )?;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_signout(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let n = db.execute("DELETE FROM sessions WHERE user_id=?1", params![id])?;
    Gate::log_in(
        &db,
        &id,
        "signed_out_everywhere",
        "medium",
        json!({ "by": "platform", "sessions": n }),
    )?;
    Ok(Json(json!({ "ok": true, "sessions_ended": n })))
}

/// Crypto-shredding: destroy every gate secret and wrapped root for the user. Without the
/// gate share no device or recovery code can ever unwrap their root again, so every copy of
/// their data on every node becomes permanently unreadable.
async fn admin_delete_user(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let exists = db
        .query_row(
            "SELECT 1 FROM users WHERE id=?1 AND status!='deleted'",
            params![id],
            |_| Ok(()),
        )
        .optional()?;
    if exists.is_none() {
        return Err(not_found("no such user"));
    }
    g.deletion_allowed(&db, &id)?;
    // An account without a password frees its display email (it never signed in with it).
    let n = db.execute(
        "UPDATE users SET status='deleted', recovery_secret=NULL, recovery_wrap=NULL, pw='!',
                          email=CASE WHEN pw='' THEN 'id:' || id ELSE email END
                        WHERE id=?1 AND status!='deleted'",
        params![id],
    )?;
    if n != 1 {
        return Err(not_found("no such user"));
    }
    // An unfinished claim must not be claimable again once its account is deleted.
    db.execute("DELETE FROM imports WHERE id=?1", params![id])?;
    let d = db.execute(
        "UPDATE devices SET status='revoked', secret=NULL, wrap=NULL WHERE user_id=?1",
        params![id],
    )?;
    db.execute("DELETE FROM sessions WHERE user_id=?1", params![id])?;
    // Passkey and Keeper wraps hold gate halves too.
    db.execute("DELETE FROM wraps WHERE user_id=?1", params![id])?;
    db.execute(
        "UPDATE grants SET revoked=?2 WHERE user_id=?1 AND revoked IS NULL",
        params![id, now_ms() as i64],
    )?;
    Gate::log_in(
        &db,
        &id,
        "account_deleted",
        "high",
        json!({ "by": "platform", "devices_shredded": d }),
    )?;
    Ok(Json(json!({ "ok": true, "devices_shredded": d })))
}

async fn admin_revoke_device(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let mut db = g.db.lock().unwrap();
    let tx = db.transaction()?;
    let user: String = tx
        .query_row(
            "SELECT user_id FROM devices WHERE id=?1",
            params![id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| not_found("no such device"))?;
    revoke_device(&tx, &id, None)?;
    Gate::log_in(
        &tx,
        &user,
        "device_revoked",
        "high",
        json!({ "device": id, "by": "platform" }),
    )?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct EventQuery {
    risk: Option<String>,
    limit: Option<i64>,
}

async fn admin_events(
    State(g): G,
    h: HeaderMap,
    Query(q): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let only_risky = q.risk.as_deref() == Some("elevated");
    let mut st = db.prepare("SELECT e.seq, e.user_id, u.email, e.kind, e.risk, e.detail, e.at FROM events e LEFT JOIN users u ON u.id=e.user_id WHERE (?1 = 0 OR e.risk IN ('medium','high')) ORDER BY e.seq DESC LIMIT ?2")?;
    let rows = st
        .query_map(params![only_risky as i64, q.limit.unwrap_or(200).clamp(1, 2000)], |r| {
            Ok(json!({ "seq": r.get::<_, i64>(0)?, "user": r.get::<_, String>(1)?, "email": r.get::<_, Option<String>>(2)?, "kind": r.get::<_, String>(3)?,
                       "risk": r.get::<_, String>(4)?, "detail": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or_default(), "at": r.get::<_, i64>(6)? }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "events": rows })))
}

/// The policy in force: the deletion limit never reads above the operator's ceiling, which
/// may have been lowered since it was stored.
async fn admin_get_policy(State(g): G, h: HeaderMap) -> ApiResult<Json<Policy>> {
    g.require_admin(&h)?;
    let mut p = g.policy();
    p.max_deletes_per_hour = p.max_deletes_per_hour.min(g.max_deletes_ceiling);
    Ok(Json(p))
}

/// Change the policy. Fields the request leaves out keep their current values (the deletion
/// limit as it reads, capped by the ceiling); the deletion limit can never exceed the
/// operator's ceiling. Every change is a high-risk event.
async fn admin_put_policy(
    State(g): G,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> ApiResult<Json<Policy>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let old = g.policy_in(&db);
    let given = v
        .as_object()
        .ok_or_else(|| bad("policy must be an object"))?;
    let mut merged = json!(Policy {
        max_deletes_per_hour: old.max_deletes_per_hour.min(g.max_deletes_ceiling),
        ..old.clone()
    });
    let fields = merged.as_object_mut().expect("a policy is an object");
    for (k, val) in given {
        fields.insert(k.clone(), val.clone());
    }
    let p: Policy = serde_json::from_value(merged).map_err(|e| bad(format!("bad policy: {e}")))?;
    if p.max_unlocks_per_minute < 1
        || p.session_hours == 0
        || p.lock_after_failed_logins < 1
        || !(0..=g.max_deletes_ceiling).contains(&p.max_deletes_per_hour)
        || p.offline_grace_minutes > 60 * 24 * 30
    {
        return Err(bad("policy values out of range"));
    }
    let (before, after) = (json!(old), json!(p));
    let mut changed: Vec<&String> = after
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| before.get(k.as_str()) != Some(v))
        .map(|(k, _)| k)
        .collect();
    changed.sort();
    db.execute(
        "INSERT OR REPLACE INTO policy(k, v) VALUES('policy', ?1)",
        params![after.to_string()],
    )?;
    if !changed.is_empty() {
        Gate::log_in(
            &db,
            POLICY_LOG,
            "policy_changed",
            "high",
            json!({ "by": "platform", "changed": changed }),
        )?;
    }
    Ok(Json(p))
}

/// The access-log stream for platform-wide events. Not a valid user or import id.
const POLICY_LOG: &str = "gate:policy";

async fn admin_grants(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    Ok(Json(json!({ "grants": grants_json(&db, None)? })))
}

#[derive(Deserialize)]
struct InviteReq {
    email: String,
    name: String,
}

async fn admin_invite(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<InviteReq>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let email = r.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(bad("enter a valid email address"));
    }
    let code = haystash_core::encoding::base32(&crypto::random::<10>());
    g.db.lock().unwrap().execute(
        "INSERT INTO invites(code, email, name, created) VALUES(?1, ?2, ?3, ?4)",
        params![code, email, r.name.trim(), now_ms() as i64],
    )?;
    Ok(Json(json!({ "code": code, "email": email })))
}

async fn admin_invites(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let mut st = db.prepare(
        "SELECT code, email, name, created, used FROM invites ORDER BY created DESC LIMIT 200",
    )?;
    let rows = st
        .query_map([], |r| Ok(json!({ "code": r.get::<_, String>(0)?, "email": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?, "created": r.get::<_, i64>(3)?, "used": r.get::<_, Option<i64>>(4)? })))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "invites": rows })))
}

/// Refuse to open a database written by an incompatible build, with a clear message instead of
/// failing later with SQL errors. Fresh files are stamped with `version`.
/// (sign_pub, wrap, secret, status, name) of a device row.
type DeviceRow = (String, Option<String>, Option<Vec<u8>>, String, String);

/// Add a column to an existing table if it isn't there yet. Returns whether it was added.
fn add_column(conn: &Connection, table: &str, column: &str, decl: &str) -> rusqlite::Result<bool> {
    let present = conn
        .prepare(&format!("SELECT {column} FROM {table} LIMIT 0"))
        .is_ok();
    if !present {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    }
    Ok(!present)
}

/// A configuration the gate refuses to start with.
fn config_error(msg: &str) -> rusqlite::Error {
    rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISUSE),
        Some(format!("Key Gate configuration: {msg}")),
    )
}

pub fn schema_guard(conn: &Connection, version: i32, what: &str) -> rusqlite::Result<()> {
    let found: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
        [],
        |r| r.get(0),
    )?;
    if tables == 0 {
        return conn.execute_batch(&format!("PRAGMA user_version={version}"));
    }
    if found != version {
        let msg = format!("{what} database is schema v{found}, this build needs v{version}. This build is not compatible with that data: start from an empty data directory (or move the old one aside).");
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISMATCH),
            Some(msg),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every entry of `CODES`: its error, raised as the gate raises it, carries the code and the
    /// unchanged sentence; no two entries share a code or a (status, sentence).
    #[test]
    fn every_code_in_the_table_reaches_the_body() {
        // How the gate raises each of them: the constants at the raising sites, and the unlock
        // refusals from `custody`'s own reasons.
        let raised = [
            unauthorized(SESSION_EXPIRED),
            ApiError(StatusCode::CONFLICT, EMAIL_TAKEN.into()),
            forbidden(unlock_refusal(custody::DEVICE_REVOKED)),
            forbidden(unlock_refusal(custody::DEVICE_INCOMPLETE)),
            forbidden(PASSWORD_SIGNIN_OFF),
            forbidden(DEVICE_REQUIRED),
            ApiError(StatusCode::CONFLICT, wraps::PASSKEY_EXISTS.into()),
            bad(wraps::TOO_MANY_PASSKEYS),
            not_found(wraps::NO_SUCH_PASSKEY),
            forbidden(wraps::KEEPER_OFF),
            not_found(wraps::KEEPER_NOT_SET),
        ];
        assert_eq!(raised.len(), CODES.len());
        for (status, sentence, code) in CODES {
            let e = raised
                .iter()
                .find(|e| e.0 == status && e.1 == sentence)
                .unwrap_or_else(|| panic!("no raising site for {code}"));
            assert_eq!(e.code(), Some(code));
            assert_eq!(e.body(), json!({ "error": sentence, "code": code }));
            assert_eq!(CODES.iter().filter(|c| c.2 == code).count(), 1, "{code}");
            assert_eq!(
                CODES
                    .iter()
                    .filter(|c| c.0 == status && c.1 == sentence)
                    .count(),
                1,
                "{code}"
            );
        }
        // The same sentence under another status, and every other error, has no code.
        assert_eq!(forbidden(SESSION_EXPIRED).code(), None);
        assert_eq!(forbidden(unlock_refusal("rate limited")).code(), None);
        assert_eq!(forbidden(OTHER_DEVICE).code(), None);
        assert_eq!(
            unauthorized("invalid email or password").body(),
            json!({ "error": "invalid email or password" })
        );
    }
}
