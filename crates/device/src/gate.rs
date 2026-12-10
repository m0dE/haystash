//! The gate factor (D5 "freeze") and the recovery escrow (D5 "72 hours").
//!
//! A device's keys are stored wrapped under two factors (`haystash_core::custody::Wrap`): a
//! **device factor** kept on the device and a **gate factor** kept by a [`GateService`]. Without
//! the gate factor nothing opens. The service hands a factor back only to a request signed by
//! the key that enrolled it (an *unlock key* derived from the device factor, so a stolen gate
//! database alone opens nothing and a stolen device disk alone opens nothing).
//!
//! One type, two modes:
//!
//! - [`Mode::Gate`]: the platform's half. Releases at once, unless the platform froze the device
//!   or the whole space. Refusing is **freeze**: the platform can freeze, it cannot decrypt.
//! - [`Mode::Escrow`]: the recovery escrow, run by someone other than the platform (Haystash or
//!   a third party). It cannot be frozen. It releases a recovery kit's factor only after the kit
//!   holder announced the recovery and the delay (72 hours) has passed. The announcement is
//!   public ([`GateService::announcements`]), so remaining members can see it coming.
//!
//! [`GateService::router`] is the axum router a platform backend mounts; [`GateClient`] is the
//! typed client. Storage is one SQLite database (a file, or in memory).
//!
//! **Requests (security review).** A proof ([`GateProof`]) carries a random nonce and is taken
//! once: the service keeps the id of every proof it accepted until the proof's time window has
//! passed, so a request seen in transit cannot be replayed. A factor request also carries a
//! one-time box key ([`bound_proof`]); the factor comes back sealed to it, so even a request
//! captured before it arrived yields nothing readable. Enrolment over HTTP needs the enrolment
//! token: a service started without one refuses every enrolment (embedding code can still call
//! [`GateService::enroll`]). The escrow's announcement is good for [`RELEASE_WINDOW_MS`] after
//! the delay; after that the kit holder must announce again and wait again.

use crate::error::{DeviceError, Result};
use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::crypto::{self, BoxKey, SigningKey, VerifyKey};
use haystash_core::custody::KIND_UNLOCK;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{Claim, Secret};
use haystash_relay::Clock;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// Claim kind of a recovery announcement (body: [`GateProof`]).
pub const KIND_ANNOUNCE: &str = "recovery-announce";
/// How old a signed request may be (either way), as for the relay's rules.
pub const PROOF_WINDOW_MS: u64 = 5 * 60 * 1000;
/// The design's recovery delay *(placeholder)*: 72 hours.
pub const RECOVERY_DELAY_MS: u64 = 72 * 3_600_000;
/// Header carrying the enrolment token (if the service was given one).
pub const ENROLL_HEADER: &str = "x-haystash-enroll";
/// Header carrying the admin token for freeze / unfreeze.
pub const ADMIN_HEADER: &str = "x-haystash-admin";
/// How long after the delay an escrow announcement stays good. After it, announce again (and
/// wait again): an old announcement is not a standing permission.
pub const RELEASE_WINDOW_MS: u64 = 7 * 24 * 3_600_000;
/// Longest space or device name the service keeps.
const MAX_NAME: usize = 256;
/// The names recovery kits are enrolled under (`recovery-kit/<key id>`). A gate records every
/// release of such a factor in its public announcement list.
pub const KIT_LABEL_PREFIX: &str = "recovery-kit/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum Mode {
    Gate,
    Escrow { delay_ms: u64 },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EnrollIn {
    pub space: String,
    /// The device id (or `"recovery-kit"` for a recovery kit).
    pub device: String,
    /// Public key (base64url) of the unlock key that must sign later requests.
    pub unlock_key: String,
    /// The factor to keep (base64url, 32 bytes).
    pub factor: String,
}

/// The body of a gate request: who asks, when, a once-only nonce, and (for a factor) the
/// one-time box key the factor is sealed to. Signed by the enrolled unlock key.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GateProof {
    /// The space id.
    pub user: String,
    /// The device id (or the kit label).
    pub device: String,
    pub ts: u64,
    /// 16 random bytes, base64url. A proof is accepted once.
    pub nonce: String,
    /// One-time box public key (base64url): the factor comes back sealed to it. Required for
    /// `unlock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProofIn {
    /// A claim of kind `unlock` (factor) or `recovery-announce`, body [`GateProof`]
    /// `{user: space, device, ts, nonce, reply?}`, signed by the enrolled unlock key.
    pub proof: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FactorOut {
    /// The factor sealed to the request's reply key (base64url).
    pub factor: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub space: String,
    pub device: String,
    pub at_ms: u64,
    pub release_at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FreezeIn {
    pub space: String,
    /// One device; `None` freezes every device of the space (and its recovery kit at the gate).
    #[serde(default)]
    pub device: Option<String>,
}

/// A refusal: `{code, reason, release_at_ms?}`. Codes: `frozen`, `waiting`, `not-found`,
/// `bad-proof`, `exists`, `unauthorised`, `invalid`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GateRefusal {
    pub code: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_at_ms: Option<u64>,
}

impl GateRefusal {
    fn new(code: &str, reason: &str) -> Self {
        GateRefusal {
            code: code.into(),
            reason: reason.into(),
            release_at_ms: None,
        }
    }
    fn status(&self) -> StatusCode {
        match self.code.as_str() {
            "frozen" | "unauthorised" | "bad-proof" => StatusCode::FORBIDDEN,
            "waiting" => StatusCode::TOO_EARLY,
            "not-found" => StatusCode::NOT_FOUND,
            "exists" => StatusCode::CONFLICT,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

impl IntoResponse for GateRefusal {
    fn into_response(self) -> Response {
        (self.status(), Json(self)).into_response()
    }
}

type GResult<T> = std::result::Result<T, GateRefusal>;

/// The server half. Cheap to clone.
#[derive(Clone)]
pub struct GateService {
    inner: Arc<Inner>,
}

struct Inner {
    mode: Mode,
    clock: Arc<dyn Clock>,
    db: Mutex<Connection>,
    enroll_token: Option<String>,
    admin_token: Option<String>,
}

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS factors (space TEXT, device TEXT, unlock_key TEXT NOT NULL,
        factor TEXT NOT NULL, PRIMARY KEY (space, device));
    CREATE TABLE IF NOT EXISTS frozen (space TEXT, device TEXT, PRIMARY KEY (space, device));
    CREATE TABLE IF NOT EXISTS announcements (space TEXT, device TEXT, at_ms INTEGER NOT NULL,
        PRIMARY KEY (space, device));
    CREATE TABLE IF NOT EXISTS used_proofs (id TEXT PRIMARY KEY, until_ms INTEGER NOT NULL);
";

fn db_err(e: rusqlite::Error) -> GateRefusal {
    GateRefusal::new("internal", &e.to_string())
}

impl GateService {
    /// A service in `mode`, storing in the SQLite file at `path` (in memory if `None`).
    pub fn new(mode: Mode, clock: Arc<dyn Clock>, path: Option<&Path>) -> Result<Self> {
        let conn = match path {
            Some(p) => Connection::open(p),
            None => Connection::open_in_memory(),
        }
        .map_err(|e| DeviceError::Gate(e.to_string()))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| DeviceError::Gate(e.to_string()))?;
        Ok(GateService {
            inner: Arc::new(Inner {
                mode,
                clock,
                db: Mutex::new(conn),
                enroll_token: None,
                admin_token: None,
            }),
        })
    }

    /// Require `token` (header `x-haystash-enroll`) to enrol, and `admin` (header
    /// `x-haystash-admin`) to freeze over HTTP. Without an enrolment token the HTTP enrolment
    /// route refuses everything (there is no open enrolment); without an admin token freeze is
    /// only available as a Rust call.
    pub fn with_tokens(mut self, enroll: Option<String>, admin: Option<String>) -> Self {
        let inner = Arc::get_mut(&mut self.inner).expect("configure before sharing");
        inner.enroll_token = enroll;
        inner.admin_token = admin;
        self
    }

    pub fn mode(&self) -> Mode {
        self.inner.mode
    }

    fn now(&self) -> u64 {
        self.inner.clock.now_ms()
    }

    fn delay(&self) -> u64 {
        match self.inner.mode {
            Mode::Gate => 0,
            Mode::Escrow { delay_ms } => delay_ms,
        }
    }

    /// Keep a factor for `(space, device)`. The first enrolment wins: a second one for the same
    /// pair is refused (`exists`), so nobody can swap the unlock key of an enrolled device.
    pub fn enroll(&self, e: &EnrollIn) -> GResult<()> {
        if e.space.is_empty()
            || e.device.is_empty()
            || e.space.len() > MAX_NAME
            || e.device.len() > MAX_NAME
        {
            return Err(GateRefusal::new("invalid", "space or device name"));
        }
        if unb64(&e.factor).map(|b| b.len()).ok() != Some(32) {
            return Err(GateRefusal::new("invalid", "a factor is 32 bytes"));
        }
        let key = unb64(&e.unlock_key).map_err(|_| GateRefusal::new("invalid", "unlock key"))?;
        VerifyKey::from_bytes(&key).map_err(|_| GateRefusal::new("invalid", "unlock key"))?;
        let db = self.inner.db.lock().unwrap();
        let n = db
            .execute(
                "INSERT OR IGNORE INTO factors (space, device, unlock_key, factor)
                 VALUES (?1, ?2, ?3, ?4)",
                params![e.space, e.device, e.unlock_key, e.factor],
            )
            .map_err(db_err)?;
        if n == 0 {
            return Err(GateRefusal::new("exists", "already enrolled"));
        }
        Ok(())
    }

    /// Check a proof: enrolled pair, signature by its unlock key, within the time window, and
    /// never seen before (its id is kept until its window has passed). Returns the body, the
    /// stored factor and the proof id.
    fn check_proof(&self, proof: &Claim, kind: &str) -> GResult<(GateProof, String, String)> {
        // Parse the body without trust to find the enrolment, then verify under its key.
        let body: GateProof = unb64(&proof.body)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or_else(|| GateRefusal::new("bad-proof", "unreadable proof"))?;
        let row: Option<(String, String)> = self
            .inner
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT unlock_key, factor FROM factors WHERE space = ?1 AND device = ?2",
                params![body.user, body.device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(db_err)?;
        let (key, factor) = row.ok_or_else(|| GateRefusal::new("not-found", "not enrolled"))?;
        let vk = unb64(&key)
            .ok()
            .and_then(|k| VerifyKey::from_bytes(&k).ok())
            .ok_or_else(|| GateRefusal::new("internal", "stored key"))?;
        let checked: GateProof = proof
            .open(kind, &vk)
            .map_err(|_| GateRefusal::new("bad-proof", "signature"))?;
        let now = self.now();
        if checked.ts > now.saturating_add(PROOF_WINDOW_MS)
            || checked.ts.saturating_add(PROOF_WINDOW_MS) < now
        {
            return Err(GateRefusal::new("bad-proof", "too old or too far ahead"));
        }
        if unb64(&checked.nonce).map(|n| n.len()).ok() != Some(16) {
            return Err(GateRefusal::new(
                "bad-proof",
                "a proof needs a 16-byte nonce",
            ));
        }
        let id = proof
            .signed_hash()
            .map(|h| b64(&h))
            .map_err(|_| GateRefusal::new("bad-proof", "unreadable proof"))?;
        let db = self.inner.db.lock().unwrap();
        db.execute(
            "DELETE FROM used_proofs WHERE until_ms < ?1",
            params![now.min(i64::MAX as u64) as i64],
        )
        .map_err(db_err)?;
        let until = checked
            .ts
            .saturating_add(PROOF_WINDOW_MS)
            .min(i64::MAX as u64) as i64;
        let fresh = db
            .execute(
                "INSERT OR IGNORE INTO used_proofs (id, until_ms) VALUES (?1, ?2)",
                params![id, until],
            )
            .map_err(db_err)?;
        if fresh == 0 {
            return Err(GateRefusal::new(
                "bad-proof",
                "this request was already used",
            ));
        }
        Ok((checked, factor, id))
    }

    fn is_frozen(&self, space: &str, device: &str) -> GResult<bool> {
        let db = self.inner.db.lock().unwrap();
        let n: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM frozen WHERE space = ?1 AND (device = ?2 OR device = '')",
                params![space, device],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        Ok(n > 0)
    }

    fn announced_at(&self, space: &str, device: &str) -> GResult<Option<u64>> {
        let at: Option<i64> = self
            .inner
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT at_ms FROM announcements WHERE space = ?1 AND device = ?2",
                params![space, device],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        Ok(at.map(|a| a.max(0) as u64))
    }

    /// Release the factor to a request signed by the enrolled unlock key, sealed to the
    /// request's one-time reply key: at once in gate mode (unless frozen); in escrow mode only
    /// once an announcement is older than the delay (and not older than the delay plus
    /// [`RELEASE_WINDOW_MS`]). Returns the sealed factor (base64url).
    pub fn factor(&self, proof: &Claim) -> GResult<String> {
        let (p, factor, id) = self.check_proof(proof, KIND_UNLOCK)?;
        let reply = p
            .reply
            .as_deref()
            .and_then(|r| unb64(r).ok())
            .ok_or_else(|| {
                GateRefusal::new("bad-proof", "a factor request must carry a reply key")
            })?;
        match self.inner.mode {
            Mode::Gate => {
                if self.is_frozen(&p.user, &p.device)? {
                    return Err(GateRefusal::new("frozen", "the platform froze this device"));
                }
                // A kit's factor released at the gate (no wait) is recorded like an
                // announcement, so members see that the kit was used.
                if p.device.starts_with(KIT_LABEL_PREFIX) {
                    self.record_announcement(&p.user, &p.device)?;
                }
            }
            Mode::Escrow { delay_ms } => {
                let Some(at) = self.announced_at(&p.user, &p.device)? else {
                    return Err(GateRefusal::new(
                        "waiting",
                        "announce the recovery first, then wait",
                    ));
                };
                let release = at.saturating_add(delay_ms);
                let now = self.now();
                if now < release {
                    let mut r = GateRefusal::new("waiting", "the announced delay has not passed");
                    r.release_at_ms = Some(release);
                    return Err(r);
                }
                if now > release.saturating_add(RELEASE_WINDOW_MS) {
                    return Err(GateRefusal::new(
                        "waiting",
                        "the announcement has expired: announce again, then wait",
                    ));
                }
            }
        }
        let sealed = crypto::box_seal(&reply, factor.as_bytes(), &reply_context(&id))
            .map_err(|_| GateRefusal::new("bad-proof", "reply key"))?;
        Ok(b64(&sealed))
    }

    /// Announce a recovery (escrow mode). The first announcement starts the clock; announcing
    /// again does not restart it, unless the earlier one has expired (delay plus
    /// [`RELEASE_WINDOW_MS`] passed). Returns when the factor will be released.
    pub fn announce(&self, proof: &Claim) -> GResult<u64> {
        let (p, _, _) = self.check_proof(proof, KIND_ANNOUNCE)?;
        let at = self.record_announcement(&p.user, &p.device)?;
        Ok(at.saturating_add(self.delay()))
    }

    /// Start (or keep) the announcement of `(space, device)`; an expired one is replaced.
    /// Returns its time.
    fn record_announcement(&self, space: &str, device: &str) -> GResult<u64> {
        let now = self.now();
        let expired_before = now.saturating_sub(self.delay().saturating_add(RELEASE_WINDOW_MS));
        let db = self.inner.db.lock().unwrap();
        db.execute(
            "DELETE FROM announcements WHERE space = ?1 AND device = ?2 AND at_ms < ?3",
            params![space, device, expired_before.min(i64::MAX as u64) as i64],
        )
        .map_err(db_err)?;
        db.execute(
            "INSERT OR IGNORE INTO announcements (space, device, at_ms) VALUES (?1, ?2, ?3)",
            params![space, device, now.min(i64::MAX as u64) as i64],
        )
        .map_err(db_err)?;
        let at: i64 = db
            .query_row(
                "SELECT at_ms FROM announcements WHERE space = ?1 AND device = ?2",
                params![space, device],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        Ok(at.max(0) as u64)
    }

    /// Recoveries announced for a space and not yet expired (public: members watch this).
    pub fn announcements(&self, space: &str) -> GResult<Vec<Announcement>> {
        let delay = self.delay();
        let oldest = self
            .now()
            .saturating_sub(delay.saturating_add(RELEASE_WINDOW_MS));
        let db = self.inner.db.lock().unwrap();
        let mut st = db
            .prepare(
                "SELECT device, at_ms FROM announcements WHERE space = ?1 AND at_ms >= ?2
                 ORDER BY at_ms LIMIT 100",
            )
            .map_err(db_err)?;
        let rows = st
            .query_map(params![space, oldest.min(i64::MAX as u64) as i64], |r| {
                let at: i64 = r.get(1)?;
                let at = at.max(0) as u64;
                Ok(Announcement {
                    space: space.into(),
                    device: r.get(0)?,
                    at_ms: at,
                    release_at_ms: at.saturating_add(delay),
                })
            })
            .map_err(db_err)?;
        rows.collect::<rusqlite::Result<_>>().map_err(db_err)
    }

    /// Freeze one device, or the whole space (`device = None`). Gate mode only: the escrow
    /// exists so that a frozen customer can still leave.
    pub fn freeze(&self, space: &str, device: Option<&str>) -> GResult<()> {
        if self.inner.mode != Mode::Gate {
            return Err(GateRefusal::new("invalid", "an escrow cannot be frozen"));
        }
        self.inner
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO frozen (space, device) VALUES (?1, ?2)",
                params![space, device.unwrap_or("")],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn unfreeze(&self, space: &str, device: Option<&str>) -> GResult<()> {
        self.inner
            .db
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM frozen WHERE space = ?1 AND device = ?2",
                params![space, device.unwrap_or("")],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// The stored factor (tests: to show the gate factor alone opens nothing).
    pub fn stored_factor(&self, space: &str, device: &str) -> Option<String> {
        self.inner
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT factor FROM factors WHERE space = ?1 AND device = ?2",
                params![space, device],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    fn check_token(&self, headers: &HeaderMap, header: &str, want: &Option<String>) -> GResult<()> {
        match want {
            None if header == ADMIN_HEADER => Err(GateRefusal::new(
                "unauthorised",
                "no admin token configured: freeze from the platform's code",
            )),
            None => Err(GateRefusal::new(
                "unauthorised",
                "no enrolment token configured: this service takes no enrolments over HTTP",
            )),
            Some(t) => {
                let got = headers
                    .get(header)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if crypto::ct_eq(got.as_bytes(), t.as_bytes()) {
                    Ok(())
                } else {
                    Err(GateRefusal::new("unauthorised", "token"))
                }
            }
        }
    }

    /// The routes (see `API.md`): mount under any prefix.
    pub fn router(self) -> Router {
        Router::new()
            .route("/gate/v1/enroll", post(r_enroll))
            .route("/gate/v1/factor", post(r_factor))
            .route("/gate/v1/announce", post(r_announce))
            .route("/gate/v1/announcements/:space", get(r_announcements))
            .route("/gate/v1/freeze", post(r_freeze))
            .route("/gate/v1/unfreeze", post(r_unfreeze))
            .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
            .with_state(self)
    }
}

async fn r_enroll(
    State(g): State<GateService>,
    headers: HeaderMap,
    Json(e): Json<EnrollIn>,
) -> GResult<Json<serde_json::Value>> {
    g.check_token(&headers, ENROLL_HEADER, &g.inner.enroll_token.clone())?;
    g.enroll(&e)?;
    Ok(Json(serde_json::json!({"enrolled": true})))
}

async fn r_factor(
    State(g): State<GateService>,
    Json(p): Json<ProofIn>,
) -> GResult<Json<FactorOut>> {
    Ok(Json(FactorOut {
        factor: g.factor(&p.proof)?,
    }))
}

async fn r_announce(
    State(g): State<GateService>,
    Json(p): Json<ProofIn>,
) -> GResult<Json<serde_json::Value>> {
    let at = g.announce(&p.proof)?;
    Ok(Json(serde_json::json!({ "release_at_ms": at })))
}

async fn r_announcements(
    State(g): State<GateService>,
    AxPath(space): AxPath<String>,
) -> GResult<Json<Vec<Announcement>>> {
    Ok(Json(g.announcements(&space)?))
}

async fn r_freeze(
    State(g): State<GateService>,
    headers: HeaderMap,
    Json(f): Json<FreezeIn>,
) -> GResult<Json<serde_json::Value>> {
    g.check_token(&headers, ADMIN_HEADER, &g.inner.admin_token.clone())?;
    g.freeze(&f.space, f.device.as_deref())?;
    Ok(Json(serde_json::json!({"frozen": true})))
}

async fn r_unfreeze(
    State(g): State<GateService>,
    headers: HeaderMap,
    Json(f): Json<FreezeIn>,
) -> GResult<Json<serde_json::Value>> {
    g.check_token(&headers, ADMIN_HEADER, &g.inner.admin_token.clone())?;
    g.unfreeze(&f.space, f.device.as_deref())?;
    Ok(Json(serde_json::json!({"frozen": false})))
}

/// Sign a gate request with an unlock key, without a reply key (enough for `announce`; a factor
/// request needs [`bound_proof`]). Carries a fresh nonce: each proof is good once.
pub fn proof(key: &SigningKey, kind: &str, space: &str, device: &str, now: u64) -> Claim {
    sign_proof(key, kind, space, device, now, None)
}

/// Sign a factor request: the proof carries a one-time box key and the gate seals the factor to
/// it. Keep the returned key to open the answer ([`GateClient::factor_bound`]).
pub fn bound_proof(
    key: &SigningKey,
    kind: &str,
    space: &str,
    device: &str,
    now: u64,
) -> (Claim, BoxKey) {
    let reply = BoxKey::generate();
    let claim = sign_proof(key, kind, space, device, now, Some(b64(reply.public())));
    (claim, reply)
}

fn sign_proof(
    key: &SigningKey,
    kind: &str,
    space: &str,
    device: &str,
    now: u64,
    reply: Option<String>,
) -> Claim {
    Claim::sign(
        key,
        kind,
        &GateProof {
            user: space.into(),
            device: device.into(),
            ts: now,
            nonce: b64(&crypto::random::<16>()),
            reply,
        },
    )
}

/// The context a factor is sealed under: bound to the one request that asked for it.
fn reply_context(proof_id: &str) -> String {
    format!("haystash-device/gate-factor|{proof_id}")
}

/// Typed client for a [`GateService`] (gate or escrow).
#[derive(Clone)]
pub struct GateClient {
    http: reqwest::Client,
    base: String,
}

impl GateClient {
    pub fn new(base: &str) -> Self {
        GateClient {
            http: haystash_core::tls::http_client(),
            base: base.trim_end_matches('/').to_string(),
        }
    }

    async fn post<B: Serialize, T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        header: Option<(&str, &str)>,
    ) -> Result<T> {
        let mut req = self.http.post(format!("{}{}", self.base, path)).json(body);
        if let Some((h, v)) = header {
            req = req.header(h, v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| DeviceError::Gate(format!("unreachable: {e}")))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DeviceError::Gate(e.to_string()))?;
        if !status.is_success() {
            let r: GateRefusal = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                GateRefusal::new(
                    "http",
                    &String::from_utf8_lossy(&bytes[..bytes.len().min(300)]),
                )
            });
            return Err(match r.code.as_str() {
                "frozen" => DeviceError::Frozen,
                "waiting" => DeviceError::Waiting(r.release_at_ms.unwrap_or(0)),
                _ => DeviceError::Gate(format!("{}: {}", r.code, r.reason)),
            });
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn enroll(&self, e: &EnrollIn, token: Option<&str>) -> Result<()> {
        let _: serde_json::Value = self
            .post("/gate/v1/enroll", e, token.map(|t| (ENROLL_HEADER, t)))
            .await?;
        Ok(())
    }

    /// Send a signed `unlock` proof. The service answers only proofs made with [`bound_proof`]
    /// and seals the factor to the proof's reply key, which this call does not have: use
    /// [`GateClient::factor_bound`] or [`GateClient::fetch_factor`]. Kept so older callers
    /// compile; it always ends in an error.
    pub async fn factor(&self, proof: &Claim) -> Result<Secret> {
        let _: FactorOut = self
            .post(
                "/gate/v1/factor",
                &ProofIn {
                    proof: proof.clone(),
                },
                None,
            )
            .await?;
        Err(DeviceError::Gate(
            "the factor came back sealed to a reply key: use factor_bound".into(),
        ))
    }

    /// Send a proof made with [`bound_proof`] and open the sealed factor with its reply key.
    pub async fn factor_bound(&self, proof: &Claim, reply: &BoxKey) -> Result<Secret> {
        let out: FactorOut = self
            .post(
                "/gate/v1/factor",
                &ProofIn {
                    proof: proof.clone(),
                },
                None,
            )
            .await?;
        let id = b64(&proof.signed_hash()?);
        let plain = crypto::box_open(reply, &unb64(&out.factor)?, &reply_context(&id))
            .map_err(|_| DeviceError::Gate("the factor did not open with the reply key".into()))?;
        let text = String::from_utf8(plain)
            .map_err(|_| DeviceError::Gate("the factor is not text".into()))?;
        Ok(Secret::from_b64(&text)?)
    }

    /// Sign a fresh bound proof with `key` and fetch the factor (one request, used once).
    pub async fn fetch_factor(
        &self,
        key: &SigningKey,
        space: &str,
        device: &str,
        now: u64,
    ) -> Result<Secret> {
        let (p, reply) = bound_proof(key, KIND_UNLOCK, space, device, now);
        self.factor_bound(&p, &reply).await
    }

    pub async fn announce(&self, proof: &Claim) -> Result<u64> {
        let v: serde_json::Value = self
            .post(
                "/gate/v1/announce",
                &ProofIn {
                    proof: proof.clone(),
                },
                None,
            )
            .await?;
        v["release_at_ms"]
            .as_u64()
            .ok_or_else(|| DeviceError::Gate("bad answer".into()))
    }

    pub async fn announcements(&self, space: &str) -> Result<Vec<Announcement>> {
        let resp = self
            .http
            .get(format!("{}/gate/v1/announcements/{space}", self.base))
            .send()
            .await
            .map_err(|e| DeviceError::Gate(format!("unreachable: {e}")))?;
        if !resp.status().is_success() {
            return Err(DeviceError::Gate(format!("status {}", resp.status())));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DeviceError::Gate(e.to_string()))?;
        if bytes.len() > 256 * 1024 {
            return Err(DeviceError::Gate("announcement list too large".into()));
        }
        let mut list: Vec<Announcement> = serde_json::from_slice(&bytes)?;
        list.truncate(100);
        Ok(list)
    }

    pub async fn freeze(&self, space: &str, device: Option<&str>, admin: &str) -> Result<()> {
        let _: serde_json::Value = self
            .post(
                "/gate/v1/freeze",
                &FreezeIn {
                    space: space.into(),
                    device: device.map(Into::into),
                },
                Some((ADMIN_HEADER, admin)),
            )
            .await?;
        Ok(())
    }

    pub async fn unfreeze(&self, space: &str, device: Option<&str>, admin: &str) -> Result<()> {
        let _: serde_json::Value = self
            .post(
                "/gate/v1/unfreeze",
                &FreezeIn {
                    space: space.into(),
                    device: device.map(Into::into),
                },
                Some((ADMIN_HEADER, admin)),
            )
            .await?;
        Ok(())
    }
}

/// The unlock key a device (or kit) derives from its own local secret to sign gate requests.
pub fn unlock_key(local: &Secret, purpose: &str) -> SigningKey {
    SigningKey::from_seed(&local.derive(&format!("haystash-device/gate-unlock/{purpose}")))
}

/// base64url of a public key (wire helper).
pub fn pub_b64(key: &SigningKey) -> String {
    b64(key.public())
}
