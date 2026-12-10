//! The relay's rules, without HTTP. [`crate::server`] maps routes onto these methods; tests may
//! call them directly. Every check on a signed object is the space crate's
//! ([`haystash_space::relay_view`], [`haystash_space::sync`]); this module adds what only a relay
//! does: the member line, storage, quotas by day, sessions, receipts, the hot tier, gc,
//! replication intake and metering.

use crate::clock::Clock;
use crate::error::{codes, RResult, RelayError};
use crate::store::{space_dir, SpaceDb};
use crate::wire::*;
use haystash_core::crypto::{self, SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_pieces::Manifest;
use haystash_space::chain::{EntryBody, KIND_MEMBER};
use haystash_space::change::{change_id, ChainTip, ChangeBody};
use haystash_space::hlc::MAX_AHEAD_MS;
use haystash_space::ids::{ChangeId, DeviceId, Hash32, SegmentId, SenderId, SpaceId};
use haystash_space::inbox::{delivery_size, verify_delivery, AckBody, KIND_ACK};
use haystash_space::relay_view::{self, AuthBody, Principal};
use haystash_space::segment::Covers;
use haystash_space::snapshot::{
    self, snapshot_id, GcBody, SegmentInfo, SnapshotHeadBody, SpaceHeadBody, KIND_GC,
    KIND_SNAPSHOT_HEAD, KIND_SPACE_HEAD,
};
use haystash_space::store::{LocalStore, StoredChange};
use haystash_space::sync::{self, Batch, Heads, Ingress, Limits};
use haystash_space::Genesis;
use serde::de::DeserializeOwned;
use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// How long a session lasts. Each request also re-checks that the caller is still allowed.
pub const SESSION_TTL_MS: u64 = 10 * 60 * 1000;
/// How long a challenge may be answered.
pub const CHALLENGE_TTL_MS: u64 = MAX_AHEAD_MS;
/// Deliveries not acknowledged after this are removed (design 01 §3.6, placeholder 30 days).
pub const INBOX_MAX_AGE_MS: u64 = 30 * 86_400_000;
/// Most changes or member entries in one push.
pub const MAX_PUSH_ITEMS: usize = 1000;
/// Largest sealed segment taken (4 MB bundle, padded, sealed, with room to spare).
pub const MAX_SEGMENT_BYTES: usize = 8 * 1024 * 1024;
/// What one `hello` answer carries at most.
pub const HELLO_LIMITS: Limits = Limits {
    max_changes: 200,
    max_deliveries: 200,
};
const MAX_OPEN_CHALLENGES: usize = 100_000;
/// Open challenges per space, so one space cannot use up the relay-wide table and lock every
/// other space out of logging in.
pub const MAX_OPEN_CHALLENGES_PER_SPACE: usize = 256;
/// Live sessions per (space, caller); opening one more ends that caller's oldest. A member or a
/// sender looping logins can only push out its own sessions.
pub const MAX_SESSIONS_PER_CALLER: usize = 16;
/// New spaces a relay takes per minute through the public genesis route (replication from a
/// peer is not counted). Anyone may publish a genesis, and each costs a directory and a database
/// file; this keeps a flood to a slow trickle. A deployment should also limit per client address
/// in front of the relay.
pub const MAX_NEW_SPACES_PER_MINUTE: u32 = 60;

/// A peer relay: where to send copies, and the `key_id` of its signing key (pinned).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub url: String,
    pub id: String,
}

pub struct Config {
    pub data_dir: PathBuf,
    /// The relay's signing key (receipts, signed heads, replication).
    pub key: SigningKey,
    /// Signing public keys allowed to read the meter.
    pub operators: Vec<Vec<u8>>,
    pub peers: Vec<Peer>,
    /// Whether this relay takes member-entry writes. One relay per space holds the member line;
    /// its peers set this to false and only copy.
    pub member_writes: bool,
    /// How often the background task copies to peers and sweeps.
    pub replicate_every: Duration,
    /// Request body cap in bytes.
    pub max_body: usize,
}

impl Config {
    pub fn new(data_dir: impl Into<PathBuf>, key: SigningKey) -> Config {
        Config {
            data_dir: data_dir.into(),
            key,
            operators: vec![],
            peers: vec![],
            member_writes: true,
            replicate_every: Duration::from_secs(2),
            max_body: 16 * 1024 * 1024,
        }
    }
}

pub(crate) struct SpaceHandle {
    pub db: Mutex<SpaceDb>,
    /// Bumped on every new change or delivery (wakes long-polls).
    pub events: watch::Sender<u64>,
}

struct Session {
    space: SpaceId,
    caller: Caller,
    expires: u64,
    /// Order in which sessions were opened (oldest first when a caller has too many).
    opened: u64,
}

pub(crate) struct Inner {
    pub cfg: Config,
    pub clock: Arc<dyn Clock>,
    pub id: String,
    spaces: Mutex<HashMap<SpaceId, Arc<SpaceHandle>>>,
    challenges: Mutex<HashMap<String, (SpaceId, u64)>>,
    sessions: Mutex<HashMap<String, Session>>,
    /// `(minute, spaces created in it)` for [`MAX_NEW_SPACES_PER_MINUTE`].
    new_spaces: Mutex<(u64, u32)>,
    sessions_opened: std::sync::atomic::AtomicU64,
    pub peer_keys: Mutex<HashMap<String, VerifyKey>>,
    operators: Vec<VerifyKey>,
    pub http: reqwest::Client,
    /// Wakes the replicator early when something new arrives.
    pub wake: Notify,
}

/// A relay. Cheap to clone (shared state).
#[derive(Clone)]
pub struct Relay(pub(crate) Arc<Inner>);

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn parse_body<T: DeserializeOwned>(c: &Claim) -> RResult<T> {
    Ok(serde_json::from_slice(&unb64(&c.body)?)?)
}

fn item(what: &str, id: impl Into<String>, r: RResult<Outcome>) -> ItemResult {
    match r {
        Ok(outcome) => ItemResult {
            what: what.into(),
            id: id.into(),
            outcome,
            refusal: None,
        },
        Err(e) => ItemResult {
            what: what.into(),
            id: id.into(),
            outcome: Outcome::Refused,
            refusal: Some(e.refusal),
        },
    }
}

/// Claims copied from a peer need not come from a device that is active now (it may have retired
/// since), but never from a revoked one: a revoked device keeps its key and its stamps prove
/// nothing, so anything it signs could have been signed after the revoke.
fn refuse_revoked(view: &haystash_space::MemberView, signer: &str) -> RResult<()> {
    match view
        .device(&DeviceId(signer.to_string()))
        .map(|d| &d.status)
    {
        Some(haystash_space::chain::DeviceStatus::Revoked { .. }) => {
            Err(haystash_space::Error::NotAuthorised("signed by a revoked device").into())
        }
        _ => Ok(()),
    }
}

/// A signer-written time may not be more than 5 minutes ahead of the relay's clock: heads are
/// ranked by it, and one stamped far ahead would stay "newest" for ever.
fn refuse_ahead(made_ms: u64, now: u64) -> RResult<()> {
    haystash_space::hlc::check_not_ahead(made_ms, now).map_err(Into::into)
}

fn claim_id(c: &Claim) -> String {
    c.signed_hash().map(|h| b64(&h)).unwrap_or_default()
}

/// Is `s` shaped like a space id (`key_id`: 18 bytes, base64url)? Keeps paths on disk tame.
pub fn valid_space_id(s: &str) -> bool {
    s.len() == 24
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The tip a pushed change is checked against: the change at its place if that place is filled
/// (so `check_change` refuses the fork), else the change just before it, if held.
fn tip_for(db: &SpaceDb, device: &DeviceId, seq: u64) -> RResult<Option<ChainTip>> {
    let at = |s: u64| -> RResult<Option<ChainTip>> {
        if s == 0 {
            return Ok(None);
        }
        Ok(db
            .store
            .changes_after(device, s - 1, 1)?
            .into_iter()
            .find(|x| x.seq == s)
            .map(|x| x.tip()))
    };
    Ok(match at(seq)? {
        Some(t) => Some(t),
        None => at(seq.saturating_sub(1))?,
    })
}

impl Relay {
    pub fn new(cfg: Config, clock: Arc<dyn Clock>) -> RResult<Relay> {
        std::fs::create_dir_all(cfg.data_dir.join("spaces"))?;
        let operators = cfg
            .operators
            .iter()
            .map(|k| VerifyKey::from_bytes(k))
            .collect::<haystash_core::Result<Vec<_>>>()?;
        let http = haystash_core::tls::http_client_builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(RelayError::internal)?;
        Ok(Relay(Arc::new(Inner {
            id: crypto::key_id(cfg.key.public()),
            cfg,
            clock,
            spaces: Mutex::new(HashMap::new()),
            challenges: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            new_spaces: Mutex::new((0, 0)),
            sessions_opened: std::sync::atomic::AtomicU64::new(0),
            peer_keys: Mutex::new(HashMap::new()),
            operators,
            http,
            wake: Notify::new(),
        })))
    }

    pub fn id(&self) -> &str {
        &self.0.id
    }
    pub fn public_key(&self) -> &[u8] {
        self.0.cfg.key.public()
    }
    pub fn now(&self) -> u64 {
        self.0.clock.now_ms()
    }
    pub fn config(&self) -> &Config {
        &self.0.cfg
    }

    pub fn info(&self) -> RelayInfo {
        RelayInfo {
            id: self.0.id.clone(),
            public: self.public_key().to_vec(),
            version: env!("CARGO_PKG_VERSION").into(),
            member_writes: self.0.cfg.member_writes,
        }
    }

    pub(crate) fn handle(&self, space: &SpaceId, create: bool) -> RResult<Arc<SpaceHandle>> {
        if !valid_space_id(space.as_str()) {
            return Err(RelayError::invalid("not a space id"));
        }
        let mut map = lock(&self.0.spaces);
        if let Some(h) = map.get(space) {
            return Ok(h.clone());
        }
        let dir = space_dir(&self.0.cfg.data_dir, space);
        if !create && !dir.join("space.db").exists() {
            return Err(RelayError::not_found("no such space here"));
        }
        let db = SpaceDb::open(&self.0.cfg.data_dir, space)?;
        if !create && db.store.genesis()?.is_none() {
            return Err(RelayError::not_found("no such space here"));
        }
        let h = Arc::new(SpaceHandle {
            db: Mutex::new(db),
            events: watch::channel(0).0,
        });
        map.insert(space.clone(), h.clone());
        Ok(h)
    }

    /// Every space with data here.
    pub fn spaces(&self) -> RResult<Vec<SpaceId>> {
        let mut out = vec![];
        for e in std::fs::read_dir(self.0.cfg.data_dir.join("spaces"))? {
            let name = e?.file_name().to_string_lossy().to_string();
            if valid_space_id(&name) {
                out.push(SpaceId(name));
            }
        }
        out.sort();
        Ok(out)
    }

    fn bump(&self, h: &SpaceHandle) {
        h.events.send_modify(|v| *v += 1);
        self.0.wake.notify_one();
    }

    fn receipt(&self, space: &SpaceId, changes: Vec<ChangeId>, deliveries: Vec<String>) -> Claim {
        Claim::sign(
            &self.0.cfg.key,
            KIND_RECEIPT,
            &ReceiptBody {
                v: 1,
                space: space.clone(),
                relay: self.0.id.clone(),
                changes,
                deliveries,
                at_ms: self.now(),
            },
        )
    }

    // ---- public reads and genesis ------------------------------------------------------------

    /// Publish a space's genesis (self-certifying: the space id is the root key's id). A new
    /// space counts against [`MAX_NEW_SPACES_PER_MINUTE`].
    pub fn publish_genesis(&self, space: &SpaceId, g: &Genesis) -> RResult<Outcome> {
        self.admit_genesis(space, g, true)
    }

    fn admit_genesis(&self, space: &SpaceId, g: &Genesis, limited: bool) -> RResult<Outcome> {
        let (_, body) = g.verify()?;
        if body.space != *space {
            return Err(haystash_space::Error::WrongSpace.into());
        }
        if limited && self.handle(space, false).is_err() {
            let minute = self.now() / 60_000;
            let mut n = lock(&self.0.new_spaces);
            if n.0 != minute {
                *n = (minute, 0);
            }
            if n.1 >= MAX_NEW_SPACES_PER_MINUTE {
                return Err(RelayError::new(
                    429,
                    codes::QUOTA,
                    "too many new spaces on this relay right now: try again in a minute",
                ));
            }
            n.1 += 1;
        }
        let h = self.handle(space, true)?;
        let mut db = lock(&h.db);
        match db.store.genesis()? {
            Some(held) if held == *g => Ok(Outcome::Duplicate),
            Some(_) => Err(haystash_space::Error::WrongSpace.into()),
            None => {
                db.store.put_genesis(g)?;
                db.log("genesis", space.as_str(), self.now())?;
                Ok(Outcome::Accepted)
            }
        }
    }

    pub fn genesis(&self, space: &SpaceId) -> RResult<Genesis> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        db.genesis()
    }

    pub fn members(&self, space: &SpaceId) -> RResult<MembersOut> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let head = db.view()?.head();
        Ok(MembersOut {
            genesis: db.genesis()?,
            entries: db.store.member_entries()?,
            head,
        })
    }

    pub fn space_box(&self, space: &SpaceId) -> RResult<BoxOut> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let v = db.view()?;
        Ok(BoxOut {
            space: space.clone(),
            epoch: v.epoch,
            space_box: v.current_box().to_vec(),
        })
    }

    // ---- authentication ------------------------------------------------------------------------

    pub fn challenge(&self, space: &SpaceId) -> RResult<ChallengeOut> {
        self.handle(space, false)?;
        let now = self.now();
        let c = b64(&crypto::random::<32>());
        let mut ch = lock(&self.0.challenges);
        ch.retain(|_, (_, exp)| *exp >= now);
        if ch.len() >= MAX_OPEN_CHALLENGES
            || ch.values().filter(|(s, _)| s == space).count() >= MAX_OPEN_CHALLENGES_PER_SPACE
        {
            return Err(RelayError::new(
                429,
                codes::QUOTA,
                "too many open challenges",
            ));
        }
        ch.insert(c.clone(), (space.clone(), now + CHALLENGE_TTL_MS));
        Ok(ChallengeOut { challenge: c })
    }

    /// Check an answer to a challenge (`relay_view::check_auth`) and open a session.
    pub fn open_session(&self, space: &SpaceId, answer: &Claim) -> RResult<SessionOut> {
        let now = self.now();
        let body: AuthBody = parse_body(answer)?;
        let (sp, exp) = lock(&self.0.challenges)
            .remove(&body.challenge)
            .ok_or_else(|| RelayError::unauthenticated("unknown or used challenge"))?;
        if sp != *space || exp < now {
            return Err(RelayError::unauthenticated(
                "challenge expired or for another space",
            ));
        }
        let challenge = unb64(&body.challenge)?;
        let caller = {
            let h = self.handle(space, false)?;
            let mut db = lock(&h.db);
            match relay_view::check_auth(db.view()?, answer, &challenge, now)? {
                Principal::Device(d) => Caller::Device(d),
                Principal::Sender(s) => Caller::Sender(s),
            }
        };
        let session = b64(&crypto::random::<32>());
        let expires = now + SESSION_TTL_MS;
        let mut ss = lock(&self.0.sessions);
        ss.retain(|_, s| s.expires >= now);
        let mut mine: Vec<(u64, String)> = ss
            .iter()
            .filter(|(_, s)| s.space == *space && s.caller == caller)
            .map(|(k, s)| (s.opened, k.clone()))
            .collect();
        if mine.len() >= MAX_SESSIONS_PER_CALLER {
            mine.sort();
            for (_, k) in &mine[..=mine.len() - MAX_SESSIONS_PER_CALLER] {
                ss.remove(k);
            }
        }
        ss.insert(
            session.clone(),
            Session {
                space: space.clone(),
                caller: caller.clone(),
                expires,
                opened: self
                    .0
                    .sessions_opened
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            },
        );
        Ok(SessionOut {
            session,
            caller,
            expires_ms: expires,
        })
    }

    /// Who holds this session, if it is for `space`, not expired, and the caller is still an
    /// active device or a listed sender.
    pub fn caller(&self, space: &SpaceId, session: Option<&str>) -> RResult<Caller> {
        let s = session.ok_or_else(|| RelayError::unauthenticated("no session"))?;
        let now = self.now();
        let caller = {
            let ss = lock(&self.0.sessions);
            let ses = ss
                .get(s)
                .ok_or_else(|| RelayError::unauthenticated("unknown session"))?;
            if ses.space != *space {
                return Err(RelayError::unauthenticated("session is for another space"));
            }
            if ses.expires < now {
                return Err(RelayError::unauthenticated("session expired"));
            }
            ses.caller.clone()
        };
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let view = db.view()?;
        let ok = match &caller {
            Caller::Device(d) => view.device(d).is_some_and(|r| r.is_active()),
            Caller::Sender(s) => view.senders.get(s).is_some_and(|r| r.removed_at.is_none()),
        };
        if !ok {
            return Err(haystash_space::Error::NotAuthorised(
                "no longer an active member or listed sender",
            )
            .into());
        }
        Ok(caller)
    }

    pub fn require_device(&self, space: &SpaceId, session: Option<&str>) -> RResult<DeviceId> {
        match self.caller(space, session)? {
            Caller::Device(d) => Ok(d),
            Caller::Sender(_) => Err(RelayError::new(403, codes::NOT_AUTHORISED, "members only")),
        }
    }

    pub fn require_sender(&self, space: &SpaceId, session: Option<&str>) -> RResult<SenderId> {
        match self.caller(space, session)? {
            Caller::Sender(s) => Ok(s),
            Caller::Device(_) => Err(RelayError::new(403, codes::NOT_AUTHORISED, "senders only")),
        }
    }

    // ---- sync ----------------------------------------------------------------------------------

    /// `hello{heads}` → `have{heads}` and what the caller lacks (`sync::plan`).
    pub fn hello(&self, space: &SpaceId, peer: &Heads) -> RResult<HelloOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        let have = sync::heads(&db.store, 0)?;
        let batch = sync::plan(&db.store, peer, HELLO_LIMITS)?;
        let more = batch.changes.len() >= HELLO_LIMITS.max_changes
            || batch.deliveries.len() >= HELLO_LIMITS.max_deliveries;
        Ok(HelloOut { have, batch, more })
    }

    /// Take a device's push: member entries (the member line), then changes. Deliveries in the
    /// batch are ignored (senders post them). Per-item results; a receipt over every change held.
    pub fn push(&self, space: &SpaceId, batch: &Batch) -> RResult<PushOut> {
        if batch.changes.len() > MAX_PUSH_ITEMS || batch.member_entries.len() > MAX_PUSH_ITEMS {
            return Err(RelayError::new(
                413,
                codes::TOO_LARGE,
                "too many items in one push",
            ));
        }
        let now = self.now();
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let mut results = vec![];
        let mut any = false;
        if let Some(g) = &batch.genesis {
            let r = if db.genesis()? == *g {
                Ok(Outcome::Duplicate)
            } else {
                Err(haystash_space::Error::WrongSpace.into())
            };
            results.push(item("genesis", space.as_str(), r));
        }
        if !batch.member_entries.is_empty() {
            let (r, n) = self.admit_members(&mut db, &batch.member_entries, now)?;
            any |= n > 0;
            results.extend(r);
        }
        // Changes per device in seq order.
        let mut changes: Vec<&Claim> = batch.changes.iter().collect();
        changes.sort_by_key(|c| {
            let seq = parse_body::<ChangeBody>(c).map_or(u64::MAX, |b| b.seq);
            (c.signer.clone(), seq)
        });
        let mut held = vec![];
        for c in changes {
            let r = self.admit_change(&mut db, c, now);
            if let Ok((id, o)) = &r {
                held.push(*id);
                any |= *o == Outcome::Accepted;
            }
            results.push(item("change", claim_id(c), r.map(|(_, o)| o)));
        }
        let member_head = db.view()?.head();
        drop(db);
        if any {
            self.bump(&h);
        }
        Ok(PushOut {
            results,
            receipt: (!held.is_empty()).then(|| self.receipt(space, held, vec![])),
            member_head,
        })
    }

    /// The member line (D5): pushed entries are taken only if, together and in order, they
    /// extend the newest entry held here, each is within 5 minutes of the relay's clock, and each
    /// counts there (`relay_view::check_member_entries`, all or nothing, so a `[revoke, rekey]`
    /// pair goes in together). Check and store happen under the space's lock: a compare-and-swap
    /// on the head. Otherwise every new entry is refused with `not-head` carrying the current
    /// head, so the device can fetch, re-sign on top and retry. Entries already held are
    /// duplicates. Returns the per-entry results and how many were stored.
    fn admit_members(
        &self,
        db: &mut SpaceDb,
        entries: &[Claim],
        now: u64,
    ) -> RResult<(Vec<ItemResult>, usize)> {
        let held = db.store.member_entries()?;
        let held_ids: BTreeSet<[u8; 32]> =
            held.iter().filter_map(|c| c.signed_hash().ok()).collect();
        let mut results = vec![];
        let mut new = vec![];
        for c in entries {
            match c.signed_hash() {
                Ok(h) if held_ids.contains(&h) => {
                    results.push(item("member entry", b64(&h), Ok(Outcome::Duplicate)))
                }
                Ok(_) if c.kind == KIND_MEMBER => new.push(c.clone()),
                _ => results.push(item(
                    "member entry",
                    claim_id(c),
                    Err(RelayError::invalid("not a member entry")),
                )),
            }
        }
        if new.is_empty() {
            return Ok((results, 0));
        }
        // Line order (a device may send `[revoke, rekey]` in any order).
        new.sort_by_key(|c| {
            parse_body::<EntryBody>(c)
                .map(|b| (b.seq, b.at_hlc.0))
                .unwrap_or((u64::MAX, u64::MAX))
        });
        let refuse_all = |results: &mut Vec<ItemResult>, e: RelayError| {
            for c in &new {
                results.push(item("member entry", claim_id(c), Err(e.clone())));
            }
        };
        if !self.0.cfg.member_writes {
            refuse_all(
                &mut results,
                RelayError::new(
                    409,
                    codes::NOT_MEMBER_RELAY,
                    "this relay copies member entries from a peer; push them to the member relay",
                ),
            );
            return Ok((results, 0));
        }
        let genesis = db.genesis()?;
        match relay_view::check_member_entries(&genesis, &held, &new, now) {
            Ok(upd) => {
                let n = upd.added.len();
                for (id, c) in &upd.added {
                    db.store.put_member_entry(*id, c)?;
                    db.log("member", &id.to_b64(), now)?;
                    results.push(item("member entry", id.to_b64(), Ok(Outcome::Accepted)));
                }
                db.set_view(upd.view);
                Ok((results, n))
            }
            Err(haystash_space::Error::NotAuthorised(m)) if m == relay_view::NOT_THE_HEAD => {
                let head = db.view()?.head();
                refuse_all(&mut results, RelayError::not_head(head));
                Ok((results, 0))
            }
            Err(e) => {
                refuse_all(&mut results, e.into());
                Ok((results, 0))
            }
        }
    }

    fn admit_change(&self, db: &mut SpaceDb, c: &Claim, now: u64) -> RResult<(ChangeId, Outcome)> {
        let id = change_id(c)?;
        if db.store.change(&id)?.is_some() {
            return Ok((id, Outcome::Duplicate));
        }
        // Unverified, only to pick the tip; `check_change` verifies everything.
        let peek: ChangeBody = parse_body(c)?;
        let tip = tip_for(db, &DeviceId(c.signer.clone()), peek.seq)?;
        let vc = relay_view::check_change(db.view()?, c, tip.as_ref(), now)?;
        db.store.put_change(&StoredChange::from(&vc))?;
        db.log("change", &id.to_b64(), now)?;
        Ok((id, Outcome::Accepted))
    }

    /// Changes after a cursor, in arrival order. Every change appears once.
    pub fn pull(&self, space: &SpaceId, after: u64, limit: usize) -> RResult<PullOut> {
        self.pull_with_inbox(space, after, None, limit)
    }

    fn pull_with_inbox(
        &self,
        space: &SpaceId,
        after: u64,
        inbox_after: Option<u64>,
        limit: usize,
    ) -> RResult<PullOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        let mut out = PullOut {
            changes: vec![],
            cursor: after,
            inbox_ready: false,
        };
        for (pos, _, key) in db.log_after(after, Some("change"), limit.clamp(1, 500))? {
            out.cursor = pos;
            if let Some(sc) = db.store.change(&Hash32::from_b64(&key)?)? {
                out.changes.push((pos, sc.claim));
            }
        }
        if let Some(i) = inbox_after {
            out.inbox_ready = !db.store.deliveries_after(i, 1)?.is_empty();
        }
        Ok(out)
    }

    /// Long-poll: return at once if changes after `after` (or deliveries after `inbox_after`)
    /// are here, else wait up to `timeout_ms` (at most 30 s) for one to arrive.
    pub async fn wait(
        &self,
        space: &SpaceId,
        after: u64,
        inbox_after: Option<u64>,
        timeout_ms: u64,
    ) -> RResult<PullOut> {
        let h = self.handle(space, false)?;
        let mut rx = h.events.subscribe();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms.min(30_000));
        loop {
            rx.borrow_and_update();
            let (r, s) = (self.clone(), space.clone());
            let out =
                tokio::task::spawn_blocking(move || r.pull_with_inbox(&s, after, inbox_after, 500))
                    .await
                    .map_err(RelayError::internal)??;
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if !out.changes.is_empty() || out.inbox_ready || left.is_zero() {
                return Ok(out);
            }
            let _ = tokio::time::timeout(left, rx.changed()).await;
        }
    }

    // ---- inbox ---------------------------------------------------------------------------------

    /// A listed sender's delivery: `relay_view::check_delivery` with the sender's usage today.
    /// A delivery already taken (even if since removed) is a duplicate and costs no quota.
    pub fn deliver(&self, space: &SpaceId, claim: &Claim) -> RResult<DeliveryOut> {
        let now = self.now();
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let sender = SenderId(claim.signer.clone());
        let usage = db.quota(&sender)?;
        let (vd, new_usage) = relay_view::check_delivery(db.view()?, claim, usage, now)?;
        let r = vd.reference();
        let (outcome, position) = match db.store.put_delivery(&r, claim)? {
            Some(pos) => {
                db.set_quota(&sender, &new_usage)?;
                db.inbox_arrived(&r, delivery_size(claim), now)?;
                db.log("delivery", &pos.to_string(), now)?;
                (Outcome::Accepted, Some(pos))
            }
            None => (Outcome::Duplicate, None),
        };
        drop(db);
        if outcome == Outcome::Accepted {
            self.bump(&h);
        }
        Ok(DeliveryOut {
            outcome,
            position,
            receipt: self.receipt(space, vec![], vec![r.key()]),
        })
    }

    pub fn inbox(&self, space: &SpaceId, after: u64, limit: usize) -> RResult<InboxOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        Ok(InboxOut {
            deliveries: db.store.deliveries_after(after, limit.clamp(1, 500))?,
        })
    }

    /// A member's acknowledgement: the deliveries it names are removed (their queue slots stay,
    /// so a replay is not taken in again).
    pub fn ack(&self, space: &SpaceId, ack: &Claim) -> RResult<AckOut> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let removed = self.admit_ack(&mut db, ack, true, self.now())?.1;
        Ok(AckOut { removed })
    }

    fn admit_ack(
        &self,
        db: &mut SpaceDb,
        ack: &Claim,
        active_now: bool,
        now: u64,
    ) -> RResult<(Outcome, usize)> {
        let (_, body): (DeviceId, AckBody) =
            relay_view::check_member_claim(db.view()?, ack, KIND_ACK, active_now)?;
        refuse_revoked(db.view()?, &ack.signer)?;
        if body.deliveries.len() > 10_000 {
            return Err(RelayError::new(
                413,
                codes::TOO_LARGE,
                "too many deliveries in one ack",
            ));
        }
        let mut removed = 0;
        for r in &body.deliveries {
            if db.inbox_remove(r)? {
                removed += 1;
            }
        }
        let id = claim_id(ack);
        if db.claim("ack", &id)?.is_some() {
            return Ok((Outcome::Duplicate, removed));
        }
        db.put_claim("ack", &id, ack)?;
        db.log("ack", &id, now)?;
        Ok((Outcome::Accepted, removed))
    }

    // ---- heads ---------------------------------------------------------------------------------

    /// What this relay holds (`sync::heads`), the newest space head, and a signed copy of both
    /// (evidence if this relay is later seen serving less).
    pub fn heads(&self, space: &SpaceId) -> RResult<HeadsOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        let heads = sync::heads(&db.store, 0)?;
        let space_head = db.claim("space-head", "current")?;
        let signed = Claim::sign(
            &self.0.cfg.key,
            KIND_RELAY_HEADS,
            &RelayHeadsBody {
                space: space.clone(),
                heads: heads.clone(),
                at_ms: self.now(),
            },
        );
        Ok(HeadsOut {
            heads,
            space_head,
            signed,
        })
    }

    // ---- hot tier ------------------------------------------------------------------------------

    pub fn put_segment(&self, space: &SpaceId, bytes: &[u8], manifest: &Claim) -> RResult<Outcome> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let o = self.admit_segment(&mut db, bytes, manifest, true, self.now())?;
        drop(db);
        if o == Outcome::Accepted {
            self.0.wake.notify_one();
        }
        Ok(o)
    }

    /// A segment and its manifest: the manifest verifies under a member device's key
    /// (`Manifest::open`), names this space, and its segment hash is the SHA-256 of the bytes.
    fn admit_segment(
        &self,
        db: &mut SpaceDb,
        bytes: &[u8],
        manifest: &Claim,
        active_now: bool,
        now: u64,
    ) -> RResult<Outcome> {
        if bytes.len() > MAX_SEGMENT_BYTES {
            return Err(RelayError::new(413, codes::TOO_LARGE, "segment too large"));
        }
        let key = {
            let view = db.view()?;
            let d = view.device(&DeviceId(manifest.signer.clone())).ok_or(
                haystash_space::Error::NotAuthorised("manifest not signed by a member"),
            )?;
            if active_now && !d.is_active() {
                return Err(haystash_space::Error::NotAuthorised("not an active member").into());
            }
            refuse_revoked(view, &manifest.signer)?;
            d.key.clone()
        };
        let m = Manifest::open(manifest, &key)?;
        if m.space != db.space.as_str() {
            return Err(haystash_space::Error::WrongSpace.into());
        }
        let hash = crypto::sha256(bytes);
        if hash != m.segment_hash.0 || m.size != bytes.len() as u64 {
            return Err(RelayError::new(
                400,
                codes::BAD_HASH,
                "segment id must equal the SHA-256 of the segment's bytes",
            ));
        }
        let id = Hash32(hash);
        if db.segment_meta(&id)?.is_some() {
            return Ok(Outcome::Duplicate);
        }
        let kind = match m.kind {
            haystash_pieces::SegmentKind::Changes => "changes",
            haystash_pieces::SegmentKind::SnapshotChunk => "snapshot-chunk",
        };
        db.put_segment(
            &SegmentMeta {
                id,
                kind: kind.into(),
                size: bytes.len() as u64,
                at_ms: now,
            },
            manifest,
            bytes,
        )?;
        db.log("segment", &id.to_b64(), now)?;
        Ok(Outcome::Accepted)
    }

    pub fn segment(&self, space: &SpaceId, id: &SegmentId) -> RResult<SegmentOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        match db.segment_meta(id)? {
            Some((_, manifest, false)) => Ok(SegmentOut {
                bytes: db.segment_bytes(id)?,
                manifest,
            }),
            _ => Err(RelayError::not_found("segment not held")),
        }
    }

    pub fn segments(&self, space: &SpaceId) -> RResult<SegmentsOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        Ok(SegmentsOut {
            segments: db.segments()?,
        })
    }

    /// A snapshot head, after every chunk it lists is held.
    pub fn put_snapshot_head(&self, space: &SpaceId, claim: &Claim) -> RResult<Outcome> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let o = self.admit_snapshot_head(&mut db, claim, true, self.now())?;
        drop(db);
        self.0.wake.notify_one();
        Ok(o)
    }

    fn admit_snapshot_head(
        &self,
        db: &mut SpaceDb,
        claim: &Claim,
        active_now: bool,
        now: u64,
    ) -> RResult<Outcome> {
        let (_, b): (DeviceId, SnapshotHeadBody) =
            relay_view::check_member_claim(db.view()?, claim, KIND_SNAPSHOT_HEAD, active_now)?;
        refuse_revoked(db.view()?, &claim.signer)?;
        refuse_ahead(b.made_ms, now)?;
        if b.snapshot != snapshot_id(&b.chunks) {
            return Err(RelayError::invalid(
                "snapshot id is not the hash of its chunk ids",
            ));
        }
        for c in &b.chunks {
            match db.segment_meta(c)? {
                Some((m, _, false)) if m.kind == "snapshot-chunk" => {}
                _ => {
                    return Err(RelayError::new(
                        409,
                        codes::GAP,
                        "upload every snapshot chunk before its head",
                    ))
                }
            }
        }
        if db.put_snapshot_head(&b.snapshot, claim, b.made_ms)? {
            db.log("snapshot-head", &b.snapshot.to_b64(), now)?;
            Ok(Outcome::Accepted)
        } else {
            Ok(Outcome::Duplicate)
        }
    }

    pub fn snapshot_head(&self, space: &SpaceId) -> RResult<ClaimOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        Ok(ClaimOut {
            claim: db.latest_snapshot_head()?,
        })
    }

    /// The signed space head; an older one than held is refused (`stale-head`).
    pub fn put_space_head(&self, space: &SpaceId, claim: &Claim) -> RResult<Outcome> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let o = self.admit_space_head(&mut db, claim, true, self.now())?;
        drop(db);
        self.0.wake.notify_one();
        Ok(o)
    }

    fn admit_space_head(
        &self,
        db: &mut SpaceDb,
        claim: &Claim,
        active_now: bool,
        now: u64,
    ) -> RResult<Outcome> {
        let (_, b): (DeviceId, SpaceHeadBody) =
            relay_view::check_member_claim(db.view()?, claim, KIND_SPACE_HEAD, active_now)?;
        refuse_revoked(db.view()?, &claim.signer)?;
        refuse_ahead(b.made_ms, now)?;
        let id = claim_id(claim);
        if let Some(cur) = db.claim("space-head", "current")? {
            if claim_id(&cur) == id {
                return Ok(Outcome::Duplicate);
            }
            let cb: SpaceHeadBody = parse_body(&cur)?;
            if cb.made_ms >= b.made_ms {
                return Err(RelayError::new(
                    409,
                    codes::STALE_HEAD,
                    "a newer space head is held",
                ));
            }
        }
        db.put_claim("space-head", "current", claim)?;
        db.log("space-head", &id, now)?;
        Ok(Outcome::Accepted)
    }

    pub fn space_head(&self, space: &SpaceId) -> RResult<ClaimOut> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        Ok(ClaimOut {
            claim: db.claim("space-head", "current")?,
        })
    }

    /// A member's `gc` record. Of the segments it lists, drop those that `snapshot::garbage`
    /// finds covered by the named snapshot (covers computed from the manifest's change list and
    /// the changes held here). Never a chunk of the named or the newest snapshot. The grace
    /// period is the signer's decision (deletion on request skips it, §7.4).
    pub fn gc(&self, space: &SpaceId, claim: &Claim) -> RResult<GcOut> {
        let h = self.handle(space, false)?;
        let mut db = lock(&h.db);
        let out = self.admit_gc(&mut db, claim, true, self.now())?;
        drop(db);
        self.0.wake.notify_one();
        Ok(out)
    }

    fn admit_gc(
        &self,
        db: &mut SpaceDb,
        claim: &Claim,
        active_now: bool,
        now: u64,
    ) -> RResult<GcOut> {
        let (_, g): (DeviceId, GcBody) =
            relay_view::check_member_claim(db.view()?, claim, KIND_GC, active_now)?;
        refuse_revoked(db.view()?, &claim.signer)?;
        let snap_claim = db
            .snapshot_head(&g.snapshot)?
            .ok_or_else(|| RelayError::not_found("gc names a snapshot head not held here"))?;
        let snap: SnapshotHeadBody = parse_body(&snap_claim)?;
        let mut protected: BTreeSet<SegmentId> = snap.chunks.iter().copied().collect();
        if let Some(latest) = db.latest_snapshot_head()? {
            protected.extend(parse_body::<SnapshotHeadBody>(&latest)?.chunks);
        }
        let mut infos = vec![];
        let mut kept = vec![];
        let mut dropped = vec![];
        for id in &g.segments {
            let Some((meta, manifest, gone)) = db.segment_meta(id)? else {
                kept.push(*id);
                continue;
            };
            if gone {
                dropped.push(*id);
                continue;
            }
            if protected.contains(id) {
                kept.push(*id);
                continue;
            }
            if meta.kind == "snapshot-chunk" {
                infos.push(SegmentInfo {
                    id: *id,
                    covers: Covers::new(),
                });
                continue;
            }
            let m: Manifest = parse_body(&manifest)?;
            let mut covers = Covers::new();
            let mut known = !m.change_hashes.is_empty();
            for ch in &m.change_hashes {
                match db.store.change(&Hash32(ch.0))? {
                    Some(sc) => {
                        let e = covers.entry(sc.device).or_insert((sc.seq, sc.seq));
                        e.0 = e.0.min(sc.seq);
                        e.1 = e.1.max(sc.seq);
                    }
                    None => {
                        known = false;
                        break;
                    }
                }
            }
            if known {
                infos.push(SegmentInfo { id: *id, covers });
            } else {
                kept.push(*id);
            }
        }
        let garbage = snapshot::garbage(&infos, &snap.covers, snap.made_ms, now, true);
        for i in &infos {
            if garbage.contains(&i.id) {
                db.drop_segment(&i.id)?;
                dropped.push(i.id);
            } else {
                kept.push(i.id);
            }
        }
        let id = claim_id(claim);
        if db.claim("gc", &id)?.is_none() {
            db.put_claim("gc", &id, claim)?;
            db.log("gc", &id, now)?;
        }
        Ok(GcOut { dropped, kept })
    }

    /// Housekeeping by the relay's clock: remove deliveries older than 30 days, and drop
    /// changes segments from the hot tier once `snapshot::hot_droppable` (older than 30 days and
    /// listed, with its placement, in the newest member-signed space head). Returns
    /// `(deliveries removed, segments dropped)`.
    pub fn sweep(&self) -> RResult<(usize, usize)> {
        let now = self.now();
        let (mut expired, mut hot) = (0, 0);
        for space in self.spaces()? {
            let Ok(h) = self.handle(&space, false) else {
                continue;
            };
            let mut db = lock(&h.db);
            for r in db.inbox_older_than(now.saturating_sub(INBOX_MAX_AGE_MS))? {
                if db.inbox_remove(&r)? {
                    expired += 1;
                }
            }
            let placed: BTreeSet<SegmentId> = match db.claim("space-head", "current")? {
                Some(c) => parse_body::<SpaceHeadBody>(&c)?
                    .segments
                    .into_iter()
                    .map(|s| s.id)
                    .collect(),
                None => BTreeSet::new(),
            };
            for s in db.segments()? {
                if s.kind == "changes"
                    && snapshot::hot_droppable(s.at_ms, placed.contains(&s.id), now)
                {
                    db.drop_segment(&s.id)?;
                    hot += 1;
                }
            }
        }
        Ok((expired, hot))
    }

    // ---- metering ------------------------------------------------------------------------------

    /// Storage per space, for an operator key named in the config.
    pub fn meter(&self, auth: &Claim, space: Option<&SpaceId>) -> RResult<MeterOut> {
        let key = self
            .0
            .operators
            .iter()
            .find(|k| k.id() == auth.signer)
            .ok_or_else(|| RelayError::unauthenticated("not an operator key"))?;
        let b: OperatorAuthBody = auth
            .open(KIND_OPERATOR, key)
            .map_err(|e| RelayError::unauthenticated(e.to_string()))?;
        let now = self.now();
        if b.relay != self.0.id || b.at_ms > now + MAX_AHEAD_MS || b.at_ms + MAX_AHEAD_MS < now {
            return Err(RelayError::unauthenticated(
                "operator request is stale or for another relay",
            ));
        }
        let list = match space {
            Some(s) => vec![s.clone()],
            None => self.spaces()?,
        };
        let mut spaces = vec![];
        for s in list {
            let h = self.handle(&s, false)?;
            let db = lock(&h.db);
            spaces.push(db.usage()?);
        }
        Ok(MeterOut {
            relay: self.0.id.clone(),
            at_ms: now,
            spaces,
        })
    }

    // ---- replication intake --------------------------------------------------------------------

    /// Sign a replication body with this relay's key (what the replicator sends).
    pub fn sign_replica(&self, body: &ReplicateBody) -> Claim {
        Claim::sign(&self.0.cfg.key, KIND_REPLICATE, body)
    }

    /// Take a copy from a configured peer relay. Member entries, changes and deliveries go
    /// through `sync::apply(.., Ingress::Replicated, ..)` and `verify_delivery`; everything else
    /// through the same checks as a device's upload. Nothing is taken on the peer's word.
    pub fn receive_replica(&self, input: &ReplicateIn) -> RResult<ReplicateOut> {
        let key = lock(&self.0.peer_keys)
            .get(&input.claim.signer)
            .cloned()
            .ok_or_else(|| RelayError::unauthenticated("not a peer relay of this relay"))?;
        let body: ReplicateBody = input
            .claim
            .open(KIND_REPLICATE, &key)
            .map_err(|e| RelayError::unauthenticated(e.to_string()))?;
        let space = body
            .space
            .clone()
            .ok_or_else(|| RelayError::invalid("no space"))?;
        if body.segments.len() != input.segment_bytes.len() {
            return Err(RelayError::invalid(
                "segment bytes do not match the manifests",
            ));
        }
        let now = self.now();
        let mut results = vec![];
        if let Some(g) = &body.genesis {
            results.push(item(
                "genesis",
                space.as_str(),
                self.admit_genesis(&space, g, false),
            ));
        }
        let h = self.handle(&space, false)?;
        let mut db = lock(&h.db);
        let batch = Batch {
            genesis: None,
            member_entries: body.member_entries.clone(),
            changes: body.changes.clone(),
            deliveries: vec![],
        };
        let applied = sync::apply(&mut db.store, &batch, Ingress::Replicated, 0, now)?;
        db.set_view(applied.view);
        for id in &applied.new_entries {
            db.log("member", &id.to_b64(), now)?;
            results.push(item("member entry", id.to_b64(), Ok(Outcome::Accepted)));
        }
        for c in &applied.new_changes {
            db.log("change", &c.id.to_b64(), now)?;
            results.push(item("change", c.id.to_b64(), Ok(Outcome::Accepted)));
        }
        for r in &applied.rejected {
            results.push(ItemResult {
                what: r.what.into(),
                id: r.id.clone(),
                outcome: Outcome::Refused,
                refusal: Some(crate::error::Refusal {
                    code: "rejected".into(),
                    reason: r.reason.clone(),
                    head: None,
                }),
            });
        }
        for c in &body.deliveries {
            let r = (|| -> RResult<Outcome> {
                let vd = verify_delivery(db.view()?, c, now, false)?;
                let r = vd.reference();
                Ok(match db.store.put_delivery(&r, c)? {
                    Some(pos) => {
                        db.inbox_arrived(&r, delivery_size(c), now)?;
                        db.log("delivery", &pos.to_string(), now)?;
                        Outcome::Accepted
                    }
                    None => Outcome::Duplicate,
                })
            })();
            results.push(item("delivery", claim_id(c), r));
        }
        for c in &body.acks {
            let r = self.admit_ack(&mut db, c, false, now).map(|(o, _)| o);
            results.push(item("ack", claim_id(c), r));
        }
        for (m, bytes) in body.segments.iter().zip(&input.segment_bytes) {
            let r = self.admit_segment(&mut db, &bytes.0, m, false, now);
            results.push(item("segment", b64(&crypto::sha256(&bytes.0)), r));
        }
        for c in &body.snapshot_heads {
            let r = self.admit_snapshot_head(&mut db, c, false, now);
            results.push(item("snapshot head", claim_id(c), r));
        }
        for c in &body.space_heads {
            let r = self.admit_space_head(&mut db, c, false, now);
            results.push(item("space head", claim_id(c), r));
        }
        for c in &body.gcs {
            let r = self
                .admit_gc(&mut db, c, false, now)
                .map(|_| Outcome::Accepted);
            results.push(item("gc", claim_id(c), r));
        }
        drop(db);
        if results.iter().any(|r| r.outcome == Outcome::Accepted) {
            self.bump(&h);
        }
        Ok(ReplicateOut { results })
    }

    /// Build the next copy of `space` for the peer with key id `peer`, from its cursor in this
    /// relay's arrival log. `None` if the peer has everything.
    pub(crate) fn build_replica(
        &self,
        space: &SpaceId,
        peer: &str,
    ) -> RResult<Option<(ReplicateIn, u64)>> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        let cursor = db.peer_cursor(peer)?;
        let rows = db.log_after(cursor, None, 200)?;
        if rows.is_empty() {
            return Ok(None);
        }
        let mut body = ReplicateBody {
            space: Some(space.clone()),
            at_ms: self.now(),
            ..Default::default()
        };
        if cursor == 0 {
            body.genesis = db.store.genesis()?;
        }
        let mut seg_bytes = vec![];
        let mut entries: Option<HashMap<String, Claim>> = None;
        let mut size = 0usize;
        let mut last = cursor;
        for (pos, kind, key) in rows {
            if size > 4 * 1024 * 1024 {
                break;
            }
            match kind.as_str() {
                "member" => {
                    let map = match &mut entries {
                        Some(m) => m,
                        None => entries.insert(
                            db.store
                                .member_entries()?
                                .into_iter()
                                .map(|c| (claim_id(&c), c))
                                .collect(),
                        ),
                    };
                    if let Some(c) = map.get(&key) {
                        body.member_entries.push(c.clone());
                    }
                }
                "change" => {
                    if let Some(sc) = db.store.change(&Hash32::from_b64(&key)?)? {
                        size += sc.claim.body.len() + sc.claim.sig.len();
                        body.changes.push(sc.claim);
                    }
                }
                "delivery" => {
                    let p: u64 = key.parse().unwrap_or(0);
                    if let Some((q, c)) = db
                        .store
                        .deliveries_after(p.saturating_sub(1), 1)?
                        .into_iter()
                        .next()
                    {
                        if q == p {
                            size += c.body.len();
                            body.deliveries.push(c);
                        }
                    }
                }
                "ack" => body.acks.extend(db.claim("ack", &key)?),
                "gc" => body.gcs.extend(db.claim("gc", &key)?),
                "segment" => {
                    if !seg_bytes.is_empty() {
                        break;
                    }
                    let id = Hash32::from_b64(&key)?;
                    if let Some((_, m, false)) = db.segment_meta(&id)? {
                        let b = db.segment_bytes(&id)?;
                        size += b.len();
                        body.segments.push(m);
                        seg_bytes.push(Blob(b));
                    }
                }
                "snapshot-head" => body
                    .snapshot_heads
                    .extend(db.snapshot_head(&Hash32::from_b64(&key)?)?),
                "space-head" if body.space_heads.is_empty() => {
                    body.space_heads.extend(db.claim("space-head", "current")?);
                }
                _ => {}
            }
            last = pos;
        }
        let claim = self.sign_replica(&body);
        Ok(Some((
            ReplicateIn {
                claim,
                segment_bytes: seg_bytes,
            },
            last,
        )))
    }

    pub(crate) fn set_peer_cursor(&self, space: &SpaceId, peer: &str, pos: u64) -> RResult<()> {
        let h = self.handle(space, false)?;
        let db = lock(&h.db);
        db.set_peer_cursor(peer, pos)
    }
}
