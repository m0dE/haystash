//! The store's logic, without HTTP.
//!
//! One log is a handful of object names under the log's id:
//!
//! | Object | Holds |
//! |---|---|
//! | `e/{position}` | The record at that position. Created with "write only if absent": this is what makes a position belong to one entry. The only source of truth. A trim replaces the record with a short marker that says how far that trim went, and never removes the object: a position, once taken, stays taken. |
//! | `i/{entry id}` | Where that entry is, so the same entry sent twice gets the first receipt. |
//! | `head` | A hint: a recent position and the latest snapshot as of it. |
//! | `trim` | A hint: how far the log is trimmed, and how far the markers have been written. |
//! | `b/{blob id}` | A sealed blob. |
//!
//! `i/`, `head` and `trim` can always be rebuilt from `e/`, and a stale one does no harm. On
//! loading a log the store starts at the later of the two hints and reads forward; where it
//! meets a marker it goes on from where the marker says the log now starts. Whatever a crash
//! left unfinished is finished then. Each record names the control entry before it, so the
//! control line is found by walking back, with no index.
//!
//! What the store holds in memory is only a copy. Before it answers anything it looks for
//! records after the last one it knows, so a second copy of the store on the same objects
//! (during a restart, say) sees what the first one wrote: who was removed, where the log ends.
//! A copy that is behind can never write into the past: the position it would write is taken,
//! by a record or by a trim's marker, and it reads on from there.
//!
//! The store holds every entry to rules 1 to 6 with the same [`LogState`] every device uses
//! (rule 7 is the reader's: see `haystash_log::state`). It holds no key that opens anything.

use crate::backend::Backend;
use haystash_core::crypto::{ct_eq, sha256, SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_log::api::Status;
use haystash_log::auth::{self, ReceiptBody};
use haystash_log::entry::{
    chain, entry_id, Entry, Record, SnapshotBody, KIND_CONTROL, KIND_GENESIS, KIND_SNAPSHOT,
};
use haystash_log::state::{LogState, Reason, Resume, Role, SnapshotAt};
use haystash_log::H32;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinSet;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    })
}

#[derive(Clone, Debug)]
pub struct Config {
    pub max_entry_bytes: usize,
    pub max_blob_bytes: usize,
    /// Most records one read returns.
    pub max_read: u64,
    /// If not empty, creating a log needs one of these.
    pub create_tokens: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            max_entry_bytes: 1 << 20,
            max_blob_bytes: 64 << 20,
            max_read: 500,
            create_tokens: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    #[error("{0}")]
    Rule(#[from] Reason),
    #[error("no such log")]
    NoLog,
    #[error("{0}")]
    Bad(String),
    #[error("{0}")]
    Auth(&'static str),
    #[error("{0}")]
    Forbidden(&'static str),
    #[error("too large")]
    TooLarge,
    #[error("this sender has reached its limit for today")]
    Quota,
    #[error("the entry says it saw a position this log no longer holds: read on and seal again")]
    StaleSeen,
    #[error("storage: {0}")]
    Storage(String),
}

impl Refusal {
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::Rule(r) => r.code(),
            Refusal::NoLog => "no-log",
            Refusal::Bad(_) => "bad-request",
            Refusal::Auth(_) => "bad-auth",
            Refusal::Forbidden(_) => "forbidden",
            Refusal::TooLarge => "too-large",
            Refusal::Quota => "quota",
            Refusal::StaleSeen => "stale-seen",
            Refusal::Storage(_) => "storage",
        }
    }
    pub fn status(&self) -> u16 {
        match self {
            Refusal::Rule(_) | Refusal::StaleSeen => 409,
            Refusal::NoLog => 404,
            Refusal::Bad(_) => 400,
            Refusal::Auth(_) => 401,
            Refusal::Forbidden(_) => 403,
            Refusal::TooLarge => 413,
            Refusal::Quota => 429,
            Refusal::Storage(_) => 503,
        }
    }
}

fn storage(e: impl ToString) -> Refusal {
    Refusal::Storage(e.to_string())
}

/// What a route needs of the key that signed the request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Need {
    /// Any key the log lists.
    Listed,
    /// A device or the root.
    Read,
    /// A device.
    Write,
}

/// The `head` object: a position the log has reached and the latest snapshot as of it. It may
/// lag (a crash, another copy of the store); loading reads forward from it.
#[derive(Serialize, Deserialize, Default, Clone)]
struct Hint {
    position: u64,
    snapshot: Option<SnapshotAt>,
}

/// The `trim` object. Like `head` it may lag: the markers are what say how far a log is
/// trimmed.
#[derive(Serialize, Deserialize, Default, Clone, Copy)]
struct Trim {
    /// Readers are told the log starts after this position. A snapshot covers it, and that
    /// snapshot's entry is later still: the record right after `trimmed_to` always exists.
    trimmed_to: u64,
    /// The records up to this position are really replaced by markers (it trails
    /// `trimmed_to` only if a trim was interrupted).
    deleted_to: u64,
}

/// What a trim leaves in place of a record: this, then how far that trim went.
const TRIMMED: &str = "trimmed:";

fn marker(trimmed_to: u64) -> Vec<u8> {
    format!("{TRIMMED}{trimmed_to}").into_bytes()
}

/// What the object at a position holds.
enum Slot {
    Record(Box<Record>),
    /// Trimmed, by a trim that went as far as this position.
    Trimmed(u64),
}

struct Loaded {
    state: LogState,
    trim: Trim,
    /// Per sender: the day and how many deliveries it made that day. In memory only: a limit
    /// on a leaked sender key, not a rule of the log.
    sent: HashMap<String, (u64, u32)>,
}

struct Handle {
    inner: tokio::sync::Mutex<Loaded>,
    head: watch::Sender<u64>,
}

pub struct Store {
    backend: Backend,
    key: SigningKey,
    id: String,
    clock: Clock,
    cfg: Config,
    logs: Mutex<HashMap<H32, Arc<Handle>>>,
}

fn key_e(log: &H32, position: u64) -> String {
    format!("{log}/e/{position:020}")
}
fn key_i(log: &H32, entry: &H32) -> String {
    format!("{log}/i/{entry}")
}
fn key_b(log: &H32, blob: &H32) -> String {
    format!("{log}/b/{blob}")
}
fn parse_slot(bytes: &[u8]) -> Result<Slot, Refusal> {
    if let Some(to) = bytes.strip_prefix(TRIMMED.as_bytes()) {
        let to = std::str::from_utf8(to).map_err(storage)?;
        return Ok(Slot::Trimmed(to.parse().map_err(storage)?));
    }
    let rec = serde_json::from_slice(bytes).map_err(storage)?;
    Ok(Slot::Record(Box::new(rec)))
}
/// If `rec` is a snapshot's entry, what it says. Only for records this store chained, which
/// it checked then.
fn snapshot_in(rec: &Record) -> Option<SnapshotAt> {
    if rec.entry.kind != KIND_SNAPSHOT {
        return None;
    }
    let body = haystash_core::encoding::unb64(&rec.entry.body).ok()?;
    let body: SnapshotBody = serde_json::from_slice(&body).ok()?;
    Some(SnapshotAt {
        position: rec.position,
        covers: body.seen.position,
        head: body.seen.head,
        blob: body.blob,
        epoch: body.epoch,
    })
}
fn is_control(rec: &Record) -> bool {
    rec.entry.kind == KIND_CONTROL || rec.entry.kind == KIND_GENESIS
}

const DAY_MS: u64 = 86_400_000;
/// How many objects to fetch or delete at once.
const FAN: usize = 32;

impl Store {
    pub fn new(backend: Backend, key: SigningKey, cfg: Config, clock: Clock) -> Arc<Store> {
        let id = haystash_core::crypto::key_id(key.public());
        Arc::new(Store {
            backend,
            key,
            id,
            clock,
            cfg,
            logs: Mutex::new(HashMap::new()),
        })
    }
    /// The key id requests are addressed to.
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn public_key(&self) -> &[u8] {
        self.key.public()
    }
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    // ---- objects ---------------------------------------------------------------------------

    async fn slot(&self, log: &H32, position: u64) -> Result<Option<Slot>, Refusal> {
        let bytes = self.backend.get(&key_e(log, position)).await;
        match bytes.map_err(storage)? {
            None => Ok(None),
            Some(bytes) => parse_slot(&bytes).map(Some),
        }
    }

    /// The record at `position`, if it is there and not trimmed.
    async fn record(&self, log: &H32, position: u64) -> Result<Option<Record>, Refusal> {
        Ok(match self.slot(log, position).await? {
            Some(Slot::Record(rec)) => Some(*rec),
            _ => None,
        })
    }

    /// The records at `positions` that are there and not trimmed, in order; and how far the
    /// markers among them say the log is trimmed (0 if there is none).
    async fn records(&self, log: &H32, positions: Vec<u64>) -> Result<(Vec<Record>, u64), Refusal> {
        let mut out = Vec::with_capacity(positions.len());
        let mut trimmed = 0;
        for chunk in positions.chunks(FAN) {
            let mut set = JoinSet::new();
            for &p in chunk {
                let (backend, key) = (self.backend.clone(), key_e(log, p));
                set.spawn(async move { (p, backend.get(&key).await) });
            }
            while let Some(done) = set.join_next().await {
                let (p, bytes) = done.map_err(storage)?;
                match bytes
                    .map_err(storage)?
                    .map(|b| parse_slot(&b))
                    .transpose()?
                {
                    Some(Slot::Record(rec)) => out.push(*rec),
                    Some(Slot::Trimmed(to)) => trimmed = trimmed.max(to).max(p),
                    None => {}
                }
            }
        }
        out.sort_by_key(|r| r.position);
        Ok((out, trimmed))
    }

    async fn write_index(&self, log: &H32, rec: &Record) -> Result<(), Refusal> {
        let id = entry_id(&rec.entry).map_err(storage)?;
        let value = format!("{}:{}", rec.position, rec.head);
        self.backend
            .put(&key_i(log, &id), value.into_bytes())
            .await
            .map_err(storage)
    }

    async fn write_hint(&self, log: &H32, l: &Loaded) -> Result<(), Refusal> {
        let hint = Hint {
            position: l.state.position(),
            snapshot: l.state.snapshot(),
        };
        self.backend
            .put(&format!("{log}/head"), serde_json::to_vec(&hint).unwrap())
            .await
            .map_err(storage)
    }

    async fn read_trim(&self, log: &H32) -> Result<Trim, Refusal> {
        match self
            .backend
            .get(&format!("{log}/trim"))
            .await
            .map_err(storage)?
        {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(storage),
            None => Ok(Trim::default()),
        }
    }

    async fn write_trim(&self, log: &H32, trim: Trim) -> Result<(), Refusal> {
        self.backend
            .put(&format!("{log}/trim"), serde_json::to_vec(&trim).unwrap())
            .await
            .map_err(storage)
    }

    fn receipt(&self, log: &H32, position: u64, entry: H32, head: H32) -> Claim {
        auth::sign_receipt(
            &self.key,
            &ReceiptBody {
                log: *log,
                position,
                entry,
                head,
                at_ms: (self.clock)(),
            },
        )
    }

    // ---- loading a log ---------------------------------------------------------------------

    async fn load(&self, log: &H32) -> Result<Arc<Handle>, Refusal> {
        if let Some(h) = self.logs.lock().unwrap().get(log) {
            return Ok(h.clone());
        }
        let mut loaded = self.resume(log, 1).await?;
        // Whatever was appended after the hint was written: take it, index it.
        self.catch_up(log, &mut loaded).await?;
        self.finish_trim(log, &mut loaded).await?;
        let (head, _) = watch::channel(loaded.state.position());
        let handle = Arc::new(Handle {
            inner: tokio::sync::Mutex::new(loaded),
            head,
        });
        Ok(self
            .logs
            .lock()
            .unwrap()
            .entry(*log)
            .or_insert(handle)
            .clone())
    }

    /// The log's state at a record that is there: the one the `head` hint names, or the first
    /// one after the trim if that is later. `from` is the least position to start at (a
    /// marker said the log starts there).
    ///
    /// Everything the store judges by is exact from there on: the lists come from the control
    /// line, and the latest snapshot is the hint's or, if the hint is older than the trim, is
    /// found reading on, because the entry of the snapshot that allowed a trim lies after it.
    async fn resume(&self, log: &H32, from: u64) -> Result<Loaded, Refusal> {
        let hint: Hint = match self
            .backend
            .get(&format!("{log}/head"))
            .await
            .map_err(storage)?
        {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(storage)?,
            None => Hint::default(),
        };
        let mut trim = self.read_trim(log).await?;
        trim.trimmed_to = trim.trimmed_to.max(from - 1);
        let mut start = hint.position.max(trim.trimmed_to + 1);
        let first = loop {
            match self.slot(log, start).await? {
                Some(Slot::Record(rec)) => break *rec,
                // A trim went further than the `trim` object says: the marker says how far.
                Some(Slot::Trimmed(to)) => {
                    trim.trimmed_to = trim.trimmed_to.max(to).max(start);
                    start = trim.trimmed_to + 1;
                }
                None if start == 1 => return Err(Refusal::NoLog),
                None => return Err(storage("the head record is missing")),
            }
        };
        // The control line, walking back from that record.
        let mut control = Vec::new();
        let mut at = if is_control(&first) {
            start
        } else {
            first.control_before
        };
        while at != 0 {
            let rec = match at == start {
                true => first.clone(),
                false => self
                    .record(log, at)
                    .await?
                    .ok_or_else(|| storage("a control record is missing"))?,
            };
            at = rec.control_before;
            control.push(rec);
        }
        control.reverse();
        let control_at = match control.last() {
            Some(rec) => entry_id(&rec.entry).map_err(storage)?,
            None => return Err(storage("no control line")),
        };
        let resume = Resume {
            position: first.position,
            head: first.head,
            control_at,
        };
        let mut state = LogState::resume(*log, &control, resume).map_err(storage)?;
        // The latest snapshot as of `first`: what the hint knew, or `first` itself.
        let known = [hint.snapshot, snapshot_in(&first)];
        state.restore_snapshot(known.into_iter().flatten().max_by_key(|s| s.covers));
        self.write_index(log, &first).await?;
        Ok(Loaded {
            state,
            trim,
            sent: HashMap::new(),
        })
    }

    /// Read forward from the state's position until there is no next record.
    async fn catch_up(&self, log: &H32, l: &mut Loaded) -> Result<(), Refusal> {
        let before = l.state.position();
        loop {
            match self.slot(log, l.state.position() + 1).await? {
                None => break,
                Some(Slot::Record(rec)) => {
                    // The index line first: if it cannot be written, this record is not taken
                    // either, and the next look writes both.
                    self.write_index(log, &rec).await?;
                    l.state
                        .accept(&rec)
                        .map_err(|e| storage(format!("the stored log does not check: {e}")))?;
                }
                // Another copy of the store trimmed past where this one had read. Start
                // again from where the log starts now.
                Some(Slot::Trimmed(to)) => *l = self.resume(log, to + 1).await?,
            }
        }
        if l.state.position() != before {
            self.write_hint(log, l).await?;
        }
        Ok(())
    }

    // ---- the routes ------------------------------------------------------------------------

    /// Check a signed request against the log's list of keys.
    pub async fn authorize(
        &self,
        log: &H32,
        header: Option<&str>,
        method: &str,
        path: &str,
        body: &[u8],
        need: Need,
    ) -> Result<String, Refusal> {
        let claim = header
            .and_then(auth::parse_request)
            .ok_or(Refusal::Auth("a signed request is needed"))?;
        let handle = self.load(log).await?;
        let mut l = handle.inner.lock().await;
        self.catch_up(log, &mut l).await?;
        let m = l
            .state
            .member(&claim.signer)
            .filter(|m| !m.removed)
            .ok_or(Refusal::Forbidden("this key is not listed in the log"))?;
        let allowed = match need {
            Need::Listed => true,
            Need::Read => matches!(m.role, Role::Root | Role::Device { .. }),
            Need::Write => matches!(m.role, Role::Device { .. }),
        };
        if !allowed {
            return Err(Refusal::Forbidden("this key may not do that"));
        }
        let key = VerifyKey::from_bytes(&m.sign_pub).map_err(|_| Refusal::Auth("bad key"))?;
        auth::verify_request(&claim, &key, &self.id, method, path, body, (self.clock)())
            .map_err(Refusal::Auth)?;
        Ok(claim.signer)
    }

    /// Create a log from its genesis entry. Sending the same genesis again returns a receipt
    /// for the log that exists.
    pub async fn create(&self, genesis: Claim, token: Option<&str>) -> Result<Claim, Refusal> {
        let tokens = &self.cfg.create_tokens;
        let has_token =
            token.is_some_and(|t| tokens.iter().any(|x| ct_eq(x.as_bytes(), t.as_bytes())));
        if !tokens.is_empty() && !has_token {
            return Err(Refusal::Forbidden("creating a log needs a token"));
        }
        if genesis.kind != KIND_GENESIS {
            return Err(Refusal::Bad("not a genesis entry".into()));
        }
        let log = entry_id(&genesis).map_err(|_| Refusal::Bad("unreadable entry".into()))?;
        let rec = Record {
            position: 1,
            at_ms: (self.clock)(),
            control_before: 0,
            head: chain(&log, &H32::ZERO, 1, &log),
            entry: genesis,
        };
        let bytes = serde_json::to_vec(&rec).map_err(storage)?;
        if bytes.len() > self.cfg.max_entry_bytes {
            return Err(Refusal::TooLarge);
        }
        LogState::genesis(log, &rec).map_err(|e| Refusal::Bad(e.to_string()))?;
        self.backend
            .put_if_absent(&key_e(&log, 1), bytes)
            .await
            .map_err(storage)?;
        self.load(&log).await?;
        Ok(self.receipt(&log, 1, log, rec.head))
    }

    /// Append an entry, or refuse it. The same entry sent again gets the first receipt.
    pub async fn append(&self, log: &H32, entry: Claim) -> Result<Claim, Refusal> {
        let id = entry_id(&entry).map_err(|_| Refusal::Bad("unreadable entry".into()))?;
        let handle = self.load(log).await?;
        let mut l = handle.inner.lock().await;
        loop {
            // Another copy of the store may have written since: judge against the log as it is.
            self.catch_up(log, &mut l).await?;
            if let Some(found) = self.backend.get(&key_i(log, &id)).await.map_err(storage)? {
                let found = String::from_utf8(found).map_err(storage)?;
                let (position, head) = found.split_once(':').ok_or_else(|| storage("index"))?;
                let position = position.parse().map_err(storage)?;
                let head = H32::from_b64(head).map_err(storage)?;
                return Ok(self.receipt(log, position, id, head));
            }
            let parsed = l.state.check(&entry)?;
            if let Some(seen) = parsed.seen() {
                // What a device says it saw must be what this log held there. Refusing a
                // wrong value here is what lets every reader treat one as proof against the
                // store (`Fatal::Split`), not as a device's mistake.
                match self.head_at(log, &l, seen.position).await? {
                    Some(h) if h == seen.head => {}
                    Some(_) => {
                        return Err(Refusal::Bad(
                            "the entry names a chain value this log never had".into(),
                        ))
                    }
                    None => return Err(Refusal::StaleSeen),
                }
            }
            let now = (self.clock)();
            let sender_limit = match l.state.member(&entry.signer).map(|m| &m.role) {
                Some(Role::Sender { per_day, .. }) => Some(*per_day),
                _ => None,
            };
            if let Some(per_day) = sender_limit {
                let today = now / DAY_MS;
                let used = l.sent.get(&entry.signer).filter(|s| s.0 == today);
                if used.map_or(0, |s| s.1) >= per_day {
                    return Err(Refusal::Quota);
                }
            }
            let position = l.state.position() + 1;
            let rec = Record {
                position,
                at_ms: now,
                control_before: l.state.control().last().map_or(0, |c| c.0),
                head: chain(log, &l.state.chain_ref().head, position, &id),
                entry: entry.clone(),
            };
            let bytes = serde_json::to_vec(&rec).map_err(storage)?;
            if bytes.len() > self.cfg.max_entry_bytes {
                return Err(Refusal::TooLarge);
            }
            match self
                .backend
                .put_if_absent(&key_e(log, position), bytes)
                .await
            {
                Ok(true) => {
                    // The entry is in the log. Its index line comes before anything else: if
                    // that fails, what is in memory has not moved, and whoever looks next
                    // (this copy or another) finds the record and writes the line.
                    let before = l.state.snapshot();
                    self.write_index(log, &rec).await?;
                    l.state.accept(&rec).map_err(storage)?;
                    self.write_hint(log, &l).await?;
                    if let Entry::Snapshot(b) = &parsed {
                        // One snapshot blob is kept: the latest. Whichever of the two is not
                        // it is deleted (a failure here leaves a blob nobody reads).
                        let latest = l.state.snapshot().map(|s| s.blob);
                        let dead = if latest == Some(b.blob) {
                            before.map(|s| s.blob).filter(|old| *old != b.blob)
                        } else {
                            Some(b.blob)
                        };
                        if let Some(dead) = dead {
                            let _ = self.backend.delete(&key_b(log, &dead)).await;
                        }
                    }
                    if sender_limit.is_some() {
                        let today = now / DAY_MS;
                        let used = l.sent.entry(entry.signer.clone()).or_insert((today, 0));
                        *used = if used.0 == today {
                            (today, used.1 + 1)
                        } else {
                            (today, 1)
                        };
                    }
                    handle.head.send_replace(position);
                    return Ok(self.receipt(log, position, id, rec.head));
                }
                // Another writer took the position: read what it wrote and look again.
                Ok(false) => {}
                // Written or not: the next look at the backend tells.
                Err(e) => return Err(storage(e)),
            }
        }
    }

    async fn head_at(&self, log: &H32, l: &Loaded, position: u64) -> Result<Option<H32>, Refusal> {
        if let Some(h) = l.state.head_at(position) {
            return Ok(Some(h));
        }
        if let Some(s) = l.state.snapshot().filter(|s| s.covers == position) {
            return Ok(Some(s.head));
        }
        Ok(self.record(log, position).await?.map(|r| r.head))
    }

    fn status_of(l: &Loaded) -> Status {
        let at = l.state.chain_ref();
        Status {
            position: at.position,
            head: at.head,
            trimmed_to: l.trim.trimmed_to,
            snapshot: l.state.snapshot(),
            epoch: l.state.epoch(),
        }
    }

    pub async fn status(&self, log: &H32) -> Result<Status, Refusal> {
        let handle = self.load(log).await?;
        let mut l = handle.inner.lock().await;
        self.catch_up(log, &mut l).await?;
        Ok(Self::status_of(&l))
    }

    /// The records after `after`, at most `limit`. With `wait_ms`, waits that long for one to
    /// arrive if there is none yet.
    pub async fn read(
        &self,
        log: &H32,
        after: u64,
        limit: u64,
        wait_ms: u64,
    ) -> Result<(Vec<Record>, Status), Refusal> {
        let handle = self.load(log).await?;
        if wait_ms > 0 {
            let mut rx = handle.head.subscribe();
            let arrived = rx.wait_for(|head| *head > after);
            let _ = tokio::time::timeout(Duration::from_millis(wait_ms.min(30_000)), arrived).await;
        }
        let mut status = self.status(log).await?;
        let limit = limit.clamp(1, self.cfg.max_read);
        let to = status.position.min(after.saturating_add(limit));
        let wanted: Vec<u64> = (after.saturating_add(1)..=to).collect();
        let (records, trimmed) = self.records(log, wanted).await?;
        if trimmed > status.trimmed_to {
            // Another copy of the store trimmed the log further than this one knew. The
            // markers say how far, whatever the `trim` object says.
            let mut l = handle.inner.lock().await;
            l.trim.trimmed_to = l.trim.trimmed_to.max(trimmed);
            status = Self::status_of(&l);
        }
        Ok((records, status))
    }

    /// The control records, oldest first.
    pub async fn control(&self, log: &H32) -> Result<(Vec<Record>, Status), Refusal> {
        let handle = self.load(log).await?;
        let (positions, status) = {
            let mut l = handle.inner.lock().await;
            self.catch_up(log, &mut l).await?;
            let positions = l.state.control().iter().map(|c| c.0).collect();
            (positions, Self::status_of(&l))
        };
        Ok((self.records(log, positions).await?.0, status))
    }

    /// Drop the changes, deliveries and snapshots up to `up_to`: each record is replaced by a
    /// short marker. A snapshot must cover `up_to`. Control entries stay.
    pub async fn trim(&self, log: &H32, up_to: u64) -> Result<Status, Refusal> {
        let handle = self.load(log).await?;
        let mut l = handle.inner.lock().await;
        self.catch_up(log, &mut l).await?;
        if l.state.snapshot().is_none_or(|s| up_to > s.covers) {
            return Err(Refusal::Bad("no snapshot covers that position".into()));
        }
        let stored = self.read_trim(log).await?;
        if stored.trimmed_to > l.trim.trimmed_to {
            l.trim = stored;
        }
        if up_to > l.trim.trimmed_to {
            // Say so first, then drop: readers are never served a log with holes in it.
            l.trim.trimmed_to = up_to;
            self.write_trim(log, l.trim).await?;
        }
        self.finish_trim(log, &mut l).await?;
        Ok(Self::status_of(&l))
    }

    async fn finish_trim(&self, log: &H32, l: &mut Loaded) -> Result<(), Refusal> {
        if l.trim.deleted_to >= l.trim.trimmed_to {
            return Ok(());
        }
        let keep: HashSet<u64> = l.state.control().iter().map(|c| c.0).collect();
        let doomed: Vec<u64> = (l.trim.deleted_to + 1..=l.trim.trimmed_to)
            .filter(|p| !keep.contains(p))
            .collect();
        let marker = marker(l.trim.trimmed_to);
        for chunk in doomed.chunks(FAN) {
            let mut set = JoinSet::new();
            for &p in chunk {
                let (backend, key, marker) = (self.backend.clone(), key_e(log, p), marker.clone());
                set.spawn(async move { backend.put(&key, marker).await });
            }
            while let Some(done) = set.join_next().await {
                done.map_err(storage)?.map_err(storage)?;
            }
        }
        l.trim.deleted_to = l.trim.trimmed_to;
        self.write_trim(log, l.trim).await
    }

    pub async fn put_blob(&self, log: &H32, id: &H32, bytes: Vec<u8>) -> Result<(), Refusal> {
        if bytes.len() > self.cfg.max_blob_bytes {
            return Err(Refusal::TooLarge);
        }
        if H32(sha256(&bytes)) != *id {
            return Err(Refusal::Bad("a blob's id is the hash of its bytes".into()));
        }
        self.backend
            .put(&key_b(log, id), bytes)
            .await
            .map_err(storage)
    }

    pub async fn get_blob(&self, log: &H32, id: &H32) -> Result<Option<Vec<u8>>, Refusal> {
        self.backend.get(&key_b(log, id)).await.map_err(storage)
    }

    pub async fn delete_blob(&self, log: &H32, id: &H32) -> Result<(), Refusal> {
        self.backend.delete(&key_b(log, id)).await.map_err(storage)
    }
}
