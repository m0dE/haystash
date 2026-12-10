//! [`DeviceNode`]: one member device of one space. It holds the keys (unlocked through the gate),
//! the full local copy (the space crate's `SqliteStore` for the log, a `Replica` for the record
//! state), and talks to the space's relays and the cold tier.
//!
//! Everything the app writes becomes a sealed, signed change (`haystash_space::member::Device`).
//! What is on disk: sealed change claims, public member entries, sealed deliveries, and the
//! device's own records (meta, snapshot base) sealed under a key derived from its root. The
//! record state is rebuilt in memory from the log at unlock, so no plaintext of the space's data
//! is written to disk (except what the app exports on purpose).

use crate::clock::Clock;
use crate::cold::ColdStore;
use crate::error::{invalid, DeviceError, Result};
use crate::events::{Event, Events, Warning};
use crate::gate::GateClient;
use crate::vault::{self, Identity};
use haystash_core::custody::{
    approval_code_matches, split_approval_code, ApprovalSecret, UserKeys,
};
use haystash_core::encoding::{b64, unb64};
use haystash_core::local::{local_open, local_seal, LocalCtx};
use haystash_core::Claim;
use haystash_relay::{Authenticate, ClientError, RelayClient, SpaceSession};
use haystash_space::chain::{Action, DeviceStatus, MemberView};
use haystash_space::change::{verify_change, Payload, VerifiedChange};
use haystash_space::hlc::Hlc;
use haystash_space::inbox::{DeliveryRef, Quota};
use haystash_space::member::{Device, DeviceKeys, REKEY_PENDING};
use haystash_space::order::{Base, OpenedChange, Replica};
use haystash_space::records::{RecordOp, RecordStore};
use haystash_space::secrets::Keyring;
use haystash_space::store::{LocalStore, SqliteStore, StoredChange};
use haystash_space::sync::{self, Batch, Ingress, Limits};
use haystash_space::{resolve, ChangeId, DeviceId, Hash32, SenderId, SpaceId};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A running device asks the gate again this often (by its clock); a freeze stops it within
/// about this long (security review).
pub const GATE_RECHECK_MS: u64 = 10 * 60_000;
/// Largest batch this device takes from a relay in one round (a relay sends at most 1000).
const MAX_BATCH_CHANGES: usize = 5_000;
const MAX_BATCH_DELIVERIES: usize = 5_000;
const MAX_BATCH_ENTRIES: usize = 2_000;
/// Rounds with one relay in one sync, at most.
const MAX_ROUNDS: usize = 10_000;
/// Member-fork claims kept as evidence, at most.
const MAX_FORKS_KEPT: usize = 64;

/// Is this the space crate's "the line ends on a revoke without its rekey" refusal?
pub(crate) fn is_rekey_pending(e: &DeviceError) -> bool {
    matches!(e, DeviceError::Space(haystash_space::Error::NotAuthorised(m)) if *m == REKEY_PENDING)
}

/// The collection where opened inbox deliveries become records (id = `sender/delivery id`).
pub const INBOX: &str = "_inbox";
/// Schema version this build writes and reads.
pub const SCHEMA: u32 = 1;
pub const CONFIG_FILE: &str = "config.json";
pub const DB_FILE: &str = "space.db";
const CODE_VERSION: &str = env!("CARGO_PKG_VERSION");
const BLOB_NS: &str = "device";

/// Settings, persisted as `config.json` in the data directory.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NodeConfig {
    /// Relay base URLs. The first is the space's member relay (takes member writes); the others
    /// copy from it. Changes go to every relay reachable.
    pub relays: Vec<String>,
    /// The platform's gate (base URL of a mounted `GateService::router`).
    pub gate: String,
    /// The recovery escrow (a `GateService` in escrow mode), if the platform set one up.
    #[serde(default)]
    pub escrow: Option<String>,
    /// Token for the gate's enrolment route, if the platform requires one.
    #[serde(default)]
    pub enroll_token: Option<String>,
    pub region: String,
    /// A segment closes when the device's unarchived changes reach this many bytes (4 MB)...
    pub segment_max_bytes: usize,
    /// ...or when the oldest is this old (7 days).
    pub segment_max_age_ms: u64,
    /// Snapshot chunk size (4 MB).
    pub snapshot_chunk_bytes: usize,
    /// Grace after a snapshot before covered segments may be garbage-collected (30 days).
    pub gc_grace_ms: u64,
    /// Long-poll timeout of the sync loop.
    pub long_poll_ms: u64,
    /// Pieces kept in this directory when no other cold tier is plugged in (command line).
    #[serde(default)]
    pub cold_dir: Option<PathBuf>,
    /// The coordinator of the cold tier (`cold_coordinator::CoordinatorCold`), if any.
    #[serde(default)]
    pub coordinator: Option<String>,
    /// The platform backend (its `GrantDesk` routes): where the cold tier's grant comes from
    /// and where the space's segment list is kept.
    #[serde(default)]
    pub platform: Option<String>,
    /// Token for the escrow's enrolment route (a gate or escrow takes no enrolment without one).
    #[serde(default)]
    pub escrow_enroll_token: Option<String>,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig {
            relays: vec![],
            gate: String::new(),
            escrow: None,
            enroll_token: None,
            region: "eu".into(),
            segment_max_bytes: haystash_space::segment::SEGMENT_MAX_BYTES,
            segment_max_age_ms: haystash_space::segment::SEGMENT_MAX_AGE_MS,
            snapshot_chunk_bytes: 4 * 1024 * 1024,
            gc_grace_ms: haystash_space::snapshot::GC_GRACE_MS,
            long_poll_ms: 25_000,
            cold_dir: None,
            coordinator: None,
            platform: None,
            escrow_enroll_token: None,
        }
    }
}

impl NodeConfig {
    pub fn save(&self, dir: &Path) -> Result<()> {
        vault::write_private(&dir.join(CONFIG_FILE), &serde_json::to_vec_pretty(self)?)
    }
    pub fn load(dir: &Path) -> Result<Self> {
        Ok(serde_json::from_slice(&std::fs::read(
            dir.join(CONFIG_FILE),
        )?)?)
    }
}

/// A closed segment this device made.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SegmentRecord {
    pub id: Hash32,
    pub kind: String,
    pub epoch: u32,
    pub placed_epoch: u64,
    pub closed_ms: u64,
    /// For changes: this device's first and last seq in it.
    pub seqs: (u64, u64),
    pub hot: bool,
    pub cold: bool,
}

/// The device's own bookkeeping, sealed in its store.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub(crate) struct Meta {
    pub clock_last: Hlc,
    /// Per relay URL: position in its delivery queue.
    pub inbox_cursors: BTreeMap<String, u64>,
    /// Per relay key id: the highest seq of this device's chain the relay has shown or taken.
    pub acked: BTreeMap<String, u64>,
    /// This device's chain is archived in segments up to this seq.
    pub archived_seq: u64,
    pub segments: Vec<SegmentRecord>,
    /// The newest snapshot head this device made.
    pub snapshot: Option<Claim>,
    /// Member entries that did not extend our line (evidence, kept; signed by a member, at most
    /// 64).
    pub member_forks: Vec<Claim>,
    /// The highest event number handed out, so numbers keep rising across restarts.
    #[serde(default)]
    pub events_last: u64,
}

pub(crate) struct State {
    pub device: Device,
    pub store: SqliteStore,
    pub view: MemberView,
    pub replica: Replica,
    pub meta: Meta,
    pub storage_key: [u8; 32],
    pub warnings: BTreeMap<String, Warning>,
    /// The gate refused this device while it ran: keys and state are gone from memory.
    pub frozen: bool,
}

impl Drop for State {
    fn drop(&mut self) {
        haystash_core::crypto::wipe(&mut self.storage_key);
    }
}

pub(crate) struct RelaySlot {
    pub url: String,
    pub client: RelayClient,
    pub session: Option<SpaceSession>,
    pub key_id: Option<String>,
    pub up: bool,
    pub last_ok_ms: u64,
    pub last_error: Option<String>,
    pub log_cursor: u64,
}

impl RelaySlot {
    fn new(url: &str) -> Self {
        RelaySlot {
            url: url.into(),
            client: RelayClient::new(url),
            session: None,
            key_id: None,
            up: true,
            last_ok_ms: 0,
            last_error: None,
            log_cursor: 0,
        }
    }
}

pub(crate) struct Shared {
    pub dir: PathBuf,
    pub cfg: Mutex<NodeConfig>,
    pub clock: Arc<dyn Clock>,
    pub cold: Option<Arc<dyn ColdStore>>,
    pub space: SpaceId,
    pub me: DeviceId,
    pub st: Mutex<State>,
    pub relays: Mutex<Vec<RelaySlot>>,
    pub events: Events,
    pub wake: tokio::sync::Notify,
    pub stop: tokio::sync::watch::Sender<bool>,
    pub escrow: Option<GateClient>,
    /// Set once the gate refused this running device (see [`DeviceNode::recheck_gate`]).
    pub frozen: AtomicBool,
    /// Clock time of the last gate check.
    pub gate_checked_ms: AtomicU64,
}

/// One member device of one space. Cheap to clone; all clones share one state.
#[derive(Clone)]
pub struct DeviceNode {
    pub(crate) s: Arc<Shared>,
}

/// A device asking to join: its public keys, carried to an existing member by any channel (the
/// platform's backend, a file, a QR code). The member compares the approval code the new device
/// shows before approving, so whoever carries the request cannot swap in its own keys.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct JoinRequest {
    pub space: String,
    pub sign_pub: String,
    pub box_pub: String,
}

impl JoinRequest {
    /// One line of text (base64url of the JSON).
    pub fn to_text(&self) -> String {
        b64(&serde_json::to_vec(self).expect("serializes"))
    }
    pub fn from_text(s: &str) -> Result<Self> {
        Ok(serde_json::from_slice(&unb64(s.trim())?)?)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MemberInfo {
    pub id: String,
    /// `active`, `retired` or `revoked`.
    pub status: String,
    pub this_device: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SenderInfo {
    pub id: String,
    pub kinds: Vec<String>,
    pub quota: Quota,
    pub removed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Members {
    pub epoch: u32,
    pub devices: Vec<MemberInfo>,
    pub senders: Vec<SenderInfo>,
    pub recovery_kit: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct RelayStatus {
    pub url: String,
    pub up: bool,
    pub last_ok_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Status {
    pub space: String,
    pub device: String,
    /// Still an active member.
    pub active: bool,
    pub epoch: u32,
    pub members: Members,
    pub warnings: Vec<Warning>,
    pub relays: Vec<RelayStatus>,
    pub changes_held: usize,
    pub records: usize,
    /// Deliveries taken but not yet acknowledged.
    pub inbox_waiting: usize,
    pub archived_seq: u64,
    pub segments: usize,
    pub state_hash: String,
}

/// What one [`DeviceNode::sync`] did.
#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub relays_ok: usize,
    pub relays_failed: usize,
    pub new_changes: usize,
    pub new_deliveries: usize,
    pub pushed: usize,
}

/// Signs a relay's challenge with the device key without holding the state lock across awaits.
struct Signer<'a>(&'a Shared);

impl Authenticate for Signer<'_> {
    fn answer(&self, _space: &SpaceId, challenge: &[u8], now: u64) -> Claim {
        self.0.st.lock().unwrap().device.auth(challenge, now)
    }
}

fn ctx<'a>(space: &'a str, key: &'a str) -> LocalCtx<'a> {
    LocalCtx {
        project: "haystash-device",
        user: space,
        store: BLOB_NS,
        key,
    }
}

pub(crate) fn put_sealed(
    st: &mut State,
    space: &SpaceId,
    key: &str,
    value: &impl Serialize,
) -> Result<()> {
    if st.frozen {
        return Err(DeviceError::Frozen);
    }
    let bytes = local_seal(
        &st.storage_key,
        &ctx(space.as_str(), key),
        &serde_json::to_vec(value)?,
    );
    st.store.put_blob(BLOB_NS, key, &bytes)?;
    Ok(())
}

fn get_sealed<T: serde::de::DeserializeOwned>(
    store: &SqliteStore,
    storage_key: &[u8; 32],
    space: &SpaceId,
    key: &str,
) -> Result<Option<T>> {
    match store.blob(BLOB_NS, key)? {
        None => Ok(None),
        Some(b) => {
            let plain = local_open(storage_key, &ctx(space.as_str(), key), &b)?;
            Ok(Some(serde_json::from_slice(&plain)?))
        }
    }
}

/// Verify a stored change: full signature, or (archived, from a segment) the classical half.
pub(crate) fn verify_stored(view: &MemberView, c: &Claim) -> Option<VerifiedChange> {
    verify_change(view, c, false)
        .or_else(|_| verify_change(view, c, true))
        .ok()
}

fn touched(ops: &[Value]) -> Vec<(String, String)> {
    let mut out = BTreeSet::new();
    for op in ops {
        match serde_json::from_value::<RecordOp>(op.clone()) {
            Ok(RecordOp::Set { col, id, .. }) | Ok(RecordOp::Delete { col, id }) => {
                out.insert((col, id));
            }
            Err(_) => {}
        }
    }
    out.into_iter().collect()
}

impl State {
    /// Insert an opened change into the replica and say what became visible.
    pub(crate) fn insert(&mut self, oc: OpenedChange, events: &Events) {
        let keys = touched(&oc.payload.ops);
        let before: Vec<_> = keys
            .iter()
            .map(|(c, i)| self.replica.store().get(c, i))
            .collect();
        self.replica.insert(oc);
        for ((col, id), b) in keys.into_iter().zip(before) {
            let a = self.replica.store().get(&col, &id);
            if a == b {
                continue;
            }
            if col == INBOX && b.is_none() {
                if let Some(f) = &a {
                    events.emit(Event::Inbox {
                        key: id.clone(),
                        kind: f.get("kind").and_then(Value::as_str).unwrap_or("").into(),
                        sender: f.get("sender").and_then(Value::as_str).unwrap_or("").into(),
                        sent_ms: f.get("sent_ms").and_then(Value::as_u64).unwrap_or(0),
                        payload: f.get("payload").cloned().unwrap_or(Value::Null),
                    });
                }
            }
            events.emit(Event::Record { col, id, fields: a });
        }
    }

    pub(crate) fn warn(&mut self, events: &Events, key: &str, w: Warning) {
        if self.warnings.get(key).map(|o| (&o.kind, &o.detail)) != Some((&w.kind, &w.detail)) {
            events.emit(Event::Warning(w.clone()));
        }
        self.warnings.insert(key.into(), w);
    }

    pub(crate) fn clear_warning(&mut self, key: &str) {
        self.warnings.remove(key);
    }

    /// Rebuild the replica from the snapshot base (if any) and every change held.
    pub(crate) fn rebuild_replica(&mut self, space: &SpaceId) -> Result<()> {
        let base: Base =
            get_sealed(&self.store, &self.storage_key, space, "base")?.unwrap_or_default();
        let mut r = Replica::from_base(self.view.clone(), SCHEMA, base);
        for d in self.store.tips()?.keys() {
            for c in self.store.changes_after(d, 0, usize::MAX)? {
                if let Some(vc) = verify_stored(&self.view, &c.claim) {
                    if let Ok(oc) = self.device.open(&vc) {
                        r.insert(oc);
                    }
                }
            }
        }
        self.replica = r;
        Ok(())
    }

    /// A new member view: keep it, open any new secrets, recompute the state.
    fn set_view(&mut self, dir: &Path, view: MemberView, events: &Events) -> Result<()> {
        if self.frozen {
            return Err(DeviceError::Frozen);
        }
        let changed = view.accepted != self.view.accepted;
        self.view = view.clone();
        let _ = self.device.absorb(&view);
        vault::save_keyring(
            dir,
            self.device.space(),
            self.device.keys(),
            self.device.keyring(),
        )?;
        if changed {
            let before = self.replica.store().clone();
            self.replica.set_view(view.clone());
            // Changes made invisible or visible by the new view (a revoke's last_ok, say).
            emit_diff(&before, self.replica.store(), events);
            events.emit(Event::Members {
                epoch: view.epoch,
                active: view.active_devices().count(),
            });
        }
        self.view_warnings(events, 0);
        Ok(())
    }

    /// Warnings that follow from the member line itself: a revoke still waiting for its rekey,
    /// and a recovery kit dropped because the device that registered it was revoked.
    pub(crate) fn view_warnings(&mut self, events: &Events, now: u64) {
        if self.view.rekey_pending() {
            self.warn(
                events,
                "rekey-pending",
                Warning {
                    kind: "rekey-pending".into(),
                    relay: None,
                    detail: "the member list ends on a revoke whose rekey has not arrived: \
                             writes wait until a sync brings it"
                        .into(),
                    at_ms: now,
                },
            );
        } else {
            self.clear_warning("rekey-pending");
        }
        let had_kit = self
            .view
            .entries
            .iter()
            .any(|e| e.accepted && matches!(e.body.action, Action::Recovery { .. }));
        if had_kit && self.view.recovery.is_none() {
            self.warn(
                events,
                "recovery-kit-dropped",
                Warning {
                    kind: "recovery-kit-dropped".into(),
                    relay: None,
                    detail: "the device that registered the recovery kit was revoked, so the kit \
                             gets no new keys: register the recovery kit again (make a new one \
                             if the revoked device may have been compromised)"
                        .into(),
                    at_ms: now,
                },
            );
        } else {
            self.clear_warning("recovery-kit-dropped");
        }
    }
}

fn emit_diff(before: &RecordStore, after: &RecordStore, events: &Events) {
    let cols: BTreeSet<&String> = before.cols.keys().chain(after.cols.keys()).collect();
    for col in cols {
        let ids: BTreeSet<String> = before
            .cols
            .get(col)
            .into_iter()
            .chain(after.cols.get(col))
            .flat_map(|m| m.keys().cloned())
            .collect();
        for id in ids {
            let (b, a) = (before.get(col, &id), after.get(col, &id));
            if a != b {
                events.emit(Event::Record {
                    col: col.clone(),
                    id,
                    fields: a,
                });
            }
        }
    }
}

impl DeviceNode {
    // ---- creating and opening ----------------------------------------------------------------

    /// Create a new space with this device as its first member: genesis is published to the
    /// relays, the keys are enrolled with the gate and stored wrapped.
    pub async fn create(
        dir: &Path,
        cfg: NodeConfig,
        clock: Arc<dyn Clock>,
        cold: Option<Arc<dyn ColdStore>>,
    ) -> Result<DeviceNode> {
        if cfg.relays.is_empty() {
            return invalid("at least one relay is needed");
        }
        let now = clock.now_ms();
        let user = UserKeys::generate();
        let (device, genesis) =
            Device::create_space(vault::device_keys(&user), &cfg.region, CODE_VERSION, now)?;
        let space = device.space().clone();
        RelayClient::new(&cfg.relays[0])
            .publish_genesis(&genesis)
            .await?;
        for url in cfg.relays.iter().skip(1) {
            let _ = RelayClient::new(url).publish_genesis(&genesis).await;
        }
        let gate = GateClient::new(&cfg.gate);
        vault::create(dir, &space, &user, true, &gate, cfg.enroll_token.as_deref()).await?;
        cfg.save(dir)?;
        let mut store = SqliteStore::open(&dir.join(DB_FILE), space.as_str())?;
        store.put_genesis(&genesis)?;
        let view = resolve(&genesis, &[])?;
        Self::assemble(dir, cfg, clock, cold, &user, device, store, view)
    }

    /// Unlock an existing device after a restart: the gate must release its factor (else
    /// `Err(Frozen)`).
    pub async fn open(
        dir: &Path,
        clock: Arc<dyn Clock>,
        cold: Option<Arc<dyn ColdStore>>,
    ) -> Result<DeviceNode> {
        let cfg = NodeConfig::load(dir)?;
        let gate = GateClient::new(&cfg.gate);
        let (ident, user) = vault::unlock(dir, &gate, clock.now_ms()).await?;
        if !ident.member {
            return invalid("this device is still waiting for approval: finish joining first");
        }
        let space = SpaceId(ident.space.clone());
        let keys = vault::device_keys(&user);
        let keyring = vault::load_keyring(dir, &space, &keys)?;
        let store = SqliteStore::open(&dir.join(DB_FILE), space.as_str())?;
        let genesis = store
            .genesis()?
            .ok_or_else(|| DeviceError::NotFound("no genesis in the local store".into()))?;
        let view = resolve(&genesis, &store.member_entries()?)?;
        let meta: Meta = get_sealed(&store, &vault::storage_key(&user, &space), &space, "meta")?
            .unwrap_or_default();
        let tip = store.tips()?.get(&keys.id()).copied();
        let mut device = Device::from_parts(keys, space, keyring, meta.clock_last, tip);
        let _ = device.absorb(&view);
        Self::assemble(dir, cfg, clock, cold, &user, device, store, view)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble(
        dir: &Path,
        cfg: NodeConfig,
        clock: Arc<dyn Clock>,
        cold: Option<Arc<dyn ColdStore>>,
        user: &UserKeys,
        device: Device,
        store: SqliteStore,
        view: MemberView,
    ) -> Result<DeviceNode> {
        let space = device.space().clone();
        let me = device.id().clone();
        let storage_key = vault::storage_key(user, &space);
        let meta: Meta = get_sealed(&store, &storage_key, &space, "meta")?.unwrap_or_default();
        vault::save_keyring(dir, &space, device.keys(), device.keyring())?;
        let mut st = State {
            replica: Replica::new(view.clone(), SCHEMA),
            device,
            store,
            view,
            meta,
            storage_key,
            warnings: BTreeMap::new(),
            frozen: false,
        };
        st.rebuild_replica(&space)?;
        if !st.meta.member_forks.is_empty() {
            st.warnings.insert(
                "member-fork".into(),
                Warning {
                    kind: "member-fork".into(),
                    relay: None,
                    detail: "a relay showed a different member list".into(),
                    at_ms: 0,
                },
            );
        }
        // Event numbers keep rising across restarts, so an app's `after` cursor stays valid.
        let events = Events::starting_at(
            st.meta
                .events_last
                .max(clock.now_ms().saturating_mul(1_000)),
        );
        st.view_warnings(&events, clock.now_ms());
        let relays = cfg.relays.iter().map(|u| RelaySlot::new(u)).collect();
        let escrow = cfg.escrow.as_deref().map(GateClient::new);
        Ok(DeviceNode {
            s: Arc::new(Shared {
                dir: dir.to_path_buf(),
                cfg: Mutex::new(cfg),
                clock,
                cold,
                space,
                me,
                st: Mutex::new(st),
                relays: Mutex::new(relays),
                events,
                wake: tokio::sync::Notify::new(),
                stop: tokio::sync::watch::channel(false).0,
                escrow,
                frozen: AtomicBool::new(false),
                gate_checked_ms: AtomicU64::new(0),
            }),
        })
    }

    /// Has the gate refused this device while it ran? (Then nothing works until it is unfrozen
    /// and opened again.)
    pub fn is_frozen(&self) -> bool {
        self.s.frozen.load(Ordering::SeqCst)
    }

    /// Ask the gate whether this running device may stay unlocked. On a freeze the device locks
    /// itself: its keys and record state leave memory, the sync loop stops, and every call
    /// answers `Err(Frozen)`. A gate that cannot be reached does not lock (offline use goes on).
    pub async fn recheck_gate(&self) -> Result<()> {
        if self.is_frozen() {
            return Err(DeviceError::Frozen);
        }
        let gate = GateClient::new(&self.config().gate);
        let now = self.now();
        self.s.gate_checked_ms.store(now, Ordering::SeqCst);
        match vault::recheck(&self.s.dir, &gate, now).await {
            Err(DeviceError::Frozen) => {
                self.lock_out();
                Err(DeviceError::Frozen)
            }
            Err(e) => {
                let mut st = self.s.st.lock().unwrap();
                st.warn(
                    &self.s.events,
                    "gate-unreachable",
                    Warning {
                        kind: "gate-unreachable".into(),
                        relay: None,
                        detail: format!("the gate could not be asked: {e}"),
                        at_ms: now,
                    },
                );
                Ok(())
            }
            Ok(()) => {
                self.s.st.lock().unwrap().clear_warning("gate-unreachable");
                Ok(())
            }
        }
    }

    /// Frozen while running: drop the keys and the plaintext state from memory, stop syncing.
    fn lock_out(&self) {
        self.s.frozen.store(true, Ordering::SeqCst);
        {
            let mut st = self.s.st.lock().unwrap();
            st.frozen = true;
            st.replica = Replica::new(st.view.clone(), SCHEMA);
            st.device = Device::from_parts(
                DeviceKeys::generate(),
                self.s.space.clone(),
                Keyring::new(),
                Hlc::ZERO,
                None,
            );
            haystash_core::crypto::wipe(&mut st.storage_key);
            st.warn(
                &self.s.events,
                "frozen",
                Warning {
                    kind: "frozen".into(),
                    relay: None,
                    detail: "the platform's gate froze this device: it is locked".into(),
                    at_ms: self.now(),
                },
            );
        }
        self.shutdown();
    }

    fn check_not_frozen(&self) -> Result<()> {
        if self.is_frozen() {
            Err(DeviceError::Frozen)
        } else {
            Ok(())
        }
    }

    pub fn space(&self) -> &SpaceId {
        &self.s.space
    }
    pub fn device_id(&self) -> &DeviceId {
        &self.s.me
    }
    pub fn dir(&self) -> &Path {
        &self.s.dir
    }
    pub fn config(&self) -> NodeConfig {
        self.s.cfg.lock().unwrap().clone()
    }
    pub(crate) fn now(&self) -> u64 {
        self.s.clock.now_ms()
    }
    pub fn events(&self) -> &Events {
        &self.s.events
    }
    /// The device's signing key, for the cold tier's signed requests (crate only).
    pub(crate) fn member_key(&self) -> haystash_core::crypto::SigningKey {
        self.s.st.lock().unwrap().device.keys().sign.clone()
    }

    /// Replace the relay list (and save it).
    pub fn set_relays(&self, urls: Vec<String>) -> Result<()> {
        let mut cfg = self.s.cfg.lock().unwrap();
        cfg.relays = urls.clone();
        cfg.save(&self.s.dir)?;
        *self.s.relays.lock().unwrap() = urls.iter().map(|u| RelaySlot::new(u)).collect();
        drop(cfg);
        // Warnings about relays no longer used go.
        let mut st = self.s.st.lock().unwrap();
        st.warnings
            .retain(|_, w| w.relay.as_ref().is_none_or(|r| urls.contains(r)));
        Ok(())
    }

    pub(crate) fn save_meta(&self, st: &mut State) -> Result<()> {
        st.meta.clock_last = st.device.clock_last();
        st.meta.events_last = st.meta.events_last.max(self.s.events.last());
        let meta = st.meta.clone();
        put_sealed(st, &self.s.space, "meta", &meta)
    }

    // ---- records -----------------------------------------------------------------------------

    /// Write one change made of record ops (one local transaction).
    pub fn write_ops(&self, ops: Vec<RecordOp>) -> Result<ChangeId> {
        self.write_payload(Payload::new(ops.iter().map(RecordOp::to_value).collect()))
    }

    pub(crate) fn write_payload(&self, payload: Payload) -> Result<ChangeId> {
        let id = {
            let mut st = self.s.st.lock().unwrap();
            self.write_locked(&mut st, &payload)?
        };
        self.s.wake.notify_one();
        Ok(id)
    }

    pub(crate) fn write_locked(&self, st: &mut State, payload: &Payload) -> Result<ChangeId> {
        if st.frozen {
            return Err(DeviceError::Frozen);
        }
        if !st.view.device(&self.s.me).is_some_and(|d| d.is_active()) {
            return invalid("this device is no longer an active member");
        }
        let now = self.now();
        let vc = match st.device.write(&st.view, payload, now) {
            Ok(vc) => vc,
            Err(e) => {
                let e = DeviceError::from(e);
                if is_rekey_pending(&e) {
                    // The line ends on a revoke without its rekey: a sync should bring it.
                    st.view_warnings(&self.s.events, now);
                    self.s.wake.notify_one();
                }
                return Err(e);
            }
        };
        st.store.put_change(&StoredChange::from(&vc))?;
        let oc = st.device.open(&vc)?;
        st.insert(oc, &self.s.events);
        self.save_meta(st)?;
        Ok(vc.id)
    }

    /// Replace a record with these fields (fields not given are gone).
    pub fn put(&self, col: &str, id: &str, fields: Map<String, Value>) -> Result<ChangeId> {
        self.write_ops(vec![
            RecordOp::delete(col, id),
            RecordOp::set(col, id, fields),
        ])
    }

    /// Set some fields of a record; the others stay.
    pub fn patch(&self, col: &str, id: &str, fields: Map<String, Value>) -> Result<ChangeId> {
        self.write_ops(vec![RecordOp::set(col, id, fields)])
    }

    pub fn delete(&self, col: &str, id: &str) -> Result<ChangeId> {
        self.write_ops(vec![RecordOp::delete(col, id)])
    }

    pub fn get(&self, col: &str, id: &str) -> Option<Map<String, Value>> {
        self.s.st.lock().unwrap().replica.store().get(col, id)
    }

    /// Visible records of a collection, by id; with `filter = Some((field, value))` only those
    /// whose field equals the value.
    pub fn list(
        &self,
        col: &str,
        filter: Option<(&str, &Value)>,
    ) -> Vec<(String, Map<String, Value>)> {
        let st = self.s.st.lock().unwrap();
        st.replica
            .store()
            .list(col)
            .into_iter()
            .filter(|(_, m)| filter.is_none_or(|(f, v)| m.get(f) == Some(v)))
            .collect()
    }

    pub fn collections(&self) -> Vec<String> {
        self.s
            .st
            .lock()
            .unwrap()
            .replica
            .store()
            .cols
            .keys()
            .cloned()
            .collect()
    }

    /// The whole record state (field versions included).
    pub fn record_store(&self) -> RecordStore {
        self.s.st.lock().unwrap().replica.store().clone()
    }

    /// Equal on devices that hold the same changes.
    pub fn state_hash(&self) -> Hash32 {
        self.s.st.lock().unwrap().replica.state_hash()
    }

    /// Every visible record, as `{collection: {id: fields}}`.
    pub fn export(&self) -> Value {
        export_store(&self.record_store(), self.space(), self.now())
    }

    /// In-process change subscription: `(event number, event)`.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<(u64, Event)> {
        self.s.events.subscribe()
    }

    /// Try to open a change claim (verifies it against this device's member view first).
    pub fn try_open(&self, claim: &Claim) -> Result<OpenedChange> {
        let st = self.s.st.lock().unwrap();
        let vc = verify_stored(&st.view, claim)
            .ok_or_else(|| DeviceError::Invalid("change does not verify".into()))?;
        Ok(st.device.open(&vc)?)
    }

    /// This device's own change claims held locally (tests, evidence).
    pub fn own_changes(&self) -> Result<Vec<Claim>> {
        let st = self.s.st.lock().unwrap();
        Ok(st
            .store
            .changes_after(&self.s.me, 0, usize::MAX)?
            .into_iter()
            .map(|c| c.claim)
            .collect())
    }

    // ---- status ------------------------------------------------------------------------------

    pub fn members(&self) -> Members {
        let st = self.s.st.lock().unwrap();
        members_of(&st.view, &self.s.me)
    }

    pub fn warnings(&self) -> Vec<Warning> {
        self.s
            .st
            .lock()
            .unwrap()
            .warnings
            .values()
            .cloned()
            .collect()
    }

    pub fn status(&self) -> Status {
        let relays = self
            .s
            .relays
            .lock()
            .unwrap()
            .iter()
            .map(|r| RelayStatus {
                url: r.url.clone(),
                up: r.up,
                last_ok_ms: r.last_ok_ms,
                last_error: r.last_error.clone(),
            })
            .collect();
        let st = self.s.st.lock().unwrap();
        let changes_held = st
            .store
            .tips()
            .map(|t| t.values().map(|x| x.seq as usize).sum())
            .unwrap_or(0);
        Status {
            space: self.s.space.to_string(),
            device: self.s.me.to_string(),
            active: st.view.device(&self.s.me).is_some_and(|d| d.is_active()),
            epoch: st.view.epoch,
            members: members_of(&st.view, &self.s.me),
            warnings: st.warnings.values().cloned().collect(),
            relays,
            changes_held,
            records: st.replica.store().cols.values().map(|c| c.len()).sum(),
            inbox_waiting: st
                .store
                .deliveries_after(0, usize::MAX)
                .map(|d| d.len())
                .unwrap_or(0),
            archived_seq: st.meta.archived_seq,
            segments: st.meta.segments.len(),
            state_hash: st.replica.state_hash().to_b64(),
        }
    }

    // ---- relays and sessions -----------------------------------------------------------------

    pub(crate) fn relay_count(&self) -> usize {
        self.s.relays.lock().unwrap().len()
    }

    /// Relay `i`'s URL (empty if the list changed under us and it is gone).
    pub(crate) fn relay_url(&self, i: usize) -> String {
        self.s
            .relays
            .lock()
            .unwrap()
            .get(i)
            .map(|r| r.url.clone())
            .unwrap_or_default()
    }

    fn relay_client(&self, i: usize) -> Result<RelayClient> {
        self.s
            .relays
            .lock()
            .unwrap()
            .get(i)
            .map(|r| r.client.clone())
            .ok_or(DeviceError::Offline)
    }

    /// A logged-in session with relay `i` (cached until shortly before it expires).
    pub(crate) async fn session(&self, i: usize) -> Result<SpaceSession> {
        self.check_not_frozen()?;
        let now = self.now();
        let client = {
            let r = self.s.relays.lock().unwrap();
            let slot = r.get(i).ok_or(DeviceError::Offline)?;
            if let Some(s) = &slot.session {
                if s.expires_ms > now + 60_000 {
                    return Ok(s.clone());
                }
            }
            slot.client.clone()
        };
        let s = client.login(&self.s.space, &Signer(&self.s), now).await?;
        if let Some(slot) = self.s.relays.lock().unwrap().get_mut(i) {
            slot.session = Some(s.clone());
        }
        Ok(s)
    }

    fn drop_session(&self, i: usize) {
        if let Some(slot) = self.s.relays.lock().unwrap().get_mut(i) {
            slot.session = None;
        }
    }

    async fn relay_key_id(&self, i: usize) -> Option<String> {
        let client = {
            let r = self.s.relays.lock().unwrap();
            let slot = r.get(i)?;
            if let Some(k) = &slot.key_id {
                return Some(k.clone());
            }
            slot.client.clone()
        };
        let id = client.info().await.ok()?.id;
        if let Some(slot) = self.s.relays.lock().unwrap().get_mut(i) {
            slot.key_id = Some(id.clone());
        }
        Some(id)
    }

    fn mark_relay(&self, i: usize, result: std::result::Result<(), String>) {
        let now = self.now();
        let url = {
            let mut r = self.s.relays.lock().unwrap();
            let Some(slot) = r.get_mut(i) else { return };
            match &result {
                Ok(()) => {
                    slot.up = true;
                    slot.last_ok_ms = now;
                    slot.last_error = None;
                }
                Err(e) => {
                    slot.up = false;
                    slot.last_error = Some(e.clone());
                    slot.session = None;
                }
            }
            slot.url.clone()
        };
        let mut st = self.s.st.lock().unwrap();
        let key = format!("relay-down/{url}");
        match result {
            Ok(()) => st.clear_warning(&key),
            Err(e) => st.warn(
                &self.s.events,
                &key,
                Warning {
                    kind: "relay-down".into(),
                    relay: Some(url),
                    detail: e,
                    at_ms: now,
                },
            ),
        }
    }

    // ---- sync --------------------------------------------------------------------------------

    /// One sync with every relay (pull, push, inbox), then segment upkeep. Works if at least
    /// one relay answered; `Err(Offline)` (or the first refusal) otherwise. Local writes never
    /// wait for this: offline, they stay in the local chain and go out on the next success.
    pub async fn sync(&self) -> Result<SyncReport> {
        self.check_not_frozen()?;
        let mut report = SyncReport::default();
        let mut first_err = None;
        for i in 0..self.relay_count() {
            match self.sync_relay(i, &mut report).await {
                Ok(()) => {
                    report.relays_ok += 1;
                    self.mark_relay(i, Ok(()));
                }
                Err(e) => {
                    report.relays_failed += 1;
                    self.mark_relay(i, Err(e.to_string()));
                    first_err.get_or_insert(e);
                }
            }
        }
        if report.relays_ok == 0 {
            return Err(match first_err {
                Some(DeviceError::Relay(ClientError::Transport(_))) | None => DeviceError::Offline,
                Some(e) => e,
            });
        }
        let _ = self.maintain().await;
        self.check_announcements().await;
        Ok(report)
    }

    /// A recovery announced at the escrow, or a kit opened through the platform's gate, is
    /// shown to members as a warning (`recovery-announced`, `recovery-used`).
    async fn check_announcements(&self) {
        if let Some(e) = &self.s.escrow {
            if let Ok(list) = e.announcements(self.s.space.as_str()).await {
                let mut st = self.s.st.lock().unwrap();
                for a in list {
                    st.warn(
                        &self.s.events,
                        &format!("recovery-announced/{}", a.device),
                        Warning {
                            kind: "recovery-announced".into(),
                            relay: None,
                            detail: format!(
                                "a recovery with the kit was announced; the escrow releases at \
                                 {} ms",
                                a.release_at_ms
                            ),
                            at_ms: a.at_ms,
                        },
                    );
                }
            }
        }
        let gate = GateClient::new(&self.config().gate);
        if let Ok(list) = gate.announcements(self.s.space.as_str()).await {
            let mut st = self.s.st.lock().unwrap();
            for a in list {
                st.warn(
                    &self.s.events,
                    &format!("recovery-used/{}", a.device),
                    Warning {
                        kind: "recovery-used".into(),
                        relay: None,
                        detail: "the recovery kit was opened through the platform's gate".into(),
                        at_ms: a.at_ms,
                    },
                );
            }
        }
    }

    /// Sync rounds with relay `i` until it has nothing more.
    pub(crate) async fn sync_relay(&self, i: usize, report: &mut SyncReport) -> Result<()> {
        let key_id = self.relay_key_id(i).await;
        let url = self.relay_url(i);
        let mut relogged = false;
        for _ in 0..MAX_ROUNDS {
            let s = self.session(i).await?;
            let (heads, cursor) = {
                let st = self.s.st.lock().unwrap();
                let cursor = st.meta.inbox_cursors.get(&url).copied().unwrap_or(0);
                (sync::heads(&st.store, cursor)?, cursor)
            };
            let hello = match s.hello(&heads).await {
                Ok(h) => h,
                Err(e) if e.code() == Some(haystash_relay::codes::UNAUTHENTICATED) && !relogged => {
                    self.drop_session(i);
                    relogged = true;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let now = self.now();
            if hello.batch.changes.len() > MAX_BATCH_CHANGES
                || hello.batch.deliveries.len() > MAX_BATCH_DELIVERIES
                || hello.batch.member_entries.len() > MAX_BATCH_ENTRIES
            {
                return invalid("the relay sent an oversized batch: not taken");
            }
            let (out, acks, progress) = {
                let mut st = self.s.st.lock().unwrap();
                let st = &mut *st;
                if st.frozen {
                    return Err(DeviceError::Frozen);
                }
                self.check_relay_heads(st, &url, key_id.as_deref(), &hello.have, &heads, now);
                let applied = sync::apply(
                    &mut st.store,
                    &hello.batch,
                    Ingress::Replicated,
                    cursor,
                    now,
                )?;
                report.new_changes += applied.new_changes.len();
                report.new_deliveries += applied.new_deliveries.len();
                let progress = !applied.new_changes.is_empty()
                    || !applied.new_deliveries.is_empty()
                    || !applied.new_entries.is_empty()
                    || applied.inbox_cursor > cursor;
                st.meta
                    .inbox_cursors
                    .insert(url.clone(), applied.inbox_cursor);
                self.take_applied(st, applied, &url)?;
                let acks = self.process_inbox(st)?;
                let mut out = sync::plan(&st.store, &hello.have, Limits::default())?;
                out.deliveries.clear();
                out.genesis = None;
                self.save_meta(st)?;
                (out, acks, progress)
            };
            if !out.is_empty() {
                let my_tip = out
                    .changes
                    .iter()
                    .filter(|c| c.signer == self.s.me.as_str())
                    .count();
                let p = s.push(&out).await?;
                report.pushed += out.changes.len();
                let refused_changes: Vec<String> = p
                    .refused()
                    .filter(|r| r.what == "change")
                    .map(|r| {
                        r.refusal
                            .as_ref()
                            .map(|x| x.to_string())
                            .unwrap_or_default()
                    })
                    .collect();
                let mut st = self.s.st.lock().unwrap();
                if refused_changes.is_empty() && my_tip > 0 {
                    if let Some(k) = &key_id {
                        let seq = st.device.tip().map_or(0, |t| t.seq);
                        let e = st.meta.acked.entry(k.clone()).or_default();
                        *e = (*e).max(seq);
                    }
                } else if !refused_changes.is_empty() {
                    let w = Warning {
                        kind: "push-refused".into(),
                        relay: Some(url.clone()),
                        detail: refused_changes.join("; "),
                        at_ms: now,
                    };
                    st.warn(&self.s.events, &format!("push-refused/{url}"), w);
                }
                let st = &mut *st;
                self.save_meta(st)?;
            }
            if !acks.is_empty() {
                let claim = {
                    let st = self.s.st.lock().unwrap();
                    st.device.ack(acks.clone(), now)
                };
                s.ack(&claim).await?;
                let mut st = self.s.st.lock().unwrap();
                for d in &acks {
                    st.store.remove_delivery(d)?;
                }
            }
            // A relay that keeps saying "more" but sends nothing new is not followed for ever.
            if !hello.more || !progress {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Rollback (the relay shows less of this device's chain than it showed or took before)
    /// and "behind" (it lacks entries or changes this device already held).
    fn check_relay_heads(
        &self,
        st: &mut State,
        url: &str,
        key_id: Option<&str>,
        have: &sync::Heads,
        mine: &sync::Heads,
        now: u64,
    ) {
        let shown = have.devices.get(&self.s.me).copied().unwrap_or(0);
        if let Some(k) = key_id {
            let acked = st.meta.acked.get(k).copied().unwrap_or(0);
            let key = format!("relay-rollback/{url}");
            if shown < acked {
                st.warn(
                    &self.s.events,
                    &key,
                    Warning {
                        kind: "relay-rollback".into(),
                        relay: Some(url.into()),
                        detail: format!(
                            "relay shows this device's chain at {shown} after it held {acked}: \
                             it serves an older state (rollback or withholding)"
                        ),
                        at_ms: now,
                    },
                );
            }
            let e = st.meta.acked.entry(k.to_string()).or_default();
            *e = (*e).max(shown);
        }
        let (devs, entries) = sync::behind(have, mine);
        let key = format!("relay-behind/{url}");
        if devs.is_empty() && entries.is_empty() {
            st.clear_warning(&key);
        } else {
            let missing: u64 = devs.values().map(|(r, p)| r - p).sum();
            st.warn(
                &self.s.events,
                &key,
                Warning {
                    kind: "relay-behind".into(),
                    relay: Some(url.into()),
                    detail: format!(
                        "relay is behind: it lacks {missing} changes of {} devices and {} member \
                         entries this device holds (lagging copy, or withholding)",
                        devs.len(),
                        entries.len()
                    ),
                    at_ms: now,
                },
            );
        }
    }

    /// Take what `sync::apply` stored: the member view, new changes, forks.
    pub(crate) fn take_applied(
        &self,
        st: &mut State,
        applied: sync::Applied,
        from: &str,
    ) -> Result<()> {
        let now = self.now();
        if !applied.new_entries.is_empty() || applied.view.accepted != st.view.accepted {
            st.set_view(&self.s.dir, applied.view, &self.s.events)?;
        }
        for vc in &applied.new_changes {
            let _ = st.device.observe(vc.body.hlc, now);
            match st.device.open(vc) {
                Ok(oc) => st.insert(oc, &self.s.events),
                Err(e) => st.warn(
                    &self.s.events,
                    &format!("unreadable/{}", vc.body.device),
                    Warning {
                        kind: "unreadable".into(),
                        relay: Some(from.into()),
                        detail: format!("a change of {} could not be opened: {e}", vc.body.device),
                        at_ms: now,
                    },
                ),
            }
        }
        for (d, seq) in &applied.forks {
            st.warn(
                &self.s.events,
                &format!("chain-fork/{d}/{seq}"),
                Warning {
                    kind: "chain-fork".into(),
                    relay: Some(from.into()),
                    detail: format!("device {d} signed two changes at seq {seq}"),
                    at_ms: now,
                },
            );
        }
        for f in &applied.member_forks {
            // Keep as evidence only what a member signed, and only so much: a relay must not be
            // able to fill the disk with made-up entries.
            if f.signed_by_member
                && st.meta.member_forks.len() < MAX_FORKS_KEPT
                && !st.meta.member_forks.contains(&f.claim)
            {
                st.meta.member_forks.push(f.claim.clone());
            }
            st.warn(
                &self.s.events,
                &format!("member-fork/{from}"),
                Warning {
                    kind: "member-fork".into(),
                    relay: Some(from.into()),
                    detail: "this relay showed a different member list".into(),
                    at_ms: now,
                },
            );
        }
        Ok(())
    }

    /// Open waiting deliveries and turn each into a change carrying its delivery id (the first
    /// such change in the total order wins, on every device). Returns the deliveries that are
    /// now changes (to acknowledge after the push).
    fn process_inbox(&self, st: &mut State) -> Result<Vec<DeliveryRef>> {
        let now = self.now();
        let mut done = vec![];
        if st.view.rekey_pending() {
            // No change can be written until the rekey arrives; the deliveries wait.
            return Ok(done);
        }
        let waiting = st.store.deliveries_after(0, usize::MAX)?;
        if waiting.is_empty() {
            return Ok(done);
        }
        let taken: BTreeSet<String> = st.replica.to_base().deliveries.into_keys().collect();
        for (_, claim) in waiting {
            let d = match st.device.open_delivery(&st.view, &claim, now) {
                Ok(d) => d,
                Err(e) => {
                    st.warn(
                        &self.s.events,
                        &format!("delivery/{}", claim.signer),
                        Warning {
                            kind: "delivery".into(),
                            relay: None,
                            detail: format!("a delivery could not be opened: {e}"),
                            at_ms: now,
                        },
                    );
                    continue;
                }
            };
            let key = d.reference.key();
            if !taken.contains(&key) {
                let payload_value = std::str::from_utf8(&d.payload)
                    .ok()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    .unwrap_or_else(|| Value::String(b64(&d.payload)));
                let mut fields = Map::new();
                fields.insert("kind".into(), Value::String(d.kind.clone()));
                fields.insert(
                    "sender".into(),
                    Value::String(d.reference.sender.to_string()),
                );
                fields.insert("sent_ms".into(), Value::from(d.sent_ms));
                fields.insert("payload".into(), payload_value);
                let mut p = Payload::new(vec![RecordOp::set(INBOX, &key, fields).to_value()]);
                p.from_delivery = Some(d.reference.clone());
                self.write_locked(st, &p)?;
            }
            done.push(d.reference);
        }
        Ok(done)
    }

    /// Run the sync loop in the background: sync, segment upkeep, then long-poll the first
    /// relay that is up for live changes and deliveries (woken early by local writes). Offline,
    /// it retries every few seconds. Stop with [`DeviceNode::shutdown`].
    pub fn spawn_sync(&self) -> tokio::task::JoinHandle<()> {
        let node = self.clone();
        let mut stop = self.s.stop.subscribe();
        tokio::spawn(async move {
            loop {
                if *stop.borrow() {
                    break;
                }
                // A freeze reaches a running device within GATE_RECHECK_MS (by its clock).
                let checked = node.s.gate_checked_ms.load(Ordering::SeqCst);
                if (checked == 0 || node.now().saturating_sub(checked) >= GATE_RECHECK_MS)
                    && matches!(node.recheck_gate().await, Err(DeviceError::Frozen))
                {
                    break;
                }
                let ok = node.sync().await.is_ok();
                let poll = node.config().long_poll_ms;
                let wait = async {
                    if ok {
                        node.long_poll(poll).await
                    } else {
                        tokio::time::sleep(Duration::from_millis(poll.min(2_000))).await;
                    }
                };
                tokio::select! {
                    _ = wait => {}
                    _ = node.s.wake.notified() => {}
                    _ = stop.changed() => break,
                }
            }
        })
    }

    /// Stop the background loop (the node stays usable).
    pub fn shutdown(&self) {
        self.s.stop.send_replace(true);
        self.s.wake.notify_waiters();
    }

    async fn long_poll(&self, timeout_ms: u64) {
        let Some(i) = (0..self.relay_count())
            .find(|i| self.s.relays.lock().unwrap().get(*i).is_some_and(|r| r.up))
        else {
            return;
        };
        let Ok(s) = self.session(i).await else { return };
        let url = self.relay_url(i);
        let (after, inbox) = {
            let Some(after) = self.s.relays.lock().unwrap().get(i).map(|r| r.log_cursor) else {
                return;
            };
            let st = self.s.st.lock().unwrap();
            (after, st.meta.inbox_cursors.get(&url).copied().unwrap_or(0))
        };
        if let Ok(out) = s.wait(after, Some(inbox), timeout_ms).await {
            if let Some(slot) = self.s.relays.lock().unwrap().get_mut(i) {
                slot.log_cursor = out.cursor;
            }
        }
    }

    // ---- members -----------------------------------------------------------------------------

    /// Create member entries on the current view, push them to the member relay, store them
    /// once accepted. On "not the head": pull, create again on the new view, retry.
    pub(crate) async fn commit_member<F>(&self, make: F) -> Result<Vec<Claim>>
    where
        F: Fn(&mut State, u64) -> Result<Vec<Claim>>,
    {
        let mut last = None;
        for _ in 0..6 {
            let now = self.now();
            let entries = {
                let mut st = self.s.st.lock().unwrap();
                make(&mut st, now)?
            };
            let s = self.session(0).await?;
            match s.push_members(&entries).await {
                Ok(_) => {
                    let mut st = self.s.st.lock().unwrap();
                    let st = &mut *st;
                    let url = self.relay_url(0);
                    let cursor = st.meta.inbox_cursors.get(&url).copied().unwrap_or(0);
                    let applied = sync::apply(
                        &mut st.store,
                        &Batch {
                            member_entries: entries.clone(),
                            ..Default::default()
                        },
                        Ingress::Replicated,
                        cursor,
                        now,
                    )?;
                    self.take_applied(st, applied, &url)?;
                    self.save_meta(st)?;
                    return Ok(entries);
                }
                Err(e) if e.code() == Some(haystash_relay::codes::NOT_HEAD) => {
                    last = Some(e);
                    let mut r = SyncReport::default();
                    self.sync_relay(0, &mut r).await?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(last.map(Into::into).unwrap_or(DeviceError::Offline))
    }

    /// Approve a joining device after the user compared codes: `typed_code` is the code the new
    /// device shows, typed on this device. A code that does not match its keys is refused.
    pub async fn approve(&self, req: &JoinRequest, typed_code: &str) -> Result<DeviceId> {
        if req.space != self.s.space.as_str() {
            return invalid("the request is for another space");
        }
        let (sign, boxk) = (unb64(&req.sign_pub)?, unb64(&req.box_pub)?);
        let (first, _secret) =
            split_approval_code(typed_code).map_err(|_| DeviceError::WrongCode)?;
        if !approval_code_matches(&sign, &boxk, &first) {
            return Err(DeviceError::WrongCode);
        }
        // The code's secret half (never seen by the relay or the platform) is bound into the
        // sealing of every secret: the new device accepts only an add made with its code.
        self.commit_member(|st, now| {
            Ok(vec![st.device.add_device_approved(
                &st.view, &sign, &boxk, typed_code, now,
            )?])
        })
        .await?;
        Ok(DeviceId::of_key(&sign))
    }

    /// Retire a device: its changes so far stay valid.
    pub async fn retire(&self, device: &DeviceId) -> Result<()> {
        self.commit_member(|st, now| Ok(vec![st.device.retire(&st.view, device, now)?]))
            .await?;
        Ok(())
    }

    /// Revoke a device (nothing after its last change held here counts) and rekey to the
    /// devices left: `[revoke, rekey]` in one push.
    pub async fn revoke(&self, device: &DeviceId) -> Result<()> {
        self.commit_member(|st, now| {
            let last_ok = st.store.tips()?.get(device).copied();
            Ok(st.device.revoke(&st.view, device, last_ok, now)?.to_vec())
        })
        .await?;
        let mut st = self.s.st.lock().unwrap();
        vault::save_keyring(
            &self.s.dir,
            &self.s.space,
            st.device.keys(),
            st.device.keyring(),
        )?;
        let st = &mut *st;
        self.save_meta(st)
    }

    /// List a sender (or update it): its signing key, the delivery kinds it may send, quotas.
    pub async fn add_sender(
        &self,
        sign_pub: &[u8],
        kinds: &[String],
        quota: Quota,
    ) -> Result<SenderId> {
        let k: Vec<&str> = kinds.iter().map(String::as_str).collect();
        self.commit_member(|st, now| {
            Ok(vec![st.device.add_sender(
                &st.view,
                sign_pub,
                &k,
                quota.clone(),
                now,
            )?])
        })
        .await?;
        Ok(SenderId::of_key(sign_pub))
    }

    pub async fn remove_sender(&self, sender: &SenderId) -> Result<()> {
        self.commit_member(|st, now| Ok(vec![st.device.remove_sender(&st.view, sender, now)?]))
            .await?;
        Ok(())
    }

    /// Re-read the member list from the member relay (a pull of member entries only).
    pub async fn refresh_members(&self) -> Result<()> {
        let mut r = SyncReport::default();
        self.sync_relay(0, &mut r).await
    }
}

pub(crate) fn members_of(view: &MemberView, me: &DeviceId) -> Members {
    Members {
        epoch: view.epoch,
        devices: view
            .devices
            .values()
            .map(|d| MemberInfo {
                id: d.id.to_string(),
                status: match d.status {
                    DeviceStatus::Active => "active",
                    DeviceStatus::Retired { .. } => "retired",
                    DeviceStatus::Revoked { .. } => "revoked",
                }
                .into(),
                this_device: d.id == *me,
            })
            .collect(),
        senders: view
            .senders
            .values()
            .map(|s| SenderInfo {
                id: s.id.to_string(),
                kinds: s.kinds.clone(),
                quota: s.quota.clone(),
                removed: s.removed_at.is_some(),
            })
            .collect(),
        recovery_kit: view.recovery.is_some(),
    }
}

/// `{space, exported_ms, collections: {col: {id: fields}}}`.
pub fn export_store(store: &RecordStore, space: &SpaceId, now: u64) -> Value {
    let mut cols = Map::new();
    for col in store.cols.keys() {
        let recs: Map<String, Value> = store
            .list(col)
            .into_iter()
            .map(|(id, f)| (id, Value::Object(f)))
            .collect();
        if !recs.is_empty() {
            cols.insert(col.clone(), Value::Object(recs));
        }
    }
    serde_json::json!({ "space": space.to_string(), "exported_ms": now, "collections": cols })
}

// ---- joining ------------------------------------------------------------------------------------

/// A device waiting to be approved by a member of `space`.
pub struct Joining {
    dir: PathBuf,
    cfg: NodeConfig,
    clock: Arc<dyn Clock>,
    keys: UserKeys,
    ident: Identity,
    secret: ApprovalSecret,
}

impl Joining {
    /// Make keys for this device, enrol them with the gate and store them wrapped (pending).
    pub async fn start(
        dir: &Path,
        cfg: NodeConfig,
        space: &SpaceId,
        clock: Arc<dyn Clock>,
    ) -> Result<Joining> {
        if cfg.relays.is_empty() {
            return invalid("at least one relay is needed");
        }
        let keys = UserKeys::generate();
        let gate = GateClient::new(&cfg.gate);
        let ident =
            vault::create(dir, space, &keys, false, &gate, cfg.enroll_token.as_deref()).await?;
        cfg.save(dir)?;
        let secret = ApprovalSecret::random();
        // Kept (sealed under this device's root) so a restart shows the same code and can
        // still check an add made with it.
        let code = vault::device_keys(&keys).approval_code(&secret);
        vault::save_approval_code(dir, &keys, space.as_str(), &code)?;
        Ok(Joining {
            dir: dir.into(),
            cfg,
            clock,
            keys,
            ident,
            secret,
        })
    }

    /// Pick up a pending join after a restart (unlocks through the gate).
    pub async fn resume(dir: &Path, clock: Arc<dyn Clock>) -> Result<Joining> {
        let cfg = NodeConfig::load(dir)?;
        let (ident, keys) = vault::unlock(dir, &GateClient::new(&cfg.gate), clock.now_ms()).await?;
        if ident.member {
            return invalid("this device has already joined");
        }
        let secret = match vault::load_approval_code(dir, &keys, &ident.space)? {
            Some((_, s)) => s,
            None => {
                let s = ApprovalSecret::random();
                let code = vault::device_keys(&keys).approval_code(&s);
                vault::save_approval_code(dir, &keys, &ident.space, &code)?;
                s
            }
        };
        Ok(Joining {
            dir: dir.into(),
            cfg,
            clock,
            keys,
            ident,
            secret,
        })
    }

    pub fn space(&self) -> SpaceId {
        SpaceId(self.ident.space.clone())
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.ident.device.clone())
    }

    /// The data directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// This device's signing key, for the cold tier's signed requests (crate only).
    pub(crate) fn member_key(&self) -> haystash_core::crypto::SigningKey {
        vault::device_keys(&self.keys).sign
    }

    /// Has a member added this device yet? (Reads the member list from a relay.)
    pub async fn is_approved(&self) -> Result<bool> {
        let space = self.space();
        let id = self.device_id();
        for url in &self.cfg.relays {
            if let Ok(v) = RelayClient::new(url).view(&space).await {
                return Ok(v.device(&id).is_some_and(|d| d.is_active()));
            }
        }
        Err(DeviceError::Offline)
    }

    /// The code this device shows; the approving member types it.
    pub fn approval_code(&self) -> String {
        vault::device_keys(&self.keys).approval_code(&self.secret)
    }

    pub fn request(&self) -> JoinRequest {
        JoinRequest {
            space: self.ident.space.clone(),
            sign_pub: b64(self.keys.signing.public()),
            box_pub: b64(self.keys.boxk.public()),
        }
    }

    /// Once approved: open the space secrets from the member list, sync the full history.
    /// `Err(NotApproved)` while no member has added this device.
    pub async fn finish(self, cold: Option<Arc<dyn ColdStore>>) -> Result<DeviceNode> {
        self.finish_with(cold, RestoreFrom::Sync).await
    }

    /// As [`Joining::finish`], choosing where the history comes from: an ordinary sync, the hot
    /// tier (snapshot, then changes since), or the cold tier alone (pieces; no change is taken
    /// from a relay, only the member line).
    pub async fn finish_with(
        self,
        cold: Option<Arc<dyn ColdStore>>,
        from: RestoreFrom,
    ) -> Result<DeviceNode> {
        let space = self.space();
        let mut view = None;
        for url in &self.cfg.relays {
            if let Ok(v) = RelayClient::new(url).view(&space).await {
                view = Some(v);
                break;
            }
        }
        let view = view.ok_or(DeviceError::Offline)?;
        let keys: DeviceKeys = vault::device_keys(&self.keys);
        if !view.device(&keys.id()).is_some_and(|d| d.is_active()) {
            return Err(DeviceError::NotApproved);
        }
        // Only an add made by someone who typed this device's code opens (security review): a
        // relay, or a revoked device that still holds the root key, cannot fake one.
        let device = Device::join_approved(keys, &view, &self.secret)?;
        let store = SqliteStore::open(&self.dir.join(DB_FILE), space.as_str())?;
        let mut ident = self.ident.clone();
        ident.member = true;
        // The local store starts empty: it takes genesis and the member line from the relay (a
        // brand-new device trusts the line its relays show it; the approval code is its check),
        // then the history.
        let empty = resolve(
            &RelayClient::new(&self.cfg.relays[0])
                .genesis(&space)
                .await?,
            &[],
        )?;
        let node = DeviceNode::assemble(
            &self.dir,
            self.cfg.clone(),
            self.clock.clone(),
            cold,
            &self.keys,
            device,
            store,
            empty,
        )?;
        node.load_members().await?;
        match from {
            RestoreFrom::Sync => {
                node.sync().await?;
            }
            RestoreFrom::Hot => {
                node.restore_from_hot().await?;
            }
            RestoreFrom::Cold => {
                node.restore_from_cold().await?;
            }
        }
        if !node.status().active {
            return invalid("the member list does not list this device as active");
        }
        vault::save_identity(&self.dir, &ident)?;
        vault::drop_approval_code(&self.dir);
        Ok(node)
    }
}

/// Where a joining (or wiped) device takes its history from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreFrom {
    Sync,
    Hot,
    Cold,
}

impl DeviceNode {
    /// Take genesis and the member line from a relay's public route (no changes).
    pub async fn load_members(&self) -> Result<()> {
        let mut last = DeviceError::Offline;
        for i in 0..self.relay_count() {
            let client = self.relay_client(i)?;
            match client.members(&self.s.space).await {
                Ok(m) => {
                    let now = self.now();
                    let mut st = self.s.st.lock().unwrap();
                    let st = &mut *st;
                    let applied = sync::apply(
                        &mut st.store,
                        &Batch {
                            genesis: Some(m.genesis),
                            member_entries: m.entries,
                            ..Default::default()
                        },
                        Ingress::Replicated,
                        0,
                        now,
                    )?;
                    let url = self.relay_url(i);
                    self.take_applied(st, applied, &url)?;
                    return self.save_meta(st);
                }
                Err(e) => last = e.into(),
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_request_round_trips() {
        let r = JoinRequest {
            space: "s".into(),
            sign_pub: "a".into(),
            box_pub: "b".into(),
        };
        assert_eq!(JoinRequest::from_text(&r.to_text()).unwrap(), r);
    }

    /// Security review: a line that ends on a revoke without its rekey (a relay withholding the
    /// rekey) holds writes with a warning, and a sync that brings the rekey lets them go on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_revoke_without_its_rekey_holds_writes_until_it_arrives() {
        let net = crate::test_util::TestNet::start().await;
        let d = net.space(3).await;
        let (a, b, c) = (&d[0], &d[1], &d[2]);
        let now = a.now();
        let entries = {
            let mut st = a.s.st.lock().unwrap();
            let st = &mut *st;
            let last_ok = st.store.tips().unwrap().get(c.device_id()).copied();
            st.device
                .revoke(&st.view, c.device_id(), last_ok, now)
                .unwrap()
        };
        // b is handed the revoke alone.
        {
            let mut st = b.s.st.lock().unwrap();
            let st = &mut *st;
            let batch = Batch {
                member_entries: vec![entries[0].clone()],
                ..Default::default()
            };
            let applied = sync::apply(&mut st.store, &batch, Ingress::Replicated, 0, now).unwrap();
            b.take_applied(st, applied, "test").unwrap();
        }
        let err = b.put("notes", "x", Map::new()).unwrap_err();
        assert!(is_rekey_pending(&err), "{err}");
        assert!(b.warnings().iter().any(|w| w.kind == "rekey-pending"));
        assert!(b
            .status()
            .warnings
            .iter()
            .any(|w| w.kind == "rekey-pending"));
        // Sealing a segment syncs first; the relay has no rekey either, so it still refuses.
        let err = b.close_segment().await.unwrap_err();
        assert!(is_rekey_pending(&err), "{err}");
        // The revoke and its rekey go to the relay together; b's next sync brings the rekey.
        let pushed = entries.to_vec();
        a.commit_member(move |_, _| Ok(pushed.clone()))
            .await
            .unwrap();
        b.sync().await.unwrap();
        assert!(!b.warnings().iter().any(|w| w.kind == "rekey-pending"));
        b.put("notes", "x", Map::new()).unwrap();
        assert_eq!(b.members().epoch, 1);
    }

    #[test]
    fn touched_reads_record_ops_only() {
        let ops = vec![
            RecordOp::set("c", "1", [("x".to_string(), Value::from(1))]).to_value(),
            RecordOp::delete("c", "2").to_value(),
            serde_json::json!({"op": "other"}),
        ];
        assert_eq!(
            touched(&ops),
            vec![("c".into(), "1".into()), ("c".into(), "2".into())]
        );
    }
}
