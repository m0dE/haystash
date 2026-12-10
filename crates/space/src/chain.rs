//! Genesis and the member chain (design 01 §3.1–§3.3). Public data: relays read all of it.
//!
//! [`resolve`] turns genesis plus any set of member entries, in any order, into one
//! [`MemberView`]. It is a pure function of the set, so every device and every relay that holds
//! the same entries reaches the same list of devices, senders, epochs and box keys.
//!
//! The rules:
//! 1. Entries are ordered by `(at_hlc, signer id, entry id)`. An entry's `prev` must be genesis or
//!    an entry accepted before it, `seq = prev.seq + 1`, and `at_hlc > prev.at_hlc`.
//! 2. An entry counts only if its signer is an active device at its place in that order and its
//!    action is valid in the state reached so far ("if two devices revoke each other, the first
//!    in order wins").
//! 3. A counted `revoke` of device X also voids every entry signed by X that is not an ancestor
//!    of the revoke (X's acts the revoker had not seen), and everything built on them. Voided
//!    entries stay void; the computation restarts without them. The void set only grows, so this
//!    ends. This is what stops a revoked device from back-dating an `add` of an accomplice.
//!
//! **The member list is one line** (decision D5). [`resolve`] reads a set of entries; it does
//! not decide which entries a store takes in. That is [`extend_line`]: a store (relay or device)
//! that already holds entries takes a new one only if its `prev` is the store's current head, so
//! what it holds is always one line, and on one line the order is the line itself (each entry is
//! stamped after its `prev`). Times written by a signer therefore never decide who is a member.
//! An entry that does not extend the line is a fork: not stored, reported as [`MemberFork`].
//! Only a store with no entries yet (a new device, a restore, an empty relay replica) falls back
//! to the `(at_hlc, signer, id)` order above to pick a line out of a batch that holds a fork.

use crate::error::{invalid, Error, Result};
use crate::hlc::Hlc;
use crate::ids::{b64bytes, ChangeId, DeviceId, EntryId, Hash32, SenderId, SpaceId};
use crate::inbox::Quota;
use crate::secrets::SealedSecret;
use haystash_core::crypto::{VerifyKey, BOX_PUB_LEN};
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const KIND_GENESIS: &str = "space-genesis";
pub const KIND_GENESIS_DEVICE: &str = "space-genesis-device";
pub const KIND_MEMBER: &str = "member";
/// Format version of genesis and member entries.
pub const CHAIN_V: u8 = 1;

/// Genesis body (visible to relays): signed by the root key, countersigned by the first device.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GenesisBody {
    pub v: u8,
    pub space: SpaceId,
    pub region: String,
    /// The root signing public key; `space = key_id(root_key)`.
    #[serde(with = "b64bytes")]
    pub root_key: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub device_sign: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub device_box: Vec<u8>,
    /// `box_0` public: where senders seal deliveries until the first rekey.
    #[serde(with = "b64bytes")]
    pub space_box: Vec<u8>,
    pub code_version: String,
    pub created_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GenesisCountersign {
    pub space: SpaceId,
    pub genesis: EntryId,
}

/// The root's claim and the first device's countersignature over its id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Genesis {
    pub root: Claim,
    pub device: Claim,
}

impl Genesis {
    /// Check both signatures and that the space id is the root key's id.
    pub fn verify(&self) -> Result<(EntryId, GenesisBody)> {
        // The root key travels in the body; the space id binds it (self-certifying).
        let raw: GenesisBody = serde_json::from_slice(&unb64(&self.root.body)?)?;
        let root = VerifyKey::from_bytes(&raw.root_key)?;
        let body: GenesisBody = self.root.open(KIND_GENESIS, &root)?;
        if body.v != CHAIN_V || body.space != SpaceId::of_key(&body.root_key) {
            return Err(Error::WrongSpace);
        }
        if body.device_box.len() != BOX_PUB_LEN || body.space_box.len() != BOX_PUB_LEN {
            return invalid("genesis box key length");
        }
        let id = Hash32(self.root.signed_hash()?);
        let dev = VerifyKey::from_bytes(&body.device_sign)?;
        let cs: GenesisCountersign = self.device.open(KIND_GENESIS_DEVICE, &dev)?;
        if cs.space != body.space || cs.genesis != id {
            return invalid("genesis countersignature is for another genesis");
        }
        Ok((id, body))
    }
}

/// One rekey seal: `S_{e+1}` sealed to one remaining device.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeviceSeal {
    pub device: DeviceId,
    pub secret: SealedSecret,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Action {
    /// A new device. `secrets`: every space secret the adder holds, sealed to the new box key.
    Add {
        #[serde(with = "b64bytes")]
        sign_key: Vec<u8>,
        #[serde(with = "b64bytes")]
        box_key: Vec<u8>,
        secrets: Vec<SealedSecret>,
    },
    /// Its changes stamped before this entry stay valid, including offline work still to arrive.
    Retire {
        device: DeviceId,
    },
    /// Nothing of `device` after `last_ok` (at `last_ok_seq`) counts; `None` voids all of it.
    /// Always followed by a `rekey`.
    Revoke {
        device: DeviceId,
        last_ok: Option<ChangeId>,
        last_ok_seq: u64,
    },
    /// Epoch `epoch` (= current + 1): `S_epoch` sealed to every active device and the recovery key.
    Rekey {
        epoch: u32,
        #[serde(with = "b64bytes")]
        space_box: Vec<u8>,
        seals: Vec<DeviceSeal>,
        recovery: Option<SealedSecret>,
    },
    /// The recovery kit's box key: it receives every secret so far, and every later rekey.
    Recovery {
        #[serde(with = "b64bytes")]
        box_key: Vec<u8>,
        secrets: Vec<SealedSecret>,
    },
    /// Add (or update) a sender: its key, the delivery kinds it may send, its quota.
    SenderAdd {
        #[serde(with = "b64bytes")]
        sign_key: Vec<u8>,
        kinds: Vec<String>,
        quota: Quota,
    },
    SenderRemove {
        sender: SenderId,
    },
}

/// A member entry's body. Claim kind [`KIND_MEMBER`], signed by a member device.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EntryBody {
    pub v: u8,
    pub space: SpaceId,
    /// Genesis id, or the id of the entry this one extends.
    pub prev: EntryId,
    pub seq: u64,
    pub at_hlc: Hlc,
    #[serde(flatten)]
    pub action: Action,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceStatus {
    Active,
    Retired {
        at: Hlc,
    },
    Revoked {
        last_ok: Option<ChangeId>,
        last_ok_seq: u64,
    },
}

#[derive(Clone)]
pub struct DeviceRecord {
    pub id: DeviceId,
    pub key: VerifyKey,
    pub box_public: Vec<u8>,
    /// Stamp of the entry that added it (genesis: its creation time). Its changes must be later.
    pub added_at: Hlc,
    pub status: DeviceStatus,
}

impl DeviceRecord {
    pub fn is_active(&self) -> bool {
        self.status == DeviceStatus::Active
    }
}

#[derive(Clone)]
pub struct SenderRecord {
    pub id: SenderId,
    pub key: VerifyKey,
    pub kinds: Vec<String>,
    pub quota: Quota,
    pub added_at: Hlc,
    pub removed_at: Option<Hlc>,
}

/// An entry the resolver could verify, with whether it counts.
#[derive(Clone, Debug)]
pub struct ResolvedEntry {
    pub id: EntryId,
    pub signer: DeviceId,
    pub body: EntryBody,
    pub accepted: bool,
}

/// The resolved member chain: everything a relay needs to authorise devices and senders.
/// Holds no secret.
#[derive(Clone)]
pub struct MemberView {
    pub space: SpaceId,
    pub region: String,
    pub genesis_id: EntryId,
    pub genesis: GenesisBody,
    pub devices: BTreeMap<DeviceId, DeviceRecord>,
    pub senders: BTreeMap<SenderId, SenderRecord>,
    /// The current epoch.
    pub epoch: u32,
    /// The published space box public key of each epoch.
    pub space_box: BTreeMap<u32, Vec<u8>>,
    pub recovery: Option<Vec<u8>>,
    /// The device whose `recovery` entry set the current recovery key. If that device is later
    /// revoked, the recovery key is dropped (a revoked device must not keep receiving every new
    /// epoch secret through a recovery key it chose); a remaining member sets one again.
    pub recovery_by: Option<DeviceId>,
    /// Counted entries, in order. The last one is the head (genesis if none).
    pub accepted: Vec<EntryId>,
    /// Every verified entry (counted or void), in order.
    pub entries: Vec<ResolvedEntry>,
    /// Ids of entries that do not count (failed checks, lost a race, or voided by a revoke).
    pub void: BTreeSet<EntryId>,
}

impl MemberView {
    pub fn head(&self) -> EntryId {
        self.accepted.last().copied().unwrap_or(self.genesis_id)
    }
    /// `(id, seq, at_hlc)` of the head: what a new entry extends.
    pub fn head_pos(&self) -> (EntryId, u64, Hlc) {
        let head = self.head();
        self.entries
            .iter()
            .find(|e| e.id == head)
            .map(|e| (head, e.body.seq, e.body.at_hlc))
            .unwrap_or((head, 0, Hlc::new(self.genesis.created_ms, 0)))
    }
    /// True if the newest counted entry is a `revoke` whose `rekey` has not arrived. Honest
    /// devices publish the two together, so this means the pair was split (a relay withheld the
    /// rekey, or it is still on its way). Until the rekey arrives, the current epoch's key is
    /// still one the revoked device holds: a device must not seal new data under it.
    pub fn rekey_pending(&self) -> bool {
        let head = self.head();
        self.entries
            .iter()
            .rev()
            .find(|e| e.id == head)
            .is_some_and(|e| matches!(e.body.action, Action::Revoke { .. }))
    }
    /// Every entry id the resolver saw, counted or not (what a sync peer already has).
    pub fn known(&self) -> BTreeSet<EntryId> {
        let mut s: BTreeSet<EntryId> = self.entries.iter().map(|e| e.id).collect();
        s.extend(self.void.iter().copied());
        s
    }
    pub fn device(&self, id: &DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(id)
    }
    pub fn active_devices(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.values().filter(|d| d.is_active())
    }
    /// The published box public key of the current epoch (what senders seal to).
    pub fn current_box(&self) -> &[u8] {
        &self.space_box[&self.epoch]
    }
    /// Does a change by `device` at `(seq, id, hlc)` count, as far as membership goes?
    /// (Chain links are checked separately.)
    pub fn change_allowed(
        &self,
        device: &DeviceId,
        seq: u64,
        id: &ChangeId,
        hlc: Hlc,
        epoch: u32,
    ) -> Result<&DeviceRecord> {
        let d = self
            .devices
            .get(device)
            .ok_or(Error::NotAuthorised("not a member"))?;
        if hlc <= d.added_at {
            return Err(Error::NotAuthorised("stamped before the device was added"));
        }
        if epoch > self.epoch {
            return Err(Error::NotAuthorised("unknown epoch"));
        }
        match &d.status {
            DeviceStatus::Active => Ok(d),
            DeviceStatus::Retired { at } if hlc < *at => Ok(d),
            DeviceStatus::Retired { .. } => Err(Error::NotAuthorised("device retired")),
            DeviceStatus::Revoked {
                last_ok: Some(last),
                last_ok_seq,
            } if seq < *last_ok_seq || (seq == *last_ok_seq && id == last) => Ok(d),
            DeviceStatus::Revoked { .. } => {
                Err(Error::NotAuthorised("after the revoked device's last_ok"))
            }
        }
    }
    /// The sender, if it may send `kind` deliveries stamped at `sent_ms`. `active_now`: the
    /// relay's ingress check (listed right now); members accept a sender removed after `sent_ms`.
    pub fn sender_allowed(
        &self,
        sender: &SenderId,
        kind: &str,
        sent_ms: u64,
        active_now: bool,
    ) -> Result<&SenderRecord> {
        let s = self
            .senders
            .get(sender)
            .ok_or(Error::NotAuthorised("not a listed sender"))?;
        let listed = match s.removed_at {
            None => true,
            Some(_) if active_now => false,
            Some(at) => sent_ms < at.ms(),
        };
        if !listed {
            return Err(Error::NotAuthorised("sender removed"));
        }
        if !s.kinds.iter().any(|k| k == kind) {
            return Err(Error::NotAuthorised(
                "delivery kind not allowed for this sender",
            ));
        }
        Ok(s)
    }
}

/// A parsed but not yet verified entry.
struct Candidate {
    id: EntryId,
    /// Every copy seen with this id (they can differ only in the signature); one must verify.
    claims: Vec<Claim>,
    signer: DeviceId,
    body: EntryBody,
}

/// Parse an entry's body without verifying (for ordering only; verified before it counts).
fn peek(claim: &Claim) -> Option<EntryBody> {
    if claim.kind != KIND_MEMBER {
        return None;
    }
    serde_json::from_slice(&unb64(&claim.body).ok()?).ok()
}

/// Resolve genesis and member entries (any order, duplicates allowed) into a [`MemberView`].
/// Entries that fail any check are listed in `void`; only a bad genesis is an error.
pub fn resolve(genesis: &Genesis, entries: &[Claim]) -> Result<MemberView> {
    let (gid, gbody) = genesis.verify()?;
    let mut cands: BTreeMap<EntryId, Candidate> = BTreeMap::new();
    let mut bad = BTreeSet::new();
    for c in entries {
        let Ok(h) = c.signed_hash() else { continue };
        let id = Hash32(h);
        match peek(c) {
            Some(body) if body.space == gbody.space && body.v == CHAIN_V => {
                let cand = cands.entry(id).or_insert_with(|| Candidate {
                    id,
                    signer: DeviceId(c.signer.clone()),
                    claims: vec![],
                    body,
                });
                if !cand.claims.contains(c) {
                    cand.claims.push(c.clone());
                }
            }
            _ => {
                bad.insert(id);
            }
        }
    }
    let mut order: Vec<&Candidate> = cands.values().collect();
    order.sort_by(|a, b| (a.body.at_hlc, &a.signer, a.id).cmp(&(b.body.at_hlc, &b.signer, b.id)));
    let mut children: HashMap<EntryId, Vec<EntryId>> = HashMap::new();
    for c in cands.values() {
        children.entry(c.body.prev).or_default().push(c.id);
    }
    // Signature checks are cached across restarts: id -> verified?
    let mut sig_ok: HashMap<EntryId, bool> = HashMap::new();
    let mut excluded: BTreeSet<EntryId> = BTreeSet::new();
    loop {
        let mut st = State::new(gid, &gbody)?;
        let mut restart = false;
        let mut seen: Vec<ResolvedEntry> = vec![];
        for c in &order {
            if excluded.contains(&c.id) {
                continue;
            }
            let verdict = st.try_apply(c, &mut sig_ok);
            if let Some(ok) = verdict {
                seen.push(ResolvedEntry {
                    id: c.id,
                    signer: c.signer.clone(),
                    body: c.body.clone(),
                    accepted: ok,
                });
            }
            if verdict != Some(true) {
                continue;
            }
            if let Action::Revoke { device, .. } = &c.body.action {
                // Rule 3: the revoked device's acts the revoker had not seen are void.
                let ancestors = ancestors(&cands, c.id, gid);
                let mut newly: Vec<EntryId> = st
                    .accepted_set
                    .iter()
                    .filter(|id| {
                        cands
                            .get(id)
                            .is_some_and(|e| &e.signer == device && !ancestors.contains(id))
                    })
                    .copied()
                    .collect();
                // Also X's entries later in order, and everything built on any of them.
                newly.extend(
                    cands
                        .values()
                        .filter(|e| &e.signer == device && !ancestors.contains(&e.id))
                        .map(|e| e.id),
                );
                let before = excluded.len();
                let mut stack = newly;
                while let Some(id) = stack.pop() {
                    if excluded.insert(id) {
                        if let Some(ch) = children.get(&id) {
                            stack.extend(ch.iter().copied());
                        }
                    }
                }
                if excluded.len() > before && st.accepted_set.iter().any(|id| excluded.contains(id))
                {
                    restart = true;
                    break;
                }
            }
        }
        if restart {
            continue;
        }
        let mut void: BTreeSet<EntryId> = bad.clone();
        void.extend(excluded.iter().copied());
        void.extend(
            cands
                .keys()
                .filter(|id| !st.accepted_set.contains(id))
                .copied(),
        );
        for e in &mut seen {
            if excluded.contains(&e.id) {
                e.accepted = false;
            }
        }
        return Ok(MemberView {
            space: gbody.space.clone(),
            region: gbody.region.clone(),
            genesis_id: gid,
            genesis: gbody,
            devices: st.devices,
            senders: st.senders,
            epoch: st.epoch,
            space_box: st.space_box,
            recovery: st.recovery,
            recovery_by: st.recovery_by,
            accepted: st.accepted,
            entries: seen,
            void,
        });
    }
}

/// A member entry that does not extend the line a store holds (its `prev` is an older entry of
/// the line, or an entry the store does not hold). Never stored, never changes the member view.
/// It is evidence: a relay showed two versions of the member list, or two relays were split, or
/// a device raced another and lost (it should fetch and re-create its entry on the new head).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberFork {
    pub id: EntryId,
    pub prev: EntryId,
    /// The signer the claim names.
    pub signer: DeviceId,
    /// True if the signature checks against that device's key in the resulting view (whatever
    /// its status). False for a signer the line does not know (say, a device added only on the
    /// other branch): still a fork, but not proof on its own.
    pub signed_by_member: bool,
    pub claim: Claim,
}

/// What [`extend_line`] decided.
#[derive(Clone)]
pub struct LineUpdate {
    /// The member view of the line after the new entries.
    pub view: MemberView,
    /// New entries that extend the line, in line order. Store these, and only these.
    pub added: Vec<(EntryId, Claim)>,
    /// New entries that do not extend the line.
    pub forks: Vec<MemberFork>,
    /// New entries that extend the head but do not count there, or are malformed:
    /// `(id, reason)`.
    pub refused: Vec<(EntryId, String)>,
}

/// Take new member entries into a store that holds `held` (decision D5: one line).
///
/// - If `held` is not empty, an entry is taken only if its `prev` is the current head. New
///   entries are taken in `prev` order, each extending the one before; if two extend the same
///   entry, the first in `new` wins and the other is a fork.
/// - If `held` is empty (no line yet), the line is picked from `new` itself, preferring entries
///   in [`resolve`]'s `(at_hlc, signer, id)` order. That is the last resort for a batch that
///   already holds a fork; the other branch is reported.
///
/// An entry that names the head but does not count there is refused. Entries already in `held`
/// are skipped. Only a bad genesis is an error.
pub fn extend_line(genesis: &Genesis, held: &[Claim], new: &[Claim]) -> Result<LineUpdate> {
    let (_, gbody) = genesis.verify()?;
    let held_ids: BTreeSet<EntryId> = held
        .iter()
        .filter_map(|c| c.signed_hash().ok().map(Hash32))
        .collect();
    let mut refused = vec![];
    let mut pending: Vec<(EntryId, Claim, EntryBody)> = vec![];
    for c in new {
        let Ok(id) = c.signed_hash().map(Hash32) else {
            continue;
        };
        if held_ids.contains(&id) || pending.iter().any(|(i, _, _)| *i == id) {
            continue;
        }
        match peek(c) {
            Some(b) if b.space == gbody.space && b.v == CHAIN_V => pending.push((id, c.clone(), b)),
            _ => refused.push((id, "not a member entry of this space".to_string())),
        }
    }
    if held.is_empty() {
        pending.sort_by(|a, b| (a.2.at_hlc, &a.1.signer, a.0).cmp(&(b.2.at_hlc, &b.1.signer, b.0)));
    }
    let mut line: Vec<Claim> = held.to_vec();
    let mut view = resolve(genesis, &line)?;
    let mut added = vec![];
    loop {
        // Follow the first pending child from the head as far as it goes, then resolve once.
        let mut path: Vec<usize> = vec![];
        let mut tip = view.head();
        while let Some(i) =
            (0..pending.len()).find(|i| !path.contains(i) && pending[*i].2.prev == tip)
        {
            path.push(i);
            tip = pending[i].0;
        }
        if path.is_empty() {
            break;
        }
        let mut trial = line.clone();
        trial.extend(path.iter().map(|i| pending[*i].1.clone()));
        let tv = resolve(genesis, &trial)?;
        // On one line the counted new entries are a prefix of the path.
        let counted = path
            .iter()
            .take_while(|i| tv.accepted.contains(&pending[**i].0))
            .count();
        let mut taken: Vec<usize> = path[..counted].to_vec();
        if counted < path.len() {
            let i = path[counted];
            refused.push((pending[i].0, "does not count".to_string()));
            taken.push(i);
        }
        for &i in &path[..counted] {
            line.push(pending[i].1.clone());
            added.push((pending[i].0, pending[i].1.clone()));
        }
        view = if counted == path.len() {
            tv
        } else {
            resolve(genesis, &line)?
        };
        taken.sort_unstable();
        for i in taken.into_iter().rev() {
            pending.remove(i);
        }
    }
    let forks = pending
        .into_iter()
        .map(|(id, claim, body)| {
            let signer = DeviceId(claim.signer.clone());
            let signed_by_member = view.device(&signer).is_some_and(|d| {
                claim
                    .open::<EntryBody>(KIND_MEMBER, &d.key)
                    .is_ok_and(|b| b == body)
            });
            MemberFork {
                id,
                prev: body.prev,
                signer,
                signed_by_member,
                claim,
            }
        })
        .collect();
    Ok(LineUpdate {
        view,
        added,
        forks,
        refused,
    })
}

/// Ids on the `prev` path from `id` back to genesis (inclusive of `id`).
fn ancestors(cands: &BTreeMap<EntryId, Candidate>, id: EntryId, gid: EntryId) -> BTreeSet<EntryId> {
    let mut out = BTreeSet::new();
    let mut cur = id;
    while cur != gid && out.insert(cur) {
        match cands.get(&cur) {
            Some(c) => cur = c.body.prev,
            None => break,
        }
    }
    out
}

struct State {
    devices: BTreeMap<DeviceId, DeviceRecord>,
    senders: BTreeMap<SenderId, SenderRecord>,
    epoch: u32,
    space_box: BTreeMap<u32, Vec<u8>>,
    recovery: Option<Vec<u8>>,
    recovery_by: Option<DeviceId>,
    accepted: Vec<EntryId>,
    accepted_set: BTreeSet<EntryId>,
    /// id -> (seq, at_hlc) of genesis and every counted entry.
    pos: HashMap<EntryId, (u64, Hlc)>,
}

impl State {
    fn new(gid: EntryId, g: &GenesisBody) -> Result<Self> {
        let key = VerifyKey::from_bytes(&g.device_sign)?;
        let id = DeviceId(key.id());
        let created = Hlc::new(g.created_ms, 0);
        let mut devices = BTreeMap::new();
        devices.insert(
            id.clone(),
            DeviceRecord {
                id,
                key,
                box_public: g.device_box.clone(),
                added_at: created,
                status: DeviceStatus::Active,
            },
        );
        Ok(State {
            devices,
            senders: BTreeMap::new(),
            epoch: 0,
            space_box: BTreeMap::from([(0, g.space_box.clone())]),
            recovery: None,
            recovery_by: None,
            accepted: vec![],
            accepted_set: BTreeSet::new(),
            pos: HashMap::from([(gid, (0, created))]),
        })
    }

    /// `None`: the signer is unknown or the signature fails (not even a verified entry);
    /// `Some(false)`: verified but does not count here; `Some(true)`: counted and applied.
    fn try_apply(&mut self, c: &Candidate, sig_ok: &mut HashMap<EntryId, bool>) -> Option<bool> {
        let signer = self.devices.get(&c.signer)?;
        let ok = *sig_ok.entry(c.id).or_insert_with(|| {
            c.claims.iter().any(|cl| {
                cl.open::<EntryBody>(KIND_MEMBER, &signer.key)
                    .is_ok_and(|b| b == c.body)
            })
        });
        if !ok {
            return None;
        }
        let counted = signer.is_active() && self.links_ok(c) && self.apply(c).is_ok();
        if counted {
            self.accepted.push(c.id);
            self.accepted_set.insert(c.id);
            self.pos.insert(c.id, (c.body.seq, c.body.at_hlc));
        }
        Some(counted)
    }

    fn links_ok(&self, c: &Candidate) -> bool {
        matches!(self.pos.get(&c.body.prev),
            Some((seq, at)) if c.body.seq == seq + 1 && c.body.at_hlc > *at)
    }

    fn active_count(&self) -> usize {
        self.devices.values().filter(|d| d.is_active()).count()
    }

    fn apply(&mut self, c: &Candidate) -> Result<()> {
        let at = c.body.at_hlc;
        match &c.body.action {
            Action::Add {
                sign_key,
                box_key,
                secrets,
            } => {
                let key = VerifyKey::from_bytes(sign_key)?;
                let id = DeviceId(key.id());
                if self.devices.contains_key(&id) {
                    return invalid("device already known");
                }
                if box_key.len() != BOX_PUB_LEN || secrets.is_empty() {
                    return invalid("add needs a box key and sealed secrets");
                }
                self.devices.insert(
                    id.clone(),
                    DeviceRecord {
                        id,
                        key,
                        box_public: box_key.clone(),
                        added_at: at,
                        status: DeviceStatus::Active,
                    },
                );
            }
            Action::Retire { device } => {
                let ok = self.devices.get(device).is_some_and(|d| d.is_active());
                if !ok || self.active_count() < 2 {
                    return invalid("retire needs an active device and one left after it");
                }
                self.devices.get_mut(device).unwrap().status = DeviceStatus::Retired { at };
            }
            Action::Revoke {
                device,
                last_ok,
                last_ok_seq,
            } => {
                let Some(d) = self.devices.get(device) else {
                    return invalid("unknown device");
                };
                if *device == c.signer || matches!(d.status, DeviceStatus::Revoked { .. }) {
                    return invalid("cannot revoke itself or a revoked device");
                }
                if d.is_active() && self.active_count() < 2 {
                    return invalid("would leave no active device");
                }
                if last_ok.is_none() != (*last_ok_seq == 0) {
                    return invalid("last_ok and last_ok_seq disagree");
                }
                self.devices.get_mut(device).unwrap().status = DeviceStatus::Revoked {
                    last_ok: *last_ok,
                    last_ok_seq: *last_ok_seq,
                };
                // A recovery key chosen by the revoked device goes with it: otherwise every later
                // rekey would seal the new epoch secret to a key the revoked device may hold.
                if self.recovery_by.as_ref() == Some(device) {
                    self.recovery = None;
                    self.recovery_by = None;
                }
            }
            Action::Rekey {
                epoch,
                space_box,
                seals,
                recovery,
            } => {
                if *epoch != self.epoch + 1 || space_box.len() != BOX_PUB_LEN {
                    return invalid("rekey must name the next epoch");
                }
                let active: BTreeSet<&DeviceId> = self
                    .devices
                    .values()
                    .filter(|d| d.is_active())
                    .map(|d| &d.id)
                    .collect();
                let sealed: BTreeSet<&DeviceId> = seals.iter().map(|s| &s.device).collect();
                if active != sealed || seals.len() != sealed.len() {
                    return invalid("rekey must seal to exactly the active devices");
                }
                if seals.iter().any(|s| s.secret.epoch != *epoch)
                    || self.recovery.is_some() != recovery.is_some()
                {
                    return invalid("rekey seals");
                }
                self.epoch = *epoch;
                self.space_box.insert(*epoch, space_box.clone());
            }
            Action::Recovery { box_key, secrets } => {
                if box_key.len() != BOX_PUB_LEN || secrets.is_empty() {
                    return invalid("recovery needs a box key and sealed secrets");
                }
                self.recovery = Some(box_key.clone());
                self.recovery_by = Some(c.signer.clone());
            }
            Action::SenderAdd {
                sign_key,
                kinds,
                quota,
            } => {
                let key = VerifyKey::from_bytes(sign_key)?;
                let id = SenderId(key.id());
                self.senders.insert(
                    id.clone(),
                    SenderRecord {
                        id,
                        key,
                        kinds: kinds.clone(),
                        quota: quota.clone(),
                        added_at: at,
                        removed_at: None,
                    },
                );
            }
            Action::SenderRemove { sender } => match self.senders.get_mut(sender) {
                Some(s) if s.removed_at.is_none() => s.removed_at = Some(at),
                _ => return invalid("not an active sender"),
            },
        }
        Ok(())
    }
}
