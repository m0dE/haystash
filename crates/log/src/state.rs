//! Who may do what at each position: the one copy of the log's rules.
//!
//! A [`LogState`] is everything public about a log at one position: the keys it lists and
//! their rights, the epochs, the latest control entry, the position and the chain value. The
//! store keeps one to decide what to accept; every device keeps one to decide what counts.
//!
//! - [`LogState::check`]: would this entry count if it were appended next?
//! - [`LogState::accept`]: take the record at the next position. The chain must continue and
//!   the signature must verify ([`Fatal`] if not: the store misbehaved, and the caller
//!   stops). An entry that breaks a rule stays in the chain but is [`What::Ignored`]: it has
//!   no effect anywhere, and every reader ignores it alike.
//!
//! The rules:
//!
//! 1. An entry counts only if its signer is listed and not removed **at that position**.
//! 2. Devices write changes and snapshots; senders write deliveries; admin devices and the
//!    root write control entries.
//! 3. A control entry counts only if it names the latest control entry as `prev`. So the
//!    control entries form one line with no branches.
//! 4. A change or a snapshot must be sealed for the current epoch. A delivery may be sealed
//!    for any epoch the log has had: a sealed delivery never expires.
//! 5. Removing a device starts a new epoch in the same entry, with its secret sealed to every
//!    remaining device and the root. A new device gets every epoch's secret.
//! 6. An entry that says what its author saw of the chain must agree with the chain
//!    ([`Fatal::Split`] if it does not: two devices were shown different histories).
//! 7. A device's entry counts once. What a device has seen only moves forward, so an entry
//!    that names an older position than the device's last one, or is that same entry again,
//!    is a replay. And it must not be older than the latest snapshot: a device that was away
//!    reads on first and seals again.
//!
//! A delivery has a stable id but no memory behind it (a sender keeps no state), so a store
//! that misbehaves can show one twice. The app tells them apart by the id.

use crate::entry::*;
use crate::ids::{b64bytes, Bytes, ChainRef, H32};
use haystash_core::crypto::{key_id, VerifyKey, BOX_PUB_LEN};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// How many recent chain values a state keeps for rule 6.
pub const HEADS_WINDOW: usize = 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Root,
    Device { admin: bool },
    Sender { label: String, per_day: u32 },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Member {
    #[serde(with = "b64bytes")]
    pub sign_pub: Vec<u8>,
    /// Empty for a sender.
    #[serde(with = "b64bytes")]
    pub box_pub: Vec<u8>,
    pub role: Role,
    pub removed: bool,
}

/// Why an entry does not count.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    #[error("unknown kind of entry")]
    UnknownKind,
    #[error("signed by a key this log does not list")]
    UnknownSigner,
    #[error("signed by a key that was removed")]
    Removed,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("written for another log")]
    WrongLog,
    #[error("this key may not write this kind of entry")]
    NotAllowed,
    #[error("names a control entry that is not the latest")]
    StaleControl,
    #[error("sealed for an epoch that is not the current one")]
    StaleEpoch,
    #[error("sealed for an epoch this log has not had")]
    UnknownEpoch,
    #[error("says it saw a position the log has not reached")]
    SeenAhead,
    #[error("written before the latest snapshot: read on and seal again")]
    StaleSeen,
    #[error("this device's entry was already counted")]
    Replayed,
    #[error("the snapshot does not name the control entry in force at its position")]
    BadSnapshot,
    #[error("the control entry breaks a rule: {0}")]
    BadOps(&'static str),
}

impl Reason {
    /// A stable short name, for the store's refusals.
    pub fn code(&self) -> &'static str {
        match self {
            Reason::UnknownKind => "unknown-kind",
            Reason::UnknownSigner => "unknown-signer",
            Reason::Removed => "removed",
            Reason::BadSignature => "bad-signature",
            Reason::WrongLog => "wrong-log",
            Reason::NotAllowed => "not-allowed",
            Reason::StaleControl => "stale-control",
            Reason::StaleEpoch => "stale-epoch",
            Reason::UnknownEpoch => "unknown-epoch",
            Reason::SeenAhead => "seen-ahead",
            Reason::StaleSeen => "stale-seen",
            Reason::Replayed => "replayed",
            Reason::BadSnapshot => "bad-snapshot",
            Reason::BadOps(_) => "bad-ops",
        }
    }
}

/// The store did not serve an honest log. The caller stops and reports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fatal {
    #[error("expected position {expected}, got {got}")]
    Gap { expected: u64, got: u64 },
    #[error("the chain does not continue at position {position}")]
    Chain { position: u64 },
    #[error("the entry at position {position} cannot be read")]
    Malformed { position: u64 },
    #[error("split history: the entry at position {position} by {author} saw a different chain")]
    Split { position: u64, author: String },
    #[error("the entry at position {position} is chained with a signature that does not verify")]
    Signature { position: u64 },
    #[error("genesis: {0}")]
    Genesis(&'static str),
    #[error("the control line: {0}")]
    ControlLine(String),
}

/// Where to start a state without reading the log from its first entry.
#[derive(Clone, Copy, Debug)]
pub struct Resume {
    pub position: u64,
    pub head: H32,
    /// The latest control entry at or before `position`.
    pub control_at: H32,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotAt {
    /// Where the snapshot entry is.
    pub position: u64,
    /// The position its state covers, and the chain value there.
    pub covers: u64,
    pub head: H32,
    /// The sealed blob that holds the state, and the epoch it is sealed under.
    pub blob: H32,
    pub epoch: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum What {
    Control(Vec<Op>),
    Data(DataBody),
    Delivery(DeliveryBody),
    Snapshot(SnapshotBody),
    /// In the chain, with no effect.
    Ignored(Reason),
}

/// One accepted record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub position: u64,
    pub at_ms: u64,
    pub id: H32,
    /// Key id of the signer.
    pub author: String,
    pub what: What,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LogState {
    log: H32,
    root: String,
    members: BTreeMap<String, Member>,
    /// The public box key of each epoch, by epoch number.
    epochs: Vec<Bytes>,
    /// Every control entry that counted, oldest first: its position and id.
    control: Vec<(u64, H32)>,
    position: u64,
    head: H32,
    /// Chain values of the last positions up to `position`, oldest first.
    heads: VecDeque<H32>,
    snapshot: Option<SnapshotAt>,
    /// Rule 7, per device: the highest position it has said it saw, and the ids of its
    /// counted entries that named exactly that position.
    written: BTreeMap<String, (u64, Vec<H32>)>,
}

type Lists = (BTreeMap<String, Member>, Vec<Bytes>);

fn verify_key(m: &Member) -> Result<VerifyKey, Reason> {
    VerifyKey::from_bytes(&m.sign_pub).map_err(|_| Reason::BadSignature)
}

impl LogState {
    // ---- reading ---------------------------------------------------------------------------

    pub fn log(&self) -> H32 {
        self.log
    }
    pub fn position(&self) -> u64 {
        self.position
    }
    pub fn chain_ref(&self) -> ChainRef {
        ChainRef {
            position: self.position,
            head: self.head,
        }
    }
    /// The current epoch's number.
    pub fn epoch(&self) -> u32 {
        (self.epochs.len() - 1) as u32
    }
    /// The public box key of `epoch`.
    pub fn box_pub(&self, epoch: u32) -> Option<&[u8]> {
        self.epochs.get(epoch as usize).map(|b| &b.0[..])
    }
    pub fn epoch_pubs(&self) -> Vec<&[u8]> {
        self.epochs.iter().map(|b| &b.0[..]).collect()
    }
    pub fn root(&self) -> &str {
        &self.root
    }
    pub fn member(&self, id: &str) -> Option<&Member> {
        self.members.get(id)
    }
    pub fn members(&self) -> impl Iterator<Item = (&String, &Member)> {
        self.members.iter()
    }
    /// The latest control entry's id (the log id when there is only genesis).
    pub fn control_tip(&self) -> H32 {
        self.control.last().expect("genesis is a control entry").1
    }
    /// Positions and ids of the control entries, oldest first.
    pub fn control(&self) -> &[(u64, H32)] {
        &self.control
    }
    /// The latest control entry at or before `position`.
    pub fn control_at(&self, position: u64) -> Option<H32> {
        self.control
            .iter()
            .rev()
            .find(|(p, _)| *p <= position)
            .map(|(_, id)| *id)
    }
    pub fn snapshot(&self) -> Option<SnapshotAt> {
        self.snapshot
    }
    /// After [`resume`](Self::resume), which cannot know it: the latest snapshot the caller
    /// had recorded. Only the store needs this (it keeps the value beside the log).
    pub fn restore_snapshot(&mut self, snapshot: Option<SnapshotAt>) {
        self.snapshot = snapshot;
    }
    /// Who a new epoch's secret must be sealed to: every device not removed, and the root.
    pub fn recipients(&self) -> Vec<(String, Vec<u8>)> {
        recipients_of(&self.members)
    }
    /// The chain value at `position`, if this state still holds it.
    pub fn head_at(&self, position: u64) -> Option<H32> {
        if position == 0 {
            return Some(H32::ZERO);
        }
        let back = self.position.checked_sub(position)? as usize;
        let i = self.heads.len().checked_sub(back + 1)?;
        self.heads.get(i).copied()
    }

    // ---- building --------------------------------------------------------------------------

    /// The state after the genesis record alone.
    pub fn genesis(log: H32, rec: &Record) -> Result<LogState, Fatal> {
        Self::resume(
            log,
            std::slice::from_ref(rec),
            Resume {
                position: rec.position,
                head: rec.head,
                control_at: log,
            },
        )
    }

    /// The state at `at`, from the control line alone. `control` holds the control records,
    /// oldest first, starting with genesis; those after `at.control_at` are left for
    /// [`accept`](Self::accept). Each is checked by its signature and by naming the one before
    /// it, back to genesis, whose id must be `log`. The caller vouches for `at`: a device
    /// takes it from its own saved state or from a snapshot entry it then finds in the chain.
    pub fn resume(log: H32, control: &[Record], at: Resume) -> Result<LogState, Fatal> {
        let g = control.first().ok_or(Fatal::Genesis("no genesis record"))?;
        let mut s = Self::from_genesis(log, g)?;
        if at.control_at != log {
            let mut found = false;
            for rec in &control[1..] {
                let position = rec.position;
                let id = entry_id(&rec.entry).map_err(|_| Fatal::Malformed { position })?;
                match s.judge(&rec.entry, false) {
                    Ok((Entry::Control(_), Some(lists))) => s.apply_control(position, id, lists),
                    Ok(_) => {
                        return Err(Fatal::ControlLine(format!(
                            "the record at {position} is not a control entry"
                        )))
                    }
                    Err(r) => {
                        return Err(Fatal::ControlLine(format!(
                            "the control entry at {position} does not count: {r}"
                        )))
                    }
                }
                if id == at.control_at {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(Fatal::ControlLine(
                    "it does not reach the control entry named".into(),
                ));
            }
        }
        let rising = s.control.windows(2).all(|w| w[0].0 < w[1].0);
        if !rising || s.control.last().is_some_and(|(p, _)| *p > at.position) {
            return Err(Fatal::ControlLine("its positions are out of order".into()));
        }
        s.position = at.position;
        s.head = at.head;
        s.heads = VecDeque::from([at.head]);
        Ok(s)
    }

    /// Take a state another device saved in its snapshot. The lists of keys and epochs are
    /// not taken on its word: they must be exactly what the control line gives at that
    /// position. What is taken on its word is the memory behind rules 6 and 7 (the recent
    /// chain values and what each device last wrote), from the same device whose snapshot of
    /// the data is being trusted.
    pub fn restore(saved: LogState, log: H32, control: &[Record]) -> Result<LogState, Fatal> {
        let at = Resume {
            position: saved.position,
            head: saved.head,
            control_at: saved.control_tip_checked()?,
        };
        let checked = Self::resume(log, control, at)?;
        let same = saved.log == log
            && saved.root == checked.root
            && saved.members == checked.members
            && saved.epochs == checked.epochs
            && saved.control == checked.control
            && saved.heads.back() == Some(&saved.head)
            && saved.heads.len() <= HEADS_WINDOW;
        if !same {
            return Err(Fatal::ControlLine(
                "the snapshot's lists are not the control line's".into(),
            ));
        }
        Ok(saved)
    }

    fn control_tip_checked(&self) -> Result<H32, Fatal> {
        let tip = self.control.last().map(|c| c.1);
        tip.ok_or(Fatal::ControlLine(
            "the snapshot names no control entry".into(),
        ))
    }

    /// Rule 7's memory for one device: the highest position it said it saw, and the ids of its
    /// counted entries that named exactly that position.
    pub fn written(&self, device: &str) -> Option<(u64, &[H32])> {
        self.written.get(device).map(|(p, ids)| (*p, &ids[..]))
    }

    fn from_genesis(log: H32, rec: &Record) -> Result<LogState, Fatal> {
        let claim = &rec.entry;
        if claim.kind != KIND_GENESIS {
            return Err(Fatal::Genesis("the first record is not a genesis entry"));
        }
        if entry_id(claim).ok() != Some(log) {
            return Err(Fatal::Genesis("it is not this log's genesis"));
        }
        // The root key is inside the body it signs. Read the key, verify with it, and only
        // then use anything else from the body. The id check above already ties the body to
        // the log id the caller trusts.
        let unverified: GenesisBody = haystash_core::encoding::unb64(&claim.body)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or(Fatal::Genesis("unreadable"))?;
        let root_key = VerifyKey::from_bytes(&unverified.root_sign)
            .map_err(|_| Fatal::Genesis("bad root key"))?;
        let g: GenesisBody = claim
            .open(KIND_GENESIS, &root_key)
            .map_err(|_| Fatal::Genesis("the root's signature does not verify"))?;
        if VerifyKey::from_bytes(&g.device_sign).is_err()
            || g.root_box.len() != BOX_PUB_LEN
            || g.device_box.len() != BOX_PUB_LEN
            || g.epoch.box_pub.len() != BOX_PUB_LEN
        {
            return Err(Fatal::Genesis("bad key"));
        }
        let root = key_id(&g.root_sign);
        let device = key_id(&g.device_sign);
        let to: BTreeSet<&str> = g.epoch.secrets.iter().map(|s| s.to.as_str()).collect();
        if root == device
            || g.epoch.epoch != 0
            || g.epoch.secrets.len() != 2
            || to != BTreeSet::from([root.as_str(), device.as_str()])
        {
            return Err(Fatal::Genesis(
                "epoch 0 must be sealed to the root and the first device",
            ));
        }
        if rec.position != 1 || rec.head != chain(&log, &H32::ZERO, 1, &log) {
            return Err(Fatal::Chain { position: 1 });
        }
        let mut members = BTreeMap::new();
        members.insert(
            root.clone(),
            Member {
                sign_pub: g.root_sign,
                box_pub: g.root_box,
                role: Role::Root,
                removed: false,
            },
        );
        members.insert(
            device,
            Member {
                sign_pub: g.device_sign,
                box_pub: g.device_box,
                role: Role::Device { admin: true },
                removed: false,
            },
        );
        Ok(LogState {
            log,
            root,
            members,
            epochs: vec![Bytes(g.epoch.box_pub)],
            control: vec![(1, log)],
            position: 1,
            head: rec.head,
            heads: VecDeque::from([rec.head]),
            snapshot: None,
            written: BTreeMap::new(),
        })
    }

    // ---- the rules -------------------------------------------------------------------------

    /// Would `entry` count if it were appended next? The store refuses what this refuses.
    pub fn check(&self, entry: &Claim) -> Result<Entry, Reason> {
        self.judge(entry, true).map(|(e, _)| e)
    }

    /// `live` is false only while [`resume`](Self::resume) replays the control line, when the
    /// state's position is not yet known.
    fn judge(&self, claim: &Claim, live: bool) -> Result<(Entry, Option<Lists>), Reason> {
        let m = self
            .members
            .get(&claim.signer)
            .ok_or(Reason::UnknownSigner)?;
        if m.removed {
            return Err(Reason::Removed);
        }
        // Rules 6 and 7 for what a device says it saw. Not while replaying the control line:
        // there the line's own order (rule 3) is the check.
        let seen_ok = |seen: ChainRef| {
            if !live {
                return Ok(());
            }
            if seen.position > self.position {
                return Err(Reason::SeenAhead);
            }
            if self.snapshot.is_some_and(|s| seen.position < s.covers) {
                return Err(Reason::StaleSeen);
            }
            if let Some((last, ids)) = self.written.get(&claim.signer) {
                let id = entry_id(claim).map_err(|_| Reason::BadSignature)?;
                if seen.position < *last || (seen.position == *last && ids.contains(&id)) {
                    return Err(Reason::Replayed);
                }
            }
            Ok(())
        };
        let current = self.epoch();
        match claim.kind.as_str() {
            KIND_CONTROL => {
                if !matches!(m.role, Role::Root | Role::Device { admin: true }) {
                    return Err(Reason::NotAllowed);
                }
                let b: ControlBody = claim
                    .open(KIND_CONTROL, &verify_key(m)?)
                    .map_err(|_| Reason::BadSignature)?;
                if b.log != self.log {
                    return Err(Reason::WrongLog);
                }
                if b.prev != self.control_tip() {
                    return Err(Reason::StaleControl);
                }
                if let Some(seen) = b.seen {
                    seen_ok(seen)?;
                }
                let lists = self.apply_ops(&b.ops)?;
                Ok((Entry::Control(b), Some(lists)))
            }
            KIND_DATA => {
                if !matches!(m.role, Role::Device { .. }) {
                    return Err(Reason::NotAllowed);
                }
                let b: DataBody = claim
                    .open(KIND_DATA, &verify_key(m)?)
                    .map_err(|_| Reason::BadSignature)?;
                if b.log != self.log {
                    return Err(Reason::WrongLog);
                }
                if b.epoch != current {
                    return Err(Reason::StaleEpoch);
                }
                seen_ok(b.seen)?;
                Ok((Entry::Data(b), None))
            }
            KIND_SNAPSHOT => {
                if !matches!(m.role, Role::Device { .. }) {
                    return Err(Reason::NotAllowed);
                }
                let b: SnapshotBody = claim
                    .open(KIND_SNAPSHOT, &verify_key(m)?)
                    .map_err(|_| Reason::BadSignature)?;
                if b.log != self.log {
                    return Err(Reason::WrongLog);
                }
                if b.epoch != current {
                    return Err(Reason::StaleEpoch);
                }
                seen_ok(b.seen)?;
                if self.control_at(b.seen.position) != Some(b.control_at) {
                    return Err(Reason::BadSnapshot);
                }
                Ok((Entry::Snapshot(b), None))
            }
            KIND_DELIVERY => {
                if !matches!(m.role, Role::Sender { .. }) {
                    return Err(Reason::NotAllowed);
                }
                let b: DeliveryBody = claim
                    .open(KIND_DELIVERY, &verify_key(m)?)
                    .map_err(|_| Reason::BadSignature)?;
                if b.log != self.log {
                    return Err(Reason::WrongLog);
                }
                if b.epoch > current {
                    return Err(Reason::UnknownEpoch);
                }
                Ok((Entry::Delivery(b), None))
            }
            _ => Err(Reason::UnknownKind),
        }
    }

    /// The lists of keys and epochs after `ops`, or the rule they break.
    fn apply_ops(&self, ops: &[Op]) -> Result<Lists, Reason> {
        let mut members = self.members.clone();
        let mut epochs = self.epochs.clone();
        let (mut removed_device, mut started) = (false, false);
        if ops.is_empty() {
            return Err(Reason::BadOps("it does nothing"));
        }
        for op in ops {
            if started {
                return Err(Reason::BadOps("a new epoch must be the last op"));
            }
            match op {
                Op::AddDevice {
                    sign_pub,
                    box_pub,
                    admin,
                    secrets,
                } => {
                    if VerifyKey::from_bytes(sign_pub).is_err() || box_pub.len() != BOX_PUB_LEN {
                        return Err(Reason::BadOps("bad key"));
                    }
                    let every_epoch = secrets.len() == epochs.len()
                        && secrets
                            .iter()
                            .enumerate()
                            .all(|(i, s)| s.epoch as usize == i);
                    if !every_epoch {
                        return Err(Reason::BadOps("a new device needs every epoch's secret"));
                    }
                    let member = Member {
                        sign_pub: sign_pub.clone(),
                        box_pub: box_pub.clone(),
                        role: Role::Device { admin: *admin },
                        removed: false,
                    };
                    if members.insert(key_id(sign_pub), member).is_some() {
                        return Err(Reason::BadOps("the key is already listed"));
                    }
                }
                Op::AddSender {
                    sign_pub,
                    label,
                    per_day,
                } => {
                    if VerifyKey::from_bytes(sign_pub).is_err() || label.len() > 64 {
                        return Err(Reason::BadOps("bad key or label"));
                    }
                    let member = Member {
                        sign_pub: sign_pub.clone(),
                        box_pub: Vec::new(),
                        role: Role::Sender {
                            label: label.clone(),
                            per_day: *per_day,
                        },
                        removed: false,
                    };
                    if members.insert(key_id(sign_pub), member).is_some() {
                        return Err(Reason::BadOps("the key is already listed"));
                    }
                }
                Op::Remove { key } => {
                    let m = members
                        .get_mut(key)
                        .filter(|m| !m.removed)
                        .ok_or(Reason::BadOps("no such key to remove"))?;
                    match m.role {
                        Role::Root => return Err(Reason::BadOps("the root cannot be removed")),
                        Role::Device { .. } => removed_device = true,
                        Role::Sender { .. } => {}
                    }
                    m.removed = true;
                }
                Op::Epoch(e) => {
                    if e.epoch as usize != epochs.len() || e.box_pub.len() != BOX_PUB_LEN {
                        return Err(Reason::BadOps("not the next epoch"));
                    }
                    let want: BTreeSet<String> =
                        recipients_of(&members).into_iter().map(|r| r.0).collect();
                    let got: BTreeSet<String> = e.secrets.iter().map(|s| s.to.clone()).collect();
                    if got.len() != e.secrets.len() || got != want {
                        return Err(Reason::BadOps(
                            "the new secret must be sealed to every device and the root",
                        ));
                    }
                    epochs.push(Bytes(e.box_pub.clone()));
                    started = true;
                }
            }
        }
        if removed_device && !started {
            return Err(Reason::BadOps("removing a device needs a new epoch"));
        }
        Ok((members, epochs))
    }

    fn apply_control(&mut self, position: u64, id: H32, lists: Lists) {
        self.members = lists.0;
        self.epochs = lists.1;
        self.control.push((position, id));
    }

    /// Take the record at the next position.
    pub fn accept(&mut self, rec: &Record) -> Result<Accepted, Fatal> {
        let position = rec.position;
        if position != self.position + 1 {
            return Err(Fatal::Gap {
                expected: self.position + 1,
                got: position,
            });
        }
        let id = entry_id(&rec.entry).map_err(|_| Fatal::Malformed { position })?;
        if rec.head != chain(&self.log, &self.head, position, &id) {
            return Err(Fatal::Chain { position });
        }
        let author = rec.entry.signer.clone();
        let what = match self.judge(&rec.entry, true) {
            // An entry's id, and so the chain, does not cover its signature. A store could
            // spoil the signature for one reader and not another, and the two would disagree
            // about whether the entry counts while holding the same chain. So this one is not
            // ignored: an honest store never chains it, and the reader stops.
            Err(Reason::BadSignature) => return Err(Fatal::Signature { position }),
            Err(reason) => What::Ignored(reason),
            Ok((entry, lists)) => {
                // Rule 6. `judge` made sure the position named is not ahead of ours.
                if let Some(seen) = entry.seen() {
                    if self.head_at(seen.position).is_some_and(|h| h != seen.head) {
                        return Err(Fatal::Split { position, author });
                    }
                    let w = self.written.entry(author.clone()).or_default();
                    if seen.position > w.0 {
                        *w = (seen.position, Vec::new());
                    }
                    w.1.push(id);
                }
                match entry {
                    Entry::Control(b) => {
                        self.apply_control(position, id, lists.expect("control entries list"));
                        What::Control(b.ops)
                    }
                    Entry::Data(b) => What::Data(b),
                    Entry::Delivery(b) => What::Delivery(b),
                    Entry::Snapshot(b) => {
                        let covers = b.seen.position;
                        if self.snapshot.is_none_or(|s| covers > s.covers) {
                            self.snapshot = Some(SnapshotAt {
                                position,
                                covers,
                                head: b.seen.head,
                                blob: b.blob,
                                epoch: b.epoch,
                            });
                        }
                        What::Snapshot(b)
                    }
                }
            }
        };
        self.position = position;
        self.head = rec.head;
        self.heads.push_back(rec.head);
        if self.heads.len() > HEADS_WINDOW {
            self.heads.pop_front();
        }
        Ok(Accepted {
            position,
            at_ms: rec.at_ms,
            id,
            author,
            what,
        })
    }
}

fn recipients_of(members: &BTreeMap<String, Member>) -> Vec<(String, Vec<u8>)> {
    members
        .iter()
        .filter(|(_, m)| !m.removed && matches!(m.role, Role::Root | Role::Device { .. }))
        .map(|(id, m)| (id.clone(), m.box_pub.clone()))
        .collect()
}
