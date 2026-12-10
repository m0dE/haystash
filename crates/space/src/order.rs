//! The total order, which changes count, delivery de-duplication, and the resulting state
//! (design 01 §3.4–§3.6, §4.5; G2, G3).
//!
//! A [`Replica`] is a pure function of (member view, base snapshot, set of opened changes): any
//! two devices that hold the same changes compute the same state, whatever order they arrived
//! in and however often. Per device, the counted chain starts at the base snapshot's tip (or
//! seq 1) and follows `prev` links with strictly rising clocks. At a fork in a device's own
//! chain the smallest change id is taken (the fork itself is evidence of misbehaviour and is
//! reported). For a revoked device the chain is the path back from `last_ok`. The chain stops
//! at the first change the member view does not allow. Counted changes are applied in the total
//! order `(hlc, device id)`; a change carrying a delivery already taken by an earlier change in
//! that order applies nothing.

use crate::chain::{DeviceStatus, MemberView};
use crate::change::{ChainTip, Payload};
use crate::hlc::Hlc;
use crate::ids::{ChangeId, DeviceId, EntryId, Hash32};
use crate::records::RecordStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A change that was verified and opened by a member device.
#[derive(Clone, Debug, PartialEq)]
pub struct OpenedChange {
    pub id: ChangeId,
    pub device: DeviceId,
    pub seq: u64,
    pub prev: Option<ChangeId>,
    pub hlc: Hlc,
    pub epoch: u32,
    pub payload: Payload,
}

impl OpenedChange {
    /// Its place in the total order (D2).
    pub fn order_key(&self) -> (Hlc, DeviceId) {
        (self.hlc, self.device.clone())
    }
}

/// The part of a snapshot a replica starts from.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Base {
    pub store: RecordStore,
    /// Deliveries already taken (by [`crate::inbox::DeliveryRef::key`]), with the order key of the change that took them. Final: a late
    /// change carrying one of these applies nothing.
    pub deliveries: BTreeMap<String, (Hlc, DeviceId)>,
    /// Per device, the last change included.
    pub covers: BTreeMap<DeviceId, ChainTip>,
    /// The member chain head when the base was made.
    pub member_head: Option<EntryId>,
}

pub struct Replica {
    view: MemberView,
    reader_version: u32,
    base: Base,
    pool: BTreeMap<DeviceId, BTreeMap<u64, Vec<OpenedChange>>>,
    chains: BTreeMap<DeviceId, Vec<ChangeId>>,
    store: RecordStore,
    deliveries: BTreeMap<String, (Hlc, DeviceId)>,
    pending: BTreeSet<ChangeId>,
}

impl Replica {
    /// An empty replica reading payloads up to schema `reader_version`.
    pub fn new(view: MemberView, reader_version: u32) -> Self {
        Self::from_base(view, reader_version, Base::default())
    }

    pub fn from_base(view: MemberView, reader_version: u32, base: Base) -> Self {
        Replica {
            view,
            reader_version,
            store: base.store.clone(),
            deliveries: base.deliveries.clone(),
            base,
            pool: BTreeMap::new(),
            chains: BTreeMap::new(),
            pending: BTreeSet::new(),
        }
    }

    pub fn view(&self) -> &MemberView {
        &self.view
    }

    /// A new member view (after member entries arrived): recompute everything.
    pub fn set_view(&mut self, view: MemberView) {
        self.view = view;
        self.rebuild();
    }

    /// After an app upgrade: changes held as pending may now apply.
    pub fn set_reader_version(&mut self, v: u32) {
        self.reader_version = v;
        self.rebuild();
    }

    /// Add an opened change. Returns false if it was already held or the base covers it.
    pub fn insert(&mut self, c: OpenedChange) -> bool {
        if self
            .base
            .covers
            .get(&c.device)
            .is_some_and(|t| c.seq <= t.seq)
        {
            return false;
        }
        let slot = self
            .pool
            .entry(c.device.clone())
            .or_default()
            .entry(c.seq)
            .or_default();
        if slot.iter().any(|x| x.id == c.id) {
            return false;
        }
        let device = c.device.clone();
        slot.push(c);
        let old = self.chains.get(&device).cloned().unwrap_or_default();
        let new = self.chain_for(&device);
        if new.starts_with(&old) {
            let suffix: Vec<OpenedChange> = new[old.len()..]
                .iter()
                .map(|id| self.find(&device, id).clone())
                .collect();
            self.chains.insert(device, new);
            for c in &suffix {
                if !self.apply(c) {
                    self.rebuild();
                    break;
                }
            }
        } else {
            self.rebuild();
        }
        true
    }

    fn find(&self, device: &DeviceId, id: &ChangeId) -> &OpenedChange {
        self.pool[device]
            .values()
            .flatten()
            .find(|c| c.id == *id)
            .expect("chain ids come from the pool")
    }

    /// The counted chain of one device (ids beyond the base), per the module rules.
    fn chain_for(&self, device: &DeviceId) -> Vec<ChangeId> {
        let Some(rec) = self.view.device(device) else {
            return vec![];
        };
        let Some(pool) = self.pool.get(device) else {
            return vec![];
        };
        let start = self.base.covers.get(device).copied();
        let links = |c: &OpenedChange, cur: Option<&ChainTip>| match cur {
            None => c.seq == 1 && c.prev.is_none(),
            Some(t) => c.seq == t.seq + 1 && c.prev == Some(t.id) && c.hlc > t.hlc,
        };
        let allowed = |c: &OpenedChange| {
            self.view
                .change_allowed(device, c.seq, &c.id, c.hlc, c.epoch)
                .is_ok()
        };
        // A revoked device: the path back from last_ok, if it is held and links all the way.
        if let DeviceStatus::Revoked {
            last_ok: Some(last),
            last_ok_seq,
        } = &rec.status
        {
            let mut path = vec![];
            let mut cur = pool
                .get(last_ok_seq)
                .and_then(|v| v.iter().find(|c| c.id == *last));
            while let Some(c) = cur {
                path.push(c);
                if c.seq == start.map_or(1, |t| t.seq + 1) {
                    break;
                }
                cur = c.prev.and_then(|p| {
                    pool.get(&(c.seq - 1))
                        .and_then(|v| v.iter().find(|x| x.id == p))
                });
            }
            path.reverse();
            let mut tip = start;
            let ok = !path.is_empty()
                && path.iter().all(|c| {
                    let good = links(c, tip.as_ref()) && allowed(c);
                    tip = Some(ChainTip {
                        seq: c.seq,
                        id: c.id,
                        hlc: c.hlc,
                    });
                    good
                });
            if ok {
                return path.iter().map(|c| c.id).collect();
            }
        }
        let mut out = vec![];
        let mut tip = start;
        loop {
            let next_seq = tip.map_or(1, |t| t.seq + 1);
            let Some(cands) = pool.get(&next_seq) else {
                break;
            };
            let Some(c) = cands
                .iter()
                .filter(|c| links(c, tip.as_ref()) && allowed(c))
                .min_by_key(|c| c.id)
            else {
                break;
            };
            out.push(c.id);
            tip = Some(ChainTip {
                seq: c.seq,
                id: c.id,
                hlc: c.hlc,
            });
        }
        out
    }

    /// Apply one counted change. False if an earlier-applied change took the same delivery but
    /// comes later in the order (the caller then rebuilds).
    fn apply(&mut self, c: &OpenedChange) -> bool {
        let key = c.order_key();
        if let Some(d) = &c.payload.from_delivery {
            let d = d.key();
            match self.deliveries.get(&d) {
                Some(taken) if *taken < key || self.base.deliveries.contains_key(&d) => {
                    return true
                }
                Some(taken) if *taken == key => return true,
                Some(_) => return false,
                None => {
                    self.deliveries.insert(d, key);
                }
            }
        }
        if c.payload.min_reader > self.reader_version {
            self.pending.insert(c.id);
            return true;
        }
        self.store.apply_ops(&c.payload.ops, c.hlc, &c.device);
        true
    }

    fn rebuild(&mut self) {
        self.store = self.base.store.clone();
        self.deliveries = self.base.deliveries.clone();
        self.pending.clear();
        let devices: Vec<DeviceId> = self.pool.keys().cloned().collect();
        self.chains = devices
            .iter()
            .map(|d| (d.clone(), self.chain_for(d)))
            .collect();
        let mut all: Vec<OpenedChange> = self
            .chains
            .iter()
            .flat_map(|(d, ids)| ids.iter().map(|id| self.find(d, id).clone()))
            .collect();
        all.sort_by_key(|c| c.order_key());
        for c in &all {
            let applied = self.apply(c);
            debug_assert!(applied, "in order, the first taker always comes first");
        }
    }

    /// Counted changes in the total order: for apps whose rules need the order itself.
    pub fn ordered(&self) -> Vec<&OpenedChange> {
        let mut all: Vec<&OpenedChange> = self
            .chains
            .iter()
            .flat_map(|(d, ids)| ids.iter().map(move |id| self.find(d, id)))
            .collect();
        all.sort_by_key(|c| c.order_key());
        all
    }

    pub fn store(&self) -> &RecordStore {
        &self.store
    }

    /// Changes held because they need a newer reader (the app shows "update needed").
    pub fn pending(&self) -> &BTreeSet<ChangeId> {
        &self.pending
    }

    /// Per device, the last counted change (base included).
    pub fn tips(&self) -> BTreeMap<DeviceId, ChainTip> {
        let mut out = self.base.covers.clone();
        for (d, ids) in &self.chains {
            if let Some(id) = ids.last() {
                let c = self.find(d, id);
                out.insert(
                    d.clone(),
                    ChainTip {
                        seq: c.seq,
                        id: c.id,
                        hlc: c.hlc,
                    },
                );
            }
        }
        out
    }

    /// A base for a snapshot of the current state.
    pub fn to_base(&self) -> Base {
        Base {
            store: self.store.clone(),
            deliveries: self.deliveries.clone(),
            covers: self.tips(),
            member_head: Some(self.view.head()),
        }
    }

    /// Devices that signed two different changes at the same place in their own chain.
    pub fn forks(&self) -> Vec<(DeviceId, u64, Vec<ChangeId>)> {
        let mut out = vec![];
        for (d, seqs) in &self.pool {
            for (s, cs) in seqs {
                let mut by_prev: BTreeMap<Option<ChangeId>, Vec<ChangeId>> = BTreeMap::new();
                for c in cs {
                    by_prev.entry(c.prev).or_default().push(c.id);
                }
                for ids in by_prev.into_values().filter(|v| v.len() > 1) {
                    out.push((d.clone(), *s, ids));
                }
            }
        }
        out
    }

    /// A hash of the state (store and taken deliveries): equal on devices that agree.
    pub fn state_hash(&self) -> Hash32 {
        Hash32::of(&serde_json::to_vec(&(&self.store, &self.deliveries)).expect("state serializes"))
    }
}
