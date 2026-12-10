//! The transport-agnostic sync state machine (design 01 §4.1, §4.2): one side describes what it
//! holds ([`Heads`]), the other computes what to send ([`plan`]), and the first applies it
//! ([`apply`]). The same exchange runs device ↔ relay, relay ↔ relay and device ↔ device on the
//! LAN. Applying is idempotent: a batch applied twice changes nothing the second time.
//!
//! [`apply`] checks everything a relay checks (it uses the same functions as
//! [`crate::relay_view`]) except quotas, which bind at the relay a sender posts to.

use crate::chain::{extend_line, EntryBody, Genesis, MemberFork, MemberView};
use crate::change::{check_clock, check_link, verify_change, VerifiedChange};
use crate::error::{Error, Result};
use crate::hlc::check_not_ahead;
use crate::ids::{DeviceId, EntryId, Hash32};
use crate::inbox::{verify_delivery, VerifiedDelivery};
use crate::store::{LocalStore, StoredChange};
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What one side holds. Sent as `hello` / `have`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Heads {
    pub has_genesis: bool,
    /// Ids of the member entries held (the chain is small: a few per device).
    pub member_entries: BTreeSet<EntryId>,
    /// Per device, the highest seq held.
    pub devices: BTreeMap<DeviceId, u64>,
    /// How far this side has read the other side's delivery queue.
    pub inbox_cursor: u64,
}

/// Compute `store`'s heads; `inbox_cursor` is the caller's position in the peer's queue.
pub fn heads(store: &impl LocalStore, inbox_cursor: u64) -> Result<Heads> {
    let mut member_entries = BTreeSet::new();
    for c in store.member_entries()? {
        member_entries.insert(Hash32(c.signed_hash()?));
    }
    Ok(Heads {
        has_genesis: store.genesis()?.is_some(),
        member_entries,
        devices: store.tips()?.into_iter().map(|(d, t)| (d, t.seq)).collect(),
        inbox_cursor,
    })
}

/// Where `peer` is behind `reference`: per device, `(reference seq, peer seq)`, plus member
/// entries the peer lacks. A device compares a relay's heads against its own chain (which it
/// knows for itself), against another relay's and against LAN peers' heads: a relay serving an
/// old state (rollback) or hiding a member's changes (withholding) shows up here (§9.4, §9.5).
pub fn behind(peer: &Heads, reference: &Heads) -> (BTreeMap<DeviceId, (u64, u64)>, Vec<EntryId>) {
    let devices = reference
        .devices
        .iter()
        .filter_map(|(d, s)| {
            let p = peer.devices.get(d).copied().unwrap_or(0);
            (p < *s).then(|| (d.clone(), (*s, p)))
        })
        .collect();
    let entries = reference
        .member_entries
        .difference(&peer.member_entries)
        .copied()
        .collect();
    (devices, entries)
}

/// What one side sends.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Batch {
    pub genesis: Option<Genesis>,
    pub member_entries: Vec<Claim>,
    /// Per device in seq order, so each links to one before it or to one the peer has.
    pub changes: Vec<Claim>,
    /// `(position in the sender's queue, delivery)`.
    pub deliveries: Vec<(u64, Claim)>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.genesis.is_none()
            && self.member_entries.is_empty()
            && self.changes.is_empty()
            && self.deliveries.is_empty()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_changes: usize,
    pub max_deliveries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_changes: 1000,
            max_deliveries: 1000,
        }
    }
}

/// What to send to a peer whose heads are `peer`.
pub fn plan(store: &impl LocalStore, peer: &Heads, limits: Limits) -> Result<Batch> {
    let mut b = Batch::default();
    if !peer.has_genesis {
        b.genesis = store.genesis()?;
    }
    for c in store.member_entries()? {
        if !peer.member_entries.contains(&Hash32(c.signed_hash()?)) {
            b.member_entries.push(c);
        }
    }
    for d in store.tips()?.keys() {
        let room = limits.max_changes.saturating_sub(b.changes.len());
        if room == 0 {
            break;
        }
        let after = peer.devices.get(d).copied().unwrap_or(0);
        b.changes.extend(
            store
                .changes_after(d, after, room)?
                .into_iter()
                .map(|c| c.claim),
        );
    }
    b.deliveries = store.deliveries_after(peer.inbox_cursor, limits.max_deliveries)?;
    Ok(b)
}

/// One object that was not taken, and why.
#[derive(Clone, Debug)]
pub struct Rejected {
    pub what: &'static str,
    pub id: String,
    pub reason: String,
}

/// What [`apply`] did.
pub struct Applied {
    /// The member view after the new entries (resolve it once, use it everywhere).
    pub view: MemberView,
    pub new_entries: Vec<EntryId>,
    /// New changes, verified (payloads still sealed), in the order they were stored.
    pub new_changes: Vec<VerifiedChange>,
    pub new_deliveries: Vec<VerifiedDelivery>,
    pub duplicates: usize,
    /// The highest queue position seen: store it as the next `inbox_cursor` for this peer.
    pub inbox_cursor: u64,
    /// `(device, seq)` places where a second, different change was stored: evidence of a fork.
    pub forks: Vec<(DeviceId, u64)>,
    /// Member entries that do not extend the member line this store holds (D5): not stored,
    /// no effect on `view`. Evidence that the peer showed another version of the member list
    /// (or, at a relay, that a device raced another and must re-create its entry). Each is also
    /// in `rejected` with the reason [`FORK_REASON`].
    pub member_forks: Vec<MemberFork>,
    pub rejected: Vec<Rejected>,
}

/// The `Rejected::reason` of a member entry that does not extend the line.
pub const FORK_REASON: &str = "not the head: does not extend the member line held";

/// Where a batch comes from, which decides how old a member entry may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ingress {
    /// Straight from a device: a relay taking a push, or a device taking a LAN peer's batch.
    /// Member entries must be within 5 minutes of `now`
    /// ([`crate::relay_view::check_member_entry_fresh`]).
    Pushed,
    /// Already admitted by a relay: a device pulling from a relay, relay-to-relay replication.
    /// Member entries of any age are taken.
    Replicated,
}

/// Apply a batch from a peer. `my_cursor` is this side's current position in the peer's queue.
pub fn apply(
    store: &mut impl LocalStore,
    batch: &Batch,
    ingress: Ingress,
    my_cursor: u64,
    now: u64,
) -> Result<Applied> {
    // Genesis: taken once; a different one is a different space.
    let genesis = match (store.genesis()?, &batch.genesis) {
        (Some(g), Some(theirs)) if g != *theirs => return Err(Error::WrongSpace),
        (Some(g), _) => g,
        (None, Some(g)) => {
            g.verify()?;
            store.put_genesis(g)?;
            g.clone()
        }
        (None, None) => return Err(Error::Gap),
    };
    let mut rejected = vec![];
    // Member entries: first the cheap time checks, then the line rule.
    let held = store.member_entries()?;
    let held_ids: BTreeSet<EntryId> = held
        .iter()
        .filter_map(|c| c.signed_hash().ok().map(Hash32))
        .collect();
    let mut fresh = vec![];
    for c in &batch.member_entries {
        let Ok(id) = c.signed_hash().map(Hash32) else {
            continue;
        };
        if held_ids.contains(&id) || fresh.iter().any(|(i, _)| *i == id) {
            continue;
        }
        let timely = match ingress {
            Ingress::Pushed => crate::relay_view::check_member_entry_fresh(c, now),
            Ingress::Replicated => serde_json::from_slice::<EntryBody>(&unb64(&c.body)?)
                .map_err(Error::from)
                .and_then(|b| check_not_ahead(b.at_hlc.ms(), now)),
        };
        match timely {
            Ok(()) => fresh.push((id, c.clone())),
            Err(err) => rejected.push(Rejected {
                what: "member entry",
                id: id.to_b64(),
                reason: err.to_string(),
            }),
        }
    }
    // One line (D5): only entries that extend the line held are stored; others are forks.
    let fresh: Vec<Claim> = fresh.into_iter().map(|(_, c)| c).collect();
    let line = extend_line(&genesis, &held, &fresh)?;
    let mut new_entries = vec![];
    for (id, c) in &line.added {
        store.put_member_entry(*id, c)?;
        new_entries.push(*id);
    }
    for (id, reason) in &line.refused {
        rejected.push(Rejected {
            what: "member entry",
            id: id.to_b64(),
            reason: reason.clone(),
        });
    }
    for f in &line.forks {
        rejected.push(Rejected {
            what: "member entry",
            id: f.id.to_b64(),
            reason: FORK_REASON.into(),
        });
    }
    let member_forks = line.forks;
    let view = line.view;

    // Changes: per device in seq order.
    let mut incoming: Vec<&Claim> = batch.changes.iter().collect();
    let key = |c: &Claim| -> (String, u64) {
        let seq = unb64(&c.body)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.get("seq").and_then(|s| s.as_u64()))
            .unwrap_or(u64::MAX);
        (c.signer.clone(), seq)
    };
    incoming.sort_by_key(|c| key(c));
    let mut new_changes = vec![];
    let mut duplicates = 0;
    let mut forks = vec![];
    for c in incoming {
        let res = (|| -> Result<Option<VerifiedChange>> {
            let id = crate::change::change_id(c)?;
            if store.change(&id)?.is_some() {
                return Ok(None);
            }
            let vc = verify_change(&view, c, false)?;
            check_clock(&vc, now)?;
            let prev = match vc.body.prev {
                None => None,
                Some(p) => match store.change(&p)? {
                    Some(s) if s.device == vc.body.device => Some(s.tip()),
                    Some(_) => return Err(Error::Chain("prev is another device's change")),
                    None => return Err(Error::Gap),
                },
            };
            check_link(prev.as_ref(), &vc)?;
            let filled = store
                .changes_after(&vc.body.device, vc.body.seq - 1, 1)?
                .iter()
                .any(|s| s.seq == vc.body.seq);
            if filled {
                forks.push((vc.body.device.clone(), vc.body.seq));
            }
            store.put_change(&StoredChange::from(&vc))?;
            Ok(Some(vc))
        })();
        match res {
            Ok(Some(vc)) => new_changes.push(vc),
            Ok(None) => duplicates += 1,
            Err(err) => rejected.push(Rejected {
                what: "change",
                id: c
                    .signed_hash()
                    .map(|h| Hash32(h).to_b64())
                    .unwrap_or_default(),
                reason: err.to_string(),
            }),
        }
    }

    // Deliveries.
    let mut new_deliveries = vec![];
    let mut cursor = my_cursor;
    for (pos, c) in &batch.deliveries {
        cursor = cursor.max(*pos);
        match verify_delivery(&view, c, now, false) {
            Ok(d) => {
                if store.put_delivery(&d.reference(), c)?.is_some() {
                    new_deliveries.push(d);
                } else {
                    duplicates += 1;
                }
            }
            Err(err) => rejected.push(Rejected {
                what: "delivery",
                id: c.signer.clone(),
                reason: err.to_string(),
            }),
        }
    }
    Ok(Applied {
        view,
        new_entries,
        new_changes,
        new_deliveries,
        duplicates,
        inbox_cursor: cursor,
        forks,
        member_forks,
        rejected,
    })
}
