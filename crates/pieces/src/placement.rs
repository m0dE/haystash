//! Placement by rendezvous hashing under the spread rule (design 01 §5.4, §5.5; D3, D4).
//!
//! For each piece index, the nodes of the cell are ranked by
//! `sha256(beacon_E ‖ blind id ‖ index ‖ node id)` and the first node that breaks no cap is
//! taken. Indices `0..anchor_pieces` go to anchors only. Every input is public in epoch E, so
//! anyone can recompute the result ([`verify_placement`], [`locate`]).
//!
//! Some rules are absolute and never relaxed: a node holds at most one piece of a segment, only
//! `Active` light nodes and anchors with room take pieces, never a node of the space's own site,
//! and never outside the requested region. The caps are the spread rule. When the list cannot
//! meet them (an early network: one platform, one operator), the result is **under-spread**:
//! a first pass places every piece it can without breaking any cap, and the rest are then either
//! placed with the most even spread possible, with every cap they break listed
//! ([`UnderSpreadPolicy::FillEvenly`]), or left unplaced with the caps that blocked them
//! ([`UnderSpreadPolicy::LeaveUnplaced`]). A cap is never broken without being reported.

use crate::error::{Error, Result};
use crate::hash::{dhash, H32};
use crate::recut::SegmentState;
use crate::registry::{ListEntry, NodeKind, NodeList, NodeStatus, DEFAULT_RELEASE_SLOTS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The spread rule's numbers (D3). All are parameters; the defaults are the decision sheet's.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct SpreadParams {
    /// Indices `0..anchor_pieces` are placed on anchors only (at least 6 on anchors).
    pub anchor_pieces: u16,
    /// Most pieces per "who vouches" group (platform or operator).
    pub group_cap: u16,
    /// Most pieces per internet provider.
    pub isp_cap: u16,
    /// Most pieces per release slot.
    pub slot_cap: u16,
    /// Most pieces per customer site.
    pub site_cap: u16,
    /// Number of release slots.
    pub release_slots: u16,
}

impl Default for SpreadParams {
    fn default() -> Self {
        SpreadParams {
            anchor_pieces: 6,
            group_cap: 6,
            isp_cap: 6,
            slot_cap: 3,
            site_cap: 1,
            release_slots: DEFAULT_RELEASE_SLOTS,
        }
    }
}

/// What to do with pieces that cannot be placed without breaking a cap.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "kebab-case")]
pub enum UnderSpreadPolicy {
    /// Place them with the most even spread possible and report every cap broken (D3: early
    /// networks keep all 30 pieces, with anchors carrying the excess).
    #[default]
    FillEvenly,
    /// Leave them unplaced and report the caps that blocked them.
    LeaveUnplaced,
}

/// Per-segment inputs to placement besides the node list and the beacon.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PlacementRequest {
    pub blind: H32,
    pub piece_size: u64,
    /// The space's own customer site: its nodes never hold the space's pieces.
    pub own_site: Option<String>,
    /// Data residency: only nodes in this region (§7.5).
    pub region: Option<String>,
    /// Strict residency: anchors only (§7.5).
    pub anchors_only: bool,
    pub policy: UnderSpreadPolicy,
}

/// The caps of the spread rule.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum Cap {
    /// Platform ∪ operator ("who vouches").
    Group,
    Isp,
    ReleaseSlot,
    Site,
    /// At least `anchor_pieces` pieces on anchors (a minimum, not a cap).
    AnchorMinimum,
}

/// One cap broken: in dimension `cap`, group `group` holds `count` pieces against `limit`.
/// For [`Cap::AnchorMinimum`], `count` is the anchors holding pieces and `limit` the minimum.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct CapBreach {
    pub cap: Cap,
    pub group: String,
    pub count: u16,
    pub limit: u16,
}

/// One piece placed. `breaches` is empty for a legal assignment.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Assignment {
    pub index: u16,
    pub node: String,
    pub breaches: Vec<CapBreach>,
}

/// Why a piece was not placed.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Unplaced {
    /// Every eligible node would break these caps (policy `LeaveUnplaced`).
    Blocked { index: u16, caps: Vec<Cap> },
    /// No eligible node is left at all (too few active nodes with room, region or site rules).
    NoEligibleNode { index: u16 },
}

impl Unplaced {
    pub fn index(&self) -> u16 {
        match self {
            Unplaced::Blocked { index, .. } | Unplaced::NoEligibleNode { index } => *index,
        }
    }
}

/// The outcome of placing some indices of a segment with one epoch's node list.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Placement {
    pub epoch: u64,
    pub assignments: Vec<Assignment>,
    pub unplaced: Vec<Unplaced>,
    /// Caps this node list cannot meet for a full segment whatever the placement (too few
    /// groups in that dimension, or too few anchors).
    pub unsatisfiable: Vec<Cap>,
}

impl Placement {
    /// Fully spread: every requested index placed and no cap broken.
    pub fn is_full(&self) -> bool {
        self.unplaced.is_empty() && self.assignments.iter().all(|a| a.breaches.is_empty())
    }

    /// Under-spread: the reported, countable state of D3 (not an error).
    pub fn is_under_spread(&self) -> bool {
        !self.is_full()
    }

    /// Every cap broken by an assignment or that blocked a piece.
    pub fn unmet_caps(&self) -> BTreeSet<Cap> {
        let mut s: BTreeSet<Cap> = self
            .assignments
            .iter()
            .flat_map(|a| a.breaches.iter().map(|b| b.cap))
            .collect();
        for u in &self.unplaced {
            if let Unplaced::Blocked { caps, .. } = u {
                s.extend(caps.iter().copied());
            }
        }
        s
    }

    pub fn node_for(&self, index: u16) -> Option<&str> {
        self.assignments
            .iter()
            .find(|a| a.index == index)
            .map(|a| a.node.as_str())
    }

    /// `(index, node)` pairs, sorted by index.
    pub fn pairs(&self) -> Vec<(u16, String)> {
        let mut v: Vec<(u16, String)> = self
            .assignments
            .iter()
            .map(|a| (a.index, a.node.clone()))
            .collect();
        v.sort();
        v
    }
}

/// The rendezvous score of a node for one piece index.
pub fn rank_score(beacon: &H32, blind: &H32, index: u16, node: &str) -> H32 {
    dhash(
        "haystash-placement:v3",
        &[&beacon.0, &blind.0, &index.to_be_bytes(), node.as_bytes()],
    )
}

#[derive(Default)]
struct Counts {
    group: HashMap<String, u16>,
    isp: HashMap<String, u16>,
    slot: HashMap<u16, u16>,
    site: HashMap<String, u16>,
    used: HashSet<String>,
}

impl Counts {
    fn add(&mut self, e: &ListEntry) {
        *self.group.entry(e.group.clone()).or_default() += 1;
        *self.isp.entry(e.isp.clone()).or_default() += 1;
        *self.slot.entry(e.release_slot).or_default() += 1;
        if let Some(s) = &e.site {
            *self.site.entry(s.clone()).or_default() += 1;
        }
        self.used.insert(e.node.clone());
    }

    /// The caps `e` would break if it took one more piece.
    fn breaches(&self, e: &ListEntry, p: &SpreadParams) -> Vec<CapBreach> {
        let mut out = Vec::new();
        let mut check = |cap: Cap, group: String, now: u16, limit: u16| {
            if now + 1 > limit {
                out.push(CapBreach {
                    cap,
                    group,
                    count: now + 1,
                    limit,
                });
            }
        };
        check(
            Cap::Group,
            e.group.clone(),
            *self.group.get(&e.group).unwrap_or(&0),
            p.group_cap,
        );
        check(
            Cap::Isp,
            e.isp.clone(),
            *self.isp.get(&e.isp).unwrap_or(&0),
            p.isp_cap,
        );
        check(
            Cap::ReleaseSlot,
            e.release_slot.to_string(),
            *self.slot.get(&e.release_slot).unwrap_or(&0),
            p.slot_cap,
        );
        if let Some(s) = &e.site {
            check(
                Cap::Site,
                s.clone(),
                *self.site.get(s).unwrap_or(&0),
                p.site_cap,
            );
        }
        out
    }
}

fn overflow(b: &[CapBreach]) -> u32 {
    b.iter()
        .map(|x| x.count.saturating_sub(x.limit) as u32)
        .sum()
}

fn eligible<'a>(list: &'a NodeList, req: &PlacementRequest) -> Vec<&'a ListEntry> {
    list.entries
        .iter()
        .filter(|e| {
            e.status == NodeStatus::Active
                && matches!(e.kind, NodeKind::Light | NodeKind::Anchor)
                && e.capacity >= req.piece_size
                && (!req.anchors_only || e.kind == NodeKind::Anchor)
                && req.region.as_ref().is_none_or(|r| &e.region == r)
                && (e.site.is_none() || e.site != req.own_site)
        })
        .collect()
}

fn unsatisfiable(cands: &[&ListEntry], n: u16, p: &SpreadParams) -> Vec<Cap> {
    let need = |cap: u16| (n as usize).div_ceil(cap.max(1) as usize);
    let distinct =
        |f: &dyn Fn(&ListEntry) -> String| cands.iter().map(|e| f(e)).collect::<HashSet<_>>().len();
    let mut out = Vec::new();
    if distinct(&|e| e.group.clone()) < need(p.group_cap) {
        out.push(Cap::Group);
    }
    if distinct(&|e| e.isp.clone()) < need(p.isp_cap) {
        out.push(Cap::Isp);
    }
    if distinct(&|e| e.release_slot.to_string()) < need(p.slot_cap) {
        out.push(Cap::ReleaseSlot);
    }
    // Nodes without a site (anchors) are unlimited by the site cap; each site takes `site_cap`.
    let unsited = cands.iter().filter(|e| e.site.is_none()).count();
    let sites = cands
        .iter()
        .filter_map(|e| e.site.clone())
        .collect::<HashSet<_>>()
        .len();
    if unsited + sites * (p.site_cap as usize) < n as usize {
        out.push(Cap::Site);
    }
    let anchors = cands.iter().filter(|e| e.kind == NodeKind::Anchor).count();
    if anchors < p.anchor_pieces.min(n) as usize {
        out.push(Cap::AnchorMinimum);
    }
    out
}

/// Place `indices` of a segment of `n` pieces with `list` and `beacon`. `fixed` are pieces that
/// already sit somewhere (sticky placement: they do not move) and count toward every cap.
pub fn place(
    list: &NodeList,
    beacon: &H32,
    req: &PlacementRequest,
    params: &SpreadParams,
    n: u16,
    fixed: &[(u16, ListEntry)],
    indices: &[u16],
) -> Placement {
    let cands = eligible(list, req);
    let mut counts = Counts::default();
    for (_, e) in fixed {
        counts.add(e);
    }
    let fixed_idx: HashSet<u16> = fixed.iter().map(|f| f.0).collect();
    let todo: Vec<u16> = indices
        .iter()
        .copied()
        .filter(|i| *i < n && !fixed_idx.contains(i))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let ranked = |index: u16| -> Vec<&ListEntry> {
        let mut v: Vec<(H32, &ListEntry)> = cands
            .iter()
            .map(|e| (rank_score(beacon, &req.blind, index, &e.node), *e))
            .collect();
        v.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.node.cmp(&b.1.node)));
        v.into_iter().map(|x| x.1).collect()
    };

    let mut assignments = Vec::new();
    let mut rest = Vec::new();
    // Pass 1: first fit in rank order that breaks no cap.
    for &i in &todo {
        let want_anchor = i < params.anchor_pieces;
        let pick = ranked(i).into_iter().find(|e| {
            !counts.used.contains(&e.node)
                && (!want_anchor || e.kind == NodeKind::Anchor)
                && counts.breaches(e, params).is_empty()
        });
        match pick {
            Some(e) => {
                counts.add(e);
                assignments.push(Assignment {
                    index: i,
                    node: e.node.clone(),
                    breaches: vec![],
                });
            }
            None => rest.push(i),
        }
    }

    // Pass 2: the pieces no node could take legally. Least total overflow wins, rank breaks
    // ties, so groups fill up evenly.
    let mut unplaced = Vec::new();
    for i in rest {
        let want_anchor = i < params.anchor_pieces;
        let r = ranked(i);
        let best = |anchors_only: bool| {
            r.iter()
                .filter(|e| !counts.used.contains(&e.node))
                .filter(|e| !anchors_only || e.kind == NodeKind::Anchor)
                .map(|e| (*e, counts.breaches(e, params)))
                .min_by_key(|(_, b)| overflow(b))
        };
        let mut choice = best(want_anchor);
        if choice.is_none() && want_anchor {
            choice = best(false).map(|(e, mut b)| {
                let anchors = assignments
                    .iter()
                    .filter(|a| {
                        list.get(&a.node)
                            .is_some_and(|e: &ListEntry| e.kind == NodeKind::Anchor)
                    })
                    .count()
                    + fixed
                        .iter()
                        .filter(|f| f.1.kind == NodeKind::Anchor)
                        .count();
                b.push(CapBreach {
                    cap: Cap::AnchorMinimum,
                    group: "anchors".into(),
                    count: anchors as u16,
                    limit: params.anchor_pieces,
                });
                (e, b)
            });
        }
        match (choice, req.policy) {
            (None, _) => unplaced.push(Unplaced::NoEligibleNode { index: i }),
            (Some((e, b)), UnderSpreadPolicy::FillEvenly) => {
                counts.add(e);
                assignments.push(Assignment {
                    index: i,
                    node: e.node.clone(),
                    breaches: b,
                });
            }
            (Some((_, b)), UnderSpreadPolicy::LeaveUnplaced) => {
                let caps: BTreeSet<Cap> = b.iter().map(|x| x.cap).collect();
                unplaced.push(Unplaced::Blocked {
                    index: i,
                    caps: caps.into_iter().collect(),
                })
            }
        }
    }
    assignments.sort_by_key(|a| a.index);
    unplaced.sort_by_key(|u| u.index());
    Placement {
        epoch: list.epoch,
        assignments,
        unplaced,
        unsatisfiable: unsatisfiable(&cands, n, params),
    }
}

/// Recompute a placement independently and compare it with a claimed `(index, node)` list.
#[allow(clippy::too_many_arguments)]
pub fn verify_placement(
    list: &NodeList,
    beacon: &H32,
    req: &PlacementRequest,
    params: &SpreadParams,
    n: u16,
    fixed: &[(u16, ListEntry)],
    indices: &[u16],
    claimed: &[(u16, String)],
) -> Result<Placement> {
    let p = place(list, beacon, req, params, n, fixed, indices);
    let mut c = claimed.to_vec();
    c.sort();
    if p.pairs() != c {
        return Err(Error::Check("placement does not follow the rule"));
    }
    Ok(p)
}

/// Every cap broken by a segment's holders as a whole (G5: anyone can flag a violation).
pub fn check_caps(holders: &[&ListEntry], params: &SpreadParams) -> Vec<CapBreach> {
    let mut by: BTreeMap<(Cap, String), u16> = BTreeMap::new();
    for e in holders {
        *by.entry((Cap::Group, e.group.clone())).or_default() += 1;
        *by.entry((Cap::Isp, e.isp.clone())).or_default() += 1;
        *by.entry((Cap::ReleaseSlot, e.release_slot.to_string()))
            .or_default() += 1;
        if let Some(s) = &e.site {
            *by.entry((Cap::Site, s.clone())).or_default() += 1;
        }
    }
    let limit = |c: Cap| match c {
        Cap::Group => params.group_cap,
        Cap::Isp => params.isp_cap,
        Cap::ReleaseSlot => params.slot_cap,
        Cap::Site => params.site_cap,
        Cap::AnchorMinimum => 0,
    };
    let mut out: Vec<CapBreach> = by
        .into_iter()
        .filter(|((c, _), n)| *n > limit(*c))
        .map(|((cap, group), count)| CapBreach {
            cap,
            group,
            count,
            limit: limit(cap),
        })
        .collect();
    let anchors = holders
        .iter()
        .filter(|e| e.kind == NodeKind::Anchor)
        .count() as u16;
    if anchors < params.anchor_pieces {
        out.push(CapBreach {
            cap: Cap::AnchorMinimum,
            group: "anchors".into(),
            count: anchors,
            limit: params.anchor_pieces,
        });
    }
    out
}

/// Old node lists and beacons by epoch, as kept by coordinators and anchors (§5.6).
pub trait EpochLists {
    fn list(&self, epoch: u64) -> Option<&NodeList>;
    fn beacon(&self, epoch: u64) -> Option<H32>;
}

impl EpochLists for BTreeMap<u64, (NodeList, H32)> {
    fn list(&self, epoch: u64) -> Option<&NodeList> {
        self.get(&epoch).map(|x| &x.0)
    }
    fn beacon(&self, epoch: u64) -> Option<H32> {
        self.get(&epoch).map(|x| x.1)
    }
}

/// Where every piece of a segment is, computed from its placement history (sticky placement):
/// each step is recomputed with the node list of its own epoch, with the pieces not moved by
/// that step held fixed. Lookup is a computation, not a question to someone. `None` for an
/// index that was never placed.
pub fn locate(
    state: &SegmentState,
    req: &PlacementRequest,
    params: &SpreadParams,
    lists: &dyn EpochLists,
) -> Result<Vec<Option<ListEntry>>> {
    let n = state.code.n;
    let mut holders: Vec<Option<ListEntry>> = vec![None; n as usize];
    for step in &state.history {
        let (Some(list), Some(beacon)) = (lists.list(step.epoch), lists.beacon(step.epoch)) else {
            return Err(Error::Invalid(format!(
                "no node list or beacon for epoch {}",
                step.epoch
            )));
        };
        let moving: HashSet<u16> = step.indices.iter().copied().collect();
        let fixed: Vec<(u16, ListEntry)> = holders
            .iter()
            .enumerate()
            .filter(|(i, _)| !moving.contains(&(*i as u16)))
            .filter_map(|(i, h)| h.clone().map(|e| (i as u16, e)))
            .collect();
        let p = place(list, &beacon, req, params, n, &fixed, &step.indices);
        for &i in &step.indices {
            holders[i as usize] = p.node_for(i).and_then(|node| list.get(node)).cloned();
        }
    }
    Ok(holders)
}

/// The anchors that keep a space's head: the top `count` (7 by design) active anchors by
/// rendezvous on the space id alone, so the head can be found knowing only the space id
/// (§3.10).
pub fn head_holders<'a>(space: &str, list: &'a NodeList, count: usize) -> Vec<&'a ListEntry> {
    let mut v: Vec<(H32, &ListEntry)> = list
        .entries
        .iter()
        .filter(|e| e.kind == NodeKind::Anchor && e.status == NodeStatus::Active)
        .map(|e| {
            (
                dhash("haystash-head:v1", &[space.as_bytes(), e.node.as_bytes()]),
                e,
            )
        })
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.0));
    v.into_iter().take(count).map(|x| x.1).collect()
}
