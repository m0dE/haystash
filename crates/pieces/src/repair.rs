//! Segment health and the lazy repair planner (design 01 §6.2, §6.4, §7.2; D3).
//!
//! Healthy pieces are those not known to be gone: `Ok` and `Offline` (offline is not lost;
//! office PCs are off at night). Repair is due at `trigger` (22 for 10-of-30) or fewer healthy
//! pieces. With that trigger a segment that has not yet been repaired (23 healthy at worst)
//! survives the loss of two whole groups of 6.

use crate::coding::Code;
use crate::hash::H32;
use crate::placement::{place, Placement, PlacementRequest, SpreadParams};
use crate::registry::{ListEntry, NodeList};
use serde::{Deserialize, Serialize};

/// What the coordinator knows of one piece index.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum PieceState {
    /// Passed its last audit and reachable.
    Ok,
    /// Holder not reachable now but not declared lost.
    Offline,
    /// Holder declared lost (missed audits past the timeout, or left).
    Lost,
    /// Proven wrong by an audit or a failed root check.
    Corrupt,
    /// Never placed (under-spread placement left it out).
    Unplaced,
}

impl PieceState {
    pub fn is_healthy(self) -> bool {
        matches!(self, PieceState::Ok | PieceState::Offline)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct RepairParams {
    /// Repair when healthy pieces are at or below this.
    pub trigger: u16,
}

impl RepairParams {
    /// 22 for 10-of-30 (D3). For other codes: `k + ceil(3 (n − k) / 5)`, which keeps the same
    /// share of the spare pieces (12 of 20) in reserve.
    pub fn for_code(code: Code) -> RepairParams {
        let spare = (code.n - code.k) as u32;
        RepairParams {
            trigger: code.k + (3 * spare).div_ceil(5) as u16,
        }
    }
}

impl Default for RepairParams {
    fn default() -> Self {
        RepairParams::for_code(Code::DEFAULT)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Health {
    /// More healthy pieces than the trigger: nothing to do (lazy).
    Healthy,
    /// At or below the trigger, more than `k` healthy: repair.
    RepairDue,
    /// Exactly `k` healthy: every remaining piece is needed. Repair now, first in the queue.
    Critical,
    /// Fewer than `k` healthy: cannot be rebuilt from pieces. Restore from the hot tier or a
    /// member device and cut it again.
    Unrecoverable,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct HealthReport {
    pub healthy: u16,
    /// Pieces reachable right now (`Ok`).
    pub reachable: u16,
    pub health: Health,
}

/// Classify a segment from the state of each index.
pub fn classify(code: Code, states: &[PieceState], params: &RepairParams) -> HealthReport {
    let healthy = states.iter().filter(|s| s.is_healthy()).count() as u16;
    let reachable = states.iter().filter(|s| **s == PieceState::Ok).count() as u16;
    let health = if healthy < code.k {
        Health::Unrecoverable
    } else if healthy == code.k {
        Health::Critical
    } else if healthy <= params.trigger {
        Health::RepairDue
    } else {
        Health::Healthy
    };
    HealthReport {
        healthy,
        reachable,
        health,
    }
}

/// One piece as the planner sees it.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct PieceHealth {
    pub index: u16,
    pub state: PieceState,
    pub on_anchor: bool,
}

/// What to do for one segment.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RepairPlan {
    pub report: HealthReport,
    /// Indices to rebuild and place anew (every unhealthy index). Empty when no repair is due.
    pub rebuild: Vec<u16>,
    /// The `k` pieces to fetch, reachable ones first, anchors before light nodes.
    pub sources: Vec<u16>,
    /// Fewer than `k` are reachable now: collect sources over time as offline holders come
    /// back (pieces never change, so this is safe).
    pub wait_for_offline: bool,
    /// Only `k` remain: do this repair before any other, and keep every remaining holder from
    /// draining or deleting until it is done.
    pub urgent: bool,
    /// Indices whose holders must not drain or delete until the repair is done.
    pub pin: Vec<u16>,
}

/// Plan the repair of one segment.
pub fn plan_repair(code: Code, pieces: &[PieceHealth], params: &RepairParams) -> RepairPlan {
    let mut states = vec![PieceState::Unplaced; code.n as usize];
    for p in pieces {
        if let Some(s) = states.get_mut(p.index as usize) {
            *s = p.state;
        }
    }
    let report = classify(code, &states, params);
    let mut plan = RepairPlan {
        report,
        rebuild: vec![],
        sources: vec![],
        wait_for_offline: false,
        urgent: false,
        pin: vec![],
    };
    if matches!(report.health, Health::Healthy | Health::Unrecoverable) {
        return plan;
    }
    let anchor_of = |i: u16| pieces.iter().any(|p| p.index == i && p.on_anchor);
    plan.rebuild = (0..code.n)
        .filter(|&i| !states[i as usize].is_healthy())
        .collect();
    let mut healthy: Vec<u16> = (0..code.n)
        .filter(|&i| states[i as usize].is_healthy())
        .collect();
    // Reachable first, then anchors first, then by index.
    healthy.sort_by_key(|&i| (states[i as usize] != PieceState::Ok, !anchor_of(i), i));
    plan.sources = healthy.iter().copied().take(code.k as usize).collect();
    plan.wait_for_offline = report.reachable < code.k;
    if report.health == Health::Critical {
        plan.urgent = true;
        plan.pin = healthy;
    }
    plan
}

/// Place the indices a plan rebuilds, holding every other current holder fixed (sticky). This
/// is the same rule [`crate::placement::locate`] replays, so the result is recomputable.
#[allow(clippy::too_many_arguments)]
pub fn place_repair(
    plan: &RepairPlan,
    holders: &[Option<ListEntry>],
    list: &NodeList,
    beacon: &H32,
    req: &PlacementRequest,
    params: &SpreadParams,
    n: u16,
) -> Placement {
    let fixed: Vec<(u16, ListEntry)> = holders
        .iter()
        .enumerate()
        .filter(|(i, _)| !plan.rebuild.contains(&(*i as u16)))
        .filter_map(|(i, h)| h.clone().map(|e| (i as u16, e)))
        .collect();
    place(list, beacon, req, params, n, &fixed, &plan.rebuild)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(ok: usize, offline: usize, lost: usize) -> Vec<PieceHealth> {
        let mut v = Vec::new();
        for i in 0..30u16 {
            let s = if (i as usize) < ok {
                PieceState::Ok
            } else if (i as usize) < ok + offline {
                PieceState::Offline
            } else if (i as usize) < ok + offline + lost {
                PieceState::Lost
            } else {
                PieceState::Unplaced
            };
            v.push(PieceHealth {
                index: i,
                state: s,
                on_anchor: i % 5 == 0,
            });
        }
        v
    }

    #[test]
    fn trigger_is_22_for_10_of_30() {
        assert_eq!(RepairParams::default().trigger, 22);
        let p = RepairParams::default();
        let c = Code::DEFAULT;
        assert_eq!(
            plan_repair(c, &states(23, 0, 7), &p).report.health,
            Health::Healthy
        );
        let due = plan_repair(c, &states(20, 2, 8), &p);
        assert_eq!(due.report.health, Health::RepairDue);
        assert_eq!(due.rebuild, (22..30).collect::<Vec<u16>>());
        assert_eq!(due.sources.len(), 10);
        assert!(!due.urgent && !due.wait_for_offline);
        // Offline pieces are not rebuilt and are not counted lost.
        assert_eq!(
            plan_repair(c, &states(5, 20, 5), &p).report.health,
            Health::Healthy
        );
    }

    #[test]
    fn exactly_k_is_urgent_and_pins_every_holder() {
        let p = RepairParams::default();
        let plan = plan_repair(Code::DEFAULT, &states(6, 4, 20), &p);
        assert_eq!(plan.report.health, Health::Critical);
        assert!(plan.urgent && plan.wait_for_offline);
        assert_eq!(plan.pin.len(), 10);
        assert_eq!(plan.rebuild.len(), 20);
        let lost = plan_repair(Code::DEFAULT, &states(9, 0, 21), &p);
        assert_eq!(lost.report.health, Health::Unrecoverable);
        assert!(lost.rebuild.is_empty());
    }
}
