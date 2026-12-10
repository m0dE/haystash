//! Bonds and penalties in dollars (design 02 §8). Before Phase 4 a bond is a dollar deposit
//! held by the credit issuer; a penalty is a plain accounting entry driven by an evidence id
//! supplied from outside. This module computes amounts; [`crate::ledger::Ledger`] books them.

use crate::error::{LedgerError, Result};
use crate::ids::{EvidenceId, PartyId, PlatformId};
use crate::money::{Rounding, Usd};
use crate::params::BondParams;
use serde::{Deserialize, Serialize};

/// What a bond is for, with the size inputs of its rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BondRole {
    Relay,
    Anchor {
        committed_tb: u64,
    },
    Coordinator {
        spaces: u64,
    },
    /// A platform's bond for its light nodes.
    PlatformLightNodes {
        light_nodes: u64,
    },
}

/// The bond required for a role.
pub fn required_bond(role: BondRole, p: &BondParams) -> Result<Usd> {
    let per = |base: Usd, unit: Usd, n: u64| -> Result<Usd> {
        let extra = i64::try_from(n)
            .ok()
            .and_then(|n| unit.0.checked_mul(n))
            .ok_or(LedgerError::Overflow)?;
        base.checked_add(Usd(extra))
    };
    match role {
        BondRole::Relay => Ok(p.relay),
        BondRole::Anchor { committed_tb } => per(p.anchor_base, p.anchor_per_tb, committed_tb),
        BondRole::Coordinator { spaces } => {
            per(p.coordinator_base, p.coordinator_per_space, spaces)
        }
        BondRole::PlatformLightNodes { light_nodes } => {
            per(p.platform_base, p.platform_per_light_node, light_nodes)
        }
    }
}

/// A fault proved by signed evidence (formats in design 01).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    /// Failed audits beyond tolerance: 0.1% of the bond per failure plus 2× repair cost.
    FailedAudits {
        failures_above_tolerance: u64,
        repair_cost: Usd,
    },
    /// Two conflicting signed statements: 25% of the bond, and removal.
    Equivocation,
    /// A settlement report contradicted by signed receipts: 3× the misreported amount plus
    /// 10% of the bond.
    FalseReport { misreported: Usd },
    /// Left without a graceful exit: the repair cost of all pieces held.
    UngracefulExit { repair_cost: Usd },
    /// More than 5% of a platform's light nodes failed together: repair cost, charged to the
    /// platform's bond.
    LightNodeMassFailure { repair_cost: Usd },
}

/// A penalty to apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Penalty {
    /// Each evidence id can be used once.
    pub evidence: EvidenceId,
    pub offender: PartyId,
    pub fault: Fault,
    /// Who does (or did) the repair and is paid the repair cost first.
    pub repairer: Option<PartyId>,
    /// SLA credits owed to affected platforms, paid second, in the order given.
    pub sla_claims: Vec<(PlatformId, Usd)>,
    /// Who submitted the evidence; receives a capped share.
    pub reporter: Option<PartyId>,
}

/// How a penalty is taken from the bond and where it goes (design 02 §8, in order):
/// repair costs, SLA credits, the reporter's capped share, then the rest is forfeited
/// (held apart, never to the treasury).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PenaltyOutcome {
    /// What the rule asks for before the bond limit.
    pub assessed: Usd,
    /// What is actually taken: `min(assessed, bond)`.
    pub cut: Usd,
    pub to_repairer: Usd,
    pub sla: Vec<(PlatformId, Usd)>,
    pub to_reporter: Usd,
    pub forfeited: Usd,
    /// The offender is to be removed (equivocation).
    pub remove: bool,
}

/// Work out a penalty against a bond of `bond` dollars.
pub fn assess(pen: &Penalty, bond: Usd, p: &BondParams) -> Result<PenaltyOutcome> {
    let bond = bond.max(Usd::ZERO);
    let (assessed, repair, remove) = match &pen.fault {
        Fault::FailedAudits {
            failures_above_tolerance,
            repair_cost,
        } => {
            // Saturating: the cut is limited by the bond below, so a penalty too large to hold
            // is simply "the whole bond". An overflow error here would let the offender
            // escape the penalty altogether.
            let per = bond.mul_bps(p.audit_failure_cut, Rounding::Down)?;
            let n = i64::try_from(*failures_above_tolerance).unwrap_or(i64::MAX);
            let cuts = per.0.saturating_mul(n);
            let multiple = i64::try_from(p.audit_repair_multiple).unwrap_or(i64::MAX);
            let rep = repair_cost.0.saturating_mul(multiple);
            (Usd(cuts.saturating_add(rep)), *repair_cost, false)
        }
        Fault::Equivocation => (
            bond.mul_bps(p.equivocation_cut, Rounding::Down)?,
            Usd::ZERO,
            true,
        ),
        Fault::FalseReport { misreported } => {
            let multiple = i64::try_from(p.false_report_multiple).unwrap_or(i64::MAX);
            let m = misreported.0.saturating_mul(multiple);
            (
                Usd(m.saturating_add(bond.mul_bps(p.false_report_cut, Rounding::Down)?.0)),
                Usd::ZERO,
                false,
            )
        }
        Fault::UngracefulExit { repair_cost } => (*repair_cost, *repair_cost, false),
        Fault::LightNodeMassFailure { repair_cost } => {
            if !matches!(pen.offender, PartyId::Platform(_)) {
                return Err(LedgerError::Bond(
                    "light-node mass failure is charged to a platform".into(),
                ));
            }
            (*repair_cost, *repair_cost, false)
        }
    };
    for (_, a) in &pen.sla_claims {
        if a.is_negative() {
            return Err(LedgerError::Negative("SLA claim".into()));
        }
    }
    if assessed.is_negative() || repair.is_negative() {
        return Err(LedgerError::Negative("penalty".into()));
    }
    if !repair.is_zero() && pen.repairer.is_none() {
        return Err(LedgerError::Bond(
            "a repair cost needs a repairer to pay".into(),
        ));
    }
    if let Fault::FalseReport { misreported } = &pen.fault {
        if misreported.is_negative() {
            return Err(LedgerError::Negative("misreported amount".into()));
        }
    }
    // Nothing cut from a bond goes back to its own holder: a repairer, reporter or SLA
    // claimant that is the offender itself gets nothing, and that share is forfeited.
    let is_offender = |p: &PartyId| p == &pen.offender;
    let cut = assessed.min(bond);
    let mut left = cut;
    let to_repairer = if pen.repairer.as_ref().is_some_and(is_offender) {
        Usd::ZERO
    } else {
        repair.min(left)
    };
    left = left.checked_sub(to_repairer)?;
    let mut sla = Vec::new();
    for (plat, claim) in &pen.sla_claims {
        if is_offender(&PartyId::Platform(plat.clone())) {
            continue;
        }
        let a = (*claim).min(left);
        left = left.checked_sub(a)?;
        if !a.is_zero() {
            sla.push((plat.clone(), a));
        }
    }
    let to_reporter = if pen.reporter.as_ref().is_some_and(|r| !is_offender(r)) {
        cut.mul_bps(p.reporter_share, Rounding::Down)?
            .min(p.reporter_cap)
            .min(left)
    } else {
        Usd::ZERO
    };
    left = left.checked_sub(to_reporter)?;
    Ok(PenaltyOutcome {
        assessed,
        cut,
        to_repairer,
        sla,
        to_reporter,
        forfeited: left,
        remove,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bond_sizes() {
        let p = BondParams::default();
        assert_eq!(
            required_bond(BondRole::Anchor { committed_tb: 8 }, &p).unwrap(),
            Usd::dollars(14_000)
        );
        assert_eq!(
            required_bond(BondRole::PlatformLightNodes { light_nodes: 1_710 }, &p).unwrap(),
            Usd::cents(142_750)
        );
    }

    #[test]
    fn penalty_order_and_cap() {
        let p = BondParams::default();
        let pen = Penalty {
            evidence: EvidenceId::new("ev-1"),
            offender: PartyId::operator("op"),
            fault: Fault::FalseReport {
                misreported: Usd::dollars(100),
            },
            repairer: None,
            sla_claims: vec![(PlatformId::new("pms"), Usd::dollars(50))],
            reporter: Some(PartyId::operator("watcher")),
        };
        let o = assess(&pen, Usd::dollars(10_000), &p).unwrap();
        assert_eq!(o.cut, Usd::dollars(1_300));
        assert_eq!(o.sla, vec![(PlatformId::new("pms"), Usd::dollars(50))]);
        assert_eq!(o.to_reporter, Usd::dollars(130));
        assert_eq!(o.forfeited, Usd::dollars(1_120));
        // A bond smaller than the penalty limits the cut.
        let o = assess(&pen, Usd::dollars(200), &p).unwrap();
        assert_eq!(o.cut, Usd::dollars(200));
    }
}
