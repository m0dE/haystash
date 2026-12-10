//! The Phase 3 gate (D10) as a check on plain numbers: at least 3 independent operators, at
//! least $25,000 a month in fees, no platform above 40% of them, and six months of metering
//! that matched an independent recount to within 1%.

use crate::ids::PlatformId;
use crate::money::{Bps, Usd};
use crate::params::GateParams;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The figures the gate looks at, for one recent month.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phase3Evidence {
    pub independent_operators: u32,
    /// Fees per platform over the month (see [`crate::ledger::Ledger::fees_by_platform`]).
    pub monthly_fees: BTreeMap<PlatformId, Usd>,
    /// Consecutive months whose recounts were within tolerance.
    pub clean_metering_months: u32,
}

/// The gate's verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub passed: bool,
    pub total_fees: Usd,
    pub largest_platform_share: Bps,
    pub failures: Vec<String>,
}

/// The largest platform's share of fees.
pub fn concentration(fees: &BTreeMap<PlatformId, Usd>) -> Bps {
    let total: i128 = fees.values().map(|u| u.0.max(0) as i128).sum();
    let max = fees.values().map(|u| u.0.max(0) as i128).max().unwrap_or(0);
    Bps::of_u128(max as u128, total as u128)
}

pub fn phase3_gate(e: &Phase3Evidence, p: &GateParams) -> GateResult {
    let total = Usd::saturating_sum(e.monthly_fees.values().copied());
    let share = concentration(&e.monthly_fees);
    let mut failures = Vec::new();
    if e.independent_operators < p.min_independent_operators {
        failures.push(format!(
            "{} independent operators, need {}",
            e.independent_operators, p.min_independent_operators
        ));
    }
    if total < p.min_monthly_fees {
        failures.push(format!("fees {total} a month, need {}", p.min_monthly_fees));
    }
    if share > p.max_platform_share {
        failures.push(format!(
            "largest platform has {} bps of fees, limit {}",
            share.0, p.max_platform_share.0
        ));
    }
    if e.clean_metering_months < p.min_clean_metering_months {
        failures.push(format!(
            "{} months of clean metering, need {}",
            e.clean_metering_months, p.min_clean_metering_months
        ));
    }
    GateResult {
        passed: failures.is_empty(),
        total_fees: total,
        largest_platform_share: share,
        failures,
    }
}
