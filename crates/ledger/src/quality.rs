//! Quality score (design 02 §7.2): places in posted mode go to the best operators, not the
//! cheapest. Inputs are plain data measured elsewhere (audits by the coordinator, uptime by
//! probes); this module only combines them.

use crate::money::Bps;
use crate::params::MarketParams;
use serde::{Deserialize, Serialize};

/// Measured inputs for one operator over one scoring period.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityInputs {
    pub audits_passed: u64,
    pub audits_total: u64,
    /// Seconds the operator was reachable in the period.
    pub uptime_secs: u64,
    pub period_secs: u64,
}

impl QualityInputs {
    /// Audit pass rate. An operator never audited gets a neutral 50%, so that newcomers can be
    /// given places (and so be audited) without outranking proven operators.
    pub fn audit_rate(&self) -> Bps {
        if self.audits_total == 0 {
            return Bps(Bps::WHOLE / 2);
        }
        Bps::of_u128(
            self.audits_passed.min(self.audits_total) as u128,
            self.audits_total as u128,
        )
    }

    /// Share of the period online. A zero-length period counts as 0.
    pub fn uptime(&self) -> Bps {
        Bps::of_u128(
            self.uptime_secs.min(self.period_secs) as u128,
            self.period_secs as u128,
        )
    }

    /// Weighted mean of the two rates, in basis points, rounded down. Always 0..=10,000.
    pub fn score(&self, params: &MarketParams) -> Bps {
        let wa = params.quality_weight_audit as u128;
        let wu = params.quality_weight_uptime as u128;
        let total = wa + wu;
        if total == 0 {
            return Bps(0);
        }
        let s = (self.audit_rate().0 as u128 * wa + self.uptime().0 as u128 * wu) / total;
        Bps(s as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn score_is_weighted_mean() {
        let p = MarketParams::default();
        let q = QualityInputs {
            audits_passed: 98,
            audits_total: 100,
            uptime_secs: 90,
            period_secs: 100,
        };
        assert_eq!(q.score(&p), Bps(9_400));
        assert_eq!(QualityInputs::default().audit_rate(), Bps(5_000));
        assert_eq!(QualityInputs::default().score(&p), Bps(2_500));
    }
}
