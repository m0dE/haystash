//! Every placeholder number of design 02 that this crate uses, in one place.
//!
//! `Default` gives the design's placeholder values. Nothing in the crate hard-codes these
//! numbers; it reads them from here, so the owner (or governance) can change them by changing
//! one struct.

use crate::error::{LedgerError, Result};
use crate::money::{Bps, Ratio, Usd};
use serde::{Deserialize, Serialize};

/// The published split of what platforms pay (design 02 §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Split {
    /// Share for operators (relays, anchors, repairers, light nodes). Placeholder 75%.
    pub operators: Bps,
    /// Share for coordinators and auditors together. Placeholder 10%.
    pub coordination_and_audit: Bps,
    /// Protocol fee to the treasury. Placeholder 15%.
    pub protocol_fee: Bps,
    /// Part of `coordination_and_audit` that goes to coordinators; the rest goes to auditors.
    /// Placeholder 2/3 (the $0.04 of $0.06 in design 02 §2.2).
    pub coordinator_part: Ratio,
}

impl Default for Split {
    fn default() -> Self {
        Split {
            operators: Bps(7_500),
            coordination_and_audit: Bps(1_000),
            protocol_fee: Bps(1_500),
            coordinator_part: Ratio::new(2, 3),
        }
    }
}

impl Split {
    pub fn validate(&self) -> Result<()> {
        let total = self.operators.0 as u64
            + self.coordination_and_audit.0 as u64
            + self.protocol_fee.0 as u64;
        if total != Bps::WHOLE as u64 {
            return Err(LedgerError::InvalidParams(format!(
                "split must add up to 10000 bps, got {total}"
            )));
        }
        self.coordinator_part.validate("coordinator_part")
    }
}

/// Settlement parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementParams {
    pub split: Split,
    /// Light-node earnings may offset at most this share of a platform's own gross bill.
    /// Placeholder 50% (design 02 §6).
    pub offset_cap: Bps,
    /// Share of gross platform charges set aside, out of the treasury's take, as the
    /// price-lock reserve. Placeholder 2% (design 02 §7.4).
    pub price_lock_reserve: Bps,
}

impl Default for SettlementParams {
    fn default() -> Self {
        SettlementParams {
            split: Split::default(),
            offset_cap: Bps(5_000),
            price_lock_reserve: Bps(200),
        }
    }
}

impl SettlementParams {
    pub fn validate(&self) -> Result<()> {
        self.split.validate()?;
        if self.price_lock_reserve.0 > self.split.protocol_fee.0 {
            return Err(LedgerError::InvalidParams(
                "price-lock reserve cannot exceed the protocol fee".into(),
            ));
        }
        Ok(())
    }
}

/// Market parameters (design 02 §7, D7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketParams {
    /// Target share of offered capacity in use. Placeholder 70%.
    pub target_utilisation: Bps,
    /// Most the price may move in one week. Placeholder 10%.
    pub max_weekly_move: Bps,
    /// Posted mode leaves the price alone while utilisation is inside this band
    /// (design 02 §7.2: raise above 75%, lower below 60%).
    pub posted_dead_band_low: Bps,
    pub posted_dead_band_high: Bps,
    /// Independent operator groups needed before the auction may run. Placeholder 5.
    pub min_independent_operators: usize,
    /// No group may hold more than this share of capacity for the auction to run.
    /// Placeholder one third.
    pub max_group_share: Ratio,
    /// Weights of the quality score inputs.
    pub quality_weight_audit: u32,
    pub quality_weight_uptime: u32,
}

impl Default for MarketParams {
    fn default() -> Self {
        MarketParams {
            target_utilisation: Bps(7_000),
            max_weekly_move: Bps(1_000),
            posted_dead_band_low: Bps(6_000),
            posted_dead_band_high: Bps(7_500),
            min_independent_operators: 5,
            max_group_share: Ratio::new(1, 3),
            quality_weight_audit: 1,
            quality_weight_uptime: 1,
        }
    }
}

impl MarketParams {
    pub fn validate(&self) -> Result<()> {
        if self.target_utilisation.0 == 0 || self.target_utilisation.0 > Bps::WHOLE {
            return Err(LedgerError::InvalidParams("target utilisation".into()));
        }
        if self.max_weekly_move.0 >= Bps::WHOLE {
            return Err(LedgerError::InvalidParams("max weekly move".into()));
        }
        if self.posted_dead_band_low > self.posted_dead_band_high {
            return Err(LedgerError::InvalidParams("posted dead band".into()));
        }
        if self.quality_weight_audit as u64 + self.quality_weight_uptime as u64 == 0 {
            return Err(LedgerError::InvalidParams("quality weights".into()));
        }
        self.max_group_share.validate("max_group_share")
    }
}

/// Price list and credit rules (design 02 §4, §7.4, §9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditParams {
    /// Notice before a price list change takes effect. Placeholder 60 days.
    pub price_change_notice_days: u64,
    /// Minimum time between two price list changes ("at most once a quarter"). 90 days.
    pub price_change_min_interval_days: u64,
    /// Length of a price lock. One year.
    pub price_lock_days: u64,
    /// Deepest volume discount allowed. Placeholder 30% (design 02 §9).
    pub max_discount: Bps,
    /// Smallest prepaid pack. Placeholder $1,000.
    pub min_prepaid_pack: Usd,
    /// Purchased credits lapse this long after the account's last use. Placeholder 24 months.
    pub purchased_lapse_days: u64,
    /// Promotional (and SLA) credits expire this long after they are granted. 12 months.
    pub promotional_expiry_days: u64,
    /// Earned (light-node) credits expire this long after they are earned. 24 months.
    pub earned_expiry_days: u64,
    /// Unused purchased credits are refundable for this long after purchase. 12 months.
    pub refund_window_days: u64,
    /// Overdue this long: new writes stop. Placeholder 30 days.
    pub writes_stop_after_days: u64,
    /// Overdue this long: spaces go read-only. Placeholder 90 days.
    pub read_only_after_days: u64,
    /// Data is never deleted for non-payment while overdue less than this. Placeholder 180 days.
    pub deletion_protected_days: u64,
}

impl Default for CreditParams {
    fn default() -> Self {
        CreditParams {
            price_change_notice_days: 60,
            price_change_min_interval_days: 90,
            price_lock_days: 365,
            max_discount: Bps(3_000),
            min_prepaid_pack: Usd::dollars(1_000),
            purchased_lapse_days: 730,
            promotional_expiry_days: 365,
            earned_expiry_days: 730,
            refund_window_days: 365,
            writes_stop_after_days: 30,
            read_only_after_days: 90,
            deletion_protected_days: 180,
        }
    }
}

impl CreditParams {
    /// A discount above 100% would underflow the purchase check; the standing states must
    /// come in their stated order (grace, writes stopped, read-only, deletion protection
    /// ends), or a platform could skip a step.
    pub fn validate(&self) -> Result<()> {
        if self.max_discount.0 > Bps::WHOLE {
            return Err(LedgerError::InvalidParams("max discount above 100%".into()));
        }
        if !(self.writes_stop_after_days <= self.read_only_after_days
            && self.read_only_after_days <= self.deletion_protected_days)
        {
            return Err(LedgerError::InvalidParams(
                "writes stop, read-only and deletion protection must come in that order".into(),
            ));
        }
        Ok(())
    }
}

/// Bonds and penalties in dollars (design 02 §8). All placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BondParams {
    pub relay: Usd,
    pub anchor_base: Usd,
    pub anchor_per_tb: Usd,
    pub coordinator_base: Usd,
    pub coordinator_per_space: Usd,
    pub platform_base: Usd,
    pub platform_per_light_node: Usd,
    /// Cut per failed audit above tolerance, as a share of the bond. 0.1%.
    pub audit_failure_cut: Bps,
    /// Multiple of the repair cost added to the audit-failure cut. 2×.
    pub audit_repair_multiple: u64,
    /// Equivocation cut. 25%.
    pub equivocation_cut: Bps,
    /// False report: this multiple of the amount misreported... 3×
    pub false_report_multiple: u64,
    /// ...plus this share of the bond. 10%.
    pub false_report_cut: Bps,
    /// Share of a cut that goes to whoever submitted the evidence. 10%.
    pub reporter_share: Bps,
    /// Cap on the reporter's share per incident (design: "capped"; the number is ours).
    pub reporter_cap: Usd,
    /// Days between asking to withdraw a bond and receiving it. Placeholder 28.
    pub unbonding_days: u64,
}

impl Default for BondParams {
    fn default() -> Self {
        BondParams {
            relay: Usd::dollars(5_000),
            anchor_base: Usd::dollars(10_000),
            anchor_per_tb: Usd::dollars(500),
            coordinator_base: Usd::dollars(50_000),
            coordinator_per_space: Usd::dollars(1),
            platform_base: Usd::dollars(1_000),
            platform_per_light_node: Usd::cents(25),
            audit_failure_cut: Bps(10),
            audit_repair_multiple: 2,
            equivocation_cut: Bps(2_500),
            false_report_multiple: 3,
            false_report_cut: Bps(1_000),
            reporter_share: Bps(1_000),
            reporter_cap: Usd::dollars(1_000),
            unbonding_days: 28,
        }
    }
}

/// The Phase 3 gate (D10). All placeholders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateParams {
    pub min_independent_operators: u32,
    pub min_monthly_fees: Usd,
    /// No platform above this share of fees.
    pub max_platform_share: Bps,
    /// Months of metering that matched an independent recount.
    pub min_clean_metering_months: u32,
    /// "Matches to within 1%".
    pub recount_tolerance: Bps,
}

impl Default for GateParams {
    fn default() -> Self {
        GateParams {
            min_independent_operators: 3,
            min_monthly_fees: Usd::dollars(25_000),
            max_platform_share: Bps(4_000),
            min_clean_metering_months: 6,
            recount_tolerance: Bps(100),
        }
    }
}

/// All parameters together.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    pub settlement: SettlementParams,
    pub market: MarketParams,
    pub credits: CreditParams,
    pub bonds: BondParams,
    pub gate: GateParams,
}

impl Params {
    pub fn validate(&self) -> Result<()> {
        self.settlement.validate()?;
        self.market.validate()?;
        self.credits.validate()
    }
}
