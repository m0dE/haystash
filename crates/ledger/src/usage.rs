//! What the coordinator files each epoch: usage per space, work per holder, audits per
//! auditor. These are the only inputs to settlement besides prices and parameters.
//!
//! The ledger has no notion of epoch length: quantities are already pro-rated by the
//! coordinator (a daily epoch files about 1/30 of a space-month per space, for example).

use crate::error::{LedgerError, Result};
use crate::ids::{
    CoordinatorId, NodeId, OperatorId, PartyId, PlatformId, Region, SpaceId, Tier, Timestamp,
};
use crate::market::RoundOutcome;
use crate::money::{Qty, Usd};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The settlement period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochInfo {
    pub id: u64,
    /// Start of the epoch. Price lists are looked up at this time.
    pub start: Timestamp,
    pub end: Timestamp,
}

/// One space's usage in one epoch, as filed by its coordinator. Quantities are in
/// micro-units of the unit in the field name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UsageRecord {
    pub epoch: u64,
    pub coordinator: CoordinatorId,
    pub platform: PlatformId,
    pub space: SpaceId,
    pub region: Region,
    /// Share of a month the space was active (1.0 for a whole month).
    pub space_months: Qty,
    /// Sealed data stored (before copies or coding), GB-months. Used for the allowance.
    pub stored_gb_months: Qty,
    /// Hot copies held for this space, GB-months (all copies counted).
    pub hot_gb_months: Qty,
    /// Cold pieces held for this space, GB-months (all pieces counted).
    pub cold_gb_months: Qty,
    /// Relay traffic for this space, GB. Used for the traffic allowance.
    pub relay_gb: Qty,
    /// Repair work for this space's segments, GB rebuilt.
    pub repair_gb: Qty,
}

impl UsageRecord {
    /// The quantity of a tier's unit used by this space.
    pub fn tier_qty(&self, tier: Tier) -> Qty {
        match tier {
            Tier::Hot => self.hot_gb_months,
            Tier::Cold => self.cold_gb_months,
            Tier::Relay => self.relay_gb,
            Tier::Repair => self.repair_gb,
        }
    }
}

/// Who did the work.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holder {
    /// A staked operator (relay, anchor, repairer).
    Operator(OperatorId),
    /// A light node: its earnings are booked to its platform. `site` is the space whose
    /// member device runs the node (for the per-space rebate on the invoice CSV).
    LightNode {
        platform: PlatformId,
        node: NodeId,
        site: SpaceId,
    },
}

/// Work done by one holder in one region and tier in one epoch. Several records for the
/// same holder, region and tier are added together.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WorkRecord {
    pub epoch: u64,
    pub holder: Holder,
    pub region: Region,
    pub tier: Tier,
    pub units: Qty,
}

/// Audit challenges checked by one auditor (a coordinator or a peer operator).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AuditRecord {
    pub epoch: u64,
    pub auditor: PartyId,
    pub audits: u64,
}

/// Everything filed for one epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementInput {
    pub epoch: EpochInfo,
    pub usage: Vec<UsageRecord>,
    pub work: Vec<WorkRecord>,
    pub audits: Vec<AuditRecord>,
}

impl SettlementInput {
    /// Check epochs, uniqueness and the light-node tier rule.
    pub fn validate(&self) -> Result<()> {
        let e = self.epoch.id;
        if self.epoch.end < self.epoch.start {
            return Err(LedgerError::InvalidInput(
                "epoch ends before it starts".into(),
            ));
        }
        let mut spaces = BTreeSet::new();
        for u in &self.usage {
            if u.epoch != e {
                return Err(LedgerError::InvalidInput(format!(
                    "usage for epoch {} in epoch {e}",
                    u.epoch
                )));
            }
            if !spaces.insert(&u.space) {
                return Err(LedgerError::InvalidInput(format!(
                    "two usage records for space {}",
                    u.space
                )));
            }
        }
        for w in &self.work {
            if w.epoch != e {
                return Err(LedgerError::InvalidInput(format!(
                    "work for epoch {} in epoch {e}",
                    w.epoch
                )));
            }
            if matches!(w.holder, Holder::LightNode { .. }) && w.tier != Tier::Cold {
                return Err(LedgerError::InvalidInput(
                    "light nodes hold the cold tier only".into(),
                ));
            }
        }
        for a in &self.audits {
            if a.epoch != e {
                return Err(LedgerError::InvalidInput(format!(
                    "audits for epoch {} in epoch {e}",
                    a.epoch
                )));
            }
            // Auditors are coordinators or peer operators (design 02 F8). A platform cannot be
            // paid for operator work, so a report paying one could never be booked.
            if matches!(a.auditor, PartyId::Platform(_)) {
                return Err(LedgerError::InvalidInput(
                    "a platform cannot be paid as an auditor".into(),
                ));
            }
        }
        Ok(())
    }

    /// A copy with every list in canonical order, so the digest does not depend on the order
    /// records were filed in.
    pub fn canonical(&self) -> SettlementInput {
        let mut c = self.clone();
        c.usage.sort();
        c.work.sort();
        c.audits.sort();
        c
    }
}

/// One region and tier's price for the epoch, per whole unit.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TierPrice {
    pub region: Region,
    pub tier: Tier,
    pub price: Usd,
}

/// The operator prices in force for an epoch: one per region and tier (from the week's
/// [`RoundOutcome`]s).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierPrices(Vec<TierPrice>);

impl TierPrices {
    pub fn new(mut v: Vec<TierPrice>) -> Result<TierPrices> {
        v.sort();
        for w in v.windows(2) {
            if w[0].region == w[1].region && w[0].tier == w[1].tier {
                return Err(LedgerError::InvalidInput(format!(
                    "two prices for {} {}",
                    w[0].region, w[0].tier
                )));
            }
        }
        if v.iter().any(|p| p.price.is_negative()) {
            return Err(LedgerError::InvalidInput("negative tier price".into()));
        }
        Ok(TierPrices(v))
    }

    pub fn from_outcomes(outcomes: &[RoundOutcome]) -> Result<TierPrices> {
        TierPrices::new(
            outcomes
                .iter()
                .map(|o| TierPrice {
                    region: o.region.clone(),
                    tier: o.tier,
                    price: o.price,
                })
                .collect(),
        )
    }

    /// The same prices for every tier of one region (convenience for tests and Phase 2).
    pub fn uniform(region: &Region, hot: Usd, cold: Usd, relay: Usd, repair: Usd) -> TierPrices {
        TierPrices::new(
            [
                (Tier::Hot, hot),
                (Tier::Cold, cold),
                (Tier::Relay, relay),
                (Tier::Repair, repair),
            ]
            .into_iter()
            .map(|(tier, price)| TierPrice {
                region: region.clone(),
                tier,
                price,
            })
            .collect(),
        )
        .expect("four distinct tiers")
    }

    pub fn get(&self, region: &Region, tier: Tier) -> Result<Usd> {
        self.0
            .iter()
            .find(|p| &p.region == region && p.tier == tier)
            .map(|p| p.price)
            .ok_or_else(|| LedgerError::MissingTierPrice {
                region: region.to_string(),
                tier: tier.to_string(),
            })
    }

    pub fn entries(&self) -> &[TierPrice] {
        &self.0
    }
}

/// Where usage filed for spaces and work filed for holders disagree, per region and tier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeteringMismatch {
    pub region: Region,
    pub tier: Tier,
    pub usage: Qty,
    pub work: Qty,
}

/// Compare, per region and tier, what spaces used with what holders were credited for.
/// In honest metering the two are equal; any difference is listed.
pub fn check_metering(input: &SettlementInput) -> Result<Vec<MeteringMismatch>> {
    let mut usage: BTreeMap<(Region, Tier), Qty> = BTreeMap::new();
    let mut work: BTreeMap<(Region, Tier), Qty> = BTreeMap::new();
    for u in &input.usage {
        for t in Tier::ALL {
            let e = usage.entry((u.region.clone(), t)).or_default();
            *e = e.checked_add(u.tier_qty(t))?;
        }
    }
    for w in &input.work {
        let e = work.entry((w.region.clone(), w.tier)).or_default();
        *e = e.checked_add(w.units)?;
    }
    let keys: BTreeSet<_> = usage.keys().chain(work.keys()).cloned().collect();
    Ok(keys
        .into_iter()
        .filter_map(|k| {
            let u = usage.get(&k).copied().unwrap_or_default();
            let w = work.get(&k).copied().unwrap_or_default();
            (u != w).then_some(MeteringMismatch {
                region: k.0,
                tier: k.1,
                usage: u,
                work: w,
            })
        })
        .collect())
}
