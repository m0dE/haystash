#![allow(dead_code)]
//! Builders shared by the integration tests.

use haystash_ledger::pricing::PriceList;
use haystash_ledger::settlement::{PlatformTerms, SurplusPreference};
use haystash_ledger::usage::{AuditRecord, EpochInfo, Holder, TierPrices, UsageRecord, WorkRecord};
use haystash_ledger::*;
use std::collections::BTreeMap;

pub const T0: Timestamp = Timestamp(1_800_000_000);

pub fn region() -> Region {
    Region::new("eu-west")
}

pub fn epoch(id: u64) -> EpochInfo {
    EpochInfo {
        id,
        start: T0.plus_days(30 * id),
        end: T0.plus_days(30 * (id + 1)),
    }
}

/// A space's usage. Quantities in micro-units.
#[allow(clippy::too_many_arguments)]
pub fn usage(
    epoch: u64,
    space: &str,
    platform: &str,
    coordinator: &str,
    space_months: Qty,
    stored: Qty,
    hot: Qty,
    cold: Qty,
    relay: Qty,
    repair: Qty,
) -> UsageRecord {
    UsageRecord {
        epoch,
        coordinator: CoordinatorId::new(coordinator),
        platform: PlatformId::new(platform),
        space: SpaceId::new(space),
        region: region(),
        space_months,
        stored_gb_months: stored,
        hot_gb_months: hot,
        cold_gb_months: cold,
        relay_gb: relay,
        repair_gb: repair,
    }
}

/// The design's typical space (§3.1), with repair rounded to 0.2 GB.
pub fn typical(epoch: u64, space: &str, platform: &str, coordinator: &str) -> UsageRecord {
    usage(
        epoch,
        space,
        platform,
        coordinator,
        Qty::units(1),
        Qty::milli(500),
        Qty::milli(750),
        Qty::milli(1_500),
        Qty::units(1),
        Qty::milli(200),
    )
}

pub fn op_work(epoch: u64, op: &str, tier: Tier, units: Qty) -> WorkRecord {
    WorkRecord {
        epoch,
        holder: Holder::Operator(OperatorId::new(op)),
        region: region(),
        tier,
        units,
    }
}

pub fn light_work(epoch: u64, platform: &str, node: &str, site: &str, units: Qty) -> WorkRecord {
    WorkRecord {
        epoch,
        holder: Holder::LightNode {
            platform: PlatformId::new(platform),
            node: NodeId::new(node),
            site: SpaceId::new(site),
        },
        region: region(),
        tier: Tier::Cold,
        units,
    }
}

pub fn audits(epoch: u64, auditor: PartyId, n: u64) -> AuditRecord {
    AuditRecord {
        epoch,
        auditor,
        audits: n,
    }
}

/// The tier prices implied by the design's value price (§3.4 overage = tier prices).
pub fn value_prices() -> TierPrices {
    TierPrices::uniform(
        &region(),
        Usd::cents(24),
        Usd::cents(10),
        Usd::cents(10),
        Usd::cents(10),
    )
}

pub fn terms(platforms: &[&str]) -> BTreeMap<PlatformId, PlatformTerms> {
    platforms
        .iter()
        .map(|p| {
            (
                PlatformId::new(*p),
                PlatformTerms {
                    list: PriceList::default(),
                    surplus: SurplusPreference::CarryForward,
                },
            )
        })
        .collect()
}
