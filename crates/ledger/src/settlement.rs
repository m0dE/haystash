//! Epoch settlement (design 02 §2, §3.4, §6, §7.3): from usage, work, audits and prices,
//! compute what each platform owes, what each operator, coordinator and auditor is owed, the
//! light-node netting, and the treasury's share.
//!
//! # The rule, in order
//!
//! 1. **Charges.** Each space is charged from its platform's price list (bundled price plus
//!    overage). `C` is the sum over all platforms (the gross).
//! 2. **Pools.** `C` is split by the published split: operator pool (75%), coordination and
//!    audit pool (10%), protocol fee (15%). Each pool is rounded down.
//! 3. **Operators** (including light nodes) are owed `units × tier price` for the region and
//!    tier, each line rounded down. If the total owed exceeds the operator pool, every line is
//!    scaled down pro rata (rounded down) so operators never receive more than the pool:
//!    no reward without a paying customer, in dollars. If it is less, the unused part of the
//!    pool goes to the treasury (design 02 §7.3: the treasury absorbs the gap).
//! 4. **Coordinators** share their part of the 10% pool pro rata to space-months they
//!    coordinated; **auditors** share the rest pro rata to audits checked.
//! 5. **Light nodes.** A platform's light-node earnings `L` offset its own gross bill, up to
//!    the offset cap (50% of that bill). Earnings above the cap are forfeited to the
//!    treasury. If the offset exceeds the bill (only possible with a cap above 100%), the
//!    surplus is carried forward as earned credits or marked for payout in dollars.
//! 6. **Treasury.** Whatever is left, which always includes the 15% fee pool and all rounding
//!    dust. A slice of `C` (2%) goes to the price-lock reserve out of the treasury's part.
//!
//! **Conservation.** `Σ net_due = Σ payout lines` exactly, where payout lines are staked
//! operators, coordinators, auditors, platform surpluses, treasury and reserve.

use crate::commitment::{payout_root, Hash32};
use crate::error::{LedgerError, Result};
use crate::ids::{CoordinatorId, NodeId, OperatorId, PartyId, PlatformId, Region, SpaceId, Tier};
use crate::money::{Bps, Qty, Rounding, Usd};
use crate::params::SettlementParams;
use crate::pricing::{PriceList, SpaceCharge};
use crate::usage::{EpochInfo, Holder, SettlementInput, TierPrices};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What a platform wants done with a light-node surplus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurplusPreference {
    /// Carry forward as earned credits (the default, design 02 §6).
    #[default]
    CarryForward,
    /// Pay in dollars by bank transfer to the platform's verified account.
    PayOutInDollars,
}

/// A platform's terms for one epoch: its price list and surplus preference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformTerms {
    pub list: PriceList,
    pub surplus: SurplusPreference,
}

/// One space's line: usage and charge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLine {
    pub space: SpaceId,
    pub platform: PlatformId,
    pub coordinator: CoordinatorId,
    pub region: Region,
    pub space_months: Qty,
    pub stored_gb_months: Qty,
    pub relay_gb: Qty,
    pub charge: SpaceCharge,
    /// Earned by light nodes running on this space's PCs (before the platform's cap).
    pub light_node_earned: Usd,
}

/// One platform's line.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformLine {
    pub platform: PlatformId,
    /// `None` when the platform had light-node work but no spaces this epoch.
    pub list: Option<PriceList>,
    pub spaces: u64,
    pub space_months: Qty,
    pub base: Usd,
    pub stored_overage_gb_months: Qty,
    pub stored_overage: Usd,
    pub traffic_overage_gb: Qty,
    pub traffic_overage: Usd,
    /// Gross bill: `base + overages`.
    pub gross: Usd,
    /// Distinct light nodes that earned something.
    pub light_nodes: u64,
    /// Earned by the platform's light nodes (after any operator-pool scaling).
    pub light_node_earned: Usd,
    /// `min(earned, cap × gross)`.
    pub light_node_allowed: Usd,
    /// Applied against the bill: `min(allowed, gross)`.
    pub offset: Usd,
    /// `allowed − offset`: carried forward or paid out per `surplus_preference`.
    pub surplus: Usd,
    pub surplus_preference: SurplusPreference,
    /// `earned − allowed`: above the cap, to the treasury.
    pub forfeited: Usd,
    /// What the platform pays this epoch: `gross − offset`.
    pub net_due: Usd,
}

/// One holder's work in one region and tier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkLine {
    pub holder: Holder,
    pub region: Region,
    pub tier: Tier,
    pub units: Qty,
    pub price: Usd,
    /// `units × price`, rounded down.
    pub owed: Usd,
    /// After pro-rata scaling if the operator pool was short; equal to `owed` otherwise.
    pub paid: Usd,
}

/// Who receives a payout line.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Payee {
    Party(PartyId),
    Treasury,
    PriceLockReserve,
}

/// What a payout line is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayoutKind {
    OperatorWork,
    Coordination,
    Audit,
    LightNodeCarryForward,
    LightNodeDollarPayout,
    ProtocolFee,
    PriceLockReserve,
}

impl PayoutKind {
    pub fn tag(self) -> u8 {
        match self {
            PayoutKind::OperatorWork => 1,
            PayoutKind::Coordination => 2,
            PayoutKind::Audit => 3,
            PayoutKind::LightNodeCarryForward => 4,
            PayoutKind::LightNodeDollarPayout => 5,
            PayoutKind::ProtocolFee => 6,
            PayoutKind::PriceLockReserve => 7,
        }
    }
}

/// One line of the payout list that the commitment covers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PayoutLine {
    pub payee: Payee,
    pub kind: PayoutKind,
    pub amount: Usd,
}

/// Epoch totals. These are also the hooks for settlement layers built on top of this crate:
/// `consumed_gross` is "credits used this epoch, in dollars", `light_node_credits` is the
/// credits booked to platforms, and [`SettlementReport::owed_by_party`] gives the amount owed
/// to each operator, coordinator and auditor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochTotals {
    /// `C`: dollar value of credits consumed, before netting.
    pub consumed_gross: Usd,
    /// What platforms pay after netting: `Σ net_due`.
    pub consumed_net: Usd,
    pub operator_pool: Usd,
    pub coordination_pool: Usd,
    pub protocol_fee_pool: Usd,
    /// All work (staked and light) at tier prices, before scaling.
    pub operators_owed_at_tier_prices: Usd,
    /// True if the operator pool was short and lines were scaled down.
    pub operators_scaled: bool,
    /// All work actually credited (staked and light).
    pub operators_paid: Usd,
    /// Staked operators only.
    pub staked_operators_paid: Usd,
    pub coordinators_paid: Usd,
    pub auditors_paid: Usd,
    pub light_node_earned: Usd,
    /// `L`: light-node earnings booked to platforms (offset plus surplus).
    pub light_node_credits: Usd,
    pub light_node_offset: Usd,
    pub light_node_surplus: Usd,
    pub light_node_forfeited: Usd,
    pub treasury: Usd,
    pub price_lock_reserve: Usd,
}

/// The settlement report for one epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementReport {
    pub epoch: EpochInfo,
    pub params: SettlementParams,
    pub prices: TierPrices,
    /// SHA-256 over the canonical JSON of the input records.
    pub input_digest: Hash32,
    pub platforms: Vec<PlatformLine>,
    pub spaces: Vec<SpaceLine>,
    pub work: Vec<WorkLine>,
    /// Sorted by payee then kind. The commitment's Merkle tree is over this list.
    pub payouts: Vec<PayoutLine>,
    pub totals: EpochTotals,
    /// Largest single platform's share of gross charges (a risk metric, design 02 §9).
    pub largest_platform_share: Bps,
    pub payout_root: Hash32,
    /// `H("haystash-ledger/report/v1" ‖ epoch ‖ payout_root ‖ H(report body))`.
    pub commitment: Hash32,
}

impl SettlementReport {
    /// Amounts owed this epoch to each operator, coordinator and auditor (work, coordination
    /// and audit lines added together). Light-node earnings and platform surpluses are not
    /// included: they are credits for platforms.
    pub fn owed_by_party(&self) -> BTreeMap<PartyId, Usd> {
        let mut m: BTreeMap<PartyId, Usd> = BTreeMap::new();
        for l in &self.payouts {
            if let (
                Payee::Party(p),
                PayoutKind::OperatorWork | PayoutKind::Coordination | PayoutKind::Audit,
            ) = (&l.payee, l.kind)
            {
                let e = m.entry(p.clone()).or_default();
                *e = Usd(e.0 + l.amount.0);
            }
        }
        m
    }

    pub fn platform(&self, p: &PlatformId) -> Option<&PlatformLine> {
        self.platforms.iter().find(|l| &l.platform == p)
    }

    pub fn payout(&self, payee: &Payee, kind: PayoutKind) -> Usd {
        self.payouts
            .iter()
            .find(|l| &l.payee == payee && l.kind == kind)
            .map(|l| l.amount)
            .unwrap_or_default()
    }

    /// Index of a payout line, for building its proof.
    pub fn payout_index(&self, payee: &Payee, kind: PayoutKind) -> Option<usize> {
        self.payouts
            .iter()
            .position(|l| &l.payee == payee && l.kind == kind)
    }

    /// Hash of the report with `payout_root` and `commitment` blanked.
    pub fn body_hash(&self) -> Hash32 {
        let mut c = self.clone();
        c.payout_root = Hash32::default();
        c.commitment = Hash32::default();
        let bytes = serde_json::to_vec(&c).expect("report serialises");
        Hash32::of(&[b"haystash-ledger/report-body/v1", &bytes])
    }

    fn compute_commitment(&self) -> Hash32 {
        Hash32::of(&[
            b"haystash-ledger/report/v1",
            &self.epoch.id.to_be_bytes(),
            &self.payout_root.0,
            &self.body_hash().0,
        ])
    }

    /// Check the report against itself: totals add up, payouts conserve what platforms pay,
    /// and the root and commitment match the content.
    pub fn verify_integrity(&self) -> Result<()> {
        let net = Usd::sum(self.platforms.iter().map(|p| p.net_due))?;
        let paid = Usd::sum(self.payouts.iter().map(|l| l.amount))?;
        if net != paid {
            return Err(LedgerError::BadReport(format!(
                "platforms pay {net}, payouts total {paid}"
            )));
        }
        if self.payouts.iter().any(|l| l.amount.is_negative()) {
            return Err(LedgerError::BadReport("negative payout".into()));
        }
        if net != self.totals.consumed_net {
            return Err(LedgerError::BadReport(
                "net total does not match lines".into(),
            ));
        }
        if payout_root(self.epoch.id, &self.payouts) != self.payout_root {
            return Err(LedgerError::BadReport(
                "payout root does not match payouts".into(),
            ));
        }
        if self.compute_commitment() != self.commitment {
            return Err(LedgerError::BadReport(
                "commitment does not match report".into(),
            ));
        }
        Ok(())
    }
}

/// Hash of the input records in canonical order.
pub fn input_digest(input: &SettlementInput) -> Hash32 {
    let bytes = serde_json::to_vec(&input.canonical()).expect("input serialises");
    Hash32::of(&[b"haystash-ledger/input/v1", &bytes])
}

fn add(a: &mut Usd, b: Usd) -> Result<()> {
    *a = a.checked_add(b)?;
    Ok(())
}

/// Settle one epoch. Pure: the same inputs always give the same report.
pub fn settle(
    input: &SettlementInput,
    terms: &BTreeMap<PlatformId, PlatformTerms>,
    prices: &TierPrices,
    params: &SettlementParams,
) -> Result<SettlementReport> {
    params.validate()?;
    input.validate()?;
    let split = params.split;

    // 1. Space charges.
    let mut usage = input.usage.clone();
    usage.sort_by(|a, b| a.space.cmp(&b.space));
    let mut spaces = Vec::with_capacity(usage.len());
    for u in &usage {
        let t = terms
            .get(&u.platform)
            .ok_or_else(|| LedgerError::UnknownPlatform(u.platform.to_string()))?;
        t.list.validate()?;
        let charge = t
            .list
            .charge(u.space_months, u.stored_gb_months, u.relay_gb)?;
        spaces.push(SpaceLine {
            space: u.space.clone(),
            platform: u.platform.clone(),
            coordinator: u.coordinator.clone(),
            region: u.region.clone(),
            space_months: u.space_months,
            stored_gb_months: u.stored_gb_months,
            relay_gb: u.relay_gb,
            charge,
            light_node_earned: Usd::ZERO,
        });
    }
    let gross = Usd::sum(spaces.iter().map(|s| s.charge.total))?;

    // 2. Pools.
    let operator_pool = gross.mul_bps(split.operators, Rounding::Down)?;
    let coordination_pool = gross.mul_bps(split.coordination_and_audit, Rounding::Down)?;
    let protocol_fee_pool = gross.mul_bps(split.protocol_fee, Rounding::Down)?;
    let coord_part = coordination_pool.mul(split.coordinator_part, Rounding::Down)?;
    let audit_part = coordination_pool.checked_sub(coord_part)?;

    // 3. Work at tier prices, scaled if the operator pool is short.
    let mut agg: BTreeMap<(Holder, Region, Tier), Qty> = BTreeMap::new();
    for w in &input.work {
        let e = agg
            .entry((w.holder.clone(), w.region.clone(), w.tier))
            .or_default();
        *e = e.checked_add(w.units)?;
    }
    let mut work = Vec::with_capacity(agg.len());
    for ((holder, region, tier), units) in agg {
        let price = prices.get(&region, tier)?;
        let owed = units.cost(price)?;
        work.push(WorkLine {
            holder,
            region,
            tier,
            units,
            price,
            owed,
            paid: owed,
        });
    }
    let owed_total = Usd::sum(work.iter().map(|w| w.owed))?;
    let scaled = owed_total > operator_pool;
    if scaled {
        for w in &mut work {
            w.paid =
                w.owed
                    .mul_ratio(operator_pool.0 as u64, owed_total.0 as u64, Rounding::Down)?;
        }
    }
    let operators_paid = Usd::sum(work.iter().map(|w| w.paid))?;

    // 4. Coordinators by space-months, auditors by audits.
    let mut coord_sm: BTreeMap<CoordinatorId, u128> = BTreeMap::new();
    for s in &spaces {
        *coord_sm.entry(s.coordinator.clone()).or_default() += s.space_months.0 as u128;
    }
    let sm_total: u128 = coord_sm.values().sum();
    let mut audits: BTreeMap<PartyId, u128> = BTreeMap::new();
    for a in &input.audits {
        *audits.entry(a.auditor.clone()).or_default() += a.audits as u128;
    }
    let audits_total: u128 = audits.values().sum();

    // 5. Light nodes per platform.
    let mut light: BTreeMap<PlatformId, (Usd, BTreeSet<NodeId>)> = BTreeMap::new();
    let mut site_earned: BTreeMap<SpaceId, Usd> = BTreeMap::new();
    let mut staked: BTreeMap<OperatorId, Usd> = BTreeMap::new();
    for w in &work {
        match &w.holder {
            Holder::Operator(o) => add(staked.entry(o.clone()).or_default(), w.paid)?,
            Holder::LightNode {
                platform,
                node,
                site,
            } => {
                let e = light.entry(platform.clone()).or_default();
                add(&mut e.0, w.paid)?;
                if !w.paid.is_zero() {
                    e.1.insert(node.clone());
                }
                add(site_earned.entry(site.clone()).or_default(), w.paid)?;
            }
        }
    }
    for s in &mut spaces {
        s.light_node_earned = site_earned.get(&s.space).copied().unwrap_or_default();
    }

    let mut platform_ids: BTreeSet<PlatformId> =
        spaces.iter().map(|s| s.platform.clone()).collect();
    platform_ids.extend(light.keys().cloned());
    let mut platforms = Vec::with_capacity(platform_ids.len());
    for p in platform_ids {
        let mine: Vec<&SpaceLine> = spaces.iter().filter(|s| s.platform == p).collect();
        let t = terms.get(&p);
        let sum = |f: &dyn Fn(&SpaceLine) -> Usd| Usd::sum(mine.iter().map(|s| f(s)));
        let qsum = |f: &dyn Fn(&SpaceLine) -> Qty| Qty::sum(mine.iter().map(|s| f(s)));
        let gross_p = sum(&|s| s.charge.total)?;
        let (earned, nodes) = light.get(&p).cloned().unwrap_or_default();
        let cap = gross_p.mul_bps(params.offset_cap, Rounding::Down)?;
        let allowed = earned.min(cap);
        let offset = allowed.min(gross_p);
        platforms.push(PlatformLine {
            platform: p.clone(),
            list: if mine.is_empty() {
                None
            } else {
                t.map(|t| t.list.clone())
            },
            spaces: mine.len() as u64,
            space_months: qsum(&|s| s.space_months)?,
            base: sum(&|s| s.charge.base)?,
            stored_overage_gb_months: qsum(&|s| s.charge.stored_overage_gb_months)?,
            stored_overage: sum(&|s| s.charge.stored_overage)?,
            traffic_overage_gb: qsum(&|s| s.charge.traffic_overage_gb)?,
            traffic_overage: sum(&|s| s.charge.traffic_overage)?,
            gross: gross_p,
            light_nodes: nodes.len() as u64,
            light_node_earned: earned,
            light_node_allowed: allowed,
            offset,
            surplus: allowed.checked_sub(offset)?,
            surplus_preference: t.map(|t| t.surplus).unwrap_or_default(),
            forfeited: earned.checked_sub(allowed)?,
            net_due: gross_p.checked_sub(offset)?,
        });
    }

    // 6. Payout lines.
    let mut payouts: Vec<PayoutLine> = Vec::new();
    for (o, amount) in &staked {
        payouts.push(PayoutLine {
            payee: Payee::Party(PartyId::Operator(o.clone())),
            kind: PayoutKind::OperatorWork,
            amount: *amount,
        });
    }
    let mut coordinators_paid = Usd::ZERO;
    if sm_total > 0 {
        for (c, sm) in &coord_sm {
            let amount = coord_part.mul_ratio(*sm as u64, sm_total as u64, Rounding::Down)?;
            add(&mut coordinators_paid, amount)?;
            payouts.push(PayoutLine {
                payee: Payee::Party(PartyId::Coordinator(c.clone())),
                kind: PayoutKind::Coordination,
                amount,
            });
        }
    }
    let mut auditors_paid = Usd::ZERO;
    if audits_total > 0 {
        for (a, n) in &audits {
            let amount = audit_part.mul_ratio(*n as u64, audits_total as u64, Rounding::Down)?;
            add(&mut auditors_paid, amount)?;
            payouts.push(PayoutLine {
                payee: Payee::Party(a.clone()),
                kind: PayoutKind::Audit,
                amount,
            });
        }
    }
    for p in &platforms {
        if !p.surplus.is_zero() {
            payouts.push(PayoutLine {
                payee: Payee::Party(PartyId::Platform(p.platform.clone())),
                kind: match p.surplus_preference {
                    SurplusPreference::CarryForward => PayoutKind::LightNodeCarryForward,
                    SurplusPreference::PayOutInDollars => PayoutKind::LightNodeDollarPayout,
                },
                amount: p.surplus,
            });
        }
    }
    let consumed_net = Usd::sum(platforms.iter().map(|p| p.net_due))?;
    let so_far = Usd::sum(payouts.iter().map(|l| l.amount))?;
    let rest = consumed_net.checked_sub(so_far)?;
    if rest.is_negative() {
        // Cannot happen with a valid split; kept as a hard stop rather than a silent loss.
        return Err(LedgerError::BadReport(
            "payouts exceed what platforms pay".into(),
        ));
    }
    let reserve = gross
        .mul_bps(params.price_lock_reserve, Rounding::Down)?
        .min(rest);
    let treasury = rest.checked_sub(reserve)?;
    payouts.push(PayoutLine {
        payee: Payee::Treasury,
        kind: PayoutKind::ProtocolFee,
        amount: treasury,
    });
    payouts.push(PayoutLine {
        payee: Payee::PriceLockReserve,
        kind: PayoutKind::PriceLockReserve,
        amount: reserve,
    });
    payouts.sort();

    let largest = platforms.iter().map(|p| p.gross.0).max().unwrap_or(0);
    let totals = EpochTotals {
        consumed_gross: gross,
        consumed_net,
        operator_pool,
        coordination_pool,
        protocol_fee_pool,
        operators_owed_at_tier_prices: owed_total,
        operators_scaled: scaled,
        operators_paid,
        staked_operators_paid: Usd::sum(staked.values().copied())?,
        coordinators_paid,
        auditors_paid,
        light_node_earned: Usd::sum(platforms.iter().map(|p| p.light_node_earned))?,
        light_node_credits: Usd::sum(platforms.iter().map(|p| p.light_node_allowed))?,
        light_node_offset: Usd::sum(platforms.iter().map(|p| p.offset))?,
        light_node_surplus: Usd::sum(platforms.iter().map(|p| p.surplus))?,
        light_node_forfeited: Usd::sum(platforms.iter().map(|p| p.forfeited))?,
        treasury,
        price_lock_reserve: reserve,
    };
    let mut report = SettlementReport {
        epoch: input.epoch,
        params: params.clone(),
        prices: prices.clone(),
        input_digest: input_digest(input),
        platforms,
        spaces,
        work,
        payouts,
        totals,
        largest_platform_share: Bps::of_u128(largest.max(0) as u128, gross.0.max(0) as u128),
        payout_root: Hash32::default(),
        commitment: Hash32::default(),
    };
    report.payout_root = payout_root(report.epoch.id, &report.payouts);
    report.commitment = report.compute_commitment();
    Ok(report)
}
