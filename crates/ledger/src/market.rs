//! Operator tier prices, one region and tier at a time, once a week (design 02 §7, D7).
//!
//! Two modes behind one interface, [`run_round`]:
//!
//! * **Posted** (the default while the market is thin): one published price, moved each week
//!   towards the 70% utilisation target by at most 10% and never outside the floor and
//!   ceiling. Places (who gets new pieces) go by quality score.
//! * **Auction** (once a region and tier has at least 5 independent operator groups and none
//!   above a third of capacity): the uniform clearing-price auction of §7.1, step by step.
//!
//! [`select_mode`] decides which one runs. Everything is a pure function of its inputs; the
//! order in which asks or bids arrive never changes the result.

use crate::error::{LedgerError, Result};
use crate::ids::{CoordinatorId, GroupId, OperatorId, Region, Tier};
use crate::money::{Bps, Qty, Rounding, Usd};
use crate::params::MarketParams;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// An operator's ask: the lowest price it accepts and the capacity it offers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ask {
    pub operator: OperatorId,
    /// Ownership group, for the independence rule. A platform's light nodes are one group.
    pub group: GroupId,
    pub capacity: Qty,
    /// US$ per unit. Light nodes must ask 0 ("accept the clearing price").
    pub price: Usd,
    /// True for a platform's light nodes (one aggregate ask per platform).
    pub light: bool,
    /// Quality score, used for places in posted mode.
    pub quality: Bps,
}

/// A coordinator's bid: forecast demand and the highest price it will pay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bid {
    pub coordinator: CoordinatorId,
    pub quantity: Qty,
    pub max_price: Usd,
}

/// The floor and ceiling set by governance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Band {
    pub floor: Usd,
    pub ceiling: Usd,
}

/// Everything one weekly round needs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketRound {
    pub region: Region,
    pub tier: Tier,
    pub week: u64,
    /// Drawn after asks close (from the settlement chain's randomness, or Haystash-signed in
    /// Phase 2). Only used to break exact ties.
    pub seed: [u8; 32],
    pub band: Band,
    /// Last week's price; `None` for the first week (posted mode then starts at the floor).
    pub last_price: Option<Usd>,
    pub asks: Vec<Ask>,
    pub bids: Vec<Bid>,
    /// For posted mode: units used last week, and units of capacity accepted last week.
    pub last_week_used: Qty,
    pub last_week_accepted: Qty,
}

/// Which mode a round runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Posted,
    Auction,
}

/// Capacity accepted from one operator this week.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Allocation {
    pub operator: OperatorId,
    pub accepted: Qty,
}

/// The result of one round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundOutcome {
    pub region: Region,
    pub tier: Tier,
    pub week: u64,
    pub mode: Mode,
    /// The price every accepted operator is paid this week, per unit actually used.
    pub price: Usd,
    /// The price before the floor, ceiling and 10% limits (auction: `p*`; posted: the
    /// utilisation-adjusted price).
    pub unclamped: Usd,
    /// Demand `D` counted from bids at or above the floor.
    pub demand: Qty,
    /// Capacity target `T = D / 70%`, rounded up.
    pub target: Qty,
    /// Accepted capacity, sorted by operator id. Only non-zero allocations are listed.
    pub accepted: Vec<Allocation>,
    /// Auction only: asks between the clamped price and `p*`, offered the clamped price with
    /// 24 hours to accept (§7.1 step 6). Acceptance happens outside this crate.
    pub offered_at_price: Vec<OperatorId>,
    /// Everyone else, sorted.
    pub not_accepted: Vec<OperatorId>,
    /// `T` minus accepted capacity, if positive. Carried by existing placements.
    pub shortfall: Qty,
}

impl RoundOutcome {
    /// Total accepted capacity. Saturates: capacity is each operator's own word, and asks
    /// below the price are accepted in full, so the sum can exceed `u64`.
    pub fn accepted_total(&self) -> Qty {
        Qty::saturating_sum(self.accepted.iter().map(|a| a.accepted))
    }
    pub fn accepted_of(&self, op: &OperatorId) -> Qty {
        self.accepted
            .iter()
            .find(|a| &a.operator == op)
            .map(|a| a.accepted)
            .unwrap_or(Qty::ZERO)
    }
}

/// Order for leftover units and quality ties: `SHA-256(domain ‖ len ‖ operator id ‖ seed)`.
pub fn tiebreak_key(operator: &OperatorId, seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"haystash-ledger/tiebreak/v1");
    h.update((operator.0.len() as u32).to_be_bytes());
    h.update(operator.0.as_bytes());
    h.update(seed);
    h.finalize().into()
}

/// Clamp a raw price into the band, then to within the weekly limit of `last`
/// (§7.1 step 4, in that order). The lower weekly edge is rounded up and the upper one down,
/// so the move is never more than the limit. If `last` is inside the band, the result is
/// inside the band as well.
pub fn clamp_price(raw: Usd, last: Option<Usd>, band: Band, max_move: Bps) -> Result<Usd> {
    let mut p = raw.max(band.floor).min(band.ceiling);
    if let Some(l) = last {
        let w = Bps::WHOLE as u64;
        // A move of 100% or more would make the lower edge negative; treat it as 100%.
        let m = (max_move.0 as u64).min(w);
        let lo = l.mul_ratio(w - m, w, Rounding::Up)?;
        // The upper edge can exceed what an amount holds only for an absurd last price;
        // then there is no upper limit to apply.
        let hi = l
            .mul_ratio(w + m, w, Rounding::Down)
            .unwrap_or(Usd(i64::MAX));
        p = p.max(lo).min(hi);
    }
    Ok(p)
}

/// Posted mode until at least `min_independent_operators` distinct staked groups offer
/// capacity and none holds more than `max_group_share` of the staked capacity. Light nodes
/// are price takers and are left out of both counts.
///
/// A group counts towards the minimum only if it offers at least half of an equal share,
/// `1 / (2 × min_independent_operators)` of the staked capacity (10% with the placeholder 5).
/// Without this, three operators at a third each plus two token asks of one micro-unit
/// would switch a thin market to the auction, which is exactly what posted mode guards
/// against. Every group, however small, still counts in the total for the one-third test.
pub fn select_mode(asks: &[Ask], params: &MarketParams) -> Mode {
    let mut groups: BTreeMap<&GroupId, u128> = BTreeMap::new();
    for a in asks.iter().filter(|a| !a.light && !a.capacity.is_zero()) {
        *groups.entry(&a.group).or_default() += a.capacity.0 as u128;
    }
    let total: u128 = groups.values().sum();
    let min_n = params.min_independent_operators.max(1) as u128;
    let counted = groups.values().filter(|&&c| c * 2 * min_n >= total).count();
    if counted < params.min_independent_operators || total == 0 {
        return Mode::Posted;
    }
    if groups
        .values()
        .any(|&c| params.max_group_share.exceeded_by(c, total))
    {
        return Mode::Posted;
    }
    Mode::Auction
}

fn validate(round: &MarketRound, params: &MarketParams) -> Result<()> {
    params.validate()?;
    let b = round.band;
    if b.floor.0 <= 0 || b.floor > b.ceiling {
        return Err(LedgerError::InvalidInput(
            "band needs 0 < floor <= ceiling".into(),
        ));
    }
    if let Some(l) = round.last_price {
        if l.0 <= 0 {
            return Err(LedgerError::InvalidInput(
                "last price must be positive".into(),
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for a in &round.asks {
        if !seen.insert(&a.operator) {
            return Err(LedgerError::InvalidInput(format!(
                "two asks from {}",
                a.operator
            )));
        }
        if a.price.is_negative() || (a.light && !a.price.is_zero()) {
            return Err(LedgerError::InvalidInput(format!(
                "bad ask price from {}",
                a.operator
            )));
        }
        if a.quality.0 > Bps::WHOLE {
            return Err(LedgerError::InvalidInput("quality above 100%".into()));
        }
    }
    for b in &round.bids {
        if b.max_price.is_negative() {
            return Err(LedgerError::InvalidInput("negative bid price".into()));
        }
    }
    Ok(())
}

/// Demand and target. Both saturate at the largest quantity: a bid is a coordinator's own
/// forecast, and one absurd bid must not make the whole round fail (a failed round leaves
/// the caller to pick a price itself). A saturated target means "take all capacity".
fn demand_and_target(round: &MarketRound, params: &MarketParams) -> Result<(Qty, Qty)> {
    let d = Qty::saturating_sum(
        round
            .bids
            .iter()
            .filter(|b| b.max_price >= round.band.floor)
            .map(|b| b.quantity),
    );
    let t = d
        .mul_ratio(
            Bps::WHOLE as u64,
            params.target_utilisation.0 as u64,
            Rounding::Up,
        )
        .unwrap_or(Qty(u64::MAX));
    Ok((d, t))
}

/// Run one round in the mode [`select_mode`] picks.
pub fn run_round(round: &MarketRound, params: &MarketParams) -> Result<RoundOutcome> {
    match select_mode(&round.asks, params) {
        Mode::Posted => posted_round(round, params),
        Mode::Auction => clear_auction(round, params),
    }
}

/// The uniform clearing-price auction, exactly as §7.1 states it.
pub fn clear_auction(round: &MarketRound, params: &MarketParams) -> Result<RoundOutcome> {
    validate(round, params)?;
    let (demand, target) = demand_and_target(round, params)?;

    // Step 3: p* is the lowest ask price at which cumulative capacity reaches T.
    let mut levels: BTreeMap<Usd, u128> = BTreeMap::new();
    for a in &round.asks {
        *levels.entry(a.price).or_default() += a.capacity.0 as u128;
    }
    let p_star = if round.asks.is_empty() && target.is_zero() {
        round.band.floor
    } else {
        let mut cum = 0u128;
        let mut found = None;
        for (&price, &cap) in &levels {
            cum += cap;
            if cum >= target.0 as u128 {
                found = Some(price);
                break;
            }
        }
        found.unwrap_or(round.band.ceiling)
    };

    // Step 4: clamp.
    let p = clamp_price(p_star, round.last_price, round.band, params.max_weekly_move)?;

    // Step 5: below p in full; at p pro rata to capacity; leftovers by tie-break order.
    let mut alloc: BTreeMap<OperatorId, Qty> = BTreeMap::new();
    let mut below_total = 0u128;
    for a in round.asks.iter().filter(|a| a.price < p) {
        alloc.insert(a.operator.clone(), a.capacity);
        below_total += a.capacity.0 as u128;
    }
    let remaining = (target.0 as u128).saturating_sub(below_total);
    let mut at: Vec<&Ask> = round.asks.iter().filter(|a| a.price == p).collect();
    at.sort_by_key(|a| (tiebreak_key(&a.operator, &round.seed), a.operator.clone()));
    let at_cap: u128 = at.iter().map(|a| a.capacity.0 as u128).sum();
    let share_total = remaining.min(at_cap);
    // Pro rata, rounded down; `at_cap` is 0 only if every ask at p offers nothing.
    let mut given = 0u128;
    let mut shares: Vec<u128> = Vec::with_capacity(at.len());
    for a in &at {
        let s = (share_total * a.capacity.0 as u128)
            .checked_div(at_cap)
            .unwrap_or(0);
        given += s;
        shares.push(s);
    }
    // Leftover units, one each, in tie-break order. Fewer leftovers than asks at p.
    let mut leftover = share_total - given;
    for (i, a) in at.iter().enumerate() {
        if leftover == 0 {
            break;
        }
        if shares[i] < a.capacity.0 as u128 {
            shares[i] += 1;
            leftover -= 1;
        }
    }
    for (a, s) in at.iter().zip(shares) {
        alloc.insert(a.operator.clone(), Qty(s as u64));
    }

    // Step 6: asks between p and p* are offered p.
    let mut offered: Vec<OperatorId> = if p < p_star {
        round
            .asks
            .iter()
            .filter(|a| a.price > p && a.price <= p_star)
            .map(|a| a.operator.clone())
            .collect()
    } else {
        Vec::new()
    };
    offered.sort();

    finish(
        round,
        Mode::Auction,
        p,
        p_star,
        demand,
        target,
        alloc,
        offered,
    )
}

/// Posted mode: move the price towards the utilisation target, then give places by quality.
pub fn posted_round(round: &MarketRound, params: &MarketParams) -> Result<RoundOutcome> {
    validate(round, params)?;
    let (demand, target) = demand_and_target(round, params)?;
    let current = round.last_price.unwrap_or(round.band.floor);
    let raw = if round.last_week_accepted.is_zero() {
        current
    } else {
        let u = Bps::of_u128(
            round.last_week_used.0 as u128,
            round.last_week_accepted.0 as u128,
        );
        if u >= params.posted_dead_band_low && u <= params.posted_dead_band_high {
            current
        } else {
            // Proportional step towards the target; the clamp below limits it to 10%.
            // Too large to hold is simply "above the ceiling", which the clamp handles.
            current
                .mul_ratio(
                    u.0 as u64,
                    params.target_utilisation.0 as u64,
                    Rounding::Down,
                )
                .unwrap_or(Usd(i64::MAX))
        }
    };
    let p = clamp_price(raw, round.last_price, round.band, params.max_weekly_move)?;

    let mut eligible: Vec<&Ask> = round.asks.iter().filter(|a| a.price <= p).collect();
    eligible.sort_by(|a, b| {
        b.quality
            .cmp(&a.quality)
            .then_with(|| {
                tiebreak_key(&a.operator, &round.seed).cmp(&tiebreak_key(&b.operator, &round.seed))
            })
            .then_with(|| a.operator.cmp(&b.operator))
    });
    let mut left = target.0;
    let mut alloc = BTreeMap::new();
    for a in eligible {
        let take = a.capacity.0.min(left);
        left -= take;
        alloc.insert(a.operator.clone(), Qty(take));
    }
    finish(
        round,
        Mode::Posted,
        p,
        raw,
        demand,
        target,
        alloc,
        Vec::new(),
    )
}

#[allow(clippy::too_many_arguments)]
fn finish(
    round: &MarketRound,
    mode: Mode,
    price: Usd,
    unclamped: Usd,
    demand: Qty,
    target: Qty,
    alloc: BTreeMap<OperatorId, Qty>,
    offered: Vec<OperatorId>,
) -> Result<RoundOutcome> {
    let accepted: Vec<Allocation> = alloc
        .iter()
        .filter(|(_, q)| !q.is_zero())
        .map(|(o, q)| Allocation {
            operator: o.clone(),
            accepted: *q,
        })
        .collect();
    let offered_set: BTreeSet<&OperatorId> = offered.iter().collect();
    let mut not_accepted: Vec<OperatorId> = round
        .asks
        .iter()
        .filter(|a| {
            alloc.get(&a.operator).is_none_or(|q| q.is_zero()) && !offered_set.contains(&a.operator)
        })
        .map(|a| a.operator.clone())
        .collect();
    not_accepted.sort();
    // Saturating: asks below the price are accepted in full, and their sum can exceed u64.
    let total = Qty::saturating_sum(accepted.iter().map(|a| a.accepted));
    Ok(RoundOutcome {
        region: round.region.clone(),
        tier: round.tier,
        week: round.week,
        mode,
        price,
        unclamped,
        demand,
        target,
        accepted,
        offered_at_price: offered,
        not_accepted,
        shortfall: target.saturating_sub(total),
    })
}
