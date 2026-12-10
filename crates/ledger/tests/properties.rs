//! Property tests for the guarantees design 02 states.

mod common;
use common::*;

use haystash_ledger::commitment::{payout_root, prove, verify};
use haystash_ledger::ledger::{Account, Ledger, Purchase};
use haystash_ledger::market::{
    clear_auction, posted_round, run_round, Ask, Band, Bid, MarketRound,
};
use haystash_ledger::params::{MarketParams, SettlementParams, Split};
use haystash_ledger::pricing::PriceList;
use haystash_ledger::recount::recount;
use haystash_ledger::settlement::{
    settle, Payee, PayoutKind, PayoutLine, PlatformTerms, SurplusPreference,
};
use haystash_ledger::usage::{SettlementInput, TierPrice, TierPrices, WorkRecord};
use haystash_ledger::*;
use proptest::collection::vec;
use proptest::prelude::*;
use std::collections::BTreeMap;

const PLATFORMS: [&str; 3] = ["p0", "p1", "p2"];

#[derive(Clone, Debug)]
struct World {
    input: SettlementInput,
    terms: BTreeMap<PlatformId, PlatformTerms>,
    prices: TierPrices,
    params: SettlementParams,
}

#[allow(clippy::type_complexity)]
fn build_world(
    e: u64,
    spaces: Vec<(usize, usize, u64, u64, u64)>,
    work: Vec<(usize, usize, u64, usize, usize)>,
    auds: Vec<(usize, u64)>,
    prices: Vec<i64>,
    prefs: Vec<bool>,
    params: SettlementParams,
) -> World {
    let usage: Vec<_> = spaces
        .iter()
        .enumerate()
        .map(|(i, &(p, c, sm, stored, relay))| {
            common::usage(
                e,
                &format!("s{i}"),
                PLATFORMS[p],
                &format!("co{c}"),
                Qty(sm),
                Qty(stored),
                Qty(stored / 2),
                Qty(stored * 3),
                Qty(relay),
                Qty(stored / 10),
            )
        })
        .collect();
    let work = work
        .iter()
        .map(|&(h, t, units, p, site)| {
            if h < 4 {
                op_work(e, &format!("op{h}"), Tier::ALL[t], Qty(units))
            } else {
                light_work(
                    e,
                    PLATFORMS[p],
                    &format!("n{h}{p}"),
                    &format!("s{site}"),
                    Qty(units),
                )
            }
        })
        .collect();
    let audits = auds
        .iter()
        .map(|&(a, n)| common::audits(e, PartyId::operator(&format!("op{a}")), n))
        .collect();
    let terms = PLATFORMS
        .iter()
        .zip(prefs)
        .map(|(p, pay)| {
            (
                PlatformId::new(*p),
                PlatformTerms {
                    list: PriceList::default(),
                    surplus: if pay {
                        SurplusPreference::PayOutInDollars
                    } else {
                        SurplusPreference::CarryForward
                    },
                },
            )
        })
        .collect();
    let prices = TierPrices::new(
        Tier::ALL
            .iter()
            .zip(prices)
            .map(|(t, p)| TierPrice {
                region: region(),
                tier: *t,
                price: Usd(p),
            })
            .collect(),
    )
    .unwrap();
    World {
        input: SettlementInput {
            epoch: epoch(e),
            usage,
            work,
            audits,
        },
        terms,
        prices,
        params,
    }
}

fn arb_params() -> impl Strategy<Value = SettlementParams> {
    (
        0..=10_000u32,
        0..=10_000u32,
        0..=10_000u32,
        0..=20_000u32,
        0..=6u64,
    )
        .prop_map(|(ops, ca_frac, res_frac, cap, coord)| {
            let ca = (10_000 - ops) * ca_frac / 10_000;
            let fee = 10_000 - ops - ca;
            SettlementParams {
                split: Split {
                    operators: Bps(ops),
                    coordination_and_audit: Bps(ca),
                    protocol_fee: Bps(fee),
                    coordinator_part: Ratio::new(coord, 6),
                },
                offset_cap: Bps(cap),
                price_lock_reserve: Bps(fee * res_frac / 10_000),
            }
        })
}

fn arb_world_with(params: impl Strategy<Value = SettlementParams>) -> impl Strategy<Value = World> {
    (
        vec(
            (
                0..3usize,
                0..3usize,
                0..3_000_000u64,
                0..4_000_000u64,
                0..6_000_000u64,
            ),
            0..10,
        ),
        vec(
            (0..6usize, 0..4usize, 0..6_000_000u64, 0..3usize, 0..10usize),
            0..16,
        ),
        vec((0..4usize, 0..50u64), 0..4),
        vec(0..2_000_000i64, 4),
        vec(any::<bool>(), 3),
        params,
    )
        .prop_map(|(s, w, a, p, prefs, params)| build_world(1, s, w, a, p, prefs, params))
}

fn arb_world() -> impl Strategy<Value = World> {
    arb_world_with(arb_params())
}

fn sum_net(r: &haystash_ledger::settlement::SettlementReport) -> i64 {
    r.platforms.iter().map(|p| p.net_due.0).sum()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Conservation: what platforms pay equals what everyone else receives, to the micro-dollar.
    /// Netting never offsets more than the cap; operators never get more than their pool; the
    /// treasury always keeps at least the fee pool.
    #[test]
    fn settlement_conserves_and_caps(w in arb_world()) {
        let r = settle(&w.input, &w.terms, &w.prices, &w.params).unwrap();
        r.verify_integrity().unwrap();
        let t = &r.totals;
        let paid: i64 = r.payouts.iter().map(|l| l.amount.0).sum();
        prop_assert_eq!(sum_net(&r), paid);
        prop_assert_eq!(
            t.consumed_net.0,
            t.staked_operators_paid.0 + t.coordinators_paid.0 + t.auditors_paid.0
                + t.treasury.0 + t.price_lock_reserve.0 + t.light_node_surplus.0
        );
        prop_assert_eq!(t.consumed_gross.0, t.consumed_net.0 + t.light_node_offset.0);
        prop_assert!(t.operators_paid <= t.operator_pool);
        prop_assert!(t.treasury.0 + t.price_lock_reserve.0 >= t.protocol_fee_pool.0);
        for p in &r.platforms {
            let cap = p.gross.mul_bps(w.params.offset_cap, Rounding::Down).unwrap();
            prop_assert!(p.offset.0 + p.surplus.0 <= cap.0);
            prop_assert!(p.offset <= p.gross);
            prop_assert!(!p.net_due.is_negative());
            prop_assert_eq!(p.light_node_earned.0, p.offset.0 + p.surplus.0 + p.forfeited.0);
            if w.params.offset_cap.0 <= 10_000 {
                prop_assert!(p.surplus.is_zero());
            }
        }
    }

    /// Booking any settlement keeps every rule of the ledger: balanced entries, no negative
    /// balance except debt, and debt only through an explicit debt entry.
    #[test]
    fn booking_a_settlement_keeps_ledger_rules(w in arb_world(), credits in vec(0..3_000_000i64, 3)) {
        let r = settle(&w.input, &w.terms, &w.prices, &w.params).unwrap();
        let mut l = Ledger::new(Params { settlement: w.params.clone(), ..Params::default() }).unwrap();
        for (p, c) in PLATFORMS.iter().zip(&credits) {
            let id = PlatformId::new(*p);
            l.open_platform(id.clone(), T0, 0).unwrap();
            if *c > 0 {
                l.purchase_credits(&id, Purchase::AnnualCommitment, Usd(*c), Usd(*c), T0).unwrap();
            }
        }
        l.apply_settlement(&r, epoch(1).end).unwrap();
        l.verify().unwrap();
        for (p, c) in PLATFORMS.iter().zip(&credits) {
            let id = PlatformId::new(*p);
            let due = r.platform(&id).map(|x| x.net_due.0).unwrap_or(0);
            prop_assert_eq!(l.debt(&id).0, (due - c).max(0));
        }
        let total: i64 = l.balances().values().map(|u| u.0).sum();
        prop_assert_eq!(total, 0);
    }

    /// The recount of an untampered report matches exactly; a tampered usage record, or a
    /// tampered report, is flagged.
    #[test]
    fn recount_matches_and_catches_tampering(w in arb_world(), which in any::<prop::sample::Index>(), field in 0..6usize, delta in 1..1_000_000u64) {
        let r = settle(&w.input, &w.terms, &w.prices, &w.params).unwrap();
        let ok = recount(&r, &w.input, &w.terms, &w.prices, &w.params).unwrap();
        prop_assert!(ok.exact(), "{:?}", ok.differences);
        // Records filed in another order recount the same.
        let mut shuffled = w.input.clone();
        shuffled.usage.reverse();
        shuffled.work.reverse();
        prop_assert!(recount(&r, &shuffled, &w.terms, &w.prices, &w.params).unwrap().exact());

        if !w.input.usage.is_empty() {
            let mut tampered = w.input.clone();
            let u = &mut tampered.usage[which.index(w.input.usage.len())];
            let f = match field {
                0 => &mut u.space_months,
                1 => &mut u.stored_gb_months,
                2 => &mut u.hot_gb_months,
                3 => &mut u.cold_gb_months,
                4 => &mut u.relay_gb,
                _ => &mut u.repair_gb,
            };
            f.0 += delta;
            let lying = settle(&tampered, &w.terms, &w.prices, &w.params).unwrap();
            let res = recount(&lying, &w.input, &w.terms, &w.prices, &w.params).unwrap();
            prop_assert!(!res.exact());
            prop_assert!(res.report_integrity_ok, "the lie is self-consistent; only the recount shows it");
        }
        let mut forged = r.clone();
        forged.payouts[0].amount = Usd(forged.payouts[0].amount.0 + 1);
        let res = recount(&forged, &w.input, &w.terms, &w.prices, &w.params).unwrap();
        prop_assert!(!res.report_integrity_ok);
        prop_assert!(!res.exact());
    }

    /// Every payout line has a proof that verifies; an altered line or wrong index fails.
    #[test]
    fn commitment_proofs(n in 1..60usize, seed in any::<u64>(), epoch_id in any::<u64>()) {
        let lines: Vec<PayoutLine> = (0..n)
            .map(|i| PayoutLine {
                payee: Payee::Party(PartyId::operator(&format!("op{i}-{seed}"))),
                kind: PayoutKind::OperatorWork,
                amount: Usd((seed % 1000) as i64 + i as i64),
            })
            .collect();
        let root = payout_root(epoch_id, &lines);
        for (i, line) in lines.iter().enumerate() {
            let proof = prove(epoch_id, &lines, i).unwrap();
            prop_assert!(verify(&root, epoch_id, line, &proof));
            let mut altered = line.clone();
            altered.amount = Usd(altered.amount.0 + 1);
            prop_assert!(!verify(&root, epoch_id, &altered, &proof));
            prop_assert!(!verify(&root, epoch_id.wrapping_add(1), line, &proof));
            if n > 1 {
                let mut wrong = proof.clone();
                wrong.index = (i + 1) % n;
                prop_assert!(!verify(&root, epoch_id, line, &wrong));
            }
        }
    }
}

// ----- the market -----

fn arb_round() -> impl Strategy<Value = MarketRound> {
    (
        vec(
            (
                0..20_000_000u64,
                0..2_000_000i64,
                prop::bool::weighted(0.2),
                0..=10_000u32,
                0..8usize,
            ),
            0..12,
        ),
        vec((0..30_000_000u64, 0..2_000_000i64), 0..4),
        1..1_000_000i64,
        0..2_000_000i64,
        0..=10_000i64,
        (0..20_000_000u64, 0..20_000_000u64),
        any::<[u8; 32]>(),
    )
        .prop_map(
            |(asks, bids, floor, span, last_off, (used, accepted), seed)| MarketRound {
                region: region(),
                tier: Tier::Cold,
                week: 1,
                seed,
                band: Band {
                    floor: Usd(floor),
                    ceiling: Usd(floor + span),
                },
                last_price: Some(Usd(floor + span * last_off / 10_000)),
                asks: asks
                    .into_iter()
                    .enumerate()
                    .map(|(i, (cap, price, light, q, g))| Ask {
                        operator: OperatorId::new(format!("op{i}")),
                        group: GroupId::new(format!("g{g}")),
                        capacity: Qty(cap),
                        price: if light { Usd::ZERO } else { Usd(price) },
                        light,
                        quality: Bps(q),
                    })
                    .collect(),
                bids: bids
                    .into_iter()
                    .enumerate()
                    .map(|(i, (q, p))| Bid {
                        coordinator: CoordinatorId::new(format!("co{i}")),
                        quantity: Qty(q),
                        max_price: Usd(p),
                    })
                    .collect(),
                last_week_used: Qty(used),
                last_week_accepted: Qty(accepted),
            },
        )
}

fn within_week_limit(p: Usd, last: Usd) -> bool {
    (p.0 as i128) * 10_000 <= (last.0 as i128) * 11_000
        && (p.0 as i128) * 10_000 >= (last.0 as i128) * 9_000
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// The price never moves more than 10% in a week, nor leaves the floor–ceiling band, in
    /// either mode.
    #[test]
    fn price_moves_at_most_ten_percent_within_band(r in arb_round()) {
        let p = MarketParams::default();
        let last = r.last_price.unwrap();
        for o in [posted_round(&r, &p).unwrap(), clear_auction(&r, &p).unwrap()] {
            prop_assert!(o.price >= r.band.floor && o.price <= r.band.ceiling);
            prop_assert!(within_week_limit(o.price, last), "{} -> {}", last, o.price);
        }
    }

    /// The clearing price and allocation do not depend on the order asks and bids arrive in.
    /// Asks above the price are not selected; asks below are accepted in full and paid the
    /// price.
    #[test]
    fn auction_is_order_independent_and_uniform(r in arb_round(), rot in 0..12usize) {
        let p = MarketParams::default();
        let o = clear_auction(&r, &p).unwrap();
        let mut r2 = r.clone();
        r2.asks.reverse();
        if !r2.asks.is_empty() {
            let k = rot % r2.asks.len();
            r2.asks.rotate_left(k);
        }
        r2.bids.reverse();
        prop_assert_eq!(&o, &clear_auction(&r2, &p).unwrap());
        prop_assert_eq!(run_round(&r, &p).unwrap(), run_round(&r2, &p).unwrap());
        for a in &r.asks {
            let got = o.accepted_of(&a.operator);
            if a.price > o.price {
                prop_assert!(got.is_zero());
            } else if a.price < o.price {
                prop_assert_eq!(got, a.capacity);
            } else {
                prop_assert!(got <= a.capacity);
            }
        }
        let paid = TierPrices::from_outcomes(std::slice::from_ref(&o)).unwrap().get(&region(), Tier::Cold).unwrap();
        prop_assert_eq!(paid, o.price);
        // An accepted operator's work is paid at the clearing price, not at its ask.
        if let Some(a) = o.accepted.first() {
            let mut w = haystash_ledger::usage::SettlementInput {
                epoch: epoch(1),
                usage: vec![typical(1, "s", "p0", "co")],
                work: vec![],
                audits: vec![],
            };
            w.work.push(WorkRecord { epoch: 1, holder: haystash_ledger::usage::Holder::Operator(a.operator.clone()), region: region(), tier: Tier::Cold, units: Qty::units(1) });
            let prices = TierPrices::new(
                Tier::ALL.iter().map(|t| TierPrice { region: region(), tier: *t, price: if *t == Tier::Cold { o.price } else { Usd::ZERO } }).collect(),
            ).unwrap();
            let rep = settle(&w, &terms(&["p0"]), &prices, &SettlementParams::default()).unwrap();
            prop_assert_eq!(rep.work[0].price, o.price);
        }
    }
}

/// Posted mode gives places by quality: the best operator is filled first.
#[test]
fn posted_places_by_quality() {
    let p = MarketParams::default();
    let mk = |op: &str, q: u32| Ask {
        operator: OperatorId::new(op),
        group: GroupId::new(op),
        capacity: Qty::units(10),
        price: Usd::cents(100),
        light: false,
        quality: Bps(q),
    };
    let r = MarketRound {
        region: region(),
        tier: Tier::Hot,
        week: 1,
        seed: [0; 32],
        band: Band {
            floor: Usd::cents(100),
            ceiling: Usd::cents(500),
        },
        last_price: Some(Usd::cents(200)),
        asks: vec![
            mk("cheap-but-flaky", 4_000),
            mk("solid", 9_900),
            mk("good", 9_000),
        ],
        bids: vec![Bid {
            coordinator: CoordinatorId::new("co"),
            quantity: Qty::units(14),
            max_price: Usd::cents(500),
        }],
        last_week_used: Qty::units(70),
        last_week_accepted: Qty::units(100),
    };
    let o = run_round(&r, &p).unwrap();
    assert_eq!(o.mode, haystash_ledger::market::Mode::Posted);
    assert_eq!(
        o.price,
        Usd::cents(200),
        "70% used: inside the dead band, no change"
    );
    assert_eq!(o.accepted_of(&OperatorId::new("solid")), Qty::units(10));
    assert_eq!(o.accepted_of(&OperatorId::new("good")), Qty::units(10));
    assert_eq!(
        o.accepted_of(&OperatorId::new("cheap-but-flaky")),
        Qty::ZERO
    );
    // Usage at 95%: the price rises, by at most 10%.
    let mut hot = r.clone();
    hot.last_week_used = Qty::units(95);
    assert_eq!(run_round(&hot, &p).unwrap().price, Usd::cents(220));
}

// ----- the ledger under arbitrary operations -----

#[derive(Clone, Debug)]
enum Op {
    Buy(usize, i64, bool),
    Promo(usize, i64),
    Settle(Vec<(usize, u64, u64)>, Vec<(usize, u64)>),
    PayDebt(usize, i64),
    Refund(usize, usize, i64, i64),
    Advance(u64),
    Expire,
    PayOut(usize, i64),
    Bond(usize, i64),
    Penalty(usize, u8, i64),
    CoverDebt(usize),
    Sla(usize, i64),
    Unbond(usize, i64),
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0..2usize, 1..3_000_000_000i64, any::<bool>())
            .prop_map(|(p, a, pack)| Op::Buy(p, a, pack)),
        (0..2usize, 1..5_000_000i64).prop_map(|(p, a)| Op::Promo(p, a)),
        (
            vec((0..2usize, 0..2_000_000u64, 0..3_000_000u64), 0..4),
            vec((0..2usize, 0..9_000_000u64), 0..3)
        )
            .prop_map(|(s, l)| Op::Settle(s, l)),
        (0..2usize, 1..5_000_000i64).prop_map(|(p, a)| Op::PayDebt(p, a)),
        (0..2usize, 0..6usize, 1..3_000_000_000i64, 0..100_000i64)
            .prop_map(|(p, l, a, f)| Op::Refund(p, l, a, f)),
        (1..400u64).prop_map(Op::Advance),
        Just(Op::Expire),
        (0..3usize, 1..5_000_000i64).prop_map(|(p, a)| Op::PayOut(p, a)),
        (0..4usize, 1..5_000_000_000i64).prop_map(|(p, a)| Op::Bond(p, a)),
        (0..4usize, 0..5u8, 0..1_000_000_000i64).prop_map(|(p, k, a)| Op::Penalty(p, k, a)),
        (0..2usize).prop_map(Op::CoverDebt),
        (0..2usize, 1..2_000_000i64).prop_map(|(p, a)| Op::Sla(p, a)),
        (0..4usize, 1..5_000_000_000i64).prop_map(|(p, a)| Op::Unbond(p, a)),
    ]
}

fn party(i: usize) -> PartyId {
    match i {
        0 => PartyId::platform("p0"),
        1 => PartyId::platform("p1"),
        2 => PartyId::operator("op0"),
        _ => PartyId::coordinator("co0"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever happens, no balance goes negative without an explicit debt entry, every entry
    /// balances, and refunds never exceed unused credits.
    #[test]
    fn ledger_never_negative_without_debt(ops in vec(arb_op(), 1..40)) {
        use haystash_ledger::bonds::{Fault, Penalty};
        let settle_params = SettlementParams { offset_cap: Bps(15_000), ..SettlementParams::default() };
        let mut l = Ledger::new(Params { settlement: settle_params.clone(), ..Params::default() }).unwrap();
        let plats: Vec<PlatformId> = PLATFORMS[..2].iter().map(|p| PlatformId::new(*p)).collect();
        for p in &plats {
            l.open_platform(p.clone(), T0, 30).unwrap();
        }
        let mut now = T0;
        let mut epoch_id = 0u64;
        let mut evidence = 0u64;
        for op in ops {
            match op {
                Op::Buy(p, a, pack) => {
                    let how = if pack { Purchase::Pack } else { Purchase::AnnualCommitment };
                    let _ = l.purchase_credits(&plats[p], how, Usd(a), Usd(a - a / 20), now);
                }
                Op::Promo(p, a) => { let _ = l.grant_promotional(&plats[p], Usd(a), now); }
                Op::Settle(spaces, lights) => {
                    epoch_id += 1;
                    let mut e = epoch(epoch_id);
                    e.start = now;
                    e.end = now.plus_days(1);
                    let usage = spaces.iter().enumerate().map(|(i, &(p, sm, st))| {
                        common::usage(epoch_id, &format!("s{i}"), PLATFORMS[p], "co0", Qty(sm), Qty(st), Qty(st), Qty(st * 3), Qty(st), Qty::ZERO)
                    }).collect();
                    let mut work: Vec<WorkRecord> = vec![op_work(epoch_id, "op0", Tier::Hot, Qty::units(1))];
                    for (i, &(p, u)) in lights.iter().enumerate() {
                        work.push(light_work(epoch_id, PLATFORMS[p], &format!("n{i}"), "s0", Qty(u)));
                    }
                    let input = SettlementInput { epoch: e, usage, work, audits: vec![common::audits(epoch_id, PartyId::coordinator("co0"), 3)] };
                    let mut t = terms(&PLATFORMS[..2]);
                    t.get_mut(&plats[1]).unwrap().surplus = SurplusPreference::PayOutInDollars;
                    let r = settle(&input, &t, &value_prices(), &settle_params).unwrap();
                    l.apply_settlement(&r, now).unwrap();
                }
                Op::PayDebt(p, a) => { let _ = l.pay_debt(&plats[p], Usd(a), now); }
                Op::Refund(p, lot_i, a, fee) => {
                    let lots: Vec<_> = l.lots_of(&plats[p]).iter().map(|x| x.id).collect();
                    if !lots.is_empty() {
                        let id = lots[lot_i % lots.len()];
                        let before = l.balance(&Account::Lot(id));
                        match l.refund(&plats[p], id, Usd(a), Usd(fee), now) {
                            Ok(cash) => {
                                prop_assert!(Usd(a) <= before);
                                prop_assert!(cash <= Usd(a));
                            }
                            Err(_) => prop_assert_eq!(l.balance(&Account::Lot(id)), before),
                        }
                        // Asking for one micro-dollar more than is left is always refused.
                        let left = l.balance(&Account::Lot(id));
                        prop_assert!(l.refund(&plats[p], id, Usd(left.0 + 1), Usd::ZERO, now).is_err());
                    }
                }
                Op::Advance(d) => now = now.plus_days(d),
                Op::Expire => { l.expire_lapsed(now).unwrap(); }
                Op::PayOut(i, a) => { let _ = l.pay_out(&party(i + 1), Usd(a), now); }
                Op::Bond(i, a) => { let _ = l.deposit_bond(&party(i), Usd(a), now); }
                Op::Penalty(i, k, a) => {
                    evidence += 1;
                    let offender = party(i);
                    let fault = match (k, &offender) {
                        (0, _) => Fault::FailedAudits { failures_above_tolerance: (a % 50) as u64, repair_cost: Usd(a / 3) },
                        (1, _) => Fault::Equivocation,
                        (2, _) => Fault::FalseReport { misreported: Usd(a) },
                        (3, _) => Fault::UngracefulExit { repair_cost: Usd(a) },
                        (_, PartyId::Platform(_)) => Fault::LightNodeMassFailure { repair_cost: Usd(a) },
                        _ => Fault::Equivocation,
                    };
                    let pen = Penalty {
                        evidence: EvidenceId::new(format!("ev{evidence}")),
                        offender,
                        fault,
                        repairer: Some(PartyId::operator("op0")),
                        sla_claims: vec![(plats[0].clone(), Usd(a / 7))],
                        reporter: Some(PartyId::operator("watcher")),
                    };
                    let _ = l.apply_penalty(&pen, now);
                    prop_assert!(l.apply_penalty(&pen, now).is_err(), "evidence is used once");
                }
                Op::CoverDebt(p) => { l.cover_debt_from_bond(&plats[p], now).unwrap(); }
                Op::Sla(p, a) => { let _ = l.sla_credit(&plats[p], Usd(a), now); }
                Op::Unbond(i, a) => {
                    if l.request_unbond(&party(i), Usd(a), now).is_ok() {
                        prop_assert!(l.complete_unbond(&party(i), now).is_err());
                        let _ = l.complete_unbond(&party(i), now.plus_days(28));
                    }
                }
            }
            l.verify().unwrap();
            for (a, v) in l.balances() {
                match a {
                    Account::External(_) => {}
                    Account::PlatformDebt(_) => prop_assert!(v.0 <= 0),
                    _ => prop_assert!(v.0 >= 0, "{} is {}", a, v),
                }
            }
            prop_assert_eq!(l.balances().values().map(|u| u.0 as i128).sum::<i128>(), 0);
        }
    }
}
