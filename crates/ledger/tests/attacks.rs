//! Design 02 §9 attacks that are answered at the ledger level.

mod common;
use common::*;

use haystash_ledger::bonds::{Fault, Penalty};
use haystash_ledger::gate::{phase3_gate, Phase3Evidence};
use haystash_ledger::ledger::{Ledger, Purchase, ServiceState};
use haystash_ledger::market::{run_round, Ask, Band, Bid, MarketRound, Mode};
use haystash_ledger::params::{GateParams, MarketParams, SettlementParams};
use haystash_ledger::pricing::{PriceAgreement, PriceBook, PriceList, PriceSchedule};
use haystash_ledger::settlement::{settle, Payee, PayoutKind};
use haystash_ledger::usage::{SettlementInput, TierPrices};
use haystash_ledger::*;
use proptest::prelude::*;
use std::collections::BTreeMap;

fn junk_world(e: u64, spaces: u64, farmer_share_bps: u64, price: Usd) -> SettlementInput {
    // The farmer's platform pays for `spaces` spaces of junk; the farmer's own operator holds
    // `farmer_share_bps` of all the work; an honest operator holds the rest.
    let usage: Vec<_> = (0..spaces)
        .map(|i| {
            common::usage(
                e,
                &format!("junk-{i}"),
                "farm",
                "co-1",
                Qty::units(1),
                Qty::units(50),
                Qty::units(75),
                Qty::units(150),
                Qty::units(100),
                Qty::units(10),
            )
        })
        .collect();
    let mut work = Vec::new();
    for t in Tier::ALL {
        let total: u64 = usage.iter().map(|u| u.tier_qty(t).0).sum();
        let mine = total * farmer_share_bps / 10_000;
        work.push(op_work(e, "farm-op", t, Qty(mine)));
        work.push(op_work(e, "honest-op", t, Qty(total - mine)));
    }
    let _ = price;
    SettlementInput {
        epoch: epoch(e),
        usage,
        work,
        audits: vec![],
    }
}

proptest! {
    /// Self-dealing: whatever the tier prices and whatever share of the work the farmer
    /// holds, it gets back at most the operator share of what it paid, so it always loses at
    /// least the fee and the coordination share. Under the spread rule (at most 6 of 30
    /// pieces, σ ≤ 20%) it gets back at most 15%.
    #[test]
    fn self_dealing_is_bounded_by_the_fee(spaces in 1..50u64, share in 0..=10_000u64, cents in 0..10_000i64) {
        let price = Usd::cents(cents);
        let input = junk_world(1, spaces, share, price);
        let prices = TierPrices::uniform(&region(), price, price, price, price);
        let p = SettlementParams::default();
        let r = settle(&input, &terms(&["farm"]), &prices, &p).unwrap();
        let paid = r.platform(&PlatformId::new("farm")).unwrap().net_due;
        let back = r.payout(&Payee::Party(PartyId::operator("farm-op")), PayoutKind::OperatorWork);
        let keep = 10_000 - p.split.protocol_fee.0 as i64 - p.split.coordination_and_audit.0 as i64;
        prop_assert!(back.0 * 10_000 <= paid.0 * keep);
        if share <= 2_000 {
            prop_assert!(back.0 * 10_000 <= paid.0 * 1_500 + 10_000, "back {} of {}", back, paid);
        }
    }
}

/// Fake light nodes: 10,000 servers posing as hotel PCs, claiming huge cold holdings. The
/// platform's bill can fall by at most the offset cap; nothing is paid out; the excess goes
/// to the treasury. A platform with no paying spaces earns nothing at all.
#[test]
fn fake_light_nodes_are_bounded_by_the_offset_cap() {
    let e = 1;
    let mut usage = vec![];
    for i in 0..10 {
        usage.push(typical(e, &format!("real-{i}"), "faker", "co-1"));
    }
    let mut work = vec![];
    for i in 0..10_000 {
        work.push(light_work(
            e,
            "faker",
            &format!("fake-{i}"),
            "real-0",
            Qty::units(1_000),
        ));
        work.push(light_work(
            e,
            "ghost-platform",
            &format!("ghost-{i}"),
            "nowhere",
            Qty::units(10),
        ));
    }
    let input = SettlementInput {
        epoch: epoch(e),
        usage,
        work,
        audits: vec![],
    };
    let p = SettlementParams::default();
    let r = settle(&input, &terms(&["faker"]), &value_prices(), &p).unwrap();
    r.verify_integrity().unwrap();
    let f = r.platform(&PlatformId::new("faker")).unwrap();
    assert_eq!(f.gross, Usd::dollars(6));
    assert_eq!(
        f.offset,
        Usd::dollars(3),
        "offset capped at 50% of its own bill"
    );
    assert_eq!(f.net_due, Usd::dollars(3));
    assert!(f.surplus.is_zero());
    assert!(!f.forfeited.is_zero());
    let g = r.platform(&PlatformId::new("ghost-platform")).unwrap();
    assert!(g.offset.is_zero() && g.surplus.is_zero());
    // No platform line receives money.
    assert!(r
        .payouts
        .iter()
        .all(|l| !matches!(l.payee, Payee::Party(PartyId::Platform(_)))));
    // The operator pool was blown by the fake claims, so honest pay was scaled, never more
    // than the pool.
    assert!(r.totals.operators_scaled);
    assert!(r.totals.operators_paid <= r.totals.operator_pool);
}

/// Wash demand: inflating usage costs real money at the full price, does not move the
/// platform price list within the quarter, and moves the operators' posted price by at most
/// 10% a week.
#[test]
fn wash_demand_pays_full_price_and_cannot_move_prices_fast() {
    let honest = SettlementInput {
        epoch: epoch(1),
        usage: (0..100)
            .map(|i| typical(1, &format!("s{i}"), "washer", "co-1"))
            .collect(),
        work: vec![],
        audits: vec![],
    };
    let mut washed = honest.clone();
    washed.usage = (0..1_000)
        .map(|i| typical(1, &format!("s{i}"), "washer", "co-1"))
        .collect();
    let p = SettlementParams::default();
    let a = settle(&honest, &terms(&["washer"]), &value_prices(), &p).unwrap();
    let b = settle(&washed, &terms(&["washer"]), &value_prices(), &p).unwrap();
    assert_eq!(
        b.totals.consumed_gross.0,
        10 * a.totals.consumed_gross.0,
        "no volume discount from wash"
    );

    // The platform list does not move: changes need 60 days' notice and 90 days apart.
    let cp = haystash_ledger::params::CreditParams::default();
    let mut sched = PriceSchedule::new(PriceList::default(), T0).unwrap();
    let dearer = PriceList {
        space_price: Usd::cents(90),
        ..PriceList::default()
    };
    assert!(sched
        .announce(dearer, T0.plus_days(1), T0.plus_days(7), &cp)
        .is_err());
    assert_eq!(sched.list_at(T0.plus_days(80)).space_price, Usd::cents(60));

    // The posted operator price rises at most 10% a week however hot utilisation looks.
    let mp = MarketParams::default();
    let mut price = Usd::cents(200);
    for week in 0..8 {
        let r = MarketRound {
            region: region(),
            tier: Tier::Hot,
            week,
            seed: [1; 32],
            band: Band {
                floor: Usd::cents(100),
                ceiling: Usd::cents(1_000),
            },
            last_price: Some(price),
            asks: vec![],
            bids: vec![Bid {
                coordinator: CoordinatorId::new("co-1"),
                quantity: Qty::units(1_000_000),
                max_price: Usd::cents(1_000),
            }],
            last_week_used: Qty::units(1_000),
            last_week_accepted: Qty::units(100),
        };
        let o = run_round(&r, &mp).unwrap();
        assert_eq!(o.mode, Mode::Posted);
        assert!(o.price.0 * 10 <= price.0 * 11);
        price = o.price;
    }
    assert!(price <= Usd::cents(1_000));
}

/// A platform that stops paying: debt is explicit, service steps down at 30 and 90 days,
/// data stays protected for 180, the bond covers debt first, and paying restores service.
#[test]
fn platform_that_stops_paying() {
    let mut l = Ledger::new(Params::default()).unwrap();
    let p = PlatformId::new("deadbeat");
    l.open_platform(p.clone(), T0, 0).unwrap();
    l.deposit_bond(&PartyId::Platform(p.clone()), Usd::dollars(10), T0)
        .unwrap();
    let input = SettlementInput {
        epoch: epoch(1),
        usage: (0..100)
            .map(|i| typical(1, &format!("s{i}"), "deadbeat", "co-1"))
            .collect(),
        work: vec![],
        audits: vec![],
    };
    let r = settle(
        &input,
        &terms(&["deadbeat"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    let at = T0;
    l.apply_settlement(&r, at).unwrap();
    assert_eq!(l.debt(&p), Usd::dollars(60));
    assert!(l
        .entries()
        .iter()
        .any(|e| e.kind == haystash_ledger::ledger::EntryKind::DebtIncurred));
    l.verify().unwrap();

    let s = l.standing(&p, at.plus_days(10)).unwrap();
    assert_eq!(s.state, ServiceState::Grace);
    assert!(s.writes_allowed);
    let s = l.standing(&p, at.plus_days(31)).unwrap();
    assert_eq!(s.state, ServiceState::WritesStopped);
    assert!(!s.writes_allowed && !s.read_only);
    let s = l.standing(&p, at.plus_days(95)).unwrap();
    assert_eq!(s.state, ServiceState::ReadOnly);
    assert!(s.read_only && s.deletion_protected);
    assert!(
        !l.standing(&p, at.plus_days(181))
            .unwrap()
            .deletion_protected
    );

    // The bond pays first.
    assert_eq!(
        l.cover_debt_from_bond(&p, at.plus_days(31)).unwrap(),
        Usd::dollars(10)
    );
    assert_eq!(l.debt(&p), Usd::dollars(50));
    // No refunds while in debt; paying the rest restores service.
    l.pay_debt(&p, Usd::dollars(50), at.plus_days(40)).unwrap();
    assert_eq!(
        l.standing(&p, at.plus_days(41)).unwrap().state,
        ServiceState::Current
    );
    assert!(
        l.pay_debt(&p, Usd::cents(1), at.plus_days(41)).is_err(),
        "cannot overpay"
    );
    l.verify().unwrap();

    // Pay-as-you-go: the same debt is not overdue within its 30-day terms.
    let q = PlatformId::new("payg");
    l.open_platform(q.clone(), T0, 30).unwrap();
    let mut input2 = input.clone();
    input2.epoch = epoch(2);
    input2.usage = (0..10)
        .map(|i| typical(2, &format!("q{i}"), "payg", "co-1"))
        .collect();
    let r2 = settle(
        &input2,
        &terms(&["payg"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    l.apply_settlement(&r2, T0).unwrap();
    assert_eq!(
        l.standing(&q, T0.plus_days(20)).unwrap().state,
        ServiceState::Current
    );
    assert_eq!(
        l.standing(&q, T0.plus_days(45)).unwrap().state,
        ServiceState::Grace
    );
}

/// A single huge customer leaves: the concentration metric shows the risk, the Phase 3 gate
/// refuses to open on it, discounts are capped at 30%, an annual commitment is not refundable,
/// and the operators' posted price falls at most 10% a week as utilisation collapses.
#[test]
fn single_huge_customer_leaving() {
    let mut usage: Vec<_> = (0..95)
        .map(|i| typical(1, &format!("big-{i}"), "giant", "co-1"))
        .collect();
    usage.extend((0..5).map(|i| typical(1, &format!("small-{i}"), "small", "co-1")));
    let input = SettlementInput {
        epoch: epoch(1),
        usage,
        work: vec![],
        audits: vec![],
    };
    let r = settle(
        &input,
        &terms(&["giant", "small"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    assert_eq!(r.largest_platform_share, Bps(9_500));

    let fees: BTreeMap<_, _> = r
        .platforms
        .iter()
        .map(|p| (p.platform.clone(), Usd(p.gross.0 * 30_000)))
        .collect();
    let g = phase3_gate(
        &Phase3Evidence {
            independent_operators: 5,
            monthly_fees: fees,
            clean_metering_months: 6,
        },
        &GateParams::default(),
    );
    assert!(!g.passed);
    assert_eq!(g.failures.len(), 1, "{:?}", g.failures);
    assert!(g.failures[0].contains("largest platform"));

    // Discount deeper than 30% is refused; at 30% it is allowed.
    let cp = haystash_ledger::params::CreditParams::default();
    let sched = PriceSchedule::new(PriceList::default(), T0).unwrap();
    assert!(PriceAgreement::lock(PlatformId::new("giant"), &sched, T0, Bps(3_500), &cp).is_err());
    let lock = PriceAgreement::lock(PlatformId::new("giant"), &sched, T0, Bps(3_000), &cp).unwrap();
    let mut book = PriceBook::new(sched);
    book.add_agreement(lock).unwrap();
    assert_eq!(
        book.list_for(&PlatformId::new("giant"), T0.plus_days(10))
            .space_price,
        Usd::cents(42)
    );

    // A committed annual amount is not refundable.
    let mut l = Ledger::new(Params::default()).unwrap();
    let giant = PlatformId::new("giant");
    l.open_platform(giant.clone(), T0, 0).unwrap();
    let lot = l
        .purchase_credits(
            &giant,
            Purchase::AnnualCommitment,
            Usd::dollars(10_000),
            Usd::dollars(9_000),
            T0,
        )
        .unwrap();
    assert!(l
        .refund(&giant, lot, Usd::dollars(1), Usd::ZERO, T0.plus_days(1))
        .is_err());
    // A deeper prepayment discount than the cap is refused.
    assert!(l
        .purchase_credits(
            &giant,
            Purchase::Pack,
            Usd::dollars(10_000),
            Usd::dollars(6_000),
            T0
        )
        .is_err());

    // Utilisation collapses from 70% to 5%: the posted price falls 10% a week, then holds at
    // the floor.
    let mp = MarketParams::default();
    let band = Band {
        floor: Usd::cents(150),
        ceiling: Usd::cents(800),
    };
    let mut price = Usd::cents(300);
    let mut path = vec![price];
    for week in 0..12 {
        let r = MarketRound {
            region: region(),
            tier: Tier::Cold,
            week,
            seed: [2; 32],
            band,
            last_price: Some(price),
            asks: vec![Ask {
                operator: OperatorId::new("haystash-anchor"),
                group: GroupId::new("haystash"),
                capacity: Qty::units(100),
                price: Usd::cents(150),
                light: false,
                quality: Bps(9_900),
            }],
            bids: vec![],
            last_week_used: Qty::units(5),
            last_week_accepted: Qty::units(100),
        };
        let o = run_round(&r, &mp).unwrap();
        assert!(o.price.0 * 10 >= price.0 * 9);
        assert!(o.price >= band.floor);
        price = o.price;
        path.push(price);
    }
    assert_eq!(path[1], Usd::cents(270));
    assert_eq!(*path.last().unwrap(), band.floor);
}

/// Penalties are driven by evidence ids from outside: each id is used once, a cut never
/// exceeds the bond, and the remainder is held apart from the treasury.
#[test]
fn penalties_from_evidence() {
    let mut l = Ledger::new(Params::default()).unwrap();
    let op = PartyId::operator("anchor-9");
    l.open_platform(PlatformId::new("pms"), T0, 0).unwrap();
    l.deposit_bond(&op, Usd::dollars(10_000), T0).unwrap();
    let pen = Penalty {
        evidence: EvidenceId::new("equivocation:anchor-9:epoch-41"),
        offender: op.clone(),
        fault: Fault::Equivocation,
        repairer: None,
        sla_claims: vec![(PlatformId::new("pms"), Usd::dollars(100))],
        reporter: Some(PartyId::operator("watcher")),
    };
    let out = l.apply_penalty(&pen, T0.plus_days(1)).unwrap();
    assert_eq!(out.cut, Usd::dollars(2_500));
    assert_eq!(out.to_reporter, Usd::dollars(250));
    assert_eq!(out.forfeited, Usd::dollars(2_150));
    assert!(l.is_removed(&op));
    assert_eq!(l.credits(&PlatformId::new("pms")), Usd::dollars(100));
    assert!(l
        .balance(&haystash_ledger::ledger::Account::Treasury)
        .is_zero());
    assert!(matches!(
        l.apply_penalty(&pen, T0.plus_days(2)),
        Err(LedgerError::EvidenceReused(_))
    ));
    // A cut larger than the bond takes the bond and no more.
    let big = Penalty {
        evidence: EvidenceId::new("false-report:anchor-9:epoch-42"),
        fault: Fault::FalseReport {
            misreported: Usd::dollars(1_000_000),
        },
        sla_claims: vec![],
        ..pen
    };
    let out = l.apply_penalty(&big, T0.plus_days(3)).unwrap();
    assert_eq!(out.cut, Usd::dollars(7_500));
    assert!(l
        .balance(&haystash_ledger::ledger::Account::Bond(op))
        .is_zero());
    l.verify().unwrap();
}

/// Credits: refunds only within 12 months and at the price paid less fees; promotional
/// credits expire at 12 months; purchased credits lapse 24 months after last use.
#[test]
fn credit_refund_and_expiry_rules() {
    let mut l = Ledger::new(Params::default()).unwrap();
    let p = PlatformId::new("pms");
    l.open_platform(p.clone(), T0, 0).unwrap();
    let pack = l
        .purchase_credits(
            &p,
            Purchase::Pack,
            Usd::dollars(2_000),
            Usd::dollars(1_900),
            T0,
        )
        .unwrap();
    assert!(
        l.purchase_credits(&p, Purchase::Pack, Usd::dollars(999), Usd::dollars(999), T0)
            .is_err(),
        "minimum pack"
    );
    let promo = l.grant_promotional(&p, Usd::dollars(50), T0).unwrap();
    assert!(l.refund(&p, promo, Usd::dollars(1), Usd::ZERO, T0).is_err());
    let cash = l
        .refund(
            &p,
            pack,
            Usd::dollars(1_000),
            Usd::dollars(30),
            T0.plus_days(100),
        )
        .unwrap();
    assert_eq!(cash, Usd::dollars(920)); // $950 at the price paid, less a $30 fee
    assert!(l
        .refund(&p, pack, Usd::dollars(1_001), Usd::ZERO, T0.plus_days(100))
        .is_err());
    assert!(
        l.refund(&p, pack, Usd::dollars(1), Usd::ZERO, T0.plus_days(366))
            .is_err(),
        "window over"
    );
    assert_eq!(
        l.expire_lapsed(T0.plus_days(364)).unwrap(),
        Vec::<u64>::new()
    );
    assert_eq!(l.expire_lapsed(T0.plus_days(365)).unwrap(), vec![promo]);
    assert_eq!(
        l.expire_lapsed(T0.plus_days(729)).unwrap(),
        Vec::<u64>::new()
    );
    assert_eq!(l.expire_lapsed(T0.plus_days(730)).unwrap(), vec![pack]);
    assert_eq!(l.credits(&p), Usd::ZERO);
    assert_eq!(
        l.balance(&haystash_ledger::ledger::Account::Treasury),
        Usd::dollars(1_050)
    );
    // Every balance is explained by its entries.
    let entries = l.explain(&haystash_ledger::ledger::Account::Lot(pack));
    let sum: i64 = entries
        .iter()
        .flat_map(|e| e.postings.iter())
        .filter(|x| x.account == haystash_ledger::ledger::Account::Lot(pack))
        .map(|x| x.amount.0)
        .sum();
    assert_eq!(sum, 0);
    assert_eq!(entries.len(), 3); // purchase, refund, lapse
    l.verify().unwrap();
}

/// Light-node surplus (cap raised above 100%) is carried forward as earned credits, or
/// marked for payout in dollars, never anything else.
#[test]
fn surplus_carried_forward_or_paid_in_dollars() {
    let p = SettlementParams {
        offset_cap: Bps(20_000),
        ..SettlementParams::default()
    };
    let mut usage = vec![
        typical(1, "s0", "carry", "co-1"),
        typical(1, "s1", "cash", "co-1"),
    ];
    // A third platform's spaces, so the operator pool is large enough for the light nodes.
    usage.extend((0..10).map(|i| typical(1, &format!("payer-{i}"), "payer", "co-1")));
    let input = SettlementInput {
        epoch: epoch(1),
        usage,
        work: vec![
            light_work(1, "carry", "n0", "s0", Qty::units(9)),
            light_work(1, "cash", "n1", "s1", Qty::units(9)),
        ],
        audits: vec![],
    };
    let mut t = terms(&["carry", "cash", "payer"]);
    t.get_mut(&PlatformId::new("cash")).unwrap().surplus =
        haystash_ledger::settlement::SurplusPreference::PayOutInDollars;
    let r = settle(&input, &t, &value_prices(), &p).unwrap();
    let carry = r.platform(&PlatformId::new("carry")).unwrap();
    assert_eq!(carry.offset, Usd::cents(60));
    assert_eq!(carry.surplus, Usd::cents(30));
    assert_eq!(carry.net_due, Usd::ZERO);
    let mut l = Ledger::new(Params {
        settlement: p,
        ..Params::default()
    })
    .unwrap();
    for x in ["carry", "cash", "payer"] {
        l.open_platform(PlatformId::new(x), T0, 0).unwrap();
    }
    l.apply_settlement(&r, T0).unwrap();
    assert_eq!(l.credits(&PlatformId::new("carry")), Usd::cents(30));
    assert_eq!(
        l.balance(&haystash_ledger::ledger::Account::PlatformPayable(
            PlatformId::new("cash")
        )),
        Usd::cents(30)
    );
    l.pay_out(&PartyId::platform("cash"), Usd::cents(30), T0)
        .unwrap();
    l.verify().unwrap();
}
