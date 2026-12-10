//! The design's own numbers, reproduced (design 02 §2.2, §3.4, §4, §5.3, §7.1).

mod common;
use common::*;

use haystash_ledger::invoice::{build_invoice, operator_statement};
use haystash_ledger::ledger::{Ledger, Purchase};
use haystash_ledger::market::{
    clamp_price, clear_auction, run_round, Ask, Band, Bid, MarketRound, Mode,
};
use haystash_ledger::params::{MarketParams, SettlementParams};
use haystash_ledger::settlement::{settle, Payee, PayoutKind};
use haystash_ledger::usage::{SettlementInput, TierPrices};
use haystash_ledger::*;

fn ask(op: &str, tb: u64, cents: i64, light: bool) -> Ask {
    Ask {
        operator: OperatorId::new(op),
        group: GroupId::new(format!("g-{op}")),
        capacity: Qty::units(tb),
        price: Usd::cents(cents),
        light,
        quality: Bps(9_000),
    }
}

fn week12() -> MarketRound {
    MarketRound {
        region: region(),
        tier: Tier::Cold,
        week: 12,
        seed: [7; 32],
        band: Band {
            floor: Usd::cents(150),
            ceiling: Usd::cents(800),
        },
        last_price: Some(Usd::cents(280)),
        asks: vec![
            ask("light-nodes", 3, 0, true),
            ask("A", 6, 200, false),
            ask("B", 5, 250, false),
            ask("C", 8, 300, false),
            ask("D", 4, 300, false),
            ask("E", 10, 500, false),
        ],
        bids: vec![Bid {
            coordinator: CoordinatorId::new("co-2"),
            quantity: Qty::units(14),
            max_price: Usd::cents(800),
        }],
        last_week_used: Qty::ZERO,
        last_week_accepted: Qty::ZERO,
    }
}

/// §7.1 worked example: eu-west, cold, week 12.
#[test]
fn auction_worked_example() {
    let p = MarketParams::default();
    let r = week12();
    // Five staked groups, none above a third: the auction runs.
    assert_eq!(
        haystash_ledger::market::select_mode(&r.asks, &p),
        Mode::Auction
    );
    let o = run_round(&r, &p).unwrap();
    assert_eq!(o, clear_auction(&r, &p).unwrap());
    assert_eq!(o.mode, Mode::Auction);
    assert_eq!(o.demand, Qty::units(14));
    assert_eq!(o.target, Qty::units(20));
    // This week's band is $2.52–$3.08.
    let band = Band {
        floor: Usd::cents(150),
        ceiling: Usd::cents(800),
    };
    let mp = p.max_weekly_move;
    assert_eq!(
        clamp_price(Usd::cents(100), Some(Usd::cents(280)), band, mp).unwrap(),
        Usd::cents(252)
    );
    assert_eq!(
        clamp_price(Usd::cents(700), Some(Usd::cents(280)), band, mp).unwrap(),
        Usd::cents(308)
    );
    // p* = $3.00, inside the band.
    assert_eq!(o.unclamped, Usd::cents(300));
    assert_eq!(o.price, Usd::cents(300));
    for (op, tb) in [("light-nodes", 3), ("A", 6), ("B", 5), ("C", 4), ("D", 2)] {
        assert_eq!(o.accepted_of(&OperatorId::new(op)), Qty::units(tb), "{op}");
    }
    assert_eq!(o.not_accepted, vec![OperatorId::new("E")]);
    assert_eq!(o.accepted_total(), Qty::units(20));
    assert!(o.shortfall.is_zero());
    // Expected use is 14 TB over 20 TB accepted (70%); paid p per unit used: $42.
    let prices = TierPrices::from_outcomes(std::slice::from_ref(&o)).unwrap();
    let price = prices.get(&region(), Tier::Cold).unwrap();
    let used: Vec<(&str, Qty)> = vec![
        ("light-nodes", Qty::milli(2_100)),
        ("A", Qty::milli(4_200)),
        ("B", Qty::milli(3_500)),
        ("C", Qty::milli(2_800)),
        ("D", Qty::milli(1_400)),
    ];
    assert_eq!(Qty::sum(used.iter().map(|u| u.1)).unwrap(), Qty::units(14));
    let paid = Usd::sum(used.iter().map(|u| u.1.cost(price).unwrap())).unwrap();
    assert_eq!(paid, Usd::dollars(42));
}

/// §2.2: one hotel property for one month. The property's light node holds 0.4 GB of
/// another platform's spaces (so two platforms are modelled, each with one property).
#[test]
fn one_hotel_property_for_one_month() {
    let e = 1;
    let input = SettlementInput {
        epoch: epoch(e),
        usage: vec![
            typical(e, "hotel-p", "pms-p", "co-p"),
            typical(e, "hotel-q", "pms-q", "co-q"),
        ],
        work: vec![
            // Platform P's property: hot on one relay and two anchors.
            op_work(e, "relay-1", Tier::Hot, Qty::milli(250)),
            op_work(e, "anchor-1", Tier::Hot, Qty::milli(250)),
            op_work(e, "anchor-2", Tier::Hot, Qty::milli(250)),
            op_work(e, "relay-1", Tier::Relay, Qty::units(1)),
            // Cold: 6 of 30 pieces (0.3 GB) on light nodes, the rest on anchors.
            light_work(e, "pms-q", "q-node", "hotel-q", Qty::milli(300)),
            op_work(e, "anchor-1", Tier::Cold, Qty::milli(600)),
            op_work(e, "anchor-2", Tier::Cold, Qty::milli(600)),
            op_work(e, "repairer-1", Tier::Repair, Qty::milli(200)),
            // Platform Q's property; P's hotel PC holds 0.4 GB of its pieces.
            op_work(e, "relay-2", Tier::Hot, Qty::milli(250)),
            op_work(e, "anchor-3", Tier::Hot, Qty::milli(250)),
            op_work(e, "anchor-4", Tier::Hot, Qty::milli(250)),
            op_work(e, "relay-2", Tier::Relay, Qty::units(1)),
            light_work(e, "pms-p", "p-node", "hotel-p", Qty::milli(400)),
            op_work(e, "anchor-3", Tier::Cold, Qty::milli(550)),
            op_work(e, "anchor-4", Tier::Cold, Qty::milli(550)),
            op_work(e, "repairer-2", Tier::Repair, Qty::milli(200)),
        ],
        audits: vec![
            audits(e, PartyId::operator("auditor-p"), 4),
            audits(e, PartyId::operator("auditor-q"), 4),
        ],
    };
    let params = SettlementParams::default();
    let r = settle(
        &input,
        &terms(&["pms-p", "pms-q"]),
        &value_prices(),
        &params,
    )
    .unwrap();
    r.verify_integrity().unwrap();
    let pay = |party: PartyId, kind| r.payout(&Payee::Party(party), kind);

    let p = r.platform(&PlatformId::new("pms-p")).unwrap();
    assert_eq!(p.gross, Usd::cents(60)); // step 1
                                         // Step 2: hot $0.18 split $0.06 each (relay-1 also carries traffic, step 3: $0.10).
    let relay_1 = pay(PartyId::operator("relay-1"), PayoutKind::OperatorWork);
    assert_eq!(relay_1, Usd::cents(16));
    // Step 4: cold $0.15: $0.03 to light nodes, $0.12 to anchors (plus their $0.06 hot).
    assert_eq!(
        pay(PartyId::operator("anchor-1"), PayoutKind::OperatorWork),
        Usd::cents(12)
    );
    assert_eq!(
        pay(PartyId::operator("anchor-2"), PayoutKind::OperatorWork),
        Usd::cents(12)
    );
    assert_eq!(
        r.platform(&PlatformId::new("pms-q"))
            .unwrap()
            .light_node_earned,
        Usd::cents(3)
    );
    // Step 5: repair $0.02.
    assert_eq!(
        pay(PartyId::operator("repairer-1"), PayoutKind::OperatorWork),
        Usd::cents(2)
    );
    // Step 6: coordinator $0.04. Step 7: auditors $0.02.
    assert_eq!(
        pay(PartyId::coordinator("co-p"), PayoutKind::Coordination),
        Usd::cents(4)
    );
    assert_eq!(
        pay(PartyId::operator("auditor-p"), PayoutKind::Audit),
        Usd::cents(2)
    );
    // Step 8: protocol fee $0.09 per property (treasury plus its price-lock reserve slice).
    assert_eq!(
        Usd(r.totals.treasury.0 + r.totals.price_lock_reserve.0),
        Usd::cents(18)
    );
    assert_eq!(r.totals.protocol_fee_pool, Usd::cents(18));
    assert!(!r.totals.operators_scaled);
    assert_eq!(r.totals.operators_paid, r.totals.operator_pool); // exactly 75%
                                                                 // Step 9: the hotel's own light node earns $0.04; net cost $0.56.
    assert_eq!(p.light_node_earned, Usd::cents(4));
    assert_eq!(p.offset, Usd::cents(4));
    assert_eq!(p.net_due, Usd::cents(56));
    let space = r
        .spaces
        .iter()
        .find(|s| s.space.as_str() == "hotel-p")
        .unwrap();
    assert_eq!(space.light_node_earned, Usd::cents(4));
}

fn two_thousand_properties(e: u64) -> SettlementInput {
    let mut usage = Vec::new();
    let mut work = Vec::new();
    for i in 0..2_000 {
        usage.push(typical(e, &format!("prop-{i:04}"), "pms", "co-1"));
    }
    // Light nodes on 1,500 properties' PCs hold 0.4 GB each: 600 GB-months, 20% of cold
    // (the 6-of-30 spread limit for one platform).
    for i in 0..1_500 {
        work.push(light_work(
            e,
            "pms",
            &format!("node-{i:04}"),
            &format!("prop-{i:04}"),
            Qty::milli(400),
        ));
    }
    work.extend([
        op_work(e, "relay-1", Tier::Hot, Qty::units(500)),
        op_work(e, "anchor-1", Tier::Hot, Qty::units(500)),
        op_work(e, "anchor-2", Tier::Hot, Qty::units(500)),
        op_work(e, "relay-1", Tier::Relay, Qty::units(2_000)),
        op_work(e, "anchor-1", Tier::Cold, Qty::units(1_200)),
        op_work(e, "anchor-2", Tier::Cold, Qty::units(1_200)),
        op_work(e, "repairer-1", Tier::Repair, Qty::units(400)),
    ]);
    SettlementInput {
        epoch: epoch(e),
        usage,
        work,
        audits: vec![audits(e, PartyId::coordinator("co-1"), 8_000)],
    }
}

/// §3.4 and §5.3: 2,000 properties for one month.
#[test]
fn two_thousand_properties_for_one_month() {
    let input = two_thousand_properties(1);
    let r = settle(
        &input,
        &terms(&["pms"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    r.verify_integrity().unwrap();
    let t = &r.totals;
    assert_eq!(t.consumed_gross, Usd::dollars(1_200)); // C = $1,200 ($14,400 a year)
    assert_eq!(t.protocol_fee_pool, Usd::dollars(180)); // fee $180
    assert_eq!(t.operator_pool, Usd::dollars(900)); // operators share about $900
    assert_eq!(t.operators_paid, Usd::dollars(900));
    assert_eq!(t.light_node_credits, Usd::dollars(60)); // L = $60
    assert_eq!(t.staked_operators_paid, Usd::dollars(840)); // relays and anchors $840
    assert_eq!(
        Usd(t.coordinators_paid.0 + t.auditors_paid.0),
        Usd::dollars(120)
    ); // $120
       // §5.3: (1 − φ)·C − L = $960, which is exactly the $840 + $120 owed.
    let owed: i64 = r.owed_by_party().values().map(|u| u.0).sum();
    assert_eq!(Usd(owed), Usd::dollars(960));
    assert_eq!(t.consumed_net, Usd::dollars(1_140));
    assert_eq!(
        Usd(t.treasury.0 + t.price_lock_reserve.0),
        Usd::dollars(180)
    );
    assert_eq!(t.price_lock_reserve, Usd::dollars(24));
    assert_eq!(r.largest_platform_share, Bps(10_000));
}

/// §4 sample invoice: 2,000 × $0.60, 140 GB and 85 GB of overage, a $61.20 rebate from
/// 1,710 light nodes, subtotal $1,161.30. Then booked through the ledger.
#[test]
fn sample_invoice() {
    let e = 3;
    let mut usage = Vec::new();
    for i in 0..2_000u64 {
        let stored = if i < 140 {
            Qty::units(2)
        } else {
            Qty::milli(500)
        };
        let relay = if (140..225).contains(&i) {
            Qty::units(3)
        } else {
            Qty::units(1)
        };
        usage.push(common::usage(
            e,
            &format!("prop-{i:04}"),
            "example-pms",
            "co-1",
            Qty::units(1),
            stored,
            Qty::ZERO,
            Qty::ZERO,
            relay,
            Qty::ZERO,
        ));
    }
    let mut work = Vec::new();
    for i in 0..1_710 {
        let units = if i < 990 {
            Qty::milli(400)
        } else {
            Qty::milli(300)
        };
        work.push(light_work(
            e,
            "example-pms",
            &format!("node-{i:04}"),
            &format!("prop-{i:04}"),
            units,
        ));
    }
    let input = SettlementInput {
        epoch: epoch(e),
        usage,
        work,
        audits: vec![],
    };
    let params = SettlementParams::default();
    let r = settle(&input, &terms(&["example-pms"]), &value_prices(), &params).unwrap();
    let inv = build_invoice(
        &PlatformId::new("example-pms"),
        "2027-03",
        std::slice::from_ref(&r),
    )
    .unwrap();
    assert_eq!(inv.active_spaces, 2_000);
    assert_eq!(inv.space_charges, Usd::dollars(1_200));
    assert_eq!(inv.stored_overage_gb_months, Qty::units(140));
    assert_eq!(inv.stored_overage, Usd::dollars(14));
    assert_eq!(inv.traffic_overage_gb, Qty::units(85));
    assert_eq!(inv.traffic_overage, Usd::cents(850));
    assert_eq!(inv.light_nodes_active, 1_710);
    assert_eq!(inv.rebate, Usd::cents(6_120));
    assert_eq!(inv.subtotal, Usd::cents(116_130));
    let text = inv.render();
    for needle in [
        "2,000 × $0.60",
        "$1,200.00",
        "Overage (stored > 1 GB)",
        "140 GB × $0.10",
        "$14.00",
        "85 GB × $0.10",
        "$8.50",
        "Light-node rebate (1,710 nodes active)",
        "−$61.20",
        "$1,161.30 + tax",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in\n{text}");
    }
    let csv = inv.per_space_csv();
    assert_eq!(csv.lines().count(), 2_001);
    assert!(csv.contains("prop-0000,1.000000,2.000000,1.000000,0.700000,0.040000"));

    // Book it: the platform prepaid a $1,000 pack; the rest becomes an explicit debt.
    let mut l = Ledger::new(Params::default()).unwrap();
    let p = PlatformId::new("example-pms");
    l.open_platform(p.clone(), T0, 0).unwrap();
    l.purchase_credits(
        &p,
        Purchase::Pack,
        Usd::dollars(1_000),
        Usd::dollars(1_000),
        T0,
    )
    .unwrap();
    l.apply_settlement(&r, epoch(e).end).unwrap();
    assert_eq!(l.credits(&p), Usd::ZERO);
    assert_eq!(l.debt(&p), Usd::cents(16_130));
    l.verify().unwrap();
    assert!(
        l.apply_settlement(&r, epoch(e).end).is_err(),
        "an epoch is booked once"
    );
}

/// The operator statement adds up to what the report says the operator is owed.
#[test]
fn operator_statement_matches_report() {
    let r1 = settle(
        &two_thousand_properties(1),
        &terms(&["pms"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    let r2 = settle(
        &two_thousand_properties(2),
        &terms(&["pms"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    for party in [PartyId::operator("anchor-1"), PartyId::coordinator("co-1")] {
        let s = operator_statement(&party, &[r1.clone(), r2.clone()]).unwrap();
        let expected = r1.owed_by_party()[&party].0 + r2.owed_by_party()[&party].0;
        assert_eq!(s.total, Usd(expected));
        assert!(s.render().contains("Total"));
    }
    let s = operator_statement(&PartyId::operator("anchor-1"), &[r1]).unwrap();
    assert_eq!(s.total, Usd::dollars(120 + 120)); // 500 GB-mo hot at $0.24 + 1,200 cold at $0.10
}
