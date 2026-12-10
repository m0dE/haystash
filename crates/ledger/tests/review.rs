//! Tests added by the independent review (see REVIEW.md). Each one fails on the code as it
//! was before the fix it names.

mod common;
use common::*;

use haystash_ledger::bonds::{assess, Fault, Penalty};
use haystash_ledger::commitment::{payout_root, Hash32};
use haystash_ledger::invoice::build_invoice;
use haystash_ledger::ledger::{Ledger, Purchase, ServiceState};
use haystash_ledger::market::{
    clamp_price, run_round, select_mode, Ask, Band, Bid, MarketRound, Mode,
};
use haystash_ledger::params::{BondParams, CreditParams, MarketParams, SettlementParams};
use haystash_ledger::pricing::PriceList;
use haystash_ledger::recount::recount;
use haystash_ledger::settlement::{
    settle, Payee, PayoutKind, PlatformTerms, SettlementReport, SurplusPreference,
};
use haystash_ledger::usage::SettlementInput;
use haystash_ledger::*;
use std::collections::BTreeMap;

/// Recompute root and commitment after editing a report, as a forger would.
fn reseal(r: &mut SettlementReport) {
    r.payout_root = payout_root(r.epoch.id, &r.payouts);
    r.commitment = Hash32::of(&[
        b"haystash-ledger/report/v1",
        &r.epoch.id.to_be_bytes(),
        &r.payout_root.0,
        &r.body_hash().0,
    ]);
}

fn two_platform_input() -> SettlementInput {
    SettlementInput {
        epoch: epoch(1),
        usage: vec![
            typical(1, "a1", "pa", "co-1"),
            typical(1, "a2", "pa", "co-1"),
            typical(1, "b1", "pb", "co-1"),
        ],
        work: vec![op_work(1, "op-1", Tier::Cold, Qty::milli(4_500))],
        audits: vec![audits(1, PartyId::coordinator("co-1"), 10)],
    }
}

fn two_platform_report() -> SettlementReport {
    settle(
        &two_platform_input(),
        &terms(&["pa", "pb"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap()
}

/// High. A report that conserves money but gives a platform a negative net due would be
/// booked as new credits for that platform, paid for by the other platform.
#[test]
fn forged_negative_net_due_is_refused() {
    let mut r = two_platform_report();
    let shift = Usd::cents(90);
    let ia = r
        .platforms
        .iter()
        .position(|p| p.platform.as_str() == "pa")
        .unwrap();
    let ib = r
        .platforms
        .iter()
        .position(|p| p.platform.as_str() == "pb")
        .unwrap();
    r.platforms[ia].net_due = r.platforms[ia].net_due.checked_add(shift).unwrap();
    r.platforms[ib].net_due = r.platforms[ib].net_due.checked_sub(shift).unwrap();
    assert!(r.platforms[ib].net_due.is_negative());
    reseal(&mut r);
    assert!(r.verify_integrity().is_err());

    let mut l = Ledger::new(Params::default()).unwrap();
    for p in ["pa", "pb"] {
        let id = PlatformId::new(p);
        l.open_platform(id.clone(), T0, 0).unwrap();
        l.purchase_credits(
            &id,
            Purchase::Pack,
            Usd::dollars(1_000),
            Usd::dollars(1_000),
            T0,
        )
        .unwrap();
    }
    assert!(l.apply_settlement(&r, epoch(1).end).is_err());
    assert_eq!(l.credits(&PlatformId::new("pb")), Usd::dollars(1_000));
}

/// High. A coordinator moving money from the treasury line to its own coordination line
/// (totals still add up, root and commitment resealed) is caught by the report itself.
#[test]
fn forged_coordination_line_is_refused() {
    let mut r = two_platform_report();
    let steal = Usd::cents(5);
    for l in r.payouts.iter_mut() {
        match (&l.payee, l.kind) {
            (Payee::Treasury, PayoutKind::ProtocolFee) => {
                l.amount = l.amount.checked_sub(steal).unwrap()
            }
            (_, PayoutKind::Coordination) => l.amount = l.amount.checked_add(steal).unwrap(),
            _ => {}
        }
    }
    reseal(&mut r);
    assert!(r.verify_integrity().is_err());
}

/// High. Fields the recount did not compare (here the epoch's dates, which drive
/// `last_use`, credit lapse and the Customer House window) could be changed without the
/// recount noticing.
#[test]
fn recount_sees_every_field_and_the_epoch() {
    let input = two_platform_input();
    let t = terms(&["pa", "pb"]);
    let p = SettlementParams::default();
    let mut r = settle(&input, &t, &value_prices(), &p).unwrap();
    r.epoch.start = r.epoch.start.plus_days(365);
    r.epoch.end = r.epoch.end.plus_days(365);
    reseal(&mut r);
    assert!(r.verify_integrity().is_ok(), "self-consistent forgery");
    let res = recount(&r, &input, &t, &value_prices(), &p).unwrap();
    assert!(!res.exact(), "{:?}", res.differences);
    assert!(!res.within(Bps(100)));

    // Work lines are not compared one by one either; the commitment covers them.
    let mut r2 = settle(&input, &t, &value_prices(), &p).unwrap();
    r2.work[0].units = Qty(r2.work[0].units.0 + 1);
    reseal(&mut r2);
    let res = recount(&r2, &input, &t, &value_prices(), &p).unwrap();
    assert!(!res.exact());
}

/// Medium. Totals of space-months or audits above u64 were cast down, so each share came
/// out too large and coordinators or auditors were paid more than their pool.
#[test]
fn huge_space_months_or_audits_never_overpay() {
    let cheap = PriceList {
        space_price: Usd(1),
        included_stored_gb: Qty::ZERO,
        included_traffic_gb: Qty::ZERO,
        overage_stored_per_gb_month: Usd::ZERO,
        overage_traffic_per_gb: Usd::ZERO,
    };
    // Two platforms, so no platform's own space-month total overflows first.
    let t: BTreeMap<_, _> = ["p", "q"]
        .into_iter()
        .map(|p| {
            (
                PlatformId::new(p),
                PlatformTerms {
                    list: cheap.clone(),
                    surplus: SurplusPreference::CarryForward,
                },
            )
        })
        .collect();
    let big = |s: &str, p: &str, c: &str| {
        usage(
            1,
            s,
            p,
            c,
            Qty(u64::MAX),
            Qty::ZERO,
            Qty::ZERO,
            Qty::ZERO,
            Qty::ZERO,
            Qty::ZERO,
        )
    };
    let input = SettlementInput {
        epoch: epoch(1),
        usage: vec![big("s1", "p", "co-1"), big("s2", "q", "co-2")],
        work: vec![],
        audits: vec![],
    };
    let p = SettlementParams::default();
    match settle(&input, &t, &value_prices(), &p) {
        Err(_) => {}
        Ok(r) => assert!(r.totals.coordinators_paid <= r.totals.coordination_pool),
    }
    let mut input2 = input.clone();
    input2.usage = vec![typical(1, "s1", "p", "co-1")];
    input2.audits = vec![
        audits(1, PartyId::operator("a"), u64::MAX),
        audits(1, PartyId::operator("b"), u64::MAX),
    ];
    match settle(&input2, &terms(&["p"]), &value_prices(), &p) {
        Err(_) => {}
        Ok(r) => assert!(
            r.totals.auditors_paid.0 + r.totals.coordinators_paid.0 <= r.totals.coordination_pool.0
        ),
    }
}

fn ask(op: &str, group: &str, capacity: Qty, price: Usd) -> Ask {
    Ask {
        operator: OperatorId::new(op),
        group: GroupId::new(group),
        capacity,
        price,
        light: false,
        quality: Bps(Bps::WHOLE),
    }
}

fn round(asks: Vec<Ask>, demand: Qty, last: Option<Usd>, band: Band) -> MarketRound {
    MarketRound {
        region: region(),
        tier: Tier::Cold,
        week: 1,
        seed: [7; 32],
        band,
        last_price: last,
        asks,
        bids: vec![Bid {
            coordinator: CoordinatorId::new("co"),
            quantity: demand,
            max_price: band.ceiling,
        }],
        last_week_used: Qty::ZERO,
        last_week_accepted: Qty::ZERO,
    }
}

/// Medium. Capacity is each operator's own word and demand a coordinator's forecast; huge
/// values made the round fail (the coordinator then falls back to the floor) or made
/// `accepted_total` overflow.
#[test]
fn market_survives_huge_capacity_demand_and_prices() {
    let m = MarketParams::default();
    let band = Band {
        floor: Usd::dollars(1),
        ceiling: Usd::dollars(10),
    };
    // Five equal groups, all far below the price: every ask accepted in full.
    let asks: Vec<Ask> = (0..5)
        .map(|i| ask(&format!("op{i}"), &format!("g{i}"), Qty(u64::MAX), Usd(1)))
        .collect();
    assert_eq!(select_mode(&asks, &m), Mode::Auction);
    let o = run_round(&round(asks.clone(), Qty::units(1), None, band), &m).unwrap();
    assert_eq!(o.accepted_total(), Qty(u64::MAX));
    // A bid for everything.
    let o = run_round(&round(asks, Qty(u64::MAX), None, band), &m).unwrap();
    assert_eq!(o.target, Qty(u64::MAX));
    // Posted mode with an absurd last price and utilisation.
    let wide = Band {
        floor: Usd(1),
        ceiling: Usd(i64::MAX),
    };
    let mut r = round(
        vec![ask("solo", "g", Qty::units(1), Usd(1))],
        Qty::units(1),
        Some(Usd(i64::MAX / 2)),
        wide,
    );
    r.last_week_used = Qty(u64::MAX);
    r.last_week_accepted = Qty(1);
    let o = run_round(&r, &m).unwrap();
    assert!(o.price >= Usd(i64::MAX / 2));
    // A move limit above 100% (clamp_price is public) must not panic.
    let p = clamp_price(Usd(5), Some(Usd(100)), wide, Bps(20_000)).unwrap();
    assert_eq!(p, Usd(5));
}

/// Medium. Three operators at a third each plus two token asks of one micro-unit switched
/// the market to the auction.
#[test]
fn token_groups_do_not_switch_to_the_auction() {
    let m = MarketParams::default();
    let mut asks: Vec<Ask> = (0..3)
        .map(|i| {
            ask(
                &format!("big{i}"),
                &format!("g{i}"),
                Qty::units(1_000),
                Usd(1),
            )
        })
        .collect();
    asks.push(ask("dust1", "d1", Qty(1), Usd(1)));
    asks.push(ask("dust2", "d2", Qty(1), Usd(1)));
    assert_eq!(select_mode(&asks, &m), Mode::Posted);
    // Five honest equal groups still switch.
    let fair: Vec<Ask> = (0..5)
        .map(|i| ask(&format!("op{i}"), &format!("g{i}"), Qty::units(10), Usd(1)))
        .collect();
    assert_eq!(select_mode(&fair, &m), Mode::Auction);
}

/// Medium. A penalty too large to hold made `assess` fail, so the offender kept its bond;
/// and an offender naming itself as reporter got 10% of its own cut back.
#[test]
fn penalties_cannot_be_dodged() {
    let p = BondParams::default();
    let off = PartyId::operator("bad");
    let pen = Penalty {
        evidence: EvidenceId::new("ev"),
        offender: off.clone(),
        fault: Fault::FailedAudits {
            failures_above_tolerance: u64::MAX,
            repair_cost: Usd::ZERO,
        },
        repairer: None,
        sla_claims: vec![],
        reporter: Some(off.clone()),
    };
    let o = assess(&pen, Usd::dollars(10_000), &p).unwrap();
    assert_eq!(o.cut, Usd::dollars(10_000));
    assert_eq!(o.to_reporter, Usd::ZERO);
    assert_eq!(o.forfeited, Usd::dollars(10_000));
}

/// Low. Settlements booked with times out of order: overdue must count from the oldest
/// unpaid amount, not from the first one booked.
#[test]
fn overdue_counts_from_the_oldest_debt() {
    let mut l = Ledger::new(Params::default()).unwrap();
    let p = PlatformId::new("late");
    l.open_platform(p.clone(), T0, 0).unwrap();
    let rep = |e: u64| {
        settle(
            &SettlementInput {
                epoch: epoch(e),
                usage: vec![typical(e, &format!("s{e}"), "late", "co")],
                work: vec![],
                audits: vec![],
            },
            &terms(&["late"]),
            &value_prices(),
            &SettlementParams::default(),
        )
        .unwrap()
    };
    l.apply_settlement(&rep(2), T0.plus_days(100)).unwrap();
    l.apply_settlement(&rep(1), T0.plus_days(10)).unwrap();
    let s = l.standing(&p, T0.plus_days(50)).unwrap();
    assert_eq!(s.overdue_days, 40);
    assert_eq!(s.state, ServiceState::WritesStopped);
}

/// Low. A light node of platform B naming a space of platform A as its site showed up as a
/// rebate on A's per-space CSV.
#[test]
fn light_node_rebate_only_on_its_own_platforms_space() {
    let input = SettlementInput {
        epoch: epoch(1),
        usage: vec![typical(1, "a1", "pa", "co"), typical(1, "b1", "pb", "co")],
        work: vec![light_work(1, "pb", "n1", "a1", Qty::milli(400))],
        audits: vec![],
    };
    let r = settle(
        &input,
        &terms(&["pa", "pb"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    let a1 = r.spaces.iter().find(|s| s.space.as_str() == "a1").unwrap();
    assert_eq!(a1.light_node_earned, Usd::ZERO);
    let inv = build_invoice(&PlatformId::new("pa"), "m", std::slice::from_ref(&r)).unwrap();
    assert!(inv.spaces.iter().all(|s| s.rebate_earned.is_zero()));
}

/// Low. A platform named as an auditor settled fine but could never be booked, which stuck
/// the epoch.
#[test]
fn platform_auditor_is_refused_at_settlement() {
    let mut input = two_platform_input();
    input.audits = vec![audits(1, PartyId::platform("pa"), 5)];
    assert!(settle(
        &input,
        &terms(&["pa", "pb"]),
        &value_prices(),
        &SettlementParams::default()
    )
    .is_err());
}

/// Low. Read-only totals summed with plain `+` and panicked on extreme balances.
#[test]
fn credit_total_does_not_overflow() {
    let p = CreditParams {
        min_prepaid_pack: Usd(1),
        ..CreditParams::default()
    };
    let mut l = Ledger::new(Params {
        credits: p,
        ..Params::default()
    })
    .unwrap();
    let id = PlatformId::new("rich");
    l.open_platform(id.clone(), T0, 0).unwrap();
    l.purchase_credits(&id, Purchase::Pack, Usd(i64::MAX), Usd(i64::MAX), T0)
        .unwrap();
    l.grant_promotional(&id, Usd(i64::MAX), T0).unwrap();
    assert_eq!(l.credits(&id), Usd(i64::MAX));
    assert!(l.standing(&id, T0).is_ok());
}

/// Low. Light-node work under a platform id with no account and no spaces (nothing to
/// book: all of it is forfeited) blocked the whole epoch.
#[test]
fn unknown_light_node_platform_does_not_block_the_epoch() {
    let input = SettlementInput {
        epoch: epoch(1),
        usage: vec![typical(1, "s1", "pms", "co")],
        work: vec![light_work(1, "ghost", "n1", "x", Qty::milli(400))],
        audits: vec![],
    };
    let r = settle(
        &input,
        &terms(&["pms"]),
        &value_prices(),
        &SettlementParams::default(),
    )
    .unwrap();
    let mut l = Ledger::new(Params::default()).unwrap();
    l.open_platform(PlatformId::new("pms"), T0, 0).unwrap();
    l.apply_settlement(&r, epoch(1).end).unwrap();
    l.verify().unwrap();
}

/// Low. The same report twice on one invoice billed the epoch twice.
#[test]
fn invoice_refuses_the_same_epoch_twice() {
    let r = two_platform_report();
    assert!(build_invoice(&PlatformId::new("pa"), "m", &[r.clone(), r]).is_err());
}

/// Low. A discount cap above 100% was accepted and then panicked on the next purchase; the
/// standing steps could be set out of order.
#[test]
fn credit_params_are_validated() {
    let bad = Params {
        credits: CreditParams {
            max_discount: Bps(20_000),
            ..CreditParams::default()
        },
        ..Params::default()
    };
    assert!(Ledger::new(bad).is_err());
    let bad = Params {
        credits: CreditParams {
            read_only_after_days: 10,
            ..CreditParams::default()
        },
        ..Params::default()
    };
    assert!(Ledger::new(bad).is_err());
}

/// Low. An allowance too large to hold made the charge fail instead of covering all usage.
#[test]
fn huge_allowance_saturates() {
    let l = PriceList {
        space_price: Usd::ZERO,
        ..PriceList::default()
    };
    let c = l
        .charge(Qty(u64::MAX), Qty::units(5), Qty::units(5))
        .unwrap();
    assert_eq!(c.total, Usd::ZERO);
}
