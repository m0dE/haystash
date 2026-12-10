//! Simulator guarantees: determinism, conservation, and the design claims each scenario tests.
//! Sizes are small so the suite runs in seconds in the dev profile.

use haystash_sim::scenario::{self, configs, Overrides};
use haystash_sim::sim::{Config, Event, Outcome, Sim};

fn small(mut c: Config) -> Config {
    c.light_nodes = 150;
    c.anchors = 15;
    c.segments = 100;
    c.days = c.days.min(60);
    c
}

fn scenario_configs(name: &str) -> Vec<(String, Config)> {
    configs(name, &Overrides::default()).expect("known scenario")
}

fn run(c: Config) -> Outcome {
    Sim::new(c).run()
}

#[test]
fn same_seed_same_result() {
    let c = small(Config {
        days: 40,
        events: vec![(10, Event::PlatformExit { platform: 1 })],
        ..Config::default()
    });
    let a = run(c.clone());
    let b = run(c.clone());
    assert_eq!(a, b);
    let other = run(Config { seed: 2, ..c });
    assert_ne!(a, other, "a different seed should give a different run");
}

#[test]
fn every_piece_is_always_in_exactly_one_state() {
    let c = small(Config {
        days: 50,
        light_churn_month: 0.30,
        light_away_days: (1, 12),
        events: vec![
            (5, Event::BadRelease { slots: 3 }),
            (
                10,
                Event::OperatorOutage {
                    operator: 1,
                    days: 2,
                },
            ),
            (15, Event::PlatformExit { platform: 2 }),
            (
                20,
                Event::IspOutage {
                    isp: "isp-1".into(),
                    days: 3,
                },
            ),
            (
                30,
                Event::DropTo {
                    keep: 18,
                    spare_groups: vec![],
                },
            ),
        ],
        ..Config::default()
    });
    let mut sim = Sim::new(c.clone());
    sim.check_conservation().unwrap();
    for _ in 0..c.days {
        sim.step();
        sim.check_conservation()
            .unwrap_or_else(|e| panic!("epoch {}: {e}", sim.epoch()));
        let census = sim.census();
        assert_eq!(census.total(), sim.live_segments() * 30);
    }
}

fn bad_release(slots: u16, at: u64) -> Outcome {
    let (_, base) = scenario_configs("bad-release").remove(0);
    run(small(Config {
        events: vec![(at, Event::BadRelease { slots })],
        ..base
    }))
}

#[test]
fn stop_at_six_slots_saves_full_segments_and_no_stop_does_not() {
    // From full segments (the design's §6.4 case), 6 slots of at most 3 pieces leave 12.
    let stop = bad_release(6, 0);
    assert_eq!(stop.segments_lost, 0, "{stop:#?}");
    assert!(stop.min_pieces_survivor >= 12 - 1, "{stop:#?}");
    // Without the stop the release reaches 10 of 15 slots: about 20 pieces of each segment.
    let free = bad_release(10, 0);
    assert!(
        free.segments_lost * 10 > free.segments_total,
        "no stop should lose many segments: {free:#?}"
    );
}

#[test]
fn stop_at_six_slots_after_churn_limits_but_need_not_prevent_loss() {
    // After 30 days of churn some segments sit near the trigger. The stop keeps loss rare and
    // far below the no-stop case; a stop at 4 slots is safe even at the trigger.
    let stop6 = bad_release(6, 30);
    let free = bad_release(10, 30);
    let stop4 = bad_release(4, 30);
    assert!(
        stop6.segments_lost * 50 <= stop6.segments_total,
        "{stop6:#?}"
    );
    assert!(
        free.segments_lost > 10 * stop6.segments_lost.max(1),
        "{free:#?}"
    );
    assert_eq!(stop4.segments_lost, 0, "{stop4:#?}");
}

#[test]
fn two_groups_at_trigger_22_survive_and_at_20_are_lost() {
    let runs = scenario_configs("two-groups-at-trigger");
    let shrink = |c: Config| Config {
        segments: 60,
        days: 20,
        light_nodes: 160,
        anchors: 15,
        ..c
    };
    let t22 = run(shrink(runs[0].1.clone()));
    let t20 = run(shrink(runs[1].1.clone()));
    assert_eq!(runs[0].1.trigger, 22);
    assert_eq!(runs[1].1.trigger, 20);
    assert_eq!(t22.segments_lost, 0, "{t22:#?}");
    assert_eq!(t22.min_pieces_survivor, 11);
    assert!(t20.segments_lost > 0, "{t20:#?}");
    // Every group holds exactly 6 pieces here, so every segment is lost at trigger 20.
    assert_eq!(t20.segments_lost, t20.segments_total);
}

#[test]
fn single_platform_reports_under_spread() {
    let (_, c) = scenario_configs("single-platform").remove(0);
    let o = run(small(Config {
        days: 30,
        ..c.clone()
    }));
    assert!(o.under_spread_time > 0.99, "{o:#?}");
    assert!(o.under_spread_end > 0.99);
    assert!(o.max_group_pieces > 6, "the cap is broken and must show");
    let runs = vec![scenario::Run {
        label: "x".into(),
        cfg: c,
        out: o,
    }];
    let v = scenario::verdict("single-platform", &runs);
    assert!(v[0].starts_with("Under-spread 100"), "{}", v[0]);
    assert!(v[0].contains("safety copy"));
}

#[test]
fn five_platforms_meet_the_spread_rule() {
    let (_, c) = scenario_configs("five-platforms").remove(0);
    let o = run(small(Config { days: 30, ..c }));
    assert_eq!(o.under_spread_time, 0.0, "{o:#?}");
    assert!(o.max_group_pieces <= 6);
    assert_eq!(o.segments_lost, 0);
}

#[test]
fn every_scenario_is_known_and_runs() {
    for (name, _) in scenario::SCENARIOS {
        let c = configs(name, &Overrides::default()).unwrap();
        assert!(!c.is_empty(), "{name}");
    }
    assert!(configs("nope", &Overrides::default()).is_none());
}
