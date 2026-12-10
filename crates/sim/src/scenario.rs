//! Named scenarios, each one or more runs of [`crate::sim`] with a plain-language verdict.

use crate::sim::{Config, Event, Outcome, Sim};

/// `(name, what it asks)`. Every name runs with `haystash-sim run <name>`.
pub const SCENARIOS: &[(&str, &str)] = &[
    (
        "single-platform",
        "Phase 2 reality: one platform's light nodes and one operator's anchors.",
    ),
    (
        "five-platforms",
        "Five platforms bring light nodes, three operators run anchors.",
    ),
    (
        "office-pcs",
        "Five platforms; light nodes are office PCs online a third of the time, with holidays.",
    ),
    (
        "hotel-desks",
        "Five platforms; light nodes are hotel front desks online 90% of the time.",
    ),
    (
        "churn-10",
        "Five platforms; 10% of light nodes gone for good each month.",
    ),
    (
        "churn-30",
        "Five platforms; 30% of light nodes gone for good each month.",
    ),
    (
        "platform-exit",
        "Five platforms; on day 60 the first platform leaves and all its light nodes go.",
    ),
    (
        "bad-release",
        "A release that destroys data reaches the first release slots on day 60: stopped at 6 of 15 slots, and without the stop.",
    ),
    (
        "two-groups-at-trigger",
        "Every segment sits just above the repair trigger when two whole platforms vanish.",
    ),
    (
        "operator-outage",
        "Five platforms; one anchor operator is unreachable for 2 days.",
    ),
    (
        "isp-outage",
        "Five platforms; one internet provider is down for 3 days.",
    ),
];

/// Command-line overrides. `None` keeps the scenario's value.
#[derive(Clone, Debug, Default)]
pub struct Overrides {
    pub seed: Option<u64>,
    pub light_nodes: Option<usize>,
    pub anchors: Option<usize>,
    pub segments: Option<usize>,
    pub days: Option<u64>,
    pub trigger: Option<u16>,
    /// Light-node churn, share a month.
    pub churn: Option<f64>,
    pub online: Option<f64>,
    /// Slots the bad release reaches when there is no stop.
    pub slots: Option<u16>,
    /// Segments replaced by new ones, share a month.
    pub turnover: Option<f64>,
}

impl Overrides {
    fn apply(&self, c: &mut Config) {
        if let Some(v) = self.seed {
            c.seed = v;
        }
        if let Some(v) = self.light_nodes {
            c.light_nodes = v;
        }
        if let Some(v) = self.anchors {
            c.anchors = v;
        }
        if let Some(v) = self.segments {
            c.segments = v;
        }
        if let Some(v) = self.days {
            c.days = v;
        }
        if let Some(v) = self.trigger {
            c.trigger = v;
        }
        if let Some(v) = self.churn {
            c.light_churn_month = v;
        }
        if let Some(v) = self.online {
            c.light_online = v;
        }
        if let Some(v) = self.turnover {
            c.turnover_month = v;
        }
    }
}

/// One run of a scenario.
#[derive(Clone, Debug)]
pub struct Run {
    pub label: String,
    pub cfg: Config,
    pub out: Outcome,
}

#[derive(Clone, Debug)]
pub struct ScenarioResult {
    pub name: String,
    pub about: String,
    pub runs: Vec<Run>,
    pub verdict: Vec<String>,
}

/// The configurations a scenario runs, labelled. `None` for an unknown name.
pub fn configs(name: &str, o: &Overrides) -> Option<Vec<(String, Config)>> {
    let base = Config::default();
    let mut v: Vec<(String, Config)> = match name {
        "single-platform" => {
            let one = Config {
                platforms: 1,
                operators: 1,
                ..base
            };
            vec![
                ("1 platform, 1 operator".into(), one.clone()),
                (
                    "same, platform's light nodes gone on day 60".into(),
                    Config {
                        events: vec![(60, Event::PlatformExit { platform: 0 })],
                        ..one
                    },
                ),
            ]
        }
        "five-platforms" => vec![("5 platforms, 3 operators".into(), base)],
        "office-pcs" => vec![(
            "online 1/3".into(),
            Config {
                light_online: 1.0 / 3.0,
                light_away_rate: 1.0 / 120.0,
                light_away_days: (2, 14),
                ..base
            },
        )],
        "hotel-desks" => vec![(
            "online 90%".into(),
            Config {
                light_online: 0.9,
                light_away_rate: 1.0 / 365.0,
                light_away_days: (1, 3),
                ..base
            },
        )],
        "churn-10" => vec![(
            "churn 10%/month".into(),
            Config {
                light_churn_month: 0.10,
                ..base
            },
        )],
        "churn-30" => vec![(
            "churn 30%/month".into(),
            Config {
                light_churn_month: 0.30,
                ..base
            },
        )],
        "platform-exit" => vec![(
            "platform 0 leaves on day 60".into(),
            Config {
                events: vec![(60, Event::PlatformExit { platform: 0 })],
                ..base
            },
        )],
        "bad-release" => {
            let slots = o.slots.unwrap_or(10);
            let mk = |m: u16| Config {
                events: vec![(60, Event::BadRelease { slots: m })],
                ..base.clone()
            };
            vec![
                ("stop at 6 slots".into(), mk(6)),
                (format!("no stop ({slots} slots)"), mk(slots)),
                ("stop at 4 slots".into(), mk(4)),
            ]
        }
        "two-groups-at-trigger" => {
            let lost = vec!["platform-0".to_string(), "platform-1".to_string()];
            let mk = |trigger: u16, churn: f64| Config {
                // Exactly five "who vouches" groups, so every group holds 6 pieces of every
                // segment: the worst case for losing two of them.
                platforms: 4,
                operators: 1,
                trigger,
                days: 30,
                light_churn_month: churn,
                anchor_loss_month: 0.0,
                light_away_rate: 0.0,
                anchor_away_rate: 0.0,
                turnover_month: 0.0,
                events: vec![
                    (
                        5,
                        Event::DropTo {
                            keep: trigger + 1,
                            spare_groups: lost.clone(),
                        },
                    ),
                    (
                        5,
                        Event::GroupLoss {
                            groups: lost.clone(),
                        },
                    ),
                ],
                ..base.clone()
            };
            vec![
                ("trigger 22".into(), mk(22, 0.0)),
                ("trigger 20".into(), mk(20, 0.0)),
                ("trigger 22, churn 10%/month".into(), mk(22, 0.10)),
            ]
        }
        "operator-outage" => vec![(
            "operator 0 down 2 days".into(),
            Config {
                events: vec![(
                    60,
                    Event::OperatorOutage {
                        operator: 0,
                        days: 2,
                    },
                )],
                ..base
            },
        )],
        "isp-outage" => vec![(
            "isp-0 down 3 days".into(),
            Config {
                events: vec![(
                    60,
                    Event::IspOutage {
                        isp: "isp-0".into(),
                        days: 3,
                    },
                )],
                ..base
            },
        )],
        _ => return None,
    };
    for (label, c) in v.iter_mut() {
        // The trigger is the point of the two-groups scenario; keep its labelled values.
        let trigger = c.trigger;
        o.apply(c);
        if name == "two-groups-at-trigger" && label.starts_with("trigger") {
            c.trigger = trigger;
            if let Some((_, Event::DropTo { keep, .. })) = c.events.first_mut() {
                *keep = trigger + 1;
            }
        }
    }
    Some(v)
}

/// Run a scenario. `None` for an unknown name.
pub fn run(name: &str, o: &Overrides) -> Option<ScenarioResult> {
    let about = SCENARIOS.iter().find(|s| s.0 == name)?.1;
    let runs: Vec<Run> = configs(name, o)?
        .into_iter()
        .map(|(label, cfg)| Run {
            label,
            out: Sim::new(cfg.clone()).run(),
            cfg,
        })
        .collect();
    let verdict = verdict(name, &runs);
    Some(ScenarioResult {
        name: name.into(),
        about: about.into(),
        runs,
        verdict,
    })
}

fn pct(x: f64) -> String {
    if x > 0.0 && x < 0.001 {
        format!("{:.3}%", x * 100.0)
    } else {
        format!("{:.1}%", x * 100.0)
    }
}

fn lost_line(r: &Run) -> String {
    let o = &r.out;
    if o.segments_lost == 0 {
        format!(
            "{}: nothing lost ({} segments, {} days); closest call kept {} pieces of 30 (10 needed){}.",
            r.label,
            o.segments_total,
            o.days,
            o.min_pieces_survivor,
            if o.segments_at_k > 0 {
                format!(", and {} segments sat at exactly 10", o.segments_at_k)
            } else {
                String::new()
            }
        )
    } else {
        format!(
            "{}: {} of {} segments LOST from the cold tier ({}).",
            r.label,
            o.segments_lost,
            o.segments_total,
            pct(o.segments_lost as f64 / o.segments_total.max(1) as f64)
        )
    }
}

fn segments(n: u64) -> String {
    if n == 1 {
        "1 segment".into()
    } else {
        format!("{n} segments")
    }
}

fn closest(o: &Outcome) -> String {
    if o.segments_lost == 0 {
        format!(
            "Nothing lost; the closest call kept {} of 30 pieces (10 needed)",
            o.min_pieces_survivor
        )
    } else {
        format!("{} of {} segments lost", o.segments_lost, o.segments_total)
    }
}

/// The plain-language verdict: a headline, then a line per run.
pub fn verdict(name: &str, runs: &[Run]) -> Vec<String> {
    let first = &runs[0].out;
    let close = closest(first);
    let head = match name {
        "single-platform" => format!(
            "Under-spread {} of the time, and the simulator says so: with one platform and one operator the spread rule cannot be met. One group holds up to {} pieces of a segment (cap 6), light nodes hold {} of pieces. {close} from independent churn, but one platform-wide event (its app, its customers) takes up to {} pieces of every segment at once: when the platform's light nodes all went on day 60, {} lost and the closest call fell to {} of 30. Keep the cloud safety copy.",
            pct(first.under_spread_time),
            first.max_group_pieces,
            pct(first.light_piece_share),
            first.max_group_pieces,
            segments(runs.get(1).map_or(0, |r| r.out.segments_lost)),
            runs.get(1).map_or(0, |r| r.out.min_pieces_survivor),
        ),
        "five-platforms" => format!(
            "{close}. Every segment met the spread rule ({} under-spread) and 10 pieces were reachable {} of the time.",
            pct(first.under_spread_time),
            pct(first.availability_mean)
        ),
        "office-pcs" => format!(
            "{close}. With PCs online a third of the time, the anchor pieces keep instant availability at {} on average ({} on the worst day; design §6.3 gives 0.978 for exactly 6 anchor pieces and 24 PCs). Holidays longer than the 7-day timeout caused {} false loss declarations, which is repair traffic for nothing.",
            pct(first.availability_mean),
            pct(first.availability_min),
            first.false_declarations
        ),
        "hotel-desks" => format!(
            "{close}. Front desks are online almost always: availability {} on average.",
            pct(first.availability_mean)
        ),
        "churn-10" | "churn-30" => format!(
            "{close} at {:.0}% monthly churn. Repair moved {:.2}x the stored bytes a month and a light node about {:.1} MB a day. In a run this size losses are rare events; the exact math (tables, §6.2) gives the per-segment risk.",
            runs[0].cfg.light_churn_month * 100.0,
            first.repair_share_month,
            first.light_traffic.total()
        ),
        "platform-exit" => format!(
            "{close} when a whole platform left: the spread rule had capped it at {} pieces of a segment.",
            runs[0].cfg.spread.group_cap
        ),
        "operator-outage" => format!(
            "{close}. A 2-day outage trips the 24-hour anchor timeout, so the operator's anchors are declared lost while alive ({} false declarations in the whole run, background included) and their pieces are rebuilt elsewhere; worst-day availability {}.",
            first.false_declarations,
            pct(first.availability_min)
        ),
        "isp-outage" => format!(
            "{close}. A 3-day provider outage is shorter than the light-node timeout, so it costs availability (worst day {}) but no repair.",
            pct(first.availability_min)
        ),
        "two-groups-at-trigger" => {
            let t22 = &runs[0].out;
            let t20 = &runs[1].out;
            let holds = t22.segments_lost == 0 && t20.segments_lost > 0;
            format!(
                "Trigger 22: {} of {} segments lost when two whole groups vanished just above the trigger. Trigger 20: {} lost. {} With churn still running during the 7-day wait, trigger 22 lost {}: a double group failure must still be repaired urgently.",
                t22.segments_lost,
                t22.segments_total,
                t20.segments_lost,
                if holds {
                    "The design's claim holds: 22 survives two group losses, 20 does not."
                } else {
                    "This run does not match the design's claim; see the table."
                },
                runs.get(2).map_or(0, |r| r.out.segments_lost),
            )
        }
        "bad-release" => {
            let (stop, free) = (runs[0].out.segments_lost, runs[1].out.segments_lost);
            let four = runs.get(2).map_or(0, |r| r.out.segments_lost);
            format!(
                "Stopping the rollout at 6 of 15 slots lost {}; letting it reach {} lost {}; stopping at 4 lost {}. {}",
                segments(stop),
                runs[1].label.trim_start_matches("no stop (").trim_end_matches(')'),
                segments(free),
                segments(four),
                if stop == 0 && free > 0 {
                    "The stop is what saves the data."
                } else if stop == 0 {
                    "Neither lost data in this run."
                } else {
                    "The stop at 6 limits the damage but is not a guarantee: a segment already down near the trigger can lose 14 of its 23 pieces in 6 slots. A stop at 4 slots (12 pieces at most) is safe at the trigger."
                }
            )
        }
        _ => format!("{close}."),
    };
    let mut v = vec![head];
    for r in runs {
        let o = &r.out;
        v.push(lost_line(r));
        v.push(format!(
            "{}: instant availability {} on average, {} on the worst day; under-spread {} of segment-days.",
            r.label,
            pct(o.availability_mean),
            pct(o.availability_min),
            pct(o.under_spread_time)
        ));
        v.push(format!(
            "{}: a light node holding 500 MB moves about {:.1} MB a day (design: about 10 with registry traffic); repair moves {:.2}x the stored bytes a month; {} nodes declared lost, {} of them still alive.",
            r.label,
            o.light_traffic.total(),
            o.repair_share_month,
            o.nodes_declared,
            o.false_declarations
        ));
    }
    v
}

/// The rows of a scenario's table: `(measure, value per run)`.
pub fn rows(runs: &[Run]) -> Vec<(&'static str, Vec<String>)> {
    let f = |g: &dyn Fn(&Run) -> String| runs.iter().map(g).collect::<Vec<_>>();
    vec![
        (
            "Light nodes / anchors / segments / days",
            f(&|r| {
                format!(
                    "{} / {} / {} / {}",
                    r.cfg.light_nodes, r.cfg.anchors, r.cfg.segments, r.cfg.days
                )
            }),
        ),
        ("Seed", f(&|r| r.cfg.seed.to_string())),
        (
            "Segments (incl. turnover)",
            f(&|r| r.out.segments_total.to_string()),
        ),
        ("Segments lost", f(&|r| r.out.segments_lost.to_string())),
        (
            "Segments that fell to exactly 10",
            f(&|r| r.out.segments_at_k.to_string()),
        ),
        (
            "Fewest pieces a recoverable segment had",
            f(&|r| r.out.min_pieces_survivor.to_string()),
        ),
        (
            "Under-spread, share of segment-days",
            f(&|r| pct(r.out.under_spread_time)),
        ),
        (
            "Most pieces of a segment in one group",
            f(&|r| r.out.max_group_pieces.to_string()),
        ),
        (
            "Pieces on light nodes",
            f(&|r| pct(r.out.light_piece_share)),
        ),
        (
            "Instant availability, mean",
            f(&|r| pct(r.out.availability_mean)),
        ),
        (
            "Instant availability, worst day",
            f(&|r| pct(r.out.availability_min)),
        ),
        (
            "Repairs / pieces rebuilt",
            f(&|r| format!("{} / {}", r.out.repairs, r.out.pieces_rebuilt)),
        ),
        (
            "Repairs that waited for sources",
            f(&|r| r.out.repair_waits.to_string()),
        ),
        (
            "Repair traffic a month, x stored bytes",
            f(&|r| format!("{:.2}", r.out.repair_share_month)),
        ),
        (
            "Anchor repair traffic a month, x anchor holdings",
            f(&|r| format!("{:.2}", r.out.anchor_repair_share_month)),
        ),
        (
            "Light node MB/day (500 MB held): total",
            f(&|r| format!("{:.1}", r.out.light_traffic.total())),
        ),
        (
            "  new placements",
            f(&|r| format!("{:.1}", r.out.light_traffic.placements)),
        ),
        (
            "  repair, receiving",
            f(&|r| format!("{:.1}", r.out.light_traffic.repair_receive)),
        ),
        (
            "  repair, serving as source",
            f(&|r| format!("{:.1}", r.out.light_traffic.repair_source)),
        ),
        (
            "  audits",
            f(&|r| format!("{:.2}", r.out.light_traffic.audits)),
        ),
        (
            "Nodes declared lost / of them still alive",
            f(&|r| format!("{} / {}", r.out.nodes_declared, r.out.false_declarations)),
        ),
    ]
}

/// Plain text for the terminal.
pub fn render_text(r: &ScenarioResult) -> String {
    let mut s = format!("{}: {}\n\nVerdict: {}\n", r.name, r.about, r.verdict[0]);
    for l in &r.verdict[1..] {
        s.push_str(&format!("  - {l}\n"));
    }
    s.push('\n');
    let rows = rows(&r.runs);
    let w = rows.iter().map(|x| x.0.len()).max().unwrap_or(0);
    s.push_str(&format!("{:w$}", ""));
    for run in &r.runs {
        s.push_str(&format!("  {:>28}", run.label));
    }
    s.push('\n');
    for (m, vals) in rows {
        s.push_str(&format!("{m:w$}"));
        for v in vals {
            s.push_str(&format!("  {v:>28}"));
        }
        s.push('\n');
    }
    s
}

/// A markdown section: heading, question, verdict, one table.
pub fn render_markdown(r: &ScenarioResult) -> String {
    let mut s = format!(
        "### `{}`\n\n{}\n\n**Verdict.** {}\n\n",
        r.name, r.about, r.verdict[0]
    );
    s.push_str("| Measure |");
    for run in &r.runs {
        s.push_str(&format!(" {} |", run.label));
    }
    s.push_str("\n|---|");
    for _ in &r.runs {
        s.push_str("---|");
    }
    s.push('\n');
    for (m, vals) in rows(&r.runs) {
        s.push_str(&format!("| {} |", m.trim()));
        for v in vals {
            s.push_str(&format!(" {v} |"));
        }
        s.push('\n');
    }
    s.push('\n');
    s
}
