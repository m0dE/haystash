//! `haystash-sim`: durability and availability of the Haystash Network cold tier.

use haystash_sim::scenario::{self, Overrides, SCENARIOS};
use haystash_sim::{math, report};
use std::process::ExitCode;

const USAGE: &str = "\
haystash-sim: is loss really practically impossible, and when is it not?

USAGE:
  haystash-sim tables                 print the design 01 §6 tables, recomputed, as markdown
  haystash-sim list                   list the scenarios
  haystash-sim run <scenario> [opts]  run one scenario and print a verdict
  haystash-sim report                 run every scenario with fixed seeds, print markdown

OPTIONS for run:
  --seed N        random seed (default 1)
  --nodes N       light nodes (default 300)
  --anchors N     anchors (default 30)
  --segments N    segments at the start (default 300)
  --days N        days to simulate (default 180)
  --trigger N     repair at N or fewer healthy pieces (default 22)
  --churn PCT     light nodes gone for good, percent a month
  --online X      share of time a light node is online (0..1)
  --slots M       bad-release: slots reached without the stop (default 10)
  --turnover PCT  segments replaced by new ones, percent a month (default 30)

Larger sizes take longer; build with --release for anything above a few thousand nodes.";

fn parse(args: &[String]) -> Result<Overrides, String> {
    let mut o = Overrides::default();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let val = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value"))?
            .as_str();
        let bad = |_| format!("bad value for {flag}: {val}");
        match flag.as_str() {
            "--seed" => o.seed = Some(val.parse().map_err(bad)?),
            "--nodes" => o.light_nodes = Some(val.parse().map_err(bad)?),
            "--anchors" => o.anchors = Some(val.parse().map_err(bad)?),
            "--segments" => o.segments = Some(val.parse().map_err(bad)?),
            "--days" => o.days = Some(val.parse().map_err(bad)?),
            "--trigger" => o.trigger = Some(val.parse().map_err(bad)?),
            "--slots" => o.slots = Some(val.parse().map_err(bad)?),
            "--churn" => {
                let p: f64 = val
                    .parse()
                    .map_err(|_| format!("bad value for {flag}: {val}"))?;
                o.churn = Some(p / 100.0);
            }
            "--turnover" => {
                let p: f64 = val
                    .parse()
                    .map_err(|_| format!("bad value for {flag}: {val}"))?;
                o.turnover = Some(p / 100.0);
            }
            "--online" => {
                o.online = Some(
                    val.parse()
                        .map_err(|_| format!("bad value for {flag}: {val}"))?,
                )
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    Ok(o)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("tables") => print!("{}", math::markdown_tables()),
        Some("report") => print!("{}", report::markdown()),
        Some("list") => {
            for (n, about) in SCENARIOS {
                println!("{n:24} {about}");
            }
        }
        Some("run") => {
            let Some(name) = args.get(1) else {
                eprintln!("run needs a scenario; see `haystash-sim list`");
                return ExitCode::from(2);
            };
            let o = match parse(&args[2..]) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(2);
                }
            };
            match scenario::run(name, &o) {
                Some(r) => print!("{}", scenario::render_text(&r)),
                None => {
                    eprintln!("unknown scenario {name}; see `haystash-sim list`");
                    return ExitCode::from(2);
                }
            }
        }
        _ => {
            println!("{USAGE}");
            if args.is_empty() {
                return ExitCode::SUCCESS;
            }
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
