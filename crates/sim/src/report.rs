//! The markdown report: every scenario at its default size and seed, one table each.

use crate::scenario::{self, Overrides, SCENARIOS};

/// The seed every report run uses, so the documentation's numbers can be reproduced.
pub const REPORT_SEED: u64 = 1;

/// Run every scenario with [`REPORT_SEED`] and the default sizes and return the markdown.
pub fn markdown() -> String {
    markdown_with(&Overrides {
        seed: Some(REPORT_SEED),
        ..Overrides::default()
    })
}

pub fn markdown_with(o: &Overrides) -> String {
    let mut s = String::new();
    s.push_str("## Measured results (haystash-sim)\n\n");
    s.push_str(
        "Produced by `haystash-sim report`. Each scenario is one cell of nodes over a few months, \
one epoch a day, with segments placed by the real placement rule and repaired by the real \
repair planner from `haystash-pieces`. Small networks and short runs: these numbers show how \
the rules behave and where they break, not rare-event probabilities, which come from the exact \
math (`haystash-sim tables`). Assumptions and limits are in `crates/sim/NOTES.md`.\n\n",
    );
    for (name, _) in SCENARIOS {
        if let Some(r) = scenario::run(name, o) {
            s.push_str(&scenario::render_markdown(&r));
        }
    }
    s
}
