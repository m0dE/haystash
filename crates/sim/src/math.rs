//! Exact durability and availability math (design 01 §6).
//!
//! Everything here is closed-form: binomial tails for independent loss, and the
//! Poisson-binomial distribution for availability when holders have different online shares.
//! The `table_*` functions return the rows of each §6 table, and [`markdown_tables`] prints them.

/// `C(n, j)` as a float (exact for the sizes used here, n ≤ 60).
pub fn choose(n: u32, j: u32) -> f64 {
    if j > n {
        return 0.0;
    }
    let j = j.min(n - j);
    let mut c = 1.0f64;
    for i in 0..j {
        c = c * (n - i) as f64 / (i + 1) as f64;
    }
    c
}

/// `P(Bin(n, p) = j)`.
pub fn binom_pmf(n: u32, p: f64, j: u32) -> f64 {
    choose(n, j) * p.powi(j as i32) * (1.0 - p).powi((n - j) as i32)
}

/// `P(Bin(n, p) ≥ m)`, summed from the small end of the tail so tiny values keep precision.
pub fn binom_tail(n: u32, p: f64, m: u32) -> f64 {
    (m..=n).rev().map(|j| binom_pmf(n, p, j)).sum()
}

/// Probability that a segment holding `healthy` pieces, any `k` of which rebuild it, is lost
/// when each holder is lost independently with probability `p`: `P(Bin(healthy, p) ≥ healthy − k + 1)`.
pub fn p_loss(healthy: u32, k: u32, p: f64) -> f64 {
    if healthy < k {
        return 1.0;
    }
    binom_tail(healthy, p, healthy - k + 1)
}

/// Distribution of the number of successes among independent trials with the given
/// probabilities (Poisson-binomial), by dynamic programming. `dist[j] = P(exactly j)`.
pub fn poisson_binomial(probs: &[f64]) -> Vec<f64> {
    let mut d = vec![1.0f64];
    for &q in probs {
        let mut nd = vec![0.0; d.len() + 1];
        for (j, x) in d.iter().enumerate() {
            nd[j] += x * (1.0 - q);
            nd[j + 1] += x * q;
        }
        d = nd;
    }
    d
}

/// `P(at least k of the holders are online)`, holders given as `(count, online share)`.
pub fn availability(holders: &[(u32, f64)], k: u32) -> f64 {
    let probs: Vec<f64> = holders
        .iter()
        .flat_map(|&(c, q)| std::iter::repeat_n(q, c as usize))
        .collect();
    poisson_binomial(&probs).iter().skip(k as usize).sum()
}

/// Probability a holder is lost during a window of `window_days`, from a monthly churn figure.
/// `Survival` reads "c a month" as the share of nodes gone after 30 days: `1 − (1 − c)^(w/30)`.
/// `Linear` is the design's shortcut `c · w / 30`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChurnReading {
    Linear,
    Survival,
}

pub fn window_p(monthly_churn: f64, window_days: f64, reading: ChurnReading) -> f64 {
    match reading {
        ChurnReading::Linear => monthly_churn * window_days / 30.0,
        ChurnReading::Survival => 1.0 - (1.0 - monthly_churn).powf(window_days / 30.0),
    }
}

/// The design's network size for "expected lost segments a year" (§6.2).
pub const SEGMENTS_LARGE: f64 = 1e8;
/// Repair windows a year (9-day windows).
pub const WINDOWS_PER_YEAR: f64 = 40.0;

/// §6.1: P(segment lost) from a full segment (30 healthy, 10 needed).
pub fn table_6_1() -> Vec<(f64, f64)> {
    [0.01, 0.02, 0.05, 0.10, 0.20, 0.30]
        .iter()
        .map(|&p| (p, p_loss(30, 10, p)))
        .collect()
}

/// One row of §6.2.
#[derive(Clone, Copy, Debug)]
pub struct TriggerRow {
    pub p: f64,
    /// Trigger 20: worst case at 21 healthy.
    pub old_loss: f64,
    pub old_per_year: f64,
    /// Trigger 22: worst case at 23 healthy.
    pub new_loss: f64,
    pub new_per_year: f64,
}

/// §6.2: a segment waiting just above the repair trigger.
pub fn table_6_2() -> Vec<TriggerRow> {
    [0.01, 0.03, 0.05, 0.10]
        .iter()
        .map(|&p| {
            let old = p_loss(21, 10, p);
            let new = p_loss(23, 10, p);
            TriggerRow {
                p,
                old_loss: old,
                old_per_year: old * SEGMENTS_LARGE * WINDOWS_PER_YEAR,
                new_loss: new,
                new_per_year: new * SEGMENTS_LARGE * WINDOWS_PER_YEAR,
            }
        })
        .collect()
}

/// §6.3: availability for the listed holder mixes. `(label, value)`.
pub fn table_6_3() -> Vec<(&'static str, f64)> {
    let office = 1.0 / 3.0;
    vec![
        (
            "30 light nodes, office PCs (1/3)",
            availability(&[(30, office)], 10),
        ),
        (
            "30 light nodes, hotel front desks (0.9)",
            availability(&[(30, 0.9)], 10),
        ),
        (
            "6 anchors (99%) + 24 office PCs",
            availability(&[(6, 0.99), (24, office)], 10),
        ),
        (
            "12 anchors (2 operators) + 18 office PCs",
            availability(&[(12, 0.99), (18, office)], 10),
        ),
        (
            "10-of-50 on office PCs (5x storage)",
            availability(&[(50, office)], 10),
        ),
    ]
}

/// §6.4: pieces left after whole groups of 6 are gone from a full segment, and the loss
/// probability with independent p = 0.05 on the rest. `(groups gone, left, P(loss))`.
pub fn table_6_4() -> Vec<(u32, u32, f64)> {
    (1..=3)
        .map(|g| {
            let left = 30 - 6 * g;
            (g, left, p_loss(left, 10, 0.05))
        })
        .collect()
}

/// §6.4 at the trigger: a segment just above `trigger` loses two groups of 6.
/// `(pieces left, survives outright, P(loss) with independent p on the rest)`.
pub fn two_groups_at_trigger(trigger: u32, p: f64) -> (u32, bool, f64) {
    let left = (trigger + 1).saturating_sub(12);
    (left, left >= 10, p_loss(left, 10, p))
}

/// Bad release: the most pieces that `slots` release slots can hold with at most `slot_cap`
/// each, and what is left of a segment with `healthy` pieces in the worst case.
pub fn bad_release_worst_left(healthy: u32, slots: u32, slot_cap: u32) -> u32 {
    healthy.saturating_sub(slots * slot_cap)
}

/// §6.5: the per-light-node traffic figures in MB a day.
#[derive(Clone, Copy, Debug)]
pub struct Traffic {
    pub placements: f64,
    pub repair_receive: f64,
    pub repair_source: f64,
    pub audits: f64,
}

/// §6.5 from its assumptions: a node holding `held_mb`, permanent churn `churn` a month,
/// turnover `turnover` a month, trigger 22 (8 rebuilt from 10 downloaded).
pub fn traffic_6_5(held_mb: f64, churn: f64, turnover: f64) -> Traffic {
    let lost_per_day = held_mb * churn / 30.0;
    Traffic {
        placements: held_mb * turnover / 30.0,
        repair_receive: lost_per_day,
        repair_source: lost_per_day * 10.0 / 8.0,
        audits: 4.0 * 8.0 * 4.3 / 1000.0,
    }
}

fn sci(x: f64) -> String {
    if x == 0.0 {
        return "0".into();
    }
    format!("{x:.1e}")
}

/// All §6 tables as markdown, with the extra rows this simulator adds.
pub fn markdown_tables() -> String {
    let mut o = String::new();
    o.push_str("## Durability and availability math (design 01 §6), recomputed\n\n");
    o.push_str(
        "Model: each holder is lost independently with probability p in one repair window; ",
    );
    o.push_str("10 of 30 pieces rebuild a segment.\n\n");

    o.push_str("### 6.1 From a full segment (30 healthy, loss needs 21 or more lost)\n\n");
    o.push_str("| p per window |");
    let t1 = table_6_1();
    for (p, _) in &t1 {
        o.push_str(&format!(" {p:.2} |"));
    }
    o.push_str("\n|---|");
    for _ in &t1 {
        o.push_str("---|");
    }
    o.push_str("\n| P(segment lost) |");
    for (_, l) in &t1 {
        o.push_str(&format!(" {} |", sci(*l)));
    }
    o.push_str("\n\n");

    o.push_str("### 6.2 Waiting just above the repair trigger\n\n");
    o.push_str("Expected lost segments a year: 1e8 segments, 40 windows a year.\n\n");
    o.push_str(
        "| p | trigger 20: at 21 healthy | lost/yr | trigger 22: at 23 healthy | lost/yr |\n",
    );
    o.push_str("|---|---|---|---|---|\n");
    for r in table_6_2() {
        o.push_str(&format!(
            "| {:.2} | {} | {} | {} | {} |\n",
            r.p,
            sci(r.old_loss),
            sci(r.old_per_year),
            sci(r.new_loss),
            sci(r.new_per_year)
        ));
    }
    o.push_str("\nFrom monthly churn to p for a 9-day window, two readings:\n\n");
    o.push_str("| monthly churn | p, design's c·9/30 | worst case lost/yr | p, 1−(1−c)^(9/30) | worst case lost/yr |\n");
    o.push_str("|---|---|---|---|---|\n");
    for c in [0.10, 0.30] {
        let pl = window_p(c, 9.0, ChurnReading::Linear);
        let ps = window_p(c, 9.0, ChurnReading::Survival);
        let y = |p: f64| p_loss(23, 10, p) * SEGMENTS_LARGE * WINDOWS_PER_YEAR;
        o.push_str(&format!(
            "| {:.0}% | {:.3} | {} | {:.3} | {} |\n",
            c * 100.0,
            pl,
            sci(y(pl)),
            ps,
            sci(y(ps))
        ));
    }
    o.push('\n');

    o.push_str("### 6.3 Availability (10 pieces reachable right now)\n\n");
    o.push_str("| Who holds the 30 pieces | P(10 or more reachable) | P(not) |\n|---|---|---|\n");
    for (l, a) in table_6_3() {
        o.push_str(&format!("| {l} | {a:.4} | {} |\n", sci(1.0 - a)));
    }
    o.push('\n');

    o.push_str("### 6.4 Correlated failures (groups capped at 6 pieces)\n\n");
    o.push_str(
        "| Groups gone from 30 healthy | Left | P(loss), p = 0.05 on the rest |\n|---|---|---|\n",
    );
    for (g, left, l) in table_6_4() {
        o.push_str(&format!("| {g} | {left} | {} |\n", sci(l)));
    }
    o.push_str("\n| Two groups gone just above the trigger | Left | Survives outright | P(loss), p = 0.01 on the rest |\n|---|---|---|---|\n");
    for t in [22, 20] {
        let (left, ok, l) = two_groups_at_trigger(t, 0.01);
        o.push_str(&format!(
            "| trigger {t} ({} healthy) | {left} | {} | {} |\n",
            t + 1,
            if ok { "yes" } else { "no" },
            if ok { sci(l) } else { "1".into() }
        ));
    }
    o.push_str("\nBad release, worst case (15 slots, at most 3 pieces each):\n\n");
    o.push_str("| Slots wiped | From 30 healthy, left at worst | From 23 healthy, left at worst |\n|---|---|---|\n");
    for m in [6, 7] {
        o.push_str(&format!(
            "| {m} | {} | {} |\n",
            bad_release_worst_left(30, m, 3),
            bad_release_worst_left(23, m, 3)
        ));
    }
    o.push('\n');

    o.push_str(
        "### 6.5 Traffic per light node (500 MB held, churn 10%/month, turnover 30%/month)\n\n",
    );
    let t = traffic_6_5(500.0, 0.10, 0.30);
    o.push_str("| Flow | MB/day |\n|---|---|\n");
    o.push_str(&format!("| New placements | {:.1} |\n", t.placements));
    o.push_str(&format!(
        "| Repair: receiving | {:.1} |\n",
        t.repair_receive
    ));
    o.push_str(&format!(
        "| Repair: serving as source | {:.1} |\n",
        t.repair_source
    ));
    o.push_str(&format!("| Audits | {:.2} |\n", t.audits));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_6_1_matches_design() {
        let want = [1.3e-35, 2.5e-29, 4.4e-21, 5.8e-15, 4.5e-9, 7.3e-6];
        for ((p, got), w) in table_6_1().into_iter().zip(want) {
            assert_eq!(format!("{got:.1e}"), format!("{w:.1e}"), "p = {p}");
        }
        // The coordinator's 5.5e-15 is the first term of the sum.
        assert_eq!(format!("{:.1e}", binom_pmf(30, 0.1, 21)), "5.5e-15");
    }

    #[test]
    fn table_6_2_matches_design() {
        // (p, old, old/yr, new, new/yr) as printed: tails to 2 figures, per-year to 1.
        let want = [
            (0.01, 2.7e-19, 1e-9, 7.5e-23, 3e-13),
            (0.03, 1.2e-13, 5e-4, 3.0e-16, 1e-6),
            // The design prints 3.3e-13; the exact value is 3.245e-13, so 3.2e-13.
            (0.05, 4.7e-11, 0.19, 3.2e-13, 1e-3),
            (0.10, 1.2e-7, 490.0, 3.4e-9, 14.0),
        ];
        for (r, w) in table_6_2().into_iter().zip(want) {
            assert_eq!(r.p, w.0);
            assert_eq!(format!("{:.1e}", r.old_loss), format!("{:.1e}", w.1));
            assert_eq!(format!("{:.1e}", r.new_loss), format!("{:.1e}", w.3));
            assert_eq!(format!("{:.0e}", r.old_per_year), format!("{:.0e}", w.2));
            assert_eq!(format!("{:.0e}", r.new_per_year), format!("{:.0e}", w.4));
        }
    }

    #[test]
    fn churn_to_window_disagreement_is_documented() {
        // Design: 10% a month -> p about 3%, about 1e-6 lost a year at trigger 22.
        let p10 = window_p(0.10, 9.0, ChurnReading::Linear);
        assert!((p10 - 0.03).abs() < 1e-12);
        let y = |p: f64| p_loss(23, 10, p) * SEGMENTS_LARGE * WINDOWS_PER_YEAR;
        assert_eq!(format!("{:.0e}", y(p10)), "1e-6");
        // Design: 30% a month -> p about 9%, worst case about 3 a year. True with the linear
        // reading (3.4/yr); if 30% of nodes are gone after a month, p is 10.1% and it is ~16/yr.
        let p30 = window_p(0.30, 9.0, ChurnReading::Linear);
        assert!((y(p30) - 3.4).abs() < 0.1, "{}", y(p30));
        let p30s = window_p(0.30, 9.0, ChurnReading::Survival);
        assert!((p30s - 0.1015).abs() < 1e-3);
        assert!((y(p30s) - 16.5).abs() < 0.5, "{}", y(p30s));
    }

    #[test]
    fn table_6_3_matches_design() {
        let t = table_6_3();
        assert_eq!(format!("{:.2}", t[0].1), "0.57");
        assert!(t[1].1 > 0.999999);
        assert_eq!(format!("{:.3}", t[2].1), "0.978");
        assert!(t[3].1 > 0.9999);
        assert_eq!(format!("{:.3}", t[4].1), "0.987");
        // With n/k = 3 at one third online, the expected number online is exactly 10.
        assert!((30.0 / 3.0 - 10.0f64).abs() < 1e-12);
    }

    #[test]
    fn table_6_4_matches_design() {
        let t = table_6_4();
        assert_eq!((t[0].1, format!("{:.1e}", t[0].2)), (24, "2.6e-14".into()));
        assert_eq!((t[1].1, format!("{:.1e}", t[1].2)), (18, "6.3e-8".into()));
        assert_eq!((t[2].1, format!("{:.2}", t[2].2)), (12, "0.02".into()));
        let (left, ok, l) = two_groups_at_trigger(22, 0.01);
        assert_eq!((left, ok), (11, true));
        assert_eq!(format!("{:.3}", l), "0.005"); // "0.5% at p = 0.01"
        let (left, ok, _) = two_groups_at_trigger(20, 0.01);
        assert_eq!((left, ok), (9, false));
    }

    #[test]
    fn bad_release_stop_at_six_is_safe_only_from_a_full_segment() {
        assert_eq!(bad_release_worst_left(30, 6, 3), 12); // survives
        assert_eq!(bad_release_worst_left(30, 7, 3), 9); // the design's "7 slots kill"
        assert_eq!(bad_release_worst_left(23, 6, 3), 5); // not guaranteed at the trigger
    }

    #[test]
    fn table_6_5_matches_design() {
        let t = traffic_6_5(500.0, 0.10, 0.30);
        assert_eq!(format!("{:.1}", t.placements), "5.0");
        assert_eq!(format!("{:.1}", t.repair_receive), "1.7");
        assert_eq!(format!("{:.1}", t.repair_source), "2.1");
        assert_eq!(format!("{:.2}", t.audits), "0.14"); // the design rounds 0.1376 to 0.15
    }

    #[test]
    fn decision_sheet_figure() {
        assert_eq!(format!("{:.1e}", p_loss(30, 10, 0.1)), "5.8e-15");
    }

    #[test]
    fn availability_matches_binomial() {
        let a = availability(&[(30, 0.4)], 10);
        let b = binom_tail(30, 0.4, 10);
        assert!((a - b).abs() < 1e-12);
    }
}
