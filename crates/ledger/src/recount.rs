//! Independent recount (design 02 §12, D10 Phase 3 gate): recompute a settlement report
//! from raw records and flag every difference.
//!
//! The recounter needs the raw usage, work and audit records it trusts (for example rebuilt
//! from signed receipts), the same price lists and tier prices, and the same parameters.
//! It reports exact differences line by line, and the largest relative deviation, which the
//! Phase 3 gate compares with its 1% tolerance.

use crate::error::Result;
use crate::ids::PlatformId;
use crate::money::{Bps, Usd};
use crate::params::SettlementParams;
use crate::settlement::{settle, PlatformTerms, SettlementReport};
use crate::usage::{check_metering, MeteringMismatch, SettlementInput, TierPrices};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One difference between a report and its recount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Difference {
    pub item: String,
    /// Amount in micro-dollars, when the item is an amount.
    pub reported: Option<i64>,
    pub recounted: Option<i64>,
}

impl Difference {
    /// `|reported − recounted| / |recounted|` in basis points; non-amount items count 0.
    pub fn deviation(&self) -> Bps {
        match (self.reported, self.recounted) {
            (Some(a), Some(b)) => {
                let d = (a as i128 - b as i128).unsigned_abs();
                let base = (b as i128).unsigned_abs().max(1);
                Bps::of_u128(d, base)
            }
            _ => Bps(0),
        }
    }
}

/// The outcome of a recount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecountResult {
    /// The report is internally consistent (conservation, root, commitment).
    pub report_integrity_ok: bool,
    /// The report was settled for the same epoch (id and dates), under the same parameters
    /// and tier prices as the recount. These are not metering, so no tolerance applies.
    #[serde(default)]
    pub terms_match: bool,
    pub differences: Vec<Difference>,
    /// Usage and work disagree in the raw records themselves (listed, not judged).
    pub metering_mismatches: Vec<MeteringMismatch>,
    /// Largest relative deviation over amount differences.
    pub max_deviation: Bps,
}

impl RecountResult {
    /// The report is exactly what the raw records give.
    pub fn exact(&self) -> bool {
        self.report_integrity_ok && self.differences.is_empty()
    }
    /// Every amount is within `tolerance` of the recount, the report is intact, and it was
    /// settled for the same epoch under the same parameters and prices.
    pub fn within(&self, tolerance: Bps) -> bool {
        self.report_integrity_ok && self.terms_match && self.max_deviation <= tolerance
    }
}

fn cmp_amounts(
    out: &mut Vec<Difference>,
    prefix: &str,
    reported: &BTreeMap<String, Usd>,
    recounted: &BTreeMap<String, Usd>,
) {
    let keys: BTreeSet<&String> = reported.keys().chain(recounted.keys()).collect();
    for k in keys {
        let a = reported.get(k).copied().unwrap_or_default();
        let b = recounted.get(k).copied().unwrap_or_default();
        if a != b {
            out.push(Difference {
                item: format!("{prefix} {k}"),
                reported: Some(a.0),
                recounted: Some(b.0),
            });
        }
    }
}

fn amounts(report: &SettlementReport) -> [BTreeMap<String, Usd>; 3] {
    let platforms = report
        .platforms
        .iter()
        .flat_map(|p| {
            [
                (format!("{} gross", p.platform), p.gross),
                (format!("{} net due", p.platform), p.net_due),
            ]
        })
        .collect();
    let spaces = report
        .spaces
        .iter()
        .map(|s| (s.space.to_string(), s.charge.total))
        .collect();
    let payouts = report
        .payouts
        .iter()
        .map(|l| (format!("{:?}/{:?}", l.payee, l.kind), l.amount))
        .collect();
    [platforms, spaces, payouts]
}

/// Recount `report` from `raw` records and compare.
pub fn recount(
    report: &SettlementReport,
    raw: &SettlementInput,
    terms: &BTreeMap<PlatformId, PlatformTerms>,
    prices: &TierPrices,
    params: &SettlementParams,
) -> Result<RecountResult> {
    let fresh = settle(raw, terms, prices, params)?;
    let mut differences = Vec::new();
    let integrity = report.verify_integrity().is_ok();
    let terms_match = report.epoch == fresh.epoch
        && report.params == fresh.params
        && report.prices == fresh.prices;
    if report.epoch != fresh.epoch {
        differences.push(Difference {
            item: "epoch (id or dates)".into(),
            reported: None,
            recounted: None,
        });
    }
    if report.input_digest != fresh.input_digest {
        differences.push(Difference {
            item: "input digest (records differ from the raw records)".into(),
            reported: None,
            recounted: None,
        });
    }
    if report.prices != fresh.prices {
        differences.push(Difference {
            item: "tier prices".into(),
            reported: None,
            recounted: None,
        });
    }
    if report.params != fresh.params {
        differences.push(Difference {
            item: "parameters".into(),
            reported: None,
            recounted: None,
        });
    }
    let [rp, rs, rl] = amounts(report);
    let [fp, fs, fl] = amounts(&fresh);
    cmp_amounts(&mut differences, "platform", &rp, &fp);
    cmp_amounts(&mut differences, "space", &rs, &fs);
    cmp_amounts(&mut differences, "payout", &rl, &fl);
    if report.payout_root != fresh.payout_root {
        differences.push(Difference {
            item: "payout root".into(),
            reported: None,
            recounted: None,
        });
    }
    // Everything the comparisons above do not name (work lines, light-node netting, totals,
    // per-space usage) is covered by the commitment, which hashes the whole report. A report
    // that differs anywhere from the recount therefore never counts as exact.
    if report.commitment != fresh.commitment {
        differences.push(Difference {
            item: "report content (commitment)".into(),
            reported: None,
            recounted: None,
        });
    }
    let max_deviation = differences
        .iter()
        .map(|d| d.deviation())
        .max()
        .unwrap_or_default();
    Ok(RecountResult {
        report_integrity_ok: integrity,
        terms_match,
        differences,
        metering_mismatches: check_metering(raw)?,
        max_deviation,
    })
}
