//! What a platform and an operator see: the monthly invoice (design 02 §4 sample) with its
//! per-space CSV, and the operator statement.

use crate::error::{LedgerError, Result};
use crate::ids::{PartyId, PlatformId, Region, SpaceId, Tier};
use crate::money::{Qty, Usd};
use crate::settlement::{Payee, PayoutKind, SettlementReport, SurplusPreference};
use crate::usage::Holder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One space on the invoice's CSV.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvoiceSpaceLine {
    pub space: SpaceId,
    pub space_months: Qty,
    pub stored_gb_months: Qty,
    pub relay_gb: Qty,
    pub charge: Usd,
    /// Earned by light nodes on this property's PCs (before the platform's cap).
    pub rebate_earned: Usd,
}

/// A platform's invoice over one or more settled epochs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invoice {
    pub platform: PlatformId,
    pub label: String,
    pub active_spaces: u64,
    pub space_months: Qty,
    pub space_price: Option<Usd>,
    pub space_charges: Usd,
    pub included_stored_gb: Option<Qty>,
    pub stored_overage_gb_months: Qty,
    pub stored_overage_rate: Option<Usd>,
    pub stored_overage: Usd,
    pub included_traffic_gb: Option<Qty>,
    pub traffic_overage_gb: Qty,
    pub traffic_overage_rate: Option<Usd>,
    pub traffic_overage: Usd,
    pub light_nodes_active: u64,
    /// Light-node earnings applied against the bill.
    pub rebate: Usd,
    /// Light-node surplus beyond the bill (carried forward or paid out).
    pub surplus: Usd,
    pub surplus_preference: SurplusPreference,
    /// What the platform pays: `charges − rebate`. Before tax.
    pub subtotal: Usd,
    pub spaces: Vec<InvoiceSpaceLine>,
}

/// Build a platform's invoice from settled reports (for example every epoch of a month).
pub fn build_invoice(
    platform: &PlatformId,
    label: &str,
    reports: &[SettlementReport],
) -> Result<Invoice> {
    let mut inv = Invoice {
        platform: platform.clone(),
        label: label.to_string(),
        active_spaces: 0,
        space_months: Qty::ZERO,
        space_price: None,
        space_charges: Usd::ZERO,
        included_stored_gb: None,
        stored_overage_gb_months: Qty::ZERO,
        stored_overage_rate: None,
        stored_overage: Usd::ZERO,
        included_traffic_gb: None,
        traffic_overage_gb: Qty::ZERO,
        traffic_overage_rate: None,
        traffic_overage: Usd::ZERO,
        light_nodes_active: 0,
        rebate: Usd::ZERO,
        surplus: Usd::ZERO,
        surplus_preference: SurplusPreference::default(),
        subtotal: Usd::ZERO,
        spaces: Vec::new(),
    };
    let mut spaces: BTreeMap<SpaceId, InvoiceSpaceLine> = BTreeMap::new();
    let mut nodes = BTreeSet::new();
    // The same epoch twice would bill it twice.
    let mut epochs = BTreeSet::new();
    for r in reports {
        if !epochs.insert(r.epoch.id) {
            return Err(LedgerError::InvalidInput(format!(
                "epoch {} appears twice on one invoice",
                r.epoch.id
            )));
        }
        if let Some(pl) = r.platform(platform) {
            inv.space_months = inv.space_months.checked_add(pl.space_months)?;
            inv.space_charges = inv.space_charges.checked_add(pl.base)?;
            inv.stored_overage_gb_months = inv
                .stored_overage_gb_months
                .checked_add(pl.stored_overage_gb_months)?;
            inv.stored_overage = inv.stored_overage.checked_add(pl.stored_overage)?;
            inv.traffic_overage_gb = inv.traffic_overage_gb.checked_add(pl.traffic_overage_gb)?;
            inv.traffic_overage = inv.traffic_overage.checked_add(pl.traffic_overage)?;
            inv.rebate = inv.rebate.checked_add(pl.offset)?;
            inv.surplus = inv.surplus.checked_add(pl.surplus)?;
            inv.subtotal = inv.subtotal.checked_add(pl.net_due)?;
            inv.surplus_preference = pl.surplus_preference;
            if let Some(list) = &pl.list {
                inv.space_price = Some(list.space_price);
                inv.included_stored_gb = Some(list.included_stored_gb);
                inv.stored_overage_rate = Some(list.overage_stored_per_gb_month);
                inv.included_traffic_gb = Some(list.included_traffic_gb);
                inv.traffic_overage_rate = Some(list.overage_traffic_per_gb);
            }
        }
        for s in r.spaces.iter().filter(|s| &s.platform == platform) {
            let e = spaces
                .entry(s.space.clone())
                .or_insert_with(|| InvoiceSpaceLine {
                    space: s.space.clone(),
                    ..Default::default()
                });
            e.space_months = e.space_months.checked_add(s.space_months)?;
            e.stored_gb_months = e.stored_gb_months.checked_add(s.stored_gb_months)?;
            e.relay_gb = e.relay_gb.checked_add(s.relay_gb)?;
            e.charge = e.charge.checked_add(s.charge.total)?;
            e.rebate_earned = e.rebate_earned.checked_add(s.light_node_earned)?;
        }
        for w in &r.work {
            if let Holder::LightNode {
                platform: p, node, ..
            } = &w.holder
            {
                if p == platform && !w.paid.is_zero() {
                    nodes.insert(node.clone());
                }
            }
        }
    }
    inv.active_spaces = spaces.len() as u64;
    inv.light_nodes_active = nodes.len() as u64;
    inv.spaces = spaces.into_values().collect();
    Ok(inv)
}

fn row(label: &str, detail: &str, amount: &str) -> String {
    format!("{label:<30}{detail:>22}{amount:>14}\n")
}

impl Invoice {
    /// The invoice as text, in the layout of the design's sample.
    pub fn render(&self) -> String {
        let mut s = format!(
            "Haystash Network — invoice {} — {}\n",
            self.label, self.platform
        );
        let whole = Qty::units(self.active_spaces);
        let spaces_detail = match self.space_price {
            Some(p) if self.space_months == whole => format!("{} × {}", whole, p),
            Some(p) => format!("{} space-months × {}", self.space_months, p),
            None => String::new(),
        };
        s += &row(
            "Active spaces",
            &spaces_detail,
            &self.space_charges.to_string(),
        );
        if !self.stored_overage.is_zero() {
            s += &row(
                &format!(
                    "Overage (stored > {} GB)",
                    self.included_stored_gb.unwrap_or_default()
                ),
                &format!(
                    "{} GB × {}",
                    self.stored_overage_gb_months,
                    self.stored_overage_rate.unwrap_or_default()
                ),
                &self.stored_overage.to_string(),
            );
        }
        if !self.traffic_overage.is_zero() {
            s += &row(
                &format!(
                    "Overage (traffic > {} GB)",
                    self.included_traffic_gb.unwrap_or_default()
                ),
                &format!(
                    "{} GB × {}",
                    self.traffic_overage_gb,
                    self.traffic_overage_rate.unwrap_or_default()
                ),
                &self.traffic_overage.to_string(),
            );
        }
        if !self.rebate.is_zero() {
            s += &row(
                &format!(
                    "Light-node rebate ({} nodes active)",
                    Qty::units(self.light_nodes_active)
                ),
                "",
                &format!("−{}", self.rebate),
            );
        }
        if !self.surplus.is_zero() {
            let how = match self.surplus_preference {
                SurplusPreference::CarryForward => "carried forward as credits",
                SurplusPreference::PayOutInDollars => "paid by bank transfer",
            };
            s += &row(
                &format!("Light-node surplus ({how})"),
                "",
                &self.surplus.to_string(),
            );
        }
        s += &row("Subtotal", "", &self.subtotal.to_string());
        s += &row("VAT / sales tax", "", "as applicable");
        s += &row("Total due", "", &format!("{} + tax", self.subtotal));
        s += "Attached: per-space CSV (space id, usage per tier, rebate earned on that property's PCs)\n";
        s
    }

    /// The per-space CSV: amounts in dollars with six decimals, quantities in units.
    pub fn per_space_csv(&self) -> String {
        let mut s = String::from(
            "space_id,space_months,stored_gb_months,relay_gb,charge_usd,rebate_earned_usd\n",
        );
        for l in &self.spaces {
            s += &format!(
                "{},{},{},{},{},{}\n",
                l.space,
                plain_qty(l.space_months),
                plain_qty(l.stored_gb_months),
                plain_qty(l.relay_gb),
                plain_usd(l.charge),
                plain_usd(l.rebate_earned)
            );
        }
        s
    }
}

fn plain_qty(q: Qty) -> String {
    format!("{}.{:06}", q.0 / 1_000_000, q.0 % 1_000_000)
}

fn plain_usd(u: Usd) -> String {
    let sign = if u.0 < 0 { "-" } else { "" };
    let a = (u.0 as i128).abs();
    format!("{sign}{}.{:06}", a / 1_000_000, a % 1_000_000)
}

/// One line of an operator statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementLine {
    pub epoch: u64,
    pub kind: PayoutKind,
    pub region: Option<Region>,
    pub tier: Option<Tier>,
    pub units: Qty,
    pub price: Usd,
    pub owed: Usd,
    pub paid: Usd,
}

/// What a party earned over some epochs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorStatement {
    pub party: PartyId,
    pub lines: Vec<StatementLine>,
    pub total: Usd,
}

/// Build a statement for an operator, coordinator or auditor.
pub fn operator_statement(
    party: &PartyId,
    reports: &[SettlementReport],
) -> Result<OperatorStatement> {
    let mut lines = Vec::new();
    for r in reports {
        if let PartyId::Operator(op) = party {
            for w in &r.work {
                if matches!(&w.holder, Holder::Operator(o) if o == op) {
                    lines.push(StatementLine {
                        epoch: r.epoch.id,
                        kind: PayoutKind::OperatorWork,
                        region: Some(w.region.clone()),
                        tier: Some(w.tier),
                        units: w.units,
                        price: w.price,
                        owed: w.owed,
                        paid: w.paid,
                    });
                }
            }
        }
        for l in &r.payouts {
            if l.payee == Payee::Party(party.clone())
                && matches!(l.kind, PayoutKind::Coordination | PayoutKind::Audit)
            {
                lines.push(StatementLine {
                    epoch: r.epoch.id,
                    kind: l.kind,
                    region: None,
                    tier: None,
                    units: Qty::ZERO,
                    price: Usd::ZERO,
                    owed: l.amount,
                    paid: l.amount,
                });
            }
        }
    }
    let total = Usd::sum(lines.iter().map(|l| l.paid))?;
    Ok(OperatorStatement {
        party: party.clone(),
        lines,
        total,
    })
}

impl OperatorStatement {
    pub fn render(&self) -> String {
        let mut s = format!("Haystash Network — statement — {}\n", self.party);
        for l in &self.lines {
            let what = match (&l.region, l.tier) {
                (Some(r), Some(t)) => format!("{r} {t} {} × {}", l.units, l.price),
                _ => format!("{:?}", l.kind),
            };
            s += &format!("epoch {:<8}{what:<44}{:>14}\n", l.epoch, l.paid.to_string());
        }
        s += &format!("{:<58}{:>14}\n", "Total", self.total.to_string());
        s
    }
}
