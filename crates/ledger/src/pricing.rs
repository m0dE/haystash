//! The platform price list (design 02 §3.4, §4, §7.3, §7.4).
//!
//! A platform pays one bundled price per space per month, which includes an allowance of
//! stored data and relay traffic; usage above the allowance is billed as overage. The list
//! changes at most once a quarter with notice, and a platform can lock a list for a year.

use crate::error::{LedgerError, Result};
use crate::ids::{PlatformId, Timestamp};
use crate::money::{Bps, Qty, Rounding, Usd};
use crate::params::CreditParams;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// One price list. Quantities are per space-month; prices are per whole unit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceList {
    /// Bundled price per space-month. Placeholder $0.60.
    pub space_price: Usd,
    /// Sealed data stored included per space-month, in GB-months. Placeholder 1 GB.
    pub included_stored_gb: Qty,
    /// Relay traffic included per space-month, in GB. Placeholder 2 GB.
    pub included_traffic_gb: Qty,
    /// Overage price per sealed GB-month stored above the allowance. Placeholder $0.10.
    pub overage_stored_per_gb_month: Usd,
    /// Overage price per GB of relay traffic above the allowance. Placeholder $0.10.
    pub overage_traffic_per_gb: Usd,
}

impl Default for PriceList {
    /// The design's placeholder list.
    fn default() -> Self {
        PriceList {
            space_price: Usd::cents(60),
            included_stored_gb: Qty::units(1),
            included_traffic_gb: Qty::units(2),
            overage_stored_per_gb_month: Usd::cents(10),
            overage_traffic_per_gb: Usd::cents(10),
        }
    }
}

/// What one space is charged for one settlement period.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCharge {
    /// `space_months × space_price`.
    pub base: Usd,
    pub stored_overage_gb_months: Qty,
    pub stored_overage: Usd,
    pub traffic_overage_gb: Qty,
    pub traffic_overage: Usd,
    pub total: Usd,
}

impl PriceList {
    pub fn validate(&self) -> Result<()> {
        for (name, v) in [
            ("space_price", self.space_price),
            (
                "overage_stored_per_gb_month",
                self.overage_stored_per_gb_month,
            ),
            ("overage_traffic_per_gb", self.overage_traffic_per_gb),
        ] {
            if v.is_negative() {
                return Err(LedgerError::InvalidParams(format!("{name} is negative")));
            }
        }
        Ok(())
    }

    /// The charge for one space. The allowance scales with the space-months billed (a space
    /// present for half the period gets half the allowance). Each amount is rounded down.
    pub fn charge(
        &self,
        space_months: Qty,
        stored_gb_months: Qty,
        relay_gb: Qty,
    ) -> Result<SpaceCharge> {
        let base = space_months.cost(self.space_price)?;
        // An allowance too large to hold covers any usage: saturate rather than fail.
        let stored_allow = self
            .included_stored_gb
            .times(space_months)
            .unwrap_or(Qty(u64::MAX));
        let traffic_allow = self
            .included_traffic_gb
            .times(space_months)
            .unwrap_or(Qty(u64::MAX));
        let so = stored_gb_months.saturating_sub(stored_allow);
        let to = relay_gb.saturating_sub(traffic_allow);
        let stored_overage = so.cost(self.overage_stored_per_gb_month)?;
        let traffic_overage = to.cost(self.overage_traffic_per_gb)?;
        Ok(SpaceCharge {
            base,
            stored_overage_gb_months: so,
            stored_overage,
            traffic_overage_gb: to,
            traffic_overage,
            total: Usd::sum([base, stored_overage, traffic_overage])?,
        })
    }

    /// This list with every price reduced by `discount`, rounded down.
    pub fn discounted(&self, discount: Bps) -> Result<PriceList> {
        let keep = Bps(Bps::WHOLE - discount.0.min(Bps::WHOLE));
        Ok(PriceList {
            space_price: self.space_price.mul_bps(keep, Rounding::Down)?,
            overage_stored_per_gb_month: self
                .overage_stored_per_gb_month
                .mul_bps(keep, Rounding::Down)?,
            overage_traffic_per_gb: self.overage_traffic_per_gb.mul_bps(keep, Rounding::Down)?,
            ..self.clone()
        })
    }
}

/// One entry in the published schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledList {
    pub announced_at: Timestamp,
    pub effective_from: Timestamp,
    pub list: PriceList,
}

/// The public price list over time. A change needs notice and may take effect at most once a
/// quarter (minimum interval between effective dates).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceSchedule {
    entries: Vec<ScheduledList>,
}

impl PriceSchedule {
    /// The first list, in force from `effective_from`. No notice rule applies to the first one.
    pub fn new(list: PriceList, effective_from: Timestamp) -> Result<PriceSchedule> {
        list.validate()?;
        Ok(PriceSchedule {
            entries: vec![ScheduledList {
                announced_at: effective_from,
                effective_from,
                list,
            }],
        })
    }

    /// Announce a change.
    pub fn announce(
        &mut self,
        list: PriceList,
        announced_at: Timestamp,
        effective_from: Timestamp,
        params: &CreditParams,
    ) -> Result<()> {
        list.validate()?;
        if effective_from < announced_at.plus_days(params.price_change_notice_days) {
            return Err(LedgerError::PriceRule(format!(
                "a change needs {} days' notice",
                params.price_change_notice_days
            )));
        }
        let last = self.entries.last().expect("schedule is never empty");
        if announced_at < last.announced_at {
            return Err(LedgerError::PriceRule(
                "announcements must be in time order".into(),
            ));
        }
        if effective_from
            < last
                .effective_from
                .plus_days(params.price_change_min_interval_days)
        {
            return Err(LedgerError::PriceRule(format!(
                "at most one change every {} days",
                params.price_change_min_interval_days
            )));
        }
        self.entries.push(ScheduledList {
            announced_at,
            effective_from,
            list,
        });
        Ok(())
    }

    /// The list in force at `t` (the first list for times before it).
    pub fn list_at(&self, t: Timestamp) -> &PriceList {
        &self
            .entries
            .iter()
            .rev()
            .find(|e| e.effective_from <= t)
            .unwrap_or(&self.entries[0])
            .list
    }

    pub fn entries(&self) -> &[ScheduledList] {
        &self.entries
    }
}

/// An annual price agreement (design 02 §7.4): the list in force when it is signed, less an
/// optional volume or prepayment discount, fixed for one year.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceAgreement {
    pub platform: PlatformId,
    pub list: PriceList,
    pub discount: Bps,
    pub starts: Timestamp,
    pub ends: Timestamp,
}

impl PriceAgreement {
    /// Lock the list in force at `at` for a year, with `discount` off every price. A discount
    /// deeper than the cap is refused (design 02 §9: no volume discount deeper than 30%).
    pub fn lock(
        platform: PlatformId,
        schedule: &PriceSchedule,
        at: Timestamp,
        discount: Bps,
        params: &CreditParams,
    ) -> Result<PriceAgreement> {
        if discount > params.max_discount {
            return Err(LedgerError::PriceRule(format!(
                "discount {} bps is deeper than the {} bps cap",
                discount.0, params.max_discount.0
            )));
        }
        Ok(PriceAgreement {
            platform,
            list: schedule.list_at(at).discounted(discount)?,
            discount,
            starts: at,
            ends: at.plus_days(params.price_lock_days),
        })
    }

    pub fn covers(&self, t: Timestamp) -> bool {
        self.starts <= t && t < self.ends
    }
}

/// The schedule plus every platform's agreements: answers "which list applies to this
/// platform at this time".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceBook {
    pub schedule: PriceSchedule,
    agreements: BTreeMap<PlatformId, Vec<PriceAgreement>>,
}

impl PriceBook {
    pub fn new(schedule: PriceSchedule) -> PriceBook {
        PriceBook {
            schedule,
            agreements: BTreeMap::new(),
        }
    }

    /// Add an agreement. Agreements of one platform may not overlap.
    pub fn add_agreement(&mut self, a: PriceAgreement) -> Result<()> {
        let list = self.agreements.entry(a.platform.clone()).or_default();
        if list.iter().any(|b| a.starts < b.ends && b.starts < a.ends) {
            return Err(LedgerError::PriceRule("agreements overlap".into()));
        }
        list.push(a);
        Ok(())
    }

    /// The list for `platform` at `t`: its agreement if one covers `t`, else the public list.
    pub fn list_for(&self, platform: &PlatformId, t: Timestamp) -> &PriceList {
        self.agreements
            .get(platform)
            .and_then(|v| v.iter().find(|a| a.covers(t)))
            .map(|a| &a.list)
            .unwrap_or_else(|| self.schedule.list_at(t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowance_and_overage() {
        let l = PriceList::default();
        // 1 space-month, 0.5 GB stored, 1 GB traffic: within allowance.
        let c = l
            .charge(Qty::units(1), Qty::milli(500), Qty::units(1))
            .unwrap();
        assert_eq!(c.total, Usd::cents(60));
        // 3 GB stored, 5 GB traffic: 2 GB and 3 GB over.
        let c = l
            .charge(Qty::units(1), Qty::units(3), Qty::units(5))
            .unwrap();
        assert_eq!(c.stored_overage, Usd::cents(20));
        assert_eq!(c.traffic_overage, Usd::cents(30));
        assert_eq!(c.total, Usd::cents(110));
    }

    #[test]
    fn schedule_rules() {
        let p = CreditParams::default();
        let t0 = Timestamp(1_800_000_000);
        let mut s = PriceSchedule::new(PriceList::default(), t0).unwrap();
        let dearer = PriceList {
            space_price: Usd::cents(70),
            ..PriceList::default()
        };
        // Too little notice.
        assert!(s
            .announce(dearer.clone(), t0.plus_days(40), t0.plus_days(95), &p)
            .is_err());
        // Too soon after the last change.
        assert!(s
            .announce(dearer.clone(), t0, t0.plus_days(80), &p)
            .is_err());
        s.announce(dearer.clone(), t0.plus_days(30), t0.plus_days(90), &p)
            .unwrap();
        assert_eq!(s.list_at(t0.plus_days(89)).space_price, Usd::cents(60));
        assert_eq!(s.list_at(t0.plus_days(90)).space_price, Usd::cents(70));
        // A second change within the same quarter is refused.
        assert!(s
            .announce(dearer, t0.plus_days(31), t0.plus_days(150), &p)
            .is_err());
    }

    #[test]
    fn lock_holds_for_a_year_and_discount_is_capped() {
        let p = CreditParams::default();
        let t0 = Timestamp(1_800_000_000);
        let mut book = PriceBook::new(PriceSchedule::new(PriceList::default(), t0).unwrap());
        let plat = PlatformId::new("pms");
        assert!(PriceAgreement::lock(plat.clone(), &book.schedule, t0, Bps(3_001), &p).is_err());
        let a = PriceAgreement::lock(plat.clone(), &book.schedule, t0, Bps(1_000), &p).unwrap();
        book.add_agreement(a).unwrap();
        let dearer = PriceList {
            space_price: Usd::cents(90),
            ..PriceList::default()
        };
        book.schedule
            .announce(dearer, t0.plus_days(30), t0.plus_days(100), &p)
            .unwrap();
        assert_eq!(
            book.list_for(&plat, t0.plus_days(200)).space_price,
            Usd::cents(54)
        );
        assert_eq!(
            book.list_for(&PlatformId::new("other"), t0.plus_days(200))
                .space_price,
            Usd::cents(90)
        );
        assert_eq!(
            book.list_for(&plat, t0.plus_days(365)).space_price,
            Usd::cents(90)
        );
    }
}
