//! Money, quantities and ratios in integer units.
//!
//! # Units
//!
//! * [`Usd`] is a signed count of **micro-dollars** (10⁻⁶ US$). One credit is one cent, that is
//!   10,000 micro-dollars (design 02 §4: "metered internally to 6 decimals").
//! * [`Qty`] is an unsigned count of **micro-units** of whatever the unit is: space-months,
//!   GB-months, GB. `Qty::units(1)` is one whole unit.
//! * A price is a [`Usd`] **per whole unit**.
//! * [`Bps`] is a share in basis points (10,000 = 100%); [`Ratio`] is an exact fraction.
//!
//! # Rounding rule (one rule for the whole crate)
//!
//! Every multiplication or division of money rounds **down** (towards zero; all money that is
//! multiplied is non-negative). Every share paid to someone is rounded down, and the treasury
//! receives whatever is left over, so the parts always add up to the whole exactly and rounding
//! dust always lands in the treasury. The only places that round **up** are protective bounds
//! that must not be overshot (for example the lower edge of the weekly 10% band, and the
//! auction's capacity target), and each says so where it does it.
//!
//! No floating point is used anywhere for money or quantities.

use crate::error::{LedgerError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Micro-dollars per dollar.
pub const MICROS_PER_DOLLAR: i64 = 1_000_000;
/// Micro-dollars per credit. One credit is exactly US$0.01.
pub const MICROS_PER_CREDIT: i64 = 10_000;
/// Micro-units per whole unit of a quantity.
pub const MICROS_PER_UNIT: u64 = 1_000_000;

/// Which way a division rounds. Only non-negative values are ever divided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rounding {
    /// Towards zero. The default for every amount paid or charged.
    Down,
    /// Away from zero. Only for protective bounds.
    Up,
}

fn div_round(num: i128, den: i128, r: Rounding) -> Result<i128> {
    if den == 0 {
        return Err(LedgerError::DivisionByZero);
    }
    if num < 0 || den < 0 {
        return Err(LedgerError::Negative("division operand".into()));
    }
    let q = num / den;
    Ok(match r {
        Rounding::Down => q,
        Rounding::Up if num % den != 0 => q + 1,
        Rounding::Up => q,
    })
}

/// An amount of US dollars, in micro-dollars.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Usd(pub i64);

impl Usd {
    pub const ZERO: Usd = Usd(0);

    /// From micro-dollars.
    pub const fn micros(m: i64) -> Usd {
        Usd(m)
    }
    /// From whole dollars. Panics on overflow (only for constants and tests).
    pub const fn dollars(d: i64) -> Usd {
        Usd(d * MICROS_PER_DOLLAR)
    }
    /// From cents. One cent is one credit.
    pub const fn cents(c: i64) -> Usd {
        Usd(c * MICROS_PER_CREDIT)
    }
    /// From credits (one credit = one cent).
    pub const fn credits(c: i64) -> Usd {
        Usd::cents(c)
    }
    pub const fn as_micros(self) -> i64 {
        self.0
    }
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
    pub fn checked_add(self, o: Usd) -> Result<Usd> {
        self.0
            .checked_add(o.0)
            .map(Usd)
            .ok_or(LedgerError::Overflow)
    }
    pub fn checked_sub(self, o: Usd) -> Result<Usd> {
        self.0
            .checked_sub(o.0)
            .map(Usd)
            .ok_or(LedgerError::Overflow)
    }
    pub fn checked_neg(self) -> Result<Usd> {
        self.0.checked_neg().map(Usd).ok_or(LedgerError::Overflow)
    }
    /// `self − o`, but never below zero.
    pub fn saturating_sub_floor0(self, o: Usd) -> Usd {
        Usd(self.0.saturating_sub(o.0).max(0))
    }
    /// Sum that stops at the largest or smallest representable amount instead of panicking.
    /// Only for read-only totals (reports, standings); booked amounts use [`Usd::sum`].
    pub fn saturating_sum<I: IntoIterator<Item = Usd>>(it: I) -> Usd {
        let s: i128 = it.into_iter().map(|u| u.0 as i128).sum();
        Usd(s.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
    }
    /// `self × num / den`, rounded as asked. `self` must not be negative.
    pub fn mul_ratio(self, num: u64, den: u64, r: Rounding) -> Result<Usd> {
        if self.0 < 0 {
            return Err(LedgerError::Negative(format!("{self}")));
        }
        let v = div_round(self.0 as i128 * num as i128, den as i128, r)?;
        i64::try_from(v).map(Usd).map_err(|_| LedgerError::Overflow)
    }
    /// `self × bps / 10,000`, rounded as asked.
    pub fn mul_bps(self, bps: Bps, r: Rounding) -> Result<Usd> {
        self.mul_ratio(bps.0 as u64, Bps::WHOLE as u64, r)
    }
    /// `self × ratio`, rounded as asked.
    pub fn mul(self, ratio: Ratio, r: Rounding) -> Result<Usd> {
        self.mul_ratio(ratio.num, ratio.den, r)
    }
    /// Sum with overflow checks.
    pub fn sum<I: IntoIterator<Item = Usd>>(it: I) -> Result<Usd> {
        it.into_iter().try_fold(Usd::ZERO, |a, b| a.checked_add(b))
    }
    /// Whole credits contained in this amount, rounded down.
    pub fn whole_credits(self) -> i64 {
        self.0 / MICROS_PER_CREDIT
    }
    /// `$1,161.30` when the amount is whole cents, otherwise all six decimals
    /// (`$0.000123`). Never rounds, so a printed amount is always the exact amount.
    pub fn to_dollars_string(self) -> String {
        let neg = self.0 < 0;
        let abs = (self.0 as i128).abs();
        let whole = abs / MICROS_PER_DOLLAR as i128;
        let frac = abs % MICROS_PER_DOLLAR as i128;
        let frac_s = if frac % MICROS_PER_CREDIT as i128 == 0 {
            format!("{:02}", frac / MICROS_PER_CREDIT as i128)
        } else {
            format!("{frac:06}")
        };
        format!(
            "{}${}.{}",
            if neg { "-" } else { "" },
            group_thousands(whole),
            frac_s
        )
    }
}

fn group_thousands(v: i128) -> String {
    let s = v.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

impl fmt::Display for Usd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dollars_string())
    }
}

/// A quantity in micro-units (space-months, GB-months, GB, TB-months: the unit is given by
/// context).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Qty(pub u64);

impl Qty {
    pub const ZERO: Qty = Qty(0);

    pub const fn micros(m: u64) -> Qty {
        Qty(m)
    }
    /// Thousandths of a unit: `Qty::milli(750)` is 0.75.
    pub const fn milli(m: u64) -> Qty {
        Qty(m * 1_000)
    }
    /// Whole units. Panics on overflow (only for constants and tests).
    pub const fn units(u: u64) -> Qty {
        Qty(u * MICROS_PER_UNIT)
    }
    pub const fn as_micros(self) -> u64 {
        self.0
    }
    pub const fn is_zero(self) -> bool {
        self.0 == 0
    }
    pub fn checked_add(self, o: Qty) -> Result<Qty> {
        self.0
            .checked_add(o.0)
            .map(Qty)
            .ok_or(LedgerError::Overflow)
    }
    pub fn saturating_sub(self, o: Qty) -> Qty {
        Qty(self.0.saturating_sub(o.0))
    }
    /// Sum that stops at the largest quantity instead of failing.
    pub fn saturating_sum<I: IntoIterator<Item = Qty>>(it: I) -> Qty {
        it.into_iter()
            .fold(Qty::ZERO, |a, b| Qty(a.0.saturating_add(b.0)))
    }
    pub fn sum<I: IntoIterator<Item = Qty>>(it: I) -> Result<Qty> {
        it.into_iter().try_fold(Qty::ZERO, |a, b| a.checked_add(b))
    }
    /// What this quantity costs at `price` per whole unit, rounded down.
    pub fn cost(self, price: Usd) -> Result<Usd> {
        if price.0 < 0 {
            return Err(LedgerError::Negative(format!("price {price}")));
        }
        let v = div_round(
            self.0 as i128 * price.0 as i128,
            MICROS_PER_UNIT as i128,
            Rounding::Down,
        )?;
        i64::try_from(v).map(Usd).map_err(|_| LedgerError::Overflow)
    }
    /// `self × other / 1 unit` (for example an allowance per space-month times the number of
    /// space-months), rounded down.
    pub fn times(self, other: Qty) -> Result<Qty> {
        self.mul_ratio(other.0, MICROS_PER_UNIT, Rounding::Down)
    }
    /// `self × num / den`, rounded as asked.
    pub fn mul_ratio(self, num: u64, den: u64, r: Rounding) -> Result<Qty> {
        let v = div_round(self.0 as i128 * num as i128, den as i128, r)?;
        u64::try_from(v).map(Qty).map_err(|_| LedgerError::Overflow)
    }
    /// Decimal string of whole units, trimmed: `140`, `0.75`.
    pub fn to_units_string(self) -> String {
        let whole = self.0 / MICROS_PER_UNIT;
        let frac = self.0 % MICROS_PER_UNIT;
        if frac == 0 {
            group_thousands(whole as i128)
        } else {
            let f = format!("{frac:06}");
            format!(
                "{}.{}",
                group_thousands(whole as i128),
                f.trim_end_matches('0')
            )
        }
    }
}

impl fmt::Display for Qty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_units_string())
    }
}

/// A share in basis points: 10,000 is 100%.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Bps(pub u32);

impl Bps {
    pub const WHOLE: u32 = 10_000;
    pub const ZERO: Bps = Bps(0);
    pub const HUNDRED_PERCENT: Bps = Bps(10_000);
    /// `part / whole` in basis points, rounded down; 0 when `whole` is 0.
    pub fn of_u128(part: u128, whole: u128) -> Bps {
        if whole == 0 {
            return Bps(0);
        }
        let v = part.saturating_mul(Bps::WHOLE as u128) / whole;
        Bps(v.min(u32::MAX as u128) as u32)
    }
}

/// An exact fraction `num / den`, used where basis points cannot express a placeholder
/// exactly (for example "a third", or the coordinator's two thirds of the 10% share).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ratio {
    pub num: u64,
    pub den: u64,
}

impl Ratio {
    pub const fn new(num: u64, den: u64) -> Ratio {
        Ratio { num, den }
    }
    pub fn validate(self, name: &str) -> Result<()> {
        if self.den == 0 || self.num > self.den {
            return Err(LedgerError::InvalidParams(format!(
                "{name} must be a fraction between 0 and 1"
            )));
        }
        Ok(())
    }
    /// Is `part / whole` strictly greater than this ratio? Exact, no rounding.
    pub fn exceeded_by(self, part: u128, whole: u128) -> bool {
        part * self.den as u128 > whole * self.num as u128
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_is_exact() {
        assert_eq!(Usd::cents(116_130).to_string(), "$1,161.30");
        assert_eq!(Usd::micros(123).to_string(), "$0.000123");
        assert_eq!(Usd::cents(-6_120).to_string(), "-$61.20");
        assert_eq!(Qty::milli(750).to_string(), "0.75");
        assert_eq!(Qty::units(2_000).to_string(), "2,000");
    }

    #[test]
    fn rounding_is_down_unless_asked() {
        let a = Usd::micros(10);
        assert_eq!(a.mul_ratio(1, 3, Rounding::Down).unwrap(), Usd::micros(3));
        assert_eq!(a.mul_ratio(1, 3, Rounding::Up).unwrap(), Usd::micros(4));
        assert_eq!(
            Qty::milli(750).cost(Usd::cents(24)).unwrap(),
            Usd::cents(18)
        );
        assert!(Usd::micros(-1).mul_ratio(1, 2, Rounding::Down).is_err());
        assert!(Usd::micros(i64::MAX).checked_add(Usd::micros(1)).is_err());
    }
}
