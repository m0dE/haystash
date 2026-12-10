//! The 64-bit hybrid logical clock (design 01 §3.5): 48 bits of wall-clock milliseconds, then a
//! 16-bit counter, so comparing the integers compares the clocks.
//!
//! Rules: (1) a local event takes `max(last, now)` and bumps the counter on a tie; (2) a
//! received stamp more than [`MAX_AHEAD_MS`] ahead of `now` is refused, otherwise the clock
//! moves to the maximum; (3) along one device's chain stamps rise strictly (checked in
//! [`crate::change`]); (4) the total order is `(hlc, device id)` ([`crate::order`]).
//!
//! Every function takes `now` explicitly, so the rules are testable without a real clock.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fmt;

/// How far ahead of the receiver's clock a stamp may be (D2, G7): 5 minutes.
pub const MAX_AHEAD_MS: u64 = 5 * 60 * 1000;
const MS_MAX: u64 = (1 << 48) - 1;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Hlc(pub u64);

impl Hlc {
    pub const ZERO: Hlc = Hlc(0);

    pub fn new(ms: u64, counter: u16) -> Self {
        Hlc((ms.min(MS_MAX) << 16) | counter as u64)
    }
    pub fn ms(self) -> u64 {
        self.0 >> 16
    }
    pub fn counter(self) -> u16 {
        (self.0 & 0xffff) as u16
    }
    /// The next stamp after this one at wall time `now` (rule 1).
    pub fn next(self, now: u64) -> Hlc {
        let now = now.min(MS_MAX);
        if now > self.ms() {
            Hlc::new(now, 0)
        } else if self.counter() == u16::MAX {
            // Counter exhausted: borrow a millisecond (still strictly rising).
            Hlc::new(self.ms() + 1, 0)
        } else {
            Hlc(self.0 + 1)
        }
    }
}

impl fmt::Debug for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.ms(), self.counter())
    }
}

/// Rule 2's refusal, on its own: `Err(TooFarAhead)` if `stamp` is more than five minutes ahead
/// of `now`. Relays and devices call it on every change, delivery and member entry they receive.
pub fn check_not_ahead(stamp_ms: u64, now: u64) -> Result<()> {
    if stamp_ms > now.saturating_add(MAX_AHEAD_MS) {
        Err(Error::TooFarAhead)
    } else {
        Ok(())
    }
}

/// A device's clock. Holds only the last stamp it issued or observed.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Clock {
    last: Hlc,
}

impl Clock {
    pub fn new() -> Self {
        Self::default()
    }
    /// Resume after a restart: never issue a stamp at or below `last`.
    pub fn resume(last: Hlc) -> Self {
        Clock { last }
    }
    pub fn last(&self) -> Hlc {
        self.last
    }
    /// Rule 1: a stamp for a local event, strictly above every earlier one.
    pub fn tick(&mut self, now: u64) -> Hlc {
        self.last = self.last.next(now);
        self.last
    }
    /// Rule 2: observe a received stamp. Refused (and not observed) if more than five minutes
    /// ahead of `now`; otherwise the clock moves up to it.
    pub fn observe(&mut self, stamp: Hlc, now: u64) -> Result<()> {
        check_not_ahead(stamp.ms(), now)?;
        if stamp > self.last {
            self.last = stamp;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn layout_orders_by_time_then_counter() {
        let a = Hlc::new(1000, 5);
        assert_eq!((a.ms(), a.counter()), (1000, 5));
        assert!(Hlc::new(1000, 6) > a);
        assert!(Hlc::new(1001, 0) > Hlc::new(1000, u16::MAX));
        assert_eq!(Hlc::new(1000, u16::MAX).next(1000), Hlc::new(1001, 0));
    }

    #[test]
    fn five_minute_rule() {
        let now = 10_000_000;
        let mut c = Clock::new();
        assert!(c.observe(Hlc::new(now + MAX_AHEAD_MS, 0), now).is_ok());
        assert!(matches!(
            c.observe(Hlc::new(now + MAX_AHEAD_MS + 1, 0), now),
            Err(Error::TooFarAhead)
        ));
        assert_eq!(
            c.last(),
            Hlc::new(now + MAX_AHEAD_MS, 0),
            "refused stamp not observed"
        );
    }

    proptest! {
        /// Stamps issued by one clock rise strictly, whatever the wall clock does.
        #[test]
        fn ticks_rise_strictly(walls in prop::collection::vec(0u64..2_000_000, 1..200), seen in prop::collection::vec(0u64..2_000_000, 0..20)) {
            let mut c = Clock::new();
            let mut prev = Hlc::ZERO;
            for (i, w) in walls.iter().enumerate() {
                if let Some(s) = seen.get(i) { let _ = c.observe(Hlc::new(*s, 0), *w); }
                let t = c.tick(*w);
                prop_assert!(t > prev);
                prop_assert!(t.ms() >= *w);
                prev = t;
            }
        }

        /// Anything more than five minutes ahead is refused; anything else is accepted.
        #[test]
        fn ahead_refused_exactly_past_five_minutes(now in 0u64..1u64 << 40, ahead in 0u64..2 * MAX_AHEAD_MS) {
            let r = Clock::new().observe(Hlc::new(now + ahead, 0), now);
            prop_assert_eq!(r.is_ok(), ahead <= MAX_AHEAD_MS);
        }
    }
}
