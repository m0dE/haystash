//! Injected time: the relay crate's [`Clock`] trait, with the machine's clock and a manual one
//! for tests. Every rule that depends on time (the 5-minute windows, segment age, the gc grace,
//! the 72-hour recovery wait) reads it from here.

pub use haystash_relay::clock::{Clock, ManualClock, SystemClock};
