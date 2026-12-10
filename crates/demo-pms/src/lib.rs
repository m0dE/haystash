//! # haystash-demo-pms: the hotel example of the overview (§2)
//!
//! Deliberately small. Two programs in one crate:
//!
//! - [`platform`]: the hotel software company's backend. Availability database (no guest
//!   details), a mock channel manager, the booking fetcher (a listed *sender* of each
//!   property's space: it can deliver, it cannot read), the gate half (freeze) and the grant
//!   desk for the cold tier.
//! - [`frontdesk`]: the app on a property's PC. Runs a `haystash-device` node in-process,
//!   talks to its local API over HTTP with the token, turns inbox deliveries into bookings and
//!   serves one page on 127.0.0.1.
//!
//! [`avail`] is the availability database; [`util`] holds small helpers (dates, seed files).
//! Choices and simplifications: `NOTES.md`.

pub mod avail;
pub mod frontdesk;
pub mod platform;
pub mod testing;
pub mod util;

pub use frontdesk::{Frontdesk, FrontdeskConfig};
pub use platform::{Platform, PlatformConfig};

/// The sample property every platform seeds.
pub const SAMPLE_PROPERTY: &str = "harbour-view";
/// The only delivery kind the booking fetcher sends.
pub const KIND_BOOKING: &str = "booking";
