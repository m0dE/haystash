//! # haystash-device: the member device
//!
//! Design 01 §3–§4 and decisions D0–D5. The customer's side of the Haystash Network: it holds
//! the keys and the full local copy, and talks to relays (sync, inbox, hot tier) and the cold
//! tier. Everything it sends is sealed and signed here; nothing that leaves the device opens
//! without the space's keys.
//!
//! - [`node::DeviceNode`]: one device of one space — create, join, records, members, senders,
//!   sync, inbox. [`node::Joining`]: a device waiting for approval.
//! - [`archive`]: segments, snapshots, space heads, gc, restore (hot and cold).
//! - [`cold::ColdStore`]: the cold tier behind a trait; [`cold::MemCold`] really cuts pieces;
//!   [`cold_coordinator::CoordinatorCold`] goes through a coordinator, with the platform's
//!   [`cold_coordinator::GrantDesk`] for grants and the segment list.
//! - [`gate`]: the gate factor (freeze) and the recovery escrow (72 hours): `GateService`
//!   (axum router) and `GateClient`.
//! - [`vault`]: how keys are stored (two factors, `custody::Wrap`).
//! - [`recovery`]: the recovery kit.
//! - [`api`]: the local HTTP API on 127.0.0.1 for the app (`API.md`).
//! - [`test_util`]: N devices of one space against an in-process relay, gate, escrow and cold tier.

pub mod api;
pub mod archive;
pub mod clock;
pub mod cold;
pub mod cold_coordinator;
pub mod error;
pub mod events;
pub mod gate;
pub mod node;
pub mod recovery;
pub mod test_util;
pub mod vault;

pub use clock::{Clock, ManualClock, SystemClock};
pub use cold::{ColdStore, MemCold};
pub use cold_coordinator::{CoordinatorCold, GrantDesk};
pub use error::{DeviceError, Result};
pub use events::{Event, Warning};
pub use gate::{GateClient, GateService, Mode};
pub use node::{DeviceNode, JoinRequest, Joining, NodeConfig, RestoreFrom, Status, INBOX};
pub use recovery::{NewKit, Recovered, RecoveryKit, Via};
