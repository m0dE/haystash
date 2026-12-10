//! Coordinator: node registry and per-epoch node lists, the epoch beacon, placement under the
//! spread rule, light-node work queues, audits, health, loss timeouts, lazy repair with recuts,
//! deletion receipts, residency, and metering into `haystash-ledger`. It handles sealed bytes,
//! piece roots and blind ids only (D0).
//!
//! - [`Coordinator`]: the service as a library; [`Coordinator::tick`] does the epoch work.
//! - [`api`]: the HTTP routes; [`client::CoordinatorClient`]: the typed client, with
//!   [`client::prepare_submit`] and [`client::CoordinatorClient::fetch_segment`] for devices.
//! - [`test_util`]: [`test_util::start_coordinator`] and [`test_util::TestNet`].
//!
//! Prototype, local network only, not audited. See `NOTES.md` and `API.md`.

pub mod api;
pub mod client;
pub mod config;
pub mod coordinator;
pub mod error;
pub mod test_util;
pub mod tick;
pub mod types;

pub use config::CoordinatorConfig;
pub use coordinator::{beacon_of, Coordinator, Signed};
pub use error::{Error, Result};
pub use haystash_node::clock::{Clock, ManualClock, SharedClock, SystemClock};
