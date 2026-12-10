//! Storage node (anchor or light): holds sealed pieces it cannot read and answers audits.
//!
//! - [`core::NodeCore`]: the logic both modes share (store with caps, verify, serve, audit,
//!   delete with receipts, status and release signalling).
//! - [`anchor`]: anchor mode, an HTTP server.
//! - [`light`]: light mode, outbound polling only, no listening socket.
//! - [`client::AnchorClient`]: typed client for the anchor API.
//! - [`uplink::Uplink`]: the node's client for its coordinator.
//! - [`wire`]: request and reply types shared with the coordinator; [`auth`]: signed requests.
//! - [`test_util`]: start nodes in-process.
//!
//! Prototype, local network only, not audited. See `NOTES.md` and `API.md`.

pub mod anchor;
pub mod auth;
pub mod client;
pub mod clock;
pub mod core;
pub mod light;
pub mod store;
pub mod test_util;
pub mod uplink;
pub mod wire;

pub use crate::core::{NodeCore, NodeError, NodeSettings};
pub use clock::{Clock, ManualClock, SharedClock, SystemClock};
pub use store::Caps;
