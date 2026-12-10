//! # haystash-relay: the always-on meeting point of a space's devices and senders
//!
//! Design 01 §4.1 and §5.1. A relay stores and forwards sealed bytes and public membership
//! records for many spaces at once. It holds no key that opens anything (D0): it can lose or
//! withhold, never read. Every check on a signed object is the space crate's
//! (`haystash_space::relay_view`, `haystash_space::sync`); this crate adds storage, the member
//! line, sessions, quotas by day, receipts, the hot tier, gc, replication to peer relays and
//! metering.
//!
//! - [`relay::Relay`]: the rules, without HTTP. [`server`]: the routes (`API.md`).
//! - [`client`]: the typed client (`RelayClient`, `SpaceSession`, `sync_round`).
//! - [`test_util`]: start relays in-process, make spaces.
//! - [`clock`]: injected time.

pub mod client;
pub mod clock;
pub mod error;
pub mod relay;
mod replicate;
pub mod server;
mod store;
pub mod test_util;
pub mod wire;

pub use client::{Authenticate, ClientError, RelayClient, SpaceSession, SyncRound};
pub use clock::{Clock, ManualClock, SystemClock};
pub use error::{codes, Refusal, RelayError};
pub use relay::{Config, Peer, Relay};
pub use wire::{verify_receipt, verify_relay_heads, Outcome, ReceiptBody};
