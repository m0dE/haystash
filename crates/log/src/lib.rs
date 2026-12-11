//! # haystash-log: the sealed log
//!
//! One customer's data as one ordered log of signed entries (`docs/SEALED-LOG.md`). This crate
//! is the whole protocol and has no I/O: the store and every device run the same checks from
//! here, so there is one copy of each rule.
//!
//! - [`entry`]: what an entry holds, the record the store keeps, and the chain.
//! - [`state::LogState`]: who may do what at each position. [`LogState::check`] says whether
//!   an entry would count next; [`LogState::accept`] takes the next record.
//! - [`keys`]: the secrets of each epoch and the sealing done with them.
//! - [`auth`]: signed requests to the store and the store's receipts.
//!
//! Every signed object is a `haystash_core::Claim`; every primitive is `haystash_core::crypto`.

pub mod api;
pub mod auth;
pub mod entry;
pub mod ids;
pub mod keys;
pub mod state;

pub use entry::{Entry, Record};
pub use ids::{ChainRef, H32};
pub use keys::KeyRing;
pub use state::{Accepted, Fatal, LogState, Reason, Resume, Role, What};
