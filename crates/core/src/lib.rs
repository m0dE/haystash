//! # haystash-core — the trusted core
//!
//! Everything that must be right lives here and nowhere else: primitives, the claim
//! envelope, custody, locked cells and the device's local sealing. No networking, no storage.

pub mod claim;
pub mod crypto;
pub mod custody;
pub mod encoding;
pub mod error;
pub mod hlc;
pub mod local;
pub mod locked;

pub use claim::Claim;
pub use crypto::Secret;
pub use custody::{RecoveryCode, UserKeys, Wrap};
pub use error::{Error, Result};
