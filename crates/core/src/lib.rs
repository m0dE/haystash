//! # haystash-core — the trusted core
//!
//! Everything that must be right lives here and nowhere else: the primitives ([`crypto`]), the
//! signed claim ([`claim`]), custody of a user's keys ([`custody`]), locked cells and the
//! manifest rules ([`locked`]), and the sealing of a device's local records ([`local`]). No
//! networking, no storage. The optional `tls` module (feature `tls`) is where the native crates
//! get their post-quantum HTTPS clients.

pub mod claim;
pub mod crypto;
pub mod custody;
pub mod encoding;
pub mod error;
pub mod hlc;
pub mod local;
pub mod locked;
#[cfg(feature = "tls")]
pub mod tls;

pub use claim::Claim;
pub use crypto::Secret;
pub use custody::{RecoveryCode, UserKeys, Wrap};
pub use error::{Error, Result};
