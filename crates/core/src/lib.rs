//! # haystash-core: the trusted core
//!
//! Everything that must be right lives here and nowhere else: the primitives ([`crypto`]), the
//! signed claim ([`claim`]) and the code that ties a new device to its approver
//! ([`approval`]). No networking, no storage. The optional `tls` module (feature `tls`) is
//! where the native crates get their post-quantum HTTPS clients.

pub mod approval;
pub mod claim;
pub mod crypto;
pub mod encoding;
pub mod error;
#[cfg(feature = "tls")]
pub mod tls;

pub use claim::Claim;
pub use crypto::Secret;
pub use error::{Error, Result};
