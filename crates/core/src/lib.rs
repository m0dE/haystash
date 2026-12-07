//! # haystash-core — the trusted core
//!
//! Everything that must be right lives here and nowhere else: primitives, the claim
//! envelope, stream rules N and R, custody, key transparency, evidence, erasure coding,
//! placement and the merge function. No networking, no storage. See `docs/DESIGN.md`.

pub mod audit;
pub mod claim;
pub mod crypto;
pub mod custody;
pub mod doc;
pub mod encoding;
pub mod error;
pub mod hlc;
pub mod kt;
pub mod local;
pub mod locked;
pub mod merkle;
pub mod placement;
pub mod shards;
pub mod stream;

pub use claim::Claim;
pub use crypto::Secret;
pub use custody::{RecoveryCode, UserKeys, Wrap};
pub use doc::{DocChange, DocState, DocStore};
pub use error::{Error, Result};
pub use hlc::HybridClock;
pub use stream::{Author, Ingest, Replica, ReplicaState, StreamKeys};
