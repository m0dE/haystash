//! # haystash-gate — the Key Gate
//!
//! The platform's share of each user's split key. A platform embeds this router in its own
//! backend. It gives the platform **control** (who may unlock, from which device, under which
//! policy) without **access** (it never holds anything that decrypts user data on its own).
//!
//! Holds: user accounts (for sign-in), per-device gate secrets (encrypted at rest under the
//! gate master key — an HSM/KMS in production), *wrapped* user roots (useless without the
//! device secret or recovery code), public keys, the signed manifest of locked columns, and a
//! hash-chained, signed access log per user.
//!
//! Layout: [`Gate`] (`gate`) is opened with a [`GateConfig`] (`config`) and serves
//! [`Gate::router`] (`http`). The routes live by subject: `signup`, `login`, `tickets`,
//! `sessions`, `devices`, `approvals`, `recovery`, `wraps`, `events` and `admin`; password checks
//! in `passwords` and `lockout`; storage in `store`, `rows`, `policy` and `integrity`.

pub mod anchor;
pub mod custody;
pub mod migrate;
pub mod pwlimit;
pub mod ratelimit;
pub mod store;
#[cfg(feature = "test-util")]
pub mod test_util;
pub mod tls;

mod admin;
mod approvals;
mod config;
mod devices;
mod error;
mod events;
mod gate;
mod http;
mod imports;
mod integrity;
mod lockout;
mod login;
mod manifest;
mod passwords;
mod policy;
mod recovery;
mod rows;
mod sessions;
mod signup;
mod tickets;
mod wraps;

pub use anchor::ManifestAnchor;
pub use config::{
    GateConfig, GateOptions, FAILURE_FLOOR_MS, MAX_FAILURE_FLOOR_MS, SIGNUPS_PER_HOUR,
    UNFINISHED_TTL_MS,
};
pub use error::{bad, forbidden, not_found, unauthorized, ApiError, ApiResult};
pub use gate::Gate;
pub use imports::{AccountState, ImportReport, ImportUser};
pub use policy::Policy;
pub use sessions::Session;
pub use tickets::{MintError, Ticket};
