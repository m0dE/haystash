//! # haystash-client: what an app or an integration links
//!
//! - [`Device`]: one of a customer's devices. It writes changes, reads everything in the
//!   log's order, adds and removes devices and senders, makes snapshots.
//! - [`Sender`]: an integration (or the platform acting for one). It seals new data to the
//!   customer's public key and appends it. It can read nothing back.
//! - [`RootKey`]: made with the log. It can always admit a new device, so the data survives
//!   the loss of every device. Where it is kept is the app's choice.
//!
//! The app supplies one thing: a [`Vault`], the place a device keeps its keys and its position
//! (one opaque blob). [`FileVault`] is a plain file, for examples and tests.
//!
//! What the library hands the app is a list of [`Item`]s in the log's order, each with its
//! position. The app applies them and calls [`Device::ack`]. What a change means and how two
//! conflicting changes are combined is the app's business: every device sees the same changes
//! in the same order, so every device that uses the same rule ends in the same state.

mod device;
mod http;
mod sender;
mod vault;

pub use device::{BlobRef, Device, Item, JoinRequest, Joining, Kind, MemberInfo, RootKey};
pub use haystash_core::crypto::SigningKey;
pub use haystash_core::Claim;
pub use haystash_log::entry::MAX_BODY;
pub use haystash_log::state::{Fatal, Role};
pub use haystash_log::H32;
pub use sender::{Receipt, Sender};
pub use vault::{FileVault, MemVault, Vault};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Nothing was lost: what was written stays queued and is sent on the next sync.
    #[error("the store cannot be reached: {0}")]
    Offline(String),
    #[error("the store refused ({code}): {message}")]
    Refused { code: String, message: String },
    /// The store served something an honest store cannot serve. The device stops reading.
    #[error("the store did not serve an honest log: {0}")]
    Store(String),
    #[error("this key was removed from the log")]
    Removed,
    #[error("{0}")]
    Crypto(#[from] haystash_core::Error),
    #[error("{0}")]
    Bad(String),
    #[error("the device's state could not be saved or read: {0}")]
    Vault(String),
}

impl From<Fatal> for Error {
    fn from(f: Fatal) -> Self {
        Error::Store(f.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;
