//! Entries, the record the store keeps for each, and the chain.
//!
//! An entry is a signed claim of one of five kinds. Its id is the hash of what was signed, so
//! the same entry always has the same id.
//!
//! | Kind | Signed by | Body |
//! |---|---|---|
//! | `log/genesis` | the root key | [`GenesisBody`]: the root, the first device, epoch 0 |
//! | `log/control` | an admin device or the root | [`ControlBody`]: add or remove a key, start an epoch |
//! | `log/data` | a device | [`DataBody`]: one change, sealed under the epoch's content key |
//! | `log/delivery` | a sender | [`DeliveryBody`]: new data, sealed to the epoch's box key |
//! | `log/snapshot` | a device | [`SnapshotBody`]: "blob B holds the full state at position P" |
//!
//! The store puts each accepted entry in a [`Record`] at the next position and chains it:
//! `head(n) = SHA-256("haystash-log-chain:v1", log, n, entry id, head(n-1))`, with
//! `head(0) = 0`. Whoever holds `head(n)` holds a commitment to every entry up to `n`.

use crate::ids::{b64bytes, ChainRef, H32};
use haystash_core::crypto::sha256;
use haystash_core::encoding::Transcript;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_GENESIS: &str = "log/genesis";
pub const KIND_CONTROL: &str = "log/control";
pub const KIND_DATA: &str = "log/data";
pub const KIND_DELIVERY: &str = "log/delivery";
pub const KIND_SNAPSHOT: &str = "log/snapshot";

/// An epoch's secret sealed to one key (a device's box key or the root's).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedTo {
    /// Key id of the recipient's signing key.
    pub to: String,
    #[serde(with = "b64bytes")]
    pub sealed: Vec<u8>,
}

/// One past or current epoch's secret, sealed to a device being added.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedEpoch {
    pub epoch: u32,
    #[serde(with = "b64bytes")]
    pub sealed: Vec<u8>,
}

/// A new epoch: its public box key, and its secret sealed to every device and to the root.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EpochStart {
    pub epoch: u32,
    #[serde(with = "b64bytes")]
    pub box_pub: Vec<u8>,
    pub secrets: Vec<SealedTo>,
}

/// The first entry. Its id is the log's id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GenesisBody {
    #[serde(with = "b64bytes")]
    pub root_sign: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub root_box: Vec<u8>,
    /// The first device. It has the admin right.
    #[serde(with = "b64bytes")]
    pub device_sign: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub device_box: Vec<u8>,
    /// Epoch 0.
    pub epoch: EpochStart,
    /// Random, so two logs of one root differ.
    pub nonce: H32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// A new device, with every epoch's secret sealed to it.
    AddDevice {
        #[serde(with = "b64bytes")]
        sign_pub: Vec<u8>,
        #[serde(with = "b64bytes")]
        box_pub: Vec<u8>,
        admin: bool,
        secrets: Vec<SealedEpoch>,
    },
    /// A sender: it may append deliveries, at most `per_day` a day, and read nothing.
    AddSender {
        #[serde(with = "b64bytes")]
        sign_pub: Vec<u8>,
        label: String,
        per_day: u32,
    },
    /// Remove a device or a sender. Removing a device needs an [`Op::Epoch`] in the same entry.
    Remove { key: String },
    /// Start the next epoch. Must be the last op of its entry.
    Epoch(EpochStart),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ControlBody {
    pub log: H32,
    /// The control entry before this one (the genesis id for the first). A control entry whose
    /// `prev` is not the latest control entry does not count.
    pub prev: H32,
    /// What the author had seen of the chain. Only the root key, which holds no copy of the
    /// log, may leave it out.
    pub seen: Option<ChainRef>,
    pub ops: Vec<Op>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DataBody {
    pub log: H32,
    pub epoch: u32,
    pub seen: ChainRef,
    /// The author's own count: its first change is 1, its next 2. A change counts only if it
    /// is its author's next one, so the same change chained twice counts once.
    pub n: u64,
    #[serde(with = "b64bytes")]
    pub iv: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub ct: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeliveryBody {
    pub log: H32,
    pub epoch: u32,
    #[serde(with = "b64bytes")]
    pub sealed: Vec<u8>,
}

/// "The sealed blob `blob` holds the full state after every entry up to `seen.position`."
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SnapshotBody {
    pub log: H32,
    pub epoch: u32,
    /// The position the snapshot covers and the chain value there.
    pub seen: ChainRef,
    /// The latest control entry at or before that position.
    pub control_at: H32,
    pub blob: H32,
}

/// A verified, parsed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Control(ControlBody),
    Data(DataBody),
    Delivery(DeliveryBody),
    Snapshot(SnapshotBody),
}

impl Entry {
    /// What the author said it had seen, if this kind of entry says so.
    pub fn seen(&self) -> Option<ChainRef> {
        match self {
            Entry::Control(b) => b.seen,
            Entry::Data(b) => Some(b.seen),
            Entry::Snapshot(b) => Some(b.seen),
            Entry::Delivery(_) => None,
        }
    }
}

/// The most bytes one change or one delivery may hold. Sealed, padded and signed, an entry of
/// this size still fits in the megabyte a store allows a record. Larger things are blobs.
pub const MAX_BODY: usize = 500_000;

/// What the store keeps and serves for one position.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub position: u64,
    /// The store's clock when it accepted the entry. Information only: no rule depends on it.
    pub at_ms: u64,
    /// Position of the latest control entry before this one (0 for genesis). Lets the store
    /// find the control line without an index. No rule depends on it.
    pub control_before: u64,
    pub head: H32,
    pub entry: Claim,
}

/// The id of an entry: the hash of exactly what its signature covers.
pub fn entry_id(entry: &Claim) -> haystash_core::Result<H32> {
    Ok(H32(entry.signed_hash()?))
}

/// The chain value at `position`, given the one before it.
pub fn chain(log: &H32, prev: &H32, position: u64, entry: &H32) -> H32 {
    let mut t = Transcript::new("haystash-log-chain:v1");
    t.field(&log.0)
        .field(&position.to_be_bytes())
        .field(&entry.0)
        .field(&prev.0);
    H32(sha256(&t.into_bytes()))
}
