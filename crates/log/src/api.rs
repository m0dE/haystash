//! What the store and its callers say to each other (JSON over HTTP).
//!
//! | Route | Who | What |
//! |---|---|---|
//! | `GET /v1/info` | anyone | [`Info`]: the store's public key and limits |
//! | `POST /v1/logs` | holder of a create token, if the store has any | Body: the genesis entry. Reply: [`AppendReply`] |
//! | `POST /v1/logs/{log}/entries` | the entry's signer | Body: an entry. Reply: [`AppendReply`] |
//! | `GET /v1/logs/{log}` | any listed key | [`Status`] |
//! | `GET /v1/logs/{log}/control` | any listed key | [`ReadReply`] with the control records |
//! | `GET /v1/logs/{log}/entries?after=&limit=&wait_ms=` | a device or the root | [`ReadReply`] |
//! | `POST /v1/logs/{log}/trim` | a device | Body: [`TrimRequest`]. Reply: [`Status`] |
//! | `PUT`, `GET`, `DELETE /v1/logs/{log}/blobs/{id}` | a device (`GET`: or the root) | The sealed bytes |
//!
//! Every route but the first three needs the `x-haystash-auth` header ([`crate::auth`]).
//! A refusal is an [`ErrorReply`] with a 4xx or 5xx status.

use crate::entry::Record;
use crate::ids::{b64bytes, H32};
use crate::state::SnapshotAt;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Info {
    /// The store's public signing key: receipts verify with it, requests are addressed to it.
    #[serde(with = "b64bytes")]
    pub key: Vec<u8>,
    pub max_entry_bytes: usize,
    pub max_blob_bytes: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The latest position and the chain value there.
    pub position: u64,
    pub head: H32,
    /// Changes, deliveries and snapshots at or before this position are gone.
    pub trimmed_to: u64,
    /// The latest snapshot entry.
    pub snapshot: Option<SnapshotAt>,
    pub epoch: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReadReply {
    pub records: Vec<Record>,
    pub status: Status,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AppendReply {
    /// A `log/receipt` claim signed by the store.
    pub receipt: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TrimRequest {
    pub up_to: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ErrorReply {
    /// A stable short name (`stale-epoch`, `removed`, `no-log`, …).
    pub error: String,
    pub message: String,
}

/// The header that carries a create token.
pub const CREATE_HEADER: &str = "x-haystash-create";
