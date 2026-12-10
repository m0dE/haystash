//! Wire types shared by nodes and the coordinator. JSON over HTTP; hashes and bytes are
//! base64url strings; signed objects travel as `haystash-core` claims.
//!
//! Everything a coordinator asks of a node is a claim signed by the coordinator (store, audit,
//! delete orders), so the same check runs whether the order arrived over the anchor's HTTP
//! server or inside a light node's poll reply.

use haystash_core::Claim;
use haystash_pieces::registry::NodeKind;
use haystash_pieces::{Bytes, Piece, PieceDescriptor, H32};
use serde::{Deserialize, Serialize};

pub const KIND_STORE_ORDER: &str = "store-order";
pub const KIND_AUDIT_ORDER: &str = "audit-order";
pub const KIND_DELETE_ORDER: &str = "delete-order";

/// Routes. Anchor routes are served by anchors; coordinator routes by the coordinator.
pub mod routes {
    pub const ANCHOR_PIECES: &str = "/v1/pieces";
    pub const ANCHOR_AUDIT: &str = "/v1/audit";
    pub const ANCHOR_DELETE: &str = "/v1/delete";
    pub const ANCHOR_STATUS: &str = "/v1/status";
    pub const COORD_INFO: &str = "/v1/info";
    pub const COORD_REGISTER: &str = "/v1/node/register";
    pub const COORD_POLL: &str = "/v1/node/poll";
}

/// Coordinator-signed order to hold one piece. The node checks the bytes against `piece.root`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StoreOrder {
    pub node: String,
    pub piece: PieceDescriptor,
    pub placed_epoch: u64,
    /// `claim_hash` of the repairer's recut claim when the piece comes from a repair.
    pub recut: Option<H32>,
}

/// Coordinator-signed order to delete pieces, carrying the member-signed request (`delete` or
/// `gc`) the deletion is for. Nodes never delete on a coordinator's word alone (design 01 §7.3).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeleteOrder {
    pub node: String,
    pub request: Claim,
    /// The member's public signing key the request is signed with.
    pub member_key: Bytes,
    pub blind_ids: Vec<H32>,
}

/// A store order with the piece bytes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StorePiece {
    pub order: Claim,
    pub bytes: Bytes,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case", tag = "outcome")]
pub enum StoreOutcome {
    Stored,
    /// The piece or order is wrong (bad root, bad signature, another node's order).
    Refused {
        reason: String,
    },
    /// Over the disk or traffic cap. The node reports status `full` until it has room.
    Full {
        reason: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StoreReply {
    pub blind_id: H32,
    pub index: u16,
    pub outcome: StoreOutcome,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditRequest {
    /// Coordinator-signed `audit-order` claim whose body is a `pieces::audit::Challenge`.
    pub order: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuditReply {
    /// Node-signed `audit-answer` claim.
    pub answer: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    /// Coordinator-signed `delete-order` claim.
    pub order: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeleteReply {
    /// Node-signed `deletion-receipt` claim.
    pub receipt: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PieceReply {
    pub piece: Piece,
}

/// What a node says about itself: room, traffic, version signalling.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeStatusReport {
    pub node: String,
    pub kind: NodeKind,
    pub version: String,
    /// Versions this node is ready to run (governance activation signal, D9).
    pub ready_versions: Vec<String>,
    pub release_slot: u16,
    pub pieces: u64,
    pub used_bytes: u64,
    pub disk_cap: u64,
    pub traffic_today: u64,
    pub traffic_cap: u64,
    /// Out of disk room: publish as `Full`.
    pub full: bool,
    /// Daily traffic cap reached: publish as `Full` too, so placement skips it.
    pub traffic_exhausted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegisterRequest {
    /// Node-signed `node-record`.
    pub record: Claim,
    /// Platform-signed (light) or operator-signed (anchor) `node-vouch`.
    pub vouch: Claim,
    /// Anchors: the base URL the coordinator reaches them at. Light nodes: none.
    pub url: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RegisterReply {
    pub node: String,
    /// The node enters the node list of this epoch (design 01 §5.7: active next epoch).
    pub active_from_epoch: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CoordinatorInfo {
    /// Key id of the coordinator's signing key.
    pub coordinator: String,
    pub public_key: Bytes,
    pub coordinator_id: String,
    pub region: String,
    pub epoch: u64,
    pub epoch_ms: u64,
    pub genesis_ms: u64,
    pub release_slots: u16,
}

/// Release rollout state (D9: 15 slots; stop at 6 until one audit cycle passed).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Rollout {
    pub version: String,
    /// Slots `0..open_slots` may run `version`.
    pub open_slots: u16,
    pub slots: u16,
}

impl Rollout {
    /// Whether a node in `slot` may move to this version now.
    pub fn allows(&self, slot: u16) -> bool {
        slot < self.open_slots
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FetchTask {
    pub blind_id: H32,
    pub index: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AnswerResult {
    /// `Challenge::id()` of the challenge.
    pub challenge: H32,
    pub answer: Option<Claim>,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FetchResult {
    pub blind_id: H32,
    pub index: u16,
    /// `None`: the node does not have it or is over its traffic cap.
    pub bytes: Option<Bytes>,
}

/// What a light node did since its last poll.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct WorkResults {
    pub stored: Vec<StoreReply>,
    pub answers: Vec<AnswerResult>,
    pub pieces: Vec<FetchResult>,
    pub receipts: Vec<Claim>,
}

impl WorkResults {
    pub fn is_empty(&self) -> bool {
        self.stored.is_empty()
            && self.answers.is_empty()
            && self.pieces.is_empty()
            && self.receipts.is_empty()
    }
}

/// What the coordinator asks of a light node in a poll reply.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Work {
    pub stores: Vec<StorePiece>,
    /// `audit-order` claims.
    pub audits: Vec<Claim>,
    pub fetches: Vec<FetchTask>,
    /// `delete-order` claims.
    pub deletes: Vec<Claim>,
    pub rollout: Option<Rollout>,
}

impl Work {
    pub fn is_empty(&self) -> bool {
        self.stores.is_empty()
            && self.audits.is_empty()
            && self.fetches.is_empty()
            && self.deletes.is_empty()
    }
}

/// A node's poll: its status plus the results of the last work it was given.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PollRequest {
    pub status: NodeStatusReport,
    pub results: WorkResults,
}

/// JSON error body used by both servers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ErrorBody {
    pub error: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollout_opens_slots_in_order() {
        let r = Rollout {
            version: "2".into(),
            open_slots: 4,
            slots: 15,
        };
        assert!((0..4).all(|s| r.allows(s)));
        assert!((4..15).all(|s| !r.allows(s)));
    }
}
