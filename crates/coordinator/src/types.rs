//! Request and reply types of the coordinator API (see `API.md`).

use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_ledger::commitment::{Hash32, PayoutProof};
use haystash_ledger::settlement::{PayoutLine, PlatformTerms, SettlementReport};
use haystash_ledger::usage::{SettlementInput, TierPrices};
use haystash_ledger::PlatformId;
use haystash_pieces::placement::{Cap, CapBreach, Placement};
use haystash_pieces::recut::SegmentState;
use haystash_pieces::registry::{NodeKind, NodeList};
use haystash_pieces::repair::{HealthReport, PieceState};
use haystash_pieces::{Bytes, H32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const KIND_BILLING_GRANT: &str = "billing-grant";
pub const KIND_EPOCH_BEACON: &str = "epoch-beacon";
pub const KIND_DELETE: &str = "delete";
pub const KIND_GC: &str = "gc";

/// A platform's signed statement that a member key may store (and read) a space's segments,
/// billed to `billing_id` on the platform's account. The coordinator learns a billing id and a
/// space id, never what the space holds.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BillingGrant {
    pub platform: String,
    pub billing_id: String,
    pub space: String,
    /// Key id of the member (device) key allowed to submit and read.
    pub member: String,
    /// The space's own customer site: its light nodes never hold its pieces.
    pub site: Option<String>,
}

impl BillingGrant {
    pub fn sign(&self, platform_key: &SigningKey) -> Claim {
        Claim::sign(platform_key, KIND_BILLING_GRANT, self)
    }
}

/// Body of the member-signed `delete` or `gc` claim as this coordinator reads it. The space
/// crate owns the real format; this is the part the coordinator needs.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeleteBody {
    pub space: String,
    /// `gc`: these segments. `delete` (whole space): ignored, every segment of the space.
    #[serde(default)]
    pub segments: Vec<H32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Residency {
    /// Only nodes in this region. `None`: the coordinator's region.
    pub region: Option<String>,
    /// Strict residency: anchors only (design 01 §7.5).
    pub anchors_only: bool,
}

/// Submit a sealed segment. Signed (auth header) by the member key in `member_key`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SubmitRequest {
    pub grant: Claim,
    /// Member-signed `segment` manifest claim.
    pub manifest: Claim,
    pub member_key: Bytes,
    pub sealed: Bytes,
    #[serde(default)]
    pub residency: Residency,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum SlotState {
    /// Held and passing audits.
    Ok,
    /// Sent to a light node, not yet confirmed.
    Pending,
    /// Holder did not answer lately (not lost).
    Offline,
    Lost,
    Corrupt,
    Unplaced,
}

impl SlotState {
    pub fn as_str(self) -> &'static str {
        match self {
            SlotState::Ok => "ok",
            SlotState::Pending => "pending",
            SlotState::Offline => "offline",
            SlotState::Lost => "lost",
            SlotState::Corrupt => "corrupt",
            SlotState::Unplaced => "unplaced",
        }
    }
    pub fn parse(s: &str) -> SlotState {
        match s {
            "ok" => SlotState::Ok,
            "pending" => SlotState::Pending,
            "offline" => SlotState::Offline,
            "lost" => SlotState::Lost,
            "corrupt" => SlotState::Corrupt,
            _ => SlotState::Unplaced,
        }
    }
    /// For the repair planner: pending counts as offline (healthy, not reachable yet).
    pub fn piece_state(self) -> PieceState {
        match self {
            SlotState::Ok => PieceState::Ok,
            SlotState::Pending | SlotState::Offline => PieceState::Offline,
            SlotState::Lost => PieceState::Lost,
            SlotState::Corrupt => PieceState::Corrupt,
            SlotState::Unplaced => PieceState::Unplaced,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PieceInfo {
    pub index: u16,
    pub node: Option<String>,
    pub kind: Option<NodeKind>,
    pub state: SlotState,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SegmentStatus {
    pub segment: H32,
    pub blind_id: H32,
    pub platform: String,
    pub billing_id: String,
    pub pieces: Vec<PieceInfo>,
    pub health: HealthReport,
    /// Under-spread at its last placement (D3: a reported state, not an error).
    pub under_spread: bool,
    pub unmet_caps: Vec<Cap>,
    /// Caps the node list could not meet whatever the placement.
    pub unsatisfiable: Vec<Cap>,
    /// Every cap the current holders break, from `pieces::placement::check_caps`.
    pub breaches: Vec<CapBreach>,
    pub recuts: u32,
    pub deleted: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SubmitReply {
    pub segment: H32,
    pub blind_id: H32,
    pub placed_epoch: u64,
    pub placement: Placement,
    pub status: SegmentStatus,
}

/// Locate or relay: who is reading. Signed (auth header) by `reader_key`. The reader is the
/// segment's member key, the billing platform's key, or a key named in a platform grant for
/// the same space (a new device).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReadRequest {
    pub reader_key: Bytes,
    pub grant: Option<Claim>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HolderInfo {
    pub index: u16,
    pub node: String,
    pub kind: NodeKind,
    /// Anchors: fetch directly here. Light nodes: through `POST /v1/relay`.
    pub url: Option<String>,
    pub state: SlotState,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Located {
    pub segment: H32,
    pub blind_id: H32,
    /// The member-signed manifest and the key that signed it.
    pub manifest: Claim,
    pub member_key: Bytes,
    /// Current layout and placement history (after recuts).
    pub state: SegmentState,
    pub holders: Vec<HolderInfo>,
    pub health: HealthReport,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RelayRequest {
    pub read: ReadRequest,
    pub blind_id: H32,
    pub index: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RelayReply {
    /// `None`: asked of the light node; try again after its next poll.
    pub bytes: Option<Bytes>,
}

/// Delete or garbage-collect. Signed (auth header) by `member_key`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeleteSubmit {
    /// Member-signed `delete` or `gc` claim with a [`DeleteBody`].
    pub request: Claim,
    pub member_key: Bytes,
    pub grant: Option<Claim>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeletionStatus {
    /// `claim_hash` of the request.
    pub request: H32,
    pub segments: Vec<H32>,
    /// Verified node-signed receipts.
    pub receipts: Vec<Claim>,
    /// `(node, blind id)` pairs with no receipt yet.
    pub missing: Vec<(String, H32)>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GroupKind {
    Platform,
    Operator,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AddGroup {
    pub id: String,
    pub kind: GroupKind,
    /// The group's hybrid public signing key (signs vouches and, for platforms, grants).
    pub key: Bytes,
}

/// Admin: a whole operator or platform failed at once; mark every node of it lost now instead
/// of waiting out each node's timeout (simulator finding, 00-decisions D3 revision).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GroupLost {
    pub group: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GroupLostReply {
    pub nodes: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SetRollout {
    pub version: String,
    pub open_slots: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RolloutState {
    pub version: String,
    pub open_slots: u16,
    pub slots: u16,
    pub started_epoch: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VersionReadiness {
    pub version: String,
    pub nodes: u64,
    pub nodes_ready: u64,
    /// Pieces held by light nodes (healthy), and those on light nodes signalling ready.
    pub light_pieces: u64,
    pub light_pieces_ready: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    pub node: String,
    pub kind: NodeKind,
    pub group: String,
    pub url: Option<String>,
    /// `active`, `draining` or `lost`.
    pub status: String,
    pub since_epoch: u64,
    pub last_seen_ms: u64,
    pub full: bool,
    pub pieces: u64,
    pub version: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BeaconBody {
    pub epoch: u64,
    pub cell: String,
    pub list_root: H32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EpochList {
    pub list: NodeList,
    /// Coordinator-signed `node-list` head.
    pub head: Claim,
    /// Coordinator-signed `epoch-beacon`; `beacon = dhash("haystash-beacon:v1", sig)`.
    pub beacon_claim: Claim,
    pub beacon: H32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub epoch: u64,
    pub node: String,
    pub blind_id: H32,
    pub index: u16,
    /// True for a node-signed wrong answer; false for a "no answer" report.
    pub provable: bool,
    /// Coordinator-signed `audit-fault` claim (`pieces::audit::FaultReport`).
    pub evidence: Claim,
}

/// Everything filed and computed for one epoch, enough to recount it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SettlementRecord {
    pub epoch: u64,
    pub input: SettlementInput,
    pub terms: BTreeMap<PlatformId, PlatformTerms>,
    pub prices: TierPrices,
    pub report: SettlementReport,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PayoutProofReply {
    pub epoch: u64,
    pub line: PayoutLine,
    pub proof: PayoutProof,
    pub payout_root: Hash32,
    pub commitment: Hash32,
}

/// What one `tick()` did.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct TickReport {
    pub epoch: u64,
    /// Epochs started by this tick.
    pub started: Vec<u64>,
    pub audits_issued: u64,
    pub audits_passed: u64,
    pub audits_failed: u64,
    pub audit_timeouts: u64,
    pub lost_nodes: Vec<String>,
    pub repaired: Vec<H32>,
    pub repair_waiting: Vec<H32>,
    pub unrecoverable: Vec<H32>,
    pub settled: Vec<u64>,
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_and_offline_count_as_healthy_lost_and_corrupt_do_not() {
        for s in [SlotState::Ok, SlotState::Pending, SlotState::Offline] {
            assert!(s.piece_state().is_healthy());
            assert_eq!(SlotState::parse(s.as_str()), s);
        }
        for s in [SlotState::Lost, SlotState::Corrupt, SlotState::Unplaced] {
            assert!(!s.piece_state().is_healthy());
            assert_eq!(SlotState::parse(s.as_str()), s);
        }
    }
}
