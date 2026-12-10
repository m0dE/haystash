//! What travels between a relay and its callers (devices, senders, peer relays, the operator).
//! JSON; binary fields as base64url; signed objects as `haystash_core::Claim`s.

use crate::error::Refusal;
use haystash_core::crypto::VerifyKey;
use haystash_core::Claim;
use haystash_space::ids::{ChangeId, DeviceId, EntryId, SegmentId, SenderId, SpaceId};
use haystash_space::sync::{Batch, Heads};
use haystash_space::Genesis;
use serde::{Deserialize, Serialize};

/// Claim kind of a relay's receipt for accepted changes and deliveries.
pub const KIND_RECEIPT: &str = "relay-receipt";
/// Claim kind of a relay's signed statement of what it holds for a space (its `have`).
pub const KIND_RELAY_HEADS: &str = "relay-heads";
/// Claim kind of a batch one relay copies to a peer relay.
pub const KIND_REPLICATE: &str = "relay-replicate";
/// Claim kind of the operator's request to read the meter.
pub const KIND_OPERATOR: &str = "relay-operator";

/// Header carrying a session id (from `POST /v1/spaces/{space}/session`).
pub const SESSION_HEADER: &str = "x-haystash-session";
/// Header carrying the operator's signed request (base64url of the JSON claim).
pub const OPERATOR_HEADER: &str = "x-haystash-operator";

pub(crate) mod b64bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&haystash_core::encoding::b64(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        haystash_core::encoding::unb64(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RelayInfo {
    /// `key_id` of the relay's signing key (the `signer` of its receipts).
    pub id: String,
    /// The relay's signing public key.
    #[serde(with = "b64bytes")]
    pub public: Vec<u8>,
    pub version: String,
    /// Whether this relay takes member-entry writes (one relay per space line; peers copy).
    pub member_writes: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Accepted,
    /// Already held: nothing changed (pushes are idempotent).
    Duplicate,
    Refused,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ChallengeOut {
    /// 32 random bytes, base64url. Single use, valid 5 minutes.
    pub challenge: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionIn {
    /// A `space-auth` claim over the challenge (`Device::auth` or `Sender::auth`).
    pub answer: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Caller {
    Device(DeviceId),
    Sender(SenderId),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SessionOut {
    /// Send it in the `x-haystash-session` header.
    pub session: String,
    pub caller: Caller,
    pub expires_ms: u64,
}

/// What a sender needs to seal a delivery.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BoxOut {
    pub space: SpaceId,
    pub epoch: u32,
    #[serde(with = "b64bytes")]
    pub space_box: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MembersOut {
    pub genesis: Genesis,
    /// Every member entry held (counted ones; any order).
    pub entries: Vec<Claim>,
    /// The newest counted entry: what a new entry must extend (the member line).
    pub head: EntryId,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OutcomeOut {
    pub outcome: Outcome,
}

/// `hello{heads}` → `have{heads}` plus what the caller lacks.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HelloOut {
    pub have: Heads,
    pub batch: Batch,
    /// True if the batch was cut at a limit: say hello again.
    pub more: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ItemResult {
    /// `genesis`, `member entry`, `change`, `delivery`, `ack`, `segment`, ...
    pub what: String,
    pub id: String,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Refusal>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PushOut {
    pub results: Vec<ItemResult>,
    /// Signed receipt over every change held after this push (accepted now or before).
    pub receipt: Option<Claim>,
    pub member_head: EntryId,
}

impl PushOut {
    pub fn refused(&self) -> impl Iterator<Item = &ItemResult> {
        self.results
            .iter()
            .filter(|r| r.outcome == Outcome::Refused)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PullOut {
    /// `(cursor position, change claim)`, in arrival order at this relay.
    pub changes: Vec<(u64, Claim)>,
    /// Pass it as `after` next time.
    pub cursor: u64,
    /// Whether deliveries are waiting after the `inbox_after` given (wait only).
    pub inbox_ready: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeliveryOut {
    pub outcome: Outcome,
    /// Position in this relay's queue for the space (new deliveries only).
    pub position: Option<u64>,
    pub receipt: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct InboxOut {
    pub deliveries: Vec<(u64, Claim)>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AckIn {
    pub ack: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AckOut {
    pub removed: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HeadsOut {
    pub heads: Heads,
    pub space_head: Option<Claim>,
    /// `relay-heads` claim over `heads`: evidence if this relay is later seen to roll back.
    pub signed: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RelayHeadsBody {
    pub space: SpaceId,
    pub heads: Heads,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SegmentIn {
    /// The whole sealed segment; its SHA-256 is the segment id.
    #[serde(with = "b64bytes")]
    pub bytes: Vec<u8>,
    /// The member-signed manifest (`haystash_pieces::Manifest`, claim kind `segment`).
    pub manifest: Claim,
}

pub type SegmentOut = SegmentIn;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SegmentMeta {
    pub id: SegmentId,
    /// `changes` or `snapshot-chunk`.
    pub kind: String,
    pub size: u64,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SegmentsOut {
    pub segments: Vec<SegmentMeta>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClaimIn {
    pub claim: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClaimOut {
    pub claim: Option<Claim>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GcOut {
    pub dropped: Vec<SegmentId>,
    /// Listed but not dropped: not held, not provably covered by the snapshot, or a chunk of
    /// the newest snapshot.
    pub kept: Vec<SegmentId>,
}

/// A relay's receipt (design 01 §4.1): it holds these changes and deliveries for the space.
/// A change counts as network-durable once 2 of the space's 3 hot holders have sent one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReceiptBody {
    pub v: u8,
    pub space: SpaceId,
    /// `key_id` of the relay (equal to the claim's signer).
    pub relay: String,
    pub changes: Vec<ChangeId>,
    /// `DeliveryRef::key()` of each delivery (`sender/id`).
    pub deliveries: Vec<String>,
    pub at_ms: u64,
}

/// Verify a receipt against the relay's public key (from `GET /v1/relay`, pinned by its id).
pub fn verify_receipt(receipt: &Claim, relay_public: &[u8]) -> haystash_space::Result<ReceiptBody> {
    let key = VerifyKey::from_bytes(relay_public)?;
    let body: ReceiptBody = receipt.open(KIND_RECEIPT, &key)?;
    if body.relay != receipt.signer {
        return Err(haystash_space::Error::Invalid(
            "receipt names another relay".into(),
        ));
    }
    Ok(body)
}

/// Verify a relay's signed heads.
pub fn verify_relay_heads(
    signed: &Claim,
    relay_public: &[u8],
) -> haystash_space::Result<RelayHeadsBody> {
    let key = VerifyKey::from_bytes(relay_public)?;
    Ok(signed.open(KIND_RELAY_HEADS, &key)?)
}

/// Bytes as base64url in JSON.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Blob(#[serde(with = "b64bytes")] pub Vec<u8>);

/// What one relay copies to a peer for one space, in the order the peer applies it. Signed by
/// the sending relay (claim kind [`KIND_REPLICATE`]); the peer takes it only from relays it was
/// configured with, and checks every object again on arrival.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ReplicateBody {
    pub space: Option<SpaceId>,
    pub genesis: Option<Genesis>,
    pub member_entries: Vec<Claim>,
    pub changes: Vec<Claim>,
    pub deliveries: Vec<Claim>,
    pub acks: Vec<Claim>,
    /// Manifests of the segments whose bytes travel in [`ReplicateIn::segment_bytes`] (same
    /// order). The bytes are not signed by the relay: they are checked against the manifest.
    pub segments: Vec<Claim>,
    pub snapshot_heads: Vec<Claim>,
    pub space_heads: Vec<Claim>,
    pub gcs: Vec<Claim>,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReplicateIn {
    pub claim: Claim,
    pub segment_bytes: Vec<Blob>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReplicateOut {
    pub results: Vec<ItemResult>,
}

/// The operator's signed request to read the meter.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OperatorAuthBody {
    /// `key_id` of the relay asked.
    pub relay: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub count: u64,
    pub bytes: u64,
}

/// What one space stores on this relay right now (for billing by a later crate).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SpaceUsage {
    pub space: SpaceId,
    pub member_entries: Usage,
    pub changes: Usage,
    /// Deliveries waiting (not yet acknowledged or expired).
    pub inbox: Usage,
    /// Segments held in the hot tier (not dropped).
    pub hot: Usage,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MeterOut {
    pub relay: String,
    pub at_ms: u64,
    pub spaces: Vec<SpaceUsage>,
}
