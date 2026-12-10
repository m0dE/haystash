//! Snapshots, snapshot heads, space heads and garbage rules (design 01 §3.9, §3.10, §7.3).
//!
//! A member device makes a snapshot: the full state as a [`Base`] (store with per-field
//! versions, taken deliveries, per-device covers) plus the horizon `H`, split into
//! snapshot-chunk segments. A [`SnapshotHeadBody`] lists the chunks; a [`SpaceHeadBody`] is the
//! root for restores and for detecting withholding. Both are full hybrid claims signed by a
//! member device; relays check them with [`crate::relay_view::check_member_claim`].

use crate::hlc::Hlc;
use crate::ids::{ChangeId, DeviceId, EntryId, Hash32, SegmentId, SpaceId};
use crate::order::Base;
use crate::segment::Covers;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const KIND_SNAPSHOT_HEAD: &str = "snapshot-head";
pub const KIND_SPACE_HEAD: &str = "space-head";
pub const KIND_GC: &str = "gc";
/// Grace after a snapshot before covered segments are garbage *(placeholder: 30 days)*.
pub const GC_GRACE_MS: u64 = 30 * 86_400_000;
/// Hot-tier entries older than this are dropped once fully placed in the cold tier.
pub const HOT_TIER_MS: u64 = 30 * 86_400_000;

/// The plaintext of a snapshot (inside its chunk segments).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub space: SpaceId,
    pub base: Base,
    /// Highest clock of any change it includes.
    pub horizon: Hlc,
    /// Schema version of the device that made it (only the newest may snapshot, §4.6).
    pub schema: u32,
}

impl Snapshot {
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("snapshot serializes")
    }
    pub fn from_bytes(b: &[u8]) -> crate::Result<Self> {
        Ok(serde_json::from_slice(b)?)
    }
}

/// The id of a snapshot: a hash of its chunk ids (not of its plaintext, which relays must not
/// be able to confirm a guess against).
pub fn snapshot_id(chunks: &[SegmentId]) -> Hash32 {
    let mut v = b"haystash-snapshot:v1".to_vec();
    for c in chunks {
        v.extend_from_slice(&c.0);
    }
    Hash32::of(&v)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SnapshotHeadBody {
    pub space: SpaceId,
    pub snapshot: Hash32,
    pub chunks: Vec<SegmentId>,
    pub epoch: u32,
    pub member_head: EntryId,
    pub horizon: Hlc,
    /// Per device, the last change included: `(seq, id)`.
    pub covers: BTreeMap<DeviceId, (u64, ChangeId)>,
    pub made_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PlacedSegment {
    pub id: SegmentId,
    pub placed_epoch: u64,
}

/// The space head (§3.10): current snapshot, segments since, member head, every chain head.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SpaceHeadBody {
    pub space: SpaceId,
    /// Signed hash of the current snapshot head claim, if any.
    pub snapshot_head: Option<Hash32>,
    pub segments: Vec<PlacedSegment>,
    pub member_head: EntryId,
    pub device_heads: BTreeMap<DeviceId, (u64, ChangeId)>,
    pub made_ms: u64,
}

/// A member's instruction that holders may delete these segments (§7.3).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GcBody {
    pub space: SpaceId,
    pub segments: Vec<SegmentId>,
    /// The snapshot that covers them.
    pub snapshot: Hash32,
    pub at_ms: u64,
}

/// What the garbage rule needs to know about one closed changes segment.
#[derive(Clone, Debug)]
pub struct SegmentInfo {
    pub id: SegmentId,
    pub covers: Covers,
}

/// Segments that are garbage: every change they hold is covered by the snapshot (per device,
/// last seq ≤ the snapshot's), and the grace period since the snapshot has passed. With
/// `skip_grace` (deletion on request, §7.4) the grace period is not waited for.
pub fn garbage(
    segments: &[SegmentInfo],
    snapshot_covers: &BTreeMap<DeviceId, (u64, ChangeId)>,
    snapshot_made_ms: u64,
    now: u64,
    skip_grace: bool,
) -> Vec<SegmentId> {
    if !skip_grace && now < snapshot_made_ms.saturating_add(GC_GRACE_MS) {
        return vec![];
    }
    segments
        .iter()
        .filter(|s| {
            s.covers
                .iter()
                .all(|(d, (_, last))| snapshot_covers.get(d).is_some_and(|(seq, _)| last <= seq))
        })
        .map(|s| s.id)
        .collect()
}

/// May a hot holder drop its copy of a segment? Once older than 30 days and fully placed cold.
pub fn hot_droppable(closed_ms: u64, fully_placed_cold: bool, now: u64) -> bool {
    fully_placed_cold && now >= closed_ms.saturating_add(HOT_TIER_MS)
}
