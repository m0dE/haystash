//! # haystash-pieces
//!
//! The cold tier of the Haystash Network (design 01 §3.8, §3.10, §5–§7): erasure-coded pieces,
//! manifests, recuts, audits, node records and lists, placement under the spread rule, health
//! and repair, and deletion receipts.
//!
//! A segment reaches this crate as opaque sealed bytes plus ids. Nothing here reads or makes
//! sealed content; every hash and signature comes from `haystash-core`.
//!
//! | Module | For |
//! |---|---|
//! | [`coding`] | cut a segment into `n` pieces, rebuild from any `k` checked pieces |
//! | [`merkle`] | piece roots over 4 KB blocks, proofs |
//! | [`manifest`] | the member-signed manifest, blind ids, piece descriptors |
//! | [`recut`] | recut claims and countersignatures, the segment's current state |
//! | [`audit`] | challenges from the beacon, signed answers, verification, fault evidence |
//! | [`registry`] | node records and vouches, list entries, the per-epoch node list, cells |
//! | [`placement`] | rendezvous placement under the spread rule, under-spread reports, sticky lookup |
//! | [`repair`] | health classification and the repair planner |
//! | [`deletion`] | deletion receipts |

pub mod audit;
pub mod coding;
pub mod deletion;
pub mod error;
pub mod hash;
pub mod manifest;
pub mod merkle;
pub mod placement;
pub mod recut;
pub mod registry;
pub mod repair;

pub use coding::{cut, rebuild, Code, Cut, Layout, Rebuilt};
pub use error::{Error, Result};
pub use hash::{claim_hash, Bytes, H32};
pub use manifest::{blind_id, Manifest, ManifestInput, Piece, PieceDescriptor, SegmentKind};
pub use placement::{
    locate, place, verify_placement, Placement, PlacementRequest, SpreadParams, UnderSpreadPolicy,
};
pub use recut::{SegmentState, SignedRecut};
pub use registry::{ListEntry, NodeKind, NodeList, NodeRecord, NodeStatus};
pub use repair::{classify, plan_repair, Health, PieceState, RepairParams, RepairPlan};
