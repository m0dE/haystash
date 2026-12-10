//! Re-cutting without a member online (design 01 §3.8, §7.2).
//!
//! A repairer assigned by the space's coordinator rebuilds the segment from any `k` pieces,
//! checks it against the member-signed segment hash, cuts it again and signs a `recut` claim.
//! The coordinator of record countersigns it. Nodes accept recut pieces only with both
//! signatures. A recut either re-places some indices of the same code (repair: the pieces are
//! byte-identical to the originals because cutting is deterministic, so the roots cannot
//! change) or replaces the whole code (for example 16-of-48), re-placing every index.
//!
//! [`SegmentState`] folds the member-signed manifest and the recuts, in `seq` order, into the
//! current layout and the placement epoch of every index (sticky placement, §5.4).

use crate::coding::{cut, Code, Cut, Layout};
use crate::error::{invalid, Error, Result};
use crate::hash::{claim_hash, sha256, H32};
use crate::manifest::Manifest;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_RECUT: &str = "recut";
pub const KIND_RECUT_COUNTERSIGN: &str = "recut-countersign";

/// The recut claim body, signed by the repairer.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Recut {
    pub segment: H32,
    /// Must equal the member-signed segment hash.
    pub segment_hash: H32,
    /// 1 for the first recut of a segment, then +1. Orders recuts without a clock.
    pub seq: u32,
    pub k: u16,
    pub n: u16,
    pub piece_size: u64,
    /// All `n` piece roots of the code after this recut.
    pub piece_roots: Vec<H32>,
    /// The indices this recut (re)places. Every index when the code changes.
    pub indices: Vec<u16>,
    /// Registry epoch whose node list placed those indices.
    pub placed_epoch: u64,
}

/// The coordinator's countersignature body.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct RecutCountersign {
    /// `claim_hash` of the repairer's recut claim.
    pub recut: H32,
    pub segment: H32,
    /// Key id of the repairer the coordinator assigned.
    pub repairer: String,
}

/// A recut as nodes receive it: the repairer's claim and the coordinator's countersignature.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SignedRecut {
    pub recut: Claim,
    pub countersign: Claim,
}

/// One placement step: the indices placed with the node list of `epoch`. Step 0 is the
/// manifest, which places every index.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct PlacementStep {
    pub epoch: u64,
    pub indices: Vec<u16>,
}

/// The current state of a segment: the member-signed manifest plus the recuts applied so far.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct SegmentState {
    pub segment: H32,
    pub segment_hash: H32,
    pub size: u64,
    pub code: Code,
    pub piece_size: u64,
    pub roots: Vec<H32>,
    /// Placement epoch per index.
    pub placed_epochs: Vec<u64>,
    /// `seq` of the last recut applied (0: none).
    pub seq: u32,
    /// Every placement step in order. Needed to recompute where each piece is.
    pub history: Vec<PlacementStep>,
}

impl SegmentState {
    pub fn from_manifest(m: &Manifest) -> SegmentState {
        SegmentState {
            segment: m.segment,
            segment_hash: m.segment_hash,
            size: m.size,
            code: Code { k: m.k, n: m.n },
            piece_size: m.piece_size,
            roots: m.piece_roots.clone(),
            placed_epochs: vec![m.placed_epoch; m.n as usize],
            seq: 0,
            history: vec![PlacementStep {
                epoch: m.placed_epoch,
                indices: (0..m.n).collect(),
            }],
        }
    }

    pub fn layout(&self) -> Layout {
        Layout {
            code: self.code,
            size: self.size,
            piece_size: self.piece_size,
            segment_hash: self.segment_hash,
            roots: self.roots.clone(),
        }
    }

    /// The rules a recut must meet against this state (signatures are checked elsewhere).
    pub fn check_recut(&self, r: &Recut) -> Result<()> {
        if r.segment != self.segment || r.segment_hash != self.segment_hash {
            return Err(Error::Check(
                "recut does not match the member-signed segment hash",
            ));
        }
        if r.seq != self.seq + 1 {
            return invalid("recut out of sequence");
        }
        let code = Code { k: r.k, n: r.n };
        code.check()?;
        if r.piece_roots.len() != r.n as usize || r.piece_size != code.piece_size(self.size) {
            return invalid("recut layout is inconsistent");
        }
        let mut seen = vec![false; r.n as usize];
        for &i in &r.indices {
            if i >= r.n || std::mem::replace(&mut seen[i as usize], true) {
                return invalid("recut indices out of range or repeated");
            }
        }
        if r.indices.is_empty() {
            return invalid("recut places nothing");
        }
        if code == self.code {
            if r.piece_roots != self.roots {
                return Err(Error::Check(
                    "same code over the same segment must give the same roots",
                ));
            }
        } else if r.indices.len() != r.n as usize {
            return invalid("a new code re-places every index");
        }
        Ok(())
    }

    /// Apply a recut already opened with [`open_recut`].
    pub fn apply(&mut self, r: &Recut) -> Result<()> {
        self.check_recut(r)?;
        let code = Code { k: r.k, n: r.n };
        if code != self.code {
            self.code = code;
            self.piece_size = r.piece_size;
            self.roots = r.piece_roots.clone();
            self.placed_epochs = vec![r.placed_epoch; r.n as usize];
            self.history.clear();
        } else {
            for &i in &r.indices {
                self.placed_epochs[i as usize] = r.placed_epoch;
            }
        }
        self.history.push(PlacementStep {
            epoch: r.placed_epoch,
            indices: r.indices.clone(),
        });
        self.seq = r.seq;
        Ok(())
    }
}

/// Repairer side: check the rebuilt bytes against the member-signed hash, cut them with `code`
/// and sign the recut. Refused if the bytes are not the segment.
pub fn make_recut(
    repairer: &SigningKey,
    state: &SegmentState,
    rebuilt: &[u8],
    code: Code,
    indices: Vec<u16>,
    placed_epoch: u64,
) -> Result<(Claim, Cut)> {
    if sha256(rebuilt) != state.segment_hash || rebuilt.len() as u64 != state.size {
        return Err(Error::Check(
            "rebuilt bytes do not match the member-signed segment hash",
        ));
    }
    let c = cut(rebuilt, code)?;
    let mut indices = indices;
    indices.sort_unstable();
    let r = Recut {
        segment: state.segment,
        segment_hash: state.segment_hash,
        seq: state.seq + 1,
        k: code.k,
        n: code.n,
        piece_size: c.layout.piece_size,
        piece_roots: c.layout.roots.clone(),
        indices,
        placed_epoch,
    };
    state.check_recut(&r)?;
    Ok((Claim::sign(repairer, KIND_RECUT, &r), c))
}

/// Coordinator side: verify the repairer's recut against the state, then countersign it.
pub fn countersign_recut(
    coordinator: &SigningKey,
    recut: &Claim,
    repairer: &VerifyKey,
    state: &SegmentState,
) -> Result<SignedRecut> {
    let r: Recut = recut.open(KIND_RECUT, repairer)?;
    state.check_recut(&r)?;
    let body = RecutCountersign {
        recut: claim_hash(recut),
        segment: r.segment,
        repairer: recut.signer.clone(),
    };
    Ok(SignedRecut {
        recut: recut.clone(),
        countersign: Claim::sign(coordinator, KIND_RECUT_COUNTERSIGN, &body),
    })
}

/// Node or verifier side: both signatures, the countersignature names this recut and this
/// repairer, and the recut fits the state derived from the member-signed manifest.
pub fn open_recut(
    signed: &SignedRecut,
    repairer: &VerifyKey,
    coordinator: &VerifyKey,
    state: &SegmentState,
) -> Result<Recut> {
    let r: Recut = signed.recut.open(KIND_RECUT, repairer)?;
    let c: RecutCountersign = signed
        .countersign
        .open(KIND_RECUT_COUNTERSIGN, coordinator)?;
    if c.recut != claim_hash(&signed.recut)
        || c.segment != r.segment
        || c.repairer != signed.recut.signer
    {
        return Err(Error::Check("countersignature is for a different recut"));
    }
    state.check_recut(&r)?;
    Ok(r)
}

/// With the segment bytes in hand, confirm a recut's roots are the true cut of the segment.
/// Needed only for a code change; for repair, [`SegmentState::check_recut`] already pins the
/// roots to the member-signed ones.
pub fn verify_recut_bytes(r: &Recut, sealed: &[u8]) -> Result<()> {
    if sha256(sealed) != r.segment_hash {
        return Err(Error::Check(
            "bytes do not match the member-signed segment hash",
        ));
    }
    let c = cut(sealed, Code { k: r.k, n: r.n })?;
    if c.layout.roots != r.piece_roots || c.layout.piece_size != r.piece_size {
        return Err(Error::Check("recut roots are not the cut of this segment"));
    }
    Ok(())
}
