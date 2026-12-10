//! The segment manifest (design 01 §3.8), blind ids and what a node sees of a piece (§3.10).
//!
//! The manifest is a core `Claim` of kind `segment`, signed by a member device with the full
//! hybrid signature. Who counts as a member is decided by the member chain, which this crate
//! does not know: the caller passes the member's verify key.

use crate::coding::{cut, Code, Cut, Layout};
use crate::error::{invalid, Result};
use crate::hash::{dhash, Bytes, H32};
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_MANIFEST: &str = "segment";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum SegmentKind {
    Changes,
    SnapshotChunk,
}

/// The signed manifest body, field for field as §3.8 lists it.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Manifest {
    /// Space id (opaque here).
    pub space: String,
    /// Segment id. Equal to `segment_hash` (§3.7: `segment id = hash(sealed body)`).
    pub segment: H32,
    pub kind: SegmentKind,
    /// Space key epoch `e` the segment was sealed under.
    pub epoch: u64,
    /// Length of the sealed segment.
    pub size: u64,
    /// sha256 of the whole sealed segment. What every rebuild and recut is checked against.
    pub segment_hash: H32,
    pub k: u16,
    pub n: u16,
    pub piece_size: u64,
    /// Merkle root of each piece over 4 KB blocks.
    pub piece_roots: Vec<H32>,
    /// One hash per archived change (opaque 32-byte values), so this signature covers them.
    pub change_hashes: Vec<H32>,
    /// The sealed sidecar (covers and anything else only members and the coordinator read).
    pub sidecar: Bytes,
    /// Registry epoch whose node list placed the pieces (§5.4).
    pub placed_epoch: u64,
}

/// What the member device supplies besides the sealed bytes.
#[derive(Clone, Debug)]
pub struct ManifestInput {
    pub space: String,
    pub kind: SegmentKind,
    pub key_epoch: u64,
    pub change_hashes: Vec<H32>,
    pub sidecar: Vec<u8>,
    pub placed_epoch: u64,
}

/// `blind id = hash("blind" ‖ segment id)`: what cold nodes see instead of the segment id.
pub fn blind_id(segment: &H32) -> H32 {
    dhash("haystash-blind:v1", &[&segment.0])
}

impl Manifest {
    /// Build the manifest for a segment already cut.
    pub fn new(input: ManifestInput, layout: &Layout) -> Manifest {
        Manifest {
            space: input.space,
            segment: layout.segment_hash,
            kind: input.kind,
            epoch: input.key_epoch,
            size: layout.size,
            segment_hash: layout.segment_hash,
            k: layout.code.k,
            n: layout.code.n,
            piece_size: layout.piece_size,
            piece_roots: layout.roots.clone(),
            change_hashes: input.change_hashes,
            sidecar: Bytes(input.sidecar),
            placed_epoch: input.placed_epoch,
        }
    }

    /// Cut `sealed` with `code` and build its manifest in one step (the device's path).
    pub fn prepare(sealed: &[u8], code: Code, input: ManifestInput) -> Result<(Manifest, Cut)> {
        let c = cut(sealed, code)?;
        Ok((Manifest::new(input, &c.layout), c))
    }

    pub fn layout(&self) -> Layout {
        Layout {
            code: Code {
                k: self.k,
                n: self.n,
            },
            size: self.size,
            piece_size: self.piece_size,
            segment_hash: self.segment_hash,
            roots: self.piece_roots.clone(),
        }
    }

    /// Structural rules that the signature alone does not give.
    pub fn check(&self) -> Result<()> {
        if self.segment != self.segment_hash {
            return invalid("segment id must equal the segment hash");
        }
        if self.kind == SegmentKind::SnapshotChunk && !self.change_hashes.is_empty() {
            return invalid("a snapshot chunk lists no change hashes");
        }
        self.layout().check()
    }

    pub fn sign(&self, member: &SigningKey) -> Claim {
        Claim::sign(member, KIND_MANIFEST, self)
    }

    /// Verify the member's signature, then parse, then check the structure.
    pub fn open(claim: &Claim, member: &VerifyKey) -> Result<Manifest> {
        let m: Manifest = claim.open(KIND_MANIFEST, member)?;
        m.check()?;
        Ok(m)
    }

    pub fn blind_id(&self) -> H32 {
        blind_id(&self.segment)
    }

    /// What the node holding piece `index` is told about it.
    pub fn descriptor(&self, index: u16) -> Option<PieceDescriptor> {
        Some(PieceDescriptor {
            blind_id: self.blind_id(),
            index,
            root: *self.piece_roots.get(index as usize)?,
            piece_size: self.piece_size,
        })
    }
}

/// A node's view of a piece: no space, no segment id, no manifest (§3.8).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct PieceDescriptor {
    pub blind_id: H32,
    pub index: u16,
    pub root: H32,
    pub piece_size: u64,
}

impl PieceDescriptor {
    /// A node checks a piece on intake with this.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.piece_size && crate::merkle::piece_root(bytes) == self.root
    }
}

/// A piece in transit: `{blind id, index, bytes}`, unsigned (§3.10).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Piece {
    pub blind_id: H32,
    pub index: u16,
    pub bytes: Bytes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_open_and_descriptor() {
        let key = SigningKey::generate();
        let vk = VerifyKey::from_bytes(key.public()).unwrap();
        let (m, c) = Manifest::prepare(
            b"sealed bytes",
            Code::DEFAULT,
            ManifestInput {
                space: "space".into(),
                kind: SegmentKind::Changes,
                key_epoch: 0,
                change_hashes: vec![H32([1; 32])],
                sidecar: vec![9, 9],
                placed_epoch: 7,
            },
        )
        .unwrap();
        let claim = m.sign(&key);
        assert_eq!(Manifest::open(&claim, &vk).unwrap(), m);
        let d = m.descriptor(3).unwrap();
        assert!(d.matches(&c.pieces[3]));
        assert!(!d.matches(&c.pieces[4]));
        assert_ne!(m.blind_id(), m.segment);
        assert!(m.descriptor(30).is_none());
    }
}
