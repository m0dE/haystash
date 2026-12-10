//! A deterministic commitment to a settlement report: a Merkle root over its payout lines,
//! so any payee can prove its own line against the published root.
//!
//! Hashing is SHA-256 from the `sha2` crate (no hand-written primitives). Domain separation:
//! leaves are `H(0x00 ‖ encoding)`, inner nodes `H(0x01 ‖ left ‖ right)`. An odd node at the
//! end of a level is carried up unchanged (never paired with itself, which would let two
//! different lists share a root). The root of an empty list is `H(0x02)`.
//!
//! The leaf encoding is fixed and length-prefixed (not JSON), so a verifier in another
//! language can rebuild it:
//! `"haystash-ledger/payout/v1" ‖ epoch u64 BE ‖ payee ‖ kind u8 ‖ amount i64 BE`, where
//! `payee` is `0x00 ‖ party tag u8 ‖ id length u32 BE ‖ id bytes` for a party, `0x01` for the
//! treasury and `0x02` for the price-lock reserve.

use crate::settlement::{Payee, PayoutLine};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// A 32-byte hash, shown and serialised as lowercase hex.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
    pub fn from_hex(s: &str) -> Option<Hash32> {
        if s.len() != 64 || !s.is_ascii() {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Hash32(out))
    }
    pub fn of(parts: &[&[u8]]) -> Hash32 {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        Hash32(h.finalize().into())
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash32({})", self.to_hex())
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hash32::from_hex(&s).ok_or_else(|| serde::de::Error::custom("bad hex hash"))
    }
}

/// The fixed byte encoding of one payout line.
pub fn encode_line(epoch: u64, line: &PayoutLine) -> Vec<u8> {
    let mut v = Vec::with_capacity(96);
    v.extend_from_slice(b"haystash-ledger/payout/v1");
    v.extend_from_slice(&epoch.to_be_bytes());
    match &line.payee {
        Payee::Party(p) => {
            v.push(0);
            v.push(p.tag());
            let id = p.id_str().as_bytes();
            v.extend_from_slice(&(id.len() as u32).to_be_bytes());
            v.extend_from_slice(id);
        }
        Payee::Treasury => v.push(1),
        Payee::PriceLockReserve => v.push(2),
    }
    v.push(line.kind.tag());
    v.extend_from_slice(&line.amount.as_micros().to_be_bytes());
    v
}

pub fn leaf_hash(epoch: u64, line: &PayoutLine) -> Hash32 {
    Hash32::of(&[&[0u8], &encode_line(epoch, line)])
}

fn node_hash(l: &Hash32, r: &Hash32) -> Hash32 {
    Hash32::of(&[&[1u8], &l.0, &r.0])
}

fn next_level(level: &[Hash32]) -> Vec<Hash32> {
    level
        .chunks(2)
        .map(|c| {
            if c.len() == 2 {
                node_hash(&c[0], &c[1])
            } else {
                c[0]
            }
        })
        .collect()
}

/// The Merkle root over `lines` in the given order.
pub fn payout_root(epoch: u64, lines: &[PayoutLine]) -> Hash32 {
    if lines.is_empty() {
        return Hash32::of(&[&[2u8]]);
    }
    let mut level: Vec<Hash32> = lines.iter().map(|l| leaf_hash(epoch, l)).collect();
    while level.len() > 1 {
        level = next_level(&level);
    }
    level[0]
}

/// Proof that the line at `index` is in the list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayoutProof {
    pub index: usize,
    pub leaf_count: usize,
    /// Sibling hashes from the leaf up; levels where the node had no sibling are skipped.
    pub siblings: Vec<Hash32>,
}

/// Build the proof for line `index`. `None` if out of range.
pub fn prove(epoch: u64, lines: &[PayoutLine], index: usize) -> Option<PayoutProof> {
    if index >= lines.len() {
        return None;
    }
    let mut level: Vec<Hash32> = lines.iter().map(|l| leaf_hash(epoch, l)).collect();
    let mut i = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sib = i ^ 1;
        if sib < level.len() {
            siblings.push(level[sib]);
        }
        level = next_level(&level);
        i /= 2;
    }
    Some(PayoutProof {
        index,
        leaf_count: lines.len(),
        siblings,
    })
}

/// Check that `line` is at `proof.index` of a list with root `root`.
pub fn verify(root: &Hash32, epoch: u64, line: &PayoutLine, proof: &PayoutProof) -> bool {
    if proof.index >= proof.leaf_count {
        return false;
    }
    let mut h = leaf_hash(epoch, line);
    let mut i = proof.index;
    let mut n = proof.leaf_count;
    let mut sibs = proof.siblings.iter();
    while n > 1 {
        let sib = i ^ 1;
        if sib < n {
            let Some(s) = sibs.next() else {
                return false;
            };
            h = if i.is_multiple_of(2) {
                node_hash(&h, s)
            } else {
                node_hash(s, &h)
            };
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    sibs.next().is_none() && &h == root
}
