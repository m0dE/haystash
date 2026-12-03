//! M7: key transparency. An append-only Merkle log (RFC 6962/9162 hashing and proofs) of
//! users' directory entries; tree heads are `sth` claims signed by the log; witnesses cosign
//! a head only if it consistently extends the last one they cosigned (`witness_decide`).

use crate::claim::Claim;
use crate::crypto::VerifyKey;
#[allow(unused_imports)]
use crate::encoding::Transcript as _;
use crate::encoding::{b64, unb64};
use crate::error::{invalid, Result};
use serde::{Deserialize, Serialize};

pub const KIND_STH: &str = "sth";
pub const KIND_COSIG: &str = "cosig";

pub use crate::merkle::{
    consistency_proof, inclusion_proof, leaf_hash, root, verify_consistency, verify_inclusion, Hash,
};

// ---- tree heads and witnesses -----------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TreeHead {
    pub size: u64,
    pub root: String,
    pub at: u64,
}

impl TreeHead {
    pub fn root_hash(&self) -> Result<Hash> {
        unb64(&self.root)?
            .try_into()
            .or_else(|_| invalid("bad root"))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Cosigned {
    pub log: String,
    pub size: u64,
    pub root: String,
}

pub fn tree_head(leaves: &[Hash], at: u64) -> TreeHead {
    TreeHead {
        size: leaves.len() as u64,
        root: b64(&root(leaves)),
        at,
    }
}

pub fn encode_proof(p: &[Hash]) -> Vec<String> {
    p.iter().map(|h| b64(h)).collect()
}

pub fn decode_proof(p: &[String]) -> Result<Vec<Hash>> {
    p.iter()
        .map(|h| unb64(h)?.try_into().or_else(|_| invalid("bad proof hash")))
        .collect()
}

/// Is `newer` a consistent extension of `older`?
pub fn consistent(older: &TreeHead, newer: &TreeHead, proof: &[String]) -> bool {
    if older.size == newer.size {
        return older.root == newer.root;
    }
    if older.size == 0 {
        return true;
    }
    match (older.root_hash(), newer.root_hash(), decode_proof(proof)) {
        (Ok(a), Ok(b), Ok(p)) => verify_consistency(older.size, newer.size, &a, &b, &p),
        _ => false,
    }
}

pub fn includes(head: &TreeHead, entry: &[u8], index: u64, proof: &[String]) -> bool {
    match (head.root_hash(), decode_proof(proof)) {
        (Ok(r), Ok(p)) => verify_inclusion(&leaf_hash(entry), index, head.size, &p, &r),
        _ => false,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WitnessDecision {
    Cosign,
    /// Two signed, incompatible heads: proof the log forked (equivocated).
    Fork,
    /// Not provably bad, but not provably consistent either (e.g. missing proof).
    Reject,
}

/// The one rule a witness follows (P6).
pub fn witness_decide(
    last: Option<&TreeHead>,
    new: &TreeHead,
    proof: &[String],
) -> WitnessDecision {
    let Some(last) = last else {
        return WitnessDecision::Cosign;
    };
    if new.size < last.size || (new.size == last.size && new.root != last.root) {
        return WitnessDecision::Fork;
    }
    if consistent(last, new, proof) {
        WitnessDecision::Cosign
    } else if proof.is_empty() {
        WitnessDecision::Reject
    } else {
        WitnessDecision::Fork
    }
}

/// Open a tree head claim with the log's key.
pub fn open_head(c: &Claim, log: &VerifyKey) -> Result<TreeHead> {
    c.open(KIND_STH, log)
}

/// The log leaf for a user: their id plus their self-signed directory claim.
pub fn leaf(user: &str, entry: &Claim) -> Vec<u8> {
    let mut t = crate::encoding::Transcript::new("haystash-kt-leaf:v3");
    t.str(user)
        .str(&entry.kind)
        .str(&entry.signer)
        .str(&entry.body)
        .str(&entry.sig);
    t.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn witnesses_cosign_extensions_and_catch_forks() {
        let l: Vec<Hash> = (0..9).map(|i| leaf_hash(&[i])).collect();
        let (h5, h9) = (tree_head(&l[..5], 1), tree_head(&l, 2));
        let proof = encode_proof(&consistency_proof(5, &l));
        assert_eq!(witness_decide(None, &h5, &[]), WitnessDecision::Cosign);
        assert_eq!(
            witness_decide(Some(&h5), &h9, &proof),
            WitnessDecision::Cosign
        );
        assert_eq!(
            witness_decide(Some(&h9), &h5, &[]),
            WitnessDecision::Fork,
            "rollback"
        );
        let mut forked = l.clone();
        forked[2] = leaf_hash(b"swapped key");
        assert_eq!(
            witness_decide(Some(&h9), &tree_head(&forked, 3), &[]),
            WitnessDecision::Fork,
            "same size, different root"
        );
        let f12: Vec<Hash> = forked
            .iter()
            .cloned()
            .chain((0..3).map(|i| leaf_hash(&[100 + i])))
            .collect();
        let bad = encode_proof(&consistency_proof(9, &f12));
        assert_eq!(
            witness_decide(Some(&h9), &tree_head(&f12, 4), &bad),
            WitnessDecision::Fork,
            "rewritten history"
        );
        assert_eq!(witness_decide(Some(&h5), &h9, &[]), WitnessDecision::Reject);
    }
}
