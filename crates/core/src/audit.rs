//! M8: accountability. A receipt (one signed Merkle root per commit batch, plus an inclusion
//! proof) says "I stored these ops"; a `statement` claim says
//! "I have / don't have op X now". Receipt + later denial (without a stream-signed snapshot
//! that covers X) is a fault proof anyone can check. Silence is not provable (P8, §5).

use crate::claim::Claim;
use crate::crypto::VerifyKey;
use crate::encoding::{b64, unb64};
use crate::error::{invalid, Result};
use crate::merkle;
use crate::stream::{check_op, OpKind};
use serde::{Deserialize, Serialize};

pub const KIND_RECEIPT: &str = "receipt";
pub const KIND_STATEMENT: &str = "statement";

/// What a node signs, once per commit batch: the Merkle root over every push it just stored.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub root: String,
    pub size: u64,
    pub at: u64,
}

/// What a client gets back for its push: the signed batch receipt plus a Merkle proof that its
/// (stream, ops) leaf is in that batch. Verifying it costs one signature check and a few hashes;
/// signing it cost the node one signature for the whole batch.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReceiptProof {
    pub receipt: Claim,
    pub stream: String,
    pub ops: Vec<String>,
    pub index: u64,
    pub path: Vec<String>,
}

pub fn receipt_leaf(stream: &str, ops: &[String]) -> Vec<u8> {
    let mut t = crate::encoding::Transcript::new("haystash-receipt-leaf:v3");
    t.str(stream);
    for o in ops {
        t.str(o);
    }
    t.into_bytes()
}

/// Node side: sign one receipt for a batch of (stream, ops) leaves; one proof per leaf.
pub fn issue_receipts(
    key: &crate::crypto::SigningKey,
    leaves: &[(String, Vec<String>)],
    at: u64,
) -> Vec<ReceiptProof> {
    let hashes: Vec<merkle::Hash> = leaves
        .iter()
        .map(|(s, o)| merkle::leaf_hash(&receipt_leaf(s, o)))
        .collect();
    let receipt = Claim::sign(
        key,
        KIND_RECEIPT,
        &Receipt {
            root: b64(&merkle::root(&hashes)),
            size: hashes.len() as u64,
            at,
        },
    );
    leaves
        .iter()
        .enumerate()
        .map(|(i, (s, o))| ReceiptProof {
            receipt: receipt.clone(),
            stream: s.clone(),
            ops: o.clone(),
            index: i as u64,
            path: merkle::inclusion_proof(i, &hashes)
                .iter()
                .map(|h| b64(h))
                .collect(),
        })
        .collect()
}

impl ReceiptProof {
    /// Verify-then-parse: the node's signature over the batch root, then this leaf's inclusion.
    pub fn verify(&self, node: &VerifyKey) -> Result<Receipt> {
        let r: Receipt = self.receipt.open(KIND_RECEIPT, node)?;
        let root: merkle::Hash = unb64(&r.root)?
            .try_into()
            .or_else(|_| invalid("bad receipt root"))?;
        let path: Vec<merkle::Hash> = self
            .path
            .iter()
            .map(|h| unb64(h)?.try_into().or_else(|_| invalid("bad proof")))
            .collect::<Result<_>>()?;
        if !merkle::verify_inclusion(
            &merkle::leaf_hash(&receipt_leaf(&self.stream, &self.ops)),
            self.index,
            r.size,
            &path,
            &root,
        ) {
            return invalid("receipt does not include these ops");
        }
        Ok(r)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub stream: String,
    pub op: String,
    pub present: bool,
    /// If absent because the stream owner compacted it: the covering snapshot op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<Claim>,
    pub at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub node: String,
    pub stream: String,
    pub op: String,
    pub acknowledged_at: u64,
    pub denied_at: u64,
}

/// Ok(Some(fault)) = verifiable proof that `node` lost or discarded an acknowledged op.
pub fn check_evidence(
    receipt: &ReceiptProof,
    statement: &Claim,
    node: &VerifyKey,
    stream: &VerifyKey,
) -> Result<Option<Fault>> {
    let r = receipt.verify(node)?;
    let s: Statement = statement.open(KIND_STATEMENT, node)?;
    if receipt.stream != s.stream
        || !receipt.ops.contains(&s.op)
        || crate::stream::stream_id_of(&stream.id()) != s.stream
    {
        return invalid("receipt and statement are about different things");
    }
    if s.present || s.at <= r.at {
        return Ok(None);
    }
    if let Some(snap) = &s.covered_by {
        if let Ok(b) = check_op(snap, stream) {
            if b.kind == OpKind::Snapshot && b.covers.contains(&s.op) {
                return Ok(None);
            }
        }
    }
    Ok(Some(Fault {
        node: node.id(),
        stream: s.stream,
        op: s.op,
        acknowledged_at: r.at,
        denied_at: s.at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigningKey;

    #[test]
    fn one_signature_covers_a_batch_and_proofs_are_bound_to_their_leaf() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let leaves: Vec<(String, Vec<String>)> = (0..7)
            .map(|i| (format!("s{i}"), vec![format!("op{i}"), format!("op{i}b")]))
            .collect();
        let proofs = issue_receipts(&k, &leaves, 5);
        assert!(
            proofs.iter().all(|p| p.receipt == proofs[0].receipt),
            "one signature for the batch"
        );
        for p in &proofs {
            assert_eq!(p.verify(&vk).unwrap().size, 7);
        }
        let mut forged = proofs[2].clone();
        forged.ops.push("not-stored".into());
        assert!(forged.verify(&vk).is_err(), "can't claim extra ops");
        let mut moved = proofs[2].clone();
        moved.stream = "s3".into();
        assert!(
            moved.verify(&vk).is_err(),
            "can't move ops to another stream"
        );
        assert!(proofs[0]
            .verify(&VerifyKey::from_bytes(SigningKey::generate().public()).unwrap())
            .is_err());
    }
}
