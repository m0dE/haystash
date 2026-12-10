//! Deletion receipts (design 01 §7.3, §7.4; G9).
//!
//! A member signs a `delete{space}` or `gc{segment ids}` claim (owned by the space crate; opaque
//! here). Each holder deletes its pieces and returns a receipt naming that request by its claim
//! hash and the blind ids it deleted. The coordinator collects receipts and reports holders
//! that did not answer. A receipt is a promise, not a proof of wiping.

use crate::error::{Error, Result};
use crate::hash::{claim_hash, H32};
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const KIND_DELETION_RECEIPT: &str = "deletion-receipt";

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DeletionReceipt {
    pub node: String,
    /// `claim_hash` of the member-signed delete or gc claim.
    pub request: H32,
    /// Blind ids of the pieces deleted.
    pub blind_ids: Vec<H32>,
    pub at_ms: u64,
}

/// Node side: sign a receipt for `request`.
pub fn sign_receipt(node: &SigningKey, request: &Claim, blind_ids: Vec<H32>, at_ms: u64) -> Claim {
    Claim::sign(
        node,
        KIND_DELETION_RECEIPT,
        &DeletionReceipt {
            node: haystash_core::crypto::key_id(node.public()),
            request: claim_hash(request),
            blind_ids,
            at_ms,
        },
    )
}

/// Verify a receipt from `node` for `request`.
pub fn open_receipt(receipt: &Claim, node: &VerifyKey, request: &Claim) -> Result<DeletionReceipt> {
    let r: DeletionReceipt = receipt.open(KIND_DELETION_RECEIPT, node)?;
    if r.node != node.id() || r.request != claim_hash(request) {
        return Err(Error::Check("receipt is for another node or request"));
    }
    Ok(r)
}

/// The `(node, blind id)` pairs expected to be deleted that no verified receipt covers.
pub fn missing_receipts(
    expected: &[(String, H32)],
    receipts: &[DeletionReceipt],
) -> Vec<(String, H32)> {
    let got: BTreeSet<(&str, H32)> = receipts
        .iter()
        .flat_map(|r| r.blind_ids.iter().map(move |b| (r.node.as_str(), *b)))
        .collect();
    expected
        .iter()
        .filter(|(n, b)| !got.contains(&(n.as_str(), *b)))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipts_bind_node_and_request() {
        let member = SigningKey::generate();
        let req = Claim::sign(&member, "gc", &serde_json::json!({ "segments": ["x"] }));
        let other = Claim::sign(&member, "gc", &serde_json::json!({ "segments": ["y"] }));
        let node = SigningKey::generate();
        let nvk = VerifyKey::from_bytes(node.public()).unwrap();
        let blind = H32([7; 32]);
        let rc = sign_receipt(&node, &req, vec![blind], 1);
        let r = open_receipt(&rc, &nvk, &req).unwrap();
        assert!(open_receipt(&rc, &nvk, &other).is_err());
        let expected = vec![(nvk.id(), blind), ("someone".to_string(), blind)];
        assert_eq!(
            missing_receipts(&expected, &[r]),
            vec![("someone".to_string(), blind)]
        );
    }
}
