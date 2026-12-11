//! Signed requests to the store, and the store's receipts.
//!
//! **Requests.** Reading a log, trimming it and handling blobs need a request signed by a key
//! the log lists. The claim covers the method, the path with its query, the hash of the body,
//! the store it is for and the caller's clock; it travels base64url-encoded in the
//! `x-haystash-auth` header. The store accepts it within [`FRESHNESS_MS`] of its own clock.
//! Appending needs no request signature: the entry is signed and that is what is checked.
//! The store remembers no used requests, because every request is safe to repeat.
//!
//! **Receipts.** For every entry it accepts, the store signs "this entry is at this position
//! and the chain value there is this". A sender keeps it as proof the store took the delivery.

use crate::ids::H32;
use haystash_core::crypto::{sha256, SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_REQUEST: &str = "log/request";
pub const KIND_RECEIPT: &str = "log/receipt";
pub const AUTH_HEADER: &str = "x-haystash-auth";
/// How far a request's clock may be from the store's, either way.
pub const FRESHNESS_MS: u64 = 5 * 60_000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestBody {
    pub method: String,
    /// Path and query, as sent.
    pub path: String,
    /// SHA-256 of the body bytes as sent.
    pub body: H32,
    /// Key id of the store the request is for.
    pub to: String,
    pub at_ms: u64,
}

/// The header value for a request to the store `to`.
pub fn sign_request(
    key: &SigningKey,
    to: &str,
    method: &str,
    path: &str,
    body: &[u8],
    at_ms: u64,
) -> String {
    let claim = Claim::sign(
        key,
        KIND_REQUEST,
        &RequestBody {
            method: method.into(),
            path: path.into(),
            body: H32(sha256(body)),
            to: to.into(),
            at_ms,
        },
    );
    b64(&serde_json::to_vec(&claim).expect("claims serialize"))
}

/// The claim in a header value, not yet verified: the store reads `signer` from it to find
/// the key, then calls [`verify_request`].
pub fn parse_request(header: &str) -> Option<Claim> {
    serde_json::from_slice(&unb64(header).ok()?).ok()
}

pub fn verify_request(
    claim: &Claim,
    key: &VerifyKey,
    to: &str,
    method: &str,
    path: &str,
    body: &[u8],
    now_ms: u64,
) -> Result<(), &'static str> {
    let r: RequestBody = claim
        .open(KIND_REQUEST, key)
        .map_err(|_| "the request signature does not verify")?;
    if r.to != to {
        return Err("the request is for another store");
    }
    if r.method != method || r.path != path {
        return Err("the request was signed for another route");
    }
    if r.body != H32(sha256(body)) {
        return Err("the request was signed for another body");
    }
    if r.at_ms.abs_diff(now_ms) > FRESHNESS_MS {
        return Err("the request's clock is too far from the store's");
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReceiptBody {
    pub log: H32,
    pub position: u64,
    pub entry: H32,
    pub head: H32,
    pub at_ms: u64,
}

pub fn sign_receipt(store: &SigningKey, body: &ReceiptBody) -> Claim {
    Claim::sign(store, KIND_RECEIPT, body)
}

pub fn verify_receipt(receipt: &Claim, store: &VerifyKey) -> haystash_core::Result<ReceiptBody> {
    receipt.open(KIND_RECEIPT, store)
}
