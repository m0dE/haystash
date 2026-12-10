//! Signed HTTP requests.
//!
//! A caller signs a `haystash-request` claim (with `haystash-core`'s hybrid signature) over the
//! method, the path and the SHA-256 of the exact body bytes, and sends it base64url-encoded in
//! the `x-haystash-auth` header. The server reads the raw body, finds the signer's full key from
//! its own registry and checks all three. Large bodies (sealed segments) are therefore signed
//! without being copied into the claim.

use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_pieces::hash::sha256;
use haystash_pieces::H32;
use serde::{Deserialize, Serialize};

pub const KIND_REQUEST: &str = "haystash-request";
pub const AUTH_HEADER: &str = "x-haystash-auth";

/// What a request signature covers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestAuth {
    pub method: String,
    pub path: String,
    /// SHA-256 of the body bytes as sent.
    pub body: H32,
    /// The caller's clock. Recorded, not checked (see NOTES.md: no replay window yet).
    pub at_ms: u64,
}

/// The header value for a request.
pub fn sign_request(key: &SigningKey, method: &str, path: &str, body: &[u8], at_ms: u64) -> String {
    let claim = Claim::sign(
        key,
        KIND_REQUEST,
        &RequestAuth {
            method: method.to_ascii_uppercase(),
            path: path.into(),
            body: sha256(body),
            at_ms,
        },
    );
    b64(&serde_json::to_vec(&claim).expect("claims serialize"))
}

/// Parse the header value into the claim (not yet verified). The claim's `signer` names the key
/// id the server must look up.
pub fn parse_header(value: &str) -> Result<Claim, String> {
    if value.len() > 64 * 1024 {
        return Err("auth header too large".into());
    }
    let bytes = unb64(value).map_err(|_| "auth header is not base64url".to_string())?;
    serde_json::from_slice(&bytes).map_err(|_| "auth header is not a claim".to_string())
}

/// Verify a parsed header against the signer's key and the request actually received.
pub fn verify_request(
    claim: &Claim,
    key: &VerifyKey,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<RequestAuth, String> {
    let a: RequestAuth = claim
        .open(KIND_REQUEST, key)
        .map_err(|e| format!("bad request signature: {e}"))?;
    if !a.method.eq_ignore_ascii_case(method) || a.path != path {
        return Err("signature is for another route".into());
    }
    if a.body != sha256(body) {
        return Err("signature is for another body".into());
    }
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_route_and_body() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let h = sign_request(&k, "post", "/v1/x", b"body", 1);
        let c = parse_header(&h).unwrap();
        assert_eq!(c.signer, vk.id());
        assert!(verify_request(&c, &vk, "POST", "/v1/x", b"body").is_ok());
        assert!(verify_request(&c, &vk, "POST", "/v1/y", b"body").is_err());
        assert!(verify_request(&c, &vk, "POST", "/v1/x", b"other").is_err());
        let other = VerifyKey::from_bytes(SigningKey::generate().public()).unwrap();
        assert!(verify_request(&c, &other, "POST", "/v1/x", b"body").is_err());
    }
}
