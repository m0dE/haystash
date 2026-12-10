//! Signed HTTP requests.
//!
//! A caller signs a `haystash-request` claim (with `haystash-core`'s hybrid signature) over the
//! method, the path, the SHA-256 of the exact body bytes, the intended recipient, its clock and
//! a random nonce, and sends it base64url-encoded in the `x-haystash-auth` header. The server
//! reads the raw body, finds the signer's full key from its own registry and checks all of
//! them. Large bodies (sealed segments) are therefore signed without being copied into the
//! claim.
//!
//! Replay: a server accepts a request only if its `at_ms` is within [`FRESHNESS_MS`] of the
//! server's clock, it is addressed to this server (`to`: the coordinator's key id, or an
//! anchor's node id), and the `(signer, nonce)` pair has not been seen in that window
//! ([`ReplayGuard`]). A captured request can therefore not be resent, nor sent to another
//! coordinator or node.

use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_pieces::hash::sha256;
use haystash_pieces::H32;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

pub const KIND_REQUEST: &str = "haystash-request";
pub const AUTH_HEADER: &str = "x-haystash-auth";

/// How far a request's clock may be from the server's, either way (5 minutes, as for changes
/// in D2).
pub const FRESHNESS_MS: u64 = 5 * 60_000;

/// Most `(signer, nonce)` pairs a server remembers. When full (after dropping expired ones),
/// new requests are refused rather than risking a replay.
pub const REPLAY_CACHE_MAX: usize = 1_000_000;

/// What a request signature covers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestAuth {
    pub method: String,
    pub path: String,
    /// SHA-256 of the body bytes as sent.
    pub body: H32,
    /// Who the request is for: the coordinator's key id, or the node id of an anchor.
    pub to: String,
    /// The caller's clock. Must be within [`FRESHNESS_MS`] of the server's.
    pub at_ms: u64,
    /// Random per request; the server refuses a `(signer, nonce)` it has already seen.
    pub nonce: H32,
}

/// The header value for a request to `to`.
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
        &RequestAuth {
            method: method.to_ascii_uppercase(),
            path: path.into(),
            body: sha256(body),
            to: to.into(),
            at_ms,
            nonce: H32(haystash_core::crypto::random::<32>()),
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

/// Verify a parsed header against the signer's key and the request actually received: the
/// signature, the route, the body and the recipient. Freshness and replay are
/// [`ReplayGuard::check`]'s job; [`verify_fresh`] does both.
pub fn verify_request(
    claim: &Claim,
    key: &VerifyKey,
    to: &str,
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
    if a.to != to {
        return Err("signature is for another recipient".into());
    }
    Ok(a)
}

/// Remembers recent `(signer, nonce)` pairs so a request is accepted at most once.
pub struct ReplayGuard {
    window_ms: u64,
    max: usize,
    seen: Mutex<HashMap<(String, H32), u64>>,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        ReplayGuard::new(FRESHNESS_MS)
    }
}

impl ReplayGuard {
    pub fn new(window_ms: u64) -> ReplayGuard {
        ReplayGuard::with_capacity(window_ms, REPLAY_CACHE_MAX)
    }

    pub fn with_capacity(window_ms: u64, max: usize) -> ReplayGuard {
        ReplayGuard {
            window_ms,
            max: max.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    /// Accept a verified request once: its clock must be within the window of `now_ms`, and
    /// its nonce new for this signer. Call only after the signature has been checked, so
    /// nobody can spend another signer's nonce.
    pub fn check(&self, signer: &str, a: &RequestAuth, now_ms: u64) -> Result<(), String> {
        if a.at_ms > now_ms.saturating_add(self.window_ms)
            || a.at_ms.saturating_add(self.window_ms) < now_ms
        {
            return Err("request is too old or too far ahead of the server clock".into());
        }
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let key = (signer.to_string(), a.nonce);
        if seen.contains_key(&key) {
            return Err("request was already used".into());
        }
        if seen.len() >= self.max {
            seen.retain(|_, exp| *exp >= now_ms);
            if seen.len() >= self.max {
                return Err("too many recent requests; try again shortly".into());
            }
        }
        // Kept until it could no longer pass the freshness check.
        seen.insert(key, a.at_ms.saturating_add(self.window_ms));
        Ok(())
    }

    /// Number of pairs remembered (tests).
    pub fn len(&self) -> usize {
        self.seen.lock().map(|s| s.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The whole server-side check: signature, route, body, recipient, freshness, replay.
#[allow(clippy::too_many_arguments)]
pub fn verify_fresh(
    claim: &Claim,
    key: &VerifyKey,
    to: &str,
    method: &str,
    path: &str,
    body: &[u8],
    now_ms: u64,
    guard: &ReplayGuard,
) -> Result<RequestAuth, String> {
    let a = verify_request(claim, key, to, method, path, body)?;
    guard.check(&claim.signer, &a, now_ms)?;
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_route_body_and_recipient() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let h = sign_request(&k, "coord-a", "post", "/v1/x", b"body", 1);
        let c = parse_header(&h).unwrap();
        assert_eq!(c.signer, vk.id());
        assert!(verify_request(&c, &vk, "coord-a", "POST", "/v1/x", b"body").is_ok());
        assert!(verify_request(&c, &vk, "coord-a", "POST", "/v1/y", b"body").is_err());
        assert!(verify_request(&c, &vk, "coord-a", "POST", "/v1/x", b"other").is_err());
        // Signed for coordinator A: another coordinator refuses it.
        assert!(verify_request(&c, &vk, "coord-b", "POST", "/v1/x", b"body").is_err());
        let other = VerifyKey::from_bytes(SigningKey::generate().public()).unwrap();
        assert!(verify_request(&c, &other, "coord-a", "POST", "/v1/x", b"body").is_err());
    }

    #[test]
    fn replayed_stale_and_future_requests_are_refused() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let g = ReplayGuard::new(FRESHNESS_MS);
        let now = 10_000_000;
        let fresh = parse_header(&sign_request(&k, "c", "POST", "/v1/x", b"b", now)).unwrap();
        assert!(verify_fresh(&fresh, &vk, "c", "POST", "/v1/x", b"b", now, &g).is_ok());
        // The same request again: replay.
        let e = verify_fresh(&fresh, &vk, "c", "POST", "/v1/x", b"b", now + 1, &g).unwrap_err();
        assert!(e.contains("already used"), "{e}");
        // Captured long ago, or stamped far ahead.
        let old = parse_header(&sign_request(&k, "c", "POST", "/v1/x", b"b", now)).unwrap();
        assert!(verify_fresh(
            &old,
            &vk,
            "c",
            "POST",
            "/v1/x",
            b"b",
            now + FRESHNESS_MS + 1,
            &g
        )
        .is_err());
        let ahead = parse_header(&sign_request(
            &k,
            "c",
            "POST",
            "/v1/x",
            b"b",
            now + FRESHNESS_MS + 1,
        ))
        .unwrap();
        assert!(verify_fresh(&ahead, &vk, "c", "POST", "/v1/x", b"b", now, &g).is_err());
        // Two honest requests with the same body and time both pass (different nonces).
        let a = parse_header(&sign_request(&k, "c", "POST", "/v1/x", b"b", now)).unwrap();
        let b = parse_header(&sign_request(&k, "c", "POST", "/v1/x", b"b", now)).unwrap();
        assert!(verify_fresh(&a, &vk, "c", "POST", "/v1/x", b"b", now, &g).is_ok());
        assert!(verify_fresh(&b, &vk, "c", "POST", "/v1/x", b"b", now, &g).is_ok());
    }

    #[test]
    fn a_full_cache_drops_expired_pairs_then_refuses() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let g = ReplayGuard::with_capacity(1_000, 2);
        let req = |at| parse_header(&sign_request(&k, "c", "GET", "/", b"", at)).unwrap();
        assert!(verify_fresh(&req(5_000), &vk, "c", "GET", "/", b"", 5_000, &g).is_ok());
        assert!(verify_fresh(&req(5_000), &vk, "c", "GET", "/", b"", 5_000, &g).is_ok());
        assert!(verify_fresh(&req(5_000), &vk, "c", "GET", "/", b"", 5_000, &g).is_err());
        // Once the first two expire there is room again.
        assert!(verify_fresh(&req(7_000), &vk, "c", "GET", "/", b"", 7_000, &g).is_ok());
        assert_eq!(g.len(), 1);
    }
}
