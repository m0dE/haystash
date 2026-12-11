//! The claim: the only signed object in the system.
//!
//! `sig = sign(signer, "haystash-claim:v3" ‖ kind ‖ signer-id ‖ body)`. The body travels as the
//! exact bytes that were signed, and is parsed only after the signature verifies and only as
//! the type its caller asked for ("verify, then parse"). Nothing is ever re-serialized for
//! verification, so there is no canonicalization to get wrong.

use crate::crypto::{self, SigningKey, VerifyKey};
use crate::encoding::{b64, unb64, Transcript};
use crate::error::{invalid, Error, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub kind: String,
    /// `key_id` of the signing key. The verifier supplies the full key from a trusted source.
    pub signer: String,
    pub body: String,
    pub sig: String,
}

fn transcript(kind: &str, signer: &str, body: &[u8]) -> Vec<u8> {
    let mut t = Transcript::new("haystash-claim:v3");
    t.str(kind).str(signer).field(body);
    t.into_bytes()
}

impl Claim {
    pub fn sign<T: Serialize>(key: &SigningKey, kind: &str, body: &T) -> Claim {
        let bytes = serde_json::to_vec(body).expect("claim bodies serialize");
        let signer = crypto::key_id(key.public());
        let sig = key.sign(&transcript(kind, &signer, &bytes));
        Claim {
            kind: kind.into(),
            signer,
            body: b64(&bytes),
            sig: b64(&sig),
        }
    }

    /// Verify with `key`, then parse the body as `T`. The only way to read a claim.
    pub fn open<T: DeserializeOwned>(&self, kind: &str, key: &VerifyKey) -> Result<T> {
        if self.kind != kind {
            return invalid(format!("expected a {kind} claim, got {}", self.kind));
        }
        if key.id() != self.signer {
            return Err(Error::Crypto("claim signed by a different key"));
        }
        if self.body.len() > 8 * 1024 * 1024 || self.sig.len() > 8192 {
            return invalid("claim too large");
        }
        let body = unb64(&self.body)?;
        key.verify(
            &transcript(&self.kind, &self.signer, &body),
            &unb64(&self.sig)?,
        )?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// SHA-256 of exactly what the signature covers (`kind`, `signer`, body bytes), without the
    /// signature. It names the claim: the same claim always has the same hash.
    pub fn signed_hash(&self) -> Result<[u8; 32]> {
        let body = unb64(&self.body)?;
        Ok(crypto::sha256(&transcript(&self.kind, &self.signer, &body)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verify_then_parse() {
        let k = SigningKey::generate();
        let vk = VerifyKey::from_bytes(k.public()).unwrap();
        let c = Claim::sign(&k, "note", &json!({ "a": 1 }));
        assert_eq!(
            c.open::<serde_json::Value>("note", &vk).unwrap(),
            json!({ "a": 1 })
        );
        assert!(
            c.open::<serde_json::Value>("other", &vk).is_err(),
            "kind is bound"
        );
        let other = VerifyKey::from_bytes(SigningKey::generate().public()).unwrap();
        assert!(
            c.open::<serde_json::Value>("note", &other).is_err(),
            "signer is bound"
        );
        let mut t = c.clone();
        t.body = b64(br#"{"a":2}"#);
        assert!(
            t.open::<serde_json::Value>("note", &vk).is_err(),
            "body is bound"
        );
        let mut t = c.clone();
        t.kind = "other".into();
        assert!(
            t.open::<serde_json::Value>("other", &vk).is_err(),
            "kind change breaks signature"
        );
        assert_eq!(
            c,
            Claim::sign(&k, "note", &json!({ "a": 1 })),
            "deterministic"
        );
    }
}
