//! 32-byte hashes and byte strings as they travel (base64url in JSON), and the domain-separated
//! hashing every rule in this crate uses. All hashing is `haystash_core::crypto::sha256` over a
//! `haystash_core::encoding::Transcript`, so fields can never run into each other.

use haystash_core::encoding::{b64, unb64, unb64_fixed, Transcript};
use haystash_core::Claim;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A 32-byte hash (segment hash, piece root, blind id, beacon, ...). Base64url on the wire.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct H32(pub [u8; 32]);

impl H32 {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn to_b64(&self) -> String {
        b64(&self.0)
    }
    pub fn from_b64(s: &str) -> crate::Result<Self> {
        Ok(H32(unb64_fixed::<32>(s)?))
    }
}

impl From<[u8; 32]> for H32 {
    fn from(b: [u8; 32]) -> Self {
        H32(b)
    }
}

impl fmt::Debug for H32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "H32({})", &self.to_b64()[..8])
    }
}

impl fmt::Display for H32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64())
    }
}

impl Serialize for H32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64())
    }
}

impl<'de> Deserialize<'de> for H32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        unb64_fixed::<32>(&s)
            .map(H32)
            .map_err(|_| serde::de::Error::custom("expected 32 bytes in base64url"))
    }
}

/// An opaque byte string, base64url on the wire.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Bytes(pub Vec<u8>);

impl fmt::Debug for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Bytes({} bytes)", self.0.len())
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        unb64(&s)
            .map(Bytes)
            .map_err(|_| serde::de::Error::custom("bad base64url"))
    }
}

/// `sha256(Transcript(domain) ‖ fields...)`.
pub fn dhash(domain: &str, fields: &[&[u8]]) -> H32 {
    let mut t = Transcript::new(domain);
    for f in fields {
        t.field(f);
    }
    H32(haystash_core::crypto::sha256(&t.into_bytes()))
}

/// Plain sha256 of bytes (the segment hash).
pub fn sha256(bytes: &[u8]) -> H32 {
    H32(haystash_core::crypto::sha256(bytes))
}

/// The hash that names a signed claim: over its kind, signer, exact signed body and signature.
/// Countersignatures, deletion receipts and fault evidence point at claims by this hash.
pub fn claim_hash(c: &Claim) -> H32 {
    dhash(
        "haystash-claim-hash:v1",
        &[
            c.kind.as_bytes(),
            c.signer.as_bytes(),
            c.body.as_bytes(),
            c.sig.as_bytes(),
        ],
    )
}
