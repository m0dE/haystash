//! Small shared types: a 32-byte hash and a place in the chain.

use haystash_core::encoding::{b64, unb64_fixed};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// 32 bytes (a log id, an entry id, a chain value, a blob id), written as base64url.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct H32(pub [u8; 32]);

impl H32 {
    pub const ZERO: H32 = H32([0; 32]);
    pub fn b64(&self) -> String {
        b64(&self.0)
    }
    pub fn from_b64(s: &str) -> haystash_core::Result<Self> {
        Ok(H32(unb64_fixed(s)?))
    }
}

impl fmt::Debug for H32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.b64()[..10])
    }
}
impl fmt::Display for H32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.b64())
    }
}
impl Serialize for H32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.b64())
    }
}
impl<'de> Deserialize<'de> for H32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        H32::from_b64(&s).map_err(serde::de::Error::custom)
    }
}

/// A position in a log and the chain value there. Position 0 with [`H32::ZERO`] is "before
/// the first entry".
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ChainRef {
    pub position: u64,
    pub head: H32,
}

/// Bytes written as base64url in JSON.
pub mod b64bytes {
    use haystash_core::encoding::{b64, unb64};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        unb64(&s).map_err(serde::de::Error::custom)
    }
}

/// Bytes that serialize as base64url (for lists of keys).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Bytes(pub Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        b64bytes::serialize(&self.0, s)
    }
}
impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        b64bytes::deserialize(d).map(Bytes)
    }
}
