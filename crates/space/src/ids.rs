//! Identifiers. Every id is either a `key_id` of a public key (spaces, devices, senders) or a
//! SHA-256 (changes, member entries, segments). All travel as base64url strings.

use haystash_core::crypto::{key_id, sha256};
use haystash_core::encoding::{b64, unb64_fixed};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A 32-byte hash, written as base64url. Ordered by its bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Hash32(pub [u8; 32]);

impl Hash32 {
    pub fn of(bytes: &[u8]) -> Self {
        Hash32(sha256(bytes))
    }
    pub fn to_b64(&self) -> String {
        b64(&self.0)
    }
    pub fn from_b64(s: &str) -> crate::Result<Self> {
        Ok(Hash32(unb64_fixed(s)?))
    }
}

impl fmt::Debug for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", &self.to_b64()[..10])
    }
}

impl fmt::Display for Hash32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_b64())
    }
}

impl Serialize for Hash32 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64())
    }
}

impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Hash32::from_b64(&s).map_err(serde::de::Error::custom)
    }
}

/// Id of a change: [`haystash_core::Claim::signed_hash`] of its claim, so it is the same before
/// and after the post-quantum half is stripped for archiving.
pub type ChangeId = Hash32;
/// Id of a member-chain entry (and of genesis): `signed_hash` of its claim.
pub type EntryId = Hash32;
/// Id of a segment: SHA-256 of its whole sealed body.
pub type SegmentId = Hash32;

macro_rules! key_id_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            /// The id of a signing public key (`crypto::key_id`).
            pub fn of_key(public: &[u8]) -> Self {
                $name(key_id(public))
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", &self.0[..self.0.len().min(8)])
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

key_id_type!(
    /// `key_id` of the space's root signing public key (D1).
    SpaceId
);
key_id_type!(
    /// `key_id` of a member device's signing public key; equal to its claims' `signer`.
    DeviceId
);
key_id_type!(
    /// `key_id` of a sender's signing public key.
    SenderId
);

/// A delivery id: 128 bits chosen by the sender. Reusing one is harmless (first in order wins).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryId(pub [u8; 16]);

impl DeliveryId {
    pub fn random() -> Self {
        DeliveryId(haystash_core::crypto::random())
    }
    pub fn to_b64(&self) -> String {
        b64(&self.0)
    }
}

impl fmt::Debug for DeliveryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_b64())
    }
}

impl Serialize for DeliveryId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_b64())
    }
}

impl<'de> Deserialize<'de> for DeliveryId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(DeliveryId(
            unb64_fixed(&s).map_err(serde::de::Error::custom)?,
        ))
    }
}

/// Bytes as a base64url string inside JSON claim bodies.
pub(crate) mod b64bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&haystash_core::encoding::b64(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        haystash_core::encoding::unb64(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_round_trip_as_strings() {
        let h = Hash32::of(b"x");
        let s = serde_json::to_string(&h).unwrap();
        assert_eq!(serde_json::from_str::<Hash32>(&s).unwrap(), h);
        let d = DeliveryId::random();
        let s = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<DeliveryId>(&s).unwrap(), d);
        assert!(serde_json::from_str::<Hash32>("\"abc\"").is_err());
    }
}
