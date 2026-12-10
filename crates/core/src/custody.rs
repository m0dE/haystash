//! M3: custody. A user's root exists outside a device only wrapped under two factors held by
//! different parties. This module also defines the recovery and device-approval codes.

use crate::crypto::{self, BoxKey, Secret, SigningKey};
use crate::encoding::{b64, base32, unb64, unbase32, Transcript};
use crate::error::{invalid, Error, Result};

/// A user's identity, derived from the root: signing key and sealing key.
/// Dropping it wipes the root and both seeds (each field wipes itself: see `crypto::wipe`).
#[derive(Clone)]
pub struct UserKeys {
    root: Secret,
    pub signing: SigningKey,
    pub boxk: BoxKey,
}

impl UserKeys {
    pub fn generate() -> Self {
        Self::from_root(Secret::random())
    }
    pub(crate) fn from_root(root: Secret) -> Self {
        UserKeys {
            signing: SigningKey::from_seed(&root.derive("user/sign")),
            boxk: BoxKey::from_seed(&root.derive("user/box")),
            root,
        }
    }
    /// A 32-byte key derived from the root for one labelled purpose (the four values are the
    /// label). It never leaves the device. The name and the derivation labels are fixed:
    /// changing them would change every key already derived.
    pub fn locked_key(&self, project: &str, table: &str, column: &str, epoch: u32) -> [u8; 32] {
        let mut t = Transcript::new("haystash-locked-key:v1");
        t.str(project)
            .str(table)
            .str(column)
            .field(&epoch.to_be_bytes());
        self.root
            .derive(&format!("locked/v1/{}", b64(&t.into_bytes())))
    }
}

/// The factor pairs of M3. Each kind is sealed under its own label, so one never opens as
/// another.
pub enum Wrap<'a> {
    Device {
        device_secret: &'a Secret,
        gate_secret: &'a Secret,
        user: &'a str,
        device: &'a str,
    },
    Recovery {
        code: &'a RecoveryCode,
        gate_secret: &'a Secret,
        user: &'a str,
    },
}

impl Wrap<'_> {
    /// The key-encryption key (from the purpose and both factors) and the additional data (the
    /// purpose, the user, and the slot the wrap fills).
    fn key_and_aad(&self) -> ([u8; 32], Vec<u8>) {
        let (purpose, a, b, who, slot): (&str, &[u8], &[u8], &str, &str) = match self {
            Wrap::Device {
                device_secret,
                gate_secret,
                user,
                device,
            } => (
                "device",
                device_secret.bytes(),
                gate_secret.bytes(),
                user,
                device,
            ),
            Wrap::Recovery {
                code,
                gate_secret,
                user,
            } => ("recovery", &code.0, gate_secret.bytes(), user, "recovery"),
        };
        let mut ikm = Transcript::new("haystash-kek:v3");
        ikm.str(purpose).field(a).field(b);
        let mut aad = Transcript::new("haystash-wrap:v3");
        aad.str(purpose).str(&who.trim().to_lowercase()).str(slot);
        (crypto::hkdf32(&ikm.into_bytes(), "kek"), aad.into_bytes())
    }

    pub fn seal(&self, user: &UserKeys) -> String {
        let (key, aad) = self.key_and_aad();
        let (iv, ct) = crypto::seal(&key, user.root.bytes(), &aad);
        b64(&[iv.to_vec(), ct].concat())
    }

    pub fn open(&self, wrapped: &str) -> Result<UserKeys> {
        let raw = unb64(wrapped)?;
        if raw.len() != 12 + 32 + 16 {
            return invalid("wrapped key has the wrong length");
        }
        let (key, aad) = self.key_and_aad();
        let pt = crypto::open(&key, raw[..12].try_into().unwrap(), &raw[12..], &aad)?;
        Ok(UserKeys::from_root(Secret::from_bytes(
            pt.try_into().map_err(|_| Error::Crypto("bad root"))?,
        )))
    }
}

/// 160-bit recovery code shown once, `XXXX-XXXX-…` (Crockford base32).
#[derive(Clone)]
pub struct RecoveryCode([u8; 20]);

impl RecoveryCode {
    pub fn generate() -> Self {
        RecoveryCode(crypto::random())
    }
    pub fn parse(code: &str) -> Result<Self> {
        let raw = unbase32(code)?;
        Ok(RecoveryCode(raw.try_into().map_err(|_| {
            Error::Invalid("recovery code must be 32 characters".into())
        })?))
    }
    pub fn display(&self) -> String {
        grouped(&base32(&self.0))
    }
}

/// Four characters per group, dash-separated (a recovery or an approval code as shown).
fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|x| std::str::from_utf8(x).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

// ---- the device approval code ------------------------------------------------------------------
//
// The new device shows `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`: the first four groups (80 bits) are a
// hash of its own public keys, the last two (40 bits) are random and never leave the device
// except on its screen. The person types the whole code on a signed-in device, which checks the
// first part against the keys the server lists for the request (so the server cannot swap in a
// device of its own), and seals the root with the second part, the user id and the request id
// bound into the sealing context. The new device opens only a root sealed with its own secret
// part (so the server cannot hand it a root of its choosing: it has one guess in 2^40, and the
// new device gives up on the request after one root that does not open).

/// Bytes of the approval code's secret part: 40 bits.
pub const APPROVAL_SECRET_BYTES: usize = 5;
/// Bytes of the approval code's first part: 80 bits.
const APPROVAL_KEYS_BYTES: usize = 10;

/// The secret part of an approval code. No `Debug`: it is shown on the new device only.
#[derive(Clone)]
pub struct ApprovalSecret([u8; APPROVAL_SECRET_BYTES]);

impl Drop for ApprovalSecret {
    fn drop(&mut self) {
        crypto::wipe(&mut self.0);
    }
}

impl ApprovalSecret {
    pub fn random() -> Self {
        ApprovalSecret(crypto::random())
    }
}

fn approval_hash(sign_pub: &[u8], box_pub: &[u8]) -> [u8; APPROVAL_KEYS_BYTES] {
    let mut t = Transcript::new("haystash-approval-code:v3");
    t.field(sign_pub).field(box_pub);
    crypto::sha256(&t.into_bytes())[..APPROVAL_KEYS_BYTES]
        .try_into()
        .unwrap()
}

/// The first part of the approval code: 80 bits from the new device's public keys,
/// `XXXX-XXXX-XXXX-XXXX`. A gate can compute it too; the new device never shows the gate's
/// copy, and refuses a request whose copy differs from its own.
pub fn approval_code(sign_pub: &[u8], box_pub: &[u8]) -> String {
    grouped(&base32(&approval_hash(sign_pub, box_pub)))
}

/// The whole code the new device shows: the first part from its keys, then `secret`. Six
/// groups of four.
pub fn full_approval_code(sign_pub: &[u8], box_pub: &[u8], secret: &ApprovalSecret) -> String {
    let mut raw = approval_hash(sign_pub, box_pub).to_vec();
    raw.extend_from_slice(&secret.0);
    grouped(&base32(&raw))
}

/// Split a typed code (dashes, spaces and case ignored; Crockford's O, I and L accepted) into
/// its first part, as `approval_code` writes it, and its secret part.
pub fn split_approval_code(typed: &str) -> Result<(String, ApprovalSecret)> {
    let raw = unbase32(typed)?;
    if typed.chars().filter(|c| c.is_ascii_alphanumeric()).count() != 24
        || raw.len() != APPROVAL_KEYS_BYTES + APPROVAL_SECRET_BYTES
    {
        return invalid("an approval code is 24 characters");
    }
    let secret = raw[APPROVAL_KEYS_BYTES..].try_into().unwrap();
    Ok((
        grouped(&base32(&raw[..APPROVAL_KEYS_BYTES])),
        ApprovalSecret(secret),
    ))
}

/// Does `first`, the first part of a code (as typed, or as the gate sent it), match the code
/// computed from these keys? Constant time.
pub fn approval_code_matches(sign_pub: &[u8], box_pub: &[u8], first: &str) -> bool {
    let n = first.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    match unbase32(first) {
        Ok(raw) if n == 16 => crypto::ct_eq(&raw, &approval_hash(sign_pub, box_pub)),
        _ => false,
    }
}

/// The sealing context of an approved device's root: the request, the user and the secret part
/// of the code bound in, so only the device showing that code, signing in as that user, opens
/// it.
pub fn approval_context(pending_id: &str, user_id: &str, secret: &ApprovalSecret) -> String {
    let mut t = Transcript::new("haystash-approval:v4");
    t.str(pending_id).str(user_id).field(&secret.0);
    format!("approval|{}", b64(&t.into_bytes()))
}

/// The claim kind a device signs to ask the gate for its factor.
pub const KIND_UNLOCK: &str = "unlock";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_wrap_needs_both_of_its_factors() {
        let u = UserKeys::generate();
        let (d, g, g2) = (Secret::random(), Secret::random(), Secret::random());
        let w = Wrap::Device {
            device_secret: &d,
            gate_secret: &g,
            user: "u1",
            device: "d1",
        }
        .seal(&u);
        assert_eq!(
            Wrap::Device {
                device_secret: &d,
                gate_secret: &g,
                user: "u1",
                device: "d1"
            }
            .open(&w)
            .unwrap()
            .signing
            .public(),
            u.signing.public()
        );
        assert!(
            Wrap::Device {
                device_secret: &d,
                gate_secret: &g2,
                user: "u1",
                device: "d1"
            }
            .open(&w)
            .is_err(),
            "device alone"
        );
        assert!(
            Wrap::Device {
                device_secret: &g2,
                gate_secret: &g,
                user: "u1",
                device: "d1"
            }
            .open(&w)
            .is_err(),
            "gate alone"
        );
        assert!(
            Wrap::Device {
                device_secret: &d,
                gate_secret: &g,
                user: "u2",
                device: "d1"
            }
            .open(&w)
            .is_err(),
            "bound to user"
        );
        let code = RecoveryCode::generate();
        let w = Wrap::Recovery {
            code: &code,
            gate_secret: &g,
            user: "u1",
        }
        .seal(&u);
        assert!(Wrap::Recovery {
            code: &RecoveryCode::generate(),
            gate_secret: &g,
            user: "u1"
        }
        .open(&w)
        .is_err());
        assert!(Wrap::Recovery {
            code: &code,
            gate_secret: &g2,
            user: "u1"
        }
        .open(&w)
        .is_err());
        assert_eq!(
            RecoveryCode::parse(&code.display().to_lowercase())
                .unwrap()
                .display(),
            code.display()
        );
    }

    /// C2 and H1: the code is the first part from the keys and a 40-bit secret part.
    #[test]
    fn approval_code_has_a_key_part_and_a_secret_part() {
        let (sp, bp) = (SigningKey::generate(), BoxKey::generate());
        let first = approval_code(sp.public(), bp.public());
        assert_eq!(first.len(), 19, "80 bits, XXXX-XXXX-XXXX-XXXX");
        assert!(approval_code_matches(
            sp.public(),
            bp.public(),
            &first.to_lowercase().replace('-', " ")
        ));
        let other = BoxKey::generate();
        assert!(!approval_code_matches(sp.public(), other.public(), &first));
        assert!(!approval_code_matches(
            sp.public(),
            bp.public(),
            &first[..14]
        ));

        let secret = ApprovalSecret::random();
        let full = full_approval_code(sp.public(), bp.public(), &secret);
        assert_eq!(full.len(), 29, "six groups of four");
        assert!(full.starts_with(&first));
        assert!(full[20..]
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_alphanumeric()));
        let (got, s) = split_approval_code(&full.to_lowercase().replace('-', "")).unwrap();
        assert_eq!(got, first);
        assert_eq!(s.0, secret.0);
        // Crockford's look-alikes read as the digits they stand for.
        let typed = full.replace('0', "o").replace('1', "l");
        assert_eq!(split_approval_code(&typed).unwrap().0, first);
        for bad in [
            &first[..],
            &full[..28],
            "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-A",
            "UUUU",
        ] {
            assert!(split_approval_code(bad).is_err(), "{bad}");
        }
        // Two codes for the same keys differ in their secret part only.
        let again = full_approval_code(sp.public(), bp.public(), &ApprovalSecret::random());
        assert_eq!(again[..19], full[..19]);
    }

    #[test]
    fn approval_context_binds_request_user_and_secret() {
        let (s1, s2) = (ApprovalSecret::random(), ApprovalSecret::random());
        let c = approval_context("p1", "u1", &s1);
        assert!(c.starts_with("approval|"));
        assert_eq!(c, approval_context("p1", "u1", &s1.clone()));
        for other in [
            approval_context("p2", "u1", &s1),
            approval_context("p1", "u2", &s1),
            approval_context("p1", "u1", &s2),
            "approval|p1".to_string(),
        ] {
            assert_ne!(c, other);
        }
    }
}
