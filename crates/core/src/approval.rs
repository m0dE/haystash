//! The code that ties a new device to the device that approves it.
//!
//! The new device shows `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`. The first four groups (80 bits) are a
//! hash of its own public keys; the last two (40 bits) are random and leave the device only on
//! its screen. A person reads the code and types it into a device that is already trusted.
//!
//! - The approving device checks the first part against the keys in the request it was handed,
//!   so whoever carried the request cannot have swapped in keys of their own.
//! - What the approving device sends back is sealed to the new device's key under a context
//!   that includes the secret part ([`approval_context`]). The new device opens only an answer
//!   made with its own code, so whoever carries the answer cannot substitute one of their own:
//!   they have one guess in 2^40 at the secret.

use crate::crypto;
use crate::encoding::{b64, base32, unbase32, Transcript};
use crate::error::{invalid, Result};

/// Four characters per group, dash-separated.
fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|x| std::str::from_utf8(x).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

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
/// `XXXX-XXXX-XXXX-XXXX`.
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

/// Does `first`, the first part of a typed code, match the code computed from these keys?
/// Constant time.
pub fn approval_code_matches(sign_pub: &[u8], box_pub: &[u8], first: &str) -> bool {
    let n = first.chars().filter(|c| c.is_ascii_alphanumeric()).count();
    match unbase32(first) {
        Ok(raw) if n == 16 => crypto::ct_eq(&raw, &approval_hash(sign_pub, box_pub)),
        _ => false,
    }
}

/// The sealing context of the answer to a new device: the device, what the answer is for and
/// the secret part of the code bound in, so only the device showing that code opens it.
pub fn approval_context(device: &str, purpose: &str, secret: &ApprovalSecret) -> String {
    let mut t = Transcript::new("haystash-approval:v4");
    t.str(device).str(purpose).field(&secret.0);
    format!("approval|{}", b64(&t.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{BoxKey, SigningKey};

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
