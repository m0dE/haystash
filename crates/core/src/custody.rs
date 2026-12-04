//! M3: custody. A user's root exists outside a device only wrapped under two factors held by
//! different parties. This module also defines the claim bodies of the gate protocol, so the
//! gate and every client share one definition.

use crate::claim::Claim;
use crate::crypto::{self, BoxKey, Secret, SigningKey};
use crate::encoding::{b64, base32, unb64, unbase32, Transcript};
use crate::error::{invalid, Error, Result};
use crate::stream::StreamKeys;
use serde::{Deserialize, Serialize};

/// A user's identity, derived from the root: signing key, sealing key, home (keyring) stream.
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
    /// Column key of a locked column (`docs/db/SPEC.md` §2.4). It never leaves the device.
    pub fn locked_key(&self, project: &str, table: &str, column: &str, epoch: u32) -> [u8; 32] {
        let mut t = Transcript::new("haystash-locked-key:v1");
        t.str(project)
            .str(table)
            .str(column)
            .field(&epoch.to_be_bytes());
        self.root
            .derive(&format!("locked/v1/{}", b64(&t.into_bytes())))
    }
    pub fn home_stream(&self) -> StreamKeys {
        StreamKeys::from_secret(self.root.derive_secret("user/home"))
    }
    pub fn sign_public_b64(&self) -> String {
        b64(self.signing.public())
    }
    pub fn box_public_b64(&self) -> String {
        b64(self.boxk.public())
    }
    /// Device approval: seal the root to a new device's box key.
    pub fn seal_root_to(&self, recipient: &[u8], context: &str) -> Result<Vec<u8>> {
        crypto::seal_secret(recipient, &self.root, context)
    }
    pub fn open_sealed_root(me: &BoxKey, sealed: &[u8], context: &str) -> Result<Self> {
        Ok(Self::from_root(crypto::open_secret(me, sealed, context)?))
    }
}

/// The factor pairs of M3, and the extra wraps of SPEC §7 items 18 and 19. Each kind is sealed
/// under its own label, so one never opens as another.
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
    Escape {
        code: &'a RecoveryCode,
        password_factor: &'a [u8; 32],
        email: &'a str,
    },
    /// Opened by the 32 bytes a passkey's PRF extension gives for the fixed salt, with the gate's
    /// half. The credential id (base64url, case-sensitive) is in the context.
    Passkey {
        prf: &'a Secret,
        gate_secret: &'a Secret,
        user: &'a str,
        credential: &'a str,
    },
    /// Opened by the secret the Keeper gives for the user's sign-in, with the gate's half.
    Keeper {
        keeper_secret: &'a Secret,
        gate_secret: &'a Secret,
        user: &'a str,
    },
}

impl Wrap<'_> {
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
            Wrap::Escape {
                code,
                password_factor,
                email,
            } => ("escape", &code.0, &password_factor[..], email, "escape"),
            Wrap::Passkey {
                prf,
                gate_secret,
                user,
                credential,
            } => (
                "passkey",
                prf.bytes(),
                gate_secret.bytes(),
                user,
                credential,
            ),
            Wrap::Keeper {
                keeper_secret,
                gate_secret,
                user,
            } => (
                "keeper",
                keeper_secret.bytes(),
                gate_secret.bytes(),
                user,
                "keeper",
            ),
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
        base32(&self.0)
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join("-")
    }
}

/// Vault mode (no platform at all): every named stream's key is derived from one vault code.
/// Whoever holds the code holds the data; nodes still see only ciphertext.
pub fn vault_stream(code: &RecoveryCode, name: &str) -> StreamKeys {
    let mut t = Transcript::new("haystash-vault-stream:v3");
    t.field(&code.0).str(name);
    StreamKeys::from_secret(Secret::from_bytes(crypto::hkdf32(&t.into_bytes(), "vault")))
}

/// Memory-hard password factor for the escape wrap (Argon2id, 19 MiB, 2 passes).
pub fn password_factor(password: &str, email: &str) -> Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|_| Error::Invalid("bad argon2 params".into()))?;
    let salt = crypto::sha256(
        format!("haystash-escape-salt:v3|{}", email.trim().to_lowercase()).as_bytes(),
    );
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut out)
        .map_err(|_| Error::Invalid("argon2 failed".into()))?;
    Ok(out)
}

/// The stream holding a user's escape wrap (unguessable without the recovery code).
pub fn escape_stream(code: &RecoveryCode, email: &str) -> StreamKeys {
    let mut t = Transcript::new("haystash-escape-stream:v3");
    t.field(&code.0).str(&email.trim().to_lowercase());
    StreamKeys::from_secret(Secret::from_bytes(crypto::hkdf32(
        &t.into_bytes(),
        "escape",
    )))
}

// ---- the device approval code (docs/db/SPEC.md §8) ------------------------------------------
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
        crate::crypto::wipe(&mut self.0);
    }
}

impl ApprovalSecret {
    pub fn random() -> Self {
        ApprovalSecret(crypto::random())
    }
}

/// Four characters per group, dash-separated.
fn grouped(code: &str) -> String {
    code.as_bytes()
        .chunks(4)
        .map(|x| std::str::from_utf8(x).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

fn approval_hash(sign_pub: &[u8], box_pub: &[u8]) -> [u8; APPROVAL_KEYS_BYTES] {
    let mut t = Transcript::new("haystash-approval-code:v3");
    t.field(sign_pub).field(box_pub);
    crypto::sha256(&t.into_bytes())[..APPROVAL_KEYS_BYTES]
        .try_into()
        .unwrap()
}

/// The first part of the approval code: 80 bits from the new device's public keys,
/// `XXXX-XXXX-XXXX-XXXX`. The Key Gate computes it too; the new device never shows the gate's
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

// ---- gate protocol claims (signed by users and devices, checked by the gate) -------------

pub const KIND_DIRECTORY: &str = "directory";
pub const KIND_UNLOCK: &str = "unlock";
pub const KIND_DEVICE: &str = "device";
pub const KIND_APPROVE: &str = "approve";
pub const KIND_LOG_HEAD: &str = "loghead";
pub const KIND_RECOVERY: &str = "recovery";
pub const KIND_WRAP: &str = "wrap";

/// Self-signed by the user's identity key: "these are my keys".
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub email: String,
    pub sign_pub: String,
    pub box_pub: String,
}

/// Signed by a device key: "this device asks to unlock, now".
#[derive(Serialize, Deserialize)]
pub struct UnlockProof {
    pub user: String,
    pub device: String,
    pub ts: u64,
}

/// Signed by the user key: "this new device key is mine" (proves possession of the root).
#[derive(Serialize, Deserialize)]
pub struct DeviceProof {
    pub user: String,
    pub device_key: String,
}

/// Signed by the user key: "I approve pending device X with this box key".
#[derive(Serialize, Deserialize)]
pub struct Approval {
    pub pending: String,
    pub box_pub: String,
}

/// Signed by the user key: "replace my recovery wrap with this one, now". `ticket` is the gate's
/// own sealed copy of the new recovery gate secret, handed out just before; the gate checks it
/// was sealed for this user. Only a holder of the root can sign this, so a stolen password
/// session can't swap in (or wipe out) someone's recovery code.
#[derive(Serialize, Deserialize)]
pub struct RecoveryProof {
    pub user: String,
    pub wrap: String,
    pub ticket: String,
    pub ts: u64,
}

/// Signed by the user key: "record this extra wrap of my keys, now" (SPEC §7 items 18 and 19).
/// `kind` is `"passkey"` (with `ref` the WebAuthn credential id, base64url) or `"keeper"` (with
/// `ref` empty); `ticket` is the gate's sealed copy of the wrap's gate half from `/wraps/new`.
/// Checked as a [`RecoveryProof`] is: only a holder of the root can sign it.
#[derive(Serialize, Deserialize)]
pub struct WrapProof {
    pub user: String,
    pub kind: String,
    pub r#ref: String,
    pub name: String,
    pub wrap: String,
    pub ticket: String,
    pub ts: u64,
}

/// Signed by the gate: the head of a user's hash-chained access log.
#[derive(Serialize, Deserialize)]
pub struct LogHead {
    pub user: String,
    pub head: String,
    pub count: u64,
}

pub fn event_hash(prev: &str, user: &str, kind: &str, detail: &str, at: u64) -> String {
    let mut t = Transcript::new("haystash-event:v3");
    t.str(prev)
        .str(user)
        .str(kind)
        .str(detail)
        .field(&at.to_be_bytes());
    b64(&crypto::sha256(&t.into_bytes()))
}

/// Re-hash an access log and check the gate's signature over its head.
pub fn verify_log(
    user: &str,
    events: &[(String, String, u64, String)],
    head: &Claim,
    gate_key: &crypto::VerifyKey,
) -> Result<()> {
    let mut prev = String::new();
    for (kind, detail, at, hash) in events {
        let h = event_hash(&prev, user, kind, detail, *at);
        if &h != hash {
            return Err(Error::Crypto("access log entry was altered"));
        }
        prev = h;
    }
    let lh: LogHead = head.open(KIND_LOG_HEAD, gate_key)?;
    if lh.user != user || lh.head != prev || lh.count != events.len() as u64 {
        return Err(Error::Crypto("access log head does not match the entries"));
    }
    Ok(())
}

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
            .sign_public_b64(),
            u.sign_public_b64()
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
        let pf = password_factor("correct horse battery", "A@x.com").unwrap();
        let w = Wrap::Escape {
            code: &code,
            password_factor: &pf,
            email: "a@x.com",
        }
        .seal(&u);
        assert!(
            Wrap::Escape {
                code: &code,
                password_factor: &pf,
                email: "a@x.com "
            }
            .open(&w)
            .is_ok(),
            "email normalised"
        );
        assert!(Wrap::Escape {
            code: &code,
            password_factor: &password_factor("wrong!!!!!!!", "a@x.com").unwrap(),
            email: "a@x.com"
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

    /// SPEC §7 items 18 and 19: a passkey wrap opens only with its own PRF output, gate half,
    /// user and credential; a Keeper wrap only with its own Keeper secret, gate half and user;
    /// neither opens as the other or as the recovery wrap.
    #[test]
    fn passkey_and_keeper_wraps_open_only_with_their_own_inputs() {
        let u = UserKeys::generate();
        let (prf, g, other) = (Secret::random(), Secret::random(), Secret::random());
        let passkey = |prf, gate_secret, user, credential| Wrap::Passkey {
            prf,
            gate_secret,
            user,
            credential,
        };
        let w = passkey(&prf, &g, "u1", "cred-A_1").seal(&u);
        assert_eq!(
            passkey(&prf, &g, "u1", "cred-A_1")
                .open(&w)
                .unwrap()
                .sign_public_b64(),
            u.sign_public_b64()
        );
        assert!(
            passkey(&other, &g, "u1", "cred-A_1").open(&w).is_err(),
            "prf"
        );
        assert!(
            passkey(&prf, &other, "u1", "cred-A_1").open(&w).is_err(),
            "gate"
        );
        assert!(
            passkey(&prf, &g, "u2", "cred-A_1").open(&w).is_err(),
            "user"
        );
        assert!(
            passkey(&prf, &g, "u1", "cred-B_1").open(&w).is_err(),
            "credential"
        );
        assert!(
            passkey(&prf, &g, "u1", "cred-a_1").open(&w).is_err(),
            "credential ids are case-sensitive"
        );

        let keeper = |keeper_secret, gate_secret, user| Wrap::Keeper {
            keeper_secret,
            gate_secret,
            user,
        };
        let k = keeper(&prf, &g, "u1").seal(&u);
        assert_eq!(
            keeper(&prf, &g, "u1").open(&k).unwrap().box_public_b64(),
            u.box_public_b64()
        );
        assert!(keeper(&other, &g, "u1").open(&k).is_err(), "keeper secret");
        assert!(keeper(&prf, &other, "u1").open(&k).is_err(), "gate");
        assert!(keeper(&prf, &g, "u2").open(&k).is_err(), "user");

        // The same two secrets never open one kind of wrap as another.
        assert!(
            keeper(&prf, &g, "u1").open(&w).is_err(),
            "passkey as keeper"
        );
        assert!(
            passkey(&prf, &g, "u1", "keeper").open(&k).is_err(),
            "keeper as passkey"
        );
        let code = RecoveryCode::generate();
        let code_as_secret = Secret::from_bytes(crypto::hkdf32(&code.0, "t"));
        let r = Wrap::Recovery {
            code: &code,
            gate_secret: &g,
            user: "u1",
        }
        .seal(&u);
        assert!(passkey(&code_as_secret, &g, "u1", "recovery")
            .open(&r)
            .is_err());
        assert!(keeper(&code_as_secret, &g, "u1").open(&r).is_err());
        let as_recovery = |w: &str| {
            Wrap::Recovery {
                code: &code,
                gate_secret: &g,
                user: "u1",
            }
            .open(w)
        };
        assert!(as_recovery(&w).is_err() && as_recovery(&k).is_err());
    }

    /// The claim a device signs to add a passkey or Keeper wrap: field `ref` on the wire.
    #[test]
    fn wrap_proof_names_its_reference_ref() {
        let p = WrapProof {
            user: "u".into(),
            kind: "passkey".into(),
            r#ref: "cred".into(),
            name: "Phone".into(),
            wrap: "w".into(),
            ticket: "t".into(),
            ts: 1,
        };
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({ "user": "u", "kind": "passkey", "ref": "cred", "name": "Phone",
                                "wrap": "w", "ticket": "t", "ts": 1 })
        );
        assert_eq!(KIND_WRAP, "wrap");
    }

    /// C2 and H1 (SPEC §8): the code is the first part from the keys and a 40-bit secret part.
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
        let (u, dev) = (UserKeys::generate(), BoxKey::generate());
        let sealed = u.seal_root_to(dev.public(), &c).unwrap();
        assert!(UserKeys::open_sealed_root(&dev, &sealed, &c).is_ok());
        assert!(
            UserKeys::open_sealed_root(&dev, &sealed, &approval_context("p1", "u1", &s2)).is_err()
        );
    }

    #[test]
    fn sealed_root_only_opens_for_its_recipient() {
        let u = UserKeys::generate();
        let dev = BoxKey::generate();
        let sealed = u.seal_root_to(dev.public(), "approval|p1").unwrap();
        assert_eq!(
            UserKeys::open_sealed_root(&dev, &sealed, "approval|p1")
                .unwrap()
                .box_public_b64(),
            u.box_public_b64()
        );
        assert!(UserKeys::open_sealed_root(&BoxKey::generate(), &sealed, "approval|p1").is_err());
        assert!(UserKeys::open_sealed_root(&dev, &sealed, "approval|p2").is_err());
    }
}
