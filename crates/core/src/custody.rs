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

/// The three factor pairs of M3.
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

/// Code both devices show during device approval; the user compares them. 80 bits, so a
/// platform relaying the new device's keys cannot grind a keypair with a matching code.
pub fn approval_code(sign_pub: &[u8], box_pub: &[u8]) -> String {
    let mut t = Transcript::new("haystash-approval-code:v3");
    t.field(sign_pub).field(box_pub);
    let c = base32(&crypto::sha256(&t.into_bytes())[..10]);
    c.as_bytes()
        .chunks(4)
        .map(|x| std::str::from_utf8(x).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

/// Compare what the user typed with the code computed from the keys (dashes, spaces and case ignored).
pub fn approval_code_matches(sign_pub: &[u8], box_pub: &[u8], typed: &str) -> bool {
    let norm = |s: &str| {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_uppercase()
    };
    crypto::ct_eq(
        norm(&approval_code(sign_pub, box_pub)).as_bytes(),
        norm(typed).as_bytes(),
    )
}

// ---- gate protocol claims (signed by users and devices, checked by the gate) -------------

pub const KIND_DIRECTORY: &str = "directory";
pub const KIND_UNLOCK: &str = "unlock";
pub const KIND_DEVICE: &str = "device";
pub const KIND_APPROVE: &str = "approve";
pub const KIND_LOG_HEAD: &str = "loghead";
pub const KIND_RECOVERY: &str = "recovery";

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
        let (sp, bp) = (SigningKey::generate(), BoxKey::generate());
        let ac = approval_code(sp.public(), bp.public());
        assert_eq!(ac.len(), 19, "80-bit code, XXXX-XXXX-XXXX-XXXX");
        assert!(approval_code_matches(
            sp.public(),
            bp.public(),
            &ac.to_lowercase().replace('-', " ")
        ));
        assert!(!approval_code_matches(
            sp.public(),
            BoxKey::generate().public(),
            &ac
        ));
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
