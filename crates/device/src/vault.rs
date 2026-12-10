//! Key storage on disk (D5): the device's keys exist on disk only wrapped under two factors.
//!
//! Files in the data directory (the directory itself is made readable by its owner only):
//!
//! | File | What | Readable alone? |
//! |---|---|---|
//! | `device.json` | space id, device id, the unlock key's public half, member or pending | public |
//! | `device-factor.key` | the **device factor** (32 random bytes) | opens nothing alone |
//! | `keys.wrapped` | the device's root (from which its signing and box keys come), wrapped by `custody::Wrap::Device` under the device factor **and** the gate factor | no |
//! | `keyring.sealed` | every space secret held, each sealed to the device's own box key | no |
//! | `approval.sealed` | while joining: the approval code this device shows, sealed under its root | no |
//!
//! In a real app the device factor belongs in the OS keystore (Keychain, DPAPI, Secret
//! Service), not in a file; the file is the prototype's stand-in. The **gate factor** is kept by
//! the platform's [`crate::gate::GateService`] and fetched at unlock with a request signed by
//! an unlock key derived from the device factor (once-only, and the answer is sealed to a
//! one-time key in the request). Refusing it is freeze.
//!
//! Every file here is written with mode 0600 from the start (never world-readable, not even
//! for a moment).

use crate::error::{invalid, DeviceError, Result};
use crate::gate::{self, EnrollIn, GateClient};
use haystash_core::custody::{split_approval_code, ApprovalSecret, UserKeys, Wrap};
use haystash_core::local::{local_open, local_seal, LocalCtx};
use haystash_core::Secret;
use haystash_space::member::DeviceKeys;
use haystash_space::secrets::{Keyring, SealedSecret};
use haystash_space::SpaceId;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const IDENTITY_FILE: &str = "device.json";
pub const FACTOR_FILE: &str = "device-factor.key";
pub const WRAPPED_FILE: &str = "keys.wrapped";
pub const KEYRING_FILE: &str = "keyring.sealed";
pub const APPROVAL_FILE: &str = "approval.sealed";

/// The public description of this device.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Identity {
    pub v: u8,
    pub space: String,
    pub device: String,
    /// Public half of the unlock key the gate checks.
    pub unlock_key: String,
    /// False while a joining device waits for approval.
    pub member: bool,
}

/// The device's keys from its root.
pub fn device_keys(u: &UserKeys) -> DeviceKeys {
    DeviceKeys {
        sign: u.signing.clone(),
        boxk: u.boxk.clone(),
    }
}

/// The key that seals the device's own local records (meta, snapshot base) in its SQLite file.
pub fn storage_key(u: &UserKeys, space: &SpaceId) -> [u8; 32] {
    u.locked_key("haystash-device", space.as_str(), "local-store", 0)
}

/// Write a file readable only by this user (where the platform allows it). The temporary file
/// is created with mode 0600, so the bytes are never readable by others, then renamed.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Make the data directory (readable by its owner only, where the platform allows it).
pub fn make_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Enrol with the gate and write the wrapped keys. The gate factor is random, sent to the gate
/// once, used to wrap, and dropped (wiped) here.
pub async fn create(
    dir: &Path,
    space: &SpaceId,
    keys: &UserKeys,
    member: bool,
    gate: &GateClient,
    enroll_token: Option<&str>,
) -> Result<Identity> {
    make_private_dir(dir)?;
    if dir.join(IDENTITY_FILE).exists() {
        return invalid("this directory already holds a device");
    }
    let device = device_keys(keys).id();
    let device_factor = Secret::random();
    let gate_factor = Secret::random();
    let unlock = gate::unlock_key(&device_factor, "device");
    gate.enroll(
        &EnrollIn {
            space: space.to_string(),
            device: device.to_string(),
            unlock_key: gate::pub_b64(&unlock),
            factor: gate_factor.export_factor(),
        },
        enroll_token,
    )
    .await?;
    let wrapped = Wrap::Device {
        device_secret: &device_factor,
        gate_secret: &gate_factor,
        user: space.as_str(),
        device: device.as_str(),
    }
    .seal(keys);
    let ident = Identity {
        v: 1,
        space: space.to_string(),
        device: device.to_string(),
        unlock_key: gate::pub_b64(&unlock),
        member,
    };
    write_private(
        &dir.join(FACTOR_FILE),
        device_factor.export_factor().as_bytes(),
    )?;
    write_private(&dir.join(WRAPPED_FILE), wrapped.as_bytes())?;
    save_identity(dir, &ident)?;
    Ok(ident)
}

pub fn save_identity(dir: &Path, ident: &Identity) -> Result<()> {
    write_private(&dir.join(IDENTITY_FILE), &serde_json::to_vec_pretty(ident)?)
}

pub fn identity(dir: &Path) -> Result<Identity> {
    let p = dir.join(IDENTITY_FILE);
    if !p.exists() {
        return Err(DeviceError::NotFound(format!(
            "no device in {}",
            dir.display()
        )));
    }
    Ok(serde_json::from_slice(&std::fs::read(p)?)?)
}

/// Ask the gate for the gate factor with a fresh, once-only request bound to a one-time reply
/// key. `Err(Frozen)` if the gate refuses.
async fn fetch_factors(
    dir: &Path,
    ident: &Identity,
    gate: &GateClient,
    now: u64,
) -> Result<(Secret, Secret)> {
    let device_factor = Secret::from_b64(std::fs::read_to_string(dir.join(FACTOR_FILE))?.trim())?;
    let unlock = gate::unlock_key(&device_factor, "device");
    let gate_factor = gate
        .fetch_factor(&unlock, &ident.space, &ident.device, now)
        .await?;
    Ok((device_factor, gate_factor))
}

/// Unlock: fetch the gate factor with a signed request, then unwrap the keys.
/// `Err(Frozen)` if the gate refuses.
pub async fn unlock(dir: &Path, gate: &GateClient, now: u64) -> Result<(Identity, UserKeys)> {
    let ident = identity(dir)?;
    let (device_factor, gate_factor) = fetch_factors(dir, &ident, gate, now).await?;
    let wrapped = std::fs::read_to_string(dir.join(WRAPPED_FILE))?;
    let keys = Wrap::Device {
        device_secret: &device_factor,
        gate_secret: &gate_factor,
        user: &ident.space,
        device: &ident.device,
    }
    .open(wrapped.trim())?;
    if device_keys(&keys).id().as_str() != ident.device {
        return invalid("the unwrapped keys are not this device's");
    }
    Ok((ident, keys))
}

/// Ask the gate again whether this device may stay unlocked (a running device re-checks
/// periodically, so a freeze stops it). `Err(Frozen)` if the gate refuses; other errors mean
/// the gate could not be asked.
pub async fn recheck(dir: &Path, gate: &GateClient, now: u64) -> Result<()> {
    let ident = identity(dir)?;
    fetch_factors(dir, &ident, gate, now).await.map(|_| ())
}

/// Persist the keyring, every secret sealed to this device's own box key.
pub fn save_keyring(dir: &Path, space: &SpaceId, keys: &DeviceKeys, ring: &Keyring) -> Result<()> {
    let sealed = ring.seal_all(space, keys.boxk.public())?;
    write_private(&dir.join(KEYRING_FILE), &serde_json::to_vec(&sealed)?)
}

pub fn load_keyring(dir: &Path, space: &SpaceId, keys: &DeviceKeys) -> Result<Keyring> {
    let p = dir.join(KEYRING_FILE);
    let mut ring = Keyring::new();
    if p.exists() {
        let sealed: Vec<SealedSecret> = serde_json::from_slice(&std::fs::read(p)?)?;
        if !sealed.is_empty() {
            ring.open_all(space, &keys.boxk, &sealed)?;
        }
    }
    Ok(ring)
}

fn approval_key(keys: &UserKeys, space: &str) -> [u8; 32] {
    keys.locked_key("haystash-device", space, "approval-code", 0)
}

fn approval_ctx(space: &str) -> LocalCtx<'_> {
    LocalCtx {
        project: "haystash-device",
        user: space,
        store: "joining",
        key: "approval-code",
    }
}

/// Keep the approval code a joining device shows (sealed under its root), so a restart shows
/// the same code and can still check the `add` made with it.
pub fn save_approval_code(dir: &Path, keys: &UserKeys, space: &str, code: &str) -> Result<()> {
    let sealed = local_seal(
        &approval_key(keys, space),
        &approval_ctx(space),
        code.as_bytes(),
    );
    write_private(&dir.join(APPROVAL_FILE), &sealed)
}

/// The approval code kept by [`save_approval_code`] and its secret half, if any.
pub fn load_approval_code(
    dir: &Path,
    keys: &UserKeys,
    space: &str,
) -> Result<Option<(String, ApprovalSecret)>> {
    let p = dir.join(APPROVAL_FILE);
    if !p.exists() {
        return Ok(None);
    }
    let plain = local_open(
        &approval_key(keys, space),
        &approval_ctx(space),
        &std::fs::read(p)?,
    )?;
    let code = String::from_utf8(plain).map_err(|_| DeviceError::Invalid("approval".into()))?;
    let (_, secret) = split_approval_code(&code)?;
    Ok(Some((code, secret)))
}

/// Forget the approval code once joined.
pub fn drop_approval_code(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(APPROVAL_FILE));
}
