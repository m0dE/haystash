//! Key storage on disk (D5): the device's keys exist on disk only wrapped under two factors.
//!
//! Files in the data directory:
//!
//! | File | What | Readable alone? |
//! |---|---|---|
//! | `device.json` | space id, device id, the unlock key's public half, member or pending | public |
//! | `device-factor.key` | the **device factor** (32 random bytes) | opens nothing alone |
//! | `keys.wrapped` | the device's root (from which its signing and box keys come), wrapped by `custody::Wrap::Device` under the device factor **and** the gate factor | no |
//! | `keyring.sealed` | every space secret held, each sealed to the device's own box key | no |
//!
//! In a real app the device factor belongs in the OS keystore (Keychain, DPAPI, Secret
//! Service), not in a file; the file is the prototype's stand-in. The **gate factor** is kept by
//! the platform's [`crate::gate::GateService`] and fetched at unlock with a request signed by
//! an unlock key derived from the device factor. Refusing it is freeze.

use crate::error::{invalid, DeviceError, Result};
use crate::gate::{self, EnrollIn, GateClient};
use haystash_core::custody::{UserKeys, Wrap, KIND_UNLOCK};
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

/// Write a file readable only by this user (where the platform allows it).
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)?;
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
    std::fs::create_dir_all(dir)?;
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

/// Unlock: fetch the gate factor with a signed request, then unwrap the keys.
/// `Err(Frozen)` if the gate refuses.
pub async fn unlock(dir: &Path, gate: &GateClient, now: u64) -> Result<(Identity, UserKeys)> {
    let ident = identity(dir)?;
    let device_factor = Secret::from_b64(std::fs::read_to_string(dir.join(FACTOR_FILE))?.trim())?;
    let unlock = gate::unlock_key(&device_factor, "device");
    let proof = gate::proof(&unlock, KIND_UNLOCK, &ident.space, &ident.device, now);
    let gate_factor = gate.factor(&proof).await?;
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
