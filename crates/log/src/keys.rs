//! The secrets of each epoch, the sealing done with them, and the builders of entries.
//!
//! Each epoch has one 32-byte secret. From it come the **content key** (AES-256-GCM, for the
//! devices' changes and for blobs) and the **box key** (the hybrid key senders seal deliveries
//! to; its public half is in the control line). A device keeps every epoch's secret in its
//! [`KeyRing`], so a delivery sealed in any past epoch still opens.
//!
//! Every sealing binds the log, the epoch and the author, so a sealed body cannot be moved to
//! another log, epoch or author and still open.

use crate::entry::*;
use crate::ids::{ChainRef, H32};
use haystash_core::crypto::{self, BoxKey, Secret, SigningKey};
use haystash_core::encoding::Transcript;
use haystash_core::{Claim, Error, Result};
use std::collections::BTreeMap;

/// A signing key and a box key: a device, or the root.
#[derive(Clone)]
pub struct Identity {
    pub signing: SigningKey,
    pub boxk: BoxKey,
}

impl Identity {
    pub fn generate() -> Self {
        Identity {
            signing: SigningKey::generate(),
            boxk: BoxKey::generate(),
        }
    }
    pub fn from_seeds(sign: &[u8; 32], boxk: &[u8; 32]) -> Self {
        Identity {
            signing: SigningKey::from_seed(sign),
            boxk: BoxKey::from_seed(boxk),
        }
    }
    /// The two seeds, for the app to keep wherever it keeps keys.
    pub fn seeds(&self) -> ([u8; 32], [u8; 32]) {
        (self.signing.seed(), self.boxk.seed())
    }
    pub fn id(&self) -> String {
        crypto::key_id(self.signing.public())
    }
}

/// Every epoch's secret that a device (or the root) holds.
#[derive(Clone, Default)]
pub struct KeyRing {
    secrets: BTreeMap<u32, Secret>,
}

fn content_key(s: &Secret) -> [u8; 32] {
    s.derive("log/content")
}
fn box_key(s: &Secret) -> BoxKey {
    BoxKey::from_seed(&s.derive("log/box"))
}
fn secret_context(log: &H32, epoch: u32, to: &str) -> String {
    format!("haystash-log/secret/{log}/{epoch}/{to}")
}
fn delivery_context(log: &H32, epoch: u32, sender: &str) -> String {
    format!("haystash-log/delivery/{log}/{epoch}/{sender}")
}
fn aad(domain: &str, log: &H32, epoch: u32, author: &str) -> Vec<u8> {
    let mut t = Transcript::new(domain);
    t.field(&log.0).field(&epoch.to_be_bytes()).str(author);
    t.into_bytes()
}

impl KeyRing {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn has(&self, epoch: u32) -> bool {
        self.secrets.contains_key(&epoch)
    }
    pub fn insert(&mut self, epoch: u32, secret: Secret) {
        self.secrets.insert(epoch, secret);
    }
    fn get(&self, epoch: u32) -> Result<&Secret> {
        self.secrets
            .get(&epoch)
            .ok_or(Error::Crypto("no secret for this epoch"))
    }
    /// For the device's own storage: `(epoch, secret)` pairs.
    pub fn export(&self) -> Vec<(u32, String)> {
        self.secrets
            .iter()
            .map(|(e, s)| (*e, s.export_factor()))
            .collect()
    }
    pub fn import(pairs: &[(u32, String)]) -> Result<Self> {
        let mut ring = KeyRing::new();
        for (e, s) in pairs {
            ring.insert(*e, Secret::from_b64(s)?);
        }
        Ok(ring)
    }

    /// Take the secret a new epoch sealed to `me`. A secret that does not give the box key the
    /// entry published is refused, so nobody can hand a device a secret other than the one the
    /// log names.
    pub fn absorb_epoch(&mut self, log: &H32, me: &Identity, e: &EpochStart) -> Result<()> {
        let my_id = me.id();
        let sealed = e
            .secrets
            .iter()
            .find(|s| s.to == my_id)
            .ok_or(Error::Crypto(
                "the new epoch's secret is not sealed to this key",
            ))?;
        self.take(log, me, e.epoch, &sealed.sealed, &e.box_pub)
    }

    /// Take the secrets an `AddDevice` op sealed to `me`, checking each against `epoch_pubs`.
    pub fn absorb_added(
        &mut self,
        log: &H32,
        me: &Identity,
        secrets: &[SealedEpoch],
        epoch_pubs: &[&[u8]],
    ) -> Result<()> {
        for s in secrets {
            let published = epoch_pubs
                .get(s.epoch as usize)
                .ok_or(Error::Crypto("a secret for an epoch the log never had"))?;
            self.take(log, me, s.epoch, &s.sealed, published)?;
        }
        Ok(())
    }

    fn take(
        &mut self,
        log: &H32,
        me: &Identity,
        epoch: u32,
        sealed: &[u8],
        published: &[u8],
    ) -> Result<()> {
        let secret = crypto::open_secret(&me.boxk, sealed, &secret_context(log, epoch, &me.id()))?;
        if box_key(&secret).public() != published {
            return Err(Error::Crypto(
                "the sealed secret does not give the epoch's published key",
            ));
        }
        self.insert(epoch, secret);
        Ok(())
    }

    /// Seal every secret held to a device being added.
    pub fn seal_all_to(&self, log: &H32, to: &str, to_box: &[u8]) -> Result<Vec<SealedEpoch>> {
        self.secrets
            .iter()
            .map(|(e, s)| {
                Ok(SealedEpoch {
                    epoch: *e,
                    sealed: crypto::seal_secret(to_box, s, &secret_context(log, *e, to))?,
                })
            })
            .collect()
    }

    /// Open a device's change.
    pub fn open_data(&self, author: &str, b: &DataBody) -> Result<Vec<u8>> {
        let iv: [u8; 12] = b.iv[..]
            .try_into()
            .map_err(|_| Error::Crypto("bad iv length"))?;
        let padded = crypto::open(
            &content_key(self.get(b.epoch)?),
            &iv,
            &b.ct,
            &aad("haystash-log-data:v1", &b.log, b.epoch, author),
        )?;
        Ok(crypto::unpad(&padded)?.to_vec())
    }

    /// Open a sender's delivery, sealed in whatever epoch.
    pub fn open_delivery(&self, sender: &str, b: &DeliveryBody) -> Result<Vec<u8>> {
        let padded = crypto::box_open(
            &box_key(self.get(b.epoch)?),
            &b.sealed,
            &delivery_context(&b.log, b.epoch, sender),
        )?;
        Ok(crypto::unpad(&padded)?.to_vec())
    }

    /// Seal a blob (a snapshot, a file) under `epoch`: `iv ‖ ciphertext`. Its id is the hash
    /// of the sealed bytes.
    pub fn seal_blob(&self, log: &H32, epoch: u32, plaintext: &[u8]) -> Result<(H32, Vec<u8>)> {
        let (iv, ct) = crypto::seal(
            &content_key(self.get(epoch)?),
            &crypto::pad(plaintext),
            &aad("haystash-log-blob:v1", log, epoch, ""),
        );
        let mut out = iv.to_vec();
        out.extend_from_slice(&ct);
        Ok((H32(crypto::sha256(&out)), out))
    }

    pub fn open_blob(&self, log: &H32, epoch: u32, id: &H32, sealed: &[u8]) -> Result<Vec<u8>> {
        if H32(crypto::sha256(sealed)) != *id || sealed.len() < 12 {
            return Err(Error::Crypto("the blob is not the one named"));
        }
        let iv: [u8; 12] = sealed[..12].try_into().unwrap();
        let padded = crypto::open(
            &content_key(self.get(epoch)?),
            &iv,
            &sealed[12..],
            &aad("haystash-log-blob:v1", log, epoch, ""),
        )?;
        Ok(crypto::unpad(&padded)?.to_vec())
    }
}

/// A fresh epoch: its secret, sealed to each `(key id, box public key)`.
pub fn start_epoch(
    log: &H32,
    epoch: u32,
    recipients: &[(String, Vec<u8>)],
) -> Result<(EpochStart, Secret)> {
    let secret = Secret::random();
    let secrets = recipients
        .iter()
        .map(|(id, boxk)| {
            Ok(SealedTo {
                to: id.clone(),
                sealed: crypto::seal_secret(boxk, &secret, &secret_context(log, epoch, id))?,
            })
        })
        .collect::<Result<_>>()?;
    Ok((
        EpochStart {
            epoch,
            box_pub: box_key(&secret).public().to_vec(),
            secrets,
        },
        secret,
    ))
}

/// A new log: the genesis entry (signed by the root), the log's id and a key ring holding
/// epoch 0 for the first device.
///
/// The epoch-0 secret has to be sealed under the log id, which is the hash of genesis, which
/// contains the sealed secret. So genesis seals it under the nonce instead, and
/// [`open_genesis`] is its counterpart.
pub fn new_log(root: &Identity, device: &Identity) -> Result<(Claim, H32, KeyRing)> {
    let nonce = H32(crypto::random());
    let recipients = [
        (root.id(), root.boxk.public().to_vec()),
        (device.id(), device.boxk.public().to_vec()),
    ];
    let (epoch, secret) = start_epoch(&nonce, 0, &recipients)?;
    let body = GenesisBody {
        root_sign: root.signing.public().to_vec(),
        root_box: root.boxk.public().to_vec(),
        device_sign: device.signing.public().to_vec(),
        device_box: device.boxk.public().to_vec(),
        epoch,
        nonce,
    };
    let claim = Claim::sign(&root.signing, KIND_GENESIS, &body);
    let log = entry_id(&claim)?;
    let mut ring = KeyRing::new();
    ring.insert(0, secret);
    Ok((claim, log, ring))
}

/// Take epoch 0 from a genesis body (the root, or the first device).
pub fn open_genesis(ring: &mut KeyRing, me: &Identity, g: &GenesisBody) -> Result<()> {
    ring.absorb_epoch(&g.nonce, me, &g.epoch)
}

pub fn control(
    key: &SigningKey,
    log: &H32,
    prev: &H32,
    seen: Option<ChainRef>,
    ops: Vec<Op>,
) -> Claim {
    let body = ControlBody {
        log: *log,
        prev: *prev,
        seen,
        ops,
    };
    Claim::sign(key, KIND_CONTROL, &body)
}

/// A device's change, sealed under `epoch` and padded to a size bucket.
pub fn data(
    key: &SigningKey,
    ring: &KeyRing,
    log: &H32,
    epoch: u32,
    seen: ChainRef,
    n: u64,
    plaintext: &[u8],
) -> Result<Claim> {
    let author = crypto::key_id(key.public());
    let (iv, ct) = crypto::seal(
        &content_key(ring.get(epoch)?),
        &crypto::pad(plaintext),
        &aad("haystash-log-data:v1", log, epoch, &author),
    );
    let body = DataBody {
        log: *log,
        epoch,
        seen,
        n,
        iv: iv.to_vec(),
        ct,
    };
    Ok(Claim::sign(key, KIND_DATA, &body))
}

/// A sender's delivery, sealed to the epoch's public box key. The sender cannot open it.
pub fn delivery(
    key: &SigningKey,
    log: &H32,
    epoch: u32,
    box_pub: &[u8],
    plaintext: &[u8],
) -> Result<Claim> {
    let sender = crypto::key_id(key.public());
    let sealed = crypto::box_seal(
        box_pub,
        &crypto::pad(plaintext),
        &delivery_context(log, epoch, &sender),
    )?;
    let body = DeliveryBody {
        log: *log,
        epoch,
        sealed,
    };
    Ok(Claim::sign(key, KIND_DELIVERY, &body))
}

pub fn snapshot(
    key: &SigningKey,
    log: &H32,
    epoch: u32,
    seen: ChainRef,
    control_at: H32,
    blob: H32,
) -> Claim {
    let body = SnapshotBody {
        log: *log,
        epoch,
        seen,
        control_at,
        blob,
    };
    Claim::sign(key, KIND_SNAPSHOT, &body)
}
