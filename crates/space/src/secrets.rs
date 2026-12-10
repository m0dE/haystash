//! Space secrets and epochs (design 01 §3.1, D5). Device side only: a relay never holds one.
//!
//! `S_e` is the 32-byte secret of epoch `e`. From it: `content_e = S_e.derive("space/content")`
//! (changes and segments), `box_e = BoxKey::from_seed(S_e.derive("space/box"))` (the inbox), and
//! from `S_0` only, `root = SigningKey::from_seed(S_0.derive("space/root"))`, used once to sign
//! genesis.
//!
//! A [`Keyring`] may hold more than one candidate secret for an epoch: when two members rekey
//! at the same time, only one rekey counts, but a device keeps whatever was sealed to it so it
//! can still open changes an honest device sealed under the losing key. It seals only under the
//! candidate whose box key the member chain published.

use crate::error::{Error, Result};
use crate::ids::SpaceId;
use haystash_core::crypto::{self, BoxKey, Secret, SigningKey};
use std::collections::BTreeMap;

pub fn content_key(s: &Secret) -> [u8; 32] {
    s.derive("space/content")
}

pub fn box_key(s: &Secret) -> BoxKey {
    BoxKey::from_seed(&s.derive("space/box"))
}

/// The root signing key, from `S_0`. Signs genesis and nothing else.
pub fn root_key(s0: &Secret) -> SigningKey {
    SigningKey::from_seed(&s0.derive("space/root"))
}

/// One candidate secret of an epoch with the keys derived from it.
#[derive(Clone)]
pub struct EpochKeys {
    pub epoch: u32,
    secret: Secret,
    pub content: [u8; 32],
    pub box_key: BoxKey,
}

impl EpochKeys {
    pub fn new(epoch: u32, secret: Secret) -> Self {
        EpochKeys {
            epoch,
            content: content_key(&secret),
            box_key: box_key(&secret),
            secret,
        }
    }
    pub fn secret(&self) -> &Secret {
        &self.secret
    }
    pub fn box_public(&self) -> &[u8] {
        self.box_key.public()
    }
}

/// Context under which space secrets are sealed to a device or to the recovery key.
pub(crate) fn seal_context(space: &SpaceId, epoch: u32) -> String {
    format!("haystash-space-secret:v1/{space}/{epoch}")
}

/// Context for the secrets in an `add` made with the new device's approval code
/// ([`crate::member::Device::add_device_approved`]): the secret half of the code (which only the
/// new device and the person who typed it know) is bound in, so only an `add` made by someone who
/// saw the code opens on the new device. A relay, or a revoked device, cannot make one.
pub(crate) fn approved_seal_context(
    space: &SpaceId,
    epoch: u32,
    device: &crate::ids::DeviceId,
    secret: &haystash_core::custody::ApprovalSecret,
) -> String {
    let bound = crate::ids::Hash32::of(
        haystash_core::custody::approval_context(space.as_str(), device.as_str(), secret)
            .as_bytes(),
    );
    format!("haystash-space-secret:v1/{space}/{epoch}/approved/{bound}")
}

/// Every space secret a device holds, by epoch.
#[derive(Clone, Default)]
pub struct Keyring {
    epochs: BTreeMap<u32, Vec<EpochKeys>>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }
    /// A new space: a random `S_0`.
    pub fn generate() -> Self {
        let mut k = Keyring::new();
        k.insert(0, Secret::random());
        k
    }
    /// Add a candidate for `epoch` (ignored if already held).
    pub fn insert(&mut self, epoch: u32, secret: Secret) {
        let list = self.epochs.entry(epoch).or_default();
        if !list.iter().any(|k| k.secret == secret) {
            list.push(EpochKeys::new(epoch, secret));
        }
    }
    pub fn has_epoch(&self, epoch: u32) -> bool {
        self.epochs.contains_key(&epoch)
    }
    pub fn epochs(&self) -> impl Iterator<Item = u32> + '_ {
        self.epochs.keys().copied()
    }
    /// All candidates for `epoch` (for opening).
    pub fn candidates(&self, epoch: u32) -> &[EpochKeys] {
        self.epochs.get(&epoch).map(Vec::as_slice).unwrap_or(&[])
    }
    /// The candidate whose box public key is `published` (the one the member chain names).
    pub fn published(&self, epoch: u32, published: &[u8]) -> Option<&EpochKeys> {
        self.candidates(epoch)
            .iter()
            .find(|k| k.box_public() == published)
    }
    /// The root signing key, if `S_0` is held (the first candidate of epoch 0).
    pub fn root(&self) -> Option<SigningKey> {
        self.candidates(0).first().map(|k| root_key(&k.secret))
    }

    /// Seal every held secret to `recipient` (a new device's or the recovery key's box key).
    pub fn seal_all(&self, space: &SpaceId, recipient: &[u8]) -> Result<Vec<SealedSecret>> {
        let mut out = vec![];
        for (e, list) in &self.epochs {
            for k in list {
                out.push(SealedSecret {
                    epoch: *e,
                    sealed: crypto::seal_secret(recipient, &k.secret, &seal_context(space, *e))?,
                });
            }
        }
        Ok(out)
    }
    /// [`Keyring::seal_all`] under a context chosen per epoch.
    pub(crate) fn seal_all_with(
        &self,
        recipient: &[u8],
        context: impl Fn(u32) -> String,
    ) -> Result<Vec<SealedSecret>> {
        let mut out = vec![];
        for (e, list) in &self.epochs {
            for k in list {
                out.push(SealedSecret {
                    epoch: *e,
                    sealed: crypto::seal_secret(recipient, &k.secret, &context(*e))?,
                });
            }
        }
        Ok(out)
    }
    /// [`Keyring::open_all`] under a context chosen per epoch.
    pub(crate) fn open_all_with(
        &mut self,
        me: &BoxKey,
        sealed: &[SealedSecret],
        context: impl Fn(u32) -> String,
    ) -> Result<()> {
        let mut any = false;
        for s in sealed {
            if let Ok(secret) = crypto::open_secret(me, &s.sealed, &context(s.epoch)) {
                self.insert(s.epoch, secret);
                any = true;
            }
        }
        if any {
            Ok(())
        } else {
            Err(Error::NoKey)
        }
    }
    /// Open secrets sealed to `me` (by [`Keyring::seal_all`] or a rekey). Fails if none opens.
    pub fn open_all(
        &mut self,
        space: &SpaceId,
        me: &BoxKey,
        sealed: &[SealedSecret],
    ) -> Result<()> {
        let mut any = false;
        for s in sealed {
            if let Ok(secret) = crypto::open_secret(me, &s.sealed, &seal_context(space, s.epoch)) {
                self.insert(s.epoch, secret);
                any = true;
            }
        }
        if any {
            Ok(())
        } else {
            Err(Error::NoKey)
        }
    }
}

/// One space secret sealed to one box key.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedSecret {
    pub epoch: u32,
    #[serde(with = "crate::ids::b64bytes")]
    pub sealed: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sealed_secrets_open_only_for_their_recipient_and_space() {
        let k = Keyring::generate();
        let me = BoxKey::generate();
        let (a, b) = (SpaceId("space-a".into()), SpaceId("space-b".into()));
        let sealed = k.seal_all(&a, me.public()).unwrap();
        let mut got = Keyring::new();
        got.open_all(&a, &me, &sealed).unwrap();
        assert_eq!(
            got.root().unwrap().public(),
            k.root().unwrap().public(),
            "same S_0"
        );
        assert!(Keyring::new().open_all(&b, &me, &sealed).is_err());
        assert!(Keyring::new()
            .open_all(&a, &BoxKey::generate(), &sealed)
            .is_err());
    }
}
