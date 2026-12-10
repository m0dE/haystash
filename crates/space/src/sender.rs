//! The sender's side (D1, design 01 §3.6): a service that holds only its own signing key and
//! the space's public box key. It can deliver into the inbox and read nothing.

use crate::chain::MemberView;
use crate::error::Result;
use crate::ids::{DeliveryId, SenderId, SpaceId};
use crate::inbox::{delivery_context, DeliveryBody, DELIVERY_V, KIND_DELIVERY};
use crate::relay_view::{AuthBody, KIND_AUTH};
use haystash_core::crypto::{self, SigningKey};
use haystash_core::encoding::b64;
use haystash_core::Claim;

pub struct Sender {
    key: SigningKey,
    id: SenderId,
}

impl Sender {
    pub fn generate() -> Self {
        Self::from_key(SigningKey::generate())
    }
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_key(SigningKey::from_seed(seed))
    }
    fn from_key(key: SigningKey) -> Self {
        Sender {
            id: SenderId::of_key(key.public()),
            key,
        }
    }
    pub fn id(&self) -> &SenderId {
        &self.id
    }
    /// The signing public key members list in `sender_add`.
    pub fn public(&self) -> &[u8] {
        self.key.public()
    }

    /// Seal `payload` to the space's box key of `epoch` (fetched from a relay: the member
    /// view's `space_box`) and sign the delivery.
    #[allow(clippy::too_many_arguments)]
    pub fn deliver(
        &self,
        space: &SpaceId,
        space_box: &[u8],
        epoch: u32,
        id: DeliveryId,
        kind: &str,
        payload: &[u8],
        now: u64,
    ) -> Result<Claim> {
        let sealed = crypto::box_seal(
            space_box,
            &crypto::pad(payload),
            &delivery_context(space, &self.id, &id),
        )?;
        Ok(Claim::sign(
            &self.key,
            KIND_DELIVERY,
            &DeliveryBody {
                v: DELIVERY_V,
                space: space.clone(),
                id,
                kind: kind.into(),
                sent_ms: now,
                epoch,
                sealed,
            },
        ))
    }

    /// Seal to the box key the member line itself publishes: `view` is the sender's own
    /// [`crate::resolve`] of genesis and the member entries (for example
    /// `RelayClient::view(space)`, which checks the genesis against the space id and every
    /// signature). Prefer this to [`Sender::deliver`] with a key a relay handed over unchecked:
    /// a relay that answers with its own box key would read the delivery.
    pub fn deliver_in(
        &self,
        view: &MemberView,
        id: DeliveryId,
        kind: &str,
        payload: &[u8],
        now: u64,
    ) -> Result<Claim> {
        self.deliver(
            &view.space,
            view.current_box(),
            view.epoch,
            id,
            kind,
            payload,
            now,
        )
    }

    /// Answer a relay's connection challenge.
    pub fn auth(&self, space: &SpaceId, challenge: &[u8], now: u64) -> Claim {
        Claim::sign(
            &self.key,
            KIND_AUTH,
            &AuthBody {
                space: space.clone(),
                challenge: b64(challenge),
                at_ms: now,
            },
        )
    }
}
