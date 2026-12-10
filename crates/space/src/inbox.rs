//! Inbox deliveries (design 01 §3.6): formats, the public checks, and quotas.
//!
//! A sender seals a payload to the space's published box key and signs the delivery. A relay
//! checks the signature, the sender list, the kind, the size, the quota and the 5-minute rule
//! without any secret ([`verify_delivery`], [`check_quota`]). A member opens it
//! ([`crate::member::Device::open_delivery`]) and writes ordinary changes that carry a
//! [`DeliveryRef`]; the first such change in the total order takes effect ([`crate::order`]).

use crate::chain::MemberView;
use crate::error::{Error, Result};
use crate::hlc::check_not_ahead;
use crate::ids::{b64bytes, DeliveryId, SenderId, SpaceId};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_DELIVERY: &str = "delivery";
pub const KIND_ACK: &str = "delivery-ack";
pub const DELIVERY_V: u8 = 1;
const DAY_MS: u64 = 86_400_000;

/// A sender's limits, signed by members in its `sender_add` entry (§3.3).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Quota {
    pub per_day: u32,
    pub bytes_per_day: u64,
    /// Largest single delivery, counted as [`delivery_size`].
    pub max_size: u32,
}

impl Default for Quota {
    /// The design's placeholders: 10,000 a day, 50 MB a day, 256 KB each.
    fn default() -> Self {
        Quota {
            per_day: 10_000,
            bytes_per_day: 50 * 1024 * 1024,
            max_size: 256 * 1024,
        }
    }
}

/// What a sender has used today. Relays keep one per (space, sender).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuotaUsage {
    /// Day number (`ms / 86,400,000`, UTC) this usage is for.
    pub day: u64,
    pub count: u32,
    pub bytes: u64,
}

/// Would one more delivery of `size` bytes at `now` fit? Returns the usage after it.
/// Pure, so relays and tests compute the same answer.
pub fn check_quota(quota: &Quota, usage: QuotaUsage, size: usize, now: u64) -> Result<QuotaUsage> {
    let day = now / DAY_MS;
    let mut u = if usage.day == day {
        usage
    } else {
        QuotaUsage {
            day,
            ..Default::default()
        }
    };
    if size > quota.max_size as usize {
        return Err(Error::Quota("delivery larger than max_size"));
    }
    if u.count >= quota.per_day {
        return Err(Error::Quota("deliveries per day"));
    }
    if u.bytes + size as u64 > quota.bytes_per_day {
        return Err(Error::Quota("bytes per day"));
    }
    u.count += 1;
    u.bytes += size as u64;
    Ok(u)
}

/// The size a delivery counts for: its JSON-encoded claim.
pub fn delivery_size(claim: &Claim) -> usize {
    serde_json::to_vec(claim)
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

/// Delivery body: claim kind [`KIND_DELIVERY`], signed by the sender.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeliveryBody {
    pub v: u8,
    pub space: SpaceId,
    pub id: DeliveryId,
    /// App-defined label; must be one of the sender's listed kinds.
    pub kind: String,
    pub sent_ms: u64,
    /// Epoch whose box key sealed it (a stale sender may use an older one).
    pub epoch: u32,
    /// `box_seal(box_e, pad(payload), delivery_context(space, sender, id))`.
    #[serde(with = "b64bytes")]
    pub sealed: Vec<u8>,
}

/// Names one delivery: the same id from two senders is two deliveries.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryRef {
    pub sender: SenderId,
    pub id: DeliveryId,
}

impl DeliveryRef {
    /// `sender/id` as one string (a map key in snapshots).
    pub fn key(&self) -> String {
        format!("{}/{}", self.sender, self.id.to_b64())
    }
}

pub fn delivery_context(space: &SpaceId, sender: &SenderId, id: &DeliveryId) -> String {
    format!("haystash-delivery:v1/{space}/{sender}/{}", id.to_b64())
}

/// A delivery whose signature and listing checked out. Its payload is still sealed.
#[derive(Clone, Debug)]
pub struct VerifiedDelivery {
    pub sender: SenderId,
    pub body: DeliveryBody,
    pub claim: Claim,
}

impl VerifiedDelivery {
    pub fn reference(&self) -> DeliveryRef {
        DeliveryRef {
            sender: self.sender.clone(),
            id: self.body.id,
        }
    }
}

/// The public checks on a delivery: listed sender (right now if `active_now`, else at
/// `sent_ms`), allowed kind, signature, space, size within `max_size`, the 5-minute rule, and an
/// epoch the space has. Quotas are separate ([`check_quota`]) because they need relay state.
pub fn verify_delivery(
    view: &MemberView,
    claim: &Claim,
    now: u64,
    active_now: bool,
) -> Result<VerifiedDelivery> {
    if claim.kind != KIND_DELIVERY {
        return Err(Error::Invalid("not a delivery".into()));
    }
    let sender = SenderId(claim.signer.clone());
    let rec = view
        .senders
        .get(&sender)
        .ok_or(Error::NotAuthorised("not a listed sender"))?;
    // One signature check before anything that costs more (§9.6).
    let body: DeliveryBody = claim.open(KIND_DELIVERY, &rec.key)?;
    if body.space != view.space {
        return Err(Error::WrongSpace);
    }
    if body.v != DELIVERY_V || !view.space_box.contains_key(&body.epoch) {
        return Err(Error::Invalid("delivery version or epoch".into()));
    }
    view.sender_allowed(&sender, &body.kind, body.sent_ms, active_now)?;
    if delivery_size(claim) > rec.quota.max_size as usize {
        return Err(Error::Quota("delivery larger than max_size"));
    }
    check_not_ahead(body.sent_ms, now)?;
    Ok(VerifiedDelivery {
        sender,
        body,
        claim: claim.clone(),
    })
}

/// A member's acknowledgement: these deliveries are now changes. Claim kind [`KIND_ACK`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AckBody {
    pub space: SpaceId,
    pub deliveries: Vec<DeliveryRef>,
    pub at_ms: u64,
}
