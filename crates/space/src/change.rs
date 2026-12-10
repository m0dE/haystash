//! Changes (design 01 §3.4): the envelope, its public checks and the per-device chain.
//!
//! The envelope (space, device, seq, prev, hlc, epoch, member head, ciphertext) is visible to
//! relays and LAN peers; the payload is sealed under `content_e.derive("change")` with the
//! envelope's identity fields as associated data. The change id is
//! [`haystash_core::Claim::signed_hash`]: it covers everything signed and is the same after the
//! post-quantum half is stripped for archiving, so `prev` links survive archiving.

use crate::chain::MemberView;
use crate::error::{Error, Result};
use crate::hlc::{check_not_ahead, Hlc};
use crate::ids::{b64bytes, ChangeId, DeviceId, EntryId, Hash32, SpaceId};
use crate::inbox::DeliveryRef;
use haystash_core::crypto::hkdf32;
use haystash_core::encoding::Transcript;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const KIND_CHANGE: &str = "change";
pub const CHANGE_V: u8 = 1;
/// Largest ciphertext a change may carry (1 MiB). Bigger data belongs in several changes.
pub const MAX_CHANGE_CT: usize = 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ChangeBody {
    pub v: u8,
    pub space: SpaceId,
    pub device: DeviceId,
    /// 1 for a device's first change, +1 for each next one.
    pub seq: u64,
    /// The id of this device's previous change (`None` only at seq 1).
    pub prev: Option<ChangeId>,
    pub hlc: Hlc,
    pub epoch: u32,
    /// The newest member entry the device had seen (informational; not enforced).
    pub member_head: EntryId,
    #[serde(with = "b64bytes")]
    pub iv: Vec<u8>,
    #[serde(with = "b64bytes")]
    pub ct: Vec<u8>,
}

/// What a change carries, sealed. `ops` are app-defined; the default store reads
/// [`crate::records::RecordOp`]s and keeps anything else untouched.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Payload {
    pub schema: u32,
    pub min_reader: u32,
    pub ops: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_delivery: Option<DeliveryRef>,
}

impl Payload {
    pub fn new(ops: Vec<Value>) -> Self {
        Payload {
            schema: 1,
            min_reader: 1,
            ops,
            from_delivery: None,
        }
    }
}

/// The AEAD key of changes in an epoch.
pub fn change_key(content: &[u8; 32]) -> [u8; 32] {
    hkdf32(content, "change")
}

/// Associated data: `space ‖ device ‖ seq ‖ hlc ‖ epoch`.
pub fn change_aad(space: &SpaceId, device: &DeviceId, seq: u64, hlc: Hlc, epoch: u32) -> Vec<u8> {
    let mut t = Transcript::new("haystash-change-aad:v1");
    t.str(space.as_str())
        .str(device.as_str())
        .field(&seq.to_be_bytes())
        .field(&hlc.0.to_be_bytes())
        .field(&epoch.to_be_bytes());
    t.into_bytes()
}

/// The position of a device's newest change: what the next one must link to.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub seq: u64,
    pub id: ChangeId,
    pub hlc: Hlc,
}

/// A change whose signature and membership checked out. Its payload is still sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedChange {
    pub id: ChangeId,
    pub body: ChangeBody,
    pub claim: Claim,
}

impl VerifiedChange {
    pub fn tip(&self) -> ChainTip {
        ChainTip {
            seq: self.body.seq,
            id: self.id,
            hlc: self.body.hlc,
        }
    }
}

/// The id of a change claim.
pub fn change_id(claim: &Claim) -> Result<ChangeId> {
    Ok(Hash32(claim.signed_hash()?))
}

/// The public checks on one change, without its neighbours: kind, signer is the named device,
/// full hybrid signature (or, if `archived`, the classical half of a stripped claim), space,
/// format, size, and that the device may write at this place (added before it, not retired
/// before it, not past a revoke's `last_ok`). Chain links: [`check_link`]. Clock: [`check_clock`].
pub fn verify_change(view: &MemberView, claim: &Claim, archived: bool) -> Result<VerifiedChange> {
    if claim.kind != KIND_CHANGE {
        return Err(Error::Invalid("not a change".into()));
    }
    let device = DeviceId(claim.signer.clone());
    let rec = view
        .device(&device)
        .ok_or(Error::NotAuthorised("not a member"))?;
    let body: ChangeBody = if archived {
        claim.open_classical(KIND_CHANGE, &rec.key)?
    } else {
        claim.open(KIND_CHANGE, &rec.key)?
    };
    if body.space != view.space {
        return Err(Error::WrongSpace);
    }
    if body.device != device
        || body.v != CHANGE_V
        || body.seq == 0
        || (body.seq == 1) != body.prev.is_none()
        || body.iv.len() != 12
        || body.ct.len() > MAX_CHANGE_CT
    {
        return Err(Error::Invalid("malformed change".into()));
    }
    let id = change_id(claim)?;
    view.change_allowed(&device, body.seq, &id, body.hlc, body.epoch)?;
    Ok(VerifiedChange {
        id,
        body,
        claim: claim.clone(),
    })
}

/// The 5-minute rule for a change (G7).
pub fn check_clock(change: &VerifiedChange, now: u64) -> Result<()> {
    check_not_ahead(change.body.hlc.ms(), now)
}

/// The chain rule: `prev` is the device's previous change, `seq` is one more, and the clock
/// rises strictly (no backdating along its own chain). `prev_tip` is the stored change that
/// `change.prev` names, if the receiver has it.
pub fn check_link(prev_tip: Option<&ChainTip>, change: &VerifiedChange) -> Result<()> {
    let b = &change.body;
    match (b.prev, prev_tip) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(Error::Gap),
        (Some(p), Some(t)) => {
            if t.id != p || t.seq + 1 != b.seq {
                Err(Error::Chain("prev or seq does not link"))
            } else if b.hlc <= t.hlc {
                Err(Error::Chain("clock did not rise along the device's chain"))
            } else {
                Ok(())
            }
        }
    }
}
