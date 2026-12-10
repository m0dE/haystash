//! The relay's side: every check a relay makes, with no secret (design 01 §3.2–§3.6, §4.1).
//!
//! A relay holds genesis and the member entries, resolves them into a [`MemberView`] with
//! [`crate::chain::resolve`] (the same function devices use), and then:
//! - admits a member entry only if it extends the newest entry it holds and counts there
//!   ([`check_member_entry`], [`check_member_entries`]; the member list is one line, D5);
//! - admits a change only if it is signed by a device allowed to write at that place, links to
//!   the device's newest stored change with a rising clock, and is not 5 minutes ahead
//!   ([`check_change`]): exactly the checks a member makes before opening it;
//! - admits a delivery only from a listed sender, of an allowed kind, within its quota and the
//!   5-minute rule ([`check_delivery`]);
//! - authenticates connections by a signed challenge ([`check_auth`]).

use crate::chain::{
    extend_line, resolve, Action, EntryBody, Genesis, LineUpdate, MemberView, KIND_MEMBER,
};
use crate::change::{check_clock, check_link, verify_change, ChainTip, VerifiedChange};
use crate::error::{Error, Result};
use crate::hlc::{check_not_ahead, MAX_AHEAD_MS};
use crate::ids::{DeviceId, Hash32, SenderId, SpaceId};
use crate::inbox::{check_quota, delivery_size, verify_delivery, QuotaUsage, VerifiedDelivery};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const KIND_AUTH: &str = "space-auth";

/// How old a member entry may be when a device pushes it to a relay (5 minutes).
///
/// A cheap sanity check only. What stops a revoked device from back-dating a counter-move is the
/// line rule ([`crate::chain::extend_line`]): a relay takes a member entry only on top of the
/// newest one it holds, so an entry written on an older parent is refused however it is dated.
pub const MEMBER_ENTRY_MAX_AGE_MS: u64 = MAX_AHEAD_MS;

/// The reason in [`Error::NotAuthorised`] when a pushed member entry does not extend the
/// relay's line (its `prev` is not the relay's newest entry). The device should fetch the member
/// list, create its entry again on the new head, and push again.
pub const NOT_THE_HEAD: &str = "not the head: fetch the member list and create the entry again";

/// The reason in [`Error::NotAuthorised`] when a pushed `revoke` is not followed, in the same
/// push, by its `rekey`.
pub const REVOKE_WITHOUT_REKEY: &str = "a revoke must be pushed together with its rekey";

/// Is a member entry's stamp within 5 minutes of `now`, either way? (Ingress from a device.)
pub fn check_member_entry_fresh(new: &Claim, now: u64) -> Result<()> {
    if new.kind != KIND_MEMBER {
        return Err(Error::Invalid("not a member entry".into()));
    }
    let body: EntryBody = serde_json::from_slice(&unb64(&new.body)?)?;
    check_not_ahead(body.at_hlc.ms(), now)?;
    if body.at_hlc.ms().saturating_add(MEMBER_ENTRY_MAX_AGE_MS) < now {
        return Err(Error::NotAuthorised(
            "member entry is stale: create it again online",
        ));
    }
    Ok(())
}

/// Admit a member entry pushed by a device: within 5 minutes of `now` either way
/// ([`check_member_entry_fresh`]), its `prev` is the newest entry the relay holds (else
/// `Error::NotAuthorised(NOT_THE_HEAD)`), and it counts there. Returns the new view; store the
/// entry. An entry already held is answered as before (Ok if it counts).
pub fn check_member_entry(
    genesis: &Genesis,
    held: &[Claim],
    new: &Claim,
    now: u64,
) -> Result<MemberView> {
    check_member_entry_fresh(new, now)?;
    let id = Hash32(new.signed_hash()?);
    if held
        .iter()
        .any(|c| c.signed_hash().is_ok_and(|h| Hash32(h) == id))
    {
        let view = resolve(genesis, held)?;
        return if view.accepted.contains(&id) {
            Ok(view)
        } else {
            Err(Error::NotAuthorised("member entry does not count"))
        };
    }
    Ok(check_member_entries(genesis, held, std::slice::from_ref(new), now)?.view)
}

/// Admit several member entries pushed together (a revoke and its rekey): each must be fresh,
/// and together they must extend the relay's line, each on the one before. All or nothing:
/// `Error::NotAuthorised(NOT_THE_HEAD)` if any does not extend the line, "does not count" if
/// one names the head but is not valid there. On success, store `added`, in order.
pub fn check_member_entries(
    genesis: &Genesis,
    held: &[Claim],
    new: &[Claim],
    now: u64,
) -> Result<LineUpdate> {
    for c in new {
        check_member_entry_fresh(c, now)?;
    }
    let upd = extend_line(genesis, held, new)?;
    if !upd.forks.is_empty() {
        return Err(Error::NotAuthorised(NOT_THE_HEAD));
    }
    if !upd.refused.is_empty() {
        return Err(Error::NotAuthorised("member entry does not count"));
    }
    // `[revoke, rekey]` is one step (§3.2): a relay never takes a revoke without the rekey right
    // after it, so it cannot leave the line on a revoke with the revoked device's epoch key.
    let action = |id: &Hash32| {
        upd.view
            .entries
            .iter()
            .find(|e| e.id == *id)
            .map(|e| &e.body.action)
    };
    for (i, (id, _)) in upd.added.iter().enumerate() {
        if matches!(action(id), Some(Action::Revoke { .. }))
            && !upd
                .added
                .get(i + 1)
                .is_some_and(|(next, _)| matches!(action(next), Some(Action::Rekey { .. })))
        {
            return Err(Error::NotAuthorised(REVOKE_WITHOUT_REKEY));
        }
    }
    Ok(upd)
}

/// Admit a pushed change. `tip`: the newest change the relay holds from that device (`None` if
/// none). A second change at a place already filled (a fork) is refused here.
pub fn check_change(
    view: &MemberView,
    claim: &Claim,
    tip: Option<&ChainTip>,
    now: u64,
) -> Result<VerifiedChange> {
    let c = verify_change(view, claim, false)?;
    check_clock(&c, now)?;
    match tip {
        None if c.body.seq != 1 => Err(Error::Gap),
        Some(t) if c.body.seq > t.seq + 1 => Err(Error::Gap),
        Some(t) if c.body.seq <= t.seq => Err(Error::Chain("place already filled")),
        _ => {
            check_link(tip, &c)?;
            Ok(c)
        }
    }
}

/// Admit a posted delivery: the public checks (sender listed now, kind, signature, size,
/// 5-minute rule) and the sender's quota. Returns the usage to store if admitted.
pub fn check_delivery(
    view: &MemberView,
    claim: &Claim,
    usage: QuotaUsage,
    now: u64,
) -> Result<(VerifiedDelivery, QuotaUsage)> {
    let d = verify_delivery(view, claim, now, true)?;
    let quota = &view.senders[&d.sender].quota;
    let usage = check_quota(quota, usage, delivery_size(claim), now)?;
    Ok((d, usage))
}

/// Check a claim signed by a member device (acks, snapshot and space heads, gc): kind, signer
/// is a device of the space (active now if `active_now`), full hybrid signature, and a `space`
/// field naming this space. Returns the signer and the body.
pub fn check_member_claim<T: DeserializeOwned>(
    view: &MemberView,
    claim: &Claim,
    kind: &str,
    active_now: bool,
) -> Result<(DeviceId, T)> {
    let id = DeviceId(claim.signer.clone());
    let d = view
        .device(&id)
        .ok_or(Error::NotAuthorised("not a member"))?;
    if active_now && !d.is_active() {
        return Err(Error::NotAuthorised("not an active member"));
    }
    let v: serde_json::Value = claim.open(kind, &d.key)?;
    if v.get("space").and_then(|s| s.as_str()) != Some(view.space.as_str()) {
        return Err(Error::WrongSpace);
    }
    Ok((id, serde_json::from_value(v)?))
}

/// A signed answer to a connection challenge.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuthBody {
    pub space: SpaceId,
    /// The challenge bytes, base64url.
    pub challenge: String,
    pub at_ms: u64,
}

/// Who proved themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    Device(DeviceId),
    Sender(SenderId),
}

/// Check a challenge answer from an active member device or a listed sender, within 5 minutes.
pub fn check_auth(
    view: &MemberView,
    claim: &Claim,
    challenge: &[u8],
    now: u64,
) -> Result<Principal> {
    let (who, key) = if let Some(d) = view.device(&DeviceId(claim.signer.clone())) {
        if !d.is_active() {
            return Err(Error::NotAuthorised("not an active member"));
        }
        (Principal::Device(d.id.clone()), &d.key)
    } else if let Some(s) = view.senders.get(&SenderId(claim.signer.clone())) {
        if s.removed_at.is_some() {
            return Err(Error::NotAuthorised("sender removed"));
        }
        (Principal::Sender(s.id.clone()), &s.key)
    } else {
        return Err(Error::NotAuthorised("unknown key"));
    };
    let b: AuthBody = claim.open(KIND_AUTH, key)?;
    if b.space != view.space || b.challenge != b64(challenge) {
        return Err(Error::NotAuthorised("answer is for another challenge"));
    }
    if b.at_ms > now + MAX_AHEAD_MS || b.at_ms + MAX_AHEAD_MS < now {
        return Err(Error::NotAuthorised("stale answer"));
    }
    Ok(who)
}
