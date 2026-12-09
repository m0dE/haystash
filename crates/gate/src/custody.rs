//! The gate's security decisions, as pure functions. Everything else in the gate is storage
//! and HTTP around these. (The gate releases its factor only through here.)

use haystash_core::claim::Claim;
use haystash_core::crypto::VerifyKey;
use haystash_core::custody::{
    Approval, DeviceProof, DirectoryEntry, RecoveryProof, UnlockProof, WrapProof, KIND_APPROVE,
    KIND_DEVICE, KIND_DIRECTORY, KIND_RECOVERY, KIND_UNLOCK, KIND_WRAP,
};
use haystash_core::encoding::unb64;

/// How far a signed request's timestamp may be from the gate's clock, either way.
pub const UNLOCK_SKEW_MS: u64 = 2 * 60 * 1000;

/// Unlock denials a client must tell apart: the gate gives each a stable code (SPEC §7 item 12).
pub const DEVICE_REVOKED: &str = "device revoked";
pub const DEVICE_INCOMPLETE: &str = "device setup incomplete";
/// The unlock denial of a user over `max_unlocks_per_minute`: answered `429`.
pub const RATE_LIMITED: &str = "rate limited";

#[derive(Debug, PartialEq, Eq)]
pub struct Denial {
    pub reason: &'static str,
    pub risk: &'static str,
}

fn deny(reason: &'static str, risk: &'static str) -> Denial {
    Denial { reason, risk }
}

fn key(b64: &str) -> Option<VerifyKey> {
    VerifyKey::from_bytes(&unb64(b64).ok()?).ok()
}

/// A public key given as base64url, if it decodes to exactly `len` bytes.
pub(crate) fn key_of(s: &str, len: usize) -> Option<Vec<u8>> {
    unb64(s).ok().filter(|k| k.len() == len)
}

/// A signed request's timestamp `ts` is within [`UNLOCK_SKEW_MS`] of `now`, either way.
fn fresh(ts: u64, now: u64) -> bool {
    ts + UNLOCK_SKEW_MS >= now && ts <= now + UNLOCK_SKEW_MS
}

/// Sign-up: the account's entry (a `directory` claim, as `haystash_core` names it) must be
/// self-signed by the very keys being registered and name the account as `email`.
pub fn check_signup(
    email: &str,
    sign_pub: &str,
    box_pub: &str,
    entry: &Claim,
) -> Result<(), &'static str> {
    let k = key(sign_pub).ok_or("bad signing key")?;
    if unb64(box_pub).map(|b| b.len()).unwrap_or(0) != haystash_core::crypto::BOX_PUB_LEN {
        return Err("bad box key");
    }
    let e: DirectoryEntry = entry
        .open(KIND_DIRECTORY, &k)
        .map_err(|_| "directory entry is not signed by these keys")?;
    if e.email != email || e.sign_pub != sign_pub || e.box_pub != box_pub {
        return Err("directory entry does not match");
    }
    Ok(())
}

/// The device the unlock request names, as the gate knows it.
pub struct DeviceRecord<'a> {
    pub key: &'a str,
    pub active: bool,
    pub ready: bool,
}

/// **The release decision.** The gate releases a device's factor iff: the device is registered
/// to this user, active, set up, the request is signed by that device's key, fresh, and the
/// user is under the unlock rate limit.
pub fn decide_unlock(
    device: Option<DeviceRecord>,
    proof: &Claim,
    user: &str,
    device_id: &str,
    now: u64,
    recent_unlocks: i64,
    max_per_minute: i64,
) -> Result<(), Denial> {
    let d = device.ok_or(deny("unknown device", "high"))?;
    if !d.active {
        return Err(deny(DEVICE_REVOKED, "high"));
    }
    let k = key(d.key).ok_or(deny("corrupt device key", "high"))?;
    let p: UnlockProof = proof
        .open(KIND_UNLOCK, &k)
        .map_err(|_| deny("bad device proof", "high"))?;
    if p.user != user || p.device != device_id || !fresh(p.ts, now) {
        return Err(deny("bad device proof", "high"));
    }
    if recent_unlocks >= max_per_minute {
        return Err(deny(RATE_LIMITED, "medium"));
    }
    if !d.ready {
        return Err(deny(DEVICE_INCOMPLETE, "low"));
    }
    Ok(())
}

/// A new device may be added only with a proof signed by the user's own key (i.e. by someone
/// holding the root: via recovery or another device's approval).
pub fn check_device(user_sign_pub: &str, user: &str, device_key: &str, proof: &Claim) -> bool {
    key(user_sign_pub)
        .and_then(|k| proof.open::<DeviceProof>(KIND_DEVICE, &k).ok())
        .is_some_and(|p| p.user == user && p.device_key == device_key)
        && key(device_key).is_some()
}

/// A pending device may be approved only with a claim by the user's own key, for that request
/// and the box key it gave.
pub fn check_approval(user_sign_pub: &str, pending: &str, box_pub: &str, proof: &Claim) -> bool {
    key(user_sign_pub)
        .and_then(|k| proof.open::<Approval>(KIND_APPROVE, &k).ok())
        .is_some_and(|a| a.pending == pending && a.box_pub == box_pub)
}

/// A recovery code may be replaced only by the user's own key (someone holding the root), with
/// a fresh request. Returns the new wrap and the gate's ticket for its secret.
pub fn check_recovery_replace(
    user_sign_pub: &str,
    user: &str,
    proof: &Claim,
    now: u64,
) -> Option<(String, String)> {
    let p: RecoveryProof = proof.open(KIND_RECOVERY, &key(user_sign_pub)?).ok()?;
    (p.user == user && fresh(p.ts, now) && unb64(&p.wrap).is_ok() && unb64(&p.ticket).is_ok())
        .then_some((p.wrap, p.ticket))
}

/// An extra wrap of kind `kind` (SPEC §7 items 18 and 19) may be recorded only by the user's own
/// key, with a fresh request, exactly as a recovery code is replaced. Returns the claim.
pub fn check_wrap_add(
    user_sign_pub: &str,
    user: &str,
    kind: &str,
    proof: &Claim,
    now: u64,
) -> Option<WrapProof> {
    let p: WrapProof = proof.open(KIND_WRAP, &key(user_sign_pub)?).ok()?;
    (p.user == user
        && p.kind == kind
        && fresh(p.ts, now)
        && unb64(&p.wrap).is_ok()
        && unb64(&p.ticket).is_ok())
    .then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use haystash_core::crypto::SigningKey;
    use haystash_core::encoding::b64;

    #[test]
    fn unlock_is_released_only_to_the_right_live_device() {
        let dev = SigningKey::generate();
        let pk = b64(dev.public());
        let now = 1_800_000_000_000;
        let proof = |user: &str, device: &str, ts: u64, k: &SigningKey| {
            Claim::sign(
                k,
                KIND_UNLOCK,
                &UnlockProof {
                    user: user.into(),
                    device: device.into(),
                    ts,
                },
            )
        };
        let rec = |active, ready| {
            Some(DeviceRecord {
                key: &pk,
                active,
                ready,
            })
        };
        assert_eq!(
            decide_unlock(
                rec(true, true),
                &proof("u", "d", now, &dev),
                "u",
                "d",
                now,
                0,
                30
            ),
            Ok(())
        );
        assert_eq!(
            decide_unlock(None, &proof("u", "d", now, &dev), "u", "d", now, 0, 30)
                .unwrap_err()
                .reason,
            "unknown device"
        );
        assert_eq!(
            decide_unlock(
                rec(false, true),
                &proof("u", "d", now, &dev),
                "u",
                "d",
                now,
                0,
                30
            )
            .unwrap_err()
            .reason,
            "device revoked"
        );
        assert_eq!(
            decide_unlock(
                rec(true, true),
                &proof("u", "d", now, &SigningKey::generate()),
                "u",
                "d",
                now,
                0,
                30
            )
            .unwrap_err()
            .reason,
            "bad device proof",
            "stolen device file, other key"
        );
        assert_eq!(
            decide_unlock(
                rec(true, true),
                &proof("u", "d", now - UNLOCK_SKEW_MS - 1, &dev),
                "u",
                "d",
                now,
                0,
                30
            )
            .unwrap_err()
            .reason,
            "bad device proof",
            "replayed old proof"
        );
        assert_eq!(
            decide_unlock(
                rec(true, true),
                &proof("u", "d2", now, &dev),
                "u",
                "d",
                now,
                0,
                30
            )
            .unwrap_err()
            .reason,
            "bad device proof",
            "proof for another device"
        );
        assert_eq!(
            decide_unlock(
                rec(true, true),
                &proof("u", "d", now, &dev),
                "u",
                "d",
                now,
                30,
                30
            )
            .unwrap_err()
            .reason,
            "rate limited"
        );
    }

    #[test]
    fn devices_and_approvals_need_the_users_own_key() {
        let user = SigningKey::generate();
        let dev = b64(SigningKey::generate().public());
        let up = b64(user.public());
        assert!(check_device(
            &up,
            "u",
            &dev,
            &Claim::sign(
                &user,
                KIND_DEVICE,
                &DeviceProof {
                    user: "u".into(),
                    device_key: dev.clone()
                }
            )
        ));
        assert!(
            !check_device(
                &up,
                "u",
                &dev,
                &Claim::sign(
                    &SigningKey::generate(),
                    KIND_DEVICE,
                    &DeviceProof {
                        user: "u".into(),
                        device_key: dev.clone()
                    }
                )
            ),
            "platform can't add devices"
        );
        assert!(check_approval(
            &up,
            "p1",
            "bx",
            &Claim::sign(
                &user,
                KIND_APPROVE,
                &Approval {
                    pending: "p1".into(),
                    box_pub: "bx".into()
                }
            )
        ));
        assert!(!check_approval(
            &up,
            "p2",
            "bx",
            &Claim::sign(
                &user,
                KIND_APPROVE,
                &Approval {
                    pending: "p1".into(),
                    box_pub: "bx".into()
                }
            )
        ));
    }

    #[test]
    fn only_the_users_own_key_can_replace_the_recovery_code_and_only_freshly() {
        let user = SigningKey::generate();
        let up = b64(user.public());
        let now = 1_800_000_000_000;
        let proof = |k: &SigningKey, u: &str, ts: u64| {
            Claim::sign(
                k,
                KIND_RECOVERY,
                &RecoveryProof {
                    user: u.into(),
                    wrap: b64(b"wrap"),
                    ticket: b64(b"ticket"),
                    ts,
                },
            )
        };
        assert_eq!(
            check_recovery_replace(&up, "u", &proof(&user, "u", now), now),
            Some((b64(b"wrap"), b64(b"ticket")))
        );
        assert!(
            check_recovery_replace(&up, "u", &proof(&SigningKey::generate(), "u", now), now)
                .is_none(),
            "a password session alone (or the platform) can't swap the recovery code"
        );
        assert!(
            check_recovery_replace(&up, "u", &proof(&user, "v", now), now).is_none(),
            "proof for another user"
        );
        assert!(
            check_recovery_replace(&up, "u", &proof(&user, "u", now - UNLOCK_SKEW_MS - 1), now)
                .is_none(),
            "replaying an old proof can't bring back an old recovery code"
        );
    }

    #[test]
    fn only_the_users_own_key_can_add_a_wrap_and_only_freshly() {
        let user = SigningKey::generate();
        let up = b64(user.public());
        let now = 1_800_000_000_000;
        let proof = |k: &SigningKey, u: &str, kind: &str, wrap: &str, ts: u64| {
            Claim::sign(
                k,
                KIND_WRAP,
                &WrapProof {
                    user: u.into(),
                    kind: kind.into(),
                    r#ref: "cred".into(),
                    name: "phone".into(),
                    wrap: wrap.into(),
                    ticket: b64(b"ticket"),
                    ts,
                },
            )
        };
        let w = b64(b"wrap");
        let p = check_wrap_add(
            &up,
            "u",
            "passkey",
            &proof(&user, "u", "passkey", &w, now),
            now,
        )
        .unwrap();
        assert_eq!((p.r#ref.as_str(), p.wrap), ("cred", w.clone()));
        for (bad, why) in [
            (
                proof(&SigningKey::generate(), "u", "passkey", &w, now),
                "other key",
            ),
            (proof(&user, "v", "passkey", &w, now), "other user"),
            (proof(&user, "u", "keeper", &w, now), "other kind"),
            (proof(&user, "u", "passkey", "not base64!", now), "bad wrap"),
            (
                proof(&user, "u", "passkey", &w, now - UNLOCK_SKEW_MS - 1),
                "stale",
            ),
            (
                proof(&user, "u", "passkey", &w, now + UNLOCK_SKEW_MS + 1),
                "future",
            ),
        ] {
            assert!(
                check_wrap_add(&up, "u", "passkey", &bad, now).is_none(),
                "{why}"
            );
        }
        let recovery = Claim::sign(
            &user,
            KIND_RECOVERY,
            &RecoveryProof {
                user: "u".into(),
                wrap: w,
                ticket: b64(b"ticket"),
                ts: now,
            },
        );
        assert!(
            check_wrap_add(&up, "u", "passkey", &recovery, now).is_none(),
            "a recovery claim is not a wrap claim"
        );
    }
}
