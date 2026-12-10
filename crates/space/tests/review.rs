//! Tests for the fixes from the security review (`SECURITY-REVIEW.md`). Each one fails on the
//! code before its fix.

mod common;
use common::*;

use haystash_core::crypto::BoxKey;
use haystash_core::custody::ApprovalSecret;
use haystash_space::member::{recover_keyring, REKEY_PENDING};
use haystash_space::relay_view::{check_member_entries, REVOKE_WITHOUT_REKEY};
use haystash_space::snapshot::{SnapshotHeadBody, KIND_SNAPSHOT_HEAD};
use haystash_space::store::{LocalStore, MemStore};
use haystash_space::sync::{heads, plan, Limits};
use haystash_space::{resolve, DeliveryId, Device, DeviceKeys, Error, Hash32, Replica, Sender};
use std::collections::BTreeMap;

/// A recovery key registered by a device that is later revoked must not receive the new epoch
/// secret: the revoked device may hold that key.
#[test]
fn a_revoked_devices_recovery_key_gets_no_new_epoch() {
    let mut fx = Fx::new();
    let kit = BoxKey::generate();
    let v = fx.view();
    let r = fx.c.set_recovery(&v, kit.public(), T0 + 100).unwrap();
    let v = fx.publish([r]);
    assert_eq!(v.recovery_by.as_ref(), Some(fx.c.id()));
    let c_id = fx.c.id().clone();
    let pair = fx.a.revoke(&v, &c_id, None, T0 + 200).unwrap();
    let v = fx.publish(pair);
    assert_eq!(v.epoch, 1, "the rekey counts");
    assert!(v.recovery.is_none(), "C's recovery key went with C");
    let k = recover_keyring(&v, &kit).unwrap();
    assert!(
        k.has_epoch(0) && !k.has_epoch(1),
        "the kit C chose cannot read epoch 1"
    );

    // A recovery key set by a device that stays keeps receiving every rekey.
    let kit2 = BoxKey::generate();
    let r = fx.a.set_recovery(&v, kit2.public(), T0 + 300).unwrap();
    let v = fx.publish([r]);
    let rk = fx.a.rekey(&v, T0 + 400).unwrap();
    let v = fx.publish([rk]);
    assert!(recover_keyring(&v, &kit2).unwrap().has_epoch(2));
}

/// `[revoke, rekey]` is one step: a relay refuses a lone revoke, and a device whose line ends on a
/// revoke (its rekey withheld) does not seal new data under the old epoch key.
#[test]
fn a_revoke_without_its_rekey_is_refused_and_blocks_writing() {
    let mut fx = Fx::new();
    let v = fx.view();
    let c_id = fx.c.id().clone();
    let [revoke, rekey] = fx.a.revoke(&v, &c_id, None, T0 + 100).unwrap();
    let now = T0 + 100;
    let r = check_member_entries(&fx.genesis, &fx.entries, std::slice::from_ref(&revoke), now);
    assert!(matches!(r, Err(Error::NotAuthorised(m)) if m == REVOKE_WITHOUT_REKEY));
    check_member_entries(
        &fx.genesis,
        &fx.entries,
        &[revoke.clone(), rekey.clone()],
        now,
    )
    .expect("the pair is taken");

    // A relay that hands out only the revoke.
    let mut split = fx.entries.clone();
    split.push(revoke);
    let v = resolve(&fx.genesis, &split).unwrap();
    assert!(v.rekey_pending());
    let e = fx.b.write(&v, &note(1), T0 + 150).expect_err("no write");
    assert!(matches!(e, Error::NotAuthorised(m) if m == REKEY_PENDING));
    let v = fx.publish([split.pop().unwrap(), rekey]);
    assert!(!v.rekey_pending());
    fx.b.write(&v, &note(1), T0 + 160).unwrap();
}

fn snapshot_of(
    dev: &Device,
    v: &haystash_space::MemberView,
    now: u64,
) -> (Vec<(Hash32, Vec<u8>)>, haystash_core::Claim) {
    let mut d = Device::from_parts(
        dev.keys().clone(),
        dev.space().clone(),
        dev.keyring().clone(),
        dev.clock_last(),
        dev.tip(),
    );
    let c = d.write(v, &note(7), now).unwrap();
    let mut rep = Replica::new(v.clone(), 1);
    rep.insert(d.open(&c).unwrap());
    let (chunks, head) = d.make_snapshot(v, &rep, 1, 4096, now + 1).unwrap();
    (chunks.into_iter().map(|s| (s.id, s.bytes)).collect(), head)
}

/// A snapshot head signed by a revoked device is refused (it could be signed after the revoke),
/// and a head whose public covers differ from the sealed snapshot is refused.
#[test]
fn snapshots_from_revoked_devices_or_with_false_covers_are_refused() {
    let mut fx = Fx::new();
    let v = fx.view();
    let (chunks, head) = snapshot_of(&fx.c, &v, T0 + 100);
    let chunks: BTreeMap<_, _> = chunks.into_iter().collect();
    fx.b.open_snapshot(&v, &head, &chunks)
        .expect("C is a member");

    // A head whose covers claim more than the snapshot holds.
    let mut body: SnapshotHeadBody =
        serde_json::from_slice(&haystash_core::encoding::unb64(&head.body).unwrap()).unwrap();
    body.covers.values_mut().for_each(|c| c.0 += 1000);
    let lying = fx.c.sign_claim(KIND_SNAPSHOT_HEAD, &body);
    assert!(fx.b.open_snapshot(&v, &lying, &chunks).is_err());

    let c_id = fx.c.id().clone();
    let pair = fx.a.revoke(&v, &c_id, None, T0 + 200).unwrap();
    let v = fx.publish(pair);
    let e = fx.b.open_snapshot(&v, &head, &chunks).expect_err("refused");
    assert!(matches!(e, Error::NotAuthorised(_)), "{e}");
}

/// A new device checks that the `add` naming it was made with its approval code. An `add` made
/// without the code (by a relay with a revoked device's help, say) does not open.
#[test]
fn join_approved_needs_an_add_made_with_the_code() {
    let mut fx = Fx::new();
    let keys = DeviceKeys::generate();
    let secret = ApprovalSecret::random();
    let code = keys.approval_code(&secret);
    let v = fx.view();

    // The code must match the keys.
    let other = DeviceKeys::generate();
    assert!(fx
        .a
        .add_device_approved(
            &v,
            other.sign.public(),
            other.boxk.public(),
            &code,
            T0 + 100
        )
        .is_err());

    // An add made without the code: the device refuses it.
    let plain =
        fx.a.add_device(&v, keys.sign.public(), keys.boxk.public(), T0 + 100)
            .unwrap();
    let mut entries = fx.entries.clone();
    entries.push(plain);
    let fake = resolve(&fx.genesis, &entries).unwrap();
    assert!(Device::join_approved(keys.clone(), &fake, &secret).is_err());

    // The real add, made with the code.
    let e =
        fx.a.add_device_approved(&v, keys.sign.public(), keys.boxk.public(), &code, T0 + 100)
            .unwrap();
    let v = fx.publish([e]);
    let wrong = ApprovalSecret::random();
    assert!(Device::join_approved(keys.clone(), &v, &wrong).is_err());
    let mut d = Device::join_approved(keys, &v, &secret).unwrap();
    let c = d.write(&v, &note(3), T0 + 200).unwrap();
    assert_eq!(fx.a.open(&c).unwrap().payload, note(3));
}

/// Heads come from peers; a peer claiming the largest positions must not panic the planner.
#[test]
fn plan_survives_peer_heads_at_the_largest_positions() {
    let mut fx = Fx::new();
    let v = fx.view();
    let mut s = MemStore::new();
    s.put_genesis(&fx.genesis).unwrap();
    let c = fx.a.write(&v, &note(1), T0 + 100).unwrap();
    s.put_change(&(&c).into()).unwrap();
    let mut h = heads(&s, u64::MAX).unwrap();
    h.devices.insert(fx.a.id().clone(), u64::MAX);
    let b = plan(&s, &h, Limits::default()).unwrap();
    assert!(b.changes.is_empty() && b.deliveries.is_empty());
}

/// A sender seals to the box key of the member line it resolved itself.
#[test]
fn deliver_in_seals_to_the_lines_box_key() {
    let mut fx = Fx::new();
    let sender = Sender::generate();
    let v = fx.view();
    let e =
        fx.a.add_sender(
            &v,
            sender.public(),
            &["booking"],
            Default::default(),
            T0 + 100,
        )
        .unwrap();
    let v = fx.publish([e]);
    let d = sender
        .deliver_in(&v, DeliveryId::random(), "booking", b"room 4", T0 + 200)
        .unwrap();
    assert_eq!(
        fx.b.open_delivery(&v, &d, T0 + 200).unwrap().payload,
        b"room 4"
    );
}
