//! One test per attack in design 01 §9 that this crate answers: replay (§9.5), rollback and
//! withholding detection (§9.4, §9.5), inbox flood (§9.6), compromised member (§9.8).

mod common;
use common::*;

use haystash_core::Claim;
use haystash_space::chain::{Action, EntryBody, KIND_MEMBER};
use haystash_space::change::verify_change;
use haystash_space::hlc::Hlc;
use haystash_space::inbox::{Quota, QuotaUsage};
use haystash_space::order::Replica;
use haystash_space::relay_view::{check_change, check_delivery, check_member_entry};
use haystash_space::store::{LocalStore, MemStore, StoredChange};
use haystash_space::sync::{apply, behind, heads, plan, Batch, Ingress, Limits};
use haystash_space::{resolve, DeliveryId, DeviceKeys, Error, Hash32, Sender};
use serde_json::json;

const HOUR: u64 = 3_600_000;

fn store_with(fx: &Fx) -> MemStore {
    let mut s = MemStore::new();
    s.put_genesis(&fx.genesis).unwrap();
    for e in &fx.entries {
        s.put_member_entry(Hash32(e.signed_hash().unwrap()), e)
            .unwrap();
    }
    s
}

/// §9.5 Replay: replaying a change, a delivery or a member entry is a no-op everywhere.
#[test]
fn replay_is_a_no_op() {
    let mut fx = Fx::new();
    let v = fx.view();
    let s = Sender::generate();
    let e =
        fx.a.add_sender(&v, s.public(), &["booking"], Quota::default(), T0 + 10)
            .unwrap();
    let v = fx.publish([e.clone()]);
    let c =
        fx.a.write(&v, &payload(vec![set("r", "1", "n", json!(1))]), T0 + 100)
            .unwrap();
    let d = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            T0 + 100,
        )
        .unwrap();
    let mut st = store_with(&fx);
    let batch = Batch {
        changes: vec![c.claim.clone()],
        deliveries: vec![(1, d.clone())],
        ..Default::default()
    };
    let first = apply(&mut st, &batch, Ingress::Replicated, 0, T0 + 200).unwrap();
    assert_eq!(
        (first.new_changes.len(), first.new_deliveries.len()),
        (1, 1)
    );
    let again = apply(&mut st, &batch, Ingress::Replicated, 0, T0 + 200).unwrap();
    assert_eq!(
        (
            again.new_changes.len(),
            again.new_deliveries.len(),
            again.duplicates
        ),
        (0, 0, 2)
    );
    // A relay refuses a replay pushed after the chain moved on.
    let c2 = fx.a.write(&v, &note(2), T0 + 300).unwrap();
    assert!(matches!(
        check_change(&v, &c.claim, Some(&c2.tip()), T0 + 400),
        Err(Error::Chain(_))
    ));
    // A replayed member entry is already held: nothing changes.
    let before = resolve(&fx.genesis, &fx.entries).unwrap().accepted;
    let mut es = fx.entries.clone();
    es.push(e);
    assert_eq!(resolve(&fx.genesis, &es).unwrap().accepted, before);
    // A replica fed the same change twice does not apply it twice.
    let mut r = Replica::new(v.clone(), 1);
    assert!(r.insert(fx.a.open(&c).unwrap()));
    let h = r.state_hash();
    assert!(!r.insert(fx.a.open(&c).unwrap()));
    assert_eq!(r.state_hash(), h);
}

/// §9.5 Rollback and §9.4 withholding: a relay serving an old state, or hiding one device's
/// changes, is caught by comparing its heads with the device's own chain and another path.
#[test]
fn rollback_and_withholding_are_detected() {
    let mut fx = Fx::new();
    let v = fx.view();
    let mut mine = store_with(&fx);
    let mut relay = store_with(&fx);
    for i in 0..3 {
        let c = fx.a.write(&v, &note(i), T0 + 100 + i as u64).unwrap();
        mine.put_change(&StoredChange::from(&c)).unwrap();
    }
    let old_relay = relay.clone();
    let b = plan(&mine, &heads(&relay, 0).unwrap(), Limits::default()).unwrap();
    apply(&mut relay, &b, Ingress::Pushed, 0, T0 + 200).unwrap();
    let (gap, _) = behind(&heads(&relay, 0).unwrap(), &heads(&mine, 0).unwrap());
    assert!(gap.is_empty());
    // The relay later serves its old copy: the device sees its own chain is missing.
    let (gap, _) = behind(&heads(&old_relay, 0).unwrap(), &heads(&mine, 0).unwrap());
    assert_eq!(gap[fx.a.id()], (3, 0));
    // B writes through relay 1, which withholds it from A; A learns of it from a LAN peer.
    let cb = fx.b.write(&v, &note(9), T0 + 300).unwrap();
    let mut lan_peer = relay.clone();
    lan_peer.put_change(&StoredChange::from(&cb)).unwrap();
    let (gap, _) = behind(&heads(&relay, 0).unwrap(), &heads(&lan_peer, 0).unwrap());
    assert_eq!(gap[fx.b.id()], (1, 0));
    // And a relay cannot forge what it withheld: an altered copy is refused.
    let mut forged = cb.claim.clone();
    forged.sig = forged.sig.replacen('A', "B", 1);
    let got = apply(
        &mut mine,
        &Batch {
            changes: vec![forged],
            ..Default::default()
        },
        Ingress::Replicated,
        0,
        T0 + 400,
    )
    .unwrap();
    assert_eq!(got.rejected.len(), 1);
}

/// §9.6 Inbox flood: unknown keys are refused before any expensive work, listed senders are
/// held to their quota and size, and a removed sender is refused at once.
#[test]
fn inbox_flood_is_bounded() {
    let mut fx = Fx::new();
    let v = fx.view();
    let s = Sender::generate();
    let q = Quota {
        per_day: 3,
        bytes_per_day: 20_000,
        max_size: 12_000,
    };
    let e =
        fx.a.add_sender(&v, s.public(), &["booking"], q, T0 + 10)
            .unwrap();
    let v = fx.publish([e]);
    let flood = Sender::generate();
    let d = flood
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            T0,
        )
        .unwrap();
    assert!(matches!(
        check_delivery(&v, &d, QuotaUsage::default(), T0),
        Err(Error::NotAuthorised("not a listed sender"))
    ));
    // Size: one big delivery is over max_size.
    let big = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            &[0u8; 9000],
            T0,
        )
        .unwrap();
    assert!(matches!(
        check_delivery(&v, &big, QuotaUsage::default(), T0),
        Err(Error::Quota(_))
    ));
    // Bytes per day bind before the count does.
    let mut u = QuotaUsage::default();
    let mut ok = 0;
    for _ in 0..3 {
        let d = s
            .deliver(
                &v.space,
                v.current_box(),
                v.epoch,
                DeliveryId::random(),
                "booking",
                &[0u8; 100],
                T0,
            )
            .unwrap();
        if let Ok((_, nu)) = check_delivery(&v, &d, u, T0) {
            u = nu;
            ok += 1;
        }
    }
    assert_eq!(
        ok, 2,
        "two ~9 KB deliveries fit in 20 KB, the third does not"
    );
    // A delivery stamped ahead is refused.
    let ahead = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            T0 + 10 * MIN,
        )
        .unwrap();
    assert!(matches!(
        check_delivery(&v, &ahead, QuotaUsage::default(), T0),
        Err(Error::TooFarAhead)
    ));
    // Removed: refused at once by relays.
    let rm = fx.b.remove_sender(&v, s.id(), T0 + 20).unwrap();
    let v = fx.publish([rm]);
    let d = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            T0 + 30,
        )
        .unwrap();
    assert!(matches!(
        check_delivery(&v, &d, QuotaUsage::default(), T0 + 30),
        Err(Error::NotAuthorised(_))
    ));
}

/// §9.8 Compromised member: after revoke and rekey it cannot write anything that counts, cannot
/// read new data, cannot back-date an accomplice into the space, cannot use the root key, and
/// cannot carry its writes into another space.
#[test]
fn compromised_member_is_bounded_to_its_space() {
    let mut fx = Fx::new();
    let v0 = fx.view();
    let (head, seq, at) = v0.head_pos();
    // The attacker (C) first writes one honest change, then is caught and revoked.
    let c1 = fx.c.write(&v0, &note(1), T0 + 100).unwrap();
    let [r, k] =
        fx.a.revoke(&v0, &fx.c.id().clone(), Some(c1.tip()), T0 + HOUR)
            .unwrap();
    let v = fx.publish([r.clone(), k.clone()]);
    // 1. Its later writes do not count, even back-dated ones.
    let late = forge(&fx.c, &v0, 2, Some(c1.id), Hlc::new(T0 + 200, 0), &note(2));
    assert!(matches!(
        check_change(&v, &late.claim, Some(&c1.tip()), T0 + HOUR + 30_000),
        Err(Error::NotAuthorised(_))
    ));
    // 2. It cannot read what is written after the rekey.
    let after = fx.a.write(&v, &note(3), T0 + HOUR + 30_000).unwrap();
    assert!(fx.c.open(&after).is_err());
    // 3. A back-dated add of an accomplice (stamped before the revoke) is void: a revoke
    //    voids the revoked device's acts the revoker had not seen, and all built on them.
    let acc = DeviceKeys::generate();
    let secrets =
        fx.c.keyring()
            .seal_all(&v.space, acc.boxk.public())
            .unwrap();
    let entry = |key: &haystash_core::crypto::SigningKey, prev, seq, at_hlc, action| {
        Claim::sign(
            key,
            KIND_MEMBER,
            &EntryBody {
                v: 1,
                space: v.space.clone(),
                prev,
                seq,
                at_hlc,
                action,
            },
        )
    };
    let add = entry(
        &fx.c.keys().sign,
        head,
        seq + 1,
        Hlc(at.0 + 1),
        Action::Add {
            sign_key: acc.sign.public().to_vec(),
            box_key: acc.boxk.public().to_vec(),
            secrets,
        },
    );
    let add_id = Hash32(add.signed_hash().unwrap());
    let accomplice_writes = entry(
        &acc.sign,
        add_id,
        seq + 2,
        Hlc(at.0 + 2),
        Action::Retire {
            device: fx.b.id().clone(),
        },
    );
    let mut es = fx.entries.clone();
    es.extend([add.clone(), accomplice_writes.clone()]);
    let w = resolve(&fx.genesis, &es).unwrap();
    assert!(w.void.contains(&add_id));
    assert!(w.device(&acc.id()).is_none(), "accomplice is not a member");
    assert!(
        w.device(fx.b.id()).unwrap().is_active(),
        "its acts do not count"
    );
    //    If the accomplice also back-dates a revoke of the revoker, `resolve` alone would see two
    //    members revoking each other. What stops that is the line rule (D5): a store that holds
    //    the revoke takes only entries on its head, so both are forks (tests/member_line.rs).
    //    The 5-minute window refuses these ones first, as a cheap check.
    let counter = entry(
        &acc.sign,
        add_id,
        seq + 2,
        Hlc(at.0 + 2),
        Action::Revoke {
            device: fx.a.id().clone(),
            last_ok: None,
            last_ok_seq: 0,
        },
    );
    assert!(check_member_entry(&fx.genesis, &fx.entries, &add, T0 + HOUR + 30_000).is_err());
    let mut with_add = fx.entries.clone();
    with_add.push(add.clone());
    assert!(check_member_entry(&fx.genesis, &with_add, &counter, T0 + HOUR + 30_000).is_err());
    let mut relay = store_with(&fx);
    let pushed = Batch {
        member_entries: vec![add.clone(), counter.clone()],
        ..Default::default()
    };
    let got = apply(&mut relay, &pushed, Ingress::Pushed, 0, T0 + HOUR + 30_000).unwrap();
    assert!(got.new_entries.is_empty());
    assert!(got.view.device(fx.a.id()).unwrap().is_active());
    let got = apply(
        &mut relay,
        &pushed,
        Ingress::Replicated,
        0,
        T0 + HOUR + 30_000,
    )
    .unwrap();
    assert!(got.new_entries.is_empty());
    assert_eq!(got.member_forks.len(), 2);
    assert!(got.view.device(fx.a.id()).unwrap().is_active());
    // Honest entries pushed promptly are admitted.
    assert!(check_member_entry(
        &fx.genesis,
        &fx.entries[..fx.entries.len() - 1],
        &k,
        T0 + HOUR + MIN
    )
    .is_ok());
    // 4. The root key (every member holds S_0) is void after genesis: an entry it signs is ignored.
    let root = fx.c.keyring().root().unwrap();
    let by_root = Claim::sign(
        &root,
        KIND_MEMBER,
        &EntryBody {
            v: 1,
            space: v.space.clone(),
            prev: v.head(),
            seq: 99,
            at_hlc: Hlc::new(T0 + HOUR + 60_000, 0),
            action: Action::Add {
                sign_key: acc.sign.public().to_vec(),
                box_key: acc.boxk.public().to_vec(),
                secrets: vec![],
            },
        },
    );
    let mut es = fx.entries.clone();
    es.push(by_root.clone());
    assert!(resolve(&fx.genesis, &es)
        .unwrap()
        .device(&acc.id())
        .is_none());
    // 5. Its signed changes mean nothing in another space.
    let other = Fx::new();
    assert!(verify_change(&other.view(), &c1.claim, false).is_err());
    // A fork in its own chain is evidence, visible to every member.
    let fork = forge(&fx.c, &v0, 1, None, Hlc::new(T0 + 150, 0), &note(4));
    let mut rep = Replica::new(v.clone(), 1);
    rep.insert(fx.a.open(&c1).unwrap());
    rep.insert(fx.a.open(&fork).unwrap());
    assert_eq!(rep.forks().len(), 1);
}
