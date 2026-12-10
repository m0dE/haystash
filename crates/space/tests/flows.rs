//! End-to-end flows inside the crate: membership, changes, inbox, segments, snapshots, stores
//! and sync.

mod common;
use common::*;

use haystash_core::crypto::BoxKey;
use haystash_space::chain::DeviceStatus;
use haystash_space::change::{verify_change, ChainTip};
use haystash_space::inbox::{DeliveryRef, Quota, QuotaUsage};
use haystash_space::member::recover_keyring;
use haystash_space::order::Replica;
use haystash_space::relay_view::{
    check_auth, check_change, check_delivery, check_member_claim, Principal,
};
use haystash_space::snapshot::{garbage, SegmentInfo, SnapshotHeadBody, KIND_SNAPSHOT_HEAD};
#[cfg(feature = "sqlite")]
use haystash_space::store::SqliteStore;
use haystash_space::store::{LocalStore, MemStore, StoredChange};
use haystash_space::sync::{apply, heads, plan, Ingress, Limits};
use haystash_space::{DeliveryId, Error, Sender};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn genesis_and_membership() {
    let fx = Fx::new();
    let v = fx.view();
    assert_eq!(v.space, *fx.a.space());
    assert_eq!(v.active_devices().count(), 3);
    assert!(v.void.is_empty());
    assert_eq!(v.epoch, 0);
    // Tampered genesis is refused.
    let mut g = fx.genesis.clone();
    g.root.body.pop();
    assert!(haystash_space::resolve(&g, &[]).is_err());
}

#[test]
fn write_open_and_converge() {
    let mut fx = Fx::new();
    let v = fx.view();
    let c1 =
        fx.a.write(
            &v,
            &payload(vec![set("rooms", "101", "guest", json!("Ada"))]),
            T0 + 1000,
        )
        .unwrap();
    let c2 =
        fx.b.write(
            &v,
            &payload(vec![set("rooms", "101", "guest", json!("Bo"))]),
            T0 + 2000,
        )
        .unwrap();
    let c3 =
        fx.a.write(
            &v,
            &payload(vec![set("rooms", "101", "paid", json!(true))]),
            T0 + 1500,
        )
        .unwrap();
    let mut r1 = Replica::new(v.clone(), 1);
    let mut r2 = Replica::new(v.clone(), 1);
    for c in [&c1, &c2, &c3] {
        r1.insert(
            fx.c.open(&verify_change(&v, &c.claim, false).unwrap())
                .unwrap(),
        );
    }
    for c in [&c3, &c2, &c1] {
        r2.insert(fx.b.open(c).unwrap());
    }
    assert_eq!(r1.state_hash(), r2.state_hash());
    let rec = r1.store().get("rooms", "101").unwrap();
    assert_eq!(rec["guest"], json!("Bo"));
    assert_eq!(rec["paid"], json!(true));
    // c3 came after c1 in A's chain, before c2 in the total order.
    let order: Vec<_> = r1.ordered().iter().map(|c| c.id).collect();
    assert_eq!(order, vec![c1.id, c3.id, c2.id]);
}

#[test]
fn retire_keeps_earlier_work_only() {
    let mut fx = Fx::new();
    let v = fx.view();
    let early = fx.c.write(&v, &note(1), T0 + 1000).unwrap();
    let ret = fx.a.retire(&v, fx.c.id(), T0 + 2000).unwrap();
    let v2 = fx.publish([ret]);
    assert!(matches!(
        v2.device(fx.c.id()).unwrap().status,
        DeviceStatus::Retired { .. }
    ));
    // Offline work stamped before the retire still counts; later work does not.
    assert!(verify_change(&v2, &early.claim, false).is_ok());
    let late = fx.c.write(&v, &note(2), T0 + 3000).unwrap();
    assert!(matches!(
        verify_change(&v2, &late.claim, false),
        Err(Error::NotAuthorised(_))
    ));
}

#[test]
fn rekey_and_recovery_kit() {
    let mut fx = Fx::new();
    let v = fx.view();
    let kit = BoxKey::generate();
    let r = fx.a.set_recovery(&v, kit.public(), T0 + 100).unwrap();
    let v = fx.publish([r]);
    let rk = fx.b.rekey(&v, T0 + 200).unwrap();
    let v = fx.publish([rk]);
    assert_eq!(v.epoch, 1);
    let c = fx.c.write(&v, &note(7), T0 + 300).unwrap();
    assert_eq!(c.body.epoch, 1);
    let keys = recover_keyring(&v, &kit).unwrap();
    assert!(keys.has_epoch(0) && keys.has_epoch(1));
    // The kit reads: a device built from the kit's keyring opens the change.
    let reader = haystash_space::Device::from_parts(
        haystash_space::DeviceKeys::generate(),
        v.space.clone(),
        keys,
        haystash_space::Hlc::ZERO,
        None,
    );
    let opened = reader.open(&c).unwrap();
    assert_eq!(opened.payload, note(7));
}

#[test]
fn inbox_delivery_flow_and_quota() {
    let mut fx = Fx::new();
    let v = fx.view();
    let s = Sender::generate();
    let quota = Quota {
        per_day: 2,
        bytes_per_day: 1 << 20,
        max_size: 64 * 1024,
    };
    let e =
        fx.a.add_sender(&v, s.public(), &["booking"], quota, T0 + 100)
            .unwrap();
    let v = fx.publish([e]);
    let d1 = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"{\"room\":101}",
            T0 + 200,
        )
        .unwrap();
    let (vd, u) = check_delivery(&v, &d1, QuotaUsage::default(), T0 + 200).unwrap();
    let opened = fx.b.open_delivery(&v, &d1, T0 + 300).unwrap();
    assert_eq!(opened.payload, b"{\"room\":101}");
    assert_eq!(opened.reference, vd.reference());
    // Wrong kind refused.
    let bad = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "invoice",
            b"x",
            T0 + 200,
        )
        .unwrap();
    assert!(check_delivery(&v, &bad, u, T0 + 200).is_err());
    let d2 = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"y",
            T0 + 200,
        )
        .unwrap();
    let (_, u) = check_delivery(&v, &d2, u, T0 + 200).unwrap();
    let d3 = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"z",
            T0 + 200,
        )
        .unwrap();
    assert!(matches!(
        check_delivery(&v, &d3, u, T0 + 200),
        Err(Error::Quota(_))
    ));
    // Next day the count resets.
    assert!(check_delivery(&v, &d3, u, T0 + 200 + 86_400_000).is_ok());
    // Ack is a member claim.
    let ack = fx.b.ack(vec![opened.reference.clone()], T0 + 400);
    let (who, _): (_, serde_json::Value) =
        check_member_claim(&v, &ack, "delivery-ack", true).unwrap();
    assert_eq!(who, *fx.b.id());
    // Auth answers.
    let ch = [7u8; 32];
    assert_eq!(
        check_auth(&v, &fx.a.auth(&ch, T0), &ch, T0).unwrap(),
        Principal::Device(fx.a.id().clone())
    );
    assert_eq!(
        check_auth(&v, &s.auth(&v.space, &ch, T0), &ch, T0).unwrap(),
        Principal::Sender(s.id().clone())
    );
    assert!(check_auth(&v, &fx.a.auth(&ch, T0), &[8u8; 32], T0).is_err());
    assert!(check_auth(&v, &fx.a.auth(&ch, T0), &ch, T0 + 10 * MIN).is_err());
}

#[test]
fn stale_sender_key_still_opens_after_rekey() {
    let mut fx = Fx::new();
    let v0 = fx.view();
    let s = Sender::generate();
    let e =
        fx.a.add_sender(&v0, s.public(), &["booking"], Quota::default(), T0 + 100)
            .unwrap();
    let v0 = fx.publish([e]);
    let rk = fx.a.rekey(&v0, T0 + 200).unwrap();
    let v1 = fx.publish([rk]);
    // The sender still uses epoch 0's key.
    let d = s
        .deliver(
            &v1.space,
            &v0.space_box[&0],
            0,
            DeliveryId::random(),
            "booking",
            b"late",
            T0 + 300,
        )
        .unwrap();
    assert!(check_delivery(&v1, &d, QuotaUsage::default(), T0 + 300).is_ok());
    assert_eq!(
        fx.c.open_delivery(&v1, &d, T0 + 300).unwrap().payload,
        b"late"
    );
}

#[test]
fn segment_round_trip() {
    let mut fx = Fx::new();
    let v = fx.view();
    let changes: Vec<_> = (0..5)
        .map(|i| fx.a.write(&v, &note(i), T0 + 1000 + i as u64).unwrap())
        .collect();
    let seg = fx.a.seal_segment(&v, &changes).unwrap();
    assert_eq!(seg.change_hashes.len(), 5);
    assert_eq!(seg.covers[fx.a.id()], (1, 5));
    let opened =
        fx.b.open_segment(&v, &seg.id, &seg.bytes, &seg.change_hashes)
            .unwrap();
    assert_eq!(opened.len(), 5);
    assert_eq!(opened[4].payload, note(4));
    // Archived changes are much smaller than live ones.
    let live: usize = changes
        .iter()
        .map(|c| serde_json::to_vec(&c.claim).unwrap().len())
        .sum();
    assert!(
        seg.bytes.len() * 2 < live,
        "{} vs {}",
        seg.bytes.len(),
        live
    );
    // A different expected list fails.
    let mut wrong = seg.change_hashes.clone();
    wrong.swap(0, 1);
    assert!(fx.b.open_segment(&v, &seg.id, &seg.bytes, &wrong).is_err());
}

#[test]
fn snapshot_restore_plus_late_changes_equals_full_replay() {
    let mut fx = Fx::new();
    let v = fx.view();
    let mut all = vec![];
    for i in 0..6 {
        all.push(
            fx.a.write(
                &v,
                &payload(vec![set("r", &format!("{}", i % 3), "a", json!(i))]),
                T0 + 1000 + i * 10,
            )
            .unwrap(),
        );
    }
    let late =
        fx.b.write(
            &v,
            &payload(vec![set("r", "0", "a", json!("late-but-early"))]),
            T0 + 1005,
        )
        .unwrap();
    let mut full = Replica::new(v.clone(), 1);
    for c in &all {
        full.insert(fx.a.open(c).unwrap());
    }
    let (chunks, head) = fx.a.make_snapshot(&v, &full, 1, 300, T0 + 5000).unwrap();
    assert!(chunks.len() > 1, "small chunk size splits it");
    let map: BTreeMap<_, _> = chunks.iter().map(|c| (c.id, c.bytes.clone())).collect();
    let snap = fx.c.open_snapshot(&v, &head, &map).unwrap();
    let mut restored = Replica::from_base(v.clone(), 1, snap.base);
    // Replaying covered changes changes nothing; the late one applies.
    for c in all.iter().chain([&late]) {
        restored.insert(fx.c.open(c).unwrap());
    }
    full.insert(fx.a.open(&late).unwrap());
    assert_eq!(restored.state_hash(), full.state_hash());
    // Garbage: a segment fully covered is garbage after the grace period only.
    let (_, h): (_, SnapshotHeadBody) =
        check_member_claim(&v, &head, KIND_SNAPSHOT_HEAD, true).unwrap();
    let seg = fx.a.seal_segment(&v, &all).unwrap();
    let info = [SegmentInfo {
        id: seg.id,
        covers: seg.covers.clone(),
    }];
    assert!(garbage(&info, &h.covers, h.made_ms, h.made_ms + 1, false).is_empty());
    assert_eq!(
        garbage(
            &info,
            &h.covers,
            h.made_ms,
            h.made_ms + 31 * 86_400_000,
            false
        ),
        vec![seg.id]
    );
    assert_eq!(
        garbage(&info, &h.covers, h.made_ms, h.made_ms, true),
        vec![seg.id]
    );
    let seg2 = fx.a.seal_segment(&v, std::slice::from_ref(&late)).unwrap();
    let info2 = [SegmentInfo {
        id: seg2.id,
        covers: seg2.covers.clone(),
    }];
    assert!(
        garbage(&info2, &h.covers, h.made_ms, h.made_ms, true).is_empty(),
        "B's change not covered"
    );
}

fn store_contract(s: &mut dyn LocalStore) {
    let mut fx = Fx::new();
    let v = fx.view();
    s.put_genesis(&fx.genesis).unwrap();
    assert_eq!(s.genesis().unwrap().unwrap(), fx.genesis);
    for e in &fx.entries {
        let id = haystash_space::Hash32(e.signed_hash().unwrap());
        assert!(s.put_member_entry(id, e).unwrap());
        assert!(!s.put_member_entry(id, e).unwrap());
    }
    assert_eq!(s.member_entries().unwrap().len(), 2);
    let cs: Vec<_> = (0..4)
        .map(|i| fx.a.write(&v, &note(i), T0 + 100 + i as u64).unwrap())
        .collect();
    for c in &cs {
        assert!(s.put_change(&StoredChange::from(c)).unwrap());
    }
    assert!(!s.put_change(&StoredChange::from(&cs[0])).unwrap());
    // A fork at seq 4 is kept too.
    let fork = forge(&fx.a, &v, 4, Some(cs[2].id), cs[3].body.hlc, &note(99));
    assert!(s.put_change(&StoredChange::from(&fork)).unwrap());
    let after = s.changes_after(fx.a.id(), 2, 10).unwrap();
    assert_eq!(after.len(), 3);
    assert_eq!(after[0].id, cs[2].id);
    assert_eq!(s.changes_after(fx.a.id(), 0, 2).unwrap().len(), 2);
    let tip = s.tips().unwrap()[fx.a.id()];
    assert_eq!(tip.seq, 4);
    assert_eq!(tip.id, cs[3].id.min(fork.id));
    assert_eq!(s.change(&cs[1].id).unwrap().unwrap().claim, cs[1].claim);
    // Deliveries: queue positions, duplicates, removal.
    let r1 = DeliveryRef {
        sender: haystash_space::SenderId("s".into()),
        id: DeliveryId([1; 16]),
    };
    let r2 = DeliveryRef {
        sender: haystash_space::SenderId("s".into()),
        id: DeliveryId([2; 16]),
    };
    assert_eq!(s.put_delivery(&r1, &cs[0].claim).unwrap(), Some(1));
    assert_eq!(s.put_delivery(&r1, &cs[0].claim).unwrap(), None);
    assert_eq!(s.put_delivery(&r2, &cs[1].claim).unwrap(), Some(2));
    assert_eq!(s.deliveries_after(0, 10).unwrap().len(), 2);
    assert_eq!(s.deliveries_after(1, 10).unwrap()[0].0, 2);
    assert!(s.remove_delivery(&r1).unwrap());
    assert_eq!(s.deliveries_after(0, 10).unwrap().len(), 1);
    assert_eq!(
        s.put_delivery(&r1, &cs[0].claim).unwrap(),
        None,
        "removed stays removed"
    );
    // Blobs.
    s.put_blob("seg", "x", b"1").unwrap();
    s.put_blob("seg", "y", b"2").unwrap();
    assert_eq!(s.blob("seg", "x").unwrap().unwrap(), b"1");
    assert_eq!(s.blob_keys("seg").unwrap(), vec!["x", "y"]);
    s.remove_blob("seg", "x").unwrap();
    assert!(s.blob("seg", "x").unwrap().is_none());
}

#[test]
fn mem_store_contract() {
    store_contract(&mut MemStore::new());
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_store_contract_and_persistence() {
    let dir = std::env::temp_dir().join(format!(
        "hs-space-{}",
        haystash_core::encoding::b64(&haystash_core::crypto::random::<6>())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.db");
    {
        let mut s = SqliteStore::open(&path, "sp1").unwrap();
        store_contract(&mut s);
    }
    let s = SqliteStore::open(&path, "sp1").unwrap();
    assert!(s.genesis().unwrap().is_some(), "persists");
    let other = SqliteStore::open(&path, "sp2").unwrap();
    assert!(other.genesis().unwrap().is_none(), "spaces are separate");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn sync_device_relay_device_converges_and_is_idempotent() {
    let mut fx = Fx::new();
    let v = fx.view();
    let s = Sender::generate();
    let e =
        fx.a.add_sender(&v, s.public(), &["booking"], Quota::default(), T0 + 50)
            .unwrap();
    let v = fx.publish([e]);
    let mut da = MemStore::new();
    da.put_genesis(&fx.genesis).unwrap();
    for e in &fx.entries {
        da.put_member_entry(haystash_space::Hash32(e.signed_hash().unwrap()), e)
            .unwrap();
    }
    let mut relay = MemStore::new();
    let mut db = MemStore::new();
    for i in 0..3 {
        let c = fx.a.write(&v, &note(i), T0 + 100 + i as u64).unwrap();
        // Device A's own writes go straight into its store.
        da.put_change(&StoredChange::from(&c)).unwrap();
    }
    // A delivery posted to the relay.
    let d = s
        .deliver(
            &v.space,
            v.current_box(),
            v.epoch,
            DeliveryId::random(),
            "booking",
            b"b",
            T0 + 120,
        )
        .unwrap();
    let (vd, _) = check_delivery(&v, &d, QuotaUsage::default(), T0 + 120).unwrap();
    // The relay has no genesis yet: A pushes everything.
    let b1 = plan(&da, &heads(&relay, 0).unwrap(), Limits::default()).unwrap();
    let got = apply(&mut relay, &b1, Ingress::Pushed, 0, T0 + 200).unwrap();
    assert_eq!(got.new_changes.len(), 3);
    assert_eq!(got.new_entries.len(), 3);
    assert!(got.rejected.is_empty(), "{:?}", got.rejected);
    relay.put_delivery(&vd.reference(), &d).unwrap();
    // Applying the same batch again changes nothing.
    let again = apply(&mut relay, &b1, Ingress::Pushed, 0, T0 + 200).unwrap();
    assert!(again.new_changes.is_empty() && again.new_entries.is_empty());
    assert_eq!(again.duplicates, 3);
    // B pulls from the relay.
    let b2 = plan(&relay, &heads(&db, 0).unwrap(), Limits::default()).unwrap();
    let got = apply(&mut db, &b2, Ingress::Replicated, 0, T0 + 300).unwrap();
    assert_eq!(got.new_changes.len(), 3);
    assert_eq!(got.new_deliveries.len(), 1);
    assert_eq!(got.inbox_cursor, 1);
    let b3 = plan(
        &relay,
        &heads(&db, got.inbox_cursor).unwrap(),
        Limits::default(),
    )
    .unwrap();
    assert!(b3.is_empty(), "nothing left to pull");
    // Both replicas agree.
    let state = |st: &dyn LocalStore, dev: &haystash_space::Device| {
        let mut r = Replica::new(v.clone(), 1);
        for d in st.tips().unwrap().keys() {
            for c in st.changes_after(d, 0, 100).unwrap() {
                r.insert(
                    dev.open(&verify_change(&v, &c.claim, false).unwrap())
                        .unwrap(),
                );
            }
        }
        r.state_hash()
    };
    assert_eq!(state(&da, &fx.a), state(&db, &fx.b));
    // Relay-side push check with the relay's tip: the next change links, a replay does not.
    let tip: ChainTip = relay.tips().unwrap()[fx.a.id()];
    let next = fx.a.write(&v, &note(9), T0 + 400).unwrap();
    assert!(check_change(&v, &next.claim, Some(&tip), T0 + 400).is_ok());
    let first = relay.changes_after(fx.a.id(), 0, 1).unwrap().remove(0);
    assert!(check_change(&v, &first.claim, Some(&tip), T0 + 400).is_err());
}
