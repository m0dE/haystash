//! End-to-end tests of the relay over HTTP, in-process, with a manual clock.

use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_pieces::{Code, Manifest, ManifestInput, H32};
use haystash_relay::codes;
use haystash_relay::test_util::*;
use haystash_relay::wire::{
    verify_receipt, verify_relay_heads, Outcome, ReplicateBody, ReplicateIn,
};
use haystash_relay::ClientError;
use haystash_space::change::{verify_change, Payload, VerifiedChange};
use haystash_space::hlc::Hlc;
use haystash_space::ids::{DeliveryId, Hash32};
use haystash_space::inbox::Quota;
use haystash_space::member::{Device, DeviceKeys};
use haystash_space::records::RecordOp;
use haystash_space::segment::SealedSegment;
use haystash_space::snapshot::{GcBody, PlacedSegment, KIND_GC};
use haystash_space::store::{LocalStore, MemStore, StoredChange};
use haystash_space::sync;
use haystash_space::{MemberView, Replica, Sender};
use serde_json::json;
use std::time::Duration;

fn note(i: i64) -> Payload {
    Payload::new(vec![RecordOp::set(
        "notes",
        "n",
        [("v".to_string(), json!(i))],
    )
    .to_value()])
}

/// Write a change on `dev` into its local store.
fn write(
    dev: &mut Device,
    view: &MemberView,
    store: &mut MemStore,
    p: &Payload,
    now: u64,
) -> VerifiedChange {
    let c = dev.write(view, p, now).unwrap();
    store.put_change(&StoredChange::from(&c)).unwrap();
    c
}

/// The state a device computes from its store.
fn state(store: &MemStore, dev: &Device, view: &MemberView) -> Hash32 {
    let mut r = Replica::new(view.clone(), 1);
    for d in store.tips().unwrap().keys() {
        for c in store.changes_after(d, 0, 10_000).unwrap() {
            r.insert(
                dev.open(&verify_change(view, &c.claim, false).unwrap())
                    .unwrap(),
            );
        }
    }
    r.state_hash()
}

fn refusal(e: &ClientError) -> (String, String) {
    let r = e.refusal().unwrap_or_else(|| panic!("not a refusal: {e}"));
    (r.code.clone(), r.reason.clone())
}

fn manifest_for(dev: &Device, seg: &SealedSegment, kind: haystash_pieces::SegmentKind) -> Claim {
    let (m, _) = Manifest::prepare(
        &seg.bytes,
        Code::DEFAULT,
        ManifestInput {
            space: dev.space().to_string(),
            kind,
            key_epoch: seg.epoch as u64,
            change_hashes: seg.change_hashes.iter().map(|h| H32(h.0)).collect(),
            sidecar: vec![],
            placed_epoch: 1,
        },
    )
    .unwrap();
    m.sign(&dev.keys().sign)
}

// 1, 11 -----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_converge_pushes_are_idempotent_pull_returns_each_once() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 2, Quota::default()).await;
    let view = ts.view();
    let info = r.client().info().await.unwrap();
    let (mut sa, mut sb) = (MemStore::new(), MemStore::new());
    let now = r.now();
    for i in 0..3 {
        write(
            &mut ts.devices[0],
            &view,
            &mut sa,
            &note(i),
            now + 1 + i as u64,
        );
    }
    let la = ts.login(&r, 0).await;
    let round = la.sync_round(&mut sa, 0, now).await.unwrap();
    assert_eq!(round.applied.new_entries.len(), 2, "genesis line pulled");
    let pushed = round.pushed.expect("A pushed");
    assert_eq!(
        pushed
            .results
            .iter()
            .filter(|x| x.outcome == Outcome::Accepted)
            .count(),
        3
    );
    let receipt = verify_receipt(pushed.receipt.as_ref().unwrap(), &info.public).unwrap();
    assert_eq!(receipt.changes.len(), 3);
    assert_eq!(receipt.relay, info.id);
    // Idempotent: the same changes again are duplicates, with a receipt.
    let mine: Vec<Claim> = sa
        .changes_after(ts.devices[0].id(), 0, 100)
        .unwrap()
        .into_iter()
        .map(|c| c.claim)
        .collect();
    let again = la.push_changes(&mine).await.unwrap();
    assert!(again
        .results
        .iter()
        .all(|x| x.outcome == Outcome::Duplicate));
    assert_eq!(
        verify_receipt(again.receipt.as_ref().unwrap(), &info.public)
            .unwrap()
            .changes
            .len(),
        3
    );
    // B pulls, writes, pushes.
    let lb = ts.login(&r, 1).await;
    let rb = lb.sync_round(&mut sb, 0, now).await.unwrap();
    assert_eq!(rb.applied.new_changes.len(), 3);
    assert!(rb.pushed.is_none());
    write(&mut ts.devices[1], &view, &mut sb, &note(10), now + 10);
    let rb = lb
        .sync_round(&mut sb, rb.inbox_cursor, now + 10)
        .await
        .unwrap();
    assert_eq!(rb.pushed.unwrap().refused().count(), 0);
    let ra = la.sync_round(&mut sa, 0, now + 10).await.unwrap();
    assert_eq!(ra.applied.new_changes.len(), 1);
    assert_eq!(
        state(&sa, &ts.devices[0], &view),
        state(&sb, &ts.devices[1], &view)
    );
    // Pull by cursor: every change exactly once, then nothing.
    let p = lb.pull(0, 2).await.unwrap();
    assert_eq!(p.changes.len(), 2);
    let q = lb.pull(p.cursor, 100).await.unwrap();
    assert_eq!(q.changes.len(), 2);
    let mut ids: Vec<_> = p
        .changes
        .iter()
        .chain(&q.changes)
        .map(|(_, c)| c.signed_hash().unwrap())
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 4);
    assert!(lb.pull(q.cursor, 100).await.unwrap().changes.is_empty());
    // A tampered receipt and another relay's key do not verify.
    let mut bad = again.receipt.clone().unwrap();
    bad.body = haystash_core::encoding::b64(b"{\"forged\":1}");
    assert!(verify_receipt(&bad, &info.public).is_err());
    let other = SigningKey::generate();
    assert!(verify_receipt(again.receipt.as_ref().unwrap(), other.public()).is_err());
}

// 2 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_wakes_on_a_new_change() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 2, Quota::default()).await;
    let view = ts.view();
    let lb = ts.login(&r, 1).await;
    let start = lb.pull(0, 100).await.unwrap().cursor;
    let waiter = {
        let lb = lb.clone();
        tokio::spawn(async move { lb.wait(start, None, 10_000).await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!waiter.is_finished(), "nothing to wake on yet");
    let mut sa = MemStore::new();
    let c = write(&mut ts.devices[0], &view, &mut sa, &note(1), r.now() + 1);
    let la = ts.login(&r, 0).await;
    let t = std::time::Instant::now();
    la.push_change(&c.claim).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(t.elapsed() < Duration::from_secs(3));
    assert_eq!(got.changes.len(), 1);
    // An empty wait returns after its timeout.
    let empty = lb.wait(got.cursor, None, 100).await.unwrap();
    assert!(empty.changes.is_empty() && !empty.inbox_ready);
    // A delivery wakes a wait that watches the inbox.
    let waiter = {
        let lb = lb.clone();
        let after = got.cursor;
        tokio::spawn(async move { lb.wait(after, Some(0), 10_000).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let b = r.client().space_box(&ts.space()).await.unwrap();
    let d = ts
        .sender
        .deliver(
            &ts.space(),
            &b.space_box,
            b.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            r.now(),
        )
        .unwrap();
    ts.login_sender(&r).await.deliver(&d).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(got.inbox_ready && got.changes.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_replication_copies_without_being_asked() {
    let (r1, r2) = start_pair_with(true).await;
    let mut ts = make_space(&r1, 1, Quota::default()).await;
    let view = ts.view();
    let mut sa = MemStore::new();
    write(&mut ts.devices[0], &view, &mut sa, &note(1), r1.now() + 1);
    ts.login(&r1, 0)
        .await
        .sync_round(&mut sa, 0, r1.now())
        .await
        .unwrap();
    let mine = sync::heads(&sa, 0).unwrap();
    for _ in 0..50 {
        if let Ok(s) = r2
            .client()
            .login(&ts.space(), &ts.devices[0], r2.now())
            .await
        {
            let h = s.heads().await.unwrap().heads;
            if sync::behind(&h, &mine) == (Default::default(), vec![]) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("relay 2 never caught up");
}

// 3 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_are_distinct() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 3, Quota::default()).await;
    let view = ts.view();
    let now = r.now();
    let la = ts.login(&r, 0).await;
    let (mut sa, mut sb) = (MemStore::new(), MemStore::new());
    let a1 = write(&mut ts.devices[0], &view, &mut sa, &note(1), now + 1);
    la.push_change(&a1.claim).await.unwrap();
    let b1 = write(&mut ts.devices[1], &view, &mut sb, &note(2), now + 2);
    la.push_change(&b1.claim).await.unwrap();

    let mut seen = vec![];
    // Not a member: a device of no space.
    let stranger = DeviceKeys::generate();
    let x = forge_change(&stranger, &view, 1, None, Hlc::new(now + 3, 0));
    let e = la.push_change(&x).await.unwrap_err();
    assert_eq!(
        refusal(&e),
        (codes::NOT_AUTHORISED.into(), "not a member".into())
    );
    seen.push(refusal(&e));
    // A stranger cannot even log in.
    let lonely = Device::create_space(DeviceKeys::generate(), "eu", "0.1.0", now)
        .unwrap()
        .0;
    let e = r
        .client()
        .login(&ts.space(), &lonely, now)
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    // Bad signature.
    let a2 = write(&mut ts.devices[0], &view, &mut sa, &note(3), now + 4);
    let mut bad = a2.claim.clone();
    let mut sig: Vec<char> = bad.sig.chars().collect();
    sig[100] = if sig[100] == 'A' { 'B' } else { 'A' };
    bad.sig = sig.into_iter().collect();
    let e = la.push_change(&bad).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::BAD_SIGNATURE));
    seen.push(refusal(&e));
    // Wrong chain link: seq 2 whose prev is not A's first change.
    let wrong = forge_change(
        ts.devices[0].keys(),
        &view,
        2,
        Some(Hash32([9; 32])),
        Hlc::new(now + 5, 0),
    );
    let e = la.push_change(&wrong).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::CHAIN));
    seen.push(refusal(&e));
    // A second change at a filled place (A's seq 1).
    let fork = forge_change(ts.devices[0].keys(), &view, 1, None, Hlc::new(now + 6, 0));
    let e = la.push_change(&fork).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::CHAIN));
    seen.push(refusal(&e));
    // Stamped more than 5 minutes ahead.
    let ahead = forge_change(
        ts.devices[0].keys(),
        &view,
        2,
        Some(a1.id),
        Hlc::new(now + 6 * MINUTE, 0),
    );
    let e = la.push_change(&ahead).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::TOO_FAR_AHEAD));
    seen.push(refusal(&e));
    // The real next change still goes in.
    la.push_change(&a2.claim).await.unwrap();
    // Revoked device past last_ok: A revokes B with last_ok = b1; B's next change is refused.
    let b_id = ts.devices[1].id().clone();
    let tip = b1.tip();
    let v = ts
        .publish_entries(&r, 0, |d, v, now| {
            d.revoke(v, &b_id, Some(tip), now).unwrap()
        })
        .await;
    let b2 = write(&mut ts.devices[1], &view, &mut sb, &note(4), r.now() + 7);
    let e = la.push_change(&b2.claim).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    assert!(refusal(&e).1.contains("last_ok"), "{e}");
    seen.push(refusal(&e));
    assert!(v.device(&b_id).is_some());
    // The revoked device's session is dead.
    let e = r
        .client()
        .login(&ts.space(), &ts.devices[1], r.now())
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    let mut uniq = seen.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(
        uniq.len(),
        seen.len(),
        "every refusal is distinct: {seen:?}"
    );
}

// 4 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn member_line_one_writer_wins_and_back_dated_counter_revoke_is_refused() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 3, Quota::default()).await;
    let v0 = ts.view();
    let now = r.now();
    let (la, lb) = (ts.login(&r, 0).await, ts.login(&r, 1).await);
    // Race: A and B both append on the same head. Exactly one gets in.
    let (s1, s2) = (Sender::generate(), Sender::generate());
    let ea = ts.devices[0]
        .add_sender(&v0, s1.public(), &["booking"], Quota::default(), now)
        .unwrap();
    let eb = ts.devices[1]
        .add_sender(&v0, s2.public(), &["booking"], Quota::default(), now)
        .unwrap();
    let (ra, rb) = tokio::join!(
        la.push_members(std::slice::from_ref(&ea)),
        lb.push_members(std::slice::from_ref(&eb))
    );
    assert!(ra.is_ok() != rb.is_ok(), "exactly one must win");
    let a_won = ra.is_ok();
    let (won, lost) = if a_won {
        (ea.clone(), rb.as_ref().unwrap_err())
    } else {
        (eb.clone(), ra.as_ref().unwrap_err())
    };
    assert_eq!(lost.code(), Some(codes::NOT_HEAD));
    assert_eq!(lost.not_head(), Some(Hash32(won.signed_hash().unwrap())));
    ts.entries.push(won);
    let v1 = ts.view();
    assert_eq!(
        r.client().members(&ts.space()).await.unwrap().head,
        v1.head()
    );
    // The loser re-signs on top and retries.
    let (loser, s) = if a_won { (1, &s2) } else { (0, &s1) };
    let retry = ts.devices[loser]
        .add_sender(&v1, s.public(), &["booking"], Quota::default(), r.now())
        .unwrap();
    let ls = ts.login(&r, loser).await;
    ls.push_members(std::slice::from_ref(&retry)).await.unwrap();
    ts.entries.push(retry);
    let v2 = ts.view();
    assert_eq!(v2.senders.len(), 3);

    // A revokes C. C, on the view before, signs "revoke A" (prev = an older entry); pushed by
    // anyone, it is refused by the line rule.
    let c_id = ts.devices[2].id().clone();
    let a_id = ts.devices[0].id().clone();
    let old = ts.view();
    ts.publish_entries(&r, 0, |d, v, now| d.revoke(v, &c_id, None, now).unwrap())
        .await;
    let counter = ts.devices[2].revoke(&old, &a_id, None, r.now()).unwrap();
    let e = lb.push_members(&counter).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_HEAD));
    // On the current head, C is not active: refused too (and C cannot log in).
    let now_view = ts.view();
    assert!(ts.devices[2]
        .revoke(&now_view, &a_id, None, r.now())
        .is_err());
    assert!(r
        .client()
        .login(&ts.space(), &ts.devices[2], r.now())
        .await
        .is_err());
    let view = r.client().view(&ts.space()).await.unwrap();
    assert!(view.device(&a_id).unwrap().is_active());

    // The 5-minute window on pushed member entries: stale, and too far ahead.
    let v = ts.view();
    let stale = ts.devices[0]
        .add_sender(
            &v,
            Sender::generate().public(),
            &["booking"],
            Quota::default(),
            r.now(),
        )
        .unwrap();
    r.clock.advance(6 * MINUTE);
    let la = ts.login(&r, 0).await;
    let e = la.push_members(&[stale]).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    assert!(refusal(&e).1.contains("stale"), "{e}");
    let ahead = ts.devices[1]
        .add_sender(
            &v,
            Sender::generate().public(),
            &["booking"],
            Quota::default(),
            r.now() + 6 * MINUTE,
        )
        .unwrap();
    let e = la.push_members(&[ahead]).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::TOO_FAR_AHEAD));
}

// 5 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_delivery_quota_ack_and_replay() {
    let r = TestRelay::start().await;
    let quota = Quota {
        per_day: 3,
        bytes_per_day: 10 * 1024 * 1024,
        max_size: 16 * 1024,
    };
    let mut ts = make_space(&r, 2, quota).await;
    let space = ts.space();
    let c = r.client();
    let info = c.info().await.unwrap();
    let b = c.space_box(&space).await.unwrap();
    let deliver = |s: &Sender, payload: &[u8], now: u64| {
        s.deliver(
            &space,
            &b.space_box,
            b.epoch,
            DeliveryId::random(),
            "booking",
            payload,
            now,
        )
        .unwrap()
    };
    let ls = ts.login_sender(&r).await;
    let d1 = deliver(&ts.sender, b"room 12, 2 nights", r.now());
    let out = ls.deliver(&d1).await.unwrap();
    assert_eq!(out.outcome, Outcome::Accepted);
    let rc = verify_receipt(&out.receipt, &info.public).unwrap();
    assert_eq!(rc.deliveries.len(), 1);
    // A sender reads nothing.
    assert_eq!(
        ls.inbox(0, 10).await.unwrap_err().code(),
        Some(codes::NOT_AUTHORISED)
    );
    assert!(ls.pull(0, 10).await.is_err());
    // A member fetches, opens, acks.
    let la = ts.login(&r, 0).await;
    let got = la.inbox(0, 10).await.unwrap().deliveries;
    assert_eq!(got.len(), 1);
    let view = ts.view();
    let opened = ts.devices[0]
        .open_delivery(&view, &got[0].1, r.now())
        .unwrap();
    assert_eq!(opened.payload, b"room 12, 2 nights");
    let ack = ts.devices[0].ack(vec![opened.reference.clone()], r.now());
    assert_eq!(la.ack(&ack).await.unwrap().removed, 1);
    assert!(la.inbox(0, 10).await.unwrap().deliveries.is_empty());
    // Replay of the removed delivery: not taken in again, costs no quota.
    assert_eq!(ls.deliver(&d1).await.unwrap().outcome, Outcome::Duplicate);
    assert!(la.inbox(0, 10).await.unwrap().deliveries.is_empty());
    // Quota per day: 3 a day (1 used).
    for i in 0..2 {
        let d = deliver(&ts.sender, format!("b{i}").as_bytes(), r.now());
        assert_eq!(ls.deliver(&d).await.unwrap().outcome, Outcome::Accepted);
    }
    let e = ls
        .deliver(&deliver(&ts.sender, b"b3", r.now()))
        .await
        .unwrap_err();
    assert_eq!(
        refusal(&e),
        (codes::QUOTA.into(), "deliveries per day".into())
    );
    // Size limit.
    let e = ls
        .deliver(&deliver(&ts.sender, &vec![7u8; 20_000], r.now()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::QUOTA));
    assert!(refusal(&e).1.contains("max_size"));
    // Next day: allowed again (sessions last 10 minutes: log in again).
    r.clock.advance(DAY);
    let ls = ts.login_sender(&r).await;
    assert_eq!(
        ls.deliver(&deliver(&ts.sender, b"next day", r.now()))
            .await
            .unwrap()
            .outcome,
        Outcome::Accepted
    );
    // An unlisted sender cannot log in, nor post through a listed sender's session.
    let stranger = Sender::generate();
    let e = c.login(&space, &stranger, r.now()).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    let e = ls
        .deliver(&deliver(&stranger, b"x", r.now()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    // A removed sender: its open session stops working and it cannot log in.
    let sid = ts.sender.id().clone();
    ts.publish_entry(&r, 0, |d, v, now| d.remove_sender(v, &sid, now).unwrap())
        .await;
    let e = ls
        .deliver(&deliver(&ts.sender, b"late", r.now()))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_AUTHORISED));
    assert!(c.login(&space, &ts.sender, r.now()).await.is_err());
    // Waiting deliveries expire after 30 days.
    let la = ts.login(&r, 0).await;
    assert_eq!(la.inbox(0, 10).await.unwrap().deliveries.len(), 3);
    r.clock.advance(31 * DAY);
    let (expired, _) = r.relay.sweep().unwrap();
    assert_eq!(expired, 3);
    let la = ts.login(&r, 0).await;
    assert!(la.inbox(0, 10).await.unwrap().deliveries.is_empty());
}

// 6 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_tier_round_trip_hash_check_and_gc() {
    use haystash_pieces::SegmentKind as K;
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 1, Quota::default()).await;
    let view = ts.view();
    let mut sa = MemStore::new();
    let la = ts.login(&r, 0).await;
    let mut cs = vec![];
    for i in 0..2 {
        cs.push(write(
            &mut ts.devices[0],
            &view,
            &mut sa,
            &note(i),
            r.now() + 1 + i as u64,
        ));
    }
    la.sync_round(&mut sa, 0, r.now()).await.unwrap();
    let a = &ts.devices[0];
    let seg1 = a.seal_segment(&view, &cs).unwrap();
    let m1 = manifest_for(a, &seg1, K::Changes);
    // Wrong bytes for the manifest: refused.
    let mut tampered = seg1.bytes.clone();
    tampered[40] ^= 1;
    let e = la.put_segment(&tampered, &m1).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::BAD_HASH));
    assert_eq!(
        la.put_segment(&seg1.bytes, &m1).await.unwrap(),
        Outcome::Accepted
    );
    assert_eq!(
        la.put_segment(&seg1.bytes, &m1).await.unwrap(),
        Outcome::Duplicate
    );
    let back = la.segment(&seg1.id).await.unwrap();
    assert_eq!(
        (back.bytes.clone(), back.manifest.clone()),
        (seg1.bytes.clone(), m1.clone())
    );
    assert_eq!(
        a.open_segment(&view, &seg1.id, &back.bytes, &seg1.change_hashes)
            .unwrap()
            .len(),
        2
    );
    // A snapshot after these two changes.
    let mut rep = Replica::new(view.clone(), 1);
    for c in &cs {
        rep.insert(a.open(c).unwrap());
    }
    let (chunks, snap_head) = a.make_snapshot(&view, &rep, 1, 64 * 1024, r.now()).unwrap();
    // The head before its chunks: refused.
    assert_eq!(
        la.put_snapshot_head(&snap_head).await.unwrap_err().code(),
        Some(codes::GAP)
    );
    for ch in &chunks {
        la.put_segment(&ch.bytes, &manifest_for(a, ch, K::SnapshotChunk))
            .await
            .unwrap();
    }
    assert_eq!(
        la.put_snapshot_head(&snap_head).await.unwrap(),
        Outcome::Accepted
    );
    assert_eq!(la.snapshot_head().await.unwrap(), Some(snap_head.clone()));
    // A later change in a second segment, not covered by the snapshot.
    let c3 = write(&mut ts.devices[0], &view, &mut sa, &note(3), r.now() + 10);
    la.push_change(&c3.claim).await.unwrap();
    let a = &ts.devices[0];
    let seg2 = a.seal_segment(&view, std::slice::from_ref(&c3)).unwrap();
    la.put_segment(&seg2.bytes, &manifest_for(a, &seg2, K::Changes))
        .await
        .unwrap();
    // Space head round trip; an older one is refused.
    let snap_id = Hash32(snap_head.signed_hash().unwrap());
    let placed = vec![
        PlacedSegment {
            id: seg1.id,
            placed_epoch: 1,
        },
        PlacedSegment {
            id: seg2.id,
            placed_epoch: 1,
        },
    ];
    let tips = sa.tips().unwrap();
    let older = a.space_head(&view, Some(snap_id), vec![], &tips, r.now());
    let head = a.space_head(&view, Some(snap_id), placed, &tips, r.now() + 1);
    assert_eq!(la.put_space_head(&head).await.unwrap(), Outcome::Accepted);
    assert_eq!(la.space_head().await.unwrap(), Some(head.clone()));
    assert_eq!(
        la.put_space_head(&older).await.unwrap_err().code(),
        Some(codes::STALE_HEAD)
    );
    // gc: lists seg1, seg2 and a chunk of the newest snapshot. Only seg1 is covered.
    let snap_body: haystash_space::snapshot::SnapshotHeadBody =
        serde_json::from_slice(&haystash_core::encoding::unb64(&snap_head.body).unwrap()).unwrap();
    let gc = a.sign_claim(
        KIND_GC,
        &GcBody {
            space: ts.space(),
            segments: vec![seg1.id, seg2.id, chunks[0].id],
            snapshot: snap_body.snapshot,
            at_ms: r.now(),
        },
    );
    // Signed by a sender (not a member): refused.
    let ls = ts.login_sender(&r).await;
    assert!(ls.gc(&gc).await.is_err());
    let out = la.gc(&gc).await.unwrap();
    assert_eq!(out.dropped, vec![seg1.id]);
    assert!(out.kept.contains(&seg2.id) && out.kept.contains(&chunks[0].id));
    assert_eq!(
        la.segment(&seg1.id).await.unwrap_err().code(),
        Some(codes::NOT_FOUND)
    );
    la.segment(&seg2.id).await.unwrap();
    let held: Vec<_> = la
        .segments()
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert!(!held.contains(&seg1.id) && held.contains(&seg2.id));
    // Hot-tier drop: after 30 days, seg2 (listed as placed in the space head) goes.
    r.clock.advance(31 * DAY);
    let (_, dropped) = r.relay.sweep().unwrap();
    assert_eq!(dropped, 1);
}

// 7 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replication_copies_and_refuses_tampered_copies() {
    let (r1, r2) = start_pair().await;
    let mut ts = make_space(&r1, 2, Quota::default()).await;
    let view = ts.view();
    let mut sa = MemStore::new();
    let la = ts.login(&r1, 0).await;
    let c1 = write(&mut ts.devices[0], &view, &mut sa, &note(1), r1.now() + 1);
    la.sync_round(&mut sa, 0, r1.now()).await.unwrap();
    let a = &ts.devices[0];
    let seg = a.seal_segment(&view, std::slice::from_ref(&c1)).unwrap();
    la.put_segment(
        &seg.bytes,
        &manifest_for(a, &seg, haystash_pieces::SegmentKind::Changes),
    )
    .await
    .unwrap();
    let ls = ts.login_sender(&r1).await;
    let b = r1.client().space_box(&ts.space()).await.unwrap();
    let d = ts
        .sender
        .deliver(
            &ts.space(),
            &b.space_box,
            b.epoch,
            DeliveryId::random(),
            "booking",
            b"hi",
            r1.now(),
        )
        .unwrap();
    ls.deliver(&d).await.unwrap();
    // Copy relay 1 → relay 2.
    assert!(r1.relay.replicate_once().await.unwrap() >= 1);
    assert_eq!(r1.relay.replicate_once().await.unwrap(), 0, "nothing new");
    // Device B reads everything from relay 2.
    let v2 = r2.client().view(&ts.space()).await.unwrap();
    assert_eq!(v2.accepted, view.accepted);
    let lb2 = ts.login(&r2, 1).await;
    let mut sb = MemStore::new();
    let round = lb2.sync_round(&mut sb, 0, r2.now()).await.unwrap();
    assert_eq!(round.applied.new_changes.len(), 1);
    assert_eq!(round.applied.new_deliveries.len(), 1);
    assert_eq!(lb2.segment(&seg.id).await.unwrap().bytes, seg.bytes);
    // Relay 2 copies member entries but does not take member writes.
    let e = lb2
        .push_members(&[ts.devices[1]
            .add_sender(
                &view,
                Sender::generate().public(),
                &["x"],
                Quota::default(),
                r2.now(),
            )
            .unwrap()])
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::NOT_MEMBER_RELAY));
    // B's change pushed to relay 2 reaches relay 1.
    write(&mut ts.devices[1], &view, &mut sb, &note(2), r2.now() + 5);
    lb2.sync_round(&mut sb, round.inbox_cursor, r2.now())
        .await
        .unwrap();
    r2.relay.replicate_once().await.unwrap();
    assert_eq!(la.pull(0, 100).await.unwrap().changes.len(), 2);
    // Tampered copies, signed by relay 1's own key: refused by relay 2 and not stored.
    let c2 = write(&mut ts.devices[0], &view, &mut sa, &note(3), r1.now() + 9);
    let mut bad = c2.claim.clone();
    bad.body = haystash_core::encoding::b64(&{
        let mut v = haystash_core::encoding::unb64(&bad.body).unwrap();
        let i = v.len() - 5;
        v[i] ^= 1;
        v
    });
    let stranger = forge_change(
        &DeviceKeys::generate(),
        &view,
        1,
        None,
        Hlc::new(r1.now(), 0),
    );
    let mut seg_bad = seg.bytes.clone();
    seg_bad[50] ^= 1;
    let body = ReplicateBody {
        space: Some(ts.space()),
        changes: vec![bad, stranger],
        segments: vec![la.segment(&seg.id).await.unwrap().manifest],
        at_ms: r1.now(),
        ..Default::default()
    };
    let input = ReplicateIn {
        claim: r1.relay.sign_replica(&body),
        segment_bytes: vec![haystash_relay::wire::Blob(seg_bad)],
    };
    let out = r2.client().replicate(&input).await.unwrap();
    assert_eq!(out.results.len(), 3);
    assert!(
        out.results.iter().all(|x| x.outcome != Outcome::Accepted),
        "{:?}",
        out.results
    );
    assert!(out.results.iter().any(|x| x
        .refusal
        .as_ref()
        .is_some_and(|f| f.code == codes::BAD_HASH)));
    assert_eq!(lb2.pull(0, 100).await.unwrap().changes.len(), 2);
    // A copy signed by a key that is not a peer: refused outright.
    let stranger_relay = TestRelay::start().await;
    let input = ReplicateIn {
        claim: stranger_relay.relay.sign_replica(&body),
        segment_bytes: vec![],
    };
    assert_eq!(
        r2.client().replicate(&input).await.unwrap_err().code(),
        Some(codes::UNAUTHENTICATED)
    );
}

// 8 ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_and_withholding_are_detected_with_behind() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 1, Quota::default()).await;
    let view = ts.view();
    let info = r.client().info().await.unwrap();
    let mut sa = MemStore::new();
    write(&mut ts.devices[0], &view, &mut sa, &note(1), r.now() + 1);
    let la = ts.login(&r, 0).await;
    la.sync_round(&mut sa, 0, r.now()).await.unwrap();
    // Keep an old copy of the relay's data.
    let old_dir = tempfile::tempdir().unwrap();
    let r = r.restart().await;
    copy_dir(&r.dir, old_dir.path()).unwrap();
    let la = ts.login(&r, 0).await;
    for i in 2..4 {
        write(
            &mut ts.devices[0],
            &view,
            &mut sa,
            &note(i),
            r.now() + i as u64,
        );
    }
    la.sync_round(&mut sa, 0, r.now()).await.unwrap();
    let mine = sync::heads(&sa, 0).unwrap();
    let fresh = la.heads().await.unwrap();
    assert_eq!(
        sync::behind(&fresh.heads, &mine),
        (Default::default(), vec![])
    );
    // The same relay, rolled back to the old copy.
    let rolled = TestRelay::start_with(Options {
        dir: Some(old_dir.path().to_path_buf()),
        clock: Some(r.clock.clone()),
        key_seed: Some(r.key_seed),
        ..Default::default()
    })
    .await;
    let lo = ts.login(&rolled, 0).await;
    let old = lo.heads().await.unwrap();
    let (devs, _) = sync::behind(&old.heads, &mine);
    assert_eq!(devs.get(ts.devices[0].id()), Some(&(3, 1)));
    // Its signed heads are evidence of what it served.
    let signed = verify_relay_heads(&old.signed, &info.public).unwrap();
    assert_eq!(signed.heads, old.heads);
}

// 9, 10 -----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_keeps_everything_and_no_plaintext_on_disk() {
    const MARKER: &str = "PLAINTEXT-MARKER-7f3a9c";
    let r = TestRelay::start().await;
    let quota = Quota {
        per_day: 2,
        ..Quota::default()
    };
    let mut ts = make_space(&r, 2, quota).await;
    let view = ts.view();
    let mut sa = MemStore::new();
    let p = Payload::new(vec![RecordOp::set(
        "guests",
        "g1",
        [("name".to_string(), json!(MARKER))],
    )
    .to_value()]);
    let c = write(&mut ts.devices[0], &view, &mut sa, &p, r.now() + 1);
    let la = ts.login(&r, 0).await;
    la.sync_round(&mut sa, 0, r.now()).await.unwrap();
    let a = &ts.devices[0];
    let seg = a.seal_segment(&view, std::slice::from_ref(&c)).unwrap();
    la.put_segment(
        &seg.bytes,
        &manifest_for(a, &seg, haystash_pieces::SegmentKind::Changes),
    )
    .await
    .unwrap();
    let b = r.client().space_box(&ts.space()).await.unwrap();
    let ls = ts.login_sender(&r).await;
    for i in 0..2 {
        let d = ts
            .sender
            .deliver(
                &ts.space(),
                &b.space_box,
                b.epoch,
                DeliveryId::random(),
                "booking",
                format!("{MARKER}-{i}").as_bytes(),
                r.now(),
            )
            .unwrap();
        ls.deliver(&d).await.unwrap();
    }
    let before = la.heads().await.unwrap().heads;

    let r = r.restart().await;
    let la = ts.login(&r, 0).await;
    assert_eq!(la.heads().await.unwrap().heads, before);
    assert_eq!(la.pull(0, 100).await.unwrap().changes.len(), 1);
    assert_eq!(la.inbox(0, 100).await.unwrap().deliveries.len(), 2);
    assert_eq!(la.segment(&seg.id).await.unwrap().bytes, seg.bytes);
    assert_eq!(
        r.client().view(&ts.space()).await.unwrap().accepted,
        view.accepted
    );
    // Quota usage survived: the sender's third delivery today is refused.
    let ls = ts.login_sender(&r).await;
    let d = ts
        .sender
        .deliver(
            &ts.space(),
            &b.space_box,
            b.epoch,
            DeliveryId::random(),
            "booking",
            b"x",
            r.now(),
        )
        .unwrap();
    assert_eq!(ls.deliver(&d).await.unwrap_err().code(), Some(codes::QUOTA));
    // B opens the marker from what the relay served...
    let mut sb = MemStore::new();
    let lb = ts.login(&r, 1).await;
    lb.sync_round(&mut sb, 0, r.now()).await.unwrap();
    let got = sb.changes_after(ts.devices[0].id(), 0, 10).unwrap();
    let opened = ts.devices[1]
        .open(&verify_change(&view, &got[0].claim, false).unwrap())
        .unwrap();
    assert!(serde_json::to_string(&opened.payload)
        .unwrap()
        .contains(MARKER));
    // ...but no file under the relay's data directory contains it.
    let files = all_files(&r.dir);
    assert!(files.len() >= 3, "{files:?}");
    for f in files {
        let bytes = std::fs::read(&f).unwrap();
        assert!(
            !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
            "plaintext in {f:?}"
        );
    }
}

// metering --------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metering_needs_the_operator_key() {
    let r = TestRelay::start().await;
    let mut ts = make_space(&r, 1, Quota::default()).await;
    let view = ts.view();
    let mut sa = MemStore::new();
    write(&mut ts.devices[0], &view, &mut sa, &note(1), r.now() + 1);
    ts.login(&r, 0)
        .await
        .sync_round(&mut sa, 0, r.now())
        .await
        .unwrap();
    let c = r.client();
    let id = r.relay.id().to_string();
    let m = c.meter(&r.operator, &id, None, r.now()).await.unwrap();
    assert_eq!(m.spaces.len(), 1);
    let u = &m.spaces[0];
    assert_eq!(u.space, ts.space());
    assert_eq!(u.changes.count, 1);
    assert!(u.changes.bytes > 4000 && u.member_entries.count == 1);
    let one = c
        .meter(&r.operator, &id, Some(&ts.space()), r.now())
        .await
        .unwrap();
    assert_eq!(one.spaces, m.spaces);
    // Another key, a stale request, or another relay's id: refused.
    let e = c
        .meter(&SigningKey::generate(), &id, None, r.now())
        .await
        .unwrap_err();
    assert_eq!(e.code(), Some(codes::UNAUTHENTICATED));
    assert!(c
        .meter(&r.operator, &id, None, r.now() - 10 * MINUTE)
        .await
        .is_err());
    assert!(c
        .meter(&r.operator, "someone-else", None, r.now())
        .await
        .is_err());
}
