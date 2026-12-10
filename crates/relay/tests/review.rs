//! Tests for the relay fixes from the security review (`crates/space/SECURITY-REVIEW.md`). Each
//! one fails on the code before its fix.

use haystash_relay::codes;
use haystash_relay::relay::{
    MAX_NEW_SPACES_PER_MINUTE, MAX_OPEN_CHALLENGES_PER_SPACE, MAX_SESSIONS_PER_CALLER,
};
use haystash_relay::test_util::*;
use haystash_relay::wire::{Outcome, ReplicateBody, ReplicateIn};
use haystash_space::inbox::Quota;
use haystash_space::member::{Device, DeviceKeys};
use std::collections::BTreeMap;

/// A space head stamped far ahead would stay "newest" for ever and block every later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_space_head_from_the_future_is_refused() {
    let r = TestRelay::start().await;
    let ts = make_space(&r, 1, Quota::default()).await;
    let s = ts.login(&r, 0).await;
    let v = ts.view();
    let ahead = ts.devices[0].space_head(&v, None, vec![], &BTreeMap::new(), r.now() + 60 * DAY);
    let e = s.put_space_head(&ahead).await.unwrap_err();
    assert_eq!(e.code(), Some(codes::TOO_FAR_AHEAD), "{e}");
    let ok = ts.devices[0].space_head(&v, None, vec![], &BTreeMap::new(), r.now());
    assert_eq!(s.put_space_head(&ok).await.unwrap(), Outcome::Accepted);
}

/// One space cannot fill the relay-wide challenge table; one caller looping logins only pushes
/// out its own oldest sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn challenges_per_space_and_sessions_per_caller_are_capped() {
    let r = TestRelay::start().await;
    let ts = make_space(&r, 2, Quota::default()).await;
    let space = ts.space();
    for _ in 0..MAX_OPEN_CHALLENGES_PER_SPACE {
        r.relay.challenge(&space).unwrap();
    }
    let e = r.relay.challenge(&space).expect_err("capped");
    assert_eq!(e.code(), codes::QUOTA);
    r.clock.advance(6 * MINUTE);

    let other = ts.login(&r, 1).await;
    let first = ts.login(&r, 0).await;
    for _ in 0..MAX_SESSIONS_PER_CALLER {
        ts.login(&r, 0).await;
    }
    assert!(
        first.heads().await.is_err(),
        "the oldest session of that caller ended"
    );
    other
        .heads()
        .await
        .expect("another caller's session is untouched");
}

/// Anyone may publish a genesis, but only so many new spaces a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_spaces_per_minute_are_capped() {
    let r = TestRelay::start().await;
    let make = || Device::create_space(DeviceKeys::generate(), "eu", "0.1.0", r.now()).unwrap();
    for _ in 0..MAX_NEW_SPACES_PER_MINUTE {
        let (d, g) = make();
        r.relay.publish_genesis(d.space(), &g).unwrap();
    }
    let (d, g) = make();
    let e = r.relay.publish_genesis(d.space(), &g).expect_err("capped");
    assert_eq!(e.code(), codes::QUOTA);
    r.clock.advance(MINUTE);
    r.relay.publish_genesis(d.space(), &g).unwrap();
}

/// Copies from a peer may come from a device that has since retired, never from a revoked one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_cannot_slip_in_a_revoked_devices_claims() {
    let (r1, r2) = start_pair().await;
    let mut ts = make_space(&r1, 3, Quota::default()).await;
    let c_id = ts.devices[2].id().clone();
    ts.publish_entries(&r1, 0, |d, v, now| d.revoke(v, &c_id, None, now).unwrap())
        .await;
    r1.relay.replicate_once().await.unwrap();
    let v = ts.view();
    let head = ts.devices[2].space_head(&v, None, vec![], &BTreeMap::new(), r1.now());
    let body = ReplicateBody {
        space: Some(ts.space()),
        space_heads: vec![head],
        at_ms: r1.now(),
        ..Default::default()
    };
    let input = ReplicateIn {
        claim: r1.relay.sign_replica(&body),
        segment_bytes: vec![],
    };
    let out = r2.client().replicate(&input).await.unwrap();
    assert_eq!(out.results.len(), 1);
    assert_eq!(
        out.results[0].outcome,
        Outcome::Refused,
        "{:?}",
        out.results
    );
}

/// A sender takes the box key from the member line it checked, not from the relay's say-so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verified_space_box_is_the_lines_key() {
    let r = TestRelay::start().await;
    let ts = make_space(&r, 1, Quota::default()).await;
    let b = r.client().verified_space_box(&ts.space()).await.unwrap();
    let v = ts.view();
    assert_eq!(
        (b.epoch, b.space_box.as_slice()),
        (v.epoch, v.current_box())
    );
    let wrong = haystash_space::SpaceId("A".repeat(24));
    assert!(r.client().verified_space_box(&wrong).await.is_err());
}
