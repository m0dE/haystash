//! Attack tests from the security review (`SECURITY-REVIEW.md`). Each one fails without its
//! fix. All offline; time is a manual clock.

use haystash_coordinator::client::prepare_submit;
use haystash_coordinator::test_util::{TestNet, TestNetConfig};
use haystash_coordinator::types::*;
use haystash_coordinator::Clock;
use haystash_core::crypto::SigningKey;
use haystash_node::auth::{sign_request, AUTH_HEADER, FRESHNESS_MS};
use haystash_node::wire::{routes, RegisterRequest};
use haystash_pieces::coding::Code;
use haystash_pieces::manifest::{Manifest, ManifestInput, SegmentKind};
use haystash_pieces::registry::NodeKind;
use haystash_pieces::{Bytes, H32};

fn small() -> TestNetConfig {
    TestNetConfig {
        operators: 2,
        anchors_per_operator: 4,
        platforms: 2,
        lights_per_platform: 4,
        ..Default::default()
    }
}

fn sealed(size: usize, tag: u8) -> Vec<u8> {
    let key = haystash_core::crypto::random::<32>();
    let plain: Vec<u8> = (0..size)
        .map(|i| (i as u8).wrapping_mul(29) ^ tag)
        .collect();
    let (iv, ct) = haystash_core::crypto::seal(&key, &plain, b"segment");
    let mut out = iv.to_vec();
    out.extend_from_slice(&ct);
    out
}

fn input(net: &TestNet, space: &str) -> ManifestInput {
    ManifestInput {
        space: space.into(),
        kind: SegmentKind::Changes,
        key_epoch: 0,
        change_hashes: vec![],
        sidecar: vec![],
        placed_epoch: net.coordinator().published_epoch(),
    }
}

/// Send `body` to `path` with a ready-made auth header; return the HTTP status.
async fn post_raw(net: &TestNet, path: &str, header: &str, body: &[u8]) -> u16 {
    haystash_core::tls::http_client_builder()
        .build()
        .unwrap()
        .post(format!("{}{path}", net.url()))
        .header(AUTH_HEADER, header)
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// A captured signed request cannot be sent again, sent to another coordinator, or sent
/// long after it was made (or stamped far ahead).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_replayed_stale_and_misaddressed_requests_are_refused() {
    let net = TestNet::start(small()).await.unwrap();
    let sp = net.space(0, "replay");
    let r = net
        .store(&sp, &sealed(20_000, 1), Residency::default())
        .await
        .unwrap();
    let path = format!("/v1/segments/{}/locate", r.blind_id.to_b64());
    let body = serde_json::to_vec(&ReadRequest {
        reader_key: Bytes(sp.member.public().to_vec()),
        grant: None,
    })
    .unwrap();
    let me = net.coordinator().key_id();
    let now = net.clock.now_ms();
    let h = sign_request(&sp.member, &me, "POST", &path, &body, now);
    assert_eq!(post_raw(&net, &path, &h, &body).await, 200);
    assert_eq!(post_raw(&net, &path, &h, &body).await, 401, "replay");
    // Addressed to another coordinator.
    let other = sign_request(&sp.member, "another-coordinator", "POST", &path, &body, now);
    assert_eq!(post_raw(&net, &path, &other, &body).await, 401);
    // Made long ago, or stamped far in the future.
    let old = sign_request(
        &sp.member,
        &me,
        "POST",
        &path,
        &body,
        now - FRESHNESS_MS - 1,
    );
    assert_eq!(post_raw(&net, &path, &old, &body).await, 401);
    let ahead = sign_request(
        &sp.member,
        &me,
        "POST",
        &path,
        &body,
        now + FRESHNESS_MS + 1,
    );
    assert_eq!(post_raw(&net, &path, &ahead, &body).await, 401);
    // An admin route signed by a member key, or by a node key, is refused.
    let tick = sign_request(&sp.member, &me, "POST", "/v1/admin/tick", b"{}", now);
    assert_eq!(post_raw(&net, "/v1/admin/tick", &tick, b"{}").await, 401);
    let tick = sign_request(
        net.anchors[0].core.key(),
        &me,
        "POST",
        "/v1/admin/tick",
        b"{}",
        now,
    );
    assert_eq!(post_raw(&net, "/v1/admin/tick", &tick, b"{}").await, 401);
    // The honest client still works (fresh nonce each time).
    net.client
        .locate(&sp.member, &r.blind_id, None)
        .await
        .unwrap();
    net.client
        .locate(&sp.member, &r.blind_id, None)
        .await
        .unwrap();
}

/// Registration must be signed by the node itself: otherwise anyone holding a node's (public)
/// record and vouch could re-register it with their own address and receive its orders.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_hijacking_an_anchor_address_is_refused() {
    let net = TestNet::start(small()).await.unwrap();
    let a0 = &net.anchors[0];
    let op = &net.operators[0];
    let req = RegisterRequest {
        record: a0.core.record_claim().clone(),
        vouch: haystash_node::test_util::vouch(&a0.core, &op.key),
        url: Some("http://attacker.example:80".into()),
    };
    let body = serde_json::to_vec(&req).unwrap();
    let me = net.coordinator().key_id();
    let attacker = SigningKey::generate();
    let h = sign_request(
        &attacker,
        &me,
        "POST",
        routes::COORD_REGISTER,
        &body,
        net.clock.now_ms(),
    );
    assert_eq!(post_raw(&net, routes::COORD_REGISTER, &h, &body).await, 401);
    // No header at all.
    let status = haystash_core::tls::http_client_builder()
        .build()
        .unwrap()
        .post(format!("{}{}", net.url(), routes::COORD_REGISTER))
        .json(&req)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(status, 401);
    let info = net
        .client
        .nodes()
        .await
        .unwrap()
        .into_iter()
        .find(|n| n.node == a0.id())
        .unwrap();
    assert_eq!(info.url, a0.url, "address unchanged");
    // Even the node itself may only give a plain, short http(s) address.
    let uplink = haystash_node::uplink::Uplink::new(net.url());
    for bad in ["file:///etc/passwd", &format!("http://{}", "a".repeat(600))] {
        let e = uplink
            .register(
                a0.core.key(),
                &RegisterRequest {
                    url: Some(bad.to_string()),
                    ..req.clone()
                },
                net.clock.now_ms(),
            )
            .await
            .unwrap_err();
        assert!(e.to_string().starts_with("400"), "{e}");
    }
}

/// What a node says about itself is stored per node; an oversized report is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_oversized_status_reports_are_refused() {
    let net = TestNet::start(small()).await.unwrap();
    let l = &net.lights[0];
    l.core
        .set_ready_versions((0..10_000).map(|i| format!("v{i}")).collect());
    let e = l.light.as_ref().unwrap().poll_once().await.unwrap_err();
    assert!(e.to_string().starts_with("400"), "{e}");
}

/// The unauthenticated status route must not give a blind id's holder the segment id (from
/// which it could compute the padding of a small segment's data pieces and pass audits while
/// storing nothing) or the customer's platform and billing id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_public_status_does_not_reveal_segment_or_customer() {
    let net = TestNet::start(small()).await.unwrap();
    let sp = net.space(1, "status-leak");
    let r = net
        .store(&sp, &sealed(2_000, 2), Residency::default())
        .await
        .unwrap();
    // The member's own reply has everything.
    assert_eq!(r.status.segment, r.segment);
    assert_eq!(r.status.billing_id, sp.billing_id);
    let st = net.client.status(&r.blind_id).await.unwrap();
    assert_ne!(st.segment, r.segment);
    assert_eq!(st.segment, H32([0; 32]));
    assert!(st.platform.is_empty() && st.billing_id.is_empty());
    let nodes = |s: &SegmentStatus| -> Vec<Option<String>> {
        s.pieces.iter().map(|p| p.node.clone()).collect()
    };
    assert_eq!(nodes(&st), nodes(&r.status), "holders are still public");
}

/// A member may not choose its own erasure code: 1-of-256 would make the coordinator cut and
/// write 256 full copies. Oversized segments are refused before any work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_odd_codes_and_huge_segments_are_refused() {
    let net = TestNet::start(small()).await.unwrap();
    let sp = net.space(0, "odd-code");
    let bytes = sealed(50_000, 3);
    let (m, _) = Manifest::prepare(&bytes, Code { k: 1, n: 256 }, input(&net, &sp.space)).unwrap();
    let req = SubmitRequest {
        grant: sp.grant.clone(),
        manifest: m.sign(&sp.member),
        member_key: Bytes(sp.member.public().to_vec()),
        sealed: Bytes(bytes),
        residency: Residency::default(),
    };
    let e = net
        .client
        .submit_segment(&sp.member, &req)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
    let huge = vec![7u8; haystash_coordinator::coordinator::MAX_SEGMENT_BYTES + 1];
    let req = prepare_submit(
        &sp.member,
        sp.grant.clone(),
        &huge,
        input(&net, &sp.space),
        Residency::default(),
    )
    .unwrap();
    let e = net
        .client
        .submit_segment(&sp.member, &req)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
}

/// A light node that drops its pieces but keeps polling and refuses every audit used to stay
/// "seen" forever: its pieces counted as healthy (offline), were paid for, and were never
/// repaired. It must be declared lost after the loss timeout of missed audits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_polling_but_refusing_audits_ends_in_loss() {
    let net = TestNet::start(small()).await.unwrap();
    let sp = net.space(0, "refuser");
    let r = net
        .store(&sp, &sealed(20_000, 4), Residency::default())
        .await
        .unwrap();
    net.next_epoch().await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let cheat = st
        .pieces
        .iter()
        .filter_map(|p| p.node.clone())
        .find(|n| net.node(n).unwrap().kind() == NodeKind::Light)
        .expect("a light holder");
    // Drop the pieces and the index: every audit is now answered "not held here".
    net.node(&cheat)
        .unwrap()
        .core
        .store()
        .remove(&[r.blind_id])
        .unwrap();
    let mut lost = false;
    for _ in 0..6 {
        let rep = net.next_epoch().await;
        if rep.lost_nodes.contains(&cheat) {
            lost = true;
            break;
        }
    }
    assert!(lost, "a node that never proves its pieces is lost");
    let n = net
        .client
        .nodes()
        .await
        .unwrap()
        .into_iter()
        .find(|n| n.node == cheat)
        .unwrap();
    assert_eq!(n.status, "lost");
}

/// Offered capacity is each node's own word. Light nodes claiming absurd capacity must not
/// crash the coordinator's weekly price round (an overflow panic in every tick).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_absurd_capacity_claims_do_not_crash_ticks() {
    let net = TestNet::start(TestNetConfig {
        light_caps: Some(haystash_node::Caps {
            disk_bytes: u64::MAX / 2 + 1,
            daily_traffic_bytes: u64::MAX / 2,
        }),
        ..small()
    })
    .await
    .unwrap();
    let rep = net.next_epoch().await;
    assert!(!rep.settled.is_empty());
}

/// A coordinator that was down longer than the anchor loss timeout must not, on restart,
/// declare every anchor lost for good: anchors that are up are asked first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_coordinator_outage_does_not_lose_live_anchors() {
    let net = TestNet::start(small()).await.unwrap();
    let anchor_loss = net.coordinator().config().anchor_loss_ms;
    net.clock
        .advance(anchor_loss + 2 * net.coordinator().config().epoch_ms);
    let rep = net.tick().await;
    for a in &net.anchors {
        assert!(
            !rep.lost_nodes.contains(&a.id().to_string()),
            "live anchor {} declared lost after an outage",
            a.id()
        );
    }
}
