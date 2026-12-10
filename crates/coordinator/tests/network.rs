//! End-to-end tests over an in-process network (coordinator + anchors + light nodes).
//! All offline; time is a manual clock.

use haystash_coordinator::test_util::{TestNet, TestNetConfig, TestSpace};
use haystash_coordinator::types::*;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_ledger::commitment;
use haystash_ledger::recount::recount;
use haystash_ledger::PartyId;
use haystash_node::client::AnchorClient;
use haystash_node::test_util::{start_anchor_standalone, NodeOpts};
use haystash_node::wire::{StoreOrder, StoreOutcome, StorePiece, KIND_STORE_ORDER};
use haystash_node::Caps;
use haystash_pieces::audit::{check_fault, AuditParams};
use haystash_pieces::coding::{cut, Code};
use haystash_pieces::deletion::open_receipt;
use haystash_pieces::hash::claim_hash;
use haystash_pieces::manifest::Manifest;
use haystash_pieces::placement::{check_caps, SpreadParams};
use haystash_pieces::registry::{ListEntry, NodeKind, NodeStatus};
use haystash_pieces::repair::Health;
use haystash_pieces::{Bytes, PieceDescriptor};
use std::collections::BTreeMap;

/// Seal `plain` with haystash-core (AES-256-GCM under a random key): what a device sends.
fn seal(plain: &[u8]) -> Vec<u8> {
    let key = haystash_core::crypto::random::<32>();
    let (iv, ct) = haystash_core::crypto::seal(&key, plain, b"segment");
    let mut out = iv.to_vec();
    out.extend_from_slice(&ct);
    out
}

fn sealed_segment(size: usize, tag: u8) -> Vec<u8> {
    let plain: Vec<u8> = (0..size)
        .map(|i| (i as u8).wrapping_mul(31) ^ tag)
        .collect();
    seal(&plain)
}

/// `(index, node)` of healthy pieces.
fn holders(st: &SegmentStatus) -> Vec<(u16, String)> {
    st.pieces
        .iter()
        .filter(|p| p.state.piece_state().is_healthy())
        .filter_map(|p| p.node.clone().map(|n| (p.index, n)))
        .collect()
}

async fn store_one(net: &TestNet, sp: &TestSpace, sealed: &[u8]) -> SubmitReply {
    net.store(sp, sealed, Residency::default())
        .await
        .expect("submit")
}

fn descriptor(loc: &Located, index: u16) -> PieceDescriptor {
    let m = Manifest::open(
        &loc.manifest,
        &VerifyKey::from_bytes(&loc.member_key.0).unwrap(),
    )
    .unwrap();
    m.descriptor(index).unwrap()
}

// 1 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_across_30_nodes_and_restore_from_any_10() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let sp = net.space(0, "hotel-a");
    let sealed = sealed_segment(150_000, 1);
    let r = store_one(&net, &sp, &sealed).await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let hs = holders(&st);
    assert_eq!(hs.len(), 30);
    assert_eq!(st.health.healthy, 30);
    assert!(st.pieces.iter().all(|p| p.state == SlotState::Ok), "{st:?}");
    let nodes: std::collections::BTreeSet<_> = hs.iter().map(|h| h.1.clone()).collect();
    assert_eq!(nodes.len(), 30, "one piece per node");
    let lights: Vec<&(u16, String)> = hs
        .iter()
        .filter(|h| net.node(&h.1).unwrap().kind() == NodeKind::Light)
        .collect();
    let platforms: std::collections::BTreeSet<_> = lights
        .iter()
        .map(|h| net.node(&h.1).unwrap().core.record().platform.clone())
        .collect();
    assert!(lights.len() >= 10 && platforms.len() >= 3, "{lights:?}");

    // Everything.
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
    // Exactly 10 chosen holders, mostly light nodes relayed through the coordinator.
    let mut chosen: Vec<String> = lights.iter().take(7).map(|h| h.1.clone()).collect();
    chosen.extend(
        hs.iter()
            .filter(|h| net.node(&h.1).unwrap().kind() == NodeKind::Anchor)
            .take(3)
            .map(|h| h.1.clone()),
    );
    let exclude: Vec<String> = nodes
        .iter()
        .filter(|n| !chosen.contains(n))
        .cloned()
        .collect();
    assert_eq!(exclude.len(), 20);
    assert_eq!(net.fetch(&sp, &r.blind_id, exclude).await.unwrap(), sealed);
    // Nine are not enough.
    let mut exclude9: Vec<String> = nodes
        .iter()
        .filter(|n| !chosen.contains(n))
        .cloned()
        .collect();
    exclude9.push(chosen[0].clone());
    let opts = haystash_coordinator::client::FetchOptions {
        exclude: exclude9,
        timeout: std::time::Duration::from_millis(300),
        ..Default::default()
    };
    assert!(net
        .client
        .fetch_segment(&sp.member, &r.blind_id, &opts)
        .await
        .is_err());
}

// 2 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spread_rule_holds_and_too_few_nodes_is_under_spread() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let sp = net.space(1, "hotel-b");
    let r = store_one(&net, &sp, &sealed_segment(60_000, 2)).await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let list = net.client.epoch_list(r.placed_epoch).await.unwrap().list;
    let entries: Vec<ListEntry> = holders(&st)
        .iter()
        .map(|h| list.get(&h.1).unwrap().clone())
        .collect();
    let refs: Vec<&ListEntry> = entries.iter().collect();
    assert!(
        check_caps(&refs, &SpreadParams::default()).is_empty(),
        "{:?}",
        check_caps(&refs, &SpreadParams::default())
    );
    assert!(!st.under_spread && st.breaches.is_empty() && st.unsatisfiable.is_empty());
    let mut per_group: BTreeMap<&str, usize> = BTreeMap::new();
    let mut per_site: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &entries {
        *per_group.entry(&e.group).or_default() += 1;
        if let Some(s) = &e.site {
            *per_site.entry(s).or_default() += 1;
        }
    }
    assert!(per_group.values().all(|&n| n <= 6));
    assert!(per_site.values().all(|&n| n <= 1));
    let anchors = entries
        .iter()
        .filter(|e| e.kind == NodeKind::Anchor)
        .count();
    assert!(anchors >= 6);
    // Indices 0..6 are on anchors.
    for p in st.pieces.iter().filter(|p| p.index < 6) {
        assert_eq!(p.kind, Some(NodeKind::Anchor));
    }
    // The space's own site never holds its pieces: a grant naming a light node's site.
    let p0 = &net.platforms[0];
    let own_site = net.lights[0].core.record().site.clone().unwrap();
    let member = SigningKey::generate();
    let grant = haystash_coordinator::client::CoordinatorClient::grant_for(
        &p0.key,
        &p0.id,
        "bill-own",
        "own-space",
        &member,
        Some(own_site),
    );
    let own = TestSpace {
        space: "own-space".into(),
        platform: p0.id.clone(),
        billing_id: "bill-own".into(),
        site: None,
        member,
        grant,
    };
    let r2 = store_one(&net, &own, &sealed_segment(30_000, 3)).await;
    let st2 = net.client.status(&r2.blind_id).await.unwrap();
    assert!(!holders(&st2).iter().any(|h| h.1 == net.lights[0].id()));
    drop(net);

    // One operator and one platform: everything is stored, and reported under-spread.
    let small = TestNet::start(TestNetConfig {
        operators: 1,
        anchors_per_operator: 8,
        platforms: 1,
        lights_per_platform: 24,
        ..Default::default()
    })
    .await
    .unwrap();
    let sp = small.space(0, "lonely");
    let sealed = sealed_segment(40_000, 4);
    let r = store_one(&small, &sp, &sealed).await;
    assert!(r.placement.is_under_spread());
    let st = small.client.status(&r.blind_id).await.unwrap();
    assert!(st.under_spread);
    assert!(st
        .unsatisfiable
        .contains(&haystash_pieces::placement::Cap::Group));
    assert_eq!(holders(&st).len(), 30, "all pieces still placed");
    assert_eq!(small.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
}

// 3 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audits_pass_prove_faults_and_time_out_silence() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let sp = net.space(0, "hotel-c");
    let r = store_one(&net, &sp, &sealed_segment(80_000, 5)).await;
    let e1 = net.next_epoch().await;
    let epoch = e1.epoch;
    let (pass, fail, _timeout, open) = net.coordinator().audit_counts(epoch).unwrap();
    assert!(pass >= 30, "every holder is audited: {pass}");
    assert_eq!((fail, open), (0, 0));
    assert!(net.client.faults(None).await.unwrap().is_empty());

    let st = net.client.status(&r.blind_id).await.unwrap();
    let hs = holders(&st);
    let kind = |id: &str| net.node(id).unwrap().kind();
    let (ia, anchor) = hs
        .iter()
        .find(|h| kind(&h.1) == NodeKind::Anchor)
        .unwrap()
        .clone();
    let mut lh = hs.iter().filter(|h| kind(&h.1) == NodeKind::Light);
    let (il, lossy) = lh.next().unwrap().clone();
    let (_, silent) = lh.next().unwrap().clone();
    assert!(net.node(&anchor).unwrap().corrupt_piece(&r.blind_id, ia));
    assert!(net.node(&lossy).unwrap().lose_piece(&r.blind_id, il));
    net.node(&silent).unwrap().go_dark();

    let e2 = net.next_epoch().await;
    assert_eq!(e2.audits_failed, 1, "the anchor answered wrong at once");
    let e3 = net.next_epoch().await;
    assert!(e3.audit_timeouts >= 1);

    let faults = net.client.faults(None).await.unwrap();
    let loc = net
        .client
        .locate(&sp.member, &r.blind_id, None)
        .await
        .unwrap();
    let checker = VerifyKey::from_bytes(&net.client.info().await.unwrap().public_key.0).unwrap();
    let provable: Vec<&FaultRecord> = faults.iter().filter(|f| f.provable).collect();
    let mut proven: Vec<String> = provable.iter().map(|f| f.node.clone()).collect();
    proven.sort();
    proven.dedup();
    let mut want = vec![anchor.clone(), lossy.clone()];
    want.sort();
    assert_eq!(
        proven, want,
        "only the nodes that dropped or corrupted a piece"
    );
    for f in &faults {
        let node = VerifyKey::from_bytes(net.node(&f.node).unwrap().core.key().public()).unwrap();
        let beacon = net.client.epoch_list(f.epoch).await.unwrap().beacon;
        let checked = check_fault(
            &f.evidence,
            &checker,
            &node,
            &descriptor(&loc, f.index),
            &beacon,
            &AuditParams::default(),
        )
        .expect("evidence checks out against the beacon and the manifest");
        assert_eq!(checked.provable, f.provable);
        if f.node == silent {
            assert!(!f.provable, "silence is a timeout, not a fault");
        }
    }
    assert!(faults.iter().any(|f| f.node == silent && !f.provable));
    let st = net.client.status(&r.blind_id).await.unwrap();
    let state = |i: u16| st.pieces.iter().find(|p| p.index == i).unwrap().state;
    assert_eq!(state(ia), SlotState::Corrupt);
    assert_eq!(state(il), SlotState::Corrupt);
}

// 4 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repair_after_losing_nine_and_unrecoverable_after_21() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let sp = net.space(2, "hotel-d");
    let sealed = sealed_segment(120_000, 6);
    let r = store_one(&net, &sp, &sealed).await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let hs = holders(&st);
    let kind = |id: &str| net.node(id).unwrap().kind();
    let mut victims: Vec<String> = hs
        .iter()
        .filter(|h| kind(&h.1) == NodeKind::Anchor)
        .take(3)
        .map(|h| h.1.clone())
        .collect();
    victims.extend(
        hs.iter()
            .filter(|h| kind(&h.1) == NodeKind::Light)
            .take(6)
            .map(|h| h.1.clone()),
    );
    for v in &victims {
        net.node(v).unwrap().kill();
    }
    let mut repaired = false;
    let mut lowest = 30;
    for _ in 0..6 {
        let rep = net.next_epoch().await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let st = net.client.status(&r.blind_id).await.unwrap();
        lowest = lowest.min(st.health.healthy);
        if rep.repaired.contains(&r.blind_id) {
            repaired = true;
            break;
        }
    }
    assert!(repaired, "repair ran on tick");
    let st = net.client.status(&r.blind_id).await.unwrap();
    assert_eq!(st.health.healthy, 30, "{st:?}");
    assert_eq!(st.health.health, Health::Healthy);
    assert!(st.recuts >= 1);
    assert!(holders(&st).iter().all(|h| !victims.contains(&h.1)));
    assert_eq!(
        net.coordinator().recuts(&r.blind_id).unwrap().len() as u32,
        st.recuts
    );
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);

    // Kill 21 of the current holders: the segment cannot be rebuilt, and that is reported.
    let hs = holders(&st);
    for h in hs.iter().take(21) {
        net.node(&h.1).unwrap().kill();
    }
    let mut unrecoverable = false;
    for _ in 0..5 {
        let rep = net.next_epoch().await;
        if rep.unrecoverable.contains(&r.blind_id) {
            unrecoverable = true;
            break;
        }
    }
    assert!(unrecoverable);
    let st = net.client.status(&r.blind_id).await.unwrap();
    assert_eq!(st.health.health, Health::Unrecoverable);
    let opts = haystash_coordinator::client::FetchOptions {
        timeout: std::time::Duration::from_millis(300),
        ..Default::default()
    };
    assert!(net
        .client
        .fetch_segment(&sp.member, &r.blind_id, &opts)
        .await
        .is_err());
}

// 5 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn light_nodes_work_without_listening_and_caps_hold() {
    let net = TestNet::start(TestNetConfig {
        operators: 2,
        anchors_per_operator: 6,
        platforms: 3,
        lights_per_platform: 8,
        light_caps: Some(Caps {
            disk_bytes: 4096,
            daily_traffic_bytes: 1_000_000,
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    // No light node has an address, anywhere.
    for l in &net.lights {
        assert!(l.url.is_none());
    }
    for n in net.client.nodes().await.unwrap() {
        assert_eq!(n.url.is_some(), n.kind == NodeKind::Anchor);
    }
    // A light node offering an address is refused.
    let l0 = &net.lights[0];
    let bad = haystash_node::uplink::Uplink::new(net.url())
        .register(
            l0.core.key(),
            &haystash_node::wire::RegisterRequest {
                record: l0.core.record_claim().clone(),
                vouch: haystash_node::test_util::vouch(&l0.core, &net.platforms[0].key),
                url: Some("http://127.0.0.1:1".into()),
            },
            l0.core.now_ms(),
        )
        .await;
    assert!(bad.is_err());

    // A tiny segment: 4 KB pieces fill each light node's 4 KB disk.
    let sp = net.space(0, "hotel-e");
    let sealed = sealed_segment(10_000, 7);
    let r = store_one(&net, &sp, &sealed).await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let light_holders: Vec<String> = holders(&st)
        .into_iter()
        .filter(|h| net.node(&h.1).unwrap().kind() == NodeKind::Light)
        .map(|h| h.1)
        .collect();
    assert!(!light_holders.is_empty());
    for id in &light_holders {
        let n = net.node(id).unwrap();
        assert!(n.core.status().full);
    }
    // Light holders answer audits through their polls.
    let rep = net.next_epoch().await;
    let (pass, fail, _, open) = net.coordinator().audit_counts(rep.epoch).unwrap();
    assert!(pass >= 30 && fail == 0 && open == 0);
    // ...and serve pieces through the coordinator.
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
    // Full nodes are published as Full and get nothing new.
    let list = net.client.epoch_list(rep.epoch).await.unwrap().list;
    for id in &light_holders {
        assert_eq!(list.get(id).unwrap().status, NodeStatus::Full);
    }
    let sp2 = net.space(1, "hotel-f");
    let r2 = store_one(&net, &sp2, &sealed_segment(10_000, 8)).await;
    let st2 = net.client.status(&r2.blind_id).await.unwrap();
    for h in holders(&st2) {
        assert!(!light_holders.contains(&h.1));
    }
}

// 6 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_pieces_and_wrong_manifests_are_refused() {
    // A node handed a piece that does not match its root refuses it.
    let coord = SigningKey::generate();
    let anchor = start_anchor_standalone(
        VerifyKey::from_bytes(coord.public()).unwrap(),
        NodeOpts::new("op-x"),
    )
    .await
    .unwrap();
    let c = cut(&sealed_segment(20_000, 9), Code::DEFAULT).unwrap();
    let desc = PieceDescriptor {
        blind_id: haystash_pieces::manifest::blind_id(&c.layout.segment_hash),
        index: 3,
        root: c.layout.roots[3],
        piece_size: c.layout.piece_size,
    };
    let order = |d: PieceDescriptor| {
        Claim::sign(
            &coord,
            KIND_STORE_ORDER,
            &StoreOrder {
                node: anchor.id().into(),
                piece: d,
                placed_epoch: 0,
                recut: None,
            },
        )
    };
    let client = AnchorClient::new(anchor.url.clone().unwrap()).with_auth(
        coord.clone(),
        haystash_node::clock::system(),
        anchor.id(),
    );
    let reply = client
        .store(&StorePiece {
            order: order(desc),
            bytes: Bytes(c.pieces[4].clone()),
        })
        .await
        .unwrap();
    assert!(matches!(reply.outcome, StoreOutcome::Refused { .. }));
    assert!(!anchor.holds(&desc.blind_id, 3));
    let ok = client
        .store(&StorePiece {
            order: order(desc),
            bytes: Bytes(c.pieces[3].clone()),
        })
        .await
        .unwrap();
    assert_eq!(ok.outcome, StoreOutcome::Stored);
    assert_eq!(
        client.get_piece(&desc.blind_id, 3).await.unwrap(),
        c.pieces[3]
    );

    // A coordinator handed a manifest that does not match the bytes refuses it.
    let net = TestNet::start(TestNetConfig {
        operators: 2,
        anchors_per_operator: 4,
        platforms: 2,
        lights_per_platform: 4,
        ..Default::default()
    })
    .await
    .unwrap();
    let sp = net.space(0, "hotel-g");
    let input = || haystash_pieces::manifest::ManifestInput {
        space: sp.space.clone(),
        kind: haystash_pieces::manifest::SegmentKind::Changes,
        key_epoch: 0,
        change_hashes: vec![],
        sidecar: vec![],
        placed_epoch: net.coordinator().published_epoch(),
    };
    let sealed = sealed_segment(20_000, 10);
    let mut req = haystash_coordinator::client::prepare_submit(
        &sp.member,
        sp.grant.clone(),
        &sealed,
        input(),
        Residency::default(),
    )
    .unwrap();
    let good = req.clone();
    req.sealed = Bytes(sealed_segment(20_000, 11));
    let e = net
        .client
        .submit_segment(&sp.member, &req)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
    // Manifest signed by someone else than the member key presented.
    let other = SigningKey::generate();
    let mut req = good.clone();
    req.manifest = Manifest::open(
        &good.manifest,
        &VerifyKey::from_bytes(sp.member.public()).unwrap(),
    )
    .unwrap()
    .sign(&other);
    let e = net
        .client
        .submit_segment(&sp.member, &req)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(400), "{e}");
    // Request signed by a key that is not the member's.
    let e = net.client.submit_segment(&other, &good).await.unwrap_err();
    assert_eq!(e.status(), Some(401), "{e}");
    // Grant for another space.
    let mut req = good.clone();
    let mut m = Manifest::open(
        &good.manifest,
        &VerifyKey::from_bytes(sp.member.public()).unwrap(),
    )
    .unwrap();
    m.space = "someone-else".into();
    req.manifest = m.sign(&sp.member);
    let e = net
        .client
        .submit_segment(&sp.member, &req)
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(403), "{e}");
    // The good one is accepted.
    net.client.submit_segment(&sp.member, &good).await.unwrap();
}

// 7 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deletion_produces_receipts_and_pieces_are_gone() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let sp = net.space(3, "hotel-h");
    let r = store_one(&net, &sp, &sealed_segment(50_000, 12)).await;
    let st = net.client.status(&r.blind_id).await.unwrap();
    let hs = holders(&st);
    for (i, n) in &hs {
        assert!(net.node(n).unwrap().holds(&r.blind_id, *i));
    }
    // A delete request not signed by the member is refused.
    let stranger = SigningKey::generate();
    let body = DeleteBody {
        space: sp.space.clone(),
        segments: vec![r.segment],
    };
    let forged = Claim::sign(&stranger, KIND_GC, &body);
    let e = net
        .client
        .delete(
            &stranger,
            &DeleteSubmit {
                request: forged,
                member_key: Bytes(stranger.public().to_vec()),
                grant: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(e.status(), Some(403));

    let request = Claim::sign(&sp.member, KIND_GC, &body);
    let d = net
        .client
        .delete(
            &sp.member,
            &DeleteSubmit {
                request: request.clone(),
                member_key: Bytes(sp.member.public().to_vec()),
                grant: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(d.request, claim_hash(&request));
    net.pump().await;
    let d = net.client.deletion(&d.request).await.unwrap();
    assert!(d.missing.is_empty(), "{:?}", d.missing);
    assert_eq!(d.receipts.len(), 30);
    for rc in &d.receipts {
        let node = net.node(&rc.signer).unwrap();
        let vk = VerifyKey::from_bytes(node.core.key().public()).unwrap();
        let rec = open_receipt(rc, &vk, &request).unwrap();
        assert_eq!(rec.blind_ids, vec![r.blind_id]);
    }
    for (i, n) in &hs {
        assert!(!net.node(n).unwrap().holds(&r.blind_id, *i));
    }
    assert!(net.fetch(&sp, &r.blind_id, vec![]).await.is_err());
    // No more audits for it.
    let rep = net.next_epoch().await;
    assert_eq!(rep.audits_issued, 0);
}

// 8 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metering_settles_recounts_and_proves_payouts() {
    let net = TestNet::start(TestNetConfig::default()).await.unwrap();
    let a = net.space(0, "hotel-i");
    let b = net.space(1, "hotel-j");
    store_one(&net, &a, &sealed_segment(1_000_000, 13)).await;
    store_one(&net, &b, &sealed_segment(1_000_000, 14)).await;
    let mut settled = vec![];
    for _ in 0..3 {
        let rep = net.next_epoch().await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        settled.extend(rep.settled);
    }
    let epoch = *settled.last().unwrap();
    let rec = net.client.settlement(epoch).await.unwrap();
    rec.report.verify_integrity().unwrap();
    assert_eq!(rec.input.usage.len(), 2);
    assert!(rec.report.totals.consumed_gross.as_micros() > 0);
    let params = net.coordinator().ledger().params().settlement.clone();
    let rc = recount(&rec.report, &rec.input, &rec.terms, &rec.prices, &params).unwrap();
    assert!(rc.exact(), "{rc:?}");
    assert!(
        rc.metering_mismatches.is_empty(),
        "{:?}",
        rc.metering_mismatches
    );
    // An operator's payout line and its proof against the published root.
    let mut found = None;
    for op in &net.operators {
        if let Ok(p) = net
            .client
            .payout_proof(epoch, &PartyId::operator(&op.id))
            .await
        {
            found = Some(p);
            break;
        }
    }
    let p = found.expect("an operator was paid");
    assert!(p.line.amount.as_micros() > 0, "{:?}", p.line);
    assert_eq!(p.payout_root, rec.report.payout_root);
    assert!(commitment::verify(&p.payout_root, epoch, &p.line, &p.proof));
    let mut forged = p.line.clone();
    forged.amount = haystash_ledger::Usd(forged.amount.as_micros() + 1);
    assert!(!commitment::verify(
        &p.payout_root,
        epoch,
        &forged,
        &p.proof
    ));
    // Light nodes earned for their platforms; the ledger booked every settled epoch.
    assert!(rec.report.totals.light_node_earned.as_micros() > 0);
    let ledger = net.coordinator().ledger();
    ledger.verify().unwrap();
    assert!(ledger.settled_charges().iter().any(|c| c.epoch == epoch));
}

// 9 ------------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coordinator_restart_keeps_registry_placements_and_health() {
    let mut net = TestNet::start(TestNetConfig {
        operators: 3,
        anchors_per_operator: 4,
        platforms: 3,
        lights_per_platform: 6,
        ..Default::default()
    })
    .await
    .unwrap();
    let sp = net.space(0, "hotel-k");
    let sealed = sealed_segment(70_000, 15);
    let r = store_one(&net, &sp, &sealed).await;
    net.next_epoch().await;
    let nodes = net.client.nodes().await.unwrap();
    let st = net.client.status(&r.blind_id).await.unwrap();
    let epoch = net.coordinator().published_epoch();
    let key = net.coordinator().key_id();
    let charges = net.coordinator().ledger().settled_charges().to_vec();
    assert!(!charges.is_empty());
    net.restart_coordinator().await.unwrap();
    assert_eq!(
        net.coordinator().ledger().settled_charges(),
        &charges[..],
        "ledger replayed"
    );
    assert_eq!(net.coordinator().key_id(), key);
    assert_eq!(net.coordinator().published_epoch(), epoch);
    assert_eq!(net.client.nodes().await.unwrap(), nodes);
    assert_eq!(net.client.status(&r.blind_id).await.unwrap(), st);
    let rep = net.next_epoch().await;
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
    assert!(net.client.settlement(epoch).await.is_ok());
}

// 10 -----------------------------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_plaintext_anywhere_on_disk() {
    let net = TestNet::start(TestNetConfig {
        operators: 3,
        anchors_per_operator: 4,
        platforms: 3,
        lights_per_platform: 6,
        ..Default::default()
    })
    .await
    .unwrap();
    let marker = b"GUEST-NAME-MARKER-9f2c71";
    let mut plain = Vec::new();
    while plain.len() < 120_000 {
        plain.extend_from_slice(marker);
        plain.extend_from_slice(b" room 12, card ending 4242; ");
    }
    let sealed = seal(&plain);
    assert!(!contains(&sealed, marker));
    let sp = net.space(0, "hotel-l");
    let r = store_one(&net, &sp, &sealed).await;
    net.next_epoch().await;
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
    let mut dirs = vec![net.coord.dir.clone()];
    dirs.extend(net.nodes().map(|n| n.data_dir().to_path_buf()));
    let mut files = 0;
    for d in dirs {
        for f in walk(&d) {
            files += 1;
            let bytes = std::fs::read(&f).unwrap();
            assert!(!contains(&bytes, marker), "plaintext in {}", f.display());
            assert!(
                !contains(&bytes, b"room 12, card"),
                "plaintext in {}",
                f.display()
            );
        }
    }
    assert!(files > 30);
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn walk(d: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(d) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

// Admin and release signalling ------------------------------------------------------------------
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_loss_rollout_hold_and_version_signals() {
    let net = TestNet::start(TestNetConfig {
        operators: 3,
        anchors_per_operator: 4,
        platforms: 3,
        lights_per_platform: 6,
        ..Default::default()
    })
    .await
    .unwrap();
    let sp = net.space(0, "hotel-m");
    let sealed = sealed_segment(40_000, 16);
    let r = store_one(&net, &sp, &sealed).await;
    // Rollout: 4 slots at once is fine, 5 waits for a full audit cycle.
    let admin = &net.coord.admin;
    let set = |n: u16| SetRollout {
        version: "9.9.9".into(),
        open_slots: n,
    };
    net.client.set_rollout(admin, &set(4)).await.unwrap();
    let e = net.client.set_rollout(admin, &set(5)).await.unwrap_err();
    assert_eq!(e.status(), Some(403));
    net.next_epoch().await;
    net.client.set_rollout(admin, &set(15)).await.unwrap();
    net.pump().await;
    // Nodes see the rollout in their polls; only nodes in open slots may move.
    for l in &net.lights {
        assert_eq!(l.core.rollout().unwrap().open_slots, 15);
    }
    // Readiness signals.
    for l in net.lights.iter().take(3) {
        l.core.set_ready_versions(vec!["9.9.9".into()]);
    }
    net.pump().await;
    let v = net.client.version_readiness("9.9.9").await.unwrap();
    assert_eq!(v.nodes_ready, 3);
    // A whole platform fails at once: mark it lost, repair starts on the next tick.
    let gone = net
        .client
        .mark_group_lost(admin, &net.platforms[0].id)
        .await
        .unwrap();
    assert_eq!(gone.nodes.len(), 6);
    for id in &gone.nodes {
        net.node(id).unwrap().kill();
    }
    let st = net.client.status(&r.blind_id).await.unwrap();
    let lost = st
        .pieces
        .iter()
        .filter(|p| p.state == SlotState::Lost)
        .count();
    assert!(lost >= 1, "the platform held some pieces");
    // Losing ≤ 6 pieces stays above the repair point; the segment still restores.
    assert_eq!(net.fetch(&sp, &r.blind_id, vec![]).await.unwrap(), sealed);
    let not_admin = SigningKey::generate();
    assert!(net
        .client
        .mark_group_lost(&not_admin, "op-0")
        .await
        .is_err());
}
