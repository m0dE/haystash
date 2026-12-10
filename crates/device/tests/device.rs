//! End-to-end tests of the member device against an in-process relay, gate, escrow and cold
//! tier. All offline, manual clock. Numbers refer to the build brief's test list.

use haystash_core::custody::Wrap;
use haystash_core::Secret;
use haystash_device::recovery::{self, Via};
use haystash_device::test_util::{all_files, copy_dir, TestNet, DAY};
use haystash_device::{DeviceError, DeviceNode, Event, Joining, RestoreFrom, INBOX};
use haystash_relay::test_util::{Options, TestRelay};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::time::Duration;

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn sync_all(ds: &[&DeviceNode]) {
    for _ in 0..2 {
        for d in ds {
            d.sync().await.expect("sync");
        }
    }
}

fn inbox_events(rx: &mut tokio::sync::broadcast::Receiver<(u64, Event)>) -> Vec<String> {
    let mut out = vec![];
    while let Ok((_, e)) = rx.try_recv() {
        if let Event::Inbox { key, .. } = e {
            out.push(key);
        }
    }
    out
}

// 1 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_converge_per_field_and_live() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    a.put("rooms", "101", obj(json!({"name": "Sea view", "floor": 1})))
        .unwrap();
    b.put("rooms", "102", obj(json!({"name": "Garden", "floor": 0})))
        .unwrap();
    sync_all(&[a, b]).await;
    assert_eq!(a.get("rooms", "102"), b.get("rooms", "102"));
    assert_eq!(a.list("rooms", None).len(), 2);
    assert_eq!(a.state_hash(), b.state_hash());

    // Concurrent edits of different fields of one record: both survive.
    a.patch("rooms", "101", obj(json!({"price": 120}))).unwrap();
    b.patch("rooms", "101", obj(json!({"clean": true})))
        .unwrap();
    sync_all(&[a, b]).await;
    let r = a.get("rooms", "101").unwrap();
    assert_eq!(
        (r["price"].clone(), r["clean"].clone()),
        (json!(120), json!(true))
    );
    assert_eq!(a.get("rooms", "101"), b.get("rooms", "101"));

    // The same field: last writer wins, identically on both.
    a.patch("rooms", "101", obj(json!({"name": "A"}))).unwrap();
    b.patch("rooms", "101", obj(json!({"name": "B"}))).unwrap();
    sync_all(&[a, b]).await;
    let (na, nb) = (
        a.get("rooms", "101").unwrap()["name"].clone(),
        b.get("rooms", "101").unwrap()["name"].clone(),
    );
    assert_eq!(na, nb);
    assert_eq!(a.state_hash(), b.state_hash());

    // Filter and delete.
    assert_eq!(a.list("rooms", Some(("floor", &json!(0)))).len(), 1);
    a.delete("rooms", "102").unwrap();
    sync_all(&[a, b]).await;
    assert!(b.get("rooms", "102").is_none());

    // Live: b runs the background loop (long-poll); a's write arrives without b asking.
    let mut rx = b.subscribe();
    let task = b.spawn_sync();
    tokio::time::sleep(Duration::from_millis(200)).await;
    a.put("rooms", "103", obj(json!({"name": "Live"}))).unwrap();
    a.sync().await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok((_, Event::Record { id, .. })) = rx.recv().await {
                if id == "103" {
                    return;
                }
            }
        }
    })
    .await;
    b.shutdown();
    let _ = task.await;
    assert!(got.is_ok(), "live update did not arrive");
    assert_eq!(b.get("rooms", "103").unwrap()["name"], json!("Live"));
}

// 2 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_writes_go_out_on_reconnect() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    let relays = a.config().relays;
    a.set_relays(vec!["http://127.0.0.1:9".into()]).unwrap();
    for i in 0..3 {
        a.put("notes", &format!("n{i}"), obj(json!({"text": i})))
            .unwrap();
    }
    assert!(matches!(a.sync().await, Err(DeviceError::Offline)));
    assert!(a.warnings().iter().any(|w| w.kind == "relay-down"));
    assert_eq!(a.list("notes", None).len(), 3, "local writes apply at once");
    a.set_relays(relays).unwrap();
    sync_all(&[a, b]).await;
    assert_eq!(b.list("notes", None).len(), 3);
    assert_eq!(a.state_hash(), b.state_hash());
    assert!(!a.warnings().iter().any(|w| w.kind == "relay-down"));
}

// 3 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_by_approval_code_gets_full_history() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    for i in 0..5 {
        a.put("guests", &format!("g{i}"), obj(json!({"n": i})))
            .unwrap();
    }
    a.sync().await.unwrap();
    let j = Joining::start(&net.dir("b"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    let other = Joining::start(&net.dir("c"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    // Not approved yet.
    let j = {
        let again = Joining::resume(&net.dir("b"), net.clock()).await.unwrap();
        assert!(matches!(
            again.finish(net.cold()).await,
            Err(DeviceError::NotApproved)
        ));
        j
    };
    // A code that is not the joining device's: refused, nothing written.
    assert!(matches!(
        a.approve(&j.request(), &other.approval_code()).await,
        Err(DeviceError::WrongCode)
    ));
    assert!(matches!(
        a.approve(&j.request(), "AAAA-BBBB").await,
        Err(DeviceError::WrongCode)
    ));
    assert_eq!(a.members().devices.len(), 1);
    // The right code.
    let id = a
        .approve(&j.request(), &j.approval_code().to_lowercase())
        .await
        .unwrap();
    assert_eq!(id, j.device_id());
    let b = j.finish(net.cold()).await.unwrap();
    assert_eq!(b.list("guests", None).len(), 5);
    assert_eq!(a.state_hash(), b.state_hash());
    // The joined device can write and restart (unlock through the gate).
    b.put("guests", "g9", obj(json!({"n": 9}))).unwrap();
    b.sync().await.unwrap();
    drop(b);
    let b = net.reopen("b").await.unwrap();
    assert_eq!(b.list("guests", None).len(), 6);
}

// 4 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_rekeys_refuses_counter_revoke_and_retries_on_not_head() {
    let net = TestNet::start().await;
    let d = net.space(3).await;
    let (a, b, c) = (&d[0], &d[1], &d[2]);
    c.put("notes", "from-c", obj(json!({"t": 1}))).unwrap();
    sync_all(&[c, a, b]).await;
    a.revoke(c.device_id()).await.unwrap();
    let m = a.members();
    assert_eq!(m.epoch, 1);
    assert!(m
        .devices
        .iter()
        .any(|x| x.id == c.device_id().as_str() && x.status == "revoked"));
    // c's work before the revoke still counts.
    assert!(a.get("notes", "from-c").is_some());
    // c can no longer push or pull.
    c.put("notes", "late", obj(json!({"t": 2}))).unwrap();
    assert!(c.sync().await.is_err());
    // Its counter-revoke is refused.
    assert!(c.revoke(a.device_id()).await.is_err());
    // New writes are under the new epoch: b reads them, c cannot.
    a.put("notes", "secret", obj(json!({"t": 3}))).unwrap();
    sync_all(&[a, b]).await;
    assert_eq!(b.get("notes", "secret").unwrap()["t"], json!(3));
    assert!(b.get("notes", "late").is_none());
    let newest = a.own_changes().unwrap().pop().unwrap();
    assert!(c.try_open(&newest).is_err());
    assert!(b.try_open(&newest).is_ok());

    // Two members append at once: b's view is stale when it signs, the relay says "not the
    // head", b pulls, signs again and succeeds.
    let s1 = haystash_space::Sender::generate();
    let s2 = haystash_space::Sender::generate();
    a.add_sender(s1.public(), &["booking".into()], Default::default())
        .await
        .unwrap();
    b.add_sender(s2.public(), &["booking".into()], Default::default())
        .await
        .unwrap();
    a.refresh_members().await.unwrap();
    for x in [a, b] {
        let ids: BTreeSet<String> = x.members().senders.into_iter().map(|s| s.id).collect();
        assert!(ids.contains(s1.id().as_str()) && ids.contains(s2.id().as_str()));
    }
    // And concurrently, for real.
    let (s3, s4) = (
        haystash_space::Sender::generate(),
        haystash_space::Sender::generate(),
    );
    let k: Vec<String> = vec!["booking".into()];
    let (r1, r2) = tokio::join!(
        a.add_sender(s3.public(), &k, Default::default()),
        b.add_sender(s4.public(), &k, Default::default())
    );
    r1.unwrap();
    r2.unwrap();
    a.refresh_members().await.unwrap();
    assert_eq!(a.members().senders.len(), 4);
}

// 5 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbox_three_deliveries_once_each_with_two_devices_racing() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    let sender = net.sender(a, &["booking"]).await;
    b.sync().await.unwrap();
    let (mut ra, mut rb) = (a.subscribe(), b.subscribe());
    // Both devices offline (not syncing) while the sender delivers.
    for i in 0..3 {
        net.deliver(
            0,
            a.space(),
            &sender,
            "booking",
            json!({"guest": format!("G{i}"), "nights": i + 1})
                .to_string()
                .as_bytes(),
        )
        .await;
    }
    // Both come online at once and race to take them.
    let (x, y) = tokio::join!(a.sync(), b.sync());
    x.unwrap();
    y.unwrap();
    sync_all(&[a, b]).await;
    for (node, rx) in [(a, &mut ra), (b, &mut rb)] {
        let keys = inbox_events(rx);
        let distinct: BTreeSet<&String> = keys.iter().collect();
        assert_eq!(keys.len(), 3, "exactly three events: {keys:?}");
        assert_eq!(distinct.len(), 3);
        let items = node.list(INBOX, None);
        assert_eq!(items.len(), 3);
        assert!(items.iter().all(|(_, f)| f["kind"] == json!("booking")));
        assert!(items
            .iter()
            .any(|(_, f)| f["payload"]["guest"] == json!("G1")));
        assert_eq!(node.status().inbox_waiting, 0, "acknowledged");
    }
    assert_eq!(a.state_hash(), b.state_hash());
    // The relay's inbox is empty after the acks: syncing again brings nothing.
    let r = a.sync().await.unwrap();
    assert_eq!(r.new_deliveries, 0);
    // Removing the sender.
    a.remove_sender(sender.id()).await.unwrap();
    assert!(a.members().senders.iter().all(|s| s.removed));
}

// 6 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freeze_blocks_unlock_and_the_gate_factor_alone_opens_nothing() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    a.put("guests", "g1", obj(json!({"name": "Ada"}))).unwrap();
    a.sync().await.unwrap();
    let (space, dev) = (a.space().to_string(), a.device_id().to_string());
    drop(a);
    net.gate.service.freeze(&space, Some(&dev)).unwrap();
    assert!(matches!(net.reopen("a").await, Err(DeviceError::Frozen)));
    // Freezing the whole space works too.
    net.gate.service.unfreeze(&space, Some(&dev)).unwrap();
    net.gate.service.freeze(&space, None).unwrap();
    assert!(matches!(net.reopen("a").await, Err(DeviceError::Frozen)));
    net.gate.service.unfreeze(&space, None).unwrap();
    let a = net.reopen("a").await.unwrap();
    assert_eq!(a.get("guests", "g1").unwrap()["name"], json!("Ada"));
    // The gate factor alone opens nothing: not the wrapped keys, with any device factor.
    let gate_factor =
        Secret::from_b64(&net.gate.service.stored_factor(&space, &dev).unwrap()).unwrap();
    let wrapped = std::fs::read_to_string(net.dir("a").join("keys.wrapped")).unwrap();
    for device_secret in [Secret::random(), gate_factor.clone()] {
        assert!(Wrap::Device {
            device_secret: &device_secret,
            gate_secret: &gate_factor,
            user: &space,
            device: &dev,
        }
        .open(&wrapped)
        .is_err());
    }
    // And the device factor alone neither.
    let device_factor = Secret::from_b64(
        std::fs::read_to_string(net.dir("a").join("device-factor.key"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert!(Wrap::Device {
        device_secret: &device_factor,
        gate_secret: &Secret::random(),
        user: &space,
        device: &dev,
    }
    .open(&wrapped)
    .is_err());
    // A request not signed by the enrolled unlock key gets nothing.
    let forged = haystash_device::gate::proof(
        &haystash_core::crypto::SigningKey::generate(),
        haystash_core::custody::KIND_UNLOCK,
        &space,
        &dev,
        net.clock.now(),
    );
    assert!(net.gate.service.factor(&forged).is_err());
}

// 7 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn segments_to_hot_and_cold_restore_from_each() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    for i in 0..4 {
        a.put("rooms", &format!("a{i}"), obj(json!({"i": i})))
            .unwrap();
    }
    for i in 0..3 {
        b.put("rooms", &format!("b{i}"), obj(json!({"i": i})))
            .unwrap();
    }
    b.patch("rooms", "a0", obj(json!({"clean": true}))).unwrap();
    sync_all(&[a, b]).await;
    let sa = a.close_segment().await.unwrap().expect("a closes");
    let sb = b.close_segment().await.unwrap().expect("b closes");
    assert_eq!(net.cold.len(), 2);
    assert!(a.close_segment().await.unwrap().is_none(), "nothing left");
    a.make_snapshot().await.unwrap();
    let reference = a.state_hash();
    assert_eq!(b.state_hash(), reference);

    // Wipe b; a new device restores from the hot tier (snapshot, then changes since).
    let bdir = b.dir().to_path_buf();
    drop(d);
    std::fs::remove_dir_all(&bdir).unwrap();
    let a = net.reopen("d0").await.unwrap();
    let j = Joining::start(&net.dir("b2"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    assert!(!j.is_approved().await.unwrap());
    a.approve(&j.request(), &j.approval_code()).await.unwrap();
    assert!(j.is_approved().await.unwrap());
    let b2 = j.finish_with(net.cold(), RestoreFrom::Hot).await.unwrap();
    assert_eq!(b2.state_hash(), reference);
    let again = b2.restore_from_hot().await.unwrap();
    assert!(again.snapshot && again.segments >= 1, "{again:?}");
    assert_eq!(b2.state_hash(), reference);

    // The hot tier drops its copies (gc after the grace period), and 20 of 30 pieces of every
    // segment are thrown away: a new device restores from the remaining 10.
    net.clock.advance(31 * DAY);
    let dropped = a.gc().await.unwrap();
    assert!(
        dropped.contains(&sa) && dropped.contains(&sb),
        "{dropped:?}"
    );
    let s = net.relays[0]
        .client()
        .login(
            a.space(),
            &haystash_space::Sender::generate(),
            net.clock.now(),
        )
        .await;
    assert!(s.is_err(), "only members and listed senders log in");
    let segs = net.cold.len();
    assert_eq!(net.cold.drop_pieces(10), segs * 20);
    let j = Joining::start(&net.dir("c"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    a.approve(&j.request(), &j.approval_code()).await.unwrap();
    let c = j.finish_with(net.cold(), RestoreFrom::Cold).await.unwrap();
    assert_eq!(c.state_hash(), reference);
    assert_eq!(c.list("rooms", None).len(), 7);
}

// 8 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_kit_reads_everything_and_the_72_hour_rule_holds() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    a.put("guests", "g1", obj(json!({"name": "Ada"}))).unwrap();
    let kit = a.create_recovery_kit().await.unwrap();
    assert!(a.members().recovery_kit);
    // A later rekey (revoke b) reaches the kit too.
    a.revoke(b.device_id()).await.unwrap();
    a.put("guests", "g2", obj(json!({"name": "Bo"}))).unwrap();
    a.sync().await.unwrap();
    a.close_segment().await.unwrap().unwrap();
    let before = a.export()["collections"].clone();
    let space = a.space().to_string();
    // Every device gone.
    let dirs: Vec<_> = d.iter().map(|x| x.dir().to_path_buf()).collect();
    drop(d);
    for p in dirs {
        std::fs::remove_dir_all(p).unwrap();
    }
    let clock = net.clock();
    let text = kit.kit.to_text();
    let k = recovery::RecoveryKit::from_text(&text).unwrap();
    // A wrong code opens nothing.
    let wrong = haystash_core::RecoveryCode::generate().display();
    assert!(
        recovery::recover(&k, &wrong, Via::Gate, clock.as_ref(), net.cold.as_ref())
            .await
            .is_err()
    );
    // With the platform's gate: at once.
    let r = recovery::recover(&k, &kit.code, Via::Gate, clock.as_ref(), net.cold.as_ref())
        .await
        .unwrap();
    assert_eq!(r.export(0)["collections"], before);
    assert_eq!(r.keyring.epochs().count(), 2, "both epochs");
    // The platform freezes the space: the gate refuses the kit.
    net.gate.service.freeze(&space, None).unwrap();
    assert!(matches!(
        recovery::recover(&k, &kit.code, Via::Gate, clock.as_ref(), net.cold.as_ref()).await,
        Err(DeviceError::Frozen)
    ));
    // Without the platform: announce, wait 72 hours.
    assert!(matches!(
        recovery::recover(
            &k,
            &kit.code,
            Via::Escrow,
            clock.as_ref(),
            net.cold.as_ref()
        )
        .await,
        Err(DeviceError::Waiting(_))
    ));
    let t0 = net.clock.now();
    let release = recovery::announce(&k, &kit.code, clock.as_ref())
        .await
        .unwrap();
    assert_eq!(release, t0 + 72 * 3_600_000);
    assert_eq!(
        net.escrow.service.announcements(&space).unwrap().len(),
        1,
        "the announcement is public"
    );
    net.clock.advance(71 * 3_600_000);
    assert!(matches!(
        recovery::recover(&k, &kit.code, Via::Escrow, clock.as_ref(), net.cold.as_ref()).await,
        Err(DeviceError::Waiting(at)) if at == release
    ));
    net.clock.advance(3_600_000);
    let r = recovery::recover(
        &k,
        &kit.code,
        Via::Escrow,
        clock.as_ref(),
        net.cold.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(r.export(0)["collections"], before);
    // Start a new space from the recovered data.
    net.gate.service.unfreeze(&space, None).unwrap();
    let n = r
        .into_new_space(&net.dir("new"), net.config(), net.clock(), net.cold())
        .await
        .unwrap();
    assert_ne!(n.space().as_str(), space);
    assert_eq!(n.export()["collections"], before);
}

// 9 -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_relays_failover_and_stale_relay_warning() {
    let mut net = TestNet::start_pair().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    a.put("rooms", "1", obj(json!({"v": 1}))).unwrap();
    sync_all(&[a, b]).await;
    assert!(b.get("rooms", "1").is_some());
    // The member relay goes down: sync goes on through the other.
    net.relays[0].stop().await;
    a.put("rooms", "2", obj(json!({"v": 2}))).unwrap();
    let r = a.sync().await.unwrap();
    assert_eq!((r.relays_ok, r.relays_failed), (1, 1));
    assert!(a.warnings().iter().any(|w| w.kind == "relay-down"));
    b.sync().await.unwrap();
    assert_eq!(b.get("rooms", "2").unwrap()["v"], json!(2));

    // A relay that serves an older state than it held: the warning.
    let net2 = TestNet::start().await;
    let x = net2.create("x").await;
    x.put("n", "1", obj(json!({}))).unwrap();
    x.sync().await.unwrap();
    let mut relays = net2.relays;
    let r = relays.pop().unwrap().restart().await;
    let old = tempfile::tempdir().unwrap();
    copy_dir(&r.dir, old.path()).unwrap();
    x.set_relays(vec![r.url.clone()]).unwrap();
    x.put("n", "2", obj(json!({}))).unwrap();
    x.put("n", "3", obj(json!({}))).unwrap();
    x.sync().await.unwrap();
    assert!(x.warnings().iter().all(|w| w.kind != "relay-rollback"));
    let rolled = TestRelay::start_with(Options {
        dir: Some(old.path().to_path_buf()),
        clock: Some(r.clock.clone()),
        key_seed: Some(r.key_seed),
        ..Default::default()
    })
    .await;
    x.set_relays(vec![r.url.clone(), rolled.url.clone()])
        .unwrap();
    x.sync().await.unwrap();
    let w = x.warnings();
    assert!(
        w.iter()
            .any(|w| w.kind == "relay-rollback" && w.relay.as_deref() == Some(&rolled.url)),
        "{w:?}"
    );
    assert!(w
        .iter()
        .any(|w| w.kind == "relay-behind" && w.relay.as_deref() == Some(&rolled.url)));
    drop(net);
}

// 10 ----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_api_needs_the_token_and_loopback() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    assert!(
        haystash_device::api::serve(a.clone(), "0.0.0.0:0".parse().unwrap())
            .await
            .is_err()
    );
    assert!(
        haystash_device::api::serve(a.clone(), "192.168.1.10:0".parse().unwrap())
            .await
            .is_err()
    );
    let (addr, task) = haystash_device::api::serve(a.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let token = std::fs::read_to_string(net.dir("a").join("api.token")).unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    // No token, wrong token: refused.
    let r = http.get(format!("{base}/v1/status")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = http
        .get(format!("{base}/v1/status"))
        .bearer_auth("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = http
        .put(format!("{base}/v1/records/rooms/101"))
        .json(&json!({"name": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert!(a.get("rooms", "101").is_none());
    // CRUD with the token.
    // Writes must say Content-Type: application/json (security review), even without a body.
    let call = |m: reqwest::Method, p: &str| {
        http.request(m, format!("{base}{p}"))
            .bearer_auth(&token)
            .header("content-type", "application/json")
    };
    let r = call(reqwest::Method::PUT, "/v1/records/rooms/101")
        .json(&json!({"name": "Sea", "floor": 1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    call(reqwest::Method::PATCH, "/v1/records/rooms/101")
        .json(&json!({"floor": 2}))
        .send()
        .await
        .unwrap();
    call(reqwest::Method::PUT, "/v1/records/rooms/102")
        .json(&json!({"name": "Garden", "floor": 0}))
        .send()
        .await
        .unwrap();
    let v: Value = call(reqwest::Method::GET, "/v1/records/rooms/101")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["fields"], json!({"name": "Sea", "floor": 2}));
    let v: Value = call(
        reqwest::Method::GET,
        "/v1/records/rooms?field=floor&value=0",
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(v["records"].as_array().unwrap().len(), 1);
    call(reqwest::Method::DELETE, "/v1/records/rooms/102")
        .send()
        .await
        .unwrap();
    let r = call(reqwest::Method::GET, "/v1/records/rooms/102")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 404);
    // Events long-poll.
    let v: Value = call(reqwest::Method::GET, "/v1/events?after=0&timeout_ms=100")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v["events"].as_array().unwrap().len() >= 4);
    let next = v["next"].as_u64().unwrap();
    let v: Value = call(
        reqwest::Method::GET,
        &format!("/v1/events?after={next}&timeout_ms=100"),
    )
    .send()
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert!(v["events"].as_array().unwrap().is_empty());
    // Status, members, sync, export.
    let v: Value = call(reqwest::Method::GET, "/v1/status")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["space"], json!(a.space().to_string()));
    assert_eq!(v["members"]["devices"].as_array().unwrap().len(), 1);
    let r = call(reqwest::Method::POST, "/v1/sync")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = call(reqwest::Method::GET, "/v1/export")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["collections"]["rooms"]["101"]["floor"], json!(2));
    task.abort();
}

// 11 ----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_plaintext_on_relays_pieces_or_device_disk() {
    const MARKER: &str = "PLAINTEXT-MARKER-5e1d0b";
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    let sender = net.sender(a, &["booking"]).await;
    a.put("guests", "g1", obj(json!({"name": MARKER}))).unwrap();
    b.put("guests", "g2", obj(json!({"name": format!("{MARKER}-b")})))
        .unwrap();
    net.deliver(
        0,
        a.space(),
        &sender,
        "booking",
        format!("{{\"guest\":\"{MARKER}-inbox\"}}").as_bytes(),
    )
    .await;
    sync_all(&[a, b]).await;
    assert_eq!(b.get("guests", "g1").unwrap()["name"], json!(MARKER));
    assert_eq!(b.list(INBOX, None).len(), 1);
    a.close_segment().await.unwrap().unwrap();
    b.close_segment().await.unwrap().unwrap();
    a.make_snapshot().await.unwrap();
    let kit = a.create_recovery_kit().await.unwrap();
    assert!(!kit.kit.to_text().contains(MARKER));
    let has = |bytes: &[u8]| bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes());
    for f in all_files(&net.relays[0].dir) {
        assert!(!has(&std::fs::read(&f).unwrap()), "relay file {f:?}");
    }
    let pieces = net.cold.all_pieces();
    assert!(pieces.len() >= 60);
    assert!(pieces.iter().all(|p| !has(p)), "a cold piece");
    let mut n = 0;
    for x in [a, b] {
        for f in all_files(x.dir()) {
            n += 1;
            assert!(!has(&std::fs::read(&f).unwrap()), "device file {f:?}");
        }
    }
    assert!(n >= 8);
}
