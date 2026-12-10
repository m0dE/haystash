//! Security review of the device crate (see `SECURITY-REVIEW.md`): one test per fix. All
//! offline, manual clock.

use async_trait::async_trait;
use haystash_core::crypto::SigningKey;
use haystash_core::custody::KIND_UNLOCK;
use haystash_core::Claim;
use haystash_device::cold::{manifest_body, ColdStore, MemCold};
use haystash_device::gate::{self, GateService, Mode, RECOVERY_DELAY_MS, RELEASE_WINDOW_MS};
use haystash_device::recovery::{self, Via};
use haystash_device::test_util::{all_files, TestNet, MINUTE};
use haystash_device::{DeviceError, DeviceNode, Event, Joining, RestoreFrom};
use haystash_pieces::{Manifest, H32};
use serde_json::{json, Map, Value};
use std::sync::Arc;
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

/// The last character of an approval code changed: same keys part, another secret part.
fn tamper(code: &str) -> String {
    let mut c: Vec<char> = code.chars().collect();
    let last = c.len() - 1;
    c[last] = if c[last] == 'A' { 'B' } else { 'A' };
    c.into_iter().collect()
}

// Joining ----------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_approval_code_is_checked_on_both_sides_and_survives_a_restart() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    a.put("rooms", "1", obj(json!({"n": 1}))).unwrap();
    a.sync().await.unwrap();

    // An add made with the right keys part but another secret part: the approver cannot tell,
    // the new device refuses it.
    let j = Joining::start(&net.dir("b"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    a.approve(&j.request(), &tamper(&j.approval_code()))
        .await
        .unwrap();
    assert!(j.finish(net.cold()).await.is_err(), "a made-up add opens");

    // A code for other keys: refused by the approver.
    let j = Joining::start(&net.dir("c"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    let other = Joining::start(&net.dir("x"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    assert!(matches!(
        a.approve(&j.request(), &other.approval_code()).await,
        Err(DeviceError::WrongCode)
    ));

    // A restart while waiting shows the same code, and an add made with it opens afterwards.
    let code = j.approval_code();
    let req = j.request();
    drop(j);
    let again = Joining::resume(&net.dir("c"), net.clock()).await.unwrap();
    assert_eq!(again.approval_code(), code);
    a.approve(&req, &code).await.unwrap();
    let c = again.finish(net.cold()).await.unwrap();
    assert_eq!(c.get("rooms", "1").unwrap()["n"], json!(1));
    assert!(!net.dir("c").join("approval.sealed").exists());
}

// Recovery kit dropped on revoke ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoking_the_kit_registrar_warns_and_the_same_kit_can_be_registered_again() {
    let net = TestNet::start().await;
    let d = net.space(2).await;
    let (a, b) = (&d[0], &d[1]);
    let kit = b.create_recovery_kit().await.unwrap();
    a.sync().await.unwrap();
    assert!(a.members().recovery_kit);
    a.revoke(b.device_id()).await.unwrap();
    assert!(!a.members().recovery_kit);
    let w = a.status().warnings;
    assert!(w.iter().any(|w| w.kind == "recovery-kit-dropped"), "{w:?}");

    let k = recovery::RecoveryKit::from_text(&kit.kit.to_text()).unwrap();
    a.register_recovery_kit(&k, &kit.code).await.unwrap();
    assert!(a.members().recovery_kit);
    assert!(!a
        .warnings()
        .iter()
        .any(|w| w.kind == "recovery-kit-dropped"));

    // The kit reads what is written after the revoke again.
    a.put("guests", "after", obj(json!({"name": "Cy"})))
        .unwrap();
    a.sync().await.unwrap();
    a.close_segment().await.unwrap().unwrap();
    let r = recovery::recover(
        &k,
        &kit.code,
        Via::Gate,
        net.clock().as_ref(),
        net.cold.as_ref(),
    )
    .await
    .unwrap();
    assert_eq!(
        r.export(0)["collections"]["guests"]["after"]["name"],
        json!("Cy")
    );
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    // Opening the kit through the gate (no wait) is visible to members.
    a.sync().await.unwrap();
    assert!(a.warnings().iter().any(|w| w.kind == "recovery-used"));
}

// Snapshots signed by a revoked device -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hot_restore_falls_back_when_the_snapshot_signer_was_revoked() {
    let net = TestNet::start().await;
    let d = net.space(3).await;
    let (a, b, c) = (&d[0], &d[1], &d[2]);
    for (i, x) in [a, b, c].into_iter().enumerate() {
        x.put("rooms", &format!("r{i}"), obj(json!({"i": i})))
            .unwrap();
    }
    sync_all(&[a, b, c]).await;
    c.make_snapshot().await.unwrap();
    a.revoke(c.device_id()).await.unwrap();
    sync_all(&[a, b]).await;
    let j = Joining::start(&net.dir("e"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    a.approve(&j.request(), &j.approval_code()).await.unwrap();
    let e = j.finish_with(net.cold(), RestoreFrom::Hot).await.unwrap();
    assert_eq!(e.state_hash(), a.state_hash());
    assert_eq!(e.list("rooms", None).len(), 3);
    let w = e.warnings();
    assert!(
        w.iter()
            .any(|w| w.kind == "restore" && w.detail.contains("revoked")),
        "{w:?}"
    );
}

// Cold restore: manifests checked, bad ones refused and reported ------------------------------------

/// A cold store that also lists extra manifests (a malicious cold tier or coordinator).
struct Forging {
    inner: Arc<MemCold>,
    extra: Vec<Claim>,
}

#[async_trait]
impl ColdStore for Forging {
    async fn placement_epoch(&self) -> haystash_device::Result<u64> {
        self.inner.placement_epoch().await
    }
    async fn store_segment(
        &self,
        space: &str,
        sealed: &[u8],
        manifest: &Claim,
    ) -> haystash_device::Result<()> {
        self.inner.store_segment(space, sealed, manifest).await
    }
    async fn manifests(&self, space: &str) -> haystash_device::Result<Vec<Claim>> {
        let mut m = self.extra.clone();
        m.extend(self.inner.manifests(space).await?);
        Ok(m)
    }
    async fn fetch_segment(&self, manifest: &Manifest) -> haystash_device::Result<Vec<u8>> {
        self.inner.fetch_segment(manifest).await
    }
    async fn delete_segment(
        &self,
        space: &str,
        segment: &H32,
        gc: &Claim,
    ) -> haystash_device::Result<()> {
        self.inner.delete_segment(space, segment, gc).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_restore_refuses_non_member_and_post_revoke_manifests() {
    let net = TestNet::start().await;
    let d = net.space(3).await;
    let (a, b, c) = (&d[0], &d[1], &d[2]);
    a.put("notes", "a1", obj(json!({"t": 1}))).unwrap();
    c.put("notes", "w1", obj(json!({"t": 1}))).unwrap();
    sync_all(&[a, b, c]).await;
    a.close_segment().await.unwrap().unwrap();
    c.close_segment().await.unwrap().unwrap();
    a.revoke(c.device_id()).await.unwrap();
    // c, revoked but unaware, writes on and archives it: the cold store takes anything.
    c.put("notes", "w2", obj(json!({"t": 2}))).unwrap();
    c.close_segment().await.unwrap().unwrap();
    assert_eq!(net.cold.len(), 3);

    // A non-member re-signs a real manifest.
    let real = net.cold.manifests(a.space().as_str()).await.unwrap();
    let forged = manifest_body(&real[0])
        .unwrap()
        .sign(&SigningKey::generate());
    let cold: Arc<dyn ColdStore> = Arc::new(Forging {
        inner: net.cold.clone(),
        extra: vec![forged],
    });

    let j = Joining::start(&net.dir("e"), net.config(), a.space(), net.clock())
        .await
        .unwrap();
    a.approve(&j.request(), &j.approval_code()).await.unwrap();
    let e = j.finish_with(Some(cold), RestoreFrom::Cold).await.unwrap();
    assert!(e.get("notes", "a1").is_some());
    assert!(
        e.get("notes", "w1").is_some(),
        "c's work before the revoke counts"
    );
    assert!(
        e.get("notes", "w2").is_none(),
        "c's work after the revoke does not"
    );
    let w: Vec<String> = e
        .warnings()
        .into_iter()
        .filter(|w| w.kind == "restore")
        .map(|w| w.detail)
        .collect();
    let all = w.join(" | ");
    assert!(all.contains("non-member"), "{all}");
    assert!(all.matches("segment ").count() >= 2, "{all}");
}

// Gate ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gate_requests_are_once_only_bound_and_enrolment_needs_a_token() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    let (space, dev) = (a.space().to_string(), a.device_id().to_string());
    let factor = std::fs::read_to_string(net.dir("a").join("device-factor.key")).unwrap();
    let unlock = gate::unlock_key(
        &haystash_core::Secret::from_b64(factor.trim()).unwrap(),
        "device",
    );
    let now = net.clock.now();
    // A bound request works once; the answer is sealed, not the stored factor.
    let (p, reply) = gate::bound_proof(&unlock, KIND_UNLOCK, &space, &dev, now);
    let answer = net.gate.service.factor(&p).unwrap();
    assert_ne!(Some(answer), net.gate.service.stored_factor(&space, &dev));
    let err = net.gate.service.factor(&p).unwrap_err();
    assert!(err.reason.contains("already used"), "{err:?}");
    // Through the client, with the reply key: opens to the stored factor.
    let (p, reply2) = gate::bound_proof(&unlock, KIND_UNLOCK, &space, &dev, now);
    let got = haystash_device::GateClient::new(&net.gate.url)
        .factor_bound(&p, &reply2)
        .await
        .unwrap();
    assert_eq!(
        Some(got.export_factor()),
        net.gate.service.stored_factor(&space, &dev)
    );
    drop(reply);
    // A request without a reply key gets nothing.
    let unbound = gate::proof(&unlock, KIND_UNLOCK, &space, &dev, now);
    assert!(net.gate.service.factor(&unbound).is_err());

    // Enrolment over HTTP: refused without the token, and on a service with no token at all.
    let http = reqwest::Client::new();
    let body = json!({"space": "s", "device": "d",
        "unlock_key": gate::pub_b64(&SigningKey::generate()),
        "factor": haystash_core::Secret::random().export_factor()});
    let r = http
        .post(format!("{}/gate/v1/enroll", net.gate.url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let svc = GateService::new(Mode::Gate, net.clock(), None).unwrap();
    let app = svc.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let r = http
        .post(format!("{url}/gate/v1/enroll"))
        .header(gate::ENROLL_HEADER, "anything")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "no open enrolment by default");
    task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_escrow_announcement_expires_and_must_be_made_again() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    let kit = a.create_recovery_kit().await.unwrap();
    let k = recovery::RecoveryKit::from_text(&kit.kit.to_text()).unwrap();
    let clock = net.clock();
    let space = a.space().to_string();
    a.close_segment().await.ok();
    let release = recovery::announce(&k, &kit.code, clock.as_ref())
        .await
        .unwrap();
    // Members see it.
    a.sync().await.unwrap();
    assert!(a.warnings().iter().any(|w| w.kind == "recovery-announced"));
    // Long after the window the old announcement is no permission.
    net.clock.set(release + RELEASE_WINDOW_MS + MINUTE);
    assert!(net.escrow.service.announcements(&space).unwrap().is_empty());
    let r = recovery::recover(
        &k,
        &kit.code,
        Via::Escrow,
        clock.as_ref(),
        net.cold.as_ref(),
    )
    .await;
    assert!(matches!(r, Err(DeviceError::Waiting(_))), "{:?}", r.err());
    let again = recovery::announce(&k, &kit.code, clock.as_ref())
        .await
        .unwrap();
    assert_eq!(again, net.clock.now() + RECOVERY_DELAY_MS);
}

// Freeze while running -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_device_stops_when_frozen() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    a.put("guests", "g1", obj(json!({"name": "Ada"}))).unwrap();
    a.sync().await.unwrap();
    let (space, dev) = (a.space().to_string(), a.device_id().to_string());
    let task = a.spawn_sync();
    tokio::time::sleep(Duration::from_millis(200)).await;
    net.gate.service.freeze(&space, Some(&dev)).unwrap();
    net.clock.advance(11 * MINUTE);
    // The loop asks the gate again within its long-poll (1 s in tests) and stops.
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("the sync loop stops")
        .unwrap();
    assert!(a.is_frozen());
    assert!(a.get("guests", "g1").is_none(), "state left memory");
    assert!(matches!(
        a.put("guests", "g2", Map::new()),
        Err(DeviceError::Frozen)
    ));
    assert!(matches!(a.sync().await, Err(DeviceError::Frozen)));
    assert!(a.warnings().iter().any(|w| w.kind == "frozen"));
    drop(a);
    // Unfrozen, it opens again with everything intact (nothing on disk was overwritten).
    net.gate.service.unfreeze(&space, Some(&dev)).unwrap();
    let a = net.reopen("a").await.unwrap();
    assert_eq!(a.get("guests", "g1").unwrap()["name"], json!("Ada"));
}

// Local API: browser rules -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_api_refuses_browser_attacks() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    let (addr, task) = haystash_device::api::serve_with_origins(
        a.clone(),
        "127.0.0.1:0".parse().unwrap(),
        vec!["app://desk".into()],
    )
    .await
    .unwrap();
    let token = std::fs::read_to_string(net.dir("a").join("api.token")).unwrap();
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let put = |origin: Option<&str>, ct: Option<&str>| {
        let mut r = http
            .put(format!("{base}/v1/records/rooms/1"))
            .bearer_auth(&token)
            .body(r#"{"name":"x"}"#);
        if let Some(o) = origin {
            r = r.header("origin", o);
        }
        if let Some(c) = ct {
            r = r.header("content-type", c);
        }
        r
    };
    // A page on another origin, even with the token: refused, no CORS headers.
    let r = put(Some("https://evil.example"), Some("application/json"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.headers().get("access-control-allow-origin").is_none());
    // A simple (form-like) request: refused.
    let r = put(None, Some("text/plain")).send().await.unwrap();
    assert_eq!(r.status(), 415);
    let r = put(None, None).send().await.unwrap();
    assert_eq!(r.status(), 415);
    assert!(a.get("rooms", "1").is_none());
    // DNS rebinding: a Host that is not a loopback name.
    let r = http
        .get(format!("{base}/v1/status"))
        .bearer_auth(&token)
        .header("host", "evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    // Preflight: only for the allowed origin.
    let pre = |o: &str| {
        http.request(reqwest::Method::OPTIONS, format!("{base}/v1/status"))
            .header("origin", o)
            .header("access-control-request-method", "GET")
    };
    assert_eq!(
        pre("https://evil.example").send().await.unwrap().status(),
        403
    );
    let r = pre("app://desk").send().await.unwrap();
    assert_eq!(r.status(), 204);
    assert_eq!(
        r.headers()["access-control-allow-origin"].to_str().unwrap(),
        "app://desk"
    );
    // The allowed origin works, with its own CORS header (never "*").
    let r = put(Some("app://desk"), Some("application/json"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        r.headers()["access-control-allow-origin"].to_str().unwrap(),
        "app://desk"
    );
    // Oversized bodies are refused.
    // Sent on a connection of its own: the server may close it mid-upload, and the shared
    // client must not pick that half-closed connection for the next request.
    let big = format!(r#"{{"x":"{}"}}"#, "a".repeat(2 * 1024 * 1024));
    let r = reqwest::Client::new()
        .put(format!("{base}/v1/records/rooms/2"))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .body(big)
        .send()
        .await;
    // The server answers 413 as soon as it sees the size and may close the connection while the
    // client is still sending, so a dropped connection is the same refusal.
    match r {
        Ok(r) => assert_eq!(r.status(), 413),
        Err(e) => assert!(e.is_request() || e.is_body() || e.is_connect(), "{e}"),
    }
    assert!(http
        .get(format!("{base}/v1/records/rooms/2"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status()
        .is_client_error());
    // The kit route says it shows the kit once.
    let v: Value = http
        .post(format!("{base}/v1/recovery-kit"))
        .bearer_auth(&token)
        .header("content-type", "application/json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(v["shown_once"].is_string() && v["code"].is_string());
    task.abort();
}

// Events, files, plaintext -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn event_numbers_rise_across_a_restart() {
    let net = TestNet::start().await;
    let a = net.create("a").await;
    a.put("rooms", "1", obj(json!({"n": 1}))).unwrap();
    let before = a.events().last();
    assert!(before > 0);
    a.sync().await.unwrap();
    drop(a);
    let a = net.reopen("a").await.unwrap();
    let mut rx = a.subscribe();
    a.put("rooms", "2", obj(json!({"n": 2}))).unwrap();
    let (n, e) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("an event")
        .unwrap();
    assert!(matches!(e, Event::Record { .. }));
    assert!(n > before, "{n} after {before}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secrets_are_owner_only_and_no_plaintext_after_restart() {
    use std::os::unix::fs::PermissionsExt;
    const MARKER: &str = "PLAINTEXT-MARKER-77c1aa";
    let net = TestNet::start().await;
    let a = net.create("a").await;
    a.put("guests", "g1", obj(json!({"name": MARKER}))).unwrap();
    a.sync().await.unwrap();
    a.make_snapshot().await.unwrap();
    drop(a);
    let a = net.reopen("a").await.unwrap();
    assert_eq!(a.get("guests", "g1").unwrap()["name"], json!(MARKER));
    a.put("guests", "g2", obj(json!({"name": format!("{MARKER}-2")})))
        .unwrap();
    a.sync().await.unwrap();
    let _ = haystash_device::api::token(a.dir()).unwrap();
    let dir = net.dir("a");
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    for f in [
        "device-factor.key",
        "keys.wrapped",
        "keyring.sealed",
        "device.json",
        "config.json",
        "api.token",
    ] {
        assert_eq!(mode(&dir.join(f)), 0o600, "{f}");
    }
    let has = |bytes: &[u8]| bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes());
    for f in all_files(&dir) {
        assert!(!has(&std::fs::read(&f).unwrap()), "device file {f:?}");
    }
}
