//! The security properties of docs/DESIGN.md (P1–P9), each checked against the running system:
//! storage nodes and a Key Gate (on Postgres) in-process, driven through the real SDK, from the
//! user's side and the platform's side.
//!
//! The harness below replaces the Casefile demo app these tests used to start: the nodes are
//! started (and crashed, and restarted) as Casefile's devnet did, the gate is configured as
//! Casefile configured it (a "support" service, every node a witness, rate limit off), and what
//! Casefile's platform code did for its support desk is done here in the test.

use haystash_core::audit::KIND_RECEIPT;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, BoxKey, SigningKey};
use haystash_core::custody::{DirectoryEntry, KIND_DIRECTORY};
use haystash_core::encoding::{b64, unb64};
use haystash_core::kt;
use haystash_core::{DocChange, HybridClock, Replica, StreamKeys, UserKeys};
use haystash_gate::test_util::{TestDb, ADMIN_TOKEN};
use haystash_gate::{Gate, GateOptions};
use haystash_node::{NodeConfig, NodeHandle};
use haystash_sdk::transport::native::Native;
use haystash_sdk::transport::{Fut, Response, Transport};
use haystash_sdk::{wait_converged, Audit, Escaped, Http, Network, Platform, Session, SignIn};
use serde_json::{json, Map, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const PW: &str = "correct horse battery";

/// Placement epoch seed of the local network (as Casefile's devnet).
const EPOCH_SEED: &str = "devnet-epoch-1";

/// Storage nodes with a fixed registry (ids derived up front), crashed and restarted one by one.
struct Nodes {
    configs: Vec<NodeConfig>,
    handles: Vec<Option<NodeHandle>>,
}

impl Nodes {
    async fn start(&mut self, i: usize) -> std::io::Result<()> {
        if self.handles[i].is_some() {
            return Ok(());
        }
        for attempt in 0..40 {
            match haystash_node::start(self.configs[i].clone()).await {
                Ok(h) => {
                    self.handles[i] = Some(h);
                    return Ok(());
                }
                Err(e) if attempt < 39 && e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Crash a node (abrupt: in-flight requests fail, connections drop).
    fn stop(&mut self, i: usize) {
        if let Some(mut h) = self.handles[i].take() {
            h.stop();
        }
    }
}

/// The Key Gate served under `/gate/v1` on a local port: the platform.
struct GateServer {
    gate: Arc<Gate>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for GateServer {
    fn drop(&mut self) {
        self.server.abort();
        self.gate.close();
    }
}

struct Stack {
    p: Platform,
    net: Network,
    registry: Value,
    base_url: String,
    /// The gate's master key (the platform holds it; P6 uses it as a dishonest platform would).
    master: [u8; 32],
    /// The "support" service's secret key (Casefile's platform held it).
    support: BoxKey,
    dir: PathBuf,
    http: reqwest::Client,
    nodes: tokio::sync::Mutex<Nodes>,
    /// `None` once the platform is gone (P4 escape hatch).
    gate: Option<GateServer>,
    db: TestDb,
}

impl Drop for Stack {
    fn drop(&mut self) {
        let nodes = self.nodes.get_mut();
        (0..nodes.handles.len()).for_each(|i| nodes.stop(i));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn stack(n: usize) -> Stack {
    let dir = std::env::temp_dir().join(format!("haystash-props-{}", b64(&crypto::random::<6>())));
    std::fs::create_dir_all(&dir).unwrap();
    let master = crypto::random::<32>();

    // The nodes, as Casefile's devnet: seeds from the master key, every node knows the others.
    let replicas = 3.min(n);
    let addrs: Vec<SocketAddr> = (0..n)
        .map(|_| {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
        })
        .collect();
    let urls: Vec<String> = addrs.iter().map(|a| format!("http://{a}")).collect();
    let seeds: Vec<[u8; 32]> = (0..n)
        .map(|i| crypto::hkdf32(&master, &format!("devnet/node-{i}")))
        .collect();
    let keys: Vec<Vec<u8>> = seeds
        .iter()
        .map(|s| haystash_node::node_key(s).public().to_vec())
        .collect();
    let ids: Vec<String> = keys.iter().map(|k| crypto::key_id(k)).collect();
    let token = b64(&crypto::hkdf32(&master, "devnet/cluster-token")[..18]);
    let configs = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| NodeConfig {
            seed: Some(seeds[i]),
            peers: urls.iter().filter(|u| **u != urls[i]).cloned().collect(),
            cluster_token: Some(token.clone()),
            registry: ids.clone(),
            replicas,
            epoch_seed: EPOCH_SEED.into(),
            gossip_interval: Duration::from_millis(200),
            limits: haystash_node::Limits::unlimited(),
            ..NodeConfig::new(
                &format!("node-{}", i + 1),
                dir.join(format!("node-{}", i + 1)),
                *a,
            )
        })
        .collect();
    let mut nodes = Nodes {
        configs,
        handles: (0..n).map(|_| None).collect(),
    };
    for i in 0..n {
        nodes.start(i).await.unwrap();
    }
    let registry = json!({
        "nodes": urls.iter().zip(&keys).map(|(u, k)| json!({ "url": u, "key": b64(k) })).collect::<Vec<_>>(),
        "replicas": replicas,
        "epoch_seed": EPOCH_SEED,
    });

    // The gate, configured as Casefile configured it.
    let support = BoxKey::from_seed(&crypto::random::<32>());
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = master;
    cfg.services = vec![("support".into(), support.public().to_vec())];
    cfg.witnesses = urls.clone();
    cfg.rate_per_sec = 0.0;
    let gate = Gate::open_with(cfg, GateOptions::default()).await.unwrap();
    gate.set_failure_floor_ms(0);
    gate.sync_witnesses().await;
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    Stack {
        p: Platform::new(&base_url, Native::new(Duration::from_secs(5))),
        net: Network::from_registry(&registry, Native::new(Duration::from_secs(10))).unwrap(),
        registry,
        base_url,
        master,
        support,
        dir,
        http: haystash_gate::tls::http_client(),
        nodes: tokio::sync::Mutex::new(nodes),
        gate: Some(GateServer { gate, server }),
        db,
    }
}

impl Stack {
    fn gate(&self) -> &Arc<Gate> {
        &self.gate.as_ref().expect("the platform is running").gate
    }
    async fn stop_node(&self, i: usize) {
        self.nodes.lock().await.stop(i);
    }
    async fn start_node(&self, i: usize) -> std::io::Result<()> {
        self.nodes.lock().await.start(i).await
    }
    async fn user(&self, name: &str) -> (Session, haystash_core::RecoveryCode) {
        Session::signup(
            &self.p,
            &self.net,
            &format!("{name}@x.com"),
            name,
            PW,
            "laptop",
        )
        .await
        .unwrap()
    }
    async fn admin(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> u16 {
        let mut r = self
            .http
            .request(method, format!("{}{path}", self.base_url))
            .header("x-admin-token", ADMIN_TOKEN);
        if let Some(b) = body {
            r = r.json(&b);
        }
        r.send().await.unwrap().status().as_u16()
    }
    fn single(&self, i: usize) -> Network {
        let n = &self.registry["nodes"][i];
        Network::from_registry(
            &json!({ "nodes": [n], "replicas": 1, "epoch_seed": "" }),
            Native::new(Duration::from_secs(3)),
        )
        .unwrap()
    }
    /// Every byte the nodes keep on disk.
    fn disk(&self) -> Vec<u8> {
        let mut out = vec![];
        let mut todo = vec![self.dir.clone()];
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                if e.path().is_dir() {
                    todo.push(e.path())
                } else {
                    out.extend(std::fs::read(e.path()).unwrap_or_default());
                }
            }
        }
        out
    }
    /// Every value of every row of every table in the gate's schema: text as text, `bytea` as
    /// its raw bytes (not hex), so a plaintext marker anywhere in them would be found.
    async fn gate_rows(&self) -> Vec<u8> {
        let c = self.db.client().await;
        let cols = c
            .query(
                "SELECT table_name::text, column_name::text, data_type::text FROM information_schema.columns
                 WHERE table_schema = 'hs_gate' ORDER BY table_name, ordinal_position",
                &[],
            )
            .await
            .unwrap();
        let mut out = vec![];
        for col in &cols {
            let (table, column, ty): (String, String, String) =
                (col.get(0), col.get(1), col.get(2));
            if ty == "bytea" {
                for r in c
                    .query(&format!("SELECT \"{column}\" FROM \"{table}\""), &[])
                    .await
                    .unwrap()
                {
                    out.extend(r.get::<_, Option<Vec<u8>>>(0).unwrap_or_default());
                }
            } else {
                for r in c
                    .query(&format!("SELECT \"{column}\"::text FROM \"{table}\""), &[])
                    .await
                    .unwrap()
                {
                    out.extend(
                        r.get::<_, Option<String>>(0)
                            .unwrap_or_default()
                            .into_bytes(),
                    );
                }
            }
            out.push(0);
        }
        out
    }
    /// Support access with consent, as Casefile's platform did it: the gate hands the platform
    /// an active grant (logging the use in the user's access log), the support service's key
    /// opens the sealed stream key, and exactly that one stream is read from the network.
    /// `Err(status)` when the gate refuses the grant.
    async fn support_view(&self, grant: &str) -> Result<Value, u16> {
        let g = self
            .gate()
            .active_grant(grant)
            .await
            .map_err(|e| e.0.as_u16())?;
        let sealed = unb64(&g.sealed).unwrap();
        let secret = crypto::open_secret(&self.support, &sealed, &format!("grant|{}", g.stream))
            .expect("the support service opens the grant");
        let keys = StreamKeys::from_secret(secret);
        assert_eq!(keys.id, g.stream, "grant key matches its stream");
        let mut r = Replica::new(keys);
        self.net.pull(&mut r).await;
        let cols: Map<String, Value> = r
            .store
            .cols
            .keys()
            .map(|c| (c.clone(), json!(r.store.list(c))))
            .collect();
        Ok(json!({ "grant": g.id, "label": g.label, "user": g.user, "data": cols }))
    }
}

/// A platform that rewrites the access log it serves (`/gate/v1/events`) before the client
/// sees it; every other request passes through untouched.
struct LogRewriter {
    inner: Http,
    edit: fn(&mut Value),
}

impl Transport for LogRewriter {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>> {
        let events = url.contains("/gate/v1/events");
        let (fut, edit) = (self.inner.request(method, url, headers, body), self.edit);
        Box::pin(async move {
            let mut r = fut.await?;
            if events && r.ok() {
                let mut v = r.json();
                edit(&mut v);
                r.body = v.to_string().into_bytes();
            }
            Ok(r)
        })
    }
    fn sleep(&self, ms: u64) -> Fut<()> {
        self.inner.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

fn rewriting(base: &str, edit: fn(&mut Value)) -> Platform {
    Platform::new(
        base,
        Arc::new(LogRewriter {
            inner: Native::new(Duration::from_secs(5)),
            edit,
        }),
    )
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}
fn set(col: &str, doc: &str, v: Value) -> DocChange {
    DocChange::set(col, doc, obj(v))
}

// ---- P1 confidentiality ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p1_a_full_breach_of_every_disk_reveals_no_customer_data() {
    let s = stack(3).await;
    let marks: Vec<String> = (0..12)
        .map(|i| format!("plaintext-{i}-{}", b64(&crypto::random::<6>())))
        .collect();
    let (mut alice, _) = s.user("alice").await;
    let (_bob, _) = s.user("bob").await;
    let space = alice.create_space(&marks[0]).await.unwrap();
    alice
        .add_member(&space, "bob@x.com", "member")
        .await
        .unwrap();
    let (index, _) = alice.space_index(&space).unwrap();
    for m in &marks[1..] {
        let case = alice
            .create_child(&index, "cases", m, obj(json!({ "title": m })))
            .await
            .unwrap();
        alice
            .write(&case, vec![set("notes", m, json!({ "body": m }))])
            .unwrap();
        alice.sync(&case).await.unwrap();
        alice.grant("support", &case, "help", 5).await.unwrap();
    }
    alice.sync_home().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let disk = s.disk();
    assert!(disk.len() > 100_000);
    // The gate's database too: every row of every table in its schema.
    let gate = s.gate_rows().await;
    assert!(gate.len() > 10_000);
    for m in &marks {
        assert!(
            !disk.windows(m.len()).any(|w| w == m.as_bytes()),
            "found {m} on disk"
        );
        assert!(
            !gate.windows(m.len()).any(|w| w == m.as_bytes()),
            "found {m} in the gate's database"
        );
    }
}

// ---- P2 integrity -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p2_nodes_store_only_ops_signed_by_the_stream_key_and_serve_only_key_holders() {
    let s = stack(3).await;
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    let mut c = HybridClock::random();
    let op = r
        .change(&mut c, None, vec![set("c", "d", json!({ "x": 1 }))])
        .unwrap();
    s.net.push(&mut r).await;
    let node = &s.net.nodes[0].url;
    let other = StreamKeys::generate();
    let push = |key: String, op: Claim| {
        s.http
            .post(format!("{node}/v1/streams/{}/ops", keys.id))
            .json(&json!({ "key": key, "ops": [op] }))
            .send()
    };
    let receipts = |v: Value| v["receipts"].as_array().map(|a| a.len()).unwrap_or(0);

    let mut swapped = op.clone();
    swapped.sig = other.sign_claim("op", &json!({})).sig; // valid-looking signature by someone else
    assert_eq!(
        receipts(
            push(keys.public_b64(), swapped)
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        ),
        0,
        "forged replay of a real op id"
    );
    let body: haystash_core::stream::OpBody = op.open("op", keys.verify_key()).unwrap();
    let forged = other.sign_claim("op", &body);
    assert_eq!(
        receipts(
            push(keys.public_b64(), forged)
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        ),
        0,
        "well-formed op signed by another key"
    );
    assert_eq!(
        push(other.public_b64(), op.clone()).await.unwrap().status(),
        400,
        "someone else's key claiming the stream"
    );
    assert_eq!(
        receipts(
            push(keys.public_b64(), op.clone())
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        ),
        1,
        "honest replay is idempotent"
    );

    let get = |auth: Option<String>| {
        let q = s.http.get(format!("{node}/v1/streams/{}/ops", keys.id));
        match auth {
            Some(a) => q.header("x-haystash-auth", a),
            None => q,
        }
        .send()
    };
    let now = haystash_core::hlc::now_ms();
    assert_eq!(get(None).await.unwrap().status(), 401);
    assert_eq!(
        get(Some(other.read_auth("read", now)))
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        get(Some(keys.read_auth("read", now - 10 * 60_000)))
            .await
            .unwrap()
            .status(),
        401,
        "stale"
    );
    assert_eq!(
        get(Some(keys.read_auth("subscribe", now)))
            .await
            .unwrap()
            .status(),
        401,
        "scope bound"
    );
    assert_eq!(
        get(Some(keys.read_auth("read", now)))
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn p2_a_node_rewriting_its_own_database_is_detected_by_readers() {
    let s = stack(3).await;
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    r.change(
        &mut HybridClock::random(),
        None,
        vec![set("c", "d", json!({ "balance": 100 }))],
    )
    .unwrap();
    s.net.push(&mut r).await;
    assert!(wait_converged(&s.net, &keys, 5000).await);
    let db = rusqlite::Connection::open(s.dir.join("node-1/node.db")).unwrap();
    let json: String = db
        .query_row("SELECT claim FROM ops WHERE stream=?1", [&keys.id], |r| {
            r.get(0)
        })
        .unwrap();
    let mut claim: Claim = serde_json::from_str(&json).unwrap();
    let mut body = unb64(&claim.body).unwrap();
    let i = body.len() / 2;
    body[i] ^= 1;
    claim.body = b64(&body);
    db.execute(
        "UPDATE ops SET claim=?1 WHERE stream=?2",
        rusqlite::params![serde_json::to_string(&claim).unwrap(), keys.id],
    )
    .unwrap();
    let mut victim = Replica::new(keys.clone());
    assert_eq!(s.single(0).pull(&mut victim).await.rejected, 1);
    assert!(victim.store.get("c", "d").is_none(), "never applied");
    let mut ok = Replica::new(keys);
    s.net.pull(&mut ok).await;
    assert_eq!(
        ok.store.get("c", "d").unwrap()["balance"],
        json!(100),
        "honest nodes outvote"
    );
}

// ---- P3 / P4 custody and platform control -------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p3_unlocking_needs_two_parties_and_devices_need_the_users_key() {
    let s = stack(3).await;
    let (mut alice, code) = s.user("alice").await;
    let notes = StreamKeys::generate();
    alice
        .remember(&notes, "stream", "notes", json!({}))
        .unwrap();
    alice.adopt(Replica::new(notes.clone()));
    alice
        .write(
            &notes.id,
            vec![set("n", "1", json!({ "t": "secret plan" }))],
        )
        .unwrap();
    alice.sync(&notes.id).await.unwrap();
    alice.sync_home().await;
    let creds = alice.creds.clone();

    let SignIn::Unlocked(again) =
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, Some(creds.clone()))
            .await
            .unwrap()
    else {
        panic!()
    };
    assert_eq!(again.sign_key_id(), alice.sign_key_id());
    assert_eq!(
        Session::sign_in(
            &s.p,
            &s.net,
            "alice@x.com",
            "wrong password!!",
            Some(creds.clone())
        )
        .await
        .err()
        .unwrap()
        .status(),
        Some(401)
    );
    let mut stolen = creds.clone();
    stolen.device_seed = crypto::Secret::random().export_factor();
    assert_eq!(
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, Some(stolen))
            .await
            .err()
            .unwrap()
            .status(),
        Some(403),
        "device file without its signing key"
    );

    // New browser: password only → needs a device; recovery code + gate → same identity and data.
    let SignIn::NeedsDevice { user_id, session } =
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, None)
            .await
            .unwrap()
    else {
        panic!()
    };
    assert!(Session::recover(
        &s.p,
        &s.net,
        "alice@x.com",
        &user_id,
        &session,
        &haystash_core::RecoveryCode::generate().display(),
        "phone"
    )
    .await
    .is_err());
    let mut rec = Session::recover(
        &s.p,
        &s.net,
        "alice@x.com",
        &user_id,
        &session,
        &code.display(),
        "new laptop",
    )
    .await
    .unwrap();
    rec.sync(&notes.id).await.unwrap();
    assert_eq!(
        rec.replica(&notes.id).unwrap().store.get("n", "1").unwrap()["t"],
        json!("secret plan")
    );

    // Device approval: the existing device checks the code against the keys, then seals the root.
    // On a sign-in of its own: the one above now belongs to the new laptop (one session, one
    // device), so the gate refuses to enrol another device with it.
    let SignIn::NeedsDevice { session, .. } =
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, None)
            .await
            .unwrap()
    else {
        panic!()
    };
    let pending = Session::request_approval(&s.p, &session, "tablet")
        .await
        .unwrap();
    assert!(
        again.approve_device(&pending.id, "ZZZZZZ").await.is_err(),
        "mismatched code refused"
    );
    again
        .approve_device(&pending.id, &pending.code)
        .await
        .unwrap();
    let tablet = Session::complete_approval(
        &s.p,
        &s.net,
        "alice@x.com",
        &user_id,
        &session,
        &pending,
        "tablet",
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(tablet.sign_key_id(), alice.sign_key_id());

    // The platform cannot add a device: it doesn't hold the user's key.
    let dev = b64(SigningKey::generate().public());
    let fake = Claim::sign(
        &SigningKey::generate(),
        "device",
        &json!({ "user": alice.user_id, "device_key": dev }),
    );
    let r = s
        .http
        .post(format!("{}/gate/v1/devices", s.base_url))
        .bearer_auth(&alice.session)
        .json(&json!({ "name": "evil", "key": dev, "proof": fake }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn p4_the_platform_controls_access_without_having_it() {
    let s = stack(3).await;
    let (alice, code) = s.user("alice").await;
    let creds = alice.creds.clone();
    use reqwest::Method as M;
    assert_eq!(
        s.admin(
            M::POST,
            &format!("/gate/v1/admin/devices/{}/revoke", creds.device_id),
            None
        )
        .await,
        200
    );
    assert_eq!(
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, Some(creds.clone()))
            .await
            .err()
            .unwrap()
            .status(),
        Some(403),
        "revoked device"
    );
    s.admin(
        M::POST,
        &format!("/gate/v1/admin/users/{}/suspend", alice.user_id),
        None,
    )
    .await;
    assert_eq!(
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, None)
            .await
            .err()
            .unwrap()
            .status(),
        Some(403),
        "suspended"
    );
    s.admin(
        M::POST,
        &format!("/gate/v1/admin/users/{}/reactivate", alice.user_id),
        None,
    )
    .await;
    let SignIn::NeedsDevice { user_id, session } =
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, None)
            .await
            .unwrap()
    else {
        panic!()
    };
    let back = Session::recover(
        &s.p,
        &s.net,
        "alice@x.com",
        &user_id,
        &session,
        &code.display(),
        "replacement",
    )
    .await
    .unwrap();
    s.admin(
        M::POST,
        &format!("/gate/v1/admin/users/{}/signout", alice.user_id),
        None,
    )
    .await;
    assert_eq!(
        back.platform
            .gate("GET", "/me", Some(&back.session), None)
            .await
            .err()
            .unwrap()
            .status(),
        Some(401)
    );
    // Delete = crypto-shred: the gate's factors are destroyed; no device or code works again.
    assert_eq!(
        s.admin(
            M::DELETE,
            &format!("/gate/v1/admin/users/{}", alice.user_id),
            None
        )
        .await,
        200
    );
    assert!(
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, Some(back.creds.clone()))
            .await
            .is_err()
    );
    // Lockout after repeated wrong passwords; admin API closed without the token.
    s.user("bob").await;
    for _ in 0..10 {
        let _ = Session::sign_in(&s.p, &s.net, "bob@x.com", "nope nope nope", None).await;
    }
    assert_eq!(
        Session::sign_in(&s.p, &s.net, "bob@x.com", PW, None)
            .await
            .err()
            .unwrap()
            .status(),
        Some(429)
    );
    assert_eq!(
        s.http
            .get(format!("{}/gate/v1/admin/users", s.base_url))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn p4_consent_grants_are_scoped_logged_revocable_and_the_log_is_tamper_evident() {
    let s = stack(3).await;
    let (mut alice, _) = s.user("alice").await;
    let (a, b) = (StreamKeys::generate(), StreamKeys::generate());
    for (k, text) in [(&a, "please help with this one"), (&b, "private")] {
        alice.remember(k, "stream", "x", json!({})).unwrap();
        alice.adopt(Replica::new(k.clone()));
        alice
            .write(&k.id, vec![set("notes", "n", json!({ "t": text }))])
            .unwrap();
        alice.sync(&k.id).await.unwrap();
    }
    let gid = alice
        .grant("support", &a.id, "Billing question", 30)
        .await
        .unwrap();
    let v = s.support_view(&gid).await.unwrap();
    assert_eq!(
        v["data"]["notes"][0]["t"],
        json!("please help with this one")
    );
    assert!(
        !v.to_string().contains("private"),
        "only the granted stream"
    );
    assert!(alice
        .access_log()
        .await
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "grant_used"));
    alice.revoke_grant(&gid).await.unwrap();
    assert_eq!(s.support_view(&gid).await.err(), Some(403));

    // A platform that serves the log with the use edited out, or deleted: the client re-hashes
    // the chain against the gate's signed head and refuses it.
    let honest = alice.platform.clone();
    alice.platform = rewriting(&s.base_url, |v| {
        for e in v["events"].as_array_mut().unwrap() {
            if e["kind"] == "grant_used" {
                e["detail_raw"] = json!("{}");
                e["detail"] = json!({});
            }
        }
    });
    assert!(alice.access_log().await.is_err(), "edited history detected");
    alice.platform = rewriting(&s.base_url, |v| {
        v["events"]
            .as_array_mut()
            .unwrap()
            .retain(|e| e["kind"] != "grant_used")
    });
    assert!(
        alice.access_log().await.is_err(),
        "deleted history detected"
    );
    alice.platform = honest;
    alice.access_log().await.unwrap();

    // The same edits made in the gate's database: since rows carry MACs and the gate re-hashes
    // the chain before it signs a head, the gate itself now refuses to serve the log.
    let db = s.db.client().await;
    db.execute("UPDATE events SET detail='{}' WHERE kind='grant_used'", &[])
        .await
        .unwrap();
    assert!(alice.access_log().await.is_err(), "edited history refused");
    db.execute("DELETE FROM events WHERE kind='grant_used'", &[])
        .await
        .unwrap();
    assert!(alice.access_log().await.is_err(), "deleted history refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn p4_escape_hatch_works_with_the_platform_gone_and_can_be_disabled() {
    let mut s = stack(3).await;
    let (mut alice, code) = s.user("alice").await;
    let notes = StreamKeys::generate();
    alice
        .remember(&notes, "stream", "notes", json!({}))
        .unwrap();
    alice.adopt(Replica::new(notes.clone()));
    alice
        .write(
            &notes.id,
            vec![set("n", "1", json!({ "t": "survives the platform" }))],
        )
        .unwrap();
    alice.sync(&notes.id).await.unwrap();
    alice.sync_home().await;
    let mut pol: Value = s
        .http
        .get(format!("{}/gate/v1/admin/policy", s.base_url))
        .header("x-admin-token", ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    pol["allow_escape_hatch"] = json!(false);
    s.admin(reqwest::Method::PUT, "/gate/v1/admin/policy", Some(pol))
        .await;
    let (_, bob_code) = s.user("bob").await;

    let base = s.base_url.clone();
    drop(s.gate.take()); // the platform disappears; only the storage nodes remain
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(haystash_gate::tls::http_client()
        .get(format!("{base}/gate/v1/info"))
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .is_err());
    assert!(
        Escaped::unlock(&s.net, "alice@x.com", "wrong password!!", &code.display())
            .await
            .is_err()
    );
    assert!(
        Escaped::unlock(&s.net, "alice@x.com", PW, &bob_code.display())
            .await
            .is_err()
    );
    let mut e = Escaped::unlock(&s.net, "alice@x.com", PW, &code.display())
        .await
        .unwrap();
    assert!(e.keyring().iter().any(|k| k.id == notes.id));
    assert_eq!(
        e.open(&notes.id)
            .await
            .unwrap()
            .store
            .get("n", "1")
            .unwrap()["t"],
        json!("survives the platform")
    );
    assert!(
        Escaped::unlock(&s.net, "bob@x.com", PW, &bob_code.display())
            .await
            .is_err(),
        "policy disabled it for Bob"
    );
}

/// The worst case: the user's only computer is wiped. With the recovery code they get everything
/// back on a new device. A user who lost the code (but still has a device) can replace it, and
/// the old code then stops working everywhere: with the gate, and as an escape hatch on the nodes.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_lost_recovery_code_can_be_replaced_and_a_wiped_device_recovers_everything() {
    let s = stack(3).await;
    let (mut alice, old_code) = s.user("alice").await;
    let notes = StreamKeys::generate();
    alice
        .remember(&notes, "stream", "notes", json!({}))
        .unwrap();
    alice.adopt(Replica::new(notes.clone()));
    alice
        .write(
            &notes.id,
            vec![set("n", "1", json!({ "t": "client files" }))],
        )
        .unwrap();
    alice.sync(&notes.id).await.unwrap();
    alice.sync_home().await;
    let old_escape = haystash_core::custody::escape_stream(&old_code, "alice@x.com");
    let mut probe = Replica::new(old_escape.clone());
    s.net.pull(&mut probe).await;
    let old_ops: Vec<String> = probe.ops().map(|c| c.id()).collect();
    assert!(!old_ops.is_empty(), "signup stored an escape copy");

    // A wrong password changes nothing.
    assert!(alice
        .replace_recovery_code("wrong password!!")
        .await
        .is_err());
    // A stolen password session alone can't swap the recovery code: it lacks the user's key.
    let ticket: Value = s
        .http
        .post(format!("{}/gate/v1/recovery/new", s.base_url))
        .bearer_auth(&alice.session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let forged = Claim::sign(
        &SigningKey::generate(),
        haystash_core::custody::KIND_RECOVERY,
        &haystash_core::custody::RecoveryProof {
            user: alice.user_id.clone(),
            wrap: b64(&[0u8; 60]),
            ticket: ticket["ticket"].as_str().unwrap().into(),
            ts: s.net.http().now(),
        },
    );
    let r = s
        .http
        .put(format!("{}/gate/v1/recovery", s.base_url))
        .bearer_auth(&alice.session)
        .json(&json!({ "proof": forged }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    let new = alice.replace_recovery_code(PW).await.unwrap();
    assert!(new.old_escape_removed);
    let new_code = new.code;

    // The laptop is wiped: no device credentials left anywhere.
    drop(alice);
    let SignIn::NeedsDevice { user_id, session } =
        Session::sign_in(&s.p, &s.net, "alice@x.com", PW, None)
            .await
            .unwrap()
    else {
        panic!()
    };
    assert!(
        Session::recover(
            &s.p,
            &s.net,
            "alice@x.com",
            &user_id,
            &session,
            &old_code.display(),
            "new laptop"
        )
        .await
        .is_err(),
        "the replaced code no longer works with the gate"
    );
    let mut back = Session::recover(
        &s.p,
        &s.net,
        "alice@x.com",
        &user_id,
        &session,
        &new_code.display(),
        "new laptop",
    )
    .await
    .unwrap();
    back.sync(&notes.id).await.unwrap();
    assert_eq!(
        back.replica(&notes.id)
            .unwrap()
            .store
            .get("n", "1")
            .unwrap()["t"],
        json!("client files"),
        "everything that was synced comes back"
    );

    // Escape hatch: the new code works; the old copy is gone from every node's disk.
    let mut e = Escaped::unlock(&s.net, "alice@x.com", PW, &new_code.display())
        .await
        .unwrap();
    assert_eq!(
        e.open(&notes.id)
            .await
            .unwrap()
            .store
            .get("n", "1")
            .unwrap()["t"],
        json!("client files")
    );
    assert!(
        Escaped::unlock(&s.net, "alice@x.com", PW, &old_code.display())
            .await
            .is_err()
    );
    assert!(wait_converged(&s.net, &old_escape, 10_000).await);
    for i in 1..=3 {
        let db = rusqlite::Connection::open(s.dir.join(format!("node-{i}/node.db"))).unwrap();
        for id in &old_ops {
            let n: i64 = db
                .query_row(
                    "SELECT COUNT(*) FROM ops WHERE stream=?1 AND id=?2",
                    [&old_escape.id, id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 0, "node {i} deleted the old escape copy");
        }
    }

    // Replacing again from the recovered device works too (the record travelled with the account).
    let again = back.replace_recovery_code(PW).await.unwrap();
    assert!(again.old_escape_removed);
    assert!(
        Escaped::unlock(&s.net, "alice@x.com", PW, &new_code.display())
            .await
            .is_err()
    );
    assert!(
        Escaped::unlock(&s.net, "alice@x.com", PW, &again.code.display())
            .await
            .is_ok()
    );
}

// ---- P5 removal -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p5_removed_members_lose_access_to_new_data_only() {
    let s = stack(3).await;
    let (mut alice, _) = s.user("alice").await;
    let (mut bob, _) = s.user("bob").await;
    let (mut carol, _) = s.user("carol").await;
    let space = alice.create_space("Firm").await.unwrap();
    alice
        .add_member(&space, "bob@x.com", "member")
        .await
        .unwrap();
    alice
        .add_member(&space, "carol@x.com", "member")
        .await
        .unwrap();
    let (index, _) = alice.space_index(&space).unwrap();
    let case = alice
        .create_child(&index, "cases", "c1", obj(json!({ "title": "Case" })))
        .await
        .unwrap();
    alice
        .write(&case, vec![set("notes", "old", json!({ "t": "before" }))])
        .unwrap();
    alice.sync(&case).await.unwrap();
    assert_eq!(read_case(&mut carol, &space).await.1, vec!["before"]);
    let carol_id = carol.user_id.clone();
    alice.remove_members(&space, &[carol_id]).await.unwrap();
    let (idx2, _) = alice.space_index(&space).unwrap();
    let case2 = alice
        .replica(&idx2)
        .unwrap()
        .store
        .get("cases", "c1")
        .unwrap()["stream"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(case2, case, "every key was replaced");
    alice
        .write(&case2, vec![set("notes", "new", json!({ "t": "after" }))])
        .unwrap();
    alice.sync(&case2).await.unwrap();
    let (epoch, notes) = read_case(&mut bob, &space).await;
    assert_eq!((epoch, notes.len()), (1, 2), "Bob follows the rotation");
    let (epoch, notes) = read_case(&mut carol, &space).await;
    assert_eq!(
        (epoch, notes),
        (0, vec!["before".to_string()]),
        "Carol keeps the past, gets nothing new"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn p5_writes_racing_a_rotation_are_carried_forward_but_never_a_removed_members() {
    let s = stack(3).await;
    let (mut alice, _) = s.user("alice").await;
    let (mut bob, _) = s.user("bob").await;
    let (mut carol, _) = s.user("carol").await;
    let space = alice.create_space("Firm").await.unwrap();
    alice
        .add_member(&space, "bob@x.com", "member")
        .await
        .unwrap();
    alice
        .add_member(&space, "carol@x.com", "member")
        .await
        .unwrap();
    let (index, _) = alice.space_index(&space).unwrap();
    let case = alice
        .create_child(&index, "cases", "c1", obj(json!({ "title": "Case" })))
        .await
        .unwrap();
    alice
        .write(&case, vec![set("notes", "a", json!({ "t": "before" }))])
        .unwrap();
    alice.sync(&case).await.unwrap();
    read_case(&mut bob, &space).await;
    read_case(&mut carol, &space).await;
    // Bob and Carol write while Alice rotates: their writes reach the old stream only after
    // Alice copied it. Bob edits an existing note, adds one, and deletes Alice's.
    bob.write(
        &case,
        vec![
            set("notes", "b", json!({ "t": "bob, late" })),
            set("notes", "a", json!({ "t": "edited late" })),
        ],
    )
    .unwrap();
    carol
        .write(
            &case,
            vec![set("notes", "c", json!({ "t": "carol, late" }))],
        )
        .unwrap();
    let carol_id = carol.user_id.clone();
    alice.remove_members(&space, &[carol_id]).await.unwrap();
    bob.sync(&case).await.unwrap();
    carol.sync(&case).await.unwrap();
    bob.write(&case, vec![DocChange::delete("notes", "b")])
        .unwrap();
    bob.write(
        &case,
        vec![set("notes", "d", json!({ "t": "bob, later still" }))],
    )
    .unwrap();
    bob.sync(&case).await.unwrap();
    assert!(
        bob.replica(&case).unwrap().rotated_to.is_some(),
        "Bob's write landed after the rotation"
    );
    // Bob follows the rotation; his device carries his own late writes into the new stream.
    let (epoch, _) = read_case(&mut bob, &space).await;
    assert_eq!(epoch, 1);
    let (_, mut notes) = read_case(&mut alice, &space).await;
    notes.sort();
    assert_eq!(
        notes,
        vec!["bob, later still", "edited late"],
        "Bob's late edit, add and delete all arrive; Carol's write does not"
    );
    // Carrying is idempotent.
    let (_, again) = read_case(&mut bob, &space).await;
    assert_eq!(again.len(), 2);
}

/// What a member can read of case c1: (key epoch, note texts).
async fn read_case(s: &mut Session, space: &str) -> (u64, Vec<String>) {
    s.receive().await.unwrap();
    let (idx, epoch) = s.space_index(space).unwrap();
    s.sync(&idx).await.unwrap();
    let c = s.replica(&idx).unwrap().store.get("cases", "c1").unwrap()["stream"]
        .as_str()
        .unwrap()
        .to_string();
    s.sync(&c).await.unwrap();
    let notes = s
        .replica(&c)
        .unwrap()
        .store
        .list("notes")
        .iter()
        .map(|n| n["t"].as_str().unwrap().to_string())
        .collect();
    (epoch, notes)
}

// ---- P6 key transparency --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p6_key_substitution_and_split_views_are_caught() {
    let s = stack(3).await;
    let (mut alice, _) = s.user("alice").await;
    let (bob, _) = s.user("bob").await;
    alice
        .lookup("bob@x.com")
        .await
        .expect("honest directory verifies");
    // A platform substitutes a complete identity it generated and self-signed itself. It holds
    // the gate's master key, so it also signs the changed row as the gate would (the row MACs
    // stop someone with SQL access alone, not the platform).
    let gate = s.db.client().await;
    let saved = gate
        .query_one(
            "SELECT sign_pub, box_pub, entry FROM users WHERE email='bob@x.com'",
            &[],
        )
        .await
        .unwrap();
    let saved: (String, String, String) = (saved.get(0), saved.get(1), saved.get(2));
    let fake = UserKeys::generate();
    let entry = Claim::sign(
        &fake.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: "bob@x.com".into(),
            sign_pub: fake.sign_public_b64(),
            box_pub: fake.box_public_b64(),
        },
    );
    gate.execute(
        "UPDATE users SET sign_pub=$1, box_pub=$2, entry=$3 WHERE email='bob@x.com'",
        &[
            &fake.sign_public_b64(),
            &fake.box_public_b64(),
            &serde_json::to_string(&entry).unwrap(),
        ],
    )
    .await
    .unwrap();
    s.gate().resign_user_row(&bob.user_id).await.unwrap();
    assert!(alice
        .lookup("bob@x.com")
        .await
        .unwrap_err()
        .to_string()
        .contains("not in the platform's key log"));
    gate.execute(
        "UPDATE users SET sign_pub=$1, box_pub=$2, entry=$3 WHERE email='bob@x.com'",
        &[&saved.0, &saved.1, &saved.2],
    )
    .await
    .unwrap();
    s.gate().resign_user_row(&bob.user_id).await.unwrap();
    alice.lookup("bob@x.com").await.unwrap();
    // Split view: the platform signs a different log of the same size and shows it to a witness.
    let gate_key = SigningKey::from_seed(&crypto::hkdf32(&s.master, "gate-sign"));
    let mut leaves: Vec<kt::Hash> = gate
        .query("SELECT entry FROM kt ORDER BY idx", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| kt::leaf_hash(&r.get::<_, Vec<u8>>(0)))
        .collect();
    leaves[1] = kt::leaf_hash(&kt::leaf("u_evil", &entry));
    let forked = Claim::sign(
        &gate_key,
        kt::KIND_STH,
        &kt::tree_head(&leaves, haystash_core::hlc::now_ms()),
    );
    let r = s
        .http
        .post(format!("{}/v1/witness", s.net.nodes[0].url))
        .json(&json!({ "key": b64(gate_key.public()), "sth": forked, "proof": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409, "the witness refuses and records the fork");
    assert!(alice
        .lookup("bob@x.com")
        .await
        .unwrap_err()
        .to_string()
        .contains("conflicting key logs"));
}

// ---- P7 durability and placement ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p7_acknowledged_writes_survive_crashes_and_nodes_heal() {
    let s = stack(3).await;
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    let mut c = HybridClock::random();
    s.stop_node(0).await;
    r.change(&mut c, None, vec![set("c", "a", json!({ "v": 1 }))])
        .unwrap();
    let p = s.net.push(&mut r).await;
    assert_eq!((p.durable, p.nodes_ok), (1, 2), "2 of 3 is a quorum");
    s.stop_node(1).await;
    r.change(&mut c, None, vec![set("c", "b", json!({ "v": 2 }))])
        .unwrap();
    let p = s.net.push(&mut r).await;
    assert_eq!(
        (p.durable, p.still_pending),
        (0, 1),
        "1 of 3 is not durable; stays in the outbox"
    );
    s.start_node(0).await.unwrap();
    s.start_node(1).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.net.push(&mut r).await.still_pending, 0);
    assert!(
        wait_converged(&s.net, &keys, 10_000).await,
        "gossip heals every node"
    );
    for i in 0..3 {
        let mut probe = Replica::new(keys.clone());
        s.single(i).pull(&mut probe).await;
        assert_eq!(probe.store.doc_count(), 2, "node {i} has everything");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn p7_placement_is_static_and_each_stream_lives_on_exactly_three_of_five_nodes() {
    let s = stack(5).await;
    let mut per_node = [0usize; 5];
    for i in 0..30 {
        let keys = StreamKeys::generate();
        let mut r = Replica::new(keys.clone());
        r.change(
            &mut HybridClock::random(),
            None,
            vec![set("x", "y", json!({ "i": i }))],
        )
        .unwrap();
        assert_eq!(s.net.push(&mut r).await.durable, 1);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut holders = vec![];
        for n in 0..5 {
            let mut probe = Replica::new(keys.clone());
            s.single(n).pull(&mut probe).await;
            if probe.store.doc_count() == 1 {
                holders.push(n);
            }
        }
        tokio::time::sleep(Duration::from_millis(400)).await; // give gossip every chance to over-spread
        let mut after = vec![];
        for n in 0..5 {
            let mut probe = Replica::new(keys.clone());
            s.single(n).pull(&mut probe).await;
            if probe.store.doc_count() == 1 {
                after.push(n);
            }
        }
        let mut want = s.net.targets(&keys.id);
        want.sort();
        assert_eq!(after, want, "stream on exactly its placement set");
        after.iter().for_each(|&n| per_node[n] += 1);
        let _ = holders;
    }
    assert!(per_node.iter().all(|&n| n >= 8), "unbalanced {per_node:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn p7_compaction_and_erasure_coded_archives() {
    let s = stack(5).await;
    let keys = StreamKeys::generate();
    let (mut a, mut b) = (Replica::new(keys.clone()), Replica::new(keys.clone()));
    let (mut ca, mut cb) = (
        HybridClock::new("devA").unwrap(),
        HybridClock::new("devB").unwrap(),
    );
    for i in 0..200 {
        a.change(
            &mut ca,
            None,
            vec![set(
                "docs",
                &format!("d{i}"),
                json!({ "body": format!("document {i}") }),
            )],
        )
        .unwrap();
    }
    s.net.push(&mut a).await;
    b.change(
        &mut cb,
        None,
        vec![set("docs", "late", json!({ "kept": true }))],
    )
    .unwrap();
    assert_eq!(s.net.archive(&mut a, &mut ca, None).await.unwrap(), (3, 2));
    s.net.push(&mut b).await;
    for i in 1..=5 {
        let db = rusqlite::Connection::open(s.dir.join(format!("node-{i}/node.db"))).unwrap();
        let n: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM shards WHERE stream=?1",
                [&keys.id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            n, 1,
            "node-{i} holds exactly one shard: no node has the whole archive"
        );
    }
    s.stop_node(0).await;
    s.stop_node(3).await;
    let mut fresh = Replica::new(keys.clone());
    let out = s.net.pull(&mut fresh).await;
    assert_eq!(out.archives_rebuilt, 1);
    assert_eq!(
        fresh.store.doc_count(),
        201,
        "200 from the archive (any 3 of 5 shards) + the concurrent late write"
    );
}

// ---- P8 accountability ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p8_dropping_acknowledged_data_yields_proof_and_honest_nodes_cannot_be_framed() {
    let s = stack(3).await;
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    let mut c = HybridClock::random();
    let op = r
        .change(&mut c, None, vec![set("c", "a", json!({ "v": 1 }))])
        .unwrap();
    let receipts = s.net.push(&mut r).await.receipts;
    assert!(
        receipts.len() >= 2,
        "durable = a quorum (2 of 3) of verified receipts"
    );
    for (i, rc) in &receipts {
        assert!(matches!(
            s.net.audit(&keys, *i, rc, &op.id()).await,
            Audit::Held
        ));
    }
    let (cheater, rc) = receipts[1].clone();
    let db =
        rusqlite::Connection::open(s.dir.join(format!("node-{}/node.db", cheater + 1))).unwrap();
    assert_eq!(
        db.execute("DELETE FROM ops WHERE id=?1", [op.id()])
            .unwrap(),
        1
    );
    let Audit::Fault {
        receipt, statement, ..
    } = s.net.audit(&keys, cheater, &rc, &op.id()).await
    else {
        panic!("expected proof")
    };
    let node_key = &s.net.nodes[cheater].key;
    assert!(
        haystash_core::audit::check_evidence(&receipt, &statement, node_key, keys.verify_key())
            .unwrap()
            .is_some(),
        "anyone can verify"
    );
    let honest = &s.net.nodes[(cheater + 1) % 3].key;
    assert!(
        haystash_core::audit::check_evidence(&receipt, &statement, honest, keys.verify_key())
            .is_err(),
        "can't be pinned on another node"
    );
    let _ = KIND_RECEIPT;
    // Legitimate compaction by the stream owner is not misbehavior.
    let mut owner = Replica::new(keys.clone());
    s.net.pull(&mut owner).await;
    owner.snapshot(&mut c, None).unwrap();
    s.net.push(&mut owner).await;
    let (i0, rc0) = &receipts[0];
    assert!(matches!(
        s.net.audit(&keys, *i0, rc0, &op.id()).await,
        Audit::Held
    ));
}

// ---- P9 post-quantum, plus transport limits ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn p9_every_signature_and_seal_is_hybrid_and_both_halves_are_required() {
    let s = stack(3).await;
    let (mut alice, _) = s.user("alice").await;
    s.user("bob").await;
    let v = alice.lookup("bob@x.com").await.unwrap();
    assert_eq!(
        unb64(v["sign_pub"].as_str().unwrap()).unwrap().len(),
        crypto::SIGN_PUB_LEN
    );
    assert_eq!(
        unb64(v["box_pub"].as_str().unwrap()).unwrap().len(),
        crypto::BOX_PUB_LEN
    );
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    let op = r
        .change(
            &mut HybridClock::random(),
            None,
            vec![set("c", "d", json!({ "x": 1 }))],
        )
        .unwrap();
    let real = unb64(&op.sig).unwrap();
    assert_eq!(real.len(), crypto::SIG_LEN);
    let other = unb64(&StreamKeys::generate().sign_claim("op", &json!({})).sig).unwrap();
    for (name, sig) in [
        (
            "post-quantum half forged",
            [&real[..64], &other[64..]].concat(),
        ),
        (
            "classical half forged",
            [&other[..64], &real[64..]].concat(),
        ),
    ] {
        let mut bad = op.clone();
        bad.sig = b64(&sig);
        let v: Value = s
            .http
            .post(format!("{}/v1/streams/{}/ops", s.net.nodes[0].url, keys.id))
            .json(&json!({ "key": keys.public_b64(), "ops": [bad] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["receipts"].as_array().unwrap().len(), 0, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_serve_tls_and_enforce_rate_limits_and_quotas() {
    let dir = std::env::temp_dir().join(format!("node-tls-{}", b64(&crypto::random::<6>())));
    std::fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.key_pair.serialize_pem()).unwrap();
    let mut cfg =
        haystash_node::NodeConfig::new("tls", dir.join("db"), "127.0.0.1:0".parse().unwrap());
    cfg.tls = Some((dir.join("cert.pem"), dir.join("key.pem")));
    cfg.limits = haystash_node::Limits {
        rate_per_sec: 5.0,
        burst: 10.0,
        max_stream_bytes: 30_000,
        trust_forwarded: false,
        exempt: vec![],
    };
    let node = haystash_node::start(cfg).await.unwrap();
    let url = format!("https://localhost:{}", node.addr.port());
    let https = haystash_gate::tls::http_client_builder()
        .add_root_certificate(reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap())
        .build()
        .unwrap();
    assert!(https
        .get(format!("{url}/v1/health"))
        .send()
        .await
        .unwrap()
        .status()
        .is_success());
    assert!(
        haystash_gate::tls::http_client()
            .get(format!("{url}/v1/health"))
            .send()
            .await
            .is_err(),
        "untrusted certificate refused"
    );
    let key: Value = https
        .get(format!("{url}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let net = Network::from_registry(
        &json!({ "nodes": [{ "url": url, "key": key["key"] }], "replicas": 1, "epoch_seed": "" }),
        Native::with_client(https.clone()),
    )
    .unwrap();
    let keys = StreamKeys::generate();
    let mut r = Replica::new(keys.clone());
    let mut c = HybridClock::random();
    r.change(&mut c, None, vec![set("c", "a", json!({ "v": 1 }))])
        .unwrap();
    assert_eq!(net.push(&mut r).await.durable, 1, "writes over TLS");
    for i in 0..6 {
        r.change(
            &mut c,
            None,
            vec![set(
                "c",
                &format!("big{i}"),
                json!({ "v": "x".repeat(6000) }),
            )],
        )
        .unwrap();
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let resp = https
        .post(format!("{url}/v1/streams/{}/ops", keys.id))
        .json(&json!({ "key": keys.public_b64(), "ops": r.pending() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 507, "per-stream quota");
    let codes =
        futures::future::join_all((0..40).map(|_| https.get(format!("{url}/v1/health")).send()))
            .await;
    assert!(
        codes
            .iter()
            .filter(|r| r.as_ref().map(|r| r.status() == 429).unwrap_or(false))
            .count()
            > 20,
        "per-IP rate limit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn behind_a_proxy_each_client_has_its_own_rate_limit_and_exempt_addresses_are_not_limited() {
    let dir = std::env::temp_dir().join(format!("node-xff-{}", b64(&crypto::random::<6>())));
    let mut cfg =
        haystash_node::NodeConfig::new("xff", dir.join("db"), "127.0.0.1:0".parse().unwrap());
    cfg.limits = haystash_node::Limits {
        rate_per_sec: 1.0,
        burst: 4.0,
        trust_forwarded: true,
        exempt: vec!["203.0.113.9".parse().unwrap()],
        ..Default::default()
    };
    let node = haystash_node::start(cfg).await.unwrap();
    let url = format!("http://{}/v1/health", node.addr);
    let http = haystash_gate::tls::http_client();
    let metrics = http
        .get(format!("http://{}/metrics", node.addr))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics.contains("# TYPE haystash_node_store_ops gauge")
            && metrics.contains("haystash_node_rejected_total 0"),
        "Prometheus metrics:\n{metrics}"
    );
    let limited = |ip: &'static str, n: usize| {
        let (http, url) = (http.clone(), url.clone());
        async move {
            let mut hit = 0;
            for _ in 0..n {
                let r = http
                    .get(&url)
                    .header("x-forwarded-for", ip)
                    .send()
                    .await
                    .unwrap();
                hit += (r.status() == 429) as usize;
            }
            hit
        }
    };
    assert!(
        limited("198.51.100.1", 12).await >= 6,
        "a noisy client is limited"
    );
    assert_eq!(
        limited("198.51.100.2", 3).await,
        0,
        "...without affecting anyone else"
    );
    assert_eq!(
        limited("203.0.113.9", 30).await,
        0,
        "the operator's own load generator isn't limited"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
