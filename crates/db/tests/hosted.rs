//! Hosted mode (`haystash_db::hosted`): two projects on two fresh databases behind one host
//! router, with a directory held by the test.

mod common;

use async_trait::async_trait;
use common::{platform, psql_in, send, Response, TestDb, PW};
use haystash_db::hosted::{
    Compartments, HostMode, Lookup, ProjectDirectory, ProjectSettings, ProjectSpec,
};
use haystash_sdk::Account;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

#[derive(Clone)]
enum State {
    Active(ProjectSpec),
    Paused,
}

/// Holds a lookup after it has computed its answer, until resumed: the answer is the one from
/// before (a stale directory read racing with a delete).
struct Stall {
    skip: usize,
    reached: Arc<Notify>,
    resume: Arc<Notify>,
}

#[derive(Default)]
struct Dir {
    projects: Mutex<HashMap<String, State>>,
    lookups: AtomicUsize,
    touched: AtomicUsize,
    stall: Mutex<Option<Stall>>,
}

#[async_trait]
impl ProjectDirectory for Dir {
    async fn lookup(&self, reference: &str) -> anyhow::Result<Lookup> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = match self.projects.lock().unwrap().get(reference).cloned() {
            Some(State::Active(spec)) => Lookup::Active(spec),
            Some(State::Paused) => Lookup::Paused,
            None => Lookup::Unknown,
        };
        let stall = {
            let mut s = self.stall.lock().unwrap();
            match s.as_mut() {
                Some(st) if st.skip > 0 => {
                    st.skip -= 1;
                    None
                }
                Some(_) => s.take(),
                None => None,
            }
        };
        if let Some(st) = stall {
            st.reached.notify_one();
            st.resume.notified().await;
        }
        Ok(answer)
    }

    fn touched(&self, _reference: &str) {
        self.touched.fetch_add(1, Ordering::SeqCst);
    }
}

impl Dir {
    fn set(&self, reference: &str, state: Option<State>) {
        let mut m = self.projects.lock().unwrap();
        match state {
            Some(s) => m.insert(reference.to_string(), s),
            None => m.remove(reference),
        };
    }

    fn spec(&self, reference: &str) -> ProjectSpec {
        match self.projects.lock().unwrap().get(reference) {
            Some(State::Active(s)) => s.clone(),
            _ => panic!("{reference} is not active"),
        }
    }
}

fn spec(reference: &str, db: &TestDb) -> ProjectSpec {
    ProjectSpec {
        reference: reference.into(),
        database_url: db.url.clone(),
        master_key: haystash_core::crypto::random::<32>(),
        admin_token: haystash_core::encoding::b64(&haystash_core::crypto::random::<24>()),
        settings: ProjectSettings::default(),
        anchor: Arc::new(haystash_gate::anchor::MemoryAnchor::default()),
    }
}

struct Host {
    comps: Arc<Compartments>,
    dir: Arc<Dir>,
    /// `http://127.0.0.1:<port>`.
    base: String,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    /// `aaaa`'s and `bbbb`'s. Last: dropped after the server.
    dbs: Vec<TestDb>,
}

impl Drop for Host {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Long enough that no test sees an idle compartment unloaded.
const STAY_LOADED: Duration = Duration::from_secs(600);

/// Projects `aaaa` and `bbbb` on fresh databases (not loaded yet), served in `mode`.
async fn host(mode: HostMode) -> Host {
    host_idle(mode, STAY_LOADED).await
}

/// As [`host`], with compartments unloaded after `idle`.
async fn host_idle(mode: HostMode, idle: Duration) -> Host {
    let dir = Arc::new(Dir::default());
    let (a, b) = (TestDb::create(), TestDb::create());
    dir.set("aaaa", Some(State::Active(spec("aaaa", &a))));
    dir.set("bbbb", Some(State::Active(spec("bbbb", &b))));
    let comps = Compartments::new(dir.clone(), idle);
    let app = comps.public_router(mode);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Host {
        comps,
        dir,
        base,
        http: haystash_db::tls::http_client(),
        server,
        dbs: vec![a, b],
    }
}

impl Host {
    fn req(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        )
    }

    /// An in-process admin call.
    async fn admin(
        &self,
        reference: &str,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Response {
        let req = axum::extract::Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            ))
            .unwrap();
        let resp = self.comps.admin(reference, req).await;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        Response {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }

    /// Change `reference`'s settings in the directory (a loaded compartment keeps its own until
    /// it is unloaded).
    fn change_settings(&self, reference: &str, change: impl FnOnce(&mut ProjectSettings)) {
        let mut spec = self.dir.spec(reference);
        change(&mut spec.settings);
        self.dir.set(reference, Some(State::Active(spec)));
    }

    /// A new service key for `reference` (through the admin call).
    async fn service_key(&self, reference: &str) -> String {
        let r = self
            .admin(reference, "POST", "/admin/keys/rotate", None)
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        r.body["key"].as_str().unwrap().to_string()
    }

    /// Table `notes` (owner access, `title text`) in `reference`.
    async fn notes(&self, reference: &str) {
        let r = self
            .admin(
                reference,
                "POST",
                "/admin/tables",
                Some(json!({ "name": "notes", "access": "owner",
                    "columns": [{ "name": "title", "type": "text" }] })),
            )
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
    }
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "waited too long: {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A `POST` whose body is sent only in part: the request holds its place in the project until
/// [`finish`] sends the rest. Returns the connection and the rest of the body.
async fn slow_post(
    h: &Host,
    path: &str,
    key: &str,
    body: &Value,
) -> (tokio::net::TcpStream, String) {
    use tokio::io::AsyncWriteExt;
    let body = body.to_string();
    let (first, rest) = body.split_at(5);
    let addr = h.base.strip_prefix("http://").unwrap().to_string();
    let mut tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\napikey: {key}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{first}",
        body.len()
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    (tcp, rest.to_string())
}

/// Send the rest of a [`slow_post`]; its response's status line and the rest.
async fn finish(mut tcp: tokio::net::TcpStream, rest: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tcp.write_all(rest.as_bytes()).await.unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn each_host_reaches_only_its_project() {
    let h = host(HostMode::Path).await;
    h.notes("aaaa").await;
    h.notes("bbbb").await;
    let key_a = h.service_key("aaaa").await;
    let key_b = h.service_key("bbbb").await;

    let r = send(
        h.req("POST", "/p/aaaa/v1/rows/notes")
            .header("apikey", &key_a)
            .json(&json!({ "title": "only in a", "owner": "u1" })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = send(
        h.req("GET", "/p/bbbb/v1/rows/notes")
            .header("apikey", &key_b),
    )
    .await;
    assert_eq!((r.status, r.body["rows"].clone()), (200, json!([])));
    let r = send(
        h.req("GET", "/p/aaaa/v1/rows/notes")
            .header("apikey", &key_a),
    )
    .await;
    assert_eq!(r.body["rows"][0]["title"], "only in a");

    // A's service key on B, and A's user session on B: refused.
    let r = send(
        h.req("GET", "/p/bbbb/v1/rows/notes")
            .header("apikey", &key_a),
    )
    .await;
    assert_eq!(r.status, 401, "{}", r.body);
    let platform = platform(&format!("{}/p/aaaa", h.base));
    let (user, _) = Account::sign_up(&platform, "a@example.com", "A", PW, "device")
        .await
        .expect("sign up at A");
    let r = send(
        h.req("GET", "/p/aaaa/v1/rows/notes")
            .bearer_auth(&user.session),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = send(
        h.req("GET", "/p/bbbb/v1/rows/notes")
            .bearer_auth(&user.session),
    )
    .await;
    assert_eq!(r.status, 401, "{}", r.body);
    // Every served request was reported to the directory.
    assert!(h.dir.touched.load(Ordering::SeqCst) >= 6);
}

#[tokio::test]
async fn host_a_with_path_or_forwarded_b_stays_a() {
    let h = host(HostMode::Subdomain {
        domain: "example.test".into(),
    })
    .await;
    h.notes("aaaa").await;
    h.notes("bbbb").await;
    let key_a = h.service_key("aaaa").await;
    let key_b = h.service_key("bbbb").await;
    let r = send(
        h.req("POST", "/v1/rows/notes")
            .header("host", "aaaa.example.test")
            .header("apikey", &key_a)
            .json(&json!({ "title": "a's", "owner": "u1" })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);

    // The path names B: not a project route on A's address, and never B.
    let r = send(
        h.req("GET", "/p/bbbb/v1/rows/notes")
            .header("host", "aaaa.example.test")
            .header("apikey", &key_b),
    )
    .await;
    assert_eq!((r.status, r.code()), (404, "not_found"), "{}", r.body);
    // A forwarded host naming B is ignored: A serves, so B's key is refused and A's works.
    for (forwarded, value) in [
        ("x-forwarded-host", "bbbb.example.test"),
        ("forwarded", "host=bbbb.example.test"),
    ] {
        let r = send(
            h.req("GET", "/v1/rows/notes")
                .header("host", "aaaa.example.test")
                .header(forwarded, value)
                .header("apikey", &key_b),
        )
        .await;
        assert_eq!(r.status, 401, "{forwarded}: {}", r.body);
        let r = send(
            h.req("GET", "/v1/rows/notes")
                .header("host", "aaaa.example.test")
                .header(forwarded, value)
                .header("apikey", &key_a),
        )
        .await;
        assert_eq!(r.body["rows"][0]["title"], "a's", "{forwarded}");
    }
    // B's own address reaches B.
    let r = send(
        h.req("GET", "/v1/rows/notes")
            .header("host", "bbbb.example.test:8443")
            .header("apikey", &key_b),
    )
    .await;
    assert_eq!((r.status, r.body["rows"].clone()), (200, json!([])));
    // Hosts that are not a project address.
    for host in [
        "example.test",
        "x.aaaa.example.test",
        "aaaa.other.test",
        "zzzz.example.test",
    ] {
        let r = send(h.req("GET", "/health").header("host", host)).await;
        assert_eq!(r.status, 404, "{host}");
    }
}

#[tokio::test]
async fn path_mode_routes_by_prefix_and_strips_it() {
    let h = host(HostMode::Path).await;
    h.notes("aaaa").await;
    let key_a = h.service_key("aaaa").await;
    for title in ["one", "two", "three"] {
        let r = send(
            h.req("POST", "/p/aaaa/v1/rows/notes")
                .header("apikey", &key_a)
                .json(&json!({ "title": title, "owner": "u1" })),
        )
        .await;
        assert_eq!(r.status, 201, "{}", r.body);
    }
    // The prefix is stripped and the query kept; the host is ignored.
    let r = send(
        h.req("GET", "/p/aaaa/v1/rows/notes?title=eq.two")
            .header("host", "bbbb.example.test")
            .header("apikey", &key_a),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["rows"].as_array().unwrap().len(), 1, "{}", r.body);
    let r = send(h.req("GET", "/p/aaaa/health")).await;
    assert_eq!((r.status, r.body["ok"].clone()), (200, json!(true)));
    for path in [
        "/p/zzzz/health",
        "/p/aaaa",
        "/health",
        "/v1/rows/notes",
        "/p//health",
    ] {
        let r = send(h.req("GET", path)).await;
        assert_eq!(r.status, 404, "{path}");
    }
}

#[tokio::test]
async fn admin_and_console_are_not_public() {
    let h = host(HostMode::Path).await;
    let token = h.dir.spec("aaaa").admin_token;
    // Loaded, so these are refused by the router, not by a failed load.
    assert_eq!(send(h.req("GET", "/p/aaaa/health")).await.status, 200);
    for path in [
        "/p/aaaa/admin/overview",
        "/p/aaaa/admin/keys/rotate",
        "/p/aaaa/console/",
        "/p/aaaa/",
        "/p/aaaa/gate/admin/users",
        "/p/aaaa/gate/v1/admin/users",
        "/p/aaaa/v1/../admin/overview",
        "/p/aaaa/gate/%61dmin/users",
    ] {
        for method in ["GET", "POST"] {
            let r = send(h.req(method, path).header("x-admin-token", &token)).await;
            assert_eq!(r.status, 404, "{method} {path}: {}", r.body);
        }
    }
    // In-process, both the project's and its Key Gate's admin routes answer, token added.
    let r = h.admin("aaaa", "GET", "/admin/overview", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = h.admin("aaaa", "GET", "/gate/admin/users", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // Anything else is not an admin call.
    for path in [
        "/v1/rows/notes",
        "/gate/v1/me",
        "/admin/../v1/manifest",
        "/console/",
    ] {
        let r = h.admin("aaaa", "GET", path, None).await;
        assert_eq!(r.status, 404, "{path}");
    }
}

#[tokio::test]
async fn paused_is_503_project_paused_and_unknown_is_404() {
    let h = host(HostMode::Path).await;
    assert_eq!(send(h.req("GET", "/p/aaaa/health")).await.status, 200);
    h.dir.set("aaaa", Some(State::Paused));
    h.comps.unload("aaaa").await;
    assert!(h.comps.loaded().await.is_empty());
    let r = send(h.req("GET", "/p/aaaa/v1/manifest")).await;
    assert_eq!((r.status, r.code()), (503, "project_paused"));
    let r = h.admin("aaaa", "GET", "/admin/overview", None).await;
    assert_eq!((r.status, r.code()), (503, "project_paused"));
    let r = send(h.req("GET", "/p/nope/v1/manifest")).await;
    assert_eq!(r.status, 404);
    h.dir.set("bbbb", None);
    let r = send(h.req("GET", "/p/bbbb/health")).await;
    assert_eq!(r.status, 404);
    assert!(h.comps.loaded().await.is_empty());
}

#[tokio::test]
async fn unreachable_database_is_503_and_recovers() {
    let h = host(HostMode::Path).await;
    h.comps.set_load_timeout(Duration::from_secs(2));
    let good = h.dir.spec("aaaa");
    // A port nothing listens on.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut bad = good.clone();
    bad.database_url = good.database_url.replace(":54329/", &format!(":{closed}/"));
    h.dir.set("aaaa", Some(State::Active(bad)));
    let start = Instant::now();
    let r = send(h.req("GET", "/p/aaaa/v1/manifest")).await;
    assert_eq!(
        (r.status, r.code()),
        (503, "project_unavailable"),
        "{}",
        r.body
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert!(h.comps.loaded().await.is_empty(), "nothing half-loaded");
    // Several waiting at once all get the answer of one load.
    let (r1, r2) = tokio::join!(
        send(h.req("GET", "/p/aaaa/health")),
        send(h.req("GET", "/p/aaaa/health"))
    );
    assert_eq!((r1.status, r2.status), (503, 503));
    // The database is back: the next request works.
    h.dir.set("aaaa", Some(State::Active(good)));
    let r = send(h.req("GET", "/p/aaaa/v1/manifest")).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(h.comps.loaded().await, vec!["aaaa".to_string()]);
}

/// Connections to database `db` other than this check's own.
fn connections(db: &str) -> usize {
    psql_in(
        "haystash",
        &format!("SELECT count(*) FROM pg_stat_activity WHERE datname = '{db}'"),
    )
    .unwrap()
    .parse()
    .unwrap()
}

#[tokio::test]
async fn idle_compartment_unloads_and_reloads() {
    let h = host_idle(HostMode::Path, Duration::from_millis(200)).await;
    let db = h.dbs[0].name.clone();
    h.notes("aaaa").await;
    let key = h.service_key("aaaa").await;
    assert_eq!(h.comps.loaded().await, vec!["aaaa".to_string()]);
    assert!(connections(&db) > 0);
    wait_for("idle unload", || {
        futures::executor::block_on(h.comps.loaded()).is_empty()
    })
    .await;
    wait_for("pools closed", || connections(&db) == 0).await;
    // The next request loads it again; the service key (kept in Postgres) still works.
    let r = send(h.req("GET", "/p/aaaa/v1/rows/notes").header("apikey", &key)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(h.comps.loaded().await, vec!["aaaa".to_string()]);
}

#[tokio::test]
async fn per_project_rate_limit_isolated() {
    let h = host(HostMode::Path).await;
    h.change_settings("aaaa", |s| s.rate_per_sec = 1.0);
    let mut limited = 0;
    for _ in 0..10 {
        let r = send(h.req("GET", "/p/aaaa/v1/manifest")).await;
        if r.status == 429 {
            assert_eq!(r.code(), "rate_limited");
            limited += 1;
        }
    }
    assert!(limited >= 5, "{limited}");
    for _ in 0..10 {
        let r = send(h.req("GET", "/p/bbbb/v1/manifest")).await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
}

/// Behind the cloud's proxy every request comes from the proxy's address: with
/// `set_trust_proxy(true)` the per-address limits count the client's (`X-Forwarded-For`), so one
/// busy client does not limit the others; without it the header is ignored.
#[tokio::test]
async fn per_address_limits_count_the_forwarded_client_when_trusted() {
    for trusted in [true, false] {
        let h = host(HostMode::Path).await;
        h.comps.set_trust_proxy(trusted);
        h.change_settings("aaaa", |s| s.rate_per_sec = 1.0);
        let from = |ip: &str| {
            h.req("GET", "/p/aaaa/v1/manifest")
                .header("x-forwarded-for", ip)
        };
        let mut limited = 0;
        for _ in 0..10 {
            if send(from("203.0.113.1")).await.status == 429 {
                limited += 1;
            }
        }
        assert!(limited >= 5, "trusted {trusted}: {limited}");
        let other = send(from("203.0.113.2")).await;
        if trusted {
            assert_eq!(other.status, 200, "another client: {}", other.body);
        } else {
            assert_eq!((other.status, other.code()), (429, "rate_limited"));
        }
    }
}

#[tokio::test]
async fn in_flight_and_body_limits_per_project() {
    let h = host(HostMode::Path).await;
    h.change_settings("aaaa", |s| s.max_body_bytes = 100);
    h.notes("aaaa").await;
    let key = h.service_key("aaaa").await;
    let r = send(
        h.req("POST", "/p/aaaa/v1/rows/notes")
            .header("apikey", &key)
            .json(&json!({ "title": "x".repeat(200), "owner": "u1" })),
    )
    .await;
    assert_eq!((r.status, r.code()), (413, "body_too_large"));
    let r = send(
        h.req("POST", "/p/aaaa/v1/rows/notes")
            .header("apikey", &key)
            .json(&json!({ "title": "short", "owner": "u1" })),
    )
    .await;
    assert_eq!(r.status, 201, "{}", r.body);

    // One request at a time for A: a second one meanwhile is refused; B is not affected.
    h.change_settings("aaaa", |s| s.max_in_flight = 1);
    h.comps.unload("aaaa").await;
    let row = json!({ "title": "slow", "owner": "u1" });
    let (tcp, rest) = slow_post(&h, "/p/aaaa/v1/rows/notes", &key, &row).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = send(h.req("GET", "/p/aaaa/health")).await;
    assert_eq!((r.status, r.code()), (429, "rate_limited"));
    assert_eq!(send(h.req("GET", "/p/bbbb/health")).await.status, 200);
    assert!(finish(tcp, rest).await.starts_with("HTTP/1.1 201"));
    assert_eq!(send(h.req("GET", "/p/aaaa/health")).await.status, 200);
}

#[tokio::test]
async fn admin_call_rotates_service_key() {
    let h = host(HostMode::Path).await;
    let db = h.dbs[0].name.clone();
    h.notes("aaaa").await;
    let first = h.service_key("aaaa").await;
    assert!(first.starts_with("hsk_"));
    let get = |key: String| send(h.req("GET", "/p/aaaa/v1/rows/notes").header("apikey", key));
    assert_eq!(get(first.clone()).await.status, 200);
    let second = h.service_key("aaaa").await;
    assert_ne!(first, second);
    assert_eq!(get(first.clone()).await.status, 401);
    assert_eq!(get(second.clone()).await.status, 200);
    // Stored in hs_gate.service_key (its hash only), so it outlives the compartment.
    let stored = psql_in(&db, "SELECT record::text FROM hs_gate.service_key").unwrap();
    assert!(stored.contains(&second[second.len() - 4..]) && !stored.contains(&second[4..]));
    h.comps.unload("aaaa").await;
    assert_eq!(get(second).await.status, 200);
    let r = h.admin("aaaa", "GET", "/admin/keys", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn concurrent_first_requests_load_once() {
    let h = host(HostMode::Path).await;
    let rs = futures::future::join_all((0..8).map(|_| send(h.req("GET", "/p/aaaa/health")))).await;
    assert!(rs.iter().all(|r| r.status == 200));
    // One lookup to load, one to check the project is still active before registering it.
    assert_eq!(h.dir.lookups.load(Ordering::SeqCst), 2);
    assert_eq!(h.comps.loaded().await, vec!["aaaa".to_string()]);
}

/// A delete marks the project deleted, then unloads; a load that read the directory just before
/// (and even re-checks it with a stale answer) must not register afterwards.
#[tokio::test]
async fn delete_while_loading_never_registers() {
    let h = host(HostMode::Path).await;
    let (reached, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *h.dir.stall.lock().unwrap() = Some(Stall {
        skip: 1,
        reached: reached.clone(),
        resume: resume.clone(),
    });
    let first = tokio::spawn(send(h.req("GET", "/p/aaaa/health")));
    // The load is done and re-checking the directory, which still answers "active".
    reached.notified().await;
    h.dir.set("aaaa", None);
    let comps = h.comps.clone();
    let unload = tokio::spawn(async move { comps.unload("aaaa").await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !unload.is_finished(),
        "unload waits for the load in progress"
    );
    resume.notify_one();
    unload.await.unwrap();
    assert!(h.comps.loaded().await.is_empty());
    let r = first.await.unwrap();
    assert_eq!(r.status, 404, "{}", r.body);
    assert!(h.comps.loaded().await.is_empty());
}

/// Unloading while a request is in flight (Review Focus 5): the unload waits for it, it finishes
/// cleanly, and the next request sees the project gone.
#[tokio::test]
async fn unload_waits_for_requests_in_flight() {
    let h = host(HostMode::Path).await;
    h.notes("aaaa").await;
    let key = h.service_key("aaaa").await;
    let row = json!({ "title": "in flight", "owner": "u1" });
    let (tcp, rest) = slow_post(&h, "/p/aaaa/v1/rows/notes", &key, &row).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    h.dir.set("aaaa", None);
    let comps = h.comps.clone();
    let unload = tokio::spawn(async move { comps.unload("aaaa").await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !unload.is_finished(),
        "unload waits for the request in flight"
    );
    // New requests wait for the unload, then see the project gone.
    let later = tokio::spawn(send(h.req("GET", "/p/aaaa/health")));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!later.is_finished());
    let answer = finish(tcp, rest).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    unload.await.unwrap();
    assert!(h.comps.loaded().await.is_empty());
    assert_eq!(later.await.unwrap().status, 404);
    let r = send(h.req("GET", "/p/aaaa/health")).await;
    assert_eq!(r.status, 404);
}
