//! Password checks are limited and their timing does not depend on load (`docs/db/SPEC.md` §7
//! items 2 and 15, L7; security review finding H2). Against a real gate on a random port.

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::b64;
use haystash_gate::{Gate, GateConfig, ImportUser};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ADMIN: &str = "admin-token";
const PW: &str = "the right password";
const WRONG: &str = "a wrong password";

struct TestGate {
    gate: Arc<Gate>,
    base: String,
    dir: PathBuf,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start() -> TestGate {
    let dir = std::env::temp_dir().join(format!("gate-pw-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = Gate::open(GateConfig {
        db_path: dir.join("gate.db"),
        master_key: crypto::random::<32>(),
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
    })
    .unwrap();
    gate.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    TestGate {
        gate,
        base,
        dir,
        server,
    }
}

/// A client whose requests come from `ip` (any 127.0.0.0/8 address on Linux).
fn client(ip: [u8; 4]) -> reqwest::Client {
    reqwest::Client::builder()
        .local_address(std::net::IpAddr::from(ip))
        .build()
        .unwrap()
}

async fn call(
    http: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = http.request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{base}{path}"),
    );
    if path.starts_with("/admin") {
        req = req.header("x-admin-token", ADMIN);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn login(http: &reqwest::Client, base: &str, email: &str, password: &str) -> (u16, Value) {
    call(
        http,
        base,
        "POST",
        "/login",
        Some(json!({ "email": email, "password": password })),
    )
    .await
}

fn signup_body(email: &str, password: &str) -> Value {
    let keys = UserKeys::generate();
    let entry = Claim::sign(
        &keys.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: email.into(),
            sign_pub: keys.sign_public_b64(),
            box_pub: keys.box_public_b64(),
        },
    );
    json!({ "email": email, "name": "Someone", "password": password, "entry": entry, "sign_pub": keys.sign_public_b64(),
            "box_pub": keys.box_public_b64(), "device": { "name": "laptop", "key": b64(SigningKey::generate().public()) } })
}

impl TestGate {
    /// An ordinary, finished account.
    async fn account(&self, http: &reqwest::Client, email: &str) {
        let (st, r) = call(
            http,
            &self.base,
            "POST",
            "/signup",
            Some(signup_body(email, PW)),
        )
        .await;
        assert_eq!(st, 200, "{r}");
        let (st, _) = {
            let req = http
                .post(format!("{}/signup/complete", self.base))
                .header("authorization", format!("Bearer {}", r["session"].as_str().unwrap()))
                .json(&json!({ "device_id": r["device_id"], "device_wrap": b64(b"w"), "recovery_wrap": b64(b"r") }));
            let resp = req.send().await.unwrap();
            (resp.status().as_u16(), ())
        };
        assert_eq!(st, 200);
    }

    async fn no_lockout(&self, http: &reqwest::Client) {
        let (_, mut p) = call(http, &self.base, "GET", "/admin/policy", None).await;
        p["lock_after_failed_logins"] = json!(1_000_000);
        assert_eq!(
            call(http, &self.base, "PUT", "/admin/policy", Some(p))
                .await
                .0,
            200
        );
    }
}

fn median(mut v: Vec<u128>) -> u128 {
    v.sort();
    v[v.len() / 2]
}

/// The review's regression test for H2. One client keeps 30 wrong-password sign-ins at imported
/// emails in flight; another times wrong-password sign-ins at an imported, an unknown and an
/// ordinary email. Their medians stay within 100 ms of each other, and no more checks than the
/// limit ever run at once.
///
/// To keep the run short this uses bcrypt cost 10 (about 65 ms here) rather than 12, and a
/// failure floor of 300 ms rather than 500 ms. That still holds the assertion's meaning: without
/// the limit and the matching dummy, 30 checks in flight on a few cores stretch an imported
/// check far past the floor while an unknown email's cheaper dummy stays near it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l7_timing_does_not_depend_on_load() {
    let t = start().await;
    let probe = client([127, 0, 0, 1]);
    t.no_lockout(&probe).await;
    t.account(&probe, "ordinary@x.com").await;
    let hash = bcrypt::hash_with_result(PW, 10)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoB);
    let rows: Vec<ImportUser> = (0..31)
        .map(|i| ImportUser {
            id: format!("imp{i}"),
            email: format!("imported{i}@x.com"),
            name: None,
            password_hash: hash.clone(),
        })
        .collect();
    assert_eq!(t.gate.import_users(rows).imported, 31);
    let floor = 300u128;
    t.gate.set_failure_floor_ms(floor as u64);

    // The load: 30 sign-ins in flight at all times from 127.0.0.2.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let load: Vec<_> = (0..30)
        .map(|i| {
            let (base, stop) = (t.base.clone(), stop.clone());
            tokio::spawn(async move {
                let http = client([127, 0, 0, 2]);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let (st, _) = login(&http, &base, &format!("imported{i}@x.com"), WRONG).await;
                    assert!(st == 401 || st == 429, "{st}");
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Each round sends the three probes together, in a random order, so they meet the same
    // load: what is compared is the work done for each kind of email, not when a probe happened
    // to arrive in the load's cycle.
    let mut times: [Vec<u128>; 3] = Default::default();
    for _ in 0..10 {
        let first = usize::from(crypto::random::<1>()[0]) % 3;
        let probes: Vec<_> = (0..3)
            .map(|k| (first + k) % 3)
            .map(|n| {
                let (http, base) = (probe.clone(), t.base.clone());
                let email = ["imported30@x.com", "nobody@x.com", "ordinary@x.com"][n];
                tokio::spawn(async move {
                    let at = Instant::now();
                    assert_eq!(login(&http, &base, email, WRONG).await.0, 401, "{email}");
                    (n, at.elapsed().as_millis())
                })
            })
            .collect();
        for p in probes {
            let (n, ms) = p.await.unwrap();
            times[n].push(ms);
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for l in load {
        l.await.unwrap();
    }
    let limiter = t.gate.password_limiter();
    assert!(
        (1..=limiter.slots()).contains(&limiter.peak()),
        "{} checks ran at once; the limit is {}",
        limiter.peak(),
        limiter.slots()
    );
    let [imported, unknown, ordinary] = times.map(median);
    let all = format!("imported {imported} ms, unknown {unknown} ms, ordinary {ordinary} ms");
    assert!(
        imported >= floor && unknown >= floor && ordinary >= floor,
        "{all}"
    );
    assert!(imported.abs_diff(unknown) < 100, "{all}");
    assert!(ordinary.abs_diff(unknown) < 100, "{all}");
}

/// The lockout check and the count are one step: guesses sent in parallel cannot all pass the
/// check before any of them is counted (SPEC §7 item 2).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_guesses_cannot_pass_the_lockout_together() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    let (_, mut p) = call(&http, &t.base, "GET", "/admin/policy", None).await;
    p["lock_after_failed_logins"] = json!(3);
    assert_eq!(
        call(&http, &t.base, "PUT", "/admin/policy", Some(p))
            .await
            .0,
        200
    );
    t.account(&http, "known@x.com").await;
    for email in ["known@x.com", "nobody@x.com"] {
        let guesses: Vec<_> = (0..12)
            .map(|_| {
                let (http, base) = (http.clone(), t.base.clone());
                tokio::spawn(async move { login(&http, &base, email, WRONG).await.0 })
            })
            .collect();
        let mut answers = vec![];
        for g in guesses {
            answers.push(g.await.unwrap());
        }
        answers.sort();
        assert_eq!(
            answers,
            [[401; 3].as_slice(), &[429; 9]].concat(),
            "{email}"
        );
    }
}

/// When the queue is full the answer is `429`, the same for a known, an imported and an unknown
/// email, at `/login` and at `/signup`, and nothing about the email is looked at (§7 item 15).
#[tokio::test]
async fn a_full_queue_answers_the_same_for_every_email() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.account(&http, "known@x.com").await;
    t.gate.import_users(vec![ImportUser {
        id: "imp1".into(),
        email: "imported@x.com".into(),
        name: None,
        password_hash: bcrypt::hash_with_result(PW, 4)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB),
    }]);
    let limiter = t.gate.password_limiter();
    let held: Vec<_> = (0..limiter.capacity())
        .map(|_| limiter.admit().expect("room"))
        .collect();
    let mut answers = vec![];
    for email in ["known@x.com", "imported@x.com", "nobody@x.com"] {
        for pw in [PW, WRONG] {
            answers.push(login(&http, &t.base, email, pw).await);
            answers.push(
                call(
                    &http,
                    &t.base,
                    "POST",
                    "/signup",
                    Some(signup_body(email, pw)),
                )
                .await,
            );
        }
    }
    let busy = answers[0].clone();
    assert_eq!(busy.0, 429, "{busy:?}");
    assert!(answers.iter().all(|a| *a == busy), "{answers:?}");
    drop(held);
    assert_eq!(login(&http, &t.base, "known@x.com", PW).await.0, 200);
    assert_eq!(t.gate.password_limiter().running(), 0);
}
