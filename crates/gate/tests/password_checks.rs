//! Password checks are limited and their timing does not depend on load (`docs/db/SPEC.md` §7
//! items 2 and 15, L7; security review finding H2). Against a real gate on a random port.

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::b64;
use haystash_gate::test_util::TestDb;
use haystash_gate::{Gate, GateConfig, ImportUser};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ADMIN: &str = "admin-token";
/// The master key of every gate here; a reopened gate keeps its key.
const MASTER: [u8; 32] = [7; 32];
const PW: &str = "the right password";
const WRONG: &str = "a wrong password";

struct TestGate {
    gate: Arc<Gate>,
    base: String,
    server: tokio::task::JoinHandle<()>,
    db: TestDb,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start() -> TestGate {
    let db = TestDb::create();
    let gate = Gate::open(GateConfig {
        pool: db.pool(),
        schema: "hs_gate".into(),
        master_key: MASTER,
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
        manifest_anchor: db.anchor.clone(),
    })
    .await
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
        server,
        db,
    }
}

/// A client whose requests come from `ip` (any 127.0.0.0/8 address on Linux).
fn client(ip: [u8; 4]) -> reqwest::Client {
    haystash_gate::tls::http_client_builder()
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

fn median(mut v: Vec<i128>) -> i128 {
    v.sort();
    v[v.len() / 2]
}

/// The review's regression test for H2. Thirty clients keep wrong-password sign-ins at imported
/// emails in flight; three more time wrong-password sign-ins at an imported, an unknown and an
/// ordinary email, sent together in each round. The median of the per-round differences stays
/// under 100 ms. Every probe takes at least the floor, no more checks than the limit ever ran at
/// once, and no check spent as long hashing as the floor in force. (That the floor counts from
/// the moment a check starts, and holds every refusal, is pinned by the tests below.)
///
/// To keep the run short this uses bcrypt cost 10 (about 65 ms alone) rather than 12. That
/// still holds the assertion's meaning: without the limit and the matching dummy, 30 checks in
/// flight on a few cores stretch an imported check far past the floor while an unknown email's
/// cheaper dummy stays near it. The floor is the real 500 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn l7_timing_does_not_depend_on_load() {
    let t = start().await;
    let admin = client([127, 0, 0, 1]);
    t.no_lockout(&admin).await;
    t.account(&admin, "ordinary@x.com").await;
    let hash = bcrypt::hash_with_result(PW, 10)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoB);
    let rows: Vec<ImportUser> = (0..31)
        .map(|i| ImportUser {
            id: format!("imp{i}"),
            email: Some(format!("imported{i}@x.com")),
            name: None,
            password_hash: Some(hash.clone()),
            external: false,
        })
        .collect();
    assert_eq!(t.gate.import_users(rows).await.imported, 31);
    let floor = haystash_gate::FAILURE_FLOOR_MS;
    t.gate.set_failure_floor_ms(floor);

    // The load: 30 sign-ins in flight at all times, one from each of 30 addresses (one address
    // may hold only two places).
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let load: Vec<_> = (0..30u8)
        .map(|i| {
            let (base, stop) = (t.base.clone(), stop.clone());
            tokio::spawn(async move {
                let http = client([127, 0, 1, i + 1]);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let (st, _) = login(&http, &base, &format!("imported{i}@x.com"), WRONG).await;
                    assert!(st == 401 || st == 429, "{st}");
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(1500)).await;

    // Each round sends the three probes together, in a random order, so they meet the same
    // load; the differences within a round are compared, which cancels the load's own rhythm.
    let emails = ["imported30@x.com", "nobody@x.com", "ordinary@x.com"];
    let (mut imported, mut ordinary) = (vec![], vec![]);
    for _ in 0..10 {
        let first = usize::from(crypto::random::<1>()[0]) % 3;
        let probes: Vec<_> = (0..3)
            .map(|k| (first + k) % 3)
            .map(|n| {
                let base = t.base.clone();
                tokio::spawn(async move {
                    let http = client([127, 0, 2, n as u8 + 1]);
                    let at = Instant::now();
                    assert_eq!(login(&http, &base, emails[n], WRONG).await.0, 401);
                    (n, at.elapsed().as_millis() as i128)
                })
            })
            .collect();
        let mut ms = [0i128; 3];
        for p in probes {
            let (n, took) = p.await.unwrap();
            assert!(took >= floor as i128, "{} took {took} ms", emails[n]);
            ms[n] = took;
        }
        imported.push(ms[0] - ms[1]);
        ordinary.push(ms[2] - ms[1]);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for l in load {
        l.await.unwrap();
    }
    let (imported, ordinary) = (median(imported), median(ordinary));
    let all = format!("imported - unknown {imported} ms, ordinary - unknown {ordinary} ms");
    assert!(imported.abs() < 100, "{all}");
    assert!(ordinary.abs() < 100, "{all}");

    let limiter = t.gate.password_limiter();
    assert!(
        (1..=limiter.slots()).contains(&limiter.peak()),
        "{} checks ran at once; the limit is {}",
        limiter.peak(),
        limiter.slots()
    );
    // No check's hashing reached the floor in force (the configured floor, or twice the
    // longest hashing time once that passed 80% of it, never more than 2 s).
    let in_force = Duration::from_millis(t.gate.failure_floor_in_force_ms());
    assert!(in_force >= Duration::from_millis(floor));
    assert!(
        limiter.longest_hashing() < in_force,
        "a check spent {:?} hashing; the floor in force is {in_force:?}",
        limiter.longest_hashing()
    );
}

/// The lockout check and the count are one step: guesses sent in parallel cannot all pass the
/// check before any of them is counted (SPEC §7 item 2). Each guess comes from its own address.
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
        let guesses: Vec<_> = (0..12u8)
            .map(|i| {
                let base = t.base.clone();
                tokio::spawn(async move {
                    login(&client([127, 0, 3, i + 1]), &base, email, WRONG)
                        .await
                        .0
                })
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

impl TestGate {
    /// Every answer `http` gets at `/login` and `/signup` for a known, an imported, an unknown
    /// and a locked email, with the right and a wrong password.
    async fn answers_for_every_email(&self, http: &reqwest::Client) -> Vec<(u16, Value)> {
        let mut answers = vec![];
        for email in [
            "known@x.com",
            "imported@x.com",
            "nobody@x.com",
            "locked@x.com",
        ] {
            for pw in [PW, WRONG] {
                answers.push(login(http, &self.base, email, pw).await);
                answers.push(
                    call(
                        http,
                        &self.base,
                        "POST",
                        "/signup",
                        Some(signup_body(email, pw)),
                    )
                    .await,
                );
            }
        }
        answers
    }

    /// A known account, an imported one, and a locked email.
    async fn every_kind_of_email(&self, http: &reqwest::Client) {
        self.account(http, "known@x.com").await;
        self.gate.import_users(vec![ImportUser {
            id: "imp1".into(),
            email: Some("imported@x.com".into()),
            name: None,
            password_hash: Some(
                bcrypt::hash_with_result(PW, 4)
                    .unwrap()
                    .format_for_version(bcrypt::Version::TwoB),
            ),
            external: false,
        }]).await;
        let (_, mut p) = call(http, &self.base, "GET", "/admin/policy", None).await;
        p["lock_after_failed_logins"] = json!(1);
        assert_eq!(
            call(http, &self.base, "PUT", "/admin/policy", Some(p))
                .await
                .0,
            200
        );
        assert_eq!(login(http, &self.base, "locked@x.com", WRONG).await.0, 401);
        let locked = login(http, &self.base, "locked@x.com", WRONG).await;
        assert_eq!(locked.0, 429, "{locked:?}");
    }
}

/// When the queue is full the answer is `429`, the same for a known, an imported, an unknown
/// and a locked email, at `/login` and at `/signup`. A locked email would answer its own 429 if
/// the queue were decided after the email is read: the queue comes first (§7 item 15).
#[tokio::test]
async fn a_full_queue_answers_the_same_for_every_email() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.every_kind_of_email(&http).await;
    let limiter = t.gate.password_limiter();
    let held: Vec<_> = (0..limiter.capacity() as u32)
        .map(|i| {
            limiter
                .admit(std::net::IpAddr::from((0x0a00_0000 + i).to_be_bytes()))
                .expect("room")
        })
        .collect();
    let answers = t.answers_for_every_email(&http).await;
    let busy = answers[0].clone();
    assert_eq!(busy.0, 429, "{busy:?}");
    assert!(answers.iter().all(|a| *a == busy), "{answers:?}");
    drop(held);
    assert_eq!(login(&http, &t.base, "known@x.com", PW).await.0, 200);
    assert_eq!(t.gate.password_limiter().running(), 0);
}

/// One client address holds at most two places; a third request from it answers the same 429
/// at once, whatever the email, before the email is read (§7 item 15). Other addresses are
/// not affected.
#[tokio::test]
async fn an_address_holding_its_places_gets_the_same_429_for_every_email() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.every_kind_of_email(&http).await;
    let limiter = t.gate.password_limiter();
    let held: Vec<_> = (0..2)
        .map(|_| limiter.admit([127, 0, 0, 1].into()).expect("room"))
        .collect();
    let answers = t.answers_for_every_email(&http).await;
    let busy = answers[0].clone();
    assert_eq!(busy.0, 429, "{busy:?}");
    assert!(answers.iter().all(|a| *a == busy), "{answers:?}");
    let other = client([127, 0, 0, 2]);
    assert_eq!(login(&other, &t.base, "known@x.com", PW).await.0, 200);
    // The same answer as a full queue.
    let all: Vec<_> = (0..limiter.capacity() as u32)
        .filter_map(|i| limiter.admit(std::net::IpAddr::from((0x0a00_0000 + i).to_be_bytes())))
        .collect();
    assert_eq!(login(&other, &t.base, "known@x.com", PW).await, busy);
    drop((held, all));
    assert_eq!(login(&http, &t.base, "known@x.com", PW).await.0, 200);
}

/// I1: one address flooding wrong-password sign-ins at unknown emails, with costly imports on
/// record, cannot keep a sign-in from another address from being checked promptly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_cannot_keep_others_from_signing_in() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.account(&http, "known@x.com").await;
    t.no_lockout(&http).await;
    t.gate.import_users(vec![ImportUser {
        id: "imp1".into(),
        email: Some("imported@x.com".into()),
        name: None,
        password_hash: Some(
            bcrypt::hash_with_result(PW, 10)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoB),
        ),
        external: false,
    }]).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let refused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let flood: Vec<_> = (0..3 * t.gate.password_limiter().capacity())
        .map(|i| {
            let (base, stop, refused) = (t.base.clone(), stop.clone(), refused.clone());
            tokio::spawn(async move {
                let http = client([127, 0, 0, 9]);
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    n += 1;
                    let (st, _) = login(&http, &base, &format!("x{i}-{n}@x.com"), WRONG).await;
                    if st == 429 {
                        refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let other = client([127, 0, 0, 2]);
    for _ in 0..3 {
        let at = Instant::now();
        let (st, r) = login(&other, &t.base, "known@x.com", PW).await;
        assert_eq!(st, 200, "{r}");
        assert!(at.elapsed() < Duration::from_secs(2), "{:?}", at.elapsed());
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for f in flood {
        f.await.unwrap();
    }
    assert!(refused.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

/// N1: a long wait for the database during a sign-in is not hashing and does not raise the
/// floor. The database lock is held for 1.5 s (as a long import or sweep holds it) while a
/// sign-in is checked; timing the whole check would raise the floor to 2 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_wait_does_not_raise_the_floor() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.no_lockout(&http).await;
    let floor = haystash_gate::FAILURE_FLOOR_MS;
    t.gate.set_failure_floor_ms(floor);
    let gate = t.gate.clone();
    let holding =
        tokio::spawn(async move { gate.hold_database_lock(Duration::from_millis(1500)).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let at = Instant::now();
    let (st, _) = login(&http, &t.base, "nobody@x.com", WRONG).await;
    let took = at.elapsed();
    holding.await.unwrap();
    assert_eq!(st, 401);
    assert!(took >= Duration::from_millis(1300), "it waited: {took:?}");
    let hashing = t.gate.password_limiter().longest_hashing();
    assert!(hashing < Duration::from_millis(1000), "{hashing:?}");
    assert_eq!(t.gate.failure_floor_in_force_ms(), floor);
}

/// N1 and M3: a check that spends past 80% of the floor hashing (an injected slow hash) raises
/// the floor in force to twice that time, and the next refusal is held that long.
#[tokio::test]
async fn a_slow_hash_raises_the_floor_to_twice_its_time() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.no_lockout(&http).await;
    t.gate.set_failure_floor_ms(500);
    assert_eq!(t.gate.failure_floor_in_force_ms(), 500);
    t.gate.set_check_delay_ms(450);
    assert_eq!(login(&http, &t.base, "nobody@x.com", WRONG).await.0, 401);
    t.gate.set_check_delay_ms(0);
    let hashing = t.gate.password_limiter().longest_hashing().as_millis() as u64;
    assert!((450..1000).contains(&hashing), "{hashing}");
    let raised = t.gate.failure_floor_in_force_ms();
    assert_eq!(raised, 2 * hashing);
    let at = Instant::now();
    assert_eq!(login(&http, &t.base, "nobody@x.com", WRONG).await.0, 401);
    assert!(
        at.elapsed() >= Duration::from_millis(raised),
        "{:?}",
        at.elapsed()
    );
}

/// N1: however slow hashing gets, the floor in force stops at 2 s (SPEC §7 item 15).
#[tokio::test]
async fn a_very_slow_hash_raises_the_floor_to_two_seconds_at_most() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.no_lockout(&http).await;
    t.gate.set_failure_floor_ms(500);
    t.gate.set_check_delay_ms(1500);
    assert_eq!(login(&http, &t.base, "nobody@x.com", WRONG).await.0, 401);
    t.gate.set_check_delay_ms(0);
    assert!(t.gate.password_limiter().longest_hashing() >= Duration::from_millis(1500));
    assert_eq!(
        t.gate.failure_floor_in_force_ms(),
        haystash_gate::MAX_FAILURE_FLOOR_MS
    );
    let at = Instant::now();
    assert_eq!(login(&http, &t.base, "nobody@x.com", WRONG).await.0, 401);
    let took = at.elapsed();
    assert!(took >= Duration::from_millis(2000), "{took:?}");
    assert!(took < Duration::from_millis(2900), "{took:?}");
}

/// N2: the floor counts from the moment a request's check starts, not from its arrival. Every
/// slot is held by a check of known length (400 ms) when a wrong-password sign-in arrives: it
/// waits for a slot, so it answers no sooner than that wait plus the floor. Counted from
/// arrival, it would answer at about the floor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_counts_from_the_start_of_the_check() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.no_lockout(&http).await;
    let floor = haystash_gate::FAILURE_FLOOR_MS;
    t.gate.set_failure_floor_ms(floor);
    let limiter = t.gate.password_limiter();
    let mut running = vec![];
    for i in 0..limiter.slots() as u32 {
        let ticket = limiter
            .admit(std::net::IpAddr::from((0x0a00_0000 + i).to_be_bytes()))
            .unwrap();
        running.push(ticket.start().await);
    }
    let base = t.base.clone();
    let queued = tokio::spawn(async move {
        let at = Instant::now();
        let (st, _) = login(&client([127, 0, 0, 2]), &base, "nobody@x.com", WRONG).await;
        (st, at.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    // The check can start only once a slot is free, so the floor is measured from here. (The
    // request's own clock starts whenever its task first runs, which under load is a little
    // after the 400 ms wait began.)
    let freed = Instant::now();
    drop(running);
    let (st, took) = queued.await.unwrap();
    let since_freed = freed.elapsed();
    assert_eq!(st, 401);
    assert!(
        since_freed >= Duration::from_millis(floor),
        "answered {since_freed:?} after a slot came free; the floor is {floor} ms"
    );
    assert!(
        took >= Duration::from_millis(300 + floor),
        "answered {took:?} after arriving; it waited about 400 ms for a slot"
    );
}

/// N2: every refused or unfinished check is held to the floor, whatever the email: wrong
/// passwords for a known, an imported and an unknown email, `claim_required`, and a refused
/// sign-up at a taken or imported email. Without the hold each answers within the hash's time.
#[tokio::test]
async fn every_refusal_is_held_to_the_floor() {
    let t = start().await;
    let http = client([127, 0, 0, 1]);
    t.no_lockout(&http).await;
    t.account(&http, "known@x.com").await;
    t.gate.import_users(vec![ImportUser {
        id: "imp1".into(),
        email: Some("imported@x.com".into()),
        name: None,
        password_hash: Some(
            bcrypt::hash_with_result(PW, 4)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoB),
        ),
        external: false,
    }]).await;
    let floor = haystash_gate::FAILURE_FLOOR_MS;
    t.gate.set_failure_floor_ms(floor);
    let held = |what: &str, at: Instant| {
        let took = at.elapsed();
        assert!(
            took >= Duration::from_millis(floor),
            "{what} answered after {took:?}"
        );
    };
    for (email, pw, want) in [
        ("known@x.com", WRONG, 401),
        ("imported@x.com", WRONG, 401),
        ("nobody@x.com", WRONG, 401),
        ("imported@x.com", PW, 200),
    ] {
        let at = Instant::now();
        let (st, r) = login(&http, &t.base, email, pw).await;
        assert_eq!(st, want, "{email}: {r}");
        held(&format!("/login {email} {r}"), at);
    }
    for email in ["known@x.com", "imported@x.com"] {
        let at = Instant::now();
        let (st, r) = call(
            &http,
            &t.base,
            "POST",
            "/signup",
            Some(signup_body(email, WRONG)),
        )
        .await;
        assert_eq!(st, 409, "{email}: {r}");
        held(&format!("/signup {email}"), at);
    }
}

/// N3: right after a start, the first password checks are made against a dummy like the
/// costliest import on record, not the cheaper default that exists until it is built. The
/// first check after reopening a gate with a bcrypt-12 import (about 270 ms, against 35 ms for
/// the default) spends that long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_checks_after_a_start_use_the_costly_dummy() {
    let t = start().await;
    let report = t.gate.import_users(vec![ImportUser {
        id: "imp1".into(),
        email: Some("imported@x.com".into()),
        name: None,
        password_hash: Some(
            bcrypt::hash_with_result(PW, 12)
                .unwrap()
                .format_for_version(bcrypt::Version::TwoB),
        ),
        external: false,
    }]).await;
    assert_eq!(report.imported, 1);
    let reopened = Gate::open(GateConfig {
        pool: t.db.pool(),
        schema: "hs_gate".into(),
        master_key: MASTER, // the same gate, reopened
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
        manifest_anchor: t.db.anchor.clone(),
    })
    .await
    .unwrap();
    reopened.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", reopened.clone().router());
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
    let http = client([127, 0, 0, 1]);
    assert_eq!(login(&http, &base, "nobody@x.com", WRONG).await.0, 401);
    let hashing = reopened.password_limiter().longest_hashing();
    server.abort();
    assert!(
        hashing >= Duration::from_millis(150),
        "the first check spent {hashing:?} hashing: the default dummy, not the bcrypt-12 one"
    );
}
