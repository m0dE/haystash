//! The gate-only account client against an in-process Key Gate on a random port.

use haystash_core::crypto;
use haystash_core::encoding::b64;
use haystash_gate::{AccountState, Gate, GateConfig, ImportUser};
use haystash_sdk::account::SignIn;
use haystash_sdk::transport::native::Native;
use haystash_sdk::transport::{Fut, Response, Transport};
use haystash_sdk::{Account, Error, Http, Platform};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const PW: &str = "a long enough password";

struct TestGate {
    gate: Arc<Gate>,
    p: Platform,
    dir: std::path::PathBuf,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start() -> TestGate {
    let dir = std::env::temp_dir().join(format!("sdk-account-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = Gate::open(GateConfig {
        db_path: dir.join("gate.db"),
        master_key: crypto::random::<32>(),
        admin_token: "admin".into(),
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
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestGate {
        gate,
        p: Platform::new(&base, Native::new(std::time::Duration::from_secs(10))),
        dir,
        server,
    }
}

fn signed_in(r: SignIn) -> (Account, Option<String>) {
    match r {
        SignIn::SignedIn {
            account,
            recovery_code,
        } => (*account, recovery_code.map(|c| c.display())),
        SignIn::NewDevice { .. } => panic!("expected to be signed in"),
    }
}

fn new_device(r: SignIn) -> (String, String) {
    match r {
        SignIn::NewDevice { user_id, session } => (user_id, session),
        SignIn::SignedIn { .. } => panic!("expected a new device"),
    }
}

fn same_keys(a: &Account, b: &Account) -> bool {
    a.keys().sign_public_b64() == b.keys().sign_public_b64()
        && a.keys().box_public_b64() == b.keys().box_public_b64()
}

#[tokio::test]
async fn sign_up_then_sign_in_same_device() {
    let t = start().await;
    let (a, _code) = Account::sign_up(&t.p, " Alice@X.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    assert_eq!(a.email, "alice@x.com");
    assert_eq!(a.creds.user_id, a.user_id);
    assert_eq!(t.gate.account_state(&a.user_id), AccountState::Active);
    assert_eq!(
        t.gate.box_public(&a.user_id),
        Some(a.keys().boxk.public().to_vec())
    );

    let (again, code) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(a.creds.clone()), "laptop")
            .await
            .unwrap(),
    );
    assert!(code.is_none(), "no recovery code for an ordinary sign-in");
    assert_eq!(again.user_id, a.user_id);
    assert!(same_keys(&a, &again));
    assert_ne!(again.session, a.session);

    again.sign_out().await.unwrap();
    assert_eq!(
        t.p.gate("GET", "/me", Some(&again.session), None)
            .await
            .unwrap_err()
            .status(),
        Some(401)
    );
    let wrong = Account::sign_in(&t.p, "alice@x.com", "not my password", None, "laptop").await;
    assert_eq!(wrong.err().and_then(|e| e.status()), Some(401));
}

#[tokio::test]
async fn new_device_needs_approval_or_recovery() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (b, _) = Account::sign_up(&t.p, "bob@x.com", "Bob", PW, "phone")
        .await
        .unwrap();
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "tablet")
            .await
            .unwrap(),
    );
    assert_eq!(user, a.user_id);
    assert!(!session.is_empty());
    // Another user's device credentials don't count as this user's device.
    let (user, _) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(b.creds.clone()), "tablet")
            .await
            .unwrap(),
    );
    assert_eq!(user, a.user_id);
}

#[tokio::test]
async fn approval_code_flow() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "tablet")
            .await
            .unwrap(),
    );
    let pending = Account::request_approval(&t.p, &session, "tablet")
        .await
        .unwrap();
    assert!(
        Account::complete_approval(&t.p, &session, &user, "alice@x.com", &pending)
            .await
            .unwrap()
            .is_none(),
        "not approved yet"
    );
    let waiting = a.pending_devices().await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0]["id"], pending.id.as_str());
    assert_eq!(waiting[0]["name"], "tablet");

    assert!(a.approve_device(&pending.id, "000-000").await.is_err());
    a.approve_device(&pending.id, &pending.code).await.unwrap();
    let tablet = Account::complete_approval(&t.p, &session, &user, "alice@x.com", &pending)
        .await
        .unwrap()
        .expect("approved");
    assert!(same_keys(&a, &tablet));
    assert_ne!(tablet.creds.device_id, a.creds.device_id);

    let (again, _) = signed_in(
        Account::sign_in(
            &t.p,
            "alice@x.com",
            PW,
            Some(tablet.creds.clone()),
            "tablet",
        )
        .await
        .unwrap(),
    );
    assert!(same_keys(&a, &again));
    let me =
        t.p.gate("GET", "/me", Some(&a.session), None)
            .await
            .unwrap();
    assert!(me["devices"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["name"] == "tablet" && d["ready"] == true));
}

#[tokio::test]
async fn recover_with_code() {
    let t = start().await;
    let (a, code) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "new laptop")
            .await
            .unwrap(),
    );
    let wrong = haystash_core::RecoveryCode::generate().display();
    assert!(
        Account::recover(&t.p, &session, &user, &wrong, "new laptop")
            .await
            .is_err()
    );
    let back = Account::recover(&t.p, &session, &user, &code.display(), "new laptop")
        .await
        .unwrap();
    assert!(same_keys(&a, &back));
    assert_eq!(back.email, "alice@x.com");

    // A replacement code: the password is checked, the old code stops working.
    assert!(back.new_recovery_code("not my password").await.is_err());
    let fresh = back.new_recovery_code(PW).await.unwrap();
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "third")
            .await
            .unwrap(),
    );
    assert!(
        Account::recover(&t.p, &session, &user, &code.display(), "third")
            .await
            .is_err()
    );
    let third = Account::recover(&t.p, &session, &user, &fresh.display(), "third")
        .await
        .unwrap();
    assert!(same_keys(&a, &third));
}

#[tokio::test]
async fn imported_user_first_sign_in_returns_recovery_code() {
    let t = start().await;
    // bcrypt (cost 4) of "an imported password", as another system would have stored it.
    let hash = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    let report = t.gate.import_users(vec![ImportUser {
        id: "legacy-7".into(),
        email: "Old@X.com".into(),
        name: Some("Old Timer".into()),
        password_hash: hash.into(),
    }]);
    assert_eq!(report.imported, 1);
    let pw = "an imported password";
    assert!(
        Account::sign_in(&t.p, "old@x.com", "a wrong password", None, "laptop")
            .await
            .is_err()
    );
    assert_eq!(t.gate.account_state("legacy-7"), AccountState::Imported);

    let (acct, code) = signed_in(
        Account::sign_in(&t.p, "old@x.com", pw, None, "laptop")
            .await
            .unwrap(),
    );
    let code = code.expect("the first sign-in of an imported user returns a recovery code");
    assert_eq!(acct.user_id, "legacy-7");
    assert_eq!(acct.email, "old@x.com");
    assert_eq!(t.gate.account_state("legacy-7"), AccountState::Active);
    let me =
        t.p.gate("GET", "/me", Some(&acct.session), None)
            .await
            .unwrap();
    assert_eq!(me["name"], "Old Timer");

    let (again, none) = signed_in(
        Account::sign_in(&t.p, "old@x.com", pw, Some(acct.creds.clone()), "laptop")
            .await
            .unwrap(),
    );
    assert!(none.is_none(), "only the claiming sign-in returns a code");
    assert!(same_keys(&acct, &again));
    let (user, session) = new_device(
        Account::sign_in(&t.p, "old@x.com", pw, None, "phone")
            .await
            .unwrap(),
    );
    let phone = Account::recover(&t.p, &session, &user, &code, "phone")
        .await
        .unwrap();
    assert!(same_keys(&acct, &phone));
}

#[tokio::test]
async fn revoked_device_cannot_unlock() {
    let t = start().await;
    let (laptop, code) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "phone")
            .await
            .unwrap(),
    );
    let phone = Account::recover(&t.p, &session, &user, &code.display(), "phone")
        .await
        .unwrap();
    t.p.gate(
        "DELETE",
        &format!("/devices/{}", laptop.creds.device_id),
        Some(&phone.session),
        None,
    )
    .await
    .unwrap();
    let refused = Account::sign_in(
        &t.p,
        "alice@x.com",
        PW,
        Some(laptop.creds.clone()),
        "laptop",
    )
    .await;
    let refused = refused.err().unwrap();
    assert_eq!(
        (refused.status(), refused.code()),
        (Some(403), Some("device_revoked"))
    );
    // Revoking the laptop ended its session at once (SPEC §7 item 11), with a stable code.
    let ended =
        t.p.gate("GET", "/pending", Some(&laptop.session), None)
            .await
            .unwrap_err();
    assert_eq!(
        (ended.status(), ended.code()),
        (Some(401), Some("session_expired"))
    );
    // A sign-up at the same email says the email is taken; a wrong password carries no code.
    let taken = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!(
        (taken.status(), taken.code()),
        (Some(409), Some("email_taken"))
    );
    let wrong = Account::sign_in(&t.p, "alice@x.com", "not the password", None, "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!((wrong.status(), wrong.code()), (Some(401), None));
    let (still, _) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(phone.creds.clone()), "phone")
            .await
            .unwrap(),
    );
    assert!(same_keys(&laptop, &still));
}

#[tokio::test]
async fn session_sign_in_points_imported_users_to_account() {
    let t = start().await;
    let hash = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    t.gate.import_users(vec![ImportUser {
        id: "legacy-7".into(),
        email: "old@x.com".into(),
        name: None,
        password_hash: hash.into(),
    }]);
    let net = haystash_sdk::Network::from_registry(
        &serde_json::json!({ "nodes": [] }),
        Native::new(std::time::Duration::from_secs(10)),
    )
    .unwrap();
    let err = haystash_sdk::Session::sign_in(&t.p, &net, "old@x.com", "an imported password", None)
        .await
        .err()
        .expect("an imported account can't sign in through Session");
    match err {
        haystash_sdk::Error::Protocol(m) => assert!(m.contains("Account::sign_in"), "{m}"),
        other => panic!("expected a protocol error, got {other}"),
    }
}

/// An admin call to the gate, as the console would make it.
async fn admin(t: &TestGate, path: &str) {
    let r = reqwest::Client::new()
        .post(format!("{}/gate/v1{path}", t.p.base))
        .header("x-admin-token", "admin")
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{path}: {}", r.status());
}

#[tokio::test]
async fn resume_unlocks_without_a_password() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    // A reload: only the session and the device's own factors were kept.
    let resumed = Account::resume(&t.p, " Alice@X.com", &a.session, a.creds.clone())
        .await
        .unwrap();
    assert_eq!(resumed.user_id, a.user_id);
    assert_eq!(resumed.email, "alice@x.com");
    assert!(same_keys(&a, &resumed));

    // Signed out on the server: the stored session no longer unlocks.
    admin(&t, &format!("/admin/users/{}/signout", a.user_id)).await;
    let refused = Account::resume(&t.p, "alice@x.com", &a.session, a.creds.clone()).await;
    assert_eq!(refused.err().and_then(|e| e.status()), Some(401));

    // Suspended: refused too, even with a session made just before.
    let (b, _) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(a.creds.clone()), "laptop")
            .await
            .unwrap(),
    );
    admin(&t, &format!("/admin/users/{}/suspend", a.user_id)).await;
    let refused = Account::resume(&t.p, "alice@x.com", &b.session, b.creds.clone()).await;
    let status = refused.err().and_then(|e| e.status());
    assert!(matches!(status, Some(401 | 403)), "refused, got {status:?}");
}

/// What [`Flaky`] does with the n-th `/signup/complete` (counting from 1).
#[derive(Clone, Copy)]
enum Fate {
    /// Delivered and answered.
    Pass,
    /// Delivered, but the answer is lost on the way back.
    LoseAnswer,
    /// Never delivered: this status comes back instead.
    Answer(u16),
}

/// A transport that loses or replaces answers to `/signup/complete`, as a bad network or a
/// struggling proxy would. Every other request goes through.
struct Flaky {
    inner: Http,
    fate: fn(usize) -> Fate,
    completes: Arc<AtomicUsize>,
}

impl Transport for Flaky {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>> {
        let sent = self.inner.request(method, url, headers, body);
        if !url.ends_with("/signup/complete") {
            return sent;
        }
        let n = self.completes.fetch_add(1, Ordering::SeqCst) + 1;
        let fate = (self.fate)(n);
        Box::pin(async move {
            match fate {
                Fate::Pass => sent.await,
                Fate::LoseAnswer => {
                    sent.await?;
                    Err("connection reset".into())
                }
                Fate::Answer(status) => Ok(Response {
                    status,
                    body: br#"{"error":"busy"}"#.to_vec(),
                }),
            }
        })
    }
    fn sleep(&self, ms: u64) -> Fut<()> {
        self.inner.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

impl TestGate {
    /// A platform on the same gate whose `/signup/complete` answers meet `fate`; and how many
    /// `/signup/complete` requests it has sent.
    fn flaky(&self, fate: fn(usize) -> Fate) -> (Platform, Arc<AtomicUsize>) {
        let completes = Arc::new(AtomicUsize::new(0));
        let http: Http = Arc::new(Flaky {
            inner: Native::new(std::time::Duration::from_secs(10)),
            fate,
            completes: completes.clone(),
        });
        (Platform::new(&self.p.base, http), completes)
    }
}

#[tokio::test]
async fn a_lost_signup_complete_answer_is_retried() {
    let t = start().await;
    let (p, completes) = t.flaky(|n| if n == 1 { Fate::LoseAnswer } else { Fate::Pass });
    let (a, _code) = Account::sign_up(&p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    assert_eq!(completes.load(Ordering::SeqCst), 2, "sent once more");
    assert_eq!(t.gate.account_state(&a.user_id), AccountState::Active);
    let (again, _) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(a.creds.clone()), "laptop")
            .await
            .unwrap(),
    );
    assert!(same_keys(&a, &again));

    // A 5xx (never delivered) is retried the same way.
    let (p, completes) = t.flaky(|n| {
        if n == 1 {
            Fate::Answer(503)
        } else {
            Fate::Pass
        }
    });
    let (b, _) = Account::sign_up(&p, "bob@x.com", "Bob", PW, "laptop")
        .await
        .unwrap();
    assert_eq!(completes.load(Ordering::SeqCst), 2);
    assert_eq!(t.gate.account_state(&b.user_id), AccountState::Active);
}

#[tokio::test]
async fn an_unconfirmed_signup_keeps_the_device_factors_and_the_code() {
    let t = start().await;
    let (p, completes) = t.flaky(|_| Fate::LoseAnswer);
    let err = Account::sign_up(&p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .err()
        .expect("no answer was ever heard");
    assert_eq!(completes.load(Ordering::SeqCst), 3, "three attempts");
    let shown = format!("{err} {err:?}");
    let Error::Unconfirmed(u) = err else {
        panic!("expected Unconfirmed, got {err}");
    };
    let code = u.code.display();
    for secret in [&code, &u.creds.device_secret, &u.creds.device_seed] {
        assert!(
            !shown.contains(secret.as_str()),
            "no secret in the error text"
        );
    }
    // The gate did finish it: the kept factors unlock, and the kept code recovers.
    assert_eq!(u.creds.user_id, u.user_id);
    assert_eq!(t.gate.account_state(&u.user_id), AccountState::Active);
    let (a, none) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(u.creds.clone()), "laptop")
            .await
            .unwrap(),
    );
    assert!(none.is_none());
    assert_eq!(a.user_id, u.user_id);
    let (user, session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "phone")
            .await
            .unwrap(),
    );
    let phone = Account::recover(&t.p, &session, &user, &code, "phone")
        .await
        .unwrap();
    assert!(same_keys(&a, &phone));
}

#[tokio::test]
async fn a_refused_signup_complete_is_not_retried() {
    let t = start().await;
    let (p, completes) = t.flaky(|_| Fate::Answer(409));
    let err = Account::sign_up(&p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!(err.status(), Some(409), "{err}");
    assert_eq!(completes.load(Ordering::SeqCst), 1);

    // After an answer was lost, a refusal no longer proves the account was not finished.
    let (p, completes) = t.flaky(|n| {
        if n == 1 {
            Fate::LoseAnswer
        } else {
            Fate::Answer(429)
        }
    });
    let err = Account::sign_up(&p, "bob@x.com", "Bob", PW, "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!(completes.load(Ordering::SeqCst), 2);
    let Error::Unconfirmed(u) = err else {
        panic!("expected Unconfirmed, got {err}");
    };
    assert_eq!(t.gate.account_state(&u.user_id), AccountState::Active);
}

#[tokio::test]
async fn session_signup_reports_an_unconfirmed_signup_as_before() {
    let t = start().await;
    let net = haystash_sdk::Network::from_registry(
        &serde_json::json!({ "nodes": [] }),
        Native::new(std::time::Duration::from_secs(10)),
    )
    .unwrap();
    let (p, completes) = t.flaky(|_| Fate::LoseAnswer);
    let err = haystash_sdk::Session::signup(&p, &net, "alice@x.com", "Alice", PW, "laptop")
        .await
        .err()
        .expect("no answer was ever heard");
    assert_eq!(completes.load(Ordering::SeqCst), 3);
    assert!(matches!(err, Error::Network(_)), "{err}");
}
