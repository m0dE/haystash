//! The gate-only account client against an in-process Key Gate on a random port.

use haystash_core::crypto;
use haystash_core::custody::approval_code;
use haystash_core::encoding::{b64, unb64};
use haystash_gate::{AccountState, Gate, GateConfig, GateOptions, ImportUser};
use haystash_sdk::account::SignIn;
use haystash_sdk::transport::native::Native;
use haystash_sdk::transport::{Fut, Response, Transport};
use haystash_sdk::{Account, Error, Http, Platform};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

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
    start_with(GateOptions::default()).await
}

async fn start_with(opts: GateOptions) -> TestGate {
    let dir = std::env::temp_dir().join(format!("sdk-account-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = Gate::open_with(
        GateConfig {
            db_path: dir.join("gate.db"),
            master_key: crypto::random::<32>(),
            admin_token: "admin".into(),
            services: vec![],
            witnesses: vec![],
            rate_per_sec: 0.0,
            trust_forwarded: false,
            max_deletes_ceiling: 20,
        },
        opts,
    )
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

    // The code: six groups of four, the first four from this device's own keys.
    assert_eq!(pending.code.len(), 29);
    assert_eq!(pending.code[..19], waiting[0]["code"].as_str().unwrap()[..]);
    assert!(a.approve_device(&pending.id, "000-000").await.is_err());
    assert!(
        a.approve_device(&pending.id, &pending.code[..19])
            .await
            .is_err(),
        "the first part alone is not the code"
    );
    a.approve_device(&pending.id, &pending.code.to_lowercase())
        .await
        .unwrap();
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
        Account::recover(&t.p, &session, &user, "alice@x.com", &wrong, "new laptop")
            .await
            .is_err()
    );
    let back = Account::recover(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &code.display(),
        "new laptop",
    )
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
    assert!(Account::recover(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &code.display(),
        "third"
    )
    .await
    .is_err());
    let third = Account::recover(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &fresh.display(),
        "third",
    )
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
        email: Some("Old@X.com".into()),
        name: Some("Old Timer".into()),
        password_hash: Some(hash.into()),
        ..Default::default()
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
    let phone = Account::recover(&t.p, &session, &user, "old@x.com", &code, "phone")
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
    let phone = Account::recover(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &code.display(),
        "phone",
    )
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
        email: Some("old@x.com".into()),
        name: None,
        password_hash: Some(hash.into()),
        ..Default::default()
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
    let phone = Account::recover(&t.p, &session, &user, "alice@x.com", &code, "phone")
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

/// What a malicious server does with one request on its way to the real gate.
enum Act {
    Pass,
    /// Answer it instead of the gate (200, this JSON).
    Answer(Value),
    /// Answer it instead of the gate with this error status.
    Refuse(u16),
    /// Send it to the gate with this `authorization` instead of the device's own.
    As(String),
}

/// Decides what happens to a request, from its method, URL and JSON body.
type Decide = Box<dyn Fn(&str, &str, &Value) -> Act + Send + Sync>;

/// A malicious server in front of the real gate: `act` sees each request and decides.
struct Malicious {
    inner: Http,
    act: Decide,
}

impl Transport for Malicious {
    fn request(
        &self,
        method: &str,
        url: &str,
        mut headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>> {
        let json = body
            .as_deref()
            .and_then(|b| serde_json::from_slice(b).ok())
            .unwrap_or(Value::Null);
        match (self.act)(method, url, &json) {
            Act::Pass => self.inner.request(method, url, headers, body),
            Act::Answer(v) => Box::pin(async move {
                Ok(Response {
                    status: 200,
                    body: v.to_string().into_bytes(),
                })
            }),
            Act::Refuse(status) => Box::pin(async move {
                Ok(Response {
                    status,
                    body: br#"{"error":"refused"}"#.to_vec(),
                })
            }),
            Act::As(auth) => {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
                headers.push(("authorization".into(), auth));
                self.inner.request(method, url, headers, body)
            }
        }
    }
    fn sleep(&self, ms: u64) -> Fut<()> {
        self.inner.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

impl TestGate {
    fn malicious(
        &self,
        act: impl Fn(&str, &str, &Value) -> Act + Send + Sync + 'static,
    ) -> Platform {
        let http: Http = Arc::new(Malicious {
            inner: Native::new(std::time::Duration::from_secs(10)),
            act: Box::new(act),
        });
        Platform::new(&self.p.base, http)
    }
}

fn is_create_pending(method: &str, url: &str) -> bool {
    method == "POST" && url.ends_with("/gate/v1/pending")
}

/// The server also fakes the enrolment that follows an approval, as the review's attack did,
/// so that only the new device's own checks stand between it and a planted root.
fn fake_enrolment(method: &str, url: &str) -> Option<Act> {
    match method {
        "POST" if url.ends_with("/gate/v1/devices") => Some(Act::Answer(
            json!({ "device_id": "d_fake", "gate_secret": b64(&crypto::random::<32>()) }),
        )),
        "PUT" if url.contains("/gate/v1/devices/") && url.ends_with("/wrap") => {
            Some(Act::Answer(json!({})))
        }
        _ => None,
    }
}

/// C2 (security review; SPEC §8): the server answers the new device's request with another
/// pending request, one made by the attacker's own device. The new device refuses a request
/// whose code is not its own; and when the server names another request but sends this
/// device's own code, the code shown is this device's, so the existing device refuses to
/// approve the attacker's request with it.
#[tokio::test]
async fn a_new_device_never_shows_a_code_the_server_sent() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    // The attacker's device C (the server saw the password) asks for approval honestly.
    let (_, c_session) = new_device(
        Account::sign_in(&t.p, "alice@x.com", PW, None, "Chrome on Linux")
            .await
            .unwrap(),
    );
    let attacker = Account::request_approval(&t.p, &c_session, "Chrome on Linux")
        .await
        .unwrap();
    let listed = a.pending_devices().await.unwrap();
    let c_code = listed[0]["code"].as_str().unwrap().to_string();
    let c_id = attacker.id.clone();

    // 1. The server swaps in C's request: its id and its code.
    let (id, code) = (c_id.clone(), c_code.clone());
    let p = t.malicious(move |m, url, _| match is_create_pending(m, url) {
        true => Act::Answer(json!({ "id": id, "code": code })),
        false => Act::Pass,
    });
    let (user, session) = new_device(
        Account::sign_in(&p, "alice@x.com", PW, None, "tablet")
            .await
            .unwrap(),
    );
    let refused = Account::request_approval(&p, &session, "tablet").await;
    assert!(
        matches!(&refused, Err(Error::Protocol(m)) if m.contains("not this device's")),
        "a request whose code is not this device's is refused"
    );

    // 2. The server swaps in C's id but sends this device's own code (it knows the keys).
    let seen = Arc::new(Mutex::new(Value::Null));
    let (id, keys) = (c_id.clone(), seen.clone());
    let p = t.malicious(move |m, url, body| {
        if !is_create_pending(m, url) {
            return Act::Pass;
        }
        *keys.lock().unwrap() = body.clone();
        let k = |f: &str| unb64(body[f].as_str().unwrap()).unwrap();
        Act::Answer(json!({ "id": id, "code": approval_code(&k("sign_pub"), &k("box_pub")) }))
    });
    let shown = Account::request_approval(&p, &session, "tablet")
        .await
        .unwrap();
    let body = seen.lock().unwrap().clone();
    let k = |f: &str| unb64(body[f].as_str().unwrap()).unwrap();
    assert_eq!(
        shown.code[..19],
        approval_code(&k("sign_pub"), &k("box_pub"))[..],
        "the code shown is computed from this device's own keys"
    );
    assert_ne!(shown.code[..19], c_code[..]);
    // The person types it on A, against the request the server lists (C's): refused.
    let e = a.approve_device(&c_id, &shown.code).await.unwrap_err();
    assert!(
        matches!(&e, Error::Protocol(m) if m.contains("the codes don't match")),
        "{e:?}"
    );
    assert!(
        Account::complete_approval(&t.p, &c_session, &user, "alice@x.com", &attacker)
            .await
            .unwrap()
            .is_none(),
        "the attacker's device got nothing"
    );
}

/// H1 (security review; SPEC §8): the server hands the new device a root sealed to its box
/// public key (which the server knows), here the attacker's own account's root, in the
/// context the old protocol used. The new device opens only a root sealed with the secret part
/// of its code, and gives up on the request after one that is not, even if a real approval
/// follows.
#[tokio::test]
async fn a_new_device_opens_only_a_root_sealed_with_its_secret() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (m, _) = Account::sign_up(&t.p, "mallory@x.com", "Mallory", PW, "attacker")
        .await
        .unwrap();
    let box_pub: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let lying = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (seen, on) = (box_pub.clone(), lying.clone());
    let p = t.malicious(move |method, url, body| {
        if let Some(act) = fake_enrolment(method, url) {
            return act;
        }
        if is_create_pending(method, url) {
            *seen.lock().unwrap() = Some(unb64(body["box_pub"].as_str().unwrap()).unwrap());
            return Act::Pass;
        }
        match (method, url.split_once("/gate/v1/pending/")) {
            ("GET", Some((_, id))) if on.load(Ordering::SeqCst) => {
                let boxp = seen.lock().unwrap().clone().unwrap();
                let sealed = m
                    .keys()
                    .seal_root_to(&boxp, &format!("approval|{id}"))
                    .unwrap();
                Act::Answer(json!({ "status": "approved", "sealed": b64(&sealed) }))
            }
            _ => Act::Pass,
        }
    });
    let (user, session) = new_device(
        Account::sign_in(&p, "alice@x.com", PW, None, "tablet")
            .await
            .unwrap(),
    );
    let pending = Account::request_approval(&p, &session, "tablet")
        .await
        .unwrap();
    let e = Account::complete_approval(&p, &session, &user, "alice@x.com", &pending)
        .await
        .err()
        .expect("a root not sealed with this device's secret is refused");
    assert!(
        matches!(&e, Error::Protocol(m) if m.contains("start again")),
        "{e:?}"
    );
    assert!(pending.abandoned());

    // The person approves the real request on A after all: this request stays abandoned.
    lying.store(false, Ordering::SeqCst);
    a.approve_device(&pending.id, &pending.code).await.unwrap();
    assert!(
        Account::complete_approval(&p, &session, &user, "alice@x.com", &pending)
            .await
            .is_err(),
        "given up after one root that does not open"
    );
}

/// H1, the review's own attack: the server relays the victim's new device's request under the
/// attacker's account, and the attacker approves it, here even with the whole code (which in
/// truth only the victim's screen shows). A root sealed for another user does not open: the
/// user id is bound in.
#[tokio::test]
async fn an_approval_from_another_account_does_not_open() {
    let t = start().await;
    Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (m, _) = Account::sign_up(&t.p, "mallory@x.com", "Mallory", PW, "attacker")
        .await
        .unwrap();
    let relay = format!("Bearer {}", m.session);
    let p = t.malicious(move |method, url, _| {
        if let Some(act) = fake_enrolment(method, url) {
            return act;
        }
        match url.contains("/gate/v1/pending") {
            true => Act::As(relay.clone()),
            false => Act::Pass,
        }
    });
    let (user, session) = new_device(
        Account::sign_in(&p, "alice@x.com", PW, None, "tablet")
            .await
            .unwrap(),
    );
    let pending = Account::request_approval(&p, &session, "tablet")
        .await
        .unwrap();
    let listed = m.pending_devices().await.unwrap();
    assert_eq!(listed.len(), 1, "the request sits in Mallory's list");
    m.approve_device(&pending.id, &pending.code).await.unwrap();
    assert!(
        Account::complete_approval(&p, &session, &user, "alice@x.com", &pending)
            .await
            .is_err(),
        "a root sealed for another user does not open"
    );
}

// ---- sign in with a ticket (SPEC §7 item 17, §8) -------------------------------------------

/// Every request a platform sends, as `"METHOD /path"` (the gate prefix removed).
type Sent = Arc<Mutex<Vec<String>>>;

impl TestGate {
    fn ticket(&self, id: &str) -> String {
        self.gate.mint_ticket(id, None, None).unwrap().ticket
    }

    /// A platform on the same gate that records every request it sends.
    fn recording(&self) -> (Platform, Sent) {
        self.scripted(|_, _| Act::Pass)
    }

    /// As [`recording`](TestGate::recording), with `act(method, path)` deciding each request.
    fn scripted(
        &self,
        act: impl Fn(&str, &str) -> Act + Send + Sync + 'static,
    ) -> (Platform, Sent) {
        let sent: Sent = Arc::default();
        let log = sent.clone();
        let p = self.malicious(move |method, url, _| {
            let path = url.split("/gate/v1").nth(1).unwrap_or(url);
            log.lock().unwrap().push(format!("{method} {path}"));
            act(method, path)
        });
        (p, sent)
    }
}

fn sent_any(sent: &Sent, request: &str) -> bool {
    sent.lock().unwrap().iter().any(|r| r == request)
}

async fn ticket_sign_in(
    t: &TestGate,
    user: &str,
    kept: Vec<haystash_sdk::DeviceCreds>,
    device: &str,
) -> Result<SignIn, Error> {
    Account::sign_in_ticket(&t.p, user, &t.ticket(user), kept, &[], device).await
}

#[tokio::test]
async fn ticket_first_sign_in_enrols_and_gives_a_recovery_code() {
    let t = start().await;
    let (a, code) = signed_in(
        ticket_sign_in(&t, "app-User_1", vec![], "laptop")
            .await
            .unwrap(),
    );
    assert!(code.is_some(), "the first device shows a recovery code");
    assert_eq!(a.user_id, "app-User_1");
    assert_eq!(a.creds.user_id, "app-User_1");
    assert_eq!(a.email, "id:app-User_1", "the handle keeps the id as it is");
    assert_eq!(t.gate.account_state("app-User_1"), AccountState::Active);
    assert_eq!(
        t.gate.box_public("app-User_1"),
        Some(a.keys().boxk.public().to_vec())
    );
    // The session works, and the account has no password to sign in with.
    t.p.gate("GET", "/me", Some(&a.session), None)
        .await
        .unwrap();
    assert!(Account::sign_in(&t.p, "id:app-User_1", PW, None, "x")
        .await
        .is_err());
}

#[tokio::test]
async fn ticket_second_sign_in_unlocks_with_the_stored_factors() {
    let t = start().await;
    let (a, _) = signed_in(ticket_sign_in(&t, "u1", vec![], "laptop").await.unwrap());
    let (again, code) = signed_in(
        ticket_sign_in(&t, "u1", vec![a.creds.clone()], "laptop")
            .await
            .unwrap(),
    );
    assert!(code.is_none());
    assert!(same_keys(&a, &again));
    assert_eq!(again.email, "id:u1");
    assert_ne!(again.session, a.session);
}

#[tokio::test]
async fn ticket_on_a_new_device_recovers_with_the_code() {
    let t = start().await;
    let (a, code) = signed_in(ticket_sign_in(&t, "u1", vec![], "laptop").await.unwrap());
    let (user, session) = new_device(ticket_sign_in(&t, "u1", vec![], "phone").await.unwrap());
    assert_eq!(user, "u1");
    let phone = Account::recover(&t.p, &session, &user, "id:u1", &code.unwrap(), "phone")
        .await
        .unwrap();
    assert!(same_keys(&a, &phone));
    assert_eq!(phone.email, "id:u1");
    let (again, _) = signed_in(
        ticket_sign_in(&t, "u1", vec![phone.creds.clone()], "phone")
            .await
            .unwrap(),
    );
    assert!(same_keys(&a, &again));
}

#[tokio::test]
async fn ticket_on_a_new_device_is_approved_by_the_first_device() {
    let t = start().await;
    let (a, _) = signed_in(ticket_sign_in(&t, "u1", vec![], "laptop").await.unwrap());
    let (user, session) = new_device(ticket_sign_in(&t, "u1", vec![], "phone").await.unwrap());
    let pending = Account::request_approval(&t.p, &session, "phone")
        .await
        .unwrap();
    a.approve_device(&pending.id, &pending.code).await.unwrap();
    let phone = Account::complete_approval(&t.p, &session, &user, "id:u1", &pending)
        .await
        .unwrap()
        .expect("approved");
    assert!(same_keys(&a, &phone));
    assert_eq!(phone.user_id, "u1");
}

#[tokio::test]
async fn a_ticket_for_someone_else_is_wrong_user() {
    let t = start().await;
    let (bob, _) = signed_in(ticket_sign_in(&t, "bob", vec![], "laptop").await.unwrap());
    let (p, sent) = t.recording();
    let wrong = Account::sign_in_ticket(&p, "alice", &t.ticket("bob"), vec![], &[], "laptop")
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong, Error::WrongUser));
    assert_eq!(wrong.code(), Some("wrong_user"));
    // The session that came back for bob was ended, and bob's factors were not offered.
    assert!(sent_any(&sent, "POST /logout"));
    assert!(!sent_any(&sent, "POST /unlock"));

    // An account without keys yet: nothing is enrolled for anyone.
    let (p, sent) = t.recording();
    let wrong = Account::sign_in_ticket(&p, "alice", &t.ticket("carol"), vec![], &[], "x")
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong, Error::WrongUser));
    assert!(!sent_any(&sent, "POST /enroll"));
    assert_eq!(t.gate.account_state("carol"), AccountState::Imported);
    drop(bob);
}

#[tokio::test]
async fn enrolled_false_is_refused_on_a_device_that_holds_factors_for_the_user() {
    let t = start().await;
    // This device holds factors for u1 (kept for it, or held under any key).
    let (other, _) = signed_in(ticket_sign_in(&t, "other", vec![], "laptop").await.unwrap());
    let held_creds = haystash_sdk::DeviceCreds {
        user_id: "u1".into(),
        ..other.creds.clone()
    };
    let (p, sent) = t.recording();
    for (kept, held) in [
        (vec![held_creds.clone()], vec![]),
        (vec![], vec!["u1".to_string()]),
    ] {
        let refused = Account::sign_in_ticket(&p, "u1", &t.ticket("u1"), kept, &held, "laptop")
            .await
            .err()
            .unwrap();
        assert!(matches!(refused, Error::SignUpRefused), "{refused}");
    }
    assert!(!sent_any(&sent, "POST /enroll"));
    assert_eq!(t.gate.account_state("u1"), AccountState::Imported);
    // A device without them enrols.
    signed_in(ticket_sign_in(&t, "u1", vec![], "phone").await.unwrap());
}

#[tokio::test]
async fn a_revoked_device_is_not_tried_and_the_same_ticket_continues_as_a_new_device() {
    let t = start().await;
    let (laptop, code) = signed_in(ticket_sign_in(&t, "u1", vec![], "laptop").await.unwrap());
    let (user, session) = new_device(ticket_sign_in(&t, "u1", vec![], "phone").await.unwrap());
    let phone = Account::recover(&t.p, &session, &user, "id:u1", &code.unwrap(), "phone")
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

    let (p, sent) = t.recording();
    let r = Account::sign_in_ticket(
        &p,
        "u1",
        &t.ticket("u1"),
        vec![laptop.creds.clone()],
        &[],
        "laptop",
    )
    .await
    .unwrap();
    let (user, session) = new_device(r);
    assert!(sent_any(&sent, "GET /me"));
    assert!(
        !sent_any(&sent, "POST /unlock"),
        "a revoked device is not tried"
    );
    // The same session continues: approval from the phone.
    let pending = Account::request_approval(&t.p, &session, "laptop")
        .await
        .unwrap();
    phone
        .approve_device(&pending.id, &pending.code)
        .await
        .unwrap();
    let back = Account::complete_approval(&t.p, &session, &user, "id:u1", &pending)
        .await
        .unwrap()
        .expect("approved");
    assert!(same_keys(&phone, &back));
}

#[tokio::test]
async fn new_recovery_code_with_a_ticket() {
    let t = start().await;
    let (p, sent) = t.recording();
    let (a, old) = signed_in(
        Account::sign_in_ticket(&p, "u1", &t.ticket("u1"), vec![], &[], "laptop")
            .await
            .unwrap(),
    );
    signed_in(ticket_sign_in(&t, "bob", vec![], "laptop").await.unwrap());

    // A ticket for another user is refused, and its session ended.
    let take = || std::mem::take(&mut *sent.lock().unwrap());
    take();
    let wrong = a
        .new_recovery_code_with_ticket(&t.ticket("bob"))
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong, Error::WrongUser));
    assert_eq!(take(), ["POST /ticket", "POST /logout"]);
    // A ticket that does not redeem is the gate's refusal.
    assert_eq!(
        a.new_recovery_code_with_ticket("not a ticket")
            .await
            .err()
            .and_then(|e| e.status()),
        Some(401)
    );

    take();
    let fresh = a
        .new_recovery_code_with_ticket(&t.ticket("u1"))
        .await
        .unwrap();
    // The ticket's session is ended at once, before the code is replaced.
    assert_eq!(
        take(),
        [
            "POST /ticket",
            "POST /logout",
            "POST /recovery/new",
            "PUT /recovery"
        ]
    );
    // The old code stops working; the new one recovers.
    let (user, session) = new_device(ticket_sign_in(&t, "u1", vec![], "phone").await.unwrap());
    assert!(
        Account::recover(&t.p, &session, &user, "id:u1", &old.unwrap(), "phone")
            .await
            .is_err()
    );
    let phone = Account::recover(&t.p, &session, &user, "id:u1", &fresh.display(), "phone")
        .await
        .unwrap();
    assert!(same_keys(&a, &phone));
}

#[tokio::test]
async fn an_enrol_answer_for_someone_else_is_wrong_user_and_finishes_nothing() {
    let t = start().await;
    let fake = json!({ "user_id": "mallory", "device_id": "d_x", "session": "s_x",
        "device_gate_secret": b64(&crypto::random::<32>()), "recovery_gate_secret": b64(&crypto::random::<32>()) });
    let (p, sent) = t.scripted(move |method, path| match (method, path) {
        ("POST", "/enroll") => Act::Answer(fake.clone()),
        _ => Act::Pass,
    });
    let wrong = Account::sign_in_ticket(&p, "u1", &t.ticket("u1"), vec![], &[], "laptop")
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong, Error::WrongUser));
    // The session it named was ended, and nothing was sealed or finished.
    assert!(sent_any(&sent, "POST /logout"));
    assert!(!sent_any(&sent, "POST /signup/complete"));
    assert_eq!(t.gate.account_state("u1"), AccountState::Imported);
}

#[tokio::test]
async fn a_forged_me_without_this_device_gives_a_new_device_and_keeps_the_factors() {
    let t = start().await;
    let (a, _) = signed_in(ticket_sign_in(&t, "u1", vec![], "laptop").await.unwrap());
    let (p, sent) = t.scripted(|method, path| match (method, path) {
        ("GET", "/me") => Act::Answer(json!({ "id": "u1", "devices": [] })),
        _ => Act::Pass,
    });
    let r = Account::sign_in_ticket(
        &p,
        "u1",
        &t.ticket("u1"),
        vec![a.creds.clone()],
        &[],
        "laptop",
    )
    .await
    .unwrap();
    let (user, _) = new_device(r);
    assert_eq!(user, "u1");
    assert!(!sent_any(&sent, "POST /unlock"));
    // The lie changed nothing: the same factors unlock with the next ticket.
    let (again, _) = signed_in(
        ticket_sign_in(&t, "u1", vec![a.creds.clone()], "laptop")
            .await
            .unwrap(),
    );
    assert!(same_keys(&a, &again));
}

#[tokio::test]
async fn an_unconfirmed_enrolment_is_enrolled_again_by_the_next_ticket() {
    let t = start().await;
    // Every /signup/complete is lost on its way: the enrolment is never finished.
    let (lossy, _) = t.flaky(|_| Fate::Answer(503));
    let Err(Error::Unconfirmed(u)) =
        Account::sign_in_ticket(&lossy, "u1", &t.ticket("u1"), vec![], &[], "laptop").await
    else {
        panic!("expected an unconfirmed enrolment");
    };
    assert!(
        u.creds.unconfirmed,
        "this device marks the factors it could not confirm"
    );
    assert_ne!(t.gate.account_state("u1"), AccountState::Active);

    // A device with one record it did not mark is still refused.
    let confirmed = haystash_sdk::DeviceCreds {
        unconfirmed: false,
        ..u.creds.clone()
    };
    let refused = Account::sign_in_ticket(
        &t.p,
        "u1",
        &t.ticket("u1"),
        vec![u.creds.clone(), confirmed],
        &["u1".to_string()],
        "laptop",
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(refused, Error::SignUpRefused), "{refused}");

    // Every record for u1 is marked: the next ticket enrols again, and the account works.
    let (a, code) = signed_in(
        Account::sign_in_ticket(
            &t.p,
            "u1",
            &t.ticket("u1"),
            vec![u.creds.clone()],
            &["u1".to_string()],
            "laptop",
        )
        .await
        .unwrap(),
    );
    assert!(code.is_some());
    assert!(!a.creds.unconfirmed);
    assert_eq!(t.gate.account_state("u1"), AccountState::Active);
    let (again, _) = signed_in(
        ticket_sign_in(&t, "u1", vec![a.creds.clone(), u.creds.clone()], "laptop")
            .await
            .unwrap(),
    );
    assert!(same_keys(&a, &again));
}

#[tokio::test]
async fn a_refused_first_device_ends_its_session() {
    let t = start().await;
    let (p, sent) = t.scripted(|method, path| match (method, path) {
        ("POST", "/signup/complete") => Act::Refuse(400),
        _ => Act::Pass,
    });
    let e = Account::sign_in_ticket(&p, "u1", &t.ticket("u1"), vec![], &[], "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!(e.status(), Some(400));
    assert!(
        sent_any(&sent, "POST /logout"),
        "the enrolment's session is ended"
    );
    sent.lock().unwrap().clear();
    let e = Account::sign_up(&p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .err()
        .unwrap();
    assert_eq!(e.status(), Some(400));
    assert!(
        sent_any(&sent, "POST /logout"),
        "the sign-up's session is ended"
    );
}

#[tokio::test]
async fn re_enrolment_stops_at_three_unconfirmed_records() {
    let t = start().await;
    // A server that never lets an enrolment be confirmed: each ticket answers enrolled:false.
    let (lossy, _) = t.flaky(|_| Fate::Answer(503));
    let mut marked: Vec<haystash_sdk::DeviceCreds> = vec![];
    for _ in 0..haystash_sdk::account::MAX_UNCONFIRMED {
        let held: Vec<String> = marked.iter().map(|c| c.user_id.clone()).collect();
        let Err(Error::Unconfirmed(u)) =
            Account::sign_in_ticket(&lossy, "u1", &t.ticket("u1"), marked.clone(), &held, "x")
                .await
        else {
            panic!("expected an unconfirmed enrolment");
        };
        marked.insert(0, u.creds);
    }
    // The fourth is refused, before anything is sent to /enroll.
    let (p, sent) = t.recording();
    let refused = Account::sign_in_ticket(
        &p,
        "u1",
        &t.ticket("u1"),
        marked.clone(),
        &["u1".to_string()],
        "x",
    )
    .await
    .err()
    .unwrap();
    assert!(matches!(refused, Error::SignUpRefused), "{refused}");
    assert!(!sent_any(&sent, "POST /enroll"));
}

// ---- passkeys and the Keeper: more ways into the keys (SPEC §7 items 18 and 19, §8, §13) ----

mod keeper_support;

use haystash_sdk::wraps::OneTimeKey;
use keeper_support::start_keeper;

/// What a passkey's PRF extension would give: 32 bytes, fixed for one passkey and salt.
fn prf() -> [u8; 32] {
    crypto::random::<32>()
}

fn code_of<T>(r: Result<T, Error>) -> String {
    match r {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.code().unwrap_or("(none)").to_string(),
    }
}

/// How many devices the gate lists for the account `a` is signed in to.
async fn devices(t: &TestGate, a: &Account) -> usize {
    let me =
        t.p.gate("GET", "/me", Some(&a.session), None)
            .await
            .unwrap();
    me["devices"].as_array().unwrap().len()
}

async fn keeper_is_set(t: &TestGate, a: &Account) -> bool {
    haystash_sdk::wraps::keeper_set(&t.p, &a.session)
        .await
        .unwrap()
}

async fn new_device_of(p: &Platform, email: &str) -> (String, String) {
    new_device(
        Account::sign_in(p, email, PW, None, "tablet")
            .await
            .unwrap(),
    )
}

#[tokio::test]
async fn a_passkey_recovers_a_new_device() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (m, _) = Account::sign_up(&t.p, "mallory@x.com", "Mallory", PW, "attacker")
        .await
        .unwrap();
    let out = prf();
    assert_eq!(
        a.add_passkey("cred-alice_1", "Alice's phone", &out)
            .await
            .unwrap(),
        "cred-alice_1"
    );
    m.add_passkey("cred-mallory", "Mallory's key", &prf())
        .await
        .unwrap();

    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    // Wrong PRF bytes: the wrap does not open, and nothing is enrolled.
    let wrong = Account::recover_with_passkey(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        "cred-alice_1",
        &prf(),
        "tablet",
    )
    .await;
    assert_eq!(code_of(wrong), "passkey_failed");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");
    // Another account's credential id: the gate has no such passkey for this account.
    let other = Account::recover_with_passkey(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        "cred-mallory",
        &out,
        "tablet",
    )
    .await;
    assert_eq!(code_of(other), "no_passkey");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");

    let back = Account::recover_with_passkey(
        &t.p,
        &session,
        &user,
        "Alice@X.com",
        "cred-alice_1",
        &out,
        "tablet",
    )
    .await
    .unwrap();
    assert!(same_keys(&a, &back));
    assert_eq!(back.email, "alice@x.com");
    assert_eq!(devices(&t, &a).await, 2);
    // The new device's factors unlock on their own afterwards.
    let (again, _) = signed_in(
        Account::sign_in(&t.p, "alice@x.com", PW, Some(back.creds.clone()), "tablet")
            .await
            .unwrap(),
    );
    assert!(same_keys(&a, &again));
}

#[tokio::test]
async fn passkeys_are_listed_and_removed() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    assert!(a.list_passkeys().await.unwrap().is_empty());
    a.add_passkey("cred-one", "phone", &prf()).await.unwrap();
    a.add_passkey("cred-two", "laptop", &prf()).await.unwrap();
    let listed = a.list_passkeys().await.unwrap();
    let ids: Vec<&str> = listed.iter().map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["cred-one", "cred-two"]);
    assert_eq!(listed[0]["name"], "phone");
    assert!(listed[0]["created"].as_u64().is_some());
    assert!(listed[0]["last_used"].is_null());

    // A new device sees them with its session, before it holds any key.
    let (_, session) = new_device_of(&t.p, "alice@x.com").await;
    assert_eq!(
        haystash_sdk::wraps::passkeys(&t.p, &session)
            .await
            .unwrap()
            .len(),
        2
    );

    a.remove_passkey("cred-one").await.unwrap();
    let ids: Vec<String> = a
        .list_passkeys()
        .await
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, ["cred-two"]);
    assert_eq!(
        code_of(a.remove_passkey("cred-one").await),
        "no_such_passkey"
    );
}

#[tokio::test]
async fn adding_the_same_credential_twice_is_passkey_exists() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let out = prf();
    a.add_passkey("cred-same", "phone", &out).await.unwrap();
    assert_eq!(
        code_of(a.add_passkey("cred-same", "phone again", &prf()).await),
        "passkey_exists"
    );
    // The first one still opens: it was not overwritten.
    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    let back = Account::recover_with_passkey(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        "cred-same",
        &out,
        "tablet",
    )
    .await
    .unwrap();
    assert!(same_keys(&a, &back));
}

#[tokio::test]
async fn one_time_key_nonce_matches_the_keeper() {
    let k = OneTimeKey::generate();
    assert_eq!(k.nonce(), haystash_keeper::nonce_for(k.public()));
    assert_ne!(k.nonce(), OneTimeKey::generate().nonce());
}

async fn keeper_gate() -> TestGate {
    start_with(GateOptions {
        keeper: true,
        ..GateOptions::default()
    })
    .await
}

#[tokio::test]
async fn the_keeper_recovers_a_new_device() {
    let t = keeper_gate().await;
    let k = start_keeper().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let one = OneTimeKey::generate();
    a.set_keeper(&k.url, &k.token("google-alice", &one.nonce()), &one)
        .await
        .unwrap();
    assert!(keeper_is_set(&t, &a).await);

    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    // Someone else's Google sign-in gets a secret from the Keeper, but not one that opens.
    let two = OneTimeKey::generate();
    let other = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &k.url,
        &k.token("google-mallory", &two.nonce()),
        &two,
        "tablet",
    )
    .await;
    assert_eq!(code_of(other), "keeper_failed");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");

    let three = OneTimeKey::generate();
    let back = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &k.url,
        &k.token("google-alice", &three.nonce()),
        &three,
        "tablet",
    )
    .await
    .unwrap();
    assert!(same_keys(&a, &back));
    assert_eq!(devices(&t, &a).await, 2);

    back.remove_keeper().await.unwrap();
    assert!(!keeper_is_set(&t, &a).await);
}

#[tokio::test]
async fn a_token_for_another_one_time_key_is_keeper_refused() {
    let t = keeper_gate().await;
    let k = start_keeper().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (one, other) = (OneTimeKey::generate(), OneTimeKey::generate());
    let token = k.token("google-alice", &other.nonce());
    let refused = a.set_keeper(&k.url, &token, &one).await;
    let e = refused.err().unwrap();
    assert_eq!(e.code(), Some("keeper_refused"));
    assert!(!e.to_string().contains(&token), "no token in error text");
    assert!(!keeper_is_set(&t, &a).await, "nothing stored");

    a.set_keeper(&k.url, &k.token("google-alice", &one.nonce()), &one)
        .await
        .unwrap();
    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    let fresh = OneTimeKey::generate();
    let r = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &k.url,
        &k.token("google-alice", &other.nonce()),
        &fresh,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "keeper_refused");
    // A Keeper that cannot be reached is keeper_failed.
    let r = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        "http://127.0.0.1:9",
        &k.token("google-alice", &fresh.nonce()),
        &fresh,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "keeper_failed");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");
    // The Keeper is asked before the gate opens anything: refusals spend none of the day's five
    // recoveries, so the right token still opens after five more of them.
    for _ in 0..5 {
        let r = Account::recover_with_keeper(
            &t.p,
            &session,
            &user,
            "alice@x.com",
            &k.url,
            &k.token("google-alice", &other.nonce()),
            &fresh,
            "tablet",
        )
        .await;
        assert_eq!(code_of(r), "keeper_refused");
    }
    let back = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        &k.url,
        &k.token("google-alice", &fresh.nonce()),
        &fresh,
        "tablet",
    )
    .await
    .unwrap();
    assert!(same_keys(&a, &back));
}

#[tokio::test]
async fn keeper_off_and_keeper_not_set() {
    // Off on this platform (the default): every Keeper call is keeper_off, and no id token is
    // sent anywhere (the Keeper address here answers nothing).
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let one = OneTimeKey::generate();
    let nowhere = "http://127.0.0.1:9";
    assert_eq!(
        code_of(a.set_keeper(nowhere, "a.b.c", &one).await),
        "keeper_off"
    );
    assert_eq!(code_of(a.remove_keeper().await), "keeper_off");
    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    let r = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        nowhere,
        "a.b.c",
        &one,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "keeper_off");

    // On, but this account has no Keeper wrap.
    let t = keeper_gate().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    assert_eq!(code_of(a.remove_keeper().await), "keeper_not_set");
    let (user, session) = new_device_of(&t.p, "alice@x.com").await;
    let r = Account::recover_with_keeper(
        &t.p,
        &session,
        &user,
        "alice@x.com",
        nowhere,
        "a.b.c",
        &one,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "keeper_not_set");
}

/// A lying server answers Alice's new device with Mallory's passkey wrap, made with the very
/// same credential id and PRF bytes (one authenticator, two accounts), and fakes the enrolment
/// that would follow. Only the user id bound into the wrap stands in the way: it fails closed.
#[tokio::test]
async fn a_passkey_wrap_of_another_account_does_not_open() {
    let t = start().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (m, _) = Account::sign_up(&t.p, "mallory@x.com", "Mallory", PW, "attacker")
        .await
        .unwrap();
    let out = prf();
    a.add_passkey("cred-shared", "phone", &out).await.unwrap();
    m.add_passkey("cred-shared", "phone", &out).await.unwrap();
    let relay = format!("Bearer {}", m.session);
    let p = t.malicious(move |method, url, _| {
        if let Some(act) = fake_enrolment(method, url) {
            return act;
        }
        match url.ends_with("/gate/v1/passkeys/open") {
            true => Act::As(relay.clone()),
            false => Act::Pass,
        }
    });
    let (user, session) = new_device_of(&p, "alice@x.com").await;
    let r = Account::recover_with_passkey(
        &p,
        &session,
        &user,
        "alice@x.com",
        "cred-shared",
        &out,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "passkey_failed");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");
    assert_eq!(
        a.list_passkeys().await.unwrap().len(),
        1,
        "factors untouched"
    );
}

/// The same with the Keeper: Mallory's Keeper wrap for the same Google sign-in (so the same
/// Keeper secret) does not open for Alice.
#[tokio::test]
async fn a_keeper_wrap_of_another_account_does_not_open() {
    let t = keeper_gate().await;
    let k = start_keeper().await;
    let (a, _) = Account::sign_up(&t.p, "alice@x.com", "Alice", PW, "laptop")
        .await
        .unwrap();
    let (m, _) = Account::sign_up(&t.p, "mallory@x.com", "Mallory", PW, "attacker")
        .await
        .unwrap();
    for acc in [&a, &m] {
        let one = OneTimeKey::generate();
        acc.set_keeper(&k.url, &k.token("google-same", &one.nonce()), &one)
            .await
            .unwrap();
    }
    let relay = format!("Bearer {}", m.session);
    let p = t.malicious(move |method, url, _| {
        if let Some(act) = fake_enrolment(method, url) {
            return act;
        }
        match url.ends_with("/gate/v1/keeper/open") {
            true => Act::As(relay.clone()),
            false => Act::Pass,
        }
    });
    let (user, session) = new_device_of(&p, "alice@x.com").await;
    let one = OneTimeKey::generate();
    let r = Account::recover_with_keeper(
        &p,
        &session,
        &user,
        "alice@x.com",
        &k.url,
        &k.token("google-same", &one.nonce()),
        &one,
        "tablet",
    )
    .await;
    assert_eq!(code_of(r), "keeper_failed");
    assert_eq!(devices(&t, &a).await, 1, "nothing enrolled");
    assert!(keeper_is_set(&t, &a).await, "factors untouched");
}
