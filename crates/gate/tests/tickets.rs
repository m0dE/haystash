//! Sign-in by the app through one-time tickets (`docs/db/SPEC.md` §7 item 17): minting,
//! redeeming, enrolling the first device, and what changes for passwords. Against a real gate on
//! a random port, with real keys and proofs.

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UnlockProof, UserKeys, KIND_DIRECTORY, KIND_UNLOCK};
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::test_util::TestDb;
use haystash_gate::{AccountState, Gate, GateConfig, GateOptions, ImportUser, MintError, Ticket};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

const ADMIN: &str = "admin-token";
const PW: &str = "a long enough password";
const NOT_VALID: &str = "this ticket is not valid";

struct TestGate {
    gate: Arc<Gate>,
    base: String,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    db: TestDb,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start() -> TestGate {
    start_with(GateOptions::default()).await
}

async fn start_with(opts: GateOptions) -> TestGate {
    let db = TestDb::create();
    let gate = Gate::open_with(
        GateConfig {
            pool: db.pool(),
            schema: "hs_gate".into(),
            master_key: crypto::random::<32>(),
            admin_token: ADMIN.into(),
            services: vec![],
            witnesses: vec![],
            rate_per_sec: 0.0,
            trust_forwarded: false,
            max_deletes_ceiling: 20,
            manifest_anchor: db.anchor.clone(),
        },
        opts,
    )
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
        http: haystash_gate::tls::http_client(),
        server,
        db,
    }
}

/// A device that enrolled: its key and id, and the account's keys.
struct Enrolled {
    keys: UserKeys,
    device: SigningKey,
    device_id: String,
    answer: Value,
}

fn argon2_hash(pw: &str) -> String {
    Argon2::default()
        .hash_password(
            pw.as_bytes(),
            &SaltString::encode_b64(&crypto::random::<16>()).unwrap(),
        )
        .unwrap()
        .to_string()
}

fn external(id: &str, email: Option<&str>) -> ImportUser {
    ImportUser {
        id: id.into(),
        email: email.map(Into::into),
        name: Some("Outside Person".into()),
        password_hash: None,
        external: true,
    }
}

fn with_hash(id: &str, email: &str, hash: String) -> ImportUser {
    ImportUser {
        id: id.into(),
        email: Some(email.into()),
        name: Some("Imported Person".into()),
        password_hash: Some(hash),
        external: false,
    }
}

/// The `/enroll` body for `user`, with fresh keys whose directory entry names `named`.
fn enroll_body(pass: &str, named: &str) -> (Value, UserKeys, SigningKey) {
    let keys = UserKeys::generate();
    let entry = Claim::sign(
        &keys.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: format!("id:{named}"),
            sign_pub: keys.sign_public_b64(),
            box_pub: keys.box_public_b64(),
        },
    );
    let device = SigningKey::generate();
    let body = json!({ "enroll": pass, "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                       "entry": entry, "device": { "name": "phone", "key": b64(device.public()) } });
    (body, keys, device)
}

impl TestGate {
    async fn call(
        &self,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut req = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(s) = auth {
            req = req.header("authorization", format!("Bearer {s}"));
        }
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

    async fn mint(&self, id: &str) -> String {
        self.mint_with(id, None, None).await
    }

    async fn mint_with(&self, id: &str, email: Option<&str>, name: Option<&str>) -> String {
        let t: Ticket = self.gate.mint_ticket(id, email, name).await.unwrap();
        assert_eq!(t.expires_in, 60);
        t.ticket
    }

    async fn redeem(&self, ticket: &str) -> (u16, Value) {
        self.call("POST", "/ticket", None, Some(json!({ "ticket": ticket })))
            .await
    }

    /// A fresh ticket for `id`, redeemed: the enrolment pass.
    async fn pass(&self, id: &str) -> String {
        let (st, r) = self.redeem(&self.mint(id).await).await;
        assert_eq!(st, 200, "{r}");
        assert_eq!(
            r,
            json!({ "user_id": id, "enrolled": false, "enroll": r["enroll"] })
        );
        r["enroll"].as_str().unwrap().into()
    }

    /// `/enroll` for `id` with a fresh pass, not completed.
    async fn enroll(&self, id: &str) -> Enrolled {
        let pass = self.pass(id).await;
        let (body, keys, device) = enroll_body(&pass, id);
        let (st, answer) = self.call("POST", "/enroll", None, Some(body)).await;
        assert_eq!(st, 200, "{answer}");
        Enrolled {
            keys,
            device,
            device_id: answer["device_id"].as_str().unwrap().into(),
            answer,
        }
    }

    async fn complete(&self, e: &Enrolled) -> (u16, Value) {
        self.call(
            "POST",
            "/signup/complete",
            e.answer["session"].as_str(),
            Some(json!({ "device_id": e.device_id, "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
        )
        .await
    }

    /// An account set up through tickets: enrolled and completed.
    async fn ticket_account(&self, id: &str) -> Enrolled {
        let e = self.enroll(id).await;
        let (st, r) = self.complete(&e).await;
        assert_eq!(st, 200, "{r}");
        e
    }

    async fn unlock(&self, user: &str, e: &Enrolled, session: &str) -> (u16, Value) {
        let proof = Claim::sign(
            &e.device,
            KIND_UNLOCK,
            &UnlockProof {
                user: user.into(),
                device: e.device_id.clone(),
                ts: now_ms(),
            },
        );
        self.call(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": e.device_id, "proof": proof })),
        )
        .await
    }

    async fn signup(&self, email: &str) -> (u16, Value) {
        let (st, r, _, _) = self.signup_with_keys(email).await;
        (st, r)
    }

    /// An ordinary password account, complete: its id and its first device.
    async fn password_account(&self, email: &str) -> (String, Enrolled) {
        let (st, answer, keys, device) = self.signup_with_keys(email).await;
        assert_eq!(st, 200, "{answer}");
        let e = Enrolled {
            keys,
            device,
            device_id: answer["device_id"].as_str().unwrap().into(),
            answer,
        };
        let (st, r) = self.complete(&e).await;
        assert_eq!(st, 200, "{r}");
        (e.answer["user_id"].as_str().unwrap().into(), e)
    }

    async fn signup_with_keys(&self, email: &str) -> (u16, Value, UserKeys, SigningKey) {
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
        let device = SigningKey::generate();
        let (st, r) = self
            .call(
                "POST",
                "/signup",
                None,
                Some(
                    json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                         "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                         "device": { "name": "laptop", "key": b64(device.public()) } }),
                ),
            )
            .await;
        (st, r, keys, device)
    }

    /// Send `body` as it is to `path`.
    async fn raw(&self, path: &str, body: &'static str) -> (u16, Value) {
        let r = self
            .http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    async fn login(&self, email: &str, password: &str) -> (u16, Value) {
        self.call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    /// A plain connection to the gate's database (`search_path` is `hs_gate`).
    async fn sql(&self) -> tokio_postgres::Client {
        self.db.client().await
    }

    /// Run `sql`, which changes rows.
    async fn exec(&self, sql: &str) {
        self.sql().await.batch_execute(sql).await.unwrap();
    }

    async fn count(&self, sql: &str, id: &str) -> i64 {
        self.sql()
            .await
            .query_one(sql, &[&id])
            .await
            .unwrap()
            .get(0)
    }

    async fn sessions(&self, id: &str) -> i64 {
        self.count("SELECT COUNT(*) FROM sessions WHERE user_id=$1", id)
            .await
    }

    async fn events(&self, id: &str) -> Vec<String> {
        self.sql()
            .await
            .query("SELECT kind FROM events WHERE user_id=$1 ORDER BY seq", &[&id])
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect()
    }

    /// (email, name) of `id`'s imports row.
    async fn import_row(&self, id: &str) -> (String, Option<String>) {
        let r = self
            .sql()
            .await
            .query_one("SELECT email, name FROM imports WHERE id=$1", &[&id])
            .await
            .unwrap();
        (r.get(0), r.get(1))
    }

    /// (email, name, pw) of `id`'s users row.
    async fn user_row(&self, id: &str) -> (String, String, String) {
        let r = self
            .sql()
            .await
            .query_one("SELECT email, name, pw FROM users WHERE id=$1", &[&id])
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    }
}

#[tokio::test]
async fn ticket_for_unknown_id_creates_a_waiting_account() {
    let t = start().await;
    let ticket = t.mint_with("app-1", Some("  Ada@X.com "), Some(" Ada ")).await;
    assert_eq!(unb64(&ticket).unwrap().len(), 32, "256 random bits");
    t.mint("app_2").await;
    assert_eq!(t.gate.account_state("app-1").await, AccountState::Imported);
    assert_eq!(t.gate.account_state("app_2").await, AccountState::Imported);
    assert_eq!(t.gate.box_public("app-1").await, None);
    let (st, r) = t.call("GET", "/admin/imports", None, None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["count"], 2);
    let shown: Vec<(Value, Value, Value)> = r["imports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["id"].clone(), i["email"].clone(), i["name"].clone()))
        .collect();
    assert!(shown.contains(&(json!("app-1"), json!("ada@x.com"), json!("Ada"))));
    assert!(shown.contains(&(json!("app_2"), json!("id:app_2"), Value::Null)));
    // Only a keyed hash of the ticket is kept (not even its plain SHA-256).
    let stored: Vec<Vec<u8>> = t
        .sql()
        .await
        .query("SELECT hash FROM tickets", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(stored.iter().all(|h| h.len() == 32));
    assert!(!stored.contains(&crypto::sha256(ticket.as_bytes()).to_vec()));
    assert!(!stored
        .iter()
        .any(|h| h == ticket.as_bytes() || *h == unb64(&ticket).unwrap()));
    // The Debug form of a ticket does not show it.
    let minted = t.gate.mint_ticket("app-1", None, None).await.unwrap();
    assert!(!format!("{minted:?}").contains(&minted.ticket));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ticket_works_once_and_expires() {
    let t = start().await;
    let not_valid = (401, json!({ "error": NOT_VALID }));
    let ticket = t.mint("once").await;
    assert_eq!(t.redeem(&ticket).await.0, 200);
    assert_eq!(t.redeem(&ticket).await, not_valid, "used");
    assert_eq!(t.redeem("no-such-ticket").await, not_valid, "unknown");
    assert_eq!(t.redeem("").await, not_valid, "empty");
    let (st, _) = t
        .call("POST", "/ticket", None, Some(json!({ "nope": 1 })))
        .await;
    assert_eq!(st, 401, "malformed");

    // Expired: the row is aged past its 60 seconds.
    let ticket = t.mint("once").await;
    t.exec("UPDATE tickets SET expires = expires - 60001").await;
    assert_eq!(t.redeem(&ticket).await, not_valid, "expired");

    // Redeemed many times at once, one ticket succeeds once.
    let ticket = t.mint("once").await;
    let tries: Vec<_> = (0..8)
        .map(|_| {
            let (http, url) = (t.http.clone(), format!("{}/ticket", t.base));
            let body = json!({ "ticket": ticket });
            tokio::spawn(async move {
                let r = http.post(url).json(&body).send().await.unwrap();
                (r.status().as_u16(), r.json::<Value>().await.unwrap())
            })
        })
        .collect();
    let mut answers = vec![];
    for t in tries {
        answers.push(t.await.unwrap());
    }
    assert_eq!(answers.iter().filter(|(st, _)| *st == 200).count(), 1);
    assert_eq!(answers.iter().filter(|a| **a == not_valid).count(), 7);
}

#[tokio::test]
async fn at_most_five_unused_tickets_per_user() {
    let t = start().await;
    let mut tickets: Vec<String> = vec![];
    for _ in 0..7 {
        tickets.push(t.mint("many").await);
    }
    t.mint("other").await;
    assert_eq!(
        t.count(
            "SELECT COUNT(*) FROM tickets WHERE user_id=$1 AND kind='signin'",
            "many"
        ).await,
        5
    );
    for old in &tickets[..2] {
        assert_eq!(t.redeem(old).await.0, 401, "the oldest are dropped");
    }
    for kept in &tickets[2..] {
        assert_eq!(t.redeem(kept).await.0, 200);
    }
    assert_eq!(
        t.count("SELECT COUNT(*) FROM tickets WHERE user_id=$1", "other").await,
        1,
        "another user's ticket is not dropped"
    );
}

#[tokio::test]
async fn first_ticket_enrols_and_second_signs_in() {
    let t = start().await;
    t.mint_with("player-7", Some("p7@x.com"), Some("Player Seven")).await;
    let e = t.enroll("player-7").await;
    let mut keys: Vec<&str> = e
        .answer
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "device_gate_secret",
            "device_id",
            "recovery_gate_secret",
            "session",
            "user_id"
        ],
        "the answer of /signup"
    );
    assert_eq!(e.answer["user_id"], "player-7");
    assert_eq!(t.gate.account_state("player-7").await, AccountState::Imported);
    let (st, r) = t.complete(&e).await;
    assert_eq!((st, &r), (200, &json!({ "ok": true })));
    assert_eq!(t.gate.account_state("player-7").await, AccountState::Active);
    assert_eq!(
        t.count("SELECT COUNT(*) FROM imports WHERE id=$1", "player-7").await,
        0
    );
    assert_eq!(
        t.user_row("player-7").await,
        ("p7@x.com".into(), "Player Seven".into(), String::new())
    );
    assert_eq!(
        t.gate.box_public("player-7").await,
        Some(e.keys.boxk.public().to_vec())
    );
    assert_eq!(t.events("player-7").await, ["account_created"]);

    // The next ticket signs in: a session that belongs to no device until it unlocks one.
    let (st, r) = t.redeem(&t.mint("player-7").await).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        r,
        json!({ "user_id": "player-7", "enrolled": true, "session": r["session"] })
    );
    let session = r["session"].as_str().unwrap();
    let (st, r) = t.unlock("player-7", &e, session).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["wrap"], b64(b"device wrap"));
}

#[tokio::test]
async fn enrol_pass_works_once_and_only_for_its_user() {
    let t = start().await;
    t.mint("alice").await;
    t.mint("bob").await;
    let pass = t.pass("alice").await;
    // Keys that name another account are refused, and the pass is not spent by the refusal.
    let (body, _, _) = enroll_body(&pass, "bob");
    let (st, r) = t.call("POST", "/enroll", None, Some(body)).await;
    assert_eq!(st, 400, "{r}");
    assert_eq!(t.sessions("bob").await, 0);
    // An enrolment pass is not a sign-in ticket, and a sign-in ticket is not a pass.
    assert_eq!(t.redeem(&pass).await.0, 401);
    let signin = t.mint("alice").await;
    let (body, _, _) = enroll_body(&signin, "alice");
    assert_eq!(t.call("POST", "/enroll", None, Some(body)).await.0, 401);
    // Once.
    let (body, _, _) = enroll_body(&pass, "alice");
    let (st, r) = t.call("POST", "/enroll", None, Some(body)).await;
    assert_eq!((st, r["user_id"].as_str()), (200, Some("alice")), "{r}");
    let (body, _, _) = enroll_body(&pass, "alice");
    let (st, r) = t.call("POST", "/enroll", None, Some(body)).await;
    assert_eq!(st, 401, "{r}");
    // An expired pass.
    let pass = t.pass("bob").await;
    t.exec("UPDATE tickets SET expires = expires - 300001 WHERE kind='enroll'")
        .await;
    let (body, _, _) = enroll_body(&pass, "bob");
    assert_eq!(t.call("POST", "/enroll", None, Some(body)).await.0, 401);
}

#[tokio::test]
async fn unfinished_enrolment_restarts_with_a_fresh_ticket() {
    let t = start().await;
    t.mint_with("late", Some("late@x.com"), Some("Late")).await;
    let first = t.enroll("late").await;
    assert_eq!(t.gate.account_state("late").await, AccountState::Imported);
    // A fresh ticket starts it again; the first attempt's session and device go.
    let second = t.enroll("late").await;
    assert_eq!(t.sessions("late").await, 1);
    assert_eq!(
        t.count("SELECT COUNT(*) FROM devices WHERE user_id=$1", "late").await,
        1
    );
    assert_eq!(t.complete(&first).await.0, 401, "the first session is gone");
    // Left unfinished for a day, it is swept, but the account still waits for its keys.
    t.exec("UPDATE users SET created = created - 25 * 3600000 WHERE id='late'")
        .await;
    t.gate.remove_unfinished_signups().await.unwrap();
    assert_eq!(t.complete(&second).await.0, 401, "swept");
    assert_eq!(t.gate.account_state("late").await, AccountState::Imported);
    assert_eq!(t.import_row("late").await.0, "late@x.com");
    let third = t.enroll("late").await;
    assert_eq!(t.complete(&third).await.0, 200);
    assert_eq!(t.gate.account_state("late").await, AccountState::Active);
    assert_eq!(t.user_row("late").await.1, "Late");
}

#[tokio::test]
async fn no_session_exists_before_enrolment() {
    let t = start().await;
    let (st, _) = t.redeem(&t.mint("fresh").await).await;
    assert_eq!(st, 200);
    t.redeem(&t.mint("fresh").await).await;
    assert_eq!(t.sessions("fresh").await, 0);
    let e = t.enroll("fresh").await;
    assert_eq!(t.sessions("fresh").await, 1);
    // The enrolment's session belongs to its device, like a sign-up's.
    let tied: Option<String> = t
        .sql()
        .await
        .query_one("SELECT device_id FROM sessions WHERE user_id='fresh'", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(tied.as_deref(), Some(e.device_id.as_str()));
}

#[tokio::test]
async fn password_login_answers_a_ticket_account_as_unknown() {
    let t = start().await;
    t.mint_with("tom", Some("tom@x.com"), None).await;
    t.ticket_account("tom").await;
    t.mint_with("waiting", Some("wait@x.com"), None).await;
    let unknown = t.login("nobody@x.com", PW).await;
    assert_eq!(unknown.0, 401);
    for email in ["tom@x.com", "wait@x.com"] {
        assert_eq!(t.login(email, PW).await, unknown, "{email}");
        assert_eq!(t.login(email, "").await, unknown, "'' is no password");
    }
    assert_eq!(t.events("tom").await, ["account_created"], "nothing recorded");
    assert!(t.events("waiting").await.is_empty());
    // Nor is a ticket account's email a claim at /signup: it is taken.
    for email in ["tom@x.com", "wait@x.com"] {
        let (st, r) = t.signup(email).await;
        assert_eq!((st, &r["code"]), (409, &json!("email_taken")), "{r}");
    }
    assert_eq!(t.gate.account_state("waiting").await, AccountState::Imported);
    assert_eq!(t.gate.account_state("tom").await, AccountState::Active);
}

#[tokio::test]
async fn mint_refuses_suspended_deleted_and_bad_ids() {
    let t = start().await;
    for bad in ["", "has space", "é", "a/b", &"x".repeat(65)] {
        assert_eq!(
            t.gate.mint_ticket(bad, None, None).await.map(|_| ()),
            Err(MintError::InvalidId),
            "{bad:?}"
        );
    }
    assert!(t.gate.mint_ticket(&"x".repeat(64), None, None).await.is_ok());

    t.ticket_account("sus").await;
    let before = t.mint("sus").await;
    let (st, r) = t.call("POST", "/admin/users/sus/suspend", None, None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        t.gate.mint_ticket("sus", None, None).await.map(|_| ()),
        Err(MintError::Suspended)
    );
    assert_eq!(
        t.redeem(&before).await,
        (
            403,
            json!({ "error": "this account is suspended; contact the platform" })
        )
    );

    t.ticket_account("gone").await;
    let before = t.mint("gone").await;
    let (st, r) = t.call("DELETE", "/admin/users/gone", None, None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        t.gate.mint_ticket("gone", None, None).await.map(|_| ()),
        Err(MintError::Deleted)
    );
    assert_eq!(
        t.redeem(&before).await,
        (401, json!({ "error": NOT_VALID }))
    );

    // A deleted import, waiting or with a ticket already out.
    let before = t.mint("waiting").await;
    let (st, r) = t.call("DELETE", "/admin/imports/waiting", None, None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        t.gate.mint_ticket("waiting", None, None).await.map(|_| ()),
        Err(MintError::Deleted)
    );
    assert_eq!(t.redeem(&before).await.0, 401);
    assert_eq!(t.gate.account_state("waiting").await, AccountState::Deleted);
}

#[tokio::test]
async fn mint_email_rules() {
    let t = start().await;
    // A password-less account takes the email from another password-less one.
    t.mint_with("a", Some("shared@x.com"), Some("A")).await;
    t.mint_with("b", Some("SHARED@x.com"), Some("B")).await;
    assert_eq!(t.import_row("a").await, ("id:a".into(), Some("A".into())));
    assert_eq!(t.import_row("b").await, ("shared@x.com".into(), Some("B".into())));
    // Invalid emails and names are ignored; the mint does not fail.
    t.mint_with("b", Some("not an email"), Some(&"n".repeat(81))).await;
    t.mint_with("b", Some("@x.com"), Some("   ")).await;
    assert_eq!(t.import_row("b").await, ("shared@x.com".into(), Some("B".into())));

    // Never from an account with a password: an imported one, or one that signed up.
    let report = t
        .gate
        .import_users(vec![with_hash("p", "pw@x.com", argon2_hash(PW))]).await;
    assert_eq!(report.imported, 1, "{:?}", report.skipped);
    assert_eq!(t.signup("ord@x.com").await.0, 200);
    t.mint_with("c", Some("pw@x.com"), Some("C")).await;
    assert_eq!(t.import_row("c").await, ("id:c".into(), Some("C".into())));
    t.mint_with("c", Some("ord@x.com"), None).await;
    assert_eq!(t.import_row("c").await, ("id:c".into(), Some("C".into())));
    assert_eq!(t.import_row("p").await.0, "pw@x.com");

    // An account that has a password is never changed by a mint.
    t.mint_with("p", Some("new@x.com"), Some("New Name")).await;
    assert_eq!(
        t.import_row("p").await,
        ("pw@x.com".into(), Some("Imported Person".into()))
    );

    // An account set up through tickets follows its mints, and a waiting one can take its email.
    t.mint_with("d", Some("d@x.com"), Some("D")).await;
    t.ticket_account("d").await;
    t.mint_with("d", Some("d2@x.com"), Some("Dee")).await;
    assert_eq!(
        t.user_row("d").await,
        ("d2@x.com".into(), "Dee".into(), String::new())
    );
    t.mint_with("e", Some("d2@x.com"), None).await;
    assert_eq!(t.user_row("d").await.0, "id:d");
    assert_eq!(t.import_row("e").await.0, "d2@x.com");
}

#[tokio::test]
async fn imported_user_with_a_hash_can_enrol_by_ticket_and_loses_the_password() {
    let t = start().await;
    let report = t
        .gate
        .import_users(vec![with_hash("imp", "imp@x.com", argon2_hash(PW))]).await;
    assert_eq!(report.imported, 1, "{:?}", report.skipped);
    assert_eq!(
        t.login("imp@x.com", PW).await,
        (200, json!({ "claim_required": true }))
    );
    t.ticket_account("imp").await;
    assert_eq!(t.gate.account_state("imp").await, AccountState::Active);
    assert_eq!(
        t.user_row("imp").await,
        ("imp@x.com".into(), "Imported Person".into(), String::new()),
        "the email and name on record, and no password"
    );
    let unknown = t.login("nobody@x.com", PW).await;
    assert_eq!(t.login("imp@x.com", PW).await, unknown);
}

#[tokio::test]
async fn password_signin_off_refuses_signup_and_login() {
    let t = start_with(GateOptions {
        password_signin: false,
        ..GateOptions::default()
    })
    .await;
    let off = json!({ "error": "sign-in with a password is turned off on this platform", "code": "password_signin_off" });
    assert_eq!(t.signup("ada@x.com").await, (403, off.clone()));
    assert_eq!(t.login("ada@x.com", PW).await, (403, off.clone()));
    // Whatever the body.
    for path in ["/signup", "/login"] {
        for body in ["not json", "{}", ""] {
            assert_eq!(
                t.raw(path, body).await,
                (403, off.clone()),
                "{path} {body:?}"
            );
        }
    }
    assert_eq!(
        t.count("SELECT COUNT(*) FROM attempts WHERE $1=$1", "").await,
        0,
        "nothing counted"
    );
    let e = t.ticket_account("ada").await;
    let (st, r) = t.redeem(&t.mint("ada").await).await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = t.unlock("ada", &e, r["session"].as_str().unwrap()).await;
    assert_eq!(st, 200, "{r}");
}

#[tokio::test]
async fn external_import_rows_need_no_hash() {
    let t = start().await;
    let report = t.gate.import_users(vec![
        external("ext1", None),
        external("ext2", Some(" Ext2@X.com ")),
    ]).await;
    assert_eq!(report.imported, 2, "{:?}", report.skipped);
    assert_eq!(
        t.import_row("ext1").await,
        ("id:ext1".into(), Some("Outside Person".into()))
    );
    assert_eq!(t.import_row("ext2").await.0, "ext2@x.com");
    assert_eq!(t.gate.account_state("ext1").await, AccountState::Imported);
    // At /login it is unknown; a ticket sets it up.
    let unknown = t.login("nobody@x.com", PW).await;
    assert_eq!(t.login("ext2@x.com", PW).await, unknown);
    t.ticket_account("ext2").await;
    assert_eq!(
        t.user_row("ext2").await,
        ("ext2@x.com".into(), "Outside Person".into(), String::new())
    );
}

#[tokio::test]
async fn a_row_without_a_hash_is_skipped_unless_external() {
    let t = start().await;
    let report = t.gate.import_users(vec![
        ImportUser {
            external: false,
            ..external("inside", Some("inside@x.com"))
        },
        with_hash("hashed", "hashed@x.com", argon2_hash(PW)),
        // A row with a hash still needs its email (it is the sign-in name).
        ImportUser {
            email: None,
            ..with_hash("noemail", "x@x.com", argon2_hash(PW))
        },
    ]).await;
    assert_eq!(report.imported, 1, "{:?}", report.skipped);
    assert_eq!(report.skipped.len(), 2, "{:?}", report.skipped);
    assert_eq!(t.gate.account_state("inside").await, AccountState::Unknown);
    assert_eq!(t.gate.account_state("noemail").await, AccountState::Unknown);
    assert_eq!(t.gate.account_state("hashed").await, AccountState::Imported);
}

#[tokio::test]
async fn redemptions_are_limited_per_address() {
    let t = start().await;
    let mut answers = vec![];
    for _ in 0..31 {
        answers.push(t.redeem("nonsense").await.0);
    }
    assert_eq!(answers[..30], [401; 30]);
    assert_eq!(answers[30], 429);
    let (body, _, _) = enroll_body("nonsense", "x");
    assert_eq!(t.call("POST", "/enroll", None, Some(body)).await.0, 429);
}

#[tokio::test]
async fn a_display_email_is_not_a_directory_key() {
    let t = start().await;
    t.mint_with("alice", Some("alice@corp.com"), None).await;
    let alice = t.ticket_account("alice").await;
    let (bob, _) = t.password_account("bob@x.com").await;
    let session = alice.answer["session"].as_str().unwrap();
    let t = &t;
    let look = |q: String| async move {
        t.call("GET", &format!("/directory?{q}"), Some(session), None)
            .await
    };
    let unknown = look("email=nobody@x.com".into()).await;
    assert_eq!(unknown.0, 404);
    assert_eq!(look("email=alice@corp.com".into()).await, unknown);
    assert_eq!(look("email=id:alice".into()).await, unknown);
    let (st, r) = look("id=alice".into()).await;
    assert_eq!((st, r["id"].as_str()), (200, Some("alice")), "{r}");
    let (st, r) = look("email=bob@x.com".into()).await;
    assert_eq!((st, r["id"].as_str()), (200, Some(bob.as_str())), "{r}");
}

#[tokio::test]
async fn a_session_without_a_device_cannot_revoke_devices_or_grants_or_send_mail() {
    let t = start().await;
    let required =
        json!({ "error": "finish signing in on this device first", "code": "device_required" });
    let alice = t.ticket_account("alice").await;
    let (bob, bob_device) = t.password_account("bob@x.com").await;
    let by_ticket = {
        let (st, r) = t.redeem(&t.mint("alice").await).await;
        assert_eq!(st, 200, "{r}");
        r["session"].as_str().unwrap().to_string()
    };
    let by_password = {
        let (st, r) = t.login("bob@x.com", PW).await;
        assert_eq!(st, 200, "{r}");
        r["session"].as_str().unwrap().to_string()
    };
    for (user, other, device, session) in [
        ("alice", bob.as_str(), &alice, &by_ticket),
        (bob.as_str(), "alice", &bob_device, &by_password),
    ] {
        let grant = format!("g_{user}");
        t.sql()
            .await
            .execute(
                "INSERT INTO grants(id, user_id, grantee, label, stream, sealed, expires, created)
                 VALUES($1, $2, 'support', 'help', 's', 'x', $3, 0)",
                &[&grant, &user, &((now_ms() + 3_600_000) as i64)],
            )
            .await
            .unwrap();
        let mail = json!({ "to": other, "kind": "key", "blob": b64(b"sealed") });
        let revoke = format!("/devices/{}", device.device_id);
        let grants = format!("/grants/{grant}");
        let calls = |session: String| {
            let (mail, revoke, grants) = (mail.clone(), revoke.clone(), grants.clone());
            let t = &t;
            async move {
                [
                    t.call("POST", "/mailbox", Some(&session), Some(mail)).await,
                    t.call("DELETE", &grants, Some(&session), None).await,
                    t.call("DELETE", &revoke, Some(&session), None).await,
                ]
            }
        };
        for answer in calls(session.clone()).await {
            assert_eq!(answer, (403, required.clone()), "{user}");
        }
        // Nothing happened.
        assert_eq!(
            t.count("SELECT COUNT(*) FROM mailbox WHERE from_user=$1", user).await,
            0
        );
        assert_eq!(
            t.count(
                "SELECT COUNT(*) FROM grants WHERE user_id=$1 AND revoked IS NULL",
                user
            ).await,
            1
        );
        // Once the session has unlocked its device, the same calls work.
        let (st, r) = t.unlock(user, device, session).await;
        assert_eq!(st, 200, "{r}");
        for (st, r) in calls(session.clone()).await {
            assert_eq!(st, 200, "{user}: {r}");
        }
    }
}

#[tokio::test]
async fn enrolment_never_discards_a_password_signup_in_progress() {
    let t = start().await;
    let (st, started) = t.signup("carol@x.com").await;
    assert_eq!(st, 200, "{started}");
    let carol = started["user_id"].as_str().unwrap();
    let pass = t.pass(carol).await;
    let (body, _, _) = enroll_body(&pass, carol);
    let (st, r) = t.call("POST", "/enroll", None, Some(body)).await;
    assert_eq!(st, 409, "{r}");
    assert_eq!(t.user_row(carol).await.0, "carol@x.com");
    assert_eq!(t.gate.account_state(carol).await, AccountState::Pending);
    // Her own sign-up still finishes.
    let (st, r) = t
        .call(
            "POST",
            "/signup/complete",
            started["session"].as_str(),
            Some(json!({ "device_id": started["device_id"], "device_wrap": b64(b"w"), "recovery_wrap": b64(b"r") })),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(t.gate.account_state(carol).await, AccountState::Active);
}

#[tokio::test]
async fn deleting_an_account_without_a_password_frees_its_email() {
    let t = start().await;
    t.mint_with("dee", Some("dee@x.com"), None).await;
    t.ticket_account("dee").await;
    t.mint_with("wai", Some("wai@x.com"), None).await;
    let (bob, _) = t.password_account("bob@x.com").await;
    for path in ["/admin/users/dee", "/admin/imports/wai"] {
        let (st, r) = t.call("DELETE", path, None, None).await;
        assert_eq!(st, 200, "{path}: {r}");
    }
    let (st, r) = t
        .call("DELETE", &format!("/admin/users/{bob}"), None, None)
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(t.user_row("dee").await.0, "id:dee");
    assert_eq!(t.import_row("wai").await.0, "id:wai");
    assert_eq!(
        t.user_row(&bob).await.0,
        "bob@x.com",
        "a password account's email stays"
    );
    t.mint_with("dee2", Some("dee@x.com"), None).await;
    t.mint_with("wai2", Some("wai@x.com"), None).await;
    assert_eq!(t.import_row("dee2").await.0, "dee@x.com");
    assert_eq!(t.import_row("wai2").await.0, "wai@x.com");
}

#[tokio::test]
async fn nobody_can_sign_up_with_the_reserved_form() {
    let t = start().await;
    t.ticket_account("alice").await;
    for email in ["id:alice", "id:nobody"] {
        let (st, r) = t.signup(email).await;
        assert_eq!(st, 400, "{email}: {r}");
    }
}

#[tokio::test]
async fn an_account_with_a_password_can_sign_in_with_a_ticket() {
    let t = start().await;
    let (bob, device) = t.password_account("bob@x.com").await;
    let ticket = t.mint_with(&bob, Some("other@x.com"), Some("Other")).await;
    let (st, r) = t.redeem(&ticket).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(
        r,
        json!({ "user_id": bob, "enrolled": true, "session": r["session"] })
    );
    let (st, u) = t
        .unlock(&bob, &device, r["session"].as_str().unwrap())
        .await;
    assert_eq!(st, 200, "{u}");
    assert_eq!(t.user_row(&bob).await.0, "bob@x.com", "the mint changed nothing");
    assert_eq!(
        t.login("bob@x.com", PW).await.0,
        200,
        "the password still works"
    );
}

#[tokio::test]
async fn the_tickets_table_holds_only_the_hash() {
    let t = start().await;
    let ticket = t.mint("hash-only").await;
    let rows = || async {
        t.sql()
            .await
            .query("SELECT hash, user_id, kind FROM tickets", &[])
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect::<Vec<(Vec<u8>, String, String)>>()
    };
    let keyed = |secret: &str, kind: &str, rows: Vec<(Vec<u8>, String, String)>| {
        assert_eq!(rows.len(), 1);
        let (hash, user, k) = &rows[0];
        assert_eq!((user.as_str(), k.as_str()), ("hash-only", kind));
        assert_eq!(hash.len(), 32);
        assert_ne!(hash, &crypto::sha256(secret.as_bytes()).to_vec(), "a keyed hash");
    };
    keyed(&ticket, "signin", rows().await);
    // The pass too.
    let (_, r) = t.redeem(&ticket).await;
    let pass = r["enroll"].as_str().unwrap();
    keyed(pass, "enroll", rows().await);
    // Nowhere in a dump of the whole database.
    let out = std::process::Command::new("pg_dump")
        .arg(&t.db.url)
        .output()
        .expect("pg_dump");
    assert!(out.status.success());
    for secret in [ticket.as_str(), pass] {
        let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
        let dump = String::from_utf8_lossy(&out.stdout);
        assert!(
            !dump.contains(secret) && !dump.contains(&hex),
            "the secret itself is not stored"
        );
    }
}
