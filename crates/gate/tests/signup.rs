//! A sign-up that loses a response can be finished (`docs/db/SPEC.md` §7 item 10): an identical
//! repeat of `/signup/complete` is accepted, and an unfinished ordinary sign-up can be started
//! over with its password or once it is more than 15 minutes old. Against a real gate on a
//! random port.

use haystash_core::claim::Claim;
use haystash_core::crypto::SigningKey;
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::b64;
use haystash_gate::test_util::TestDb;
use haystash_gate::{AccountState, Gate, GateConfig, FAILURE_FLOOR_MS};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

const ADMIN: &str = "admin-token";
const PW: &str = "a long enough password";
const OTHER: &str = "another long password";

struct TestGate {
    gate: Arc<Gate>,
    base: String,
    http: reqwest::Client,
    /// The gate's configuration, to open it again on the same database.
    cfg: GateConfig,
    server: tokio::task::JoinHandle<()>,
    db: TestDb,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn config(db: &TestDb, trust_forwarded: bool) -> GateConfig {
    GateConfig {
        admin_token: ADMIN.into(),
        trust_forwarded,
        ..db.config()
    }
}

async fn start() -> TestGate {
    start_with(false).await
}

async fn start_with(trust_forwarded: bool) -> TestGate {
    let db = TestDb::create();
    let cfg = config(&db, trust_forwarded);
    let gate = Gate::open(cfg.clone()).await.unwrap();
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
        cfg,
        server,
        db,
    }
}

fn signup_body(email: &str, password: &str, invite: Option<&str>) -> Value {
    let keys = UserKeys::generate();
    let entry = Claim::sign(
        &keys.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: email.trim().to_lowercase(),
            sign_pub: keys.sign_public_b64(),
            box_pub: keys.box_public_b64(),
        },
    );
    let device = SigningKey::generate();
    json!({ "email": email, "name": "Someone", "password": password, "entry": entry, "sign_pub": keys.sign_public_b64(),
            "box_pub": keys.box_public_b64(), "device": { "name": "laptop", "key": b64(device.public()) }, "invite": invite })
}

fn wraps(r: &Value, device_wrap: &[u8], recovery_wrap: &[u8]) -> Value {
    json!({ "device_id": r["device_id"], "device_wrap": b64(device_wrap), "recovery_wrap": b64(recovery_wrap) })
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

    async fn signup(&self, email: &str, password: &str) -> (u16, Value) {
        self.signup_invited(email, password, None).await
    }

    async fn signup_invited(
        &self,
        email: &str,
        password: &str,
        invite: Option<&str>,
    ) -> (u16, Value) {
        self.call(
            "POST",
            "/signup",
            None,
            Some(signup_body(email, password, invite)),
        )
        .await
    }

    /// `/signup/complete` for the sign-up answer `r`, with these wraps.
    async fn complete_with(&self, r: &Value, body: Value) -> (u16, Value) {
        self.call(
            "POST",
            "/signup/complete",
            r["session"].as_str(),
            Some(body),
        )
        .await
    }

    async fn complete(&self, r: &Value) -> (u16, Value) {
        self.complete_with(r, wraps(r, b"device wrap", b"recovery wrap"))
            .await
    }

    async fn set_policy(&self, f: impl FnOnce(&mut Value)) {
        let (_, mut p) = self.call("GET", "/admin/policy", None, None).await;
        f(&mut p);
        let (st, r) = self.call("PUT", "/admin/policy", None, Some(p)).await;
        assert_eq!(st, 200, "{r}");
    }

    /// A plain connection to the gate's database (`search_path` is `hs_gate`).
    async fn sql(&self) -> tokio_postgres::Client {
        self.db.client().await
    }

    /// Make user `id`'s row look `minutes` older than it is.
    async fn age(&self, id: &str, minutes: i64) {
        self.sql()
            .await
            .execute(
                "UPDATE users SET created = created - $2::bigint * 60000 WHERE id=$1",
                &[&id, &minutes],
            )
            .await
            .unwrap();
    }

    /// Rows anywhere in the gate's tables that still name user `id` (devices, sessions).
    async fn leftovers(&self, id: &str) -> i64 {
        self.sql()
            .await
            .query_one(
                "SELECT (SELECT COUNT(*) FROM devices WHERE user_id=$1) + (SELECT COUNT(*) FROM sessions WHERE user_id=$1)",
                &[&id],
            )
            .await
            .unwrap()
            .get(0)
    }

    /// The stored device and recovery wraps of user `id`.
    async fn stored_wraps(&self, id: &str) -> (Option<String>, Option<String>) {
        let r = self
            .sql()
            .await
            .query_one(
                "SELECT d.wrap, u.recovery_wrap FROM users u JOIN devices d ON d.user_id=u.id WHERE u.id=$1",
                &[&id],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1))
    }
}

fn id(r: &Value) -> String {
    r["user_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn signup_complete_accepts_an_identical_repeat() {
    let t = start().await;
    let (st, r) = t.signup("alice@x.com", PW).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(t.complete(&r).await, (200, json!({ "ok": true })));
    // The answer was lost: the device sends the same request again and gets the same answer.
    assert_eq!(t.complete(&r).await, (200, json!({ "ok": true })));
    assert_eq!(t.complete(&r).await, (200, json!({ "ok": true })));
    assert_eq!(t.gate.account_state(&id(&r)).await, AccountState::Active);
    let (st, me) = t.call("GET", "/me", r["session"].as_str(), None).await;
    assert_eq!(st, 200);
    let devices = me["devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["ready"], true);
}

#[tokio::test]
async fn signup_complete_refuses_a_different_repeat() {
    let t = start().await;
    let (_, r) = t.signup("alice@x.com", PW).await;
    assert_eq!(t.complete(&r).await.0, 200);
    let stored = t.stored_wraps(&id(&r)).await;

    for (device_wrap, recovery_wrap) in [
        (&b"another device wrap"[..], &b"recovery wrap"[..]),
        (b"device wrap", b"another recovery wrap"),
        (b"another device wrap", b"another recovery wrap"),
    ] {
        let (st, _) = t
            .complete_with(&r, wraps(&r, device_wrap, recovery_wrap))
            .await;
        assert_eq!(st, 400, "a different repeat is refused");
    }
    // The same wraps for a device id that is not this sign-up's.
    let mut other = wraps(&r, b"device wrap", b"recovery wrap");
    other["device_id"] = json!("d_someoneelse");
    assert_eq!(t.complete_with(&r, other).await.0, 400);
    // Another user's session cannot repeat this user's completion.
    let (_, bob) = t.signup("bob@x.com", PW).await;
    let mut as_bob = wraps(&r, b"device wrap", b"recovery wrap");
    as_bob["device_id"] = r["device_id"].clone();
    assert_eq!(t.complete_with(&bob, as_bob).await.0, 400);

    assert_eq!(t.stored_wraps(&id(&r)).await, stored, "nothing was replaced");
    assert_eq!(t.gate.account_state(&id(&r)).await, AccountState::Active);
    assert_eq!(t.gate.account_state(&id(&bob)).await, AccountState::Pending);
}

#[tokio::test]
async fn unfinished_signup_can_be_restarted_with_its_password() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(3))
        .await;
    let (st, first) = t.signup("alice@x.com", PW).await;
    assert_eq!(st, 200, "{first}");
    // The answer to /signup was lost; the device never completed it.
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Pending);

    // Without the password (and while the row is fresh) the email is taken, as before, and the
    // attempt counts.
    let (st, body) = t.signup("alice@x.com", OTHER).await;
    assert_eq!(
        (st, body),
        (
            409,
            json!({ "error": "an account with this email already exists", "code": "email_taken" })
        )
    );

    let (st, second) = t.signup("Alice@X.com", PW).await;
    assert_eq!(st, 200, "{second}");
    assert_ne!(second["user_id"], first["user_id"]);
    // The unfinished account is gone, with its device and session.
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Unknown);
    assert_eq!(t.leftovers(&id(&first)).await, 0);
    assert_eq!(
        t.call("GET", "/me", first["session"].as_str(), None)
            .await
            .0,
        401
    );
    assert_eq!(t.complete(&first).await.0, 401);
    assert_eq!(t.complete(&second).await.0, 200);
    assert_eq!(t.gate.account_state(&id(&second)).await, AccountState::Active);
    let (st, me) = t.call("GET", "/me", second["session"].as_str(), None).await;
    assert_eq!(st, 200);
    assert_eq!(me["devices"].as_array().unwrap().len(), 1);

    // Once finished it is never started over, password or not.
    assert_eq!(t.signup("alice@x.com", PW).await.0, 409);
    assert_eq!(t.gate.account_state(&id(&second)).await, AccountState::Active);

    // Wrong passwords at an unfinished sign-up still count toward the lockout, and a locked
    // email refuses the right password too.
    let (_, pending) = t.signup("carol@x.com", PW).await;
    for _ in 0..3 {
        assert_eq!(t.signup("carol@x.com", OTHER).await.0, 409);
    }
    assert_eq!(t.signup("carol@x.com", PW).await.0, 429);
    assert_eq!(t.gate.account_state(&id(&pending)).await, AccountState::Pending);
}

#[tokio::test]
async fn unfinished_signup_expires_after_15_minutes() {
    let t = start().await;
    let (_, first) = t.signup("alice@x.com", PW).await;
    t.age(&id(&first), 14).await;
    assert_eq!(
        t.signup("alice@x.com", OTHER).await.0,
        409,
        "14 minutes old: still held"
    );
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Pending);

    t.age(&id(&first), 2).await;
    let (st, second) = t.signup("alice@x.com", OTHER).await;
    assert_eq!(st, 200, "16 minutes old: anyone may sign up: {second}");
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Unknown);
    assert_eq!(t.leftovers(&id(&first)).await, 0);
    assert_eq!(t.complete(&second).await.0, 200);
    let (st, login) = t
        .call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": "alice@x.com", "password": OTHER })),
        )
        .await;
    assert_eq!(st, 200, "{login}");
    assert_eq!(login["user_id"], second["user_id"]);
}

#[tokio::test]
async fn finished_account_is_never_replaced_by_signup() {
    let t = start().await;
    let mut ids = vec![];
    for email in ["active@x.com", "suspended@x.com", "deleted@x.com"] {
        let (_, r) = t.signup(email, PW).await;
        assert_eq!(t.complete(&r).await.0, 200);
        // Old enough that an unfinished sign-up would have expired.
        t.age(&id(&r), 24 * 60).await;
        ids.push(id(&r));
    }
    assert_eq!(
        t.call(
            "POST",
            &format!("/admin/users/{}/suspend", ids[1]),
            None,
            None
        )
        .await
        .0,
        200
    );
    assert_eq!(
        t.call("DELETE", &format!("/admin/users/{}", ids[2]), None, None)
            .await
            .0,
        200
    );
    let states = [
        AccountState::Active,
        AccountState::Suspended,
        AccountState::Deleted,
    ];
    for (n, email) in ["active@x.com", "suspended@x.com", "deleted@x.com"]
        .into_iter()
        .enumerate()
    {
        for pw in [PW, OTHER] {
            let (st, body) = t.signup(email, pw).await;
            assert_eq!(
                (st, body),
                (
                    409,
                    json!({ "error": "an account with this email already exists", "code": "email_taken" })
                ),
                "{email}"
            );
        }
        assert_eq!(t.gate.account_state(&ids[n]).await, states[n], "{email}");
    }
}

#[tokio::test]
async fn invite_only_restart_reuses_its_invite() {
    let t = start().await;
    t.set_policy(|p| p["invite_only"] = json!(true)).await;
    let (st, inv) = t
        .call(
            "POST",
            "/admin/invites",
            None,
            Some(json!({ "email": "alice@x.com", "name": "Alice" })),
        )
        .await;
    assert_eq!(st, 200, "{inv}");
    let code = inv["code"].as_str().unwrap();
    let signup = |pw, invite| t.signup_invited("alice@x.com", pw, invite);
    let (st, first) = signup(PW, Some(code)).await;
    assert_eq!(st, 200, "{first}");
    // A restart still needs the invite; the one the unfinished sign-up used still counts for
    // it. Without the password the answer is today's for a taken email (the invite is used).
    assert_eq!(signup(PW, None).await.0, 403);
    assert_eq!(signup(OTHER, Some(code)).await.0, 403);
    let (st, second) = signup(PW, Some(code)).await;
    assert_eq!(st, 200, "{second}");
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Unknown);
    assert_eq!(t.complete(&second).await.0, 200);
    // The used invite does not open the email again once the account is finished.
    assert_eq!(signup(PW, Some(code)).await.0, 403);
    assert_eq!(t.gate.account_state(&id(&second)).await, AccountState::Active);
}

/// A wrong password at an unfinished sign-up is answered as at any taken email: held to the
/// failure floor.
#[tokio::test]
async fn refusals_at_an_unfinished_signup_are_held_to_the_floor() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(1000))
        .await;
    let (_, done) = t.signup("active@x.com", PW).await;
    assert_eq!(t.complete(&done).await.0, 200);
    t.signup("pending@x.com", PW).await;
    t.gate.set_failure_floor_ms(haystash_gate::FAILURE_FLOOR_MS);
    let floor = haystash_gate::FAILURE_FLOOR_MS as u128;
    for email in ["active@x.com", "pending@x.com"] {
        let at = std::time::Instant::now();
        assert_eq!(t.signup(email, OTHER).await.0, 409);
        assert!(at.elapsed().as_millis() >= floor, "{email}");
    }
    assert_eq!(t.signup("pending@x.com", PW).await.0, 200);
}

impl TestGate {
    async fn login(&self, email: &str, password: &str) -> (u16, Value) {
        self.call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    /// Entries in the key-transparency log.
    async fn kt_size(&self) -> i64 {
        self.sql()
            .await
            .query_one("SELECT COUNT(*) FROM kt", &[])
            .await
            .unwrap()
            .get(0)
    }

    /// `/signup` as sent through a trusted proxy that saw the client at `client`.
    async fn signup_from(&self, client: &str, body: Value) -> u16 {
        self.http
            .post(format!("{}/signup", self.base))
            .header("x-forwarded-for", client)
            .json(&body)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}

/// An unfinished sign-up is removed after 24 hours with its device and session, by the clean-up
/// and when the gate starts (SPEC §7 item 16). Finished accounts and younger sign-ups stay.
#[tokio::test]
async fn unfinished_signups_are_removed_after_24_hours() {
    let t = start().await;
    let (_, young) = t.signup("young@x.com", PW).await;
    let (_, old) = t.signup("old@x.com", PW).await;
    let (_, done) = t.signup("done@x.com", PW).await;
    assert_eq!(t.complete(&done).await.0, 200);
    t.age(&id(&old), 24 * 60 + 1).await;
    t.age(&id(&done), 24 * 60 + 1).await;
    t.age(&id(&young), 24 * 60 - 1).await;

    t.gate.remove_unfinished_signups().await.unwrap();
    assert_eq!(t.gate.account_state(&id(&old)).await, AccountState::Unknown);
    assert_eq!(
        t.leftovers(&id(&old)).await,
        0,
        "its device and session went with it"
    );
    assert_eq!(t.complete(&old).await.0, 401);
    assert_eq!(t.gate.account_state(&id(&young)).await, AccountState::Pending);
    assert_eq!(t.gate.account_state(&id(&done)).await, AccountState::Active);
    // The email is free again.
    assert_eq!(t.signup("old@x.com", OTHER).await.0, 200);

    // At start too.
    t.age(&id(&young), 2).await;
    drop(Gate::open(t.cfg.clone()).await.unwrap());
    assert_eq!(t.gate.account_state(&id(&young)).await, AccountState::Unknown);
    assert_eq!(t.leftovers(&id(&young)).await, 0);
    assert_eq!(t.gate.account_state(&id(&done)).await, AccountState::Active);
}

/// Nothing is added to the key-transparency log before `/signup/complete` (SPEC §7 item 16).
#[tokio::test]
async fn unfinished_signups_add_nothing_to_the_transparency_log() {
    let t = start().await;
    let (_, a) = t.signup("alice@x.com", PW).await;
    let (_, b) = t.signup("bob@x.com", PW).await;
    // A restart of an unfinished sign-up adds nothing either.
    let (_, b2) = t.signup("bob@x.com", PW).await;
    assert_ne!(b["user_id"], b2["user_id"]);
    assert_eq!(t.kt_size().await, 0);
    assert_eq!(t.complete(&a).await.0, 200);
    assert_eq!(t.kt_size().await, 1);
    // An identical repeat of the completion adds nothing.
    assert_eq!(t.complete(&a).await.0, 200);
    assert_eq!(t.kt_size().await, 1);
    assert_eq!(t.complete(&b2).await.0, 200);
    assert_eq!(t.kt_size().await, 2);
    // Both finished accounts are in the directory, with a proof from the log.
    let (st, dir) = t
        .call(
            "GET",
            "/directory?email=bob@x.com",
            a["session"].as_str(),
            None,
        )
        .await;
    assert_eq!(st, 200, "{dir}");
    assert_eq!(dir["id"], b2["user_id"]);
    assert!(dir["kt"]["index"].is_number(), "{dir}");
}

/// One client address may start at most 100 sign-ups an hour (SPEC §7 item 16), counted with
/// the gate's address rules: the proxy-added `x-forwarded-for` entry, IPv6 by its /64.
#[tokio::test]
async fn signups_are_limited_per_address() {
    let t = start_with(true).await;
    // Bad requests count too: each is a sign-up started.
    let bad = json!({ "email": "not an email", "name": "x", "password": PW, "entry": signup_body("a@x.com", PW, None)["entry"],
                      "sign_pub": "", "box_pub": "", "device": { "name": "d", "key": "" } });
    for i in 0..100 {
        let client = format!("203.0.113.1, 2001:db8:1:2::{i:x}");
        assert_eq!(t.signup_from(&client, bad.clone()).await, 400, "{i}");
    }
    let same_64 = "2001:db8:1:2:ffff::1";
    assert_eq!(
        t.signup_from(same_64, signup_body("a@x.com", PW, None))
            .await,
        429
    );
    assert_eq!(
        t.signup_from("2001:db8:1:3::1", signup_body("a@x.com", PW, None))
            .await,
        200,
        "another /64 has its own budget"
    );
    // Without a trusted proxy the header is ignored: every request counts against the peer.
    let t = start_with(false).await;
    for i in 0..100 {
        assert_eq!(
            t.signup_from(&format!("192.0.2.{i}"), bad.clone()).await,
            400
        );
    }
    assert_eq!(
        t.signup_from("198.51.100.1", signup_body("a@x.com", PW, None))
            .await,
        429
    );
}

/// `/login` refuses an account whose sign-up was never completed with exactly the answer and
/// the timing of a wrong password (SPEC §7 item 14), so a later sign-in cannot finish it; the
/// person signs up again with the same password and that works.
#[tokio::test]
async fn login_refuses_an_unfinished_signup_like_a_wrong_password() {
    let t = start().await;
    let (_, first) = t.signup("alice@x.com", PW).await;
    t.gate.set_failure_floor_ms(FAILURE_FLOOR_MS);
    let floor = FAILURE_FLOOR_MS as u128;
    let at = std::time::Instant::now();
    let right = t.login("alice@x.com", PW).await;
    assert!(at.elapsed().as_millis() >= floor);
    let wrong = t.login("alice@x.com", OTHER).await;
    assert_eq!(right, wrong);
    assert_eq!(
        right,
        (401, json!({ "error": "email or password is incorrect" }))
    );
    t.gate.set_failure_floor_ms(0);
    // Signing up again with the same password starts it over, and that account works.
    let (st, second) = t.signup("alice@x.com", PW).await;
    assert_eq!(st, 200, "{second}");
    assert_eq!(t.gate.account_state(&id(&first)).await, AccountState::Unknown);
    assert_eq!(t.complete(&second).await.0, 200);
    let (st, r) = t.login("alice@x.com", PW).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["user_id"], second["user_id"]);
}

/// The transparency-log entry is written in the transaction that completes the sign-up: if it
/// cannot be written, the sign-up is not completed, and a retry completes it with its entry. A
/// completed account always has its entry, also after an identical repeat (review M4).
#[tokio::test]
async fn a_completed_account_always_has_its_transparency_entry() {
    let t = start().await;
    let (_, r) = t.signup("alice@x.com", PW).await;
    t.sql()
        .await
        .batch_execute(
            "CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
             CREATE TRIGGER refuse_kt BEFORE INSERT ON kt FOR EACH ROW EXECUTE FUNCTION refuse();",
        )
        .await
        .unwrap();
    assert_eq!(t.complete(&r).await.0, 500);
    assert_eq!(t.gate.account_state(&id(&r)).await, AccountState::Pending);
    assert_eq!(t.kt_size().await, 0);
    t.sql()
        .await
        .batch_execute("DROP TRIGGER refuse_kt ON kt")
        .await
        .unwrap();
    assert_eq!(t.complete(&r).await, (200, json!({ "ok": true })));
    assert_eq!(t.gate.account_state(&id(&r)).await, AccountState::Active);
    assert_eq!(t.complete(&r).await.0, 200, "an identical repeat");
    let leaves: i64 = t
        .sql()
        .await
        .query_one("SELECT COUNT(*) FROM kt WHERE user_id=$1", &[&id(&r)])
        .await
        .unwrap()
        .get(0);
    assert_eq!(leaves, 1);
    // The in-memory log agrees with the table: the directory proves the entry.
    let (st, dir) = t
        .call(
            "GET",
            "/directory?email=alice@x.com",
            r["session"].as_str(),
            None,
        )
        .await;
    assert_eq!(st, 200, "{dir}");
    assert_eq!(dir["kt"]["index"], 0, "{dir}");
}

/// The host sets the sign-ups per hour per address (`GateOptions::signups_per_hour`, 1 to
/// 100,000; review M5).
#[tokio::test]
async fn the_signup_budget_is_set_by_the_host() {
    let t = start().await;
    let open = |n: f64| {
        Gate::open_with(
            t.cfg.clone(),
            haystash_gate::GateOptions {
                signups_per_hour: n,
                ..Default::default()
            },
        )
    };
    for bad in [0.0, -1.0, 100_001.0, f64::NAN] {
        assert!(open(bad).await.is_err(), "{bad}");
    }
    let gate = open(3.0).await.unwrap();
    gate.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", gate.router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    let mut answers = vec![];
    for i in 0..4 {
        let r = t
            .http
            .post(format!("{base}/signup"))
            .json(&signup_body(&format!("u{i}@x.com"), PW, None))
            .send()
            .await
            .unwrap();
        answers.push(r.status().as_u16());
    }
    server.abort();
    assert_eq!(answers, [200, 200, 200, 429]);
}
