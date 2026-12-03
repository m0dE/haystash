//! A sign-up that loses a response can be finished (`docs/db/SPEC.md` §7 item 10): an identical
//! repeat of `/signup/complete` is accepted, and an unfinished ordinary sign-up can be started
//! over with its password or once it is more than 15 minutes old. Against a real gate on a
//! random port.

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::b64;
use haystash_gate::{AccountState, Gate, GateConfig};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

const ADMIN: &str = "admin-token";
const PW: &str = "a long enough password";
const OTHER: &str = "another long password";

struct TestGate {
    gate: Arc<Gate>,
    base: String,
    http: reqwest::Client,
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
    let dir = std::env::temp_dir().join(format!("gate-signup-{}", b64(&crypto::random::<9>())));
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
        axum::serve(listener, app).await.unwrap();
    });
    TestGate {
        gate,
        base,
        http: reqwest::Client::new(),
        dir,
        server,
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

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.dir.join("gate.db")).unwrap()
    }

    /// Make user `id`'s row look `minutes` older than it is.
    fn age(&self, id: &str, minutes: i64) {
        self.db()
            .execute(
                "UPDATE users SET created = created - ?2 * 60000 WHERE id=?1",
                rusqlite::params![id, minutes],
            )
            .unwrap();
    }

    /// Rows anywhere in gate.db that still name user `id` (devices, sessions).
    fn leftovers(&self, id: &str) -> i64 {
        self.db()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM devices WHERE user_id=?1) + (SELECT COUNT(*) FROM sessions WHERE user_id=?1)",
                rusqlite::params![id],
                |r| r.get(0),
            )
            .unwrap()
    }

    /// The stored device and recovery wraps of user `id`.
    fn stored_wraps(&self, id: &str) -> (Option<String>, Option<String>) {
        self.db()
            .query_row(
                "SELECT d.wrap, u.recovery_wrap FROM users u JOIN devices d ON d.user_id=u.id WHERE u.id=?1",
                rusqlite::params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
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
    assert_eq!(t.gate.account_state(&id(&r)), AccountState::Active);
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
    let stored = t.stored_wraps(&id(&r));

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

    assert_eq!(t.stored_wraps(&id(&r)), stored, "nothing was replaced");
    assert_eq!(t.gate.account_state(&id(&r)), AccountState::Active);
    assert_eq!(t.gate.account_state(&id(&bob)), AccountState::Pending);
}

#[tokio::test]
async fn unfinished_signup_can_be_restarted_with_its_password() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(3))
        .await;
    let (st, first) = t.signup("alice@x.com", PW).await;
    assert_eq!(st, 200, "{first}");
    // The answer to /signup was lost; the device never completed it.
    assert_eq!(t.gate.account_state(&id(&first)), AccountState::Pending);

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
    assert_eq!(t.gate.account_state(&id(&first)), AccountState::Unknown);
    assert_eq!(t.leftovers(&id(&first)), 0);
    assert_eq!(
        t.call("GET", "/me", first["session"].as_str(), None)
            .await
            .0,
        401
    );
    assert_eq!(t.complete(&first).await.0, 401);
    assert_eq!(t.complete(&second).await.0, 200);
    assert_eq!(t.gate.account_state(&id(&second)), AccountState::Active);
    let (st, me) = t.call("GET", "/me", second["session"].as_str(), None).await;
    assert_eq!(st, 200);
    assert_eq!(me["devices"].as_array().unwrap().len(), 1);

    // Once finished it is never started over, password or not.
    assert_eq!(t.signup("alice@x.com", PW).await.0, 409);
    assert_eq!(t.gate.account_state(&id(&second)), AccountState::Active);

    // Wrong passwords at an unfinished sign-up still count toward the lockout, and a locked
    // email refuses the right password too.
    let (_, pending) = t.signup("carol@x.com", PW).await;
    for _ in 0..3 {
        assert_eq!(t.signup("carol@x.com", OTHER).await.0, 409);
    }
    assert_eq!(t.signup("carol@x.com", PW).await.0, 429);
    assert_eq!(t.gate.account_state(&id(&pending)), AccountState::Pending);
}

#[tokio::test]
async fn unfinished_signup_expires_after_15_minutes() {
    let t = start().await;
    let (_, first) = t.signup("alice@x.com", PW).await;
    t.age(&id(&first), 14);
    assert_eq!(
        t.signup("alice@x.com", OTHER).await.0,
        409,
        "14 minutes old: still held"
    );
    assert_eq!(t.gate.account_state(&id(&first)), AccountState::Pending);

    t.age(&id(&first), 2);
    let (st, second) = t.signup("alice@x.com", OTHER).await;
    assert_eq!(st, 200, "16 minutes old: anyone may sign up: {second}");
    assert_eq!(t.gate.account_state(&id(&first)), AccountState::Unknown);
    assert_eq!(t.leftovers(&id(&first)), 0);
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
        t.age(&id(&r), 24 * 60);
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
        assert_eq!(t.gate.account_state(&ids[n]), states[n], "{email}");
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
    assert_eq!(t.gate.account_state(&id(&first)), AccountState::Unknown);
    assert_eq!(t.complete(&second).await.0, 200);
    // The used invite does not open the email again once the account is finished.
    assert_eq!(signup(PW, Some(code)).await.0, 403);
    assert_eq!(t.gate.account_state(&id(&second)), AccountState::Active);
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
