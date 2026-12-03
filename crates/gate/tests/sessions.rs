//! Sessions belong to devices, and the error codes a client must tell apart (`docs/db/SPEC.md`
//! §7 items 11 and 12). Against a real gate on a random port, with real device keys and proofs.

use axum::http::HeaderMap;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{
    Approval, DeviceProof, DirectoryEntry, UnlockProof, UserKeys, KIND_APPROVE, KIND_DEVICE,
    KIND_DIRECTORY, KIND_UNLOCK,
};
use haystash_core::encoding::b64;
use haystash_core::hlc::now_ms;
use haystash_gate::{Gate, GateConfig, ImportUser};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

const ADMIN: &str = "admin-token";
const PW: &str = "a long enough password";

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

/// The configuration of the test gate in `dir` (the same each time, so it can be reopened).
fn config(dir: &std::path::Path) -> GateConfig {
    GateConfig {
        db_path: dir.join("gate.db"),
        master_key: [7; 32],
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
    }
}

async fn start() -> TestGate {
    let dir = std::env::temp_dir().join(format!("gate-sessions-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = Gate::open(config(&dir)).unwrap();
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

/// An account's keys, as only its devices hold them.
struct Account {
    user: String,
    email: String,
    keys: UserKeys,
}

/// A device: its own signing key, and once enrolled, its id.
struct Device {
    key: SigningKey,
    id: String,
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

    /// `/signup` only: the account is not finished. Returns the account, its first device and
    /// the sign-up's session.
    async fn start_signup(&self, email: &str) -> (Account, Device, String) {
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
        let key = SigningKey::generate();
        let (st, r) = self
            .call(
                "POST",
                "/signup",
                None,
                Some(
                    json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                    "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                    "device": { "name": "first", "key": b64(key.public()) } }),
                ),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let account = Account {
            user: r["user_id"].as_str().unwrap().into(),
            email: email.into(),
            keys,
        };
        let device = Device {
            key,
            id: r["device_id"].as_str().unwrap().into(),
        };
        (account, device, r["session"].as_str().unwrap().into())
    }

    /// A finished account: its first device, and the sign-up's session (tied to that device).
    async fn account(&self, email: &str) -> (Account, Device, String) {
        let (account, device, session) = self.start_signup(email).await;
        let (st, r) = self
            .call(
                "POST",
                "/signup/complete",
                Some(&session),
                Some(json!({ "device_id": device.id, "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        (account, device, session)
    }

    /// `/login`: a session tied to no device yet.
    async fn login(&self, a: &Account) -> String {
        let (st, r) = self
            .call(
                "POST",
                "/login",
                None,
                Some(json!({ "email": a.email, "password": PW })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        r["session"].as_str().unwrap().into()
    }

    async fn unlock(&self, a: &Account, d: &Device, session: &str) -> (u16, Value) {
        let proof = Claim::sign(
            &d.key,
            KIND_UNLOCK,
            &UnlockProof {
                user: a.user.clone(),
                device: d.id.clone(),
                ts: now_ms(),
            },
        );
        self.call(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": d.id, "proof": proof })),
        )
        .await
    }

    /// Enroll a new device with `session`, as a device holding the user's keys does after
    /// recovery or approval.
    async fn enroll(&self, a: &Account, session: &str) -> Device {
        let key = SigningKey::generate();
        let (st, r) = self.enroll_raw(a, &key, session).await;
        assert_eq!(st, 200, "{r}");
        let id = r["device_id"].as_str().unwrap().to_string();
        let (st, r) = self
            .call(
                "PUT",
                &format!("/devices/{id}/wrap"),
                Some(session),
                Some(json!({ "wrap": b64(b"another wrap") })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        Device { key, id }
    }

    /// `POST /devices` for a new device key, answered as it is.
    async fn enroll_raw(&self, a: &Account, key: &SigningKey, session: &str) -> (u16, Value) {
        let proof = Claim::sign(
            &a.keys.signing,
            KIND_DEVICE,
            &DeviceProof {
                user: a.user.clone(),
                device_key: b64(key.public()),
            },
        );
        self.call(
            "POST",
            "/devices",
            Some(session),
            Some(json!({ "name": "another", "key": b64(key.public()), "proof": proof })),
        )
        .await
    }

    /// The user's devices, as the admin sees them.
    async fn device_count(&self, a: &Account) -> usize {
        let (st, r) = self
            .call("GET", &format!("/admin/users/{}", a.user), None, None)
            .await;
        assert_eq!(st, 200, "{r}");
        r["devices"].as_array().unwrap().len()
    }

    /// Is `session` still a signed-in session, for `/me` and for `Gate::session`?
    async fn alive(&self, session: &str) -> bool {
        let (st, _) = self.call("GET", "/me", Some(session), None).await;
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            format!("Bearer {session}").parse().unwrap(),
        );
        let direct = self.gate.session(&h).is_ok();
        assert_eq!(direct, st == 200, "/me and Gate::session agree");
        direct
    }
}

#[tokio::test]
async fn revoking_a_device_ends_its_sessions() {
    let t = start().await;
    let (a, first, signup_session) = t.account("ada@x.com").await;
    // A second device, enrolled from its own sign-in (as after recovery).
    let second_session = t.login(&a).await;
    let second = t.enroll(&a, &second_session).await;
    // The first device signs in again: a session tied to it by its unlock.
    let first_session = t.login(&a).await;
    assert_eq!(t.unlock(&a, &first, &first_session).await.0, 200);
    for s in [&signup_session, &first_session, &second_session] {
        assert!(t.alive(s).await);
    }

    // The user revokes the second device from the first.
    let (st, r) = t
        .call(
            "DELETE",
            &format!("/devices/{}", second.id),
            Some(&first_session),
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert!(!t.alive(&second_session).await, "its session ended at once");
    let (st, r) = t.call("GET", "/me", Some(&second_session), None).await;
    assert_eq!(
        (st, &r),
        (
            401,
            &json!({ "error": "session expired", "code": "session_expired" })
        )
    );
    assert!(
        t.alive(&first_session).await && t.alive(&signup_session).await,
        "the other device stays signed in"
    );

    // An admin revokes the first device: both of its sessions end.
    let (st, r) = t
        .call(
            "POST",
            &format!("/admin/devices/{}/revoke", first.id),
            None,
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert!(!t.alive(&first_session).await);
    assert!(!t.alive(&signup_session).await);

    // Another user's sessions are untouched.
    let (_, _, other) = t.account("bob@x.com").await;
    let (_, third, _) = t.account("cy@x.com").await;
    assert_eq!(
        t.call(
            "POST",
            &format!("/admin/devices/{}/revoke", third.id),
            None,
            None
        )
        .await
        .0,
        200
    );
    assert!(t.alive(&other).await);
}

#[tokio::test]
async fn a_session_is_tied_to_the_device_it_unlocked() {
    let t = start().await;
    let (a, first, signup_session) = t.account("ada@x.com").await;

    // Recovery: a sign-in on a new device is tied to the device it enrolls.
    let recovering = t.login(&a).await;
    assert_eq!(
        t.call("POST", "/recover", Some(&recovering), None).await.0,
        200
    );
    let recovered = t.enroll(&a, &recovering).await;

    // Approval: the same for a device approved from a signed-in one.
    let approving = t.login(&a).await;
    let box_pub = UserKeys::generate().box_public_b64();
    let new_key = SigningKey::generate();
    let (st, p) = t
        .call(
            "POST",
            "/pending",
            Some(&approving),
            Some(json!({ "name": "phone", "sign_pub": b64(new_key.public()), "box_pub": box_pub })),
        )
        .await;
    assert_eq!(st, 200, "{p}");
    let pending = p["id"].as_str().unwrap();
    let proof = Claim::sign(
        &a.keys.signing,
        KIND_APPROVE,
        &Approval {
            pending: pending.into(),
            box_pub: box_pub.clone(),
        },
    );
    let (st, r) = t
        .call(
            "POST",
            &format!("/pending/{pending}/approve"),
            Some(&signup_session),
            Some(json!({ "sealed": b64(b"sealed root"), "proof": proof })),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let approved = t.enroll(&a, &approving).await;

    // A plain sign-in is tied by its first successful unlock, and can unlock that device again
    // (a resume); the sign-up's session can unlock the device it created.
    let unlocked = t.login(&a).await;
    assert_eq!(t.unlock(&a, &first, &unlocked).await.0, 200);
    assert_eq!(t.unlock(&a, &first, &unlocked).await.0, 200);
    assert_eq!(t.unlock(&a, &first, &signup_session).await.0, 200);
    // A sign-in that never unlocked belongs to no device.
    let untied = t.login(&a).await;

    // Revoking the recovered device ends only the session that enrolled it.
    t.call(
        "POST",
        &format!("/admin/devices/{}/revoke", recovered.id),
        None,
        None,
    )
    .await;
    assert!(!t.alive(&recovering).await);
    for s in [&signup_session, &approving, &unlocked, &untied] {
        assert!(t.alive(s).await);
    }
    t.call(
        "POST",
        &format!("/admin/devices/{}/revoke", approved.id),
        None,
        None,
    )
    .await;
    assert!(!t.alive(&approving).await);
    t.call(
        "POST",
        &format!("/admin/devices/{}/revoke", first.id),
        None,
        None,
    )
    .await;
    assert!(!t.alive(&unlocked).await && !t.alive(&signup_session).await);
    assert!(t.alive(&untied).await, "a session tied to no device stays");

    // An unlock refused because the device is revoked ends the session that tried it.
    let (st, r) = t.unlock(&a, &first, &untied).await;
    assert_eq!(
        (st, &r),
        (
            403,
            &json!({ "error": "unlock refused: device revoked", "code": "device_revoked" })
        )
    );
    assert!(!t.alive(&untied).await);
}

/// One session, one device (SPEC §7 item 11): what a session that belongs to a device is
/// refused, with nothing released.
#[tokio::test]
async fn a_session_that_belongs_to_a_device_cannot_unlock_another_or_enrol_one() {
    let t = start().await;
    let (a, first, signup_session) = t.account("ada@x.com").await;
    let second_session = t.login(&a).await;
    let second = t.enroll(&a, &second_session).await;
    let other = json!({ "error": "this sign-in belongs to another device; sign in again" });

    // Unlocking another device: refused, no factor, and the session stays as it was.
    for (session, device) in [(&signup_session, &second), (&second_session, &first)] {
        let (st, r) = t.unlock(&a, device, session).await;
        assert_eq!((st, &r), (403, &other));
        assert!(t.alive(session).await);
    }
    // Tied by an unlock: the same.
    let unlocked = t.login(&a).await;
    assert_eq!(t.unlock(&a, &first, &unlocked).await.0, 200);
    assert_eq!(t.unlock(&a, &second, &unlocked).await, (403, other.clone()));

    // Enrolling a new device: refused for every session that belongs to a device (sign-up,
    // unlock, enrolment), and no device is added.
    let before = t.device_count(&a).await;
    for session in [&signup_session, &unlocked, &second_session] {
        let (st, r) = t.enroll_raw(&a, &SigningKey::generate(), session).await;
        assert_eq!((st, &r), (403, &other));
    }
    assert_eq!(t.device_count(&a).await, before, "nothing was added");

    // The sessions keep their own devices: revoking the second device ends only its session.
    t.call(
        "POST",
        &format!("/admin/devices/{}/revoke", second.id),
        None,
        None,
    )
    .await;
    assert!(!t.alive(&second_session).await);
    assert!(t.alive(&unlocked).await && t.alive(&signup_session).await);
}

/// Every session that received device Y's factor belongs to Y: revoking Y ends all of them,
/// including one that was already another device's when it tried Y.
#[tokio::test]
async fn revoking_a_device_ends_a_session_that_unlocked_it() {
    let t = start().await;
    let (a, first, signup_session) = t.account("ada@x.com").await;
    let enrolling = t.login(&a).await;
    let y = t.enroll(&a, &enrolling).await;
    let on_y = t.login(&a).await;
    let on_first = t.login(&a).await;
    assert_eq!(t.unlock(&a, &first, &on_first).await.0, 200);

    // Who gets Y's factor.
    let mut got_y = vec![enrolling.clone()];
    for session in [&on_y, &on_first, &signup_session] {
        let (st, r) = t.unlock(&a, &y, session).await;
        assert_eq!(st == 200, r.get("gate_secret").is_some(), "{r}");
        if st == 200 {
            got_y.push(session.clone());
        }
    }
    assert!(got_y.contains(&on_y));

    let (st, r) = t
        .call(
            "DELETE",
            &format!("/devices/{}", y.id),
            Some(&on_first),
            None,
        )
        .await;
    assert_eq!(st, 200, "{r}");
    for session in &got_y {
        assert!(
            !t.alive(session).await,
            "a session that got Y's factor ended"
        );
    }
    assert!(t.alive(&on_first).await && t.alive(&signup_session).await);
}

#[tokio::test]
async fn codes_appear_only_where_a_client_must_tell_cases_apart() {
    let t = start().await;
    t.account("ada@x.com").await;
    // bcrypt (cost 4) of "an imported password".
    let hash = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    let report = t.gate.import_users(vec![ImportUser {
        id: "u_old_1".into(),
        email: Some("old@x.com".into()),
        name: None,
        password_hash: Some(hash.into()),
        external: false,
    }]);
    assert_eq!(report.imported, 1);

    // Sign-up at a taken email, and at an imported one without its password: the same answer.
    let taken =
        json!({ "error": "an account with this email already exists", "code": "email_taken" });
    for email in ["ada@x.com", "old@x.com"] {
        let (st, r) = t.start_signup_raw(email).await;
        assert_eq!((st, &r), (409, &taken), "{email}");
    }

    // A failed sign-in carries no code, for a known, an imported and an unknown email alike.
    for email in ["ada@x.com", "old@x.com", "nobody@x.com"] {
        let (st, r) = t
            .call(
                "POST",
                "/login",
                None,
                Some(json!({ "email": email, "password": "not the password" })),
            )
            .await;
        assert_eq!(
            (st, &r),
            (401, &json!({ "error": "email or password is incorrect" })),
            "{email}"
        );
    }

    // An unfinished sign-up's device cannot unlock yet.
    let (a, d, session) = t.start_signup("bob@x.com").await;
    let (st, r) = t.unlock(&a, &d, &session).await;
    assert_eq!(
        (st, &r),
        (
            403,
            &json!({ "error": "unlock refused: device setup incomplete", "code": "device_incomplete" })
        )
    );

    // A session that has ended, at any call; a missing one is not "ended".
    let (st, r) = t
        .call("GET", "/pending", Some("no-such-session"), None)
        .await;
    assert_eq!((st, r["code"].as_str()), (401, Some("session_expired")));
    let (st, r) = t.call("GET", "/me", None, None).await;
    assert_eq!((st, &r), (401, &json!({ "error": "sign in required" })));
}

impl TestGate {
    /// `/signup` for `email` with a fresh device, answered as it is.
    async fn start_signup_raw(&self, email: &str) -> (u16, Value) {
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
        self.call(
            "POST",
            "/signup",
            None,
            Some(
                json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                "device": { "name": "first", "key": b64(SigningKey::generate().public()) } }),
            ),
        )
        .await
    }
}

/// A Key Gate upgraded to device-bound sessions ends every session from before (SPEC §7 item
/// 11): they belong to no device, so revoking a device could not end them. Only once: sessions
/// made after the upgrade survive the next start.
#[tokio::test]
async fn a_gate_db_from_before_device_sessions_is_migrated() {
    let t = start().await;
    let (a, _, signup_session) = t.account("ada@x.com").await;
    let plain = t.login(&a).await;
    assert!(t.alive(&signup_session).await && t.alive(&plain).await);

    // Make the file look like a gate.db written before sessions had a device.
    let db = rusqlite::Connection::open(t.dir.join("gate.db")).unwrap();
    db.execute_batch("DROP INDEX sessions_device; ALTER TABLE sessions DROP COLUMN device_id;")
        .unwrap();
    let count = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(&db), 2, "both sessions are there before the upgrade");

    // The upgrade: the gate starts on that file.
    drop(Gate::open(config(&t.dir)).unwrap());
    assert_eq!(count(&db), 0);
    let (st, r) = t.call("GET", "/me", Some(&plain), None).await;
    assert_eq!((st, r["code"].as_str()), (401, Some("session_expired")));
    assert!(!t.alive(&signup_session).await);

    // Signing in again works, and that session (tied to no device yet) survives the next start.
    let after = t.login(&a).await;
    drop(Gate::open(config(&t.dir)).unwrap());
    assert!(t.alive(&after).await);
    assert_eq!(count(&db), 1);
}

/// N1: adding the sessions' device column and ending the sessions from before happen in one
/// transaction. A start that fails between the two leaves the file as it was, so the next start
/// still ends the old sessions.
#[tokio::test]
async fn the_device_session_migration_is_one_transaction() {
    let t = start().await;
    let (a, _, _) = t.account("ada@x.com").await;
    let plain = t.login(&a).await;
    let db = rusqlite::Connection::open(t.dir.join("gate.db")).unwrap();
    db.execute_batch("DROP INDEX sessions_device; ALTER TABLE sessions DROP COLUMN device_id;")
        .unwrap();
    // The start fails right after the column is added: deleting the old sessions is refused.
    db.execute_batch(
        "CREATE TRIGGER refuse_delete BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'refused'); END;",
    )
    .unwrap();
    assert!(Gate::open(config(&t.dir)).is_err());
    db.execute_batch("DROP TRIGGER refuse_delete").unwrap();
    // The next start does the whole upgrade.
    drop(Gate::open(config(&t.dir)).unwrap());
    let left: i64 = db
        .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 0, "the sessions from before the upgrade are ended");
    assert!(!t.alive(&plain).await);
}

/// A device row that was enrolled but never received its wrap can unlock nothing; it is
/// removed after 24 hours, with the sessions tied to it (SPEC §7 item 16; fix task A item 5).
/// Revoked devices (no wrap either) are kept.
#[tokio::test]
async fn a_stranded_enrolment_is_removed_after_24_hours() {
    let t = start().await;
    let (a, _, _) = t.account("ada@x.com").await;
    let (t, a) = (&t, &a);
    let enrol = || async move {
        let session = t.login(a).await;
        let (st, r) = t.enroll_raw(a, &SigningKey::generate(), &session).await;
        assert_eq!(st, 200, "{r}");
        (r["device_id"].as_str().unwrap().to_string(), session)
    };
    let (stale, stale_session) = enrol().await;
    let (fresh, _) = enrol().await;
    let revoked = t.enroll(a, &t.login(a).await).await;
    assert_eq!(
        t.call(
            "POST",
            &format!("/admin/devices/{}/revoke", revoked.id),
            None,
            None
        )
        .await
        .0,
        200
    );
    let db = rusqlite::Connection::open(t.dir.join("gate.db")).unwrap();
    db.execute(
        "UPDATE devices SET created = created - 25 * 3600000 WHERE id IN (?1, ?2)",
        rusqlite::params![stale, revoked.id],
    )
    .unwrap();
    t.gate.remove_unfinished_signups().unwrap();
    let devices: Vec<String> = db
        .prepare("SELECT id FROM devices WHERE user_id=?1")
        .unwrap()
        .query_map([&a.user], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!devices.contains(&stale), "the stranded device is gone");
    assert!(devices.contains(&fresh), "a recent one stays");
    assert!(devices.contains(&revoked.id), "a revoked one stays");
    assert_eq!(devices.len(), 3, "and the account's first device");
    assert!(!t.alive(&stale_session).await, "its session went with it");
}

/// Only the session that `/signup` issued can finish a sign-up (SPEC §7 item 14): a sign-in's
/// session, even one tied to a device that still has no wrap, cannot use `/signup/complete`.
#[tokio::test]
async fn only_the_signup_session_can_complete_a_signup() {
    let t = start().await;
    let (a, _, _) = t.account("ada@x.com").await;
    let session = t.login(&a).await;
    let (st, r) = t.enroll_raw(&a, &SigningKey::generate(), &session).await;
    assert_eq!(st, 200, "{r}");
    let (st, _) = t
        .call(
            "POST",
            "/signup/complete",
            Some(&session),
            Some(json!({ "device_id": r["device_id"], "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"other recovery wrap") })),
        )
        .await;
    assert_eq!(st, 400);
    let (_, me) = t.call("GET", "/me", Some(&session), None).await;
    let enrolled = me["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == r["device_id"])
        .unwrap();
    assert_eq!(enrolled["ready"], false, "no wrap was stored");
}
