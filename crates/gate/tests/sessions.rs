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

async fn start() -> TestGate {
    let dir = std::env::temp_dir().join(format!("gate-sessions-{}", b64(&crypto::random::<9>())));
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
        let proof = Claim::sign(
            &a.keys.signing,
            KIND_DEVICE,
            &DeviceProof {
                user: a.user.clone(),
                device_key: b64(key.public()),
            },
        );
        let (st, r) = self
            .call(
                "POST",
                "/devices",
                Some(session),
                Some(json!({ "name": "another", "key": b64(key.public()), "proof": proof })),
            )
            .await;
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

    // A plain sign-in is tied by its first successful unlock; a later unlock of another device
    // with it does not move it.
    let unlocked = t.login(&a).await;
    assert_eq!(t.unlock(&a, &first, &unlocked).await.0, 200);
    assert_eq!(t.unlock(&a, &recovered, &unlocked).await.0, 200);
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

#[tokio::test]
async fn codes_appear_only_where_a_client_must_tell_cases_apart() {
    let t = start().await;
    t.account("ada@x.com").await;
    // bcrypt (cost 4) of "an imported password".
    let hash = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    let report = t.gate.import_users(vec![ImportUser {
        id: "u_old_1".into(),
        email: "old@x.com".into(),
        name: None,
        password_hash: hash.into(),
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

#[test]
fn a_gate_db_from_before_device_sessions_is_migrated() {
    let dir = std::env::temp_dir().join(format!("gate-migrate-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let config = || GateConfig {
        db_path: dir.join("gate.db"),
        master_key: [7; 32],
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
    };
    drop(Gate::open(config()).unwrap());
    // Make it look like a gate.db written before sessions had a device, holding a session.
    let db = rusqlite::Connection::open(dir.join("gate.db")).unwrap();
    db.execute_batch(
        "DROP INDEX sessions_device; ALTER TABLE sessions DROP COLUMN device_id;
         INSERT INTO sessions(hash, user_id, created, expires) VALUES(x'00', 'u_1', 0, 1);",
    )
    .unwrap();
    drop(db);
    drop(Gate::open(config()).unwrap());
    let db = rusqlite::Connection::open(dir.join("gate.db")).unwrap();
    let device: Option<String> = db
        .query_row(
            "SELECT device_id FROM sessions WHERE user_id='u_1'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(device, None, "an older session belongs to no device");
    let _ = std::fs::remove_dir_all(&dir);
}
