//! Imported users, the claim flow, the shared lockout, the deletion guard and the manifest store
//! (`docs/db/SPEC.md` §7, L7, L9), against a real gate on a random port.

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::{b64, unb64};
use haystash_core::locked::{ManifestBody, ManifestColumn, KIND_MANIFEST};
use haystash_gate::test_util::TestDb;
use haystash_gate::{AccountState, Gate, GateConfig, ImportUser};
use serde_json::{json, Value};
use std::sync::Arc;

const ADMIN: &str = "admin-token";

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

async fn start() -> TestGate {
    let db = TestDb::create();
    let cfg = GateConfig {
        admin_token: ADMIN.into(),
        ..db.config()
    };
    let gate = Gate::open(cfg.clone()).await.unwrap();
    // Only `l7_failed_attempts_take_the_same_time` measures the failure floor.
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
        http: haystash_gate::tls::http_client(),
        cfg,
        server,
        db,
    }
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

    async fn login(&self, email: &str, password: &str) -> (u16, Value) {
        self.call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    async fn signup(&self, email: &str, password: &str) -> (u16, Value) {
        self.call(
            "POST",
            "/signup",
            None,
            Some(signup_body(email, "Someone", password, None)),
        )
        .await
    }

    async fn complete(&self, r: &Value) -> (u16, Value) {
        self.call(
            "POST",
            "/signup/complete",
            r["session"].as_str(),
            Some(json!({ "device_id": r["device_id"], "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
        )
        .await
    }

    /// Signup + complete: an ordinary active account.
    async fn account(&self, email: &str, password: &str) -> String {
        let (st, r) = self.signup(email, password).await;
        assert_eq!(st, 200, "{r}");
        assert_eq!(self.complete(&r).await.0, 200);
        r["user_id"].as_str().unwrap().to_string()
    }

    async fn set_policy(&self, f: impl FnOnce(&mut Value)) {
        let (_, mut p) = self.call("GET", "/admin/policy", None, None).await;
        f(&mut p);
        let (st, r) = self.call("PUT", "/admin/policy", None, Some(p)).await;
        assert_eq!(st, 200, "{r}");
    }
}

fn signup_body(email: &str, name: &str, password: &str, invite: Option<&str>) -> Value {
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
    json!({ "email": email, "name": name, "password": password, "entry": entry, "sign_pub": keys.sign_public_b64(),
            "box_pub": keys.box_public_b64(), "device": { "name": "laptop", "key": b64(device.public()) }, "invite": invite })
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

fn bcrypt_hash(pw: &str, version: bcrypt::Version) -> String {
    bcrypt::hash_with_result(pw, 4)
        .unwrap()
        .format_for_version(version)
}

fn import(id: &str, email: &str, hash: String) -> ImportUser {
    ImportUser {
        id: id.into(),
        email: Some(email.into()),
        name: Some("Imported Person".into()),
        password_hash: Some(hash),
        external: false,
    }
}

const PW: &str = "the imported password";

#[tokio::test]
async fn import_accepts_bcrypt_and_argon2() {
    let t = start().await;
    let rows = vec![
        import("u-2a", "a@x.com", bcrypt_hash(PW, bcrypt::Version::TwoA)),
        import("u-2b", "b@x.com", bcrypt_hash(PW, bcrypt::Version::TwoB)),
        import("u-2y", "c@x.com", bcrypt_hash(PW, bcrypt::Version::TwoY)),
        import("u_argon", "d@x.com", argon2_hash(PW)),
    ];
    let report = t.gate.import_users(rows).await;
    assert_eq!(report.imported, 4, "{:?}", report.skipped);
    assert!(report.skipped.is_empty());
    for (id, email) in [
        ("u-2a", "a@x.com"),
        ("u-2b", "b@x.com"),
        ("u-2y", "c@x.com"),
        ("u_argon", "d@x.com"),
    ] {
        assert_eq!(t.gate.account_state(id).await, AccountState::Imported);
        assert_eq!(t.gate.box_public(id).await, None, "no keys before the claim");
        let (st, r) = t.login(email, PW).await;
        assert_eq!((st, r), (200, json!({ "claim_required": true })), "{email}");
        assert_eq!(t.login(email, "not the password").await.0, 401);
    }
    let (st, r) = t.call("GET", "/admin/imports", None, None).await;
    assert_eq!(st, 200);
    assert_eq!(r["count"], 4);
    assert_eq!(r["imports"].as_array().unwrap().len(), 4);
    assert!(!r.to_string().contains("$2"), "hashes are never listed");
}

#[tokio::test]
async fn import_is_idempotent() {
    let t = start().await;
    let existing = t.account("member@x.com", "a long enough password").await;
    let rows = || {
        vec![
            import("u1", "one@x.com", argon2_hash(PW)),
            import("u2", "two@x.com", bcrypt_hash(PW, bcrypt::Version::TwoB)),
        ]
    };
    assert_eq!(t.gate.import_users(rows()).await.imported, 2);
    let again = t.gate.import_users(rows()).await;
    assert_eq!(again.imported, 0);
    assert_eq!(again.skipped.len(), 2);

    let report = t.gate.import_users(vec![
        import("u3", "  ONE@X.com ", argon2_hash(PW)),
        import("u4", "Member@X.com", argon2_hash(PW)),
        import(&existing, "fresh@x.com", argon2_hash(PW)),
        import("u1", "other@x.com", argon2_hash(PW)),
        import("u5", "dup@x.com", argon2_hash(PW)),
        import("u6", "DUP@x.com", argon2_hash(PW)),
    ]).await;
    assert_eq!(report.imported, 1, "{:?}", report.skipped);
    let skipped: Vec<&str> = report.skipped.iter().map(|(e, _)| e.as_str()).collect();
    assert_eq!(
        skipped,
        [
            "one@x.com",
            "member@x.com",
            "fresh@x.com",
            "other@x.com",
            "dup@x.com"
        ]
    );
    assert!(report.skipped.iter().all(|(_, why)| !why.is_empty()));
    assert_eq!(t.gate.account_state("u3").await, AccountState::Unknown);
    assert_eq!(t.gate.account_state("u5").await, AccountState::Imported);
    assert_eq!(t.gate.account_state(&existing).await, AccountState::Active);
    assert_eq!(
        t.call("GET", "/admin/imports", None, None).await.1["count"],
        3
    );
}

#[tokio::test]
async fn import_rejects_bad_ids_and_unknown_hashes() {
    let t = start().await;
    let good = argon2_hash(PW);
    let report = t.gate.import_users(vec![
        import("", "e1@x.com", good.clone()),
        import("has space", "e2@x.com", good.clone()),
        import(&"a".repeat(65), "e3@x.com", good.clone()),
        import("é", "e4@x.com", good.clone()),
        import("x1", "e5@x.com", "plaintext password".into()),
        import("x2", "e6@x.com", "$1$abcdefgh$md5cryptstuff".into()),
        import("x3", "e7@x.com", "$2a$10$not-a-real-bcrypt-hash".into()),
        import("x4", "e8@x.com", "$argon2id$v=19$broken".into()),
        import(
            "x5",
            "e9@x.com",
            "$pbkdf2-sha256$i=1000$c2FsdA$aGFzaA".into(),
        ),
        import("x6", "not-an-email", good.clone()),
        // Too costly to verify (§7.2): bcrypt above cost 12, Argon2 above 64 MiB or 4 passes.
        import(
            "x7",
            "e10@x.com",
            bcrypt_hash(PW, bcrypt::Version::TwoB).replacen("$04$", "$13$", 1),
        ),
        import("x8", "e11@x.com", good.replacen("m=19456", "m=131072", 1)),
        import("x9", "e12@x.com", good.replacen("t=2", "t=5", 1)),
        // A name longer than 80 bytes could never be claimed.
        ImportUser {
            name: Some("n".repeat(81)),
            ..import("x10", "e13@x.com", good.clone())
        },
        import(
            "y1",
            "cap@x.com",
            bcrypt_hash(PW, bcrypt::Version::TwoB).replacen("$04$", "$12$", 1),
        ),
        import(
            "y2",
            "cap2@x.com",
            good.replacen("m=19456", "m=65536", 1)
                .replacen("t=2", "t=4", 1),
        ),
        ImportUser {
            name: Some("n".repeat(80)),
            ..import("y3", "cap3@x.com", good.clone())
        },
        import(&"b".repeat(64), "ok@x.com", good.clone()),
    ]).await;
    assert_eq!(report.imported, 4, "{:?}", report.skipped);
    assert_eq!(report.skipped.len(), 14);
    assert_eq!(t.gate.account_state("nope").await, AccountState::Unknown);
    assert_eq!(t.gate.box_public("nope").await, None);
    assert_eq!(
        t.gate.account_state(&"b".repeat(64)).await,
        AccountState::Imported
    );
    for id in ["x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10"] {
        assert_eq!(t.gate.account_state(id).await, AccountState::Unknown);
    }
    for (_, why) in &report.skipped {
        assert!(
            !why.contains(PW) && !why.contains("$"),
            "reasons never echo hashes: {why}"
        );
    }
}

/// L7: without the password, an imported email looks like an unknown one at `/login` and like an
/// existing account at `/signup`, and it is never claimed.
#[tokio::test]
async fn l7_claim_needs_the_password() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(1000))
        .await;
    t.account("member@x.com", "the member's password").await;
    t.gate.import_users(vec![import(
        "imp1",
        "imported@x.com",
        bcrypt_hash(PW, bcrypt::Version::TwoB),
    )]).await;

    let unknown = t.login("nobody@x.com", "some password guess").await;
    let imported = t.login("imported@x.com", "some password guess").await;
    assert_eq!(unknown.0, 401);
    assert_eq!(imported, unknown, "imported email looks unknown at /login");

    let cases: [(&str, &str); 2] = [("short", "400"), ("a long wrong password", "409")];
    for (guess, want) in cases {
        let existing = t.signup("member@x.com", guess).await;
        let claim = t.signup("imported@x.com", guess).await;
        assert_eq!(existing.0.to_string(), want, "{}", existing.1);
        assert_eq!(
            claim, existing,
            "imported email looks existing at /signup ({guess})"
        );
    }

    t.set_policy(|p| p["invite_only"] = json!(true)).await;
    let existing = t.signup("member@x.com", "a long wrong password").await;
    let claim = t.signup("imported@x.com", "a long wrong password").await;
    assert_eq!(existing.0, 403, "{}", existing.1);
    assert_eq!(
        claim, existing,
        "imported email looks existing on an invite-only gate"
    );

    assert_eq!(
        t.gate.account_state("imp1").await,
        AccountState::Imported,
        "never claimed"
    );
    assert_eq!(
        t.login("imported@x.com", PW).await.1,
        json!({ "claim_required": true })
    );
}

/// L7: claim guesses at `/signup` and sign-ins share one lockout, and an unknown email locks the
/// same way as a real one.
#[tokio::test]
async fn l7_lockout_counts_claims_and_unknown_emails() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(3))
        .await;
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;

    for _ in 0..3 {
        assert_eq!(
            t.signup("imported@x.com", "a long wrong password").await.0,
            409
        );
    }
    let claim = t.signup("imported@x.com", PW).await;
    assert_eq!(
        claim.0, 429,
        "the right password is refused while locked: {}",
        claim.1
    );
    let login = t.login("imported@x.com", PW).await;
    assert_eq!(
        login.0, 429,
        "claim guesses count toward the sign-in lockout"
    );

    for _ in 0..3 {
        assert_eq!(t.login("nobody@x.com", "a guess").await.0, 401);
    }
    let unknown = t.login("nobody@x.com", "a guess").await;
    assert_eq!(unknown, login, "an unknown email locks the same way");

    // Mixed: sign-in guesses lock out claims too.
    t.gate
        .import_users(vec![import("imp2", "second@x.com", argon2_hash(PW))]).await;
    for _ in 0..3 {
        assert_eq!(t.login("second@x.com", "a guess").await.0, 401);
    }
    assert_eq!(t.signup("second@x.com", PW).await.0, 429);
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Imported);
    assert_eq!(t.gate.account_state("imp2").await, AccountState::Imported);

    // At /signup a locked imported email and a locked existing account answer alike.
    t.account("member@x.com", "the member's password").await;
    for _ in 0..3 {
        assert_eq!(t.login("member@x.com", "a guess").await.0, 401);
    }
    let existing = t.signup("member@x.com", "a long wrong password").await;
    let imported = t.signup("imported@x.com", "a long wrong password").await;
    assert_eq!(existing.0, 429, "{}", existing.1);
    assert_eq!(
        imported, existing,
        "locked imported email looks like a locked account"
    );
}

#[tokio::test]
async fn lockout_counter_resets_on_success() {
    let t = start().await;
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(3))
        .await;
    t.account("member@x.com", "the member's password").await;
    for _ in 0..2 {
        assert_eq!(t.login("member@x.com", "a guess").await.0, 401);
    }
    assert_eq!(
        t.login("member@x.com", "the member's password").await.0,
        200
    );
    for _ in 0..2 {
        assert_eq!(t.login("member@x.com", "a guess").await.0, 401);
    }
    assert_eq!(
        t.login("member@x.com", "the member's password").await.0,
        200,
        "a sign-in reset the count, so four failures in all never locked"
    );

    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    for _ in 0..2 {
        assert_eq!(
            t.signup("imported@x.com", "a long wrong password").await.0,
            409
        );
    }
    assert_eq!(
        t.signup("imported@x.com", PW).await.0,
        200,
        "the claim succeeds"
    );
    for _ in 0..2 {
        assert_eq!(t.login("imported@x.com", "a guess").await.0, 401);
    }
    assert_eq!(
        t.login("imported@x.com", PW).await.1,
        json!({ "claim_required": true }),
        "the claim reset the count"
    );
}

/// Put an import row straight into the gate's tables, as if the email had been taken after it
/// was imported (`import_users` itself refuses such rows).
async fn raw_import(t: &TestGate, id: &str, email: &str) {
    t.db.client()
        .await
        .execute(
            "INSERT INTO imports(id, email, name, pw, created) VALUES($1, $2, NULL, $3, 0)",
            &[&id, &email, &haystash_gate::test_util::sealed_pw(&t.gate, "imports", id, &argon2_hash(PW))],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn claim_cannot_displace_another_account() {
    let t = start().await;
    // An active holder of the email.
    let active = t.account("active@x.com", "the holder's password").await;
    raw_import(&t, "imp-a", "active@x.com").await;
    assert_eq!(t.signup("active@x.com", PW).await.0, 409);
    assert_eq!(t.gate.account_state(&active).await, AccountState::Active);
    assert_eq!(t.gate.account_state("imp-a").await, AccountState::Imported);

    // A suspended holder.
    let suspended = t.account("suspended@x.com", "the holder's password").await;
    assert_eq!(
        t.call(
            "POST",
            &format!("/admin/users/{suspended}/suspend"),
            None,
            None
        )
        .await
        .0,
        200
    );
    raw_import(&t, "imp-s", "suspended@x.com").await;
    assert_eq!(t.signup("suspended@x.com", PW).await.0, 409);
    assert_eq!(t.gate.account_state(&suspended).await, AccountState::Suspended);

    // A pending holder under another id.
    let (st, r) = t.signup("pending@x.com", "the holder's password").await;
    assert_eq!(st, 200);
    let pending = r["user_id"].as_str().unwrap().to_string();
    raw_import(&t, "imp-p", "pending@x.com").await;
    assert_eq!(t.signup("pending@x.com", PW).await.0, 409);
    assert_eq!(t.gate.account_state(&pending).await, AccountState::Pending);
    assert_eq!(
        t.complete(&r).await.0,
        200,
        "the holder's signup is untouched"
    );
}

#[tokio::test]
async fn unfinished_claim_cannot_be_suspended_or_reactivated() {
    let t = start().await;
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    let (_, r) = t.signup("imported@x.com", PW).await;
    assert_eq!(
        t.call("POST", "/admin/users/imp1/suspend", None, None)
            .await
            .0,
        409
    );
    assert_eq!(
        t.call("POST", "/admin/users/imp1/reactivate", None, None)
            .await
            .0,
        409
    );
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Imported);
    assert_eq!(t.complete(&r).await.0, 200);
    assert_eq!(
        t.call("POST", "/admin/users/imp1/suspend", None, None)
            .await
            .0,
        200
    );
    assert_eq!(
        t.call("POST", "/admin/users/imp1/reactivate", None, None)
            .await
            .0,
        200
    );
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Active);
}

#[tokio::test]
async fn deleted_import_reports_deleted_and_cannot_be_claimed() {
    let t = start().await;
    t.set_policy(|p| p["max_deletes_per_hour"] = json!(2)).await;
    t.gate.import_users(vec![
        import("imp1", "imported@x.com", argon2_hash(PW)),
        import("imp2", "other@x.com", argon2_hash(PW)),
        import("imp3", "third@x.com", argon2_hash(PW)),
    ]).await;
    // An unfinished claim is discarded with the import.
    let (_, r) = t.signup("imported@x.com", PW).await;
    assert_eq!(
        t.call("DELETE", "/admin/imports/imp1", None, None).await.0,
        200
    );
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Deleted);
    assert_eq!(
        t.complete(&r).await.0,
        401,
        "the unfinished claim went with it"
    );
    assert_eq!(t.login("imported@x.com", PW).await.0, 401);
    assert_eq!(t.signup("imported@x.com", PW).await.0, 409);
    let again = t.gate.import_users(vec![
        import("imp1", "fresh@x.com", argon2_hash(PW)),
        import("new-id", "imported@x.com", argon2_hash(PW)),
    ]).await;
    assert_eq!(again.imported, 0, "{:?}", again.skipped);
    let (_, list) = t.call("GET", "/admin/imports", None, None).await;
    assert_eq!(list["count"], 2);
    assert!(list["imports"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["id"] != "imp1"));
    assert_eq!(
        t.call("DELETE", "/admin/imports/imp1", None, None).await.0,
        404
    );
    assert_eq!(
        t.call("DELETE", "/admin/imports/nope", None, None).await.0,
        404
    );

    // Import deletions count toward the deletion guard.
    assert_eq!(
        t.call("DELETE", "/admin/imports/imp2", None, None).await.0,
        200
    );
    assert_eq!(
        t.call("DELETE", "/admin/imports/imp3", None, None).await.0,
        429
    );
    assert_eq!(t.gate.account_state("imp3").await, AccountState::Imported);
    let pw: String = t
        .db
        .client()
        .await
        .query_one("SELECT pw FROM imports WHERE id='imp1'", &[])
        .await
        .unwrap()
        .get(0);
    assert!(!pw.starts_with('$'), "the stored hash is wiped");
}

#[tokio::test]
async fn stale_attempts_are_pruned() {
    let t = start().await;
    assert_eq!(t.login("nobody@x.com", "a guess").await.0, 401);
    let db = t.db.client().await;
    let count = || async {
        db.query_one("SELECT COUNT(*) FROM attempts", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    assert_eq!(count().await, 1);
    db.batch_execute("UPDATE attempts SET updated = updated - 25 * 3600000")
        .await
        .unwrap();
    assert_eq!(t.login("someone@x.com", "a guess").await.0, 401);
    assert_eq!(
        count().await,
        1,
        "the day-old row is gone; the new one stays"
    );
}

/// L7: failed sign-ins take the same time whether the email is imported (with a costlier hash
/// than the gate's own) or unknown, and never less than the floor.
#[tokio::test]
async fn l7_failed_attempts_take_the_same_time() {
    let t = start().await;
    t.gate.set_failure_floor_ms(haystash_gate::FAILURE_FLOOR_MS);
    t.set_policy(|p| p["lock_after_failed_logins"] = json!(1000))
        .await;
    let hash = bcrypt::hash_with_result(PW, 10)
        .unwrap()
        .format_for_version(bcrypt::Version::TwoB);
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", hash)]).await;
    let median = |mut v: Vec<u128>| {
        v.sort();
        v[v.len() / 2]
    };
    let mut imported = vec![];
    let mut unknown = vec![];
    for _ in 0..5 {
        let at = std::time::Instant::now();
        assert_eq!(t.login("imported@x.com", "a wrong password").await.0, 401);
        imported.push(at.elapsed().as_millis());
        let at = std::time::Instant::now();
        assert_eq!(t.login("nobody@x.com", "a wrong password").await.0, 401);
        unknown.push(at.elapsed().as_millis());
    }
    let (i, u) = (median(imported), median(unknown));
    let floor = haystash_gate::FAILURE_FLOOR_MS as u128;
    assert!(i >= floor && u >= floor, "imported {i} ms, unknown {u} ms");
    assert!(i.abs_diff(u) < 100, "imported {i} ms, unknown {u} ms");
    // claim_required is held too; a successful sign-in is not.
    let at = std::time::Instant::now();
    assert_eq!(
        t.login("imported@x.com", PW).await.1,
        json!({ "claim_required": true })
    );
    assert!(at.elapsed().as_millis() >= floor);
}

#[tokio::test]
async fn deletion_guard_cannot_be_raised_past_the_ceiling() {
    let t = start().await;
    let (_, mut p) = t.call("GET", "/admin/policy", None, None).await;
    p["max_deletes_per_hour"] = json!(21);
    assert_eq!(
        t.call("PUT", "/admin/policy", None, Some(p.clone()))
            .await
            .0,
        400
    );
    p["max_deletes_per_hour"] = json!(-1);
    assert_eq!(
        t.call("PUT", "/admin/policy", None, Some(p.clone()))
            .await
            .0,
        400
    );
    assert_eq!(
        t.call("GET", "/admin/policy", None, None).await.1["max_deletes_per_hour"],
        20
    );
    p["max_deletes_per_hour"] = json!(0);
    p["session_hours"] = json!(12);
    assert_eq!(t.call("PUT", "/admin/policy", None, Some(p)).await.0, 200);
    let (_, ev) = t
        .call("GET", "/admin/events?risk=elevated", None, None)
        .await;
    let change = ev["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "policy_changed")
        .expect("a policy change is logged");
    assert_eq!(change["risk"], "high");
    assert_eq!(
        change["detail"]["changed"],
        json!(["max_deletes_per_hour", "session_hours"])
    );
    let id = t.account("user@x.com", "a long enough password").await;
    assert_eq!(
        t.call("DELETE", &format!("/admin/users/{id}"), None, None)
            .await
            .0,
        429
    );
}

#[tokio::test]
async fn policy_update_without_the_field_keeps_it() {
    let t = start().await;
    t.set_policy(|p| p["max_deletes_per_hour"] = json!(2)).await;
    let (_, mut p) = t.call("GET", "/admin/policy", None, None).await;
    p.as_object_mut().unwrap().remove("max_deletes_per_hour");
    p["invite_only"] = json!(true);
    assert_eq!(t.call("PUT", "/admin/policy", None, Some(p)).await.0, 200);
    let (_, now) = t.call("GET", "/admin/policy", None, None).await;
    assert_eq!(now["max_deletes_per_hour"], 2);
    assert_eq!(now["invite_only"], true);
}

#[tokio::test]
async fn interrupted_claim_can_be_repeated() {
    let t = start().await;
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    let (st, first) = t.signup("imported@x.com", PW).await;
    assert_eq!(st, 200, "{first}");
    assert_eq!(first["user_id"], "imp1");
    // Never completed: still an import, still claimable, and not sealable to.
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Imported);
    assert_eq!(t.gate.box_public("imp1").await, None);
    assert_eq!(
        t.login("imported@x.com", PW).await.1,
        json!({ "claim_required": true })
    );
    // A wrong password still looks like an existing account.
    assert_eq!(
        t.signup("imported@x.com", "a long wrong password").await.0,
        409
    );

    let (st, second) = t.signup("imported@x.com", PW).await;
    assert_eq!(st, 200, "{second}");
    assert_eq!(second["user_id"], "imp1");
    assert_ne!(second["device_id"], first["device_id"]);
    // The discarded attempt's session and device are gone.
    assert_eq!(
        t.call("GET", "/me", first["session"].as_str(), None)
            .await
            .0,
        401
    );
    assert_eq!(t.complete(&first).await.0, 401);
    assert_eq!(t.complete(&second).await.0, 200);
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Active);
    let (st, me) = t.call("GET", "/me", second["session"].as_str(), None).await;
    assert_eq!(st, 200);
    assert_eq!(me["devices"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn claim_keeps_the_imported_id() {
    let t = start().await;
    // A short imported password and an invite-only gate: a claim skips both checks.
    t.set_policy(|p| p["invite_only"] = json!(true)).await;
    t.gate.import_users(vec![import(
        "legacy_42",
        "Imported@X.com",
        bcrypt_hash("short", bcrypt::Version::TwoY),
    )]).await;
    let (st, r) = t.signup("imported@x.com", "short").await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["user_id"], "legacy_42");
    assert_eq!(t.complete(&r).await.0, 200);
    let (_, me) = t.call("GET", "/me", r["session"].as_str(), None).await;
    assert_eq!(me["id"], "legacy_42");
    assert_eq!(me["name"], "Imported Person", "the imported name is kept");
    assert_eq!(t.gate.account_state("legacy_42").await, AccountState::Active);
    assert!(t
        .gate
        .box_public("legacy_42").await
        .is_some_and(|k| k.len() == crypto::BOX_PUB_LEN));
}

#[tokio::test]
async fn claim_removes_the_import() {
    let t = start().await;
    t.gate.import_users(vec![
        import("imp1", "imported@x.com", argon2_hash(PW)),
        import("imp2", "other@x.com", argon2_hash(PW)),
    ]).await;
    let (_, r) = t.signup("imported@x.com", PW).await;
    assert_eq!(
        t.call("GET", "/admin/imports", None, None).await.1["count"],
        2,
        "kept until complete"
    );
    assert_eq!(t.complete(&r).await.0, 200);
    let (_, list) = t.call("GET", "/admin/imports", None, None).await;
    assert_eq!(list["count"], 1);
    assert_eq!(list["imports"][0]["id"], "imp2");
    let again = t
        .gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    assert_eq!(again.imported, 0, "a claimed account is a user now");
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Active);
}

#[tokio::test]
async fn claimed_user_can_sign_in_normally() {
    let t = start().await;
    t.gate.import_users(vec![import(
        "imp1",
        "imported@x.com",
        bcrypt_hash(PW, bcrypt::Version::TwoA),
    )]).await;
    let (_, r) = t.signup("imported@x.com", PW).await;
    t.complete(&r).await;
    let (st, login) = t.login("imported@x.com", PW).await;
    assert_eq!(st, 200, "{login}");
    assert_eq!(login["user_id"], "imp1");
    assert!(login.get("claim_required").is_none());
    assert_eq!(
        t.call("GET", "/me", login["session"].as_str(), None)
            .await
            .0,
        200
    );
    assert_eq!(t.login("imported@x.com", "a wrong password").await.0, 401);
    // Signing up again is an ordinary conflict, not a claim.
    assert_eq!(t.signup("imported@x.com", PW).await.0, 409);
}

#[tokio::test]
async fn deletion_guard_limits_bulk_deletes() {
    let t = start().await;
    t.set_policy(|p| p["max_deletes_per_hour"] = json!(2)).await;
    let mut ids = vec![];
    for i in 0..3 {
        ids.push(
            t.account(&format!("user{i}@x.com"), "a long enough password")
                .await,
        );
    }
    for id in &ids[..2] {
        assert_eq!(
            t.call("DELETE", &format!("/admin/users/{id}"), None, None)
                .await
                .0,
            200
        );
        assert_eq!(t.gate.account_state(id).await, AccountState::Deleted);
    }
    let (st, r) = t
        .call("DELETE", &format!("/admin/users/{}", ids[2]), None, None)
        .await;
    assert_eq!(st, 429, "{r}");
    assert_eq!(
        t.gate.account_state(&ids[2]).await,
        AccountState::Active,
        "nothing was deleted"
    );
    let (_, ev) = t
        .call("GET", "/admin/events?risk=elevated", None, None)
        .await;
    assert!(
        ev["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["user"] == ids[2].as_str()
                && e["risk"] == "high"
                && e["kind"] == "account_delete_refused"),
        "a refused deletion is a high-risk event: {ev}"
    );
    assert_eq!(
        t.call("DELETE", "/admin/users/no-such-user", None, None)
            .await
            .0,
        404
    );
    t.set_policy(|p| p["max_deletes_per_hour"] = json!(3)).await;
    assert_eq!(
        t.call("DELETE", &format!("/admin/users/{}", ids[2]), None, None)
            .await
            .0,
        200
    );
}

fn col(table: &str, column: &str, state: &str) -> ManifestColumn {
    ManifestColumn {
        table: table.into(),
        column: column.into(),
        logical_type: "text".into(),
        state: state.into(),
        since: 0,
    }
}

fn body_of(gate: &Gate, claim: &Claim) -> ManifestBody {
    let key = crypto::VerifyKey::from_bytes(&unb64(&gate.public_key()).unwrap()).unwrap();
    claim.open(KIND_MANIFEST, &key).expect("signed by the gate")
}

/// L9: whatever it is asked, the gate never signs a manifest that loses a column, moves a state
/// backwards or reuses a version, and what it stored survives a restart.
#[tokio::test]
async fn l9_gate_never_shrinks_the_manifest() {
    let t = start().await;
    let g = &t.gate;
    assert!(g.manifest().await.is_none());

    let v1 = g
        .manifest_advance("p_one", &[col("notes", "body", "locking")]).await
        .unwrap();
    let b1 = body_of(g, &v1);
    assert_eq!(
        (b1.project.as_str(), b1.version, b1.columns.len()),
        ("p_one", 1, 1)
    );
    assert_eq!(g.manifest().await, Some(v1.clone()));

    let v2 = g
        .manifest_advance(
            "p_one",
            &[
                col("notes", "body", "locked"),
                col("notes", "title", "locking"),
            ],
        ).await
        .unwrap();
    let b2 = body_of(g, &v2);
    assert_eq!(b2.version, 2);
    assert_eq!(
        b2.columns
            .iter()
            .map(|c| (c.column.as_str(), c.state.as_str()))
            .collect::<Vec<_>>(),
        [("body", "locked"), ("title", "locking")]
    );

    // A change that names only one column still lists every earlier one.
    let v3 = g
        .manifest_advance("p_one", &[col("notes", "title", "locked")]).await
        .unwrap();
    let b3 = body_of(g, &v3);
    assert_eq!(b3.version, 3);
    assert_eq!(
        b3.columns.len(),
        2,
        "no column is ever dropped from the list"
    );

    let refused: Vec<(&str, Vec<ManifestColumn>)> = vec![
        ("p_one", vec![col("notes", "body", "locking")]), // backwards
        ("p_one", vec![col("notes", "title", "locked")]), // no move at all
        ("p_two", vec![col("other", "c", "locking")]),    // another project
        ("p_one", vec![col("notes", "fresh", "dropped")]), // a new column can't start dropped
        (
            "p_one",
            vec![ManifestColumn {
                logical_type: "integer".into(),
                ..col("notes", "body", "dropped")
            }],
        ), // type change
        ("p_one", vec![]),
    ];
    for (project, changes) in refused {
        assert!(
            g.manifest_advance(project, &changes).await.is_err(),
            "{project} {changes:?}"
        );
        assert_eq!(
            g.manifest().await,
            Some(v3.clone()),
            "the stored claim is unchanged after a refusal"
        );
    }

    // Survives reopening the gate; the next version follows on.
    let reopened = Gate::open(t.cfg.clone()).await.unwrap();
    assert_eq!(reopened.manifest().await, Some(v3.clone()));
    let v4 = reopened
        .manifest_advance("p_one", &[col("notes", "body", "dropped")]).await
        .unwrap();
    let b4 = body_of(&reopened, &v4);
    assert_eq!(b4.version, 4);
    assert_eq!(b4.columns.len(), 2);
    assert_eq!(b4.columns[0].since, b1.columns[0].since, "since is kept");
}

/// Two advances racing from the same version: exactly one version per call, none reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_advances_never_reuse_a_version() {
    let t = start().await;
    t.gate
        .manifest_advance("p", &[col("t", "c0", "locking")]).await
        .unwrap();
    let tasks: Vec<_> = (1..=8)
        .map(|i| {
            let g = t.gate.clone();
            tokio::spawn(async move {
                g.manifest_advance("p", &[col("t", &format!("c{i}"), "locking")])
                    .await
            })
        })
        .collect();
    let mut versions = vec![];
    for task in tasks {
        versions.push(body_of(&t.gate, &task.await.unwrap().unwrap()).version);
    }
    versions.sort();
    assert_eq!(versions, (2..=9).collect::<Vec<_>>());
    assert_eq!(
        body_of(&t.gate, &t.gate.manifest().await.unwrap()).columns.len(),
        9
    );
}

/// SPEC §3 "After restoring a backup": `manifest_skip` signs the same list at the previous
/// version plus `by`, in one transaction, and logs a high-risk event; it never drops a column
/// or moves a state, and `advance` follows on from the new version.
#[tokio::test]
async fn manifest_skip_jumps_the_version_and_keeps_the_list() {
    let t = start().await;
    let g = &t.gate;
    assert!(g.manifest_skip("p_one", 5).await.is_err(), "nothing to skip from");
    g.manifest_advance("p_one", &[col("notes", "body", "locking")]).await
        .unwrap();
    let v2 = g
        .manifest_advance(
            "p_one",
            &[
                col("notes", "body", "locked"),
                col("notes", "title", "locking"),
            ],
        ).await
        .unwrap();
    let b2 = body_of(g, &v2);

    let skipped = g.manifest_skip("p_one", 1_000).await.unwrap();
    let b = body_of(g, &skipped);
    assert_eq!(b.version, 1_002);
    assert_eq!(b.project, "p_one");
    assert_eq!(b.columns, b2.columns, "the same list, unchanged");
    assert_eq!(g.manifest().await, Some(skipped.clone()));

    for (project, by) in [("p_one", 0), ("p_one", 1_000_001), ("p_two", 1)] {
        assert!(g.manifest_skip(project, by).await.is_err(), "{project} {by}");
        assert_eq!(
            g.manifest().await,
            Some(skipped.clone()),
            "unchanged after a refusal"
        );
    }
    let next = g
        .manifest_advance("p_one", &[col("notes", "title", "locked")]).await
        .unwrap();
    assert_eq!(body_of(g, &next).version, 1_003);

    let (_, ev) = t
        .call("GET", "/admin/events?risk=elevated", None, None)
        .await;
    let logged: Vec<&Value> = ev["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "manifest_skipped")
        .collect();
    assert_eq!(logged.len(), 1, "{ev}");
    assert_eq!(logged[0]["risk"], "high");
    assert_eq!(
        logged[0]["detail"],
        json!({ "project": "p_one", "from": 2, "to": 1_002 })
    );
}

/// `GET /admin/users?q&limit&offset` returns `{users, total}`: `total` counts every match,
/// `limit` is at most 500 (SPEC §7 item 13).
#[tokio::test]
async fn admin_users_pages_and_counts() {
    let t = start().await;
    for i in 0..5 {
        t.account(&format!("user{i}@x.com"), "a long enough password")
            .await;
    }
    t.account("other@y.com", "a long enough password").await;
    let get = |q: &'static str| t.call("GET", q, None, None);
    let (st, all) = get("/admin/users").await;
    assert_eq!(st, 200, "{all}");
    assert_eq!(all["total"], 6);
    assert_eq!(all["users"].as_array().unwrap().len(), 6);

    let (_, page) = get("/admin/users?q=x.com&limit=2").await;
    assert_eq!(page["total"], 5, "total counts every match, not the page");
    assert_eq!(page["users"].as_array().unwrap().len(), 2);
    let (_, rest) = get("/admin/users?q=x.com&limit=2&offset=4").await;
    assert_eq!(rest["total"], 5);
    assert_eq!(rest["users"].as_array().unwrap().len(), 1);
    let mut seen: Vec<Value> = vec![];
    for offset in [0, 2, 4] {
        let (_, p) = t
            .call(
                "GET",
                &format!("/admin/users?q=x.com&limit=2&offset={offset}"),
                None,
                None,
            )
            .await;
        seen.extend(
            p["users"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| u["id"].clone()),
        );
    }
    seen.sort_by_key(|v| v.to_string());
    seen.dedup();
    assert_eq!(seen.len(), 5, "pages do not overlap");
    // Out-of-range values are clamped, not refused.
    let (st, big) = get("/admin/users?limit=100000").await;
    assert_eq!((st, big["total"].clone()), (200, json!(6)));
}

/// Known minors: `GET /admin/policy` never shows a deletion limit above the operator's
/// ceiling; a negative ceiling is refused at start; a policy update keeps every field the
/// request leaves out.
#[tokio::test]
async fn policy_reads_are_capped_and_updates_keep_omitted_fields() {
    let t = start().await;
    t.set_policy(|p| {
        p["session_hours"] = json!(12);
        p["invite_only"] = json!(true);
    })
    .await;
    let (st, r) = t
        .call(
            "PUT",
            "/admin/policy",
            None,
            Some(json!({ "offline_grace_minutes": 5 })),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let (_, p) = t.call("GET", "/admin/policy", None, None).await;
    assert_eq!(p["offline_grace_minutes"], 5);
    assert_eq!(p["session_hours"], 12, "kept");
    assert_eq!(p["invite_only"], true, "kept");
    assert_eq!(p["max_deletes_per_hour"], 20);

    // The operator lowers the ceiling: the stored 20 reads as the ceiling.
    let lowered = Gate::open(GateConfig {
        max_deletes_ceiling: 5,
        ..t.cfg.clone()
    })
    .await
    .unwrap();
    let app = axum::Router::new().nest("/gate/v1", lowered.router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let p: Value = t
        .http
        .get(format!("{base}/admin/policy"))
        .header("x-admin-token", ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    server.abort();
    assert_eq!(p["max_deletes_per_hour"], 5);

    assert!(Gate::open(GateConfig {
        max_deletes_ceiling: -1,
        ..t.cfg.clone()
    })
    .await
    .is_err());
}

/// The clean-up of unfinished sign-ups removes an unfinished claim's account but keeps its
/// import, which can then be claimed again (review M7).
#[tokio::test]
async fn sweeping_an_unfinished_claim_keeps_the_import() {
    let t = start().await;
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    let (st, first) = t.signup("imported@x.com", PW).await;
    assert_eq!(st, 200, "{first}");
    let db = t.db.client().await;
    db.batch_execute("UPDATE users SET created = created - 25 * 3600000 WHERE id='imp1'")
        .await
        .unwrap();
    t.gate.remove_unfinished_signups().await.unwrap();
    let r = db
        .query_one(
            "SELECT (SELECT COUNT(*) FROM users WHERE id='imp1'), (SELECT COUNT(*) FROM imports WHERE id='imp1' AND deleted IS NULL)",
            &[],
        )
        .await
        .unwrap();
    let left: (i64, i64) = (r.get(0), r.get(1));
    assert_eq!(left, (0, 1), "the account went, the import stayed");
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Imported);
    assert_eq!(t.complete(&first).await.0, 401, "its session went too");
    let (st, second) = t.signup("imported@x.com", PW).await;
    assert_eq!(st, 200, "{second}");
    assert_eq!(t.complete(&second).await.0, 200);
    assert_eq!(t.gate.account_state("imp1").await, AccountState::Active);
}

/// The sdk's `unconfirmed` outcome when `/signup/complete` never got through (SPEC §7 item 10),
/// at the gate: signing in does not finish the account, and signing up again with the same
/// password does, for an ordinary sign-up and for a claim (review M7; the sdk is being
/// rewritten, so this is covered here).
#[tokio::test]
async fn an_unconfirmed_signup_is_finished_by_signing_up_again() {
    let t = start().await;
    t.gate
        .import_users(vec![import("imp1", "imported@x.com", argon2_hash(PW))]).await;
    let ordinary = "a long enough password";
    for (email, password) in [("alice@x.com", ordinary), ("imported@x.com", PW)] {
        let (st, lost) = t.signup(email, password).await;
        assert_eq!(st, 200, "{lost}");
        // The client never heard back from `/signup/complete`; the person signs in.
        let (st, r) = t.login(email, password).await;
        match email {
            "alice@x.com" => assert_eq!(
                (st, r),
                (401, json!({ "error": "email or password is incorrect" }))
            ),
            _ => assert_eq!((st, r), (200, json!({ "claim_required": true }))),
        }
        // Then signs up again with the same password: that account works.
        let (st, again) = t.signup(email, password).await;
        assert_eq!(st, 200, "{again}");
        assert_eq!(t.complete(&again).await.0, 200);
        assert_eq!(t.complete(&lost).await.0, 401, "the lost attempt is gone");
        let (st, r) = t.login(email, password).await;
        assert_eq!(st, 200, "{r}");
        assert_eq!(r["user_id"], again["user_id"]);
    }
}
