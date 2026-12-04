//! The Key Gate's storage in Postgres (`docs/db/SPEC.md` §6): a sign-up, sign-in, device and
//! session round trip; no access to `hs_gate` for any other role; no key half usable without the
//! master key in a dump; and the one-time move of a `gate.db` from the SQLite releases.
//!
//! `tests/fixtures/gate-v3.db` was written by the last SQLite release (commit 8b20b1b) with
//! `tests/fixtures/make_fixture.rs.txt`; `gate-v3.json` holds what its users know (passwords,
//! device keys, sessions) and the gate secrets it handed out, to check against after the move.

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UnlockProof, UserKeys, KIND_DIRECTORY, KIND_UNLOCK};
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::test_util::{TestDb, ADMIN_TOKEN};
use haystash_gate::{migrate, AccountState, Gate, GateOptions};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const PW: &str = "a long enough password";

struct Served {
    gate: Arc<Gate>,
    base: String,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn serve(gate: Arc<Gate>) -> Served {
    gate.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Served { gate, base, server }
}

impl Served {
    async fn call(&self, method: &str, path: &str, auth: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let mut req = reqwest::Client::new().request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(s) = auth {
            req = req.header("authorization", format!("Bearer {s}"));
        }
        if path.starts_with("/admin") {
            req = req.header("x-admin-token", ADMIN_TOKEN);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// A finished account: (user id, device id, device key, the sign-up's answer).
    async fn account(&self, email: &str) -> (String, String, SigningKey, Value) {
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
                Some(json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                    "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                    "device": { "name": "first", "key": b64(device.public()) } })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let (st, c) = self
            .call(
                "POST",
                "/signup/complete",
                r["session"].as_str(),
                Some(json!({ "device_id": r["device_id"], "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
            )
            .await;
        assert_eq!(st, 200, "{c}");
        (
            r["user_id"].as_str().unwrap().into(),
            r["device_id"].as_str().unwrap().into(),
            device,
            r,
        )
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

    async fn unlock(&self, user: &str, device: &str, key: &SigningKey, session: &str) -> (u16, Value) {
        let proof = Claim::sign(
            key,
            KIND_UNLOCK,
            &UnlockProof {
                user: user.into(),
                device: device.into(),
                ts: now_ms(),
            },
        );
        self.call(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": device, "proof": proof })),
        )
        .await
    }
}

/// A tree head signed by `gate`'s log key, opened.
fn head(gate: &Gate, c: &Claim) -> haystash_core::kt::TreeHead {
    let key = crypto::VerifyKey::from_bytes(&unb64(&gate.public_key()).unwrap()).unwrap();
    haystash_core::kt::open_head(c, &key).expect("signed by the gate")
}

async fn count(db: &TestDb, sql: &str) -> i64 {
    db.client().await.query_one(sql, &[]).await.unwrap().get(0)
}

#[tokio::test]
async fn signup_signin_device_session_round_trip_on_postgres() {
    let db = TestDb::create();
    let cfg = db.config();
    let t = serve(Gate::open(cfg.clone()).await.unwrap()).await;
    let (user, device, key, signup) = t.account("ada@x.com").await;

    let (st, r) = t.login("ada@x.com", PW).await;
    assert_eq!(st, 200, "{r}");
    let session = r["session"].as_str().unwrap().to_string();
    let (st, u) = t.unlock(&user, &device, &key, &session).await;
    assert_eq!(st, 200, "{u}");
    assert_eq!(u["gate_secret"], signup["device_gate_secret"]);
    let (st, me) = t.call("GET", "/me", Some(&session), None).await;
    assert_eq!(st, 200, "{me}");
    assert_eq!(me["devices"][0]["unlocks"], 1);
    assert_eq!(t.gate.account_state(&user).await, AccountState::Active);

    // Everything is in Postgres: a gate opened again on the same database (another pool, the
    // same master key) knows the session, the device and the transparency log.
    let sth = t.gate.sth();
    drop(t);
    let again = serve(Gate::open(cfg).await.unwrap()).await;
    let (st, me) = again.call("GET", "/me", Some(&session), None).await;
    assert_eq!(st, 200, "{me}");
    let (st, u) = again.unlock(&user, &device, &key, &session).await;
    assert_eq!(st, 200, "{u}");
    assert_eq!(u["gate_secret"], signup["device_gate_secret"]);
    let (before, after) = (head(&again.gate, &sth), head(&again.gate, &again.gate.sth()));
    assert_eq!((before.size, before.root), (after.size, after.root), "the same tree");
    let (st, ev) = again.call("GET", "/events", Some(&session), None).await;
    assert_eq!(st, 200, "{ev}");
    let kinds: Vec<&str> = ev["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["account_created", "unlock", "unlock"]);
    // A wrong password is still refused, and the stored rows live in hs_gate.
    assert_eq!(again.login("ada@x.com", "not the password").await.0, 401);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.users").await, 1);
}

#[tokio::test]
async fn api_roles_cannot_read_hs_gate() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    t.account("ada@x.com").await;
    let role = format!("hs_test_api_{}", b64(&crypto::random::<6>()).to_lowercase().replace(['-', '_'], "x"));
    let c = db.client().await;
    // A role as the server makes its API roles: it may use the public schema, nothing else.
    c.batch_execute(&format!(
        "CREATE ROLE {role} NOLOGIN; GRANT USAGE ON SCHEMA public TO {role}; GRANT {role} TO CURRENT_USER;"
    ))
    .await
    .unwrap();
    let mut refused = vec![];
    for sql in [
        "SELECT * FROM hs_gate.users",
        "SELECT * FROM hs_gate.devices",
        "SELECT * FROM hs_gate.sessions",
        "SELECT * FROM hs_gate.meta",
        "INSERT INTO hs_gate.policy(k, v) VALUES('policy', '{}')",
    ] {
        c.batch_execute(&format!("BEGIN; SET LOCAL ROLE {role};"))
            .await
            .unwrap();
        let e = c.batch_execute(sql).await.expect_err(sql);
        refused.push(e.as_db_error().unwrap().message().to_string());
        c.batch_execute("ROLLBACK").await.unwrap();
    }
    c.batch_execute(&format!("REVOKE {role} FROM CURRENT_USER; DROP OWNED BY {role}; DROP ROLE {role};"))
        .await
        .unwrap();
    for m in refused {
        assert!(m.contains("permission denied"), "{m}");
    }
    // Nobody but the owner holds any right on the schema (PUBLIC included: an empty grantee).
    let row = c
        .query_one(
            "SELECT COALESCE(nspacl::text, ''), current_user::text FROM pg_namespace WHERE nspname='hs_gate'",
            &[],
        )
        .await
        .unwrap();
    let (acl, owner): (String, String) = (row.get(0), row.get(1));
    for entry in acl.trim_matches(['{', '}']).split(',').filter(|e| !e.is_empty()) {
        let grantee = entry.split('=').next().unwrap();
        assert_eq!(grantee, owner, "{acl}");
    }
}

/// Every way `secret` could be written into a dump: raw, hex (as `bytea` is dumped), and base64
/// in both alphabets, with and without padding.
fn spellings(secret: &[u8]) -> Vec<String> {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let url = b64(secret);
    let std = url.replace('-', "+").replace('_', "/");
    let padded = match std.len() % 4 {
        0 => std.clone(),
        n => format!("{std}{}", "=".repeat(4 - n)),
    };
    vec![
        String::from_utf8_lossy(secret).into_owned(),
        hex.clone(),
        hex.to_uppercase(),
        url,
        std,
        padded,
    ]
}

#[tokio::test]
async fn dump_holds_no_key_half_without_master_key() {
    let db = TestDb::create();
    let cfg = db.config();
    let master = cfg.master_key;
    let t = serve(Gate::open(cfg).await.unwrap()).await;
    let (_, _, _, signup) = t.account("ada@x.com").await;
    let device_half = unb64(signup["device_gate_secret"].as_str().unwrap()).unwrap();
    let recovery_half = unb64(signup["recovery_gate_secret"].as_str().unwrap()).unwrap();
    // A replaced recovery half is only ever stored sealed too (`/recovery/new` hands one out).
    let out = std::process::Command::new("pg_dump")
        .arg("--no-owner")
        .arg(&db.url)
        .output()
        .expect("pg_dump");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let dump = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(dump.contains("hs_gate.users"), "the dump has the gate's tables");
    assert!(dump.contains("ada@x.com"), "and its rows");
    for (what, secret) in [
        ("device key half", device_half.as_slice()),
        ("recovery key half", recovery_half.as_slice()),
        ("master key", master.as_slice()),
    ] {
        for s in spellings(secret) {
            assert!(!dump.contains(&s), "the dump holds the {what} as {s}");
        }
    }
}

/// The fixture, copied into a directory of its own.
struct Fixture {
    dir: PathBuf,
    facts: Value,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn copy() -> Fixture {
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let dir = std::env::temp_dir().join(format!("gate-migrate-{}", b64(&crypto::random::<9>())));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(here.join("gate-v3.db"), dir.join("gate.db")).unwrap();
        let facts = serde_json::from_slice(&std::fs::read(here.join("gate-v3.json")).unwrap()).unwrap();
        Fixture { dir, facts }
    }

    fn master(&self) -> [u8; 32] {
        unb64(self.facts["master"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn db(&self) -> PathBuf {
        self.dir.join("gate.db")
    }
}

#[tokio::test]
async fn migrate_from_sqlite_keeps_everything() {
    let f = Fixture::copy();
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    cfg.admin_token = "admin-token".into();
    let gate = Gate::open_with(cfg.clone(), GateOptions::default()).await.unwrap();
    let report = migrate::upgrade_from_file(&f.db(), &gate)
        .await
        .unwrap()
        .expect("it moved the file");
    assert!(!report.sessions_dropped);
    let rows = |t: &str| report.rows.iter().find(|(n, _)| n == t).unwrap().1;
    assert_eq!(
        (rows("users"), rows("devices"), rows("sessions"), rows("kt"), rows("manifest"), rows("tickets")),
        (2, 2, 4, 2, 1, 2)
    );
    assert!(!f.db().exists(), "gate.db is set aside");
    assert!(f.dir.join("gate.db.migrated").exists());
    // Run again (the next start): nothing left to move.
    assert_eq!(migrate::upgrade_from_file(&f.db(), &gate).await.unwrap(), None);

    let t = serve(gate).await;
    let ada = &f.facts["ada"];
    let s = |k: &str| ada[k].as_str().unwrap().to_string();
    // The session ada had keeps working, and so do her password and her device.
    let (st, me) = t.call("GET", "/me", Some(&s("session")), None).await;
    assert_eq!(st, 200, "{me}");
    assert_eq!(me["email"], "ada@x.com");
    let (st, r) = t.login(&s("email"), &s("password")).await;
    assert_eq!(st, 200, "{r}");
    let fresh = r["session"].as_str().unwrap().to_string();
    let seed: [u8; 32] = unb64(&s("device_seed")).unwrap().try_into().unwrap();
    let (st, u) = t
        .unlock(&s("user_id"), &s("device_id"), &SigningKey::from_seed(&seed), &fresh)
        .await;
    assert_eq!(st, 200, "{u}");
    assert_eq!(u["gate_secret"], ada["device_gate_secret"], "the same gate half");
    let (st, r) = t.call("POST", "/recover", Some(&fresh), None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r["recovery_gate_secret"], ada["recovery_gate_secret"]);

    // The manifest, the transparency log, the policy, the import and the tickets.
    let m = t.gate.manifest().await.expect("the manifest moved");
    assert_eq!(m, serde_json::from_value::<Claim>(manifest_of(&db).await).unwrap());
    let sth: Claim = serde_json::from_value(f.facts["sth"].clone()).unwrap();
    let (before, after) = (head(&t.gate, &sth), head(&t.gate, &t.gate.sth()));
    assert_eq!((before.size, before.root), (after.size, after.root), "the same tree");
    assert_eq!(before.size, 2);
    let (st, d) = t
        .call("GET", "/directory?email=bob@x.com", Some(&fresh), None)
        .await;
    assert_eq!(st, 200, "{d}");
    assert!(d["kt"]["inclusion"].is_array(), "{d}");
    assert_eq!(t.gate.policy().await.max_unlocks_per_minute, 25);
    assert_eq!(
        t.gate.account_state(f.facts["imported"].as_str().unwrap()).await,
        AccountState::Imported
    );
    assert_eq!(
        t.gate.account_state(f.facts["external"].as_str().unwrap()).await,
        AccountState::Imported
    );
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.tickets").await, 2);
    // The access log goes on from where it was: the chain still links, numbers grow.
    let (st, ev) = t.call("GET", "/events", Some(&fresh), None).await;
    assert_eq!(st, 200, "{ev}");
    let events = ev["events"].as_array().unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e["kind"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["account_created", "unlock", "unlock", "recovery_started"]);
    assert!(events[2]["seq"].as_i64() > events[1]["seq"].as_i64());
    let mut prev = String::new();
    for e in events {
        let hash = haystash_core::custody::event_hash(
            &prev,
            &s("user_id"),
            e["kind"].as_str().unwrap(),
            e["detail_raw"].as_str().unwrap(),
            e["at"].as_u64().unwrap(),
        );
        assert_eq!(e["hash"], hash.as_str(), "the chain links");
        prev = hash;
    }
    // Mail numbers go on after the moved one.
    let bob = &f.facts["bob"];
    let (st, r) = t
        .call(
            "POST",
            "/mailbox",
            Some(&fresh),
            Some(json!({ "to": bob["user_id"], "kind": "again", "blob": b64(b"sealed") })),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = t.call("GET", "/mailbox?since=0", bob["session"].as_str(), None).await;
    assert_eq!(st, 200, "{r}");
    let seqs: Vec<i64> = r["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["seq"].as_i64().unwrap())
        .collect();
    assert_eq!(seqs.len(), 2);
    assert!(seqs[1] > seqs[0], "{seqs:?}");
}

async fn manifest_of(db: &TestDb) -> Value {
    let text: String = db
        .client()
        .await
        .query_one("SELECT claim FROM manifest ORDER BY version DESC LIMIT 1", &[])
        .await
        .unwrap()
        .get(0);
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn migrate_refuses_when_hs_gate_has_users() {
    let f = Fixture::copy();
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let t = serve(Gate::open(cfg).await.unwrap()).await;
    t.account("someone@x.com").await;
    let e = migrate::from_sqlite(&f.db(), &t.gate).await.unwrap_err();
    assert!(e.to_string().contains("already holds data"), "{e}");
    // The server's upgrade step refuses too, and leaves the file where it was.
    assert!(migrate::upgrade_from_file(&f.db(), &t.gate).await.is_err());
    assert!(f.db().exists());
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.users").await, 1);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.kt").await, 1);
}

/// A file that cannot be moved whole is not moved at all: one bad value in the last rows of
/// a late table, and Postgres keeps none of the rows copied before it.
#[tokio::test]
async fn a_migration_that_fails_leaves_nothing_behind() {
    let f = Fixture::copy();
    {
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute("UPDATE tickets SET expires='soon'", []).unwrap();
    }
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let gate = Gate::open(cfg).await.unwrap();
    let e = migrate::upgrade_from_file(&f.db(), &gate).await.unwrap_err();
    assert!(format!("{e:#}").contains("tickets"), "{e:#}");
    assert!(f.db().exists(), "the file stays");
    for table in ["users", "devices", "sessions", "events", "kt", "manifest", "tickets", "imports"] {
        assert_eq!(
            count(&db, &format!("SELECT COUNT(*) FROM hs_gate.{table}")).await,
            0,
            "{table}"
        );
    }
}

/// A `gate.db` from before device-bound sessions (no `sessions.device_id`): its sessions are
/// not moved (they belong to no device, so revoking a device could not end them; that release's
/// own upgrade ended them too, SPEC §7 item 11), and everything else is.
#[tokio::test]
async fn sessions_from_before_device_sessions_end_with_the_move() {
    let f = Fixture::copy();
    {
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute_batch("DROP INDEX sessions_device; ALTER TABLE sessions DROP COLUMN device_id;")
            .unwrap();
    }
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let t = serve(Gate::open(cfg).await.unwrap()).await;
    let report = migrate::upgrade_from_file(&f.db(), &t.gate)
        .await
        .unwrap()
        .unwrap();
    assert!(report.sessions_dropped);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.sessions").await, 0);
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.users").await, 2);
    let ada = &f.facts["ada"];
    let (st, r) = t.call("GET", "/me", ada["session"].as_str(), None).await;
    assert_eq!((st, r["code"].as_str()), (401, Some("session_expired")));
    let (st, r) = t
        .login(ada["email"].as_str().unwrap(), ada["password"].as_str().unwrap())
        .await;
    assert_eq!(st, 200, "{r}");
}

/// The master key never enters Postgres, so the schema could be opened with another one, which
/// opens none of its secrets: the gate refuses to start instead. A `gate.db` is not moved with
/// a master key its secrets were not sealed under.
#[tokio::test]
async fn another_master_key_is_refused() {
    let db = TestDb::create();
    let cfg = db.config();
    let t = serve(Gate::open(cfg.clone()).await.unwrap()).await;
    t.account("ada@x.com").await;
    drop(t);
    let mut other = cfg.clone();
    other.master_key = crypto::random::<32>();
    let e = Gate::open(other).await.err().expect("refused");
    assert!(e.to_string().contains("master key does not match"), "{e}");
    assert!(Gate::open(cfg).await.is_ok(), "the right key still opens it");

    let f = Fixture::copy();
    let fresh = TestDb::create();
    let gate = Gate::open(fresh.config()).await.unwrap(); // a random master key
    let e = migrate::upgrade_from_file(&f.db(), &gate).await.unwrap_err();
    assert!(format!("{e:#}").contains("not the one gate.db's secrets are sealed under"), "{e:#}");
    assert!(f.db().exists());
    assert_eq!(count(&fresh, "SELECT COUNT(*) FROM hs_gate.users").await, 0);
}
