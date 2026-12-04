//! What SQL access to the project's database can no longer do to the Key Gate's rows
//! (`docs/db/SECURITY.md`, "Database administrator"): every row that grants power carries a MAC
//! under a key derived from the master key, which never enters Postgres; tokens are stored as
//! keyed hashes; passwords are sealed; the signed manifest cannot be rolled back past the anchor
//! kept outside Postgres. Also: input with NUL characters, a busy database, and the schema's
//! owner and rights.

mod common;

use common::*;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::encoding::b64;
use haystash_core::locked::ManifestColumn;
use haystash_gate::anchor::{FileAnchor, MemoryAnchor};
use haystash_gate::test_util::TestDb;
use haystash_gate::{migrate, Gate, ImportUser, ManifestAnchor};
use serde_json::json;

const P: &str = "p_TESTPROJECT0000";

fn col(state: &str) -> Vec<ManifestColumn> {
    vec![ManifestColumn {
        table: "notes".into(),
        column: "body".into(),
        logical_type: "text".into(),
        state: state.into(),
        since: 0,
    }]
}

async fn sql(db: &TestDb, statement: &str) -> u64 {
    db.client().await.execute(statement, &[]).await.unwrap()
}

/// 1a. Deleting the newest manifest rows in SQL would make the server treat a locked column as
/// open (older versions are validly signed). The anchor outside Postgres remembers the newest
/// version: the running gate and a restarted one refuse the older list.
#[tokio::test]
async fn a_manifest_rolled_back_in_sql_is_refused() {
    let db = TestDb::create();
    let cfg = db.config();
    let gate = Gate::open(cfg.clone()).await.unwrap();
    gate.manifest_advance(P, &col("locking")).await.unwrap();
    let v2 = gate.manifest_advance(P, &col("locked")).await.unwrap();
    assert_eq!(gate.latest_manifest().await.unwrap(), Some(v2.clone()));
    assert_eq!(cfg.manifest_anchor.load().await.unwrap().unwrap().0, 2);

    sql(&db, "DELETE FROM manifest WHERE version = 2").await;
    let e = gate.latest_manifest().await.unwrap_err();
    assert!(format!("{e:#}").contains("anchor"), "{e:#}");
    assert_eq!(gate.manifest().await, None, "nothing is served");
    assert!(gate.manifest_advance(P, &col("locked")).await.is_err());
    drop(gate);
    let e = Gate::open(cfg.clone()).await.err().expect("refused");
    assert!(format!("{e:#}").contains("manifest"), "{e:#}");

    // Every row gone is refused too; the anchor's version is restored and all is well again.
    sql(&db, "DELETE FROM manifest").await;
    assert!(Gate::open(cfg.clone()).await.is_err());
    let fresh = TestDb::create();
    let mut other = fresh.config();
    other.master_key = cfg.master_key;
    let g2 = Gate::open(other).await.unwrap();
    assert_eq!(g2.latest_manifest().await.unwrap(), None);
}

/// The anchor a self-hosted server keeps: a file in the data directory, mode 0600, replaced
/// whole.
#[tokio::test]
async fn the_file_anchor_keeps_the_newest_version() {
    let dir = std::env::temp_dir().join(format!("gate-anchor-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let a = FileAnchor::new(dir.join("manifest.anchor"));
    assert_eq!(a.load().await.unwrap(), None);
    a.store(3, "abc").await.unwrap();
    assert_eq!(a.load().await.unwrap(), Some((3, "abc".to_string())));
    a.store(4, "def").await.unwrap();
    assert_eq!(a.load().await.unwrap(), Some((4, "def".to_string())));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("manifest.anchor")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    std::fs::write(dir.join("manifest.anchor"), "garbage").unwrap();
    assert!(a.load().await.is_err(), "a damaged anchor is an error, not none");
    let _ = std::fs::remove_dir_all(&dir);
    let m = MemoryAnchor::default();
    m.store(1, "x").await.unwrap();
    assert_eq!(m.load().await.unwrap(), Some((1, "x".to_string())));
}

/// 1b. Sessions and tickets are stored as keyed hashes: a row written in SQL for a token of the
/// writer's choosing signs nobody in, and a session row moved to another user is refused.
#[tokio::test]
async fn session_and_ticket_rows_written_in_sql_sign_nobody_in() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    let (ada, _, _, _) = t.account("ada@x.com").await;
    let (_, _, _, eve) = t.account("eve@x.com").await;
    let eve_session = eve["session"].as_str().unwrap();

    let token = b64(&crypto::random::<32>());
    let c = db.client().await;
    c.execute(
        "INSERT INTO sessions(hash, user_id, created, expires) VALUES($1, $2, 0, 9999999999999)",
        &[&crypto::sha256(token.as_bytes()).to_vec(), &ada],
    )
    .await
    .unwrap();
    let (st, r) = t.call("GET", "/me", Some(&token), None).await;
    assert_eq!(st, 401, "{r}");

    c.execute(
        "INSERT INTO tickets(hash, user_id, kind, expires, created) VALUES($1, $2, 'signin', 9999999999999, 0)",
        &[&crypto::sha256(token.as_bytes()).to_vec(), &ada],
    )
    .await
    .unwrap();
    let (st, r) = t.call("POST", "/ticket", None, Some(json!({ "ticket": token }))).await;
    assert_eq!(st, 401, "{r}");

    // Eve's own session, moved to Ada.
    let (st, _) = t.call("GET", "/me", Some(eve_session), None).await;
    assert_eq!(st, 200);
    c.execute("UPDATE sessions SET user_id=$1 WHERE user_id<>$1", &[&ada])
        .await
        .unwrap();
    let (st, r) = t.call("GET", "/me", Some(eve_session), None).await;
    assert_ne!(st, 200, "{r}");
    assert_ne!(r["id"], ada.as_str());
}

/// 1c. A device key swapped in SQL, a suspended account set active again, a policy loosened:
/// each is refused, not acted on.
#[tokio::test]
async fn rows_that_grant_power_changed_in_sql_are_refused() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    let (ada, device, _, signup) = t.account("ada@x.com").await;

    // A device key of the writer's own: it would release Ada's device half.
    let mine = SigningKey::generate();
    let (st, r) = t.login("ada@x.com", PW).await;
    assert_eq!(st, 200, "{r}");
    let session = r["session"].as_str().unwrap().to_string();
    db.client()
        .await
        .execute("UPDATE devices SET sign_pub=$1 WHERE id=$2", &[&b64(mine.public()), &device])
        .await
        .unwrap();
    let (st, r) = t.unlock(&ada, &device, &mine, &session).await;
    assert_ne!(st, 200, "{r}");
    assert_ne!(r["gate_secret"], signup["device_gate_secret"]);

    // A suspended account made active again in SQL does not sign in.
    let (_, _, _, _) = t.account("bob@x.com").await;
    let bob: String = db
        .client()
        .await
        .query_one("SELECT id FROM users WHERE email='bob@x.com'", &[])
        .await
        .unwrap()
        .get(0);
    let (st, _) = t.call("POST", &format!("/admin/users/{bob}/suspend"), None, None).await;
    assert_eq!(st, 200);
    assert_eq!(t.login("bob@x.com", PW).await.0, 403);
    sql(&db, "UPDATE users SET status='active' WHERE email='bob@x.com'").await;
    assert_ne!(t.login("bob@x.com", PW).await.0, 200);

    // A policy loosened in SQL is not used.
    let (st, p) = t.call("GET", "/admin/policy", None, None).await;
    assert_eq!(st, 200);
    let mut p = p;
    p["max_unlocks_per_minute"] = json!(1);
    assert_eq!(t.call("PUT", "/admin/policy", None, Some(p.clone())).await.0, 200);
    p["max_unlocks_per_minute"] = json!(1000);
    db.client()
        .await
        .execute("UPDATE policy SET v=$1", &[&p.to_string()])
        .await
        .unwrap();
    let (st, r) = t.call("GET", "/admin/policy", None, None).await;
    assert_ne!(st, 200, "{r}");
}

/// 1d. The access log: an entry rewritten in SQL, with the public chain hashed again to match,
/// is refused when the log is read (the gate would otherwise sign its head).
#[tokio::test]
async fn an_access_log_rewritten_in_sql_is_refused() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    let (ada, _, _, signup) = t.account("ada@x.com").await;
    let session = signup["session"].as_str().unwrap();
    let (st, ev) = t.call("GET", "/events", Some(session), None).await;
    assert_eq!(st, 200, "{ev}");
    let c = db.client().await;
    let rows = c
        .query("SELECT seq, kind, detail, at FROM events WHERE user_id=$1 ORDER BY seq", &[&ada])
        .await
        .unwrap();
    let mut prev = String::new();
    for r in rows {
        let (seq, kind, at): (i64, String, i64) = (r.get(0), r.get(1), r.get(3));
        let detail = "{\"rewritten\":true}";
        let hash = haystash_core::custody::event_hash(&prev, &ada, &kind, detail, at as u64);
        c.execute("UPDATE events SET detail=$2, hash=$3 WHERE seq=$1", &[&seq, &detail, &hash])
            .await
            .unwrap();
        prev = hash;
    }
    let (st, r) = t.call("GET", "/events", Some(session), None).await;
    assert_ne!(st, 200, "{r}");
}

/// 2. Password hashes (the gate's own and imported ones) are sealed under the master key, and
/// invite codes are stored as keyed hashes: a copy of the database shows none of them.
#[tokio::test]
async fn passwords_and_invite_codes_are_not_stored_readable() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    t.account("ada@x.com").await;
    let bcrypt = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    let report = t
        .gate
        .import_users(vec![ImportUser {
            id: "imp1".into(),
            email: Some("imp@x.com".into()),
            name: None,
            password_hash: Some(bcrypt.into()),
            ..Default::default()
        }])
        .await;
    assert_eq!(report.imported, 1, "{:?}", report.skipped);
    let (st, inv) = t
        .call("POST", "/admin/invites", None, Some(json!({ "email": "c@x.com", "name": "C" })))
        .await;
    assert_eq!(st, 200, "{inv}");
    let code = inv["code"].as_str().unwrap();

    let c = db.client().await;
    let pw: String = c.query_one("SELECT pw FROM users", &[]).await.unwrap().get(0);
    assert!(!pw.contains("argon2"), "{pw}");
    let pw: String = c.query_one("SELECT pw FROM imports", &[]).await.unwrap().get(0);
    assert!(!pw.contains("$2b$") && !pw.contains("29K3EsX8"), "{pw}");
    let stored: String = c.query_one("SELECT code FROM invites", &[]).await.unwrap().get(0);
    assert_ne!(stored, code);
    assert!(!stored.contains(code));
    // All still work.
    assert_eq!(t.login("ada@x.com", PW).await.0, 200);
    let (st, r) = t.login("imp@x.com", "an imported password").await;
    assert_eq!((st, r["claim_required"].as_bool()), (200, Some(true)), "{r}");
}

/// 3. A sign-up whose request ended after its transaction committed but before the in-memory
/// transparency log caught up must not break every later sign-up.
#[tokio::test]
async fn a_missed_transparency_leaf_does_not_break_sign_ups() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    t.account("ada@x.com").await;
    t.gate.forget_last_kt_leaf();
    t.account("bob@x.com").await;
    t.account("cat@x.com").await;
    let key = crypto::VerifyKey::from_bytes(&haystash_core::encoding::unb64(&t.gate.public_key()).unwrap()).unwrap();
    let head = haystash_core::kt::open_head(&t.gate.sth(), &key).unwrap();
    assert_eq!(head.size, 3);
}

/// 4. Postgres cannot store NUL in text: input that holds one is refused with 400, never 500.
#[tokio::test]
async fn nul_characters_are_refused_as_bad_input() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    let (st, r) = t
        .call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": "a\u{0}@x.com", "password": PW })),
        )
        .await;
    assert_eq!(st, 400, "{r}");
    let (st, r) = t
        .call("POST", "/admin/invites", None, Some(json!({ "email": "c@x.com", "name": "C\u{0}" })))
        .await;
    assert_eq!(st, 400, "{r}");
    let report = t
        .gate
        .import_users(vec![ImportUser {
            id: "imp1".into(),
            email: Some("imp@x.com".into()),
            name: Some("I\u{0}".into()),
            password_hash: None,
            external: true,
        }])
        .await;
    assert_eq!(report.imported, 0);
    assert!(report.skipped[0].1.contains("NUL"), "{:?}", report.skipped);
}

/// 4. A `gate.db` from the SQLite releases may hold NUL characters: in a name they are dropped;
/// anywhere else the move stops naming the table, column and row (never the value).
#[tokio::test]
async fn the_move_drops_nul_in_names_and_names_any_other() {
    let f = Fixture::copy();
    let ada = f.facts["ada"]["user_id"].as_str().unwrap().to_string();
    {
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute("UPDATE devices SET name = 'first' || char(0) || 'x'", []).unwrap();
    }
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let gate = Gate::open(cfg).await.unwrap();
    migrate::upgrade_from_file(&f.db(), &gate).await.unwrap();
    let names: Vec<String> = db
        .client()
        .await
        .query("SELECT name FROM devices", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(names.iter().all(|n| n == "firstx"), "{names:?}");

    let f = Fixture::copy();
    {
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute("UPDATE users SET email = 'ada' || char(0) || 'secret@x.com' WHERE id=?1", [&ada])
            .unwrap();
    }
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let gate = Gate::open(cfg).await.unwrap();
    let e = format!("{:#}", migrate::upgrade_from_file(&f.db(), &gate).await.unwrap_err());
    assert!(e.contains("users") && e.contains("email") && e.contains(&ada), "{e}");
    assert!(!e.contains("secret"), "never the value: {e}");
    assert!(f.db().exists());
}

/// 5. While the database is held (a long statement, a stuck connection), requests wait a bounded
/// time and are answered `503 gate_unavailable`, not "sign in again".
#[tokio::test]
async fn a_busy_database_answers_503() {
    let db = TestDb::create();
    let t = serve(Gate::open(db.config()).await.unwrap()).await;
    let (_, _, _, signup) = t.account("ada@x.com").await;
    t.gate.set_database_wait_ms(300);
    let g = t.gate.clone();
    let hold = tokio::spawn(async move { g.hold_database_lock(std::time::Duration::from_secs(3)).await });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let at = std::time::Instant::now();
    let (st, r) = t.call("GET", "/me", signup["session"].as_str(), None).await;
    assert_eq!((st, r["code"].as_str()), (503, Some("gate_unavailable")), "{r}");
    assert!(at.elapsed() < std::time::Duration::from_secs(2));
    assert_eq!(
        t.gate.session(&{
            let mut h = axum::http::HeaderMap::new();
            h.insert("authorization", format!("Bearer {}", signup["session"].as_str().unwrap()).parse().unwrap());
            h
        })
        .await
        .err()
        .map(|e| e.0.as_u16()),
        Some(503)
    );
    hold.abort();
}

/// 6. The gate refuses a schema anyone else may use, one another role owns, and reserved names.
#[tokio::test]
async fn the_gate_refuses_a_schema_others_can_use() {
    for name in ["public", "haystash", "pg_gate", "information_schema"] {
        let db = TestDb::create();
        let mut cfg = db.config();
        cfg.schema = name.into();
        let e = Gate::open(cfg).await.err().expect(name);
        assert!(format!("{e:#}").contains("reserved"), "{name}: {e:#}");
    }
    let db = TestDb::create();
    let cfg = db.config();
    drop(Gate::open(cfg.clone()).await.unwrap());
    let role = format!("hs_test_x_{}", b64(&crypto::random::<6>()).to_lowercase().replace(['-', '_'], "x"));
    let c = db.client().await;
    c.batch_execute(&format!("CREATE ROLE {role} NOLOGIN; GRANT SELECT ON hs_gate.users TO {role};"))
        .await
        .unwrap();
    let e = Gate::open(cfg.clone()).await.err().expect("refused");
    assert!(format!("{e:#}").contains(&role), "{e:#}");
    c.batch_execute(&format!("REVOKE ALL ON hs_gate.users FROM {role}; ALTER DEFAULT PRIVILEGES IN SCHEMA hs_gate GRANT SELECT ON TABLES TO {role};"))
        .await
        .unwrap();
    let e = Gate::open(cfg.clone()).await.err().expect("refused");
    assert!(format!("{e:#}").contains("default"), "{e:#}");
    c.batch_execute(&format!("ALTER DEFAULT PRIVILEGES IN SCHEMA hs_gate REVOKE SELECT ON TABLES FROM {role};"))
        .await
        .unwrap();
    assert!(Gate::open(cfg.clone()).await.is_ok(), "clean again");
    c.batch_execute(&format!("GRANT {role} TO CURRENT_USER; ALTER SCHEMA hs_gate OWNER TO {role};"))
        .await
        .unwrap();
    let e = Gate::open(cfg.clone()).await.err().expect("refused");
    assert!(format!("{e:#}").contains("own"), "{e:#}");
    c.batch_execute(&format!("ALTER SCHEMA hs_gate OWNER TO CURRENT_USER; REVOKE {role} FROM CURRENT_USER; DROP OWNED BY {role}; DROP ROLE {role};"))
        .await
        .unwrap();
}

/// 7. The move checks the master key against every kind of sealed or signed thing the file may
/// hold: a file with only a manifest, or only passkey wraps, is refused with the wrong key.
#[tokio::test]
async fn the_move_checks_the_key_against_wraps_and_the_manifest() {
    let f = Fixture::copy();
    {
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute_batch("UPDATE devices SET secret=NULL; UPDATE users SET recovery_secret=NULL;")
            .unwrap();
    }
    let db = TestDb::create();
    let gate = Gate::open(db.config()).await.unwrap(); // a random master key
    let e = migrate::upgrade_from_file(&f.db(), &gate).await.unwrap_err();
    assert!(format!("{e:#}").contains("not the one"), "{e:#}");

    let f = Fixture::copy();
    let ada = f.facts["ada"]["user_id"].as_str().unwrap().to_string();
    {
        let (iv, ct) = crypto::seal(&f.master(), &[9u8; 32], format!("gate-secret|{ada}/wrap").as_bytes());
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.execute_batch("UPDATE devices SET secret=NULL; UPDATE users SET recovery_secret=NULL; DELETE FROM manifest;")
            .unwrap();
        c.execute(
            "INSERT INTO wraps(id, user_id, kind, ref, name, wrap, secret, created) VALUES('w_1', ?1, 'passkey', 'cred', 'phone', 'w', ?2, 0)",
            rusqlite::params![ada, [iv.to_vec(), ct].concat()],
        )
        .unwrap();
    }
    let db = TestDb::create();
    let gate = Gate::open(db.config()).await.unwrap();
    let e = migrate::upgrade_from_file(&f.db(), &gate).await.unwrap_err();
    assert!(format!("{e:#}").contains("not the one"), "{e:#}");
    // With the right key the same file moves, wrap and all, and the wrap row is sealed.
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let gate = Gate::open(cfg).await.unwrap();
    migrate::upgrade_from_file(&f.db(), &gate).await.unwrap();
    assert_eq!(gate.latest_manifest().await.unwrap(), None);
    let wraps: i64 = db.client().await.query_one("SELECT COUNT(*) FROM wraps WHERE mac IS NOT NULL", &[]).await.unwrap().get(0);
    assert_eq!(wraps, 1);
}
