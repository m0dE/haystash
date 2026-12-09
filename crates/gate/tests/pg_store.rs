//! The Key Gate's storage in Postgres (`docs/db/SPEC.md` §6): a sign-up, sign-in, device and
//! session round trip; no access to `hs_gate` for any other role; no key half usable without the
//! master key in a dump; and the one-time move of a `gate.db` from the SQLite releases.
//!
//! `tests/fixtures/gate-v3.db` was written by the last SQLite release (commit 8b20b1b) with
//! `tests/fixtures/make_fixture.rs.txt`; `gate-v3.json` holds what its users know (passwords,
//! device keys, sessions) and the gate secrets it handed out, to check against after the move.

mod common;

use common::*;
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};
use haystash_gate::test_util::TestDb;
use haystash_gate::{migrate, AccountState, Gate};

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
    // same master key) knows the session and the device.
    drop(t);
    let again = serve(Gate::open(cfg).await.unwrap()).await;
    let (st, me) = again.call("GET", "/me", Some(&session), None).await;
    assert_eq!(st, 200, "{me}");
    let (st, u) = again.unlock(&user, &device, &key, &session).await;
    assert_eq!(st, 200, "{u}");
    assert_eq!(u["gate_secret"], signup["device_gate_secret"]);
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
    let role = format!(
        "hs_test_api_{}",
        b64(&crypto::random::<6>())
            .to_lowercase()
            .replace(['-', '_'], "x")
    );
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
    c.batch_execute(&format!(
        "REVOKE {role} FROM CURRENT_USER; DROP OWNED BY {role}; DROP ROLE {role};"
    ))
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
    for entry in acl
        .trim_matches(['{', '}'])
        .split(',')
        .filter(|e| !e.is_empty())
    {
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
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dump = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        dump.contains("hs_gate.users"),
        "the dump has the gate's tables"
    );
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

/// Every `gate.db` was written before the move to ML-KEM-1024 and ML-DSA-87 (7 December 2026),
/// so its secrets can't be opened any more, even with the right master key. It is refused with
/// a message that says so, and nothing is moved.
#[tokio::test]
async fn gate_db_from_before_level_5_is_refused() {
    let f = Fixture::copy();
    let db = TestDb::create();
    let mut cfg = db.config();
    cfg.master_key = f.master();
    let gate = Gate::open(cfg).await.unwrap();
    let e = format!(
        "{:#}",
        migrate::upgrade_from_file(&f.db(), &gate)
            .await
            .unwrap_err()
    );
    assert!(e.contains("before Haystash moved to ML-KEM-1024"), "{e}");
    assert!(f.db().exists(), "gate.db is left where it was");
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.users").await, 0);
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
    // None of the file's rows were moved (sign-ups no longer add to its `kt` table).
    assert_eq!(count(&db, "SELECT COUNT(*) FROM hs_gate.kt").await, 0);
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
    let e = migrate::upgrade_from_file(&f.db(), &gate)
        .await
        .unwrap_err();
    assert!(format!("{e:#}").contains("tickets"), "{e:#}");
    assert!(f.db().exists(), "the file stays");
    for table in [
        "users", "devices", "sessions", "events", "kt", "manifest", "tickets", "imports",
    ] {
        assert_eq!(
            count(&db, &format!("SELECT COUNT(*) FROM hs_gate.{table}")).await,
            0,
            "{table}"
        );
    }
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
    assert!(
        Gate::open(cfg).await.is_ok(),
        "the right key still opens it"
    );

    let f = Fixture::copy();
    let fresh = TestDb::create();
    let gate = Gate::open(fresh.config()).await.unwrap(); // a random master key
    let e = migrate::upgrade_from_file(&f.db(), &gate)
        .await
        .unwrap_err();
    assert!(
        format!("{e:#}").contains("not the one gate.db's secrets are sealed under"),
        "{e:#}"
    );
    assert!(f.db().exists());
    assert_eq!(count(&fresh, "SELECT COUNT(*) FROM hs_gate.users").await, 0);
}
