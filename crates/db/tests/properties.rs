//! Security properties L1, L2, L3 and L8 (`docs/db/SPEC.md` §11).

mod common;

use common::*;
use haystash_core::claim::Claim;
use haystash_core::crypto;
use haystash_core::custody::{DirectoryEntry, UserKeys, KIND_DIRECTORY};
use haystash_core::encoding::{b64, base32};
use haystash_core::locked::{seal_for, CellCtx};
use haystash_db::{create_table, Access};
use serde_json::{json, Value};
use tokio_postgres::error::SqlState;

const DEVICE_CELL: &str = "hs1.k.1.QUJDRA";
const SEALED_CELL: &str = "hs1.s.1.QUJDRA";
const WAITING_CELL: &str = "hs0.\"waiting\"";

/// The SQLSTATE and constraint of a failed statement.
fn failure(r: Result<u64, tokio_postgres::Error>) -> (SqlState, Option<String>) {
    let e = r.expect_err("the statement must fail");
    let db = e.as_db_error().expect("a database error");
    (db.code().clone(), db.constraint().map(str::to_string))
}

/// Run `sql` in a transaction as `role` (or as the connecting owner role with `None`), with
/// `hs.uid` set to `uid`, then roll back.
async fn as_role(
    pg: &mut tokio_postgres::Client,
    role: Option<&str>,
    uid: &str,
    sql: &str,
    params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<u64, tokio_postgres::Error> {
    let tx = pg.transaction().await.unwrap();
    if let Some(role) = role {
        tx.batch_execute(&format!("SET LOCAL ROLE {role}"))
            .await
            .unwrap();
    }
    tx.execute("SELECT set_config('hs.uid', $1, true)", &[&uid])
        .await
        .unwrap();
    let r = tx.execute(sql, params).await;
    tx.rollback().await.unwrap();
    r
}

#[tokio::test]
async fn l2_postgres_rejects_plaintext_for_every_role() {
    let s = start().await;
    s.notes().await; // body: locked
    s.letters_locking().await; // body: locking
    let mut pg = s.pg().await;
    // Give both API roles write access with a policy that admits anything, so the constraint is
    // the only thing left standing between them and the column.
    pg.batch_execute(
        "GRANT SELECT, INSERT, UPDATE ON notes, letters TO hs_user, hs_anon;
         CREATE POLICY test_open ON notes TO hs_user, hs_anon USING (true) WITH CHECK (true);
         CREATE POLICY test_open ON letters TO hs_user, hs_anon USING (true) WITH CHECK (true);
         INSERT INTO notes(owner, title) VALUES ('u1', 'existing');
         INSERT INTO letters(owner) VALUES ('u1');",
    )
    .await
    .unwrap();
    for role in [Some("hs_user"), Some("hs_anon"), None] {
        let who = role.unwrap_or("owner role");
        for table in ["notes", "letters"] {
            let insert = format!("INSERT INTO {table}(owner, body) VALUES ('u1', $1)");
            let update = format!("UPDATE {table} SET body = $1");
            for plain in [
                "plain text",
                "hs1.k.1.not base64!",
                "hs1.x.1.QUJD",
                " hs1.k.1.QUJD",
            ] {
                for sql in [&insert, &update] {
                    let (code, constraint) =
                        failure(as_role(&mut pg, role, "u1", sql, &[&plain]).await);
                    assert_eq!(code, SqlState::CHECK_VIOLATION, "{who} {sql} {plain}");
                    assert_eq!(constraint.as_deref(), Some("hs_lock_body"), "{who} {sql}");
                }
            }
            for cell in [DEVICE_CELL, SEALED_CELL] {
                let r = as_role(&mut pg, role, "u1", &insert, &[&cell]).await;
                assert_eq!(r.unwrap(), 1, "{who} {table} {cell}");
            }
            // Waiting cells pass only while a column is locking.
            let r = as_role(&mut pg, role, "u1", &insert, &[&WAITING_CELL]).await;
            if table == "letters" {
                assert_eq!(r.unwrap(), 1, "{who}");
            } else {
                assert_eq!(failure(r).1.as_deref(), Some("hs_lock_body"), "{who}");
            }
        }
    }

    // Under the server's own policy, a user can never store a Waiting cell, even while the
    // column is locking (§4.4).
    pg.batch_execute("DROP POLICY test_open ON letters")
        .await
        .unwrap();
    let insert = "INSERT INTO letters(owner, body) VALUES ('u1', $1)";
    let (code, _) =
        failure(as_role(&mut pg, Some("hs_user"), "u1", insert, &[&WAITING_CELL]).await);
    assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE);
    let r = as_role(&mut pg, Some("hs_user"), "u1", insert, &[&DEVICE_CELL]).await;
    assert_eq!(r.unwrap(), 1);
}

#[tokio::test]
async fn l3_users_are_isolated() {
    let s = start().await;
    s.notes().await;
    create_table(
        s.st(),
        "posts",
        Access::PublicRead,
        &[col("title", "text")],
        false,
    )
    .await
    .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let row = s.lock(&a, "notes", json!({ "title": "a's", "body": "a's secret" }));
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&a), Some(row))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let a_id = r.rows()[0]["id"].as_str().unwrap().to_string();
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&b),
            Some(json!({ "title": "b's" })),
        )
        .await;
    assert_eq!(r.status, 201);

    // Through the API.
    let r = s.get("/v1/rows/notes", As::User(&b)).await;
    assert_eq!(r.rows().len(), 1);
    assert_eq!(r.rows()[0]["title"], json!("b's"));
    let by_id = format!("/v1/rows/notes?id=eq.{a_id}");
    assert!(s.get(&by_id, As::User(&b)).await.rows().is_empty());
    let r = s
        .write(
            "PATCH",
            &by_id,
            As::User(&b),
            Some(json!({ "title": "taken", "body": null })),
        )
        .await;
    assert_eq!(r.body, json!({ "rows": [] }));
    let r = s.write("DELETE", &by_id, As::User(&b), None).await;
    assert_eq!(r.body, json!({ "rows": [] }));
    let cell = s.lock(&b, "notes", json!({ "body": "x" }))["body"].clone();
    let r = s
        .write(
            "POST",
            "/v1/settle/notes",
            As::User(&b),
            Some(json!([{ "pk": a_id, "set": { "body": cell } }])),
        )
        .await;
    assert_eq!(r.body, json!({ "settled": 0 }));
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&b),
            Some(json!({ "title": "forged", "owner": a.user_id })),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "owner_column"));
    let r = s.get(&by_id, As::User(&a)).await;
    assert_eq!(r.rows()[0]["title"], json!("a's"), "A's row is unchanged");
    assert!(r.rows()[0]["body"]
        .as_str()
        .unwrap()
        .starts_with("hs1.k.1."));

    // Directly in Postgres, as hs_user with B's id.
    let mut pg = s.pg().await;
    let count = |n: Result<u64, tokio_postgres::Error>| n.unwrap();
    let b_uid = b.user_id.as_str();
    let a_uid = a.user_id.as_str();
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL ROLE hs_user").await.unwrap();
    tx.execute("SELECT set_config('hs.uid', $1, true)", &[&b_uid])
        .await
        .unwrap();
    let seen: i64 = tx
        .query_one("SELECT count(*) FROM notes WHERE owner = $1", &[&a_uid])
        .await
        .unwrap()
        .get(0);
    assert_eq!(seen, 0);
    let all: Vec<String> = tx
        .query("SELECT owner FROM notes", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(all, [b_uid]);
    assert_eq!(
        count(
            tx.execute("UPDATE notes SET title = 'x' WHERE owner = $1", &[&a_uid])
                .await
        ),
        0
    );
    tx.rollback().await.unwrap();
    for sql in [
        "UPDATE notes SET owner = $1",
        "INSERT INTO notes(owner, title) VALUES ($1, 'forged')",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some("hs_user"), b_uid, sql, &[&a_uid]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "{sql}");
    }
    let r = as_role(
        &mut pg,
        Some("hs_user"),
        b_uid,
        "DELETE FROM notes WHERE owner = $1",
        &[&a_uid],
    )
    .await;
    assert_eq!(r.unwrap(), 0);

    // With hs.uid unset (a fresh session) or empty, nothing is visible, not even a row whose
    // owner is the empty string.
    pg.batch_execute("INSERT INTO notes(owner, title) VALUES ('', 'nobody''s')")
        .await
        .unwrap();
    let fresh = s.pg().await;
    let seen: i64 = {
        let mut fresh = fresh;
        let tx = fresh.transaction().await.unwrap();
        tx.batch_execute("SET LOCAL ROLE hs_user").await.unwrap();
        tx.query_one("SELECT count(*) FROM notes", &[])
            .await
            .unwrap()
            .get(0)
    };
    assert_eq!(seen, 0, "hs.uid unset");
    let r = as_role(
        &mut pg,
        Some("hs_user"),
        "",
        "UPDATE notes SET title = 'x'",
        &[],
    )
    .await;
    assert_eq!(r.unwrap(), 0, "hs.uid empty");
    let r = as_role(
        &mut pg,
        Some("hs_user"),
        "",
        "INSERT INTO notes(title) VALUES ('x')",
        &[],
    )
    .await;
    assert!(r.is_err(), "no row without an owner");

    // hs_anon reaches only public_read tables, and only to read.
    let r = s
        .write(
            "POST",
            "/v1/rows/posts",
            As::User(&a),
            Some(json!({ "title": "p" })),
        )
        .await;
    assert_eq!(r.status, 201);
    let r = as_role(&mut pg, Some("hs_anon"), "", "SELECT 1 FROM posts", &[]).await;
    assert_eq!(r.unwrap(), 1);
    for sql in [
        "SELECT 1 FROM notes",
        "INSERT INTO posts(owner, title) VALUES ('x', 'y')",
        "UPDATE posts SET title = 'y'",
        "DELETE FROM posts",
        "SELECT 1 FROM haystash.meta",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some("hs_anon"), "", sql, &[]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "hs_anon: {sql}");
    }
    for sql in [
        "SELECT 1 FROM haystash.meta",
        "SELECT 1 FROM haystash.tables",
        "CREATE TABLE public.mine(x int)",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some("hs_user"), b_uid, sql, &[]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "hs_user: {sql}");
    }
}

/// `/gate/v1/signup` without `/signup/complete`: a session for a pending account.
async fn pending_session(s: &Server) -> String {
    let keys = UserKeys::generate();
    let email = "pending@example.com";
    let entry = Claim::sign(
        &keys.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: email.into(),
            sign_pub: keys.sign_public_b64(),
            box_pub: keys.box_public_b64(),
        },
    );
    let device = crypto::SigningKey::generate();
    let r = send(s.req("POST", "/gate/v1/signup", As::Anon).json(&json!({
        "email": email, "name": "P", "password": PW, "entry": entry,
        "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
        "device": { "name": "d", "key": b64(device.public()) },
    })))
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    r.body["session"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn l8_revoked_or_suspended_is_refused() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let (c, _) = s.sign_up("c@example.com").await;
    for acct in [&a, &b] {
        assert_eq!(s.get("/v1/rows/notes", As::User(acct)).await.status, 200);
    }

    // Signed out: the session no longer works.
    a.sign_out().await.unwrap();
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!(r.status, 401);

    // Suspended: the gate ends the account's sessions, so its session is refused for reads and
    // writes, and signing in again gives no new one.
    let r = s
        .admin_post(&format!("/gate/admin/users/{}/suspend", b.user_id))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = s.get("/v1/rows/notes", As::User(&b)).await;
    assert_eq!(r.status, 401);
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&b),
            Some(json!({ "title": "x" })),
        )
        .await;
    assert_eq!(r.status, 401);
    assert_eq!(s.get("/v1/schema", As::User(&b)).await.status, 401);
    let again = haystash_sdk::Account::sign_in(
        &s.platform,
        "b@example.com",
        PW,
        Some(b.creds.clone()),
        "d",
    )
    .await;
    assert!(again.is_err(), "a suspended account cannot sign in again");

    // Pending (signup not completed): refused.
    let session = pending_session(&s).await;
    let r = send(s.req("GET", "/v1/schema", As::Anon).bearer_auth(&session)).await;
    assert_eq!((r.status, r.code()), (403, "account_not_active"));
    let r = send(
        s.req("GET", "/v1/rows/notes", As::Anon)
            .bearer_auth(&session),
    )
    .await;
    assert_eq!(r.status, 403);

    // A revoked device can no longer unlock.
    let r = s
        .admin_post(&format!("/gate/admin/devices/{}/revoke", c.creds.device_id))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let again = haystash_sdk::Account::sign_in(
        &s.platform,
        "c@example.com",
        PW,
        Some(c.creds.clone()),
        "test device",
    )
    .await;
    assert!(again.is_err(), "a revoked device must not unlock");
}

#[tokio::test]
async fn l1_dump_contains_no_plaintext() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let marker = |tag: &str| format!("L1-{tag}-{}", base32(&crypto::random::<8>()));
    let mut hidden = Vec::new();
    let mut visible = Vec::new();
    for acct in [&a, &b] {
        for _ in 0..3 {
            let (secret, open) = (marker("locked"), marker("open"));
            let row = s.lock(acct, "notes", json!({ "title": open, "body": secret }));
            let r = s
                .write("POST", "/v1/rows/notes", As::User(acct), Some(row))
                .await;
            assert_eq!(r.status, 201, "{}", r.body);
            hidden.push(secret);
            visible.push(open);
        }
        // A Sealed cell, as the server writes during migration, then settled by the user.
        let secret = marker("sealed");
        let ctx = CellCtx {
            project: &s.st().project,
            table: "notes",
            column: "body",
            owner: &acct.user_id,
        };
        let cell = seal_for(acct.keys().boxk.public(), &ctx, &json!(secret)).unwrap();
        s.pg()
            .await
            .execute(
                "INSERT INTO notes(owner, body) VALUES ($1, $2)",
                &[&acct.user_id, &cell],
            )
            .await
            .unwrap();
        hidden.push(secret);
    }
    // Values written through PATCH too.
    let secret = marker("patched");
    let cell = s.lock(&a, "notes", json!({ "body": secret }))["body"].clone();
    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes?n=is.null",
            As::User(&a),
            Some(json!({ "body": cell })),
        )
        .await;
    assert!(!r.rows().is_empty());
    hidden.push(secret);

    let dump = std::process::Command::new("/usr/lib/postgresql/15/bin/pg_dump")
        .arg(&s.db.url)
        .output()
        .expect("pg_dump");
    assert!(
        dump.status.success(),
        "{}",
        String::from_utf8_lossy(&dump.stderr)
    );
    let mut haystack = dump.stdout;
    for entry in std::fs::read_dir(&s.dir).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("gate.db")
        {
            haystack.extend(std::fs::read(&path).unwrap());
        }
    }
    let found = |m: &str| haystack.windows(m.len()).any(|w| w == m.as_bytes());
    for m in &visible {
        assert!(found(m), "the search works: an open value is in the dump");
    }
    for m in &hidden {
        assert!(
            !found(m),
            "a locked value is in the dump or the gate database"
        );
    }
    let rows: Value = s.get("/v1/rows/notes", As::Service).await.body;
    assert!(
        !rows.to_string().contains("L1-locked"),
        "the service key sees only cells"
    );
}
