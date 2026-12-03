//! Security properties L1, L2, L3, L4 and L8 (`docs/db/SPEC.md` §11).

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
    let (user, anon) = (s.st().roles.user.as_str(), s.st().roles.anon.as_str());
    // Give both API roles write access with a policy that admits anything, and remove the
    // server's restrictive owner rule, so the constraint is the only thing left standing between
    // them and the column.
    pg.batch_execute(&format!(
        "GRANT SELECT, INSERT, UPDATE ON notes, letters TO {user}, {anon};
         DROP POLICY hs_owner_only ON notes;
         DROP POLICY hs_owner_only ON letters;
         CREATE POLICY test_open ON notes TO {user}, {anon} USING (true) WITH CHECK (true);
         CREATE POLICY test_open ON letters TO {user}, {anon} USING (true) WITH CHECK (true);
         INSERT INTO notes(owner, title) VALUES ('u1', 'existing');
         INSERT INTO letters(owner) VALUES ('u1');",
    ))
    .await
    .unwrap();
    for role in [Some(user), Some(anon), None] {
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
    let (code, _) = failure(as_role(&mut pg, Some(user), "u1", insert, &[&WAITING_CELL]).await);
    assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE);
    let r = as_role(&mut pg, Some(user), "u1", insert, &[&DEVICE_CELL]).await;
    assert_eq!(r.unwrap(), 1);
}

#[tokio::test]
async fn l3_users_are_isolated() {
    let s = start().await;
    notes_and_posts(&s).await;
    users_are_isolated(&s).await;
}

/// `notes` (owner, `body` locked) and `posts` (public_read, `title`).
async fn notes_and_posts(s: &Server) {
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
}

/// §4.1: a database bootstrapped when the API roles were the cluster-wide `hs_user` and
/// `hs_anon` moves to its own roles at startup; users stay isolated, and the shared roles keep
/// nothing in it (they are not dropped: another database may use them).
#[tokio::test]
async fn l3_users_are_isolated_after_moving_from_the_shared_roles() {
    let mut s = start().await;
    notes_and_posts(&s).await;
    let roles = s.st().roles.clone();
    let cfg = s.stop().await;
    // Put the database back the way the earlier server left it: policies and grants for the
    // shared roles, CONNECT for everyone, and no project roles at all.
    let shared = "DO $$ BEGIN
           CREATE ROLE hs_user NOLOGIN;
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;
         DO $$ BEGIN
           CREATE ROLE hs_anon NOLOGIN;
         EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $$;";
    let old = format!(
        "{shared}
         ALTER POLICY hs_owner ON notes TO hs_user;
         ALTER POLICY hs_owner_only ON notes TO hs_user;
         ALTER POLICY hs_read ON posts TO hs_user, hs_anon;
         ALTER POLICY hs_insert ON posts TO hs_user;
         ALTER POLICY hs_update ON posts TO hs_user;
         ALTER POLICY hs_delete ON posts TO hs_user;
         ALTER POLICY hs_insert_only ON posts TO hs_user;
         ALTER POLICY hs_update_only ON posts TO hs_user;
         ALTER POLICY hs_delete_only ON posts TO hs_user;
         REVOKE ALL ON notes, posts FROM {user}, {anon};
         REVOKE ALL ON SCHEMA public FROM {user}, {anon};
         GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO hs_user;
         GRANT SELECT ON posts TO hs_user, hs_anon;
         GRANT INSERT, UPDATE, DELETE ON posts TO hs_user;
         GRANT USAGE ON SCHEMA public TO hs_user, hs_anon;
         GRANT CONNECT, TEMPORARY ON DATABASE {db} TO PUBLIC;
         DROP ROLE {user}, {anon};",
        user = roles.user,
        anon = roles.anon,
        db = s.db.name
    );
    psql_in(&s.db.name, &old).unwrap();
    s.resume(cfg).await;
    assert_eq!(s.st().roles, roles, "the same project gets the same roles");
    users_are_isolated(&s).await;

    let pg = s.pg().await;
    let left: Vec<String> = pg
        .query(
            "SELECT format('%s %s', r, p) FROM unnest(array['hs_user', 'hs_anon']) r,
               unnest(array['notes', 'posts']) t,
               unnest(array['SELECT', 'INSERT', 'UPDATE', 'DELETE']) p
             WHERE has_table_privilege(r, t, p)
             UNION ALL
             SELECT format('%s on schema %s', a.grantee::regrole, n.nspname)
             FROM pg_namespace n, aclexplode(n.nspacl) a
             WHERE a.grantee IN ('hs_user'::regrole, 'hs_anon'::regrole)
             UNION ALL
             SELECT format('policy %s', policyname) FROM pg_policies
             WHERE roles && array['hs_user', 'hs_anon']::name[]",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert!(left.is_empty(), "the shared roles keep {left:?}");
    let kept: i64 = pg
        .query_one(
            "SELECT count(*) FROM pg_roles WHERE rolname IN ('hs_user', 'hs_anon')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(kept, 2, "the shared roles are not dropped");
    let open: bool = pg
        .query_one(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!open, "CONNECT is taken from PUBLIC again");
}

/// L3 on a server with `notes_and_posts`: through the API and directly as the API roles.
async fn users_are_isolated(s: &Server) {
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
    let (user, anon) = (s.st().roles.user.as_str(), s.st().roles.anon.as_str());
    let count = |n: Result<u64, tokio_postgres::Error>| n.unwrap();
    let b_uid = b.user_id.as_str();
    let a_uid = a.user_id.as_str();
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute(&format!("SET LOCAL ROLE {user}"))
        .await
        .unwrap();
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
        let (code, _) = failure(as_role(&mut pg, Some(user), b_uid, sql, &[&a_uid]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "{sql}");
    }
    let r = as_role(
        &mut pg,
        Some(user),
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
        tx.batch_execute(&format!("SET LOCAL ROLE {user}"))
            .await
            .unwrap();
        tx.query_one("SELECT count(*) FROM notes", &[])
            .await
            .unwrap()
            .get(0)
    };
    assert_eq!(seen, 0, "hs.uid unset");
    let r = as_role(&mut pg, Some(user), "", "UPDATE notes SET title = 'x'", &[]).await;
    assert_eq!(r.unwrap(), 0, "hs.uid empty");
    let r = as_role(
        &mut pg,
        Some(user),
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
    let r = as_role(&mut pg, Some(anon), "", "SELECT 1 FROM posts", &[]).await;
    assert_eq!(r.unwrap(), 1);
    for sql in [
        "SELECT 1 FROM notes",
        "INSERT INTO posts(owner, title) VALUES ('x', 'y')",
        "UPDATE posts SET title = 'y'",
        "DELETE FROM posts",
        "SELECT 1 FROM haystash.meta",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some(anon), "", sql, &[]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "hs_anon: {sql}");
    }
    for sql in [
        "SELECT 1 FROM haystash.meta",
        "SELECT 1 FROM haystash.tables",
        "CREATE TABLE public.mine(x int)",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some(user), b_uid, sql, &[]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "hs_user: {sql}");
    }

    // In a public_read table, B reads A's post but cannot change, take or delete it.
    let read = as_role(
        &mut pg,
        Some(user),
        b_uid,
        "SELECT 1 FROM posts WHERE owner = $1",
        &[&a_uid],
    )
    .await;
    assert_eq!(read.unwrap(), 1);
    for sql in [
        "UPDATE posts SET title = 'mine' WHERE owner = $1",
        "DELETE FROM posts WHERE owner = $1",
    ] {
        let r = as_role(&mut pg, Some(user), b_uid, sql, &[&a_uid]).await;
        assert_eq!(r.unwrap(), 0, "{sql}");
    }
    let (code, _) = failure(
        as_role(
            &mut pg,
            Some(user),
            b_uid,
            "INSERT INTO posts(owner, title) VALUES ($1, 'forged')",
            &[&a_uid],
        )
        .await,
    );
    assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE);

    // A permissive policy added by hand cannot widen hs_user's access to other users' rows:
    // the server's owner rule is also restrictive.
    pg.batch_execute(&format!(
        "CREATE POLICY dev_open ON notes FOR ALL TO {user} USING (true) WITH CHECK (true);
         CREATE POLICY dev_open ON posts FOR ALL TO {user} USING (true) WITH CHECK (true);",
    ))
    .await
    .unwrap();
    let r = as_role(
        &mut pg,
        Some(user),
        b_uid,
        "SELECT 1 FROM notes WHERE owner = $1",
        &[&a_uid],
    )
    .await;
    assert_eq!(r.unwrap(), 0, "B still cannot see A's notes");
    for sql in [
        "UPDATE notes SET title = 'x' WHERE owner = $1",
        "DELETE FROM notes WHERE owner = $1",
        "UPDATE posts SET title = 'x' WHERE owner = $1",
        "DELETE FROM posts WHERE owner = $1",
    ] {
        let r = as_role(&mut pg, Some(user), b_uid, sql, &[&a_uid]).await;
        assert_eq!(r.unwrap(), 0, "with a permissive policy by hand: {sql}");
    }
    for sql in [
        "INSERT INTO notes(owner, title) VALUES ($1, 'forged')",
        "INSERT INTO posts(owner, title) VALUES ($1, 'forged')",
    ] {
        let (code, _) = failure(as_role(&mut pg, Some(user), b_uid, sql, &[&a_uid]).await);
        assert_eq!(code, SqlState::INSUFFICIENT_PRIVILEGE, "{sql}");
    }
    assert!(
        s.get(&by_id, As::User(&b)).await.rows().is_empty(),
        "nor through the API"
    );

    // M1 (§6): unique and primary-key checks see every user's rows. B, writing A's unique
    // value or A's id, gets one generic answer that names neither the constraint nor the value.
    pg.batch_execute("CREATE UNIQUE INDEX notes_title_key ON notes (title)")
        .await
        .unwrap();
    let taken = [
        json!({ "title": "a's" }),
        json!({ "id": a_id, "title": "fresh" }),
    ];
    let mut answers = Vec::new();
    for row in taken {
        let r = s
            .write("POST", "/v1/rows/notes", As::User(&b), Some(row))
            .await;
        assert_eq!((r.status, r.code()), (409, "conflict"), "{}", r.body);
        let text = r.body.to_string();
        for secret in ["notes_title_key", "notes_pkey", "a's", &a_id, "title", "id"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        answers.push(r.body);
    }
    assert_eq!(answers[0], answers[1], "both answers are the same");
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

    // Deleted: the account's session is refused.
    let (d, _) = s.sign_up("d@example.com").await;
    assert_eq!(s.get("/v1/rows/notes", As::User(&d)).await.status, 200);
    let r = send(
        s.http
            .delete(format!("{}/gate/admin/users/{}", s.base, d.user_id))
            .header("x-admin-token", &s.admin_token),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(s.get("/v1/rows/notes", As::User(&d)).await.status, 401);
    assert_eq!(s.get("/v1/schema", As::User(&d)).await.status, 401);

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

    let dump = std::process::Command::new(pg_dump())
        .arg(&s.db.url)
        .output()
        .expect("pg_dump");
    assert!(
        dump.status.success(),
        "{}",
        String::from_utf8_lossy(&dump.stderr)
    );
    let mut haystack = dump.stdout;
    // Planner statistics are a copy of sampled values that pg_dump leaves out (M2).
    let pg = s.pg().await;
    pg.batch_execute("ANALYZE").await.unwrap();
    let stats: String = pg
        .query_one(
            "SELECT coalesce(string_agg(concat_ws(' ', tablename, attname, most_common_vals::text,
                    histogram_bounds::text), ' '), '')
             FROM pg_stats WHERE schemaname = 'public'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        visible.iter().any(|m| stats.contains(m.as_str())),
        "the statistics were sampled: {stats}"
    );
    haystack.extend(stats.into_bytes());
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
    let contains = |needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
    let found = |m: &str| encodings(m).iter().any(|form| contains(form));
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

/// `pg_dump`: in `$PG_BIN`, else in `pg_config --bindir`, else on the PATH.
fn pg_dump() -> std::path::PathBuf {
    if let Ok(dir) = std::env::var("PG_BIN") {
        return std::path::Path::new(&dir).join("pg_dump");
    }
    let bindir = std::process::Command::new("pg_config")
        .arg("--bindir")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    match bindir {
        Some(dir) if std::path::Path::new(&dir).join("pg_dump").exists() => {
            std::path::Path::new(&dir).join("pg_dump")
        }
        _ => "pg_dump".into(),
    }
}

/// Every form in which `marker` could sit in a file unencrypted: raw; hex in both cases; and
/// standard base64 and base64url at each of the three byte alignments (only the characters
/// that depend on the marker alone, so the bytes around it do not matter).
fn encodings(marker: &str) -> Vec<Vec<u8>> {
    let raw = marker.as_bytes();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let mut out = vec![
        raw.to_vec(),
        hex.clone().into_bytes(),
        hex.to_uppercase().into_bytes(),
    ];
    for offset in 0..3usize {
        let mut bytes = vec![0u8; offset];
        bytes.extend_from_slice(raw);
        let url = b64(&bytes); // base64url, no padding
        let (start, end) = ((8 * offset).div_ceil(6), (8 * bytes.len()) / 6);
        let url = &url[start..end];
        out.push(url.as_bytes().to_vec());
        out.push(url.replace('-', "+").replace('_', "/").into_bytes());
    }
    out
}

#[test]
fn encodings_find_a_marker_however_it_is_stored() {
    let marker = "L1-check-ABCDEFGH";
    let forms = encodings(marker);
    let hay =
        |bytes: Vec<u8>| move |form: &Vec<u8>| bytes.windows(form.len()).any(|w| w == &form[..]);
    for prefix in ["", "x", "xy", "xyz"] {
        let mut data = prefix.as_bytes().to_vec();
        data.extend_from_slice(marker.as_bytes());
        data.extend_from_slice(b"tail");
        let std64 = b64(&data).replace('-', "+").replace('_', "/");
        let hex: String = data.iter().map(|b| format!("{b:02X}")).collect();
        for stored in [
            data.clone(),
            b64(&data).into_bytes(),
            std64.into_bytes(),
            hex.into_bytes(),
        ] {
            assert!(
                forms.iter().any(hay(stored.clone())),
                "{prefix:?} {:?}",
                String::from_utf8_lossy(&stored)
            );
        }
    }
    assert!(!forms
        .iter()
        .any(hay(b64(b"something else entirely").into_bytes())));
}

/// L4 (§5, §11): locking a populated column leaves no plaintext for users with keys, Waiting
/// cells only for imported users who have not signed in yet, Sealed cells for them after they
/// claim; every value of every allowed type opens to exactly what was stored; the manifest
/// version goes up at each state change.
#[tokio::test]
async fn l4_lock_migration() {
    use haystash_core::locked::{form, open, Origin, CHECK_LOCKED};
    use haystash_db::sealer;

    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    let marker = |who: &str| format!("L4-{who}-{}", base32(&crypto::random::<8>()));
    let (alice_secret, bob_secret) = (marker("alice"), marker("bob"));
    // (column, type, SQL value for alice, expected, SQL value for bob, expected)
    let columns: Vec<(&str, &str, String, Value, String, Value)> = vec![
        (
            "t_text",
            "text",
            format!("'{alice_secret}'"),
            json!(alice_secret),
            format!("'{bob_secret}'"),
            json!(bob_secret),
        ),
        (
            "t_int",
            "integer",
            "42".into(),
            json!(42),
            "-7".into(),
            json!(-7),
        ),
        (
            "t_big",
            "bigint",
            "9007199254740993".into(),
            json!("9007199254740993"),
            "-1".into(),
            json!("-1"),
        ),
        (
            "t_num",
            "numeric",
            "3.14159265358979323846264338327950288".into(),
            json!("3.14159265358979323846264338327950288"),
            "-0.10".into(),
            json!("-0.10"),
        ),
        (
            "t_bool",
            "boolean",
            "true".into(),
            json!(true),
            "false".into(),
            json!(false),
        ),
        (
            "t_ts",
            "timestamptz",
            "'2025-06-01 12:00:00.5+02'".into(),
            json!("2025-06-01T10:00:00.5+00:00"),
            "'1999-12-31 23:59:59+00'".into(),
            json!("1999-12-31T23:59:59+00:00"),
        ),
        (
            "t_date",
            "date",
            "'2000-02-29'".into(),
            json!("2000-02-29"),
            "'1900-01-01'".into(),
            json!("1900-01-01"),
        ),
        (
            "t_json",
            "jsonb",
            r#"'{"k": [1, "two", null], "z": {"y": true}}'"#.into(),
            json!({"k": [1, "two", null], "z": {"y": true}}),
            r#"'["b", 2.5]'"#.into(),
            json!(["b", 2.5]),
        ),
        (
            "t_uuid",
            "uuid",
            "'6f9619ff-8b86-d011-b42d-00c04fc964ff'".into(),
            json!("6f9619ff-8b86-d011-b42d-00c04fc964ff"),
            "'00000000-0000-0000-0000-000000000001'".into(),
            json!("00000000-0000-0000-0000-000000000001"),
        ),
        (
            "t_dbl",
            "double precision",
            "-273.15".into(),
            json!(-273.15),
            "6.02214076e23".into(),
            json!(6.02214076e23),
        ),
    ];
    let spec: Vec<Value> = columns
        .iter()
        .map(|(c, ty, ..)| json!({ "name": c, "type": ty }))
        .collect();
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "profile", "access": "owner", "columns": spec })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let pg = s.pg().await;
    for (owner, bob) in [(alice.user_id.as_str(), false), ("imp_bob", true)] {
        let names: Vec<&str> = columns.iter().map(|c| c.0).collect();
        let values: Vec<&str> = columns
            .iter()
            .map(|c| if bob { c.4.as_str() } else { c.2.as_str() })
            .collect();
        pg.execute(
            &format!(
                "INSERT INTO profile(owner, {}) VALUES ($1, {})",
                names.join(", "),
                values.join(", ")
            ),
            &[&owner],
        )
        .await
        .unwrap();
    }

    let mut version = s.st().manifest_version();
    for (c, ..) in &columns {
        let r = s
            .admin(
                "POST",
                &format!("/admin/tables/profile/columns/{c}/lock"),
                Some(json!({})),
            )
            .await;
        assert_eq!(r.status, 200, "{c}: {}", r.body);
        assert_eq!(r.body["state"], "locking", "{c}");
        assert_eq!(r.body["manifest_version"], version + 1, "{c}");
        version += 1;
    }
    sealer::pass(s.st()).await.unwrap();

    let row_of = |owner: &str| {
        let owner = owner.to_string();
        let pg = &pg;
        async move {
            pg.query_one(
                "SELECT to_jsonb(p) FROM profile p WHERE owner = $1",
                &[&owner],
            )
            .await
            .unwrap()
            .get::<_, Value>(0)
        }
    };
    let project = s.st().project.clone();
    let alice_row = row_of(&alice.user_id).await;
    let bob_row = row_of("imp_bob").await;
    for (c, _, _, want_alice, _, want_bob) in &columns {
        let cell = alice_row[c].as_str().unwrap();
        assert_eq!(form(cell), Some(Origin::Sealed), "{c}: {cell}");
        let ctx = CellCtx {
            project: &project,
            table: "profile",
            column: c,
            owner: &alice.user_id,
        };
        assert_eq!(
            open(alice.keys(), &ctx, cell).unwrap().0,
            *want_alice,
            "{c}"
        );
        // Bob has no keys yet: a Waiting cell holding his value as §2.2 encodes it.
        let cell = bob_row[c].as_str().unwrap();
        let json: Value = serde_json::from_str(cell.strip_prefix("hs0.").unwrap()).unwrap();
        assert_eq!(json, *want_bob, "{c}");
        assert_eq!(s.lock_of("profile", c).await["state"], "locking");
    }
    // No plaintext of a user with keys is left in the database.
    let dump = std::process::Command::new(pg_dump())
        .arg(&s.db.url)
        .output()
        .expect("pg_dump");
    let dump = String::from_utf8_lossy(&dump.stdout);
    assert!(
        !dump.contains(&alice_secret),
        "alice's value is in the dump"
    );
    assert!(dump.contains(&bob_secret), "bob's value waits for his keys");

    // Bob claims his account; one sealer pass seals his cells and completes every lock.
    let bob = s.claim("bob@example.com").await;
    sealer::pass(s.st()).await.unwrap();
    let bob_row = row_of("imp_bob").await;
    let re = regex::Regex::new(CHECK_LOCKED).unwrap();
    for (c, _, _, _, _, want_bob) in &columns {
        let cell = bob_row[c].as_str().unwrap();
        assert_eq!(form(cell), Some(Origin::Sealed), "{c}: {cell}");
        let ctx = CellCtx {
            project: &project,
            table: "profile",
            column: c,
            owner: "imp_bob",
        };
        assert_eq!(open(bob.keys(), &ctx, cell).unwrap().0, *want_bob, "{c}");
        assert_eq!(s.lock_of("profile", c).await["state"], "locked", "{c}");
        let m = s.manifest();
        let e = m.columns.iter().find(|e| e.column == *c).unwrap();
        assert_eq!(e.state, "locked");
    }
    assert_eq!(s.st().manifest_version(), version + columns.len() as u64);
    for row in [row_of(&alice.user_id).await, bob_row] {
        for (c, ..) in &columns {
            assert!(re.is_match(row[c].as_str().unwrap()), "{c}");
        }
    }
    let dump = std::process::Command::new(pg_dump())
        .arg(&s.db.url)
        .output()
        .expect("pg_dump");
    let dump = String::from_utf8_lossy(&dump.stdout);
    assert!(!dump.contains(&alice_secret) && !dump.contains(&bob_secret));
}
