//! The admin API (`docs/db/SPEC.md` §6.3), static files (§1) and the Task 4 follow-ups. The lock,
//! purge and column-drop routes are exercised in `tests/lock.rs`.

mod common;

use common::*;
use haystash_db::sealer;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn with_token(s: &Server, method: &str, path: &str, token: &str) -> reqwest::RequestBuilder {
    s.http
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", s.base),
        )
        .header("x-admin-token", token)
}

#[tokio::test]
async fn admin_routes_need_the_token_and_guesses_are_limited() {
    let s = start_with(&["*"]).await;
    // Every attempt here counts as a failure: stay within the burst of 10.
    for (method, path) in [
        ("GET", "/admin/overview"),
        ("POST", "/admin/tables"),
        ("POST", "/admin/keys/rotate"),
        ("GET", "/admin/manifest"),
        ("GET", "/admin/no/such/route"),
    ] {
        let r = send(
            s.req(method, path, As::Anon)
                .header("origin", "https://app.example"),
        )
        .await;
        assert_eq!(r.status, 401, "{method} {path}");
        assert_eq!(r.code(), "unauthorized");
        assert!(r.header("access-control-allow-origin").is_none(), "{path}");
    }
    let r = send(with_token(&s, "GET", "/admin/keys", &s.service_key)).await;
    assert_eq!(r.status, 401, "the service key is not the admin token");
    let r = send(
        with_token(&s, "GET", "/admin/overview", &s.admin_token)
            .header("origin", "https://app.example"),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.header("access-control-allow-origin").is_none());
    let r = s.admin("GET", "/admin/no/such/route", None).await;
    assert_eq!(r.status, 404);

    // A fresh server: wrong tokens are answered 401 for a burst, then 429; the right token is
    // accepted all along, so guesses from an address cannot lock its owner out.
    let s = start().await;
    let mut refused = 0;
    for i in 0..12 {
        let r = send(with_token(
            &s,
            "GET",
            "/admin/overview",
            &format!("guess-{i}"),
        ))
        .await;
        match r.status {
            401 => assert_eq!(refused, 0, "a 401 after a 429"),
            429 => {
                assert_eq!(r.code(), "rate_limited");
                refused += 1;
            }
            other => panic!("{other}"),
        }
    }
    assert!(refused >= 1);
    let r = send(with_token(&s, "GET", "/admin/overview", &s.admin_token)).await;
    assert_eq!(
        r.status, 200,
        "the right token, while wrong ones get 429: {}",
        r.body
    );
    let r = send(with_token(&s, "GET", "/admin/overview", "guess-again")).await;
    assert_eq!(
        r.status, 429,
        "a right token does not reset the count of failures"
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let r = send(with_token(&s, "GET", "/admin/overview", &s.admin_token)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // Right tokens are never counted.
    for _ in 0..30 {
        assert_eq!(s.admin("GET", "/admin/manifest", None).await.status, 200);
    }
}

#[tokio::test]
async fn overview_route_reports_counts() {
    let s = start().await;
    let r = s.admin("GET", "/admin/overview", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let keys: Vec<&str> = r
        .body
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "imported_unclaimed",
            "locked_columns",
            "locking_columns",
            "manifest_version",
            "offline_tables",
            "postgres",
            "project",
            "sync_lag",
            "tables",
            "users",
            "waiting_cells"
        ]
    );
    assert_eq!(r.body["project"], s.st().project);
    assert!(r.body["postgres"]
        .as_str()
        .unwrap()
        .starts_with(char::is_numeric));
    assert_eq!(r.body["tables"], 0);
    assert_eq!(r.body["manifest_version"], 0);

    s.notes().await; // body: locked
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.sign_up("bob@example.com").await;
    s.import_user("imp_carol", "carol@example.com").await;
    s.import_user("imp_dave", "dave@example.com").await;
    s.pg()
        .await
        .batch_execute(&format!(
            "CREATE TABLE public.letters (id int PRIMARY KEY, owner text NOT NULL, body text);
             INSERT INTO letters VALUES (1, 'imp_carol', 'c1'), (2, 'imp_carol', 'c2'), (3, '{}', 'a');",
            alice.user_id
        ))
        .await
        .unwrap();
    let r = s
        .admin(
            "POST",
            "/admin/tables/letters/columns/body/lock",
            Some(json!({})),
        )
        .await;
    assert_eq!(r.body["state"], "locking", "{}", r.body);
    sealer::pass(s.st()).await.unwrap();
    let r = s.admin("GET", "/admin/overview", None).await;
    assert_eq!(
        r.body,
        json!({
            "project": s.st().project, "postgres": r.body["postgres"], "tables": 2,
            "locked_columns": 1, "locking_columns": 1, "waiting_cells": 2,
            "users": 2, "imported_unclaimed": 2, "manifest_version": 2,
            "offline_tables": 0, "sync_lag": r.body["sync_lag"],
        })
    );
}

#[tokio::test]
async fn table_routes_have_the_pinned_shape() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let row = s.lock(&alice, "notes", json!({ "title": "t", "body": "secret" }));
    assert_eq!(
        s.write("POST", "/v1/rows/notes", As::User(&alice), Some(row))
            .await
            .status,
        201
    );
    s.pg()
        .await
        .batch_execute(
            "CREATE TABLE public.bare (a int, b int, spans interval, PRIMARY KEY (a, b))",
        )
        .await
        .unwrap();
    let r = s.admin("GET", "/admin/tables", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let tables = r.body["tables"].as_array().unwrap();
    assert_eq!(tables.len(), 2);
    let notes = tables.iter().find(|t| t["name"] == "notes").unwrap();
    let since = s.manifest().columns[0].since;
    assert_eq!(
        notes,
        &json!({
            "name": "notes", "access": "owner", "pk": "id", "row_count": 1, "policies_intact": true,
            "offline": false, "offline_building": false,
            "columns": [
                { "name": "id", "type": "uuid", "nullable": false, "default": "gen_random_uuid()", "lock": null },
                { "name": "owner", "type": "text", "nullable": false,
                  "default": "NULLIF(current_setting('hs.uid'::text, true), ''::text)", "lock": null },
                { "name": "created_at", "type": "timestamptz", "nullable": false, "default": "now()", "lock": null },
                { "name": "title", "type": "text", "nullable": true, "default": null, "lock": null },
                { "name": "n", "type": "integer", "nullable": true, "default": null, "lock": null },
                { "name": "body", "type": "text", "nullable": true, "default": null,
                  "lock": { "state": "locked", "since": since, "waiting_rows": 0, "sealed_rows": 0, "device_rows": 1,
                            "offline_rows": 0, "constraint_ok": true } },
            ],
        })
    );
    let bare = s.admin("GET", "/admin/tables/bare", None).await;
    assert_eq!(bare.body["pk"], Value::Null, "no single-column key");
    assert_eq!(bare.body["access"], "private");
    assert_eq!(bare.body["columns"][2]["type"], "interval");
    assert_eq!(
        s.admin("GET", "/admin/tables/notes", None).await.body,
        *notes
    );
    assert_eq!(s.admin("GET", "/admin/tables/nope", None).await.status, 404);
}

#[tokio::test]
async fn create_table_route() {
    let s = start().await;
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "notes", "access": "owner", "columns": [
                { "name": "title", "type": "text", "nullable": false },
                { "name": "body", "type": "text", "locked": true },
            ] })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.body["name"], "notes");
    let names: Vec<&str> = r.body["columns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["id", "owner", "created_at", "title", "body"]);
    assert_eq!(r.body["columns"][3]["nullable"], false);
    assert_eq!(r.body["columns"][4]["lock"]["state"], "locked");
    assert_eq!(s.st().manifest_version(), 1);

    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "items", "bare": true, "columns": [
                { "name": "sku", "type": "text", "primary_key": true, "nullable": false },
                { "name": "price", "type": "numeric" },
            ] })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.body["pk"], "sku");
    assert_eq!(r.body["access"], "private");

    for (body, status, code) in [
        (json!({ "name": "items" }), 409, "table_exists"),
        (json!({ "name": "notes" }), 409, "name_retired"),
        (json!({ "name": "1bad" }), 400, "invalid_name"),
        (
            json!({ "name": "x", "columns": [{ "name": "a", "type": "money" }] }),
            400,
            "invalid_type",
        ),
        (
            json!({ "name": "x", "access": "everyone" }),
            400,
            "invalid_access",
        ),
        (
            json!({ "name": "x", "access": "public_read", "columns": [{ "name": "a", "type": "text", "locked": true }] }),
            400,
            "access_public_read",
        ),
        (json!({ "columns": [] }), 400, "invalid_body"),
    ] {
        let r = s.admin("POST", "/admin/tables", Some(body.clone())).await;
        assert_eq!((r.status, r.code()), (status, code), "{body}: {}", r.body);
    }
}

#[tokio::test]
async fn delete_table_route() {
    let s = start().await;
    s.notes().await;
    let r = s.admin("DELETE", "/admin/tables/notes", None).await;
    assert_eq!((r.status, r.code()), (400, "confirm_required"));
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/nope",
            Some(json!({ "confirm": "nope" })),
        )
        .await;
    assert_eq!(r.status, 404);
    s.pg()
        .await
        .batch_execute("CREATE VIEW public.notes_view AS SELECT title FROM notes")
        .await
        .unwrap();
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes",
            Some(json!({ "confirm": "notes" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (409, "has_dependents"), "{}", r.body);
    s.pg()
        .await
        .batch_execute("DROP VIEW notes_view")
        .await
        .unwrap();
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes",
            Some(json!({ "confirm": "notes" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "ok": true, "manifest_version": 2 }));
    let registered: i64 = s
        .pg()
        .await
        .query_one("SELECT count(*) FROM haystash.tables", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(registered, 0);
}

#[tokio::test]
async fn column_routes_add_and_drop() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.pg()
        .await
        .execute(
            "INSERT INTO notes(owner, title) VALUES ($1, 't')",
            &[&alice.user_id],
        )
        .await
        .unwrap();
    let add = |body: Value| s.admin("POST", "/admin/tables/notes/columns", Some(body));
    let r = add(json!({ "name": "mood", "type": "integer", "locked": true })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let mood = r.body["columns"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(mood["type"], "integer", "the logical type, not text");
    assert_eq!(mood["lock"]["state"], "locked");
    let r = add(json!({ "name": "tags", "type": "jsonb" })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    for (body, status, code) in [
        (
            json!({ "name": "tags", "type": "text" }),
            409,
            "column_exists",
        ),
        (json!({ "name": "x", "type": "money" }), 400, "invalid_type"),
        (
            json!({ "name": "x y", "type": "text" }),
            400,
            "invalid_name",
        ),
        (
            json!({ "name": "req", "type": "text", "nullable": false }),
            400,
            "not_null_violation",
        ),
        (
            json!({ "name": "x", "type": "text", "primary_key": true }),
            400,
            "invalid_primary_key",
        ),
    ] {
        let r = add(body.clone()).await;
        assert_eq!((r.status, r.code()), (status, code), "{body}: {}", r.body);
    }
    let r = s
        .admin(
            "POST",
            "/admin/tables/nope/columns",
            Some(json!({ "name": "a", "type": "text" })),
        )
        .await;
    assert_eq!(r.status, 404);
    // A locked column needs an owner column and a key.
    s.pg()
        .await
        .batch_execute("CREATE TABLE public.loose (v text)")
        .await
        .unwrap();
    let r = s
        .admin(
            "POST",
            "/admin/tables/loose/columns",
            Some(json!({ "name": "s", "type": "text", "locked": true })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "no_owner_column"));

    // Drop: the key and an owner table's owner column are refused; others go.
    let s = &s;
    let drop = |c: &str| {
        let path = format!("/admin/tables/notes/columns/{c}");
        async move { s.admin("DELETE", &path, None).await }
    };
    assert_eq!(drop("id").await.code(), "column_is_primary_key");
    assert_eq!(drop("owner").await.code(), "owner_column_required");
    assert_eq!(drop("nope").await.status, 404);
    let r = drop("tags").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(drop("mood").await.code(), "confirm_required");
    // Users still reach the table after its policies were rebuilt without the dropped column.
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes/columns/mood",
            Some(json!({ "confirm": "notes.mood" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(s.get("/v1/rows/notes", As::User(&alice)).await.status, 200);
}

#[tokio::test]
async fn access_route_and_altered_policies_are_reported() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.pg()
        .await
        .batch_execute(
            "CREATE TABLE public.posts (id int PRIMARY KEY, owner text NOT NULL, t text)",
        )
        .await
        .unwrap();
    let s = &s;
    let put = |t: &str, access: &str| {
        let (path, body) = (
            format!("/admin/tables/{t}/access"),
            json!({ "access": access }),
        );
        async move { s.admin("PUT", &path, Some(body)).await }
    };
    let r = put("posts", "public_read").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["access"], "public_read");
    assert_eq!(s.get("/v1/rows/posts", As::Anon).await.status, 200);
    assert_eq!(put("posts", "everyone").await.code(), "invalid_access");
    assert_eq!(
        put("notes", "public_read").await.code(),
        "access_public_read"
    );
    assert_eq!(put("nope", "owner").await.status, 404);

    // Task 4 follow-up: a policy altered by hand makes the table unreachable for users; the
    // admin shape says so, and setting the same mode again rebuilds the policies.
    assert_eq!(
        s.admin("GET", "/admin/tables/notes", None).await.body["policies_intact"],
        true
    );
    s.pg()
        .await
        .batch_execute(&format!(
            "DROP POLICY hs_owner_only ON notes;
             CREATE POLICY hs_owner_only ON notes AS RESTRICTIVE TO {} USING (true) WITH CHECK (true)",
            s.st().roles.user
        ))
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&alice)).await.status, 404);
    assert_eq!(s.get("/v1/rows/notes", As::User(&alice)).await.status, 404);
    assert_eq!(
        s.admin("GET", "/admin/tables/notes", None).await.body["policies_intact"],
        false
    );
    let r = put("notes", "owner").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["policies_intact"], true);
    assert_eq!(s.get("/v1/rows/notes", As::User(&alice)).await.status, 200);
}

/// The `WITH CHECK` of policy `policy` on `table`.
async fn policy_check(s: &Server, table: &str, policy: &str) -> String {
    s.pg()
        .await
        .query_one(
            "SELECT coalesce(with_check, '') FROM pg_policies
             WHERE schemaname = 'public' AND tablename = $1 AND policyname = $2",
            &[&table, &policy],
        )
        .await
        .unwrap()
        .get(0)
}

/// M3 (§4.4): a lock constraint dropped by hand is shown (`constraint_ok`, `policies_intact`),
/// every schema change on its table is refused with `409 manifest_mismatch`, the policies keep
/// the column's check, and `…/policies/repair` puts the constraint back once every value is a
/// cell or null. Two `hs_lock_` constraints on one column are a mismatch too.
#[tokio::test]
async fn a_missing_lock_constraint_is_shown_and_stops_schema_changes_until_repaired() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&alice),
            Some(s.lock(&alice, "notes", json!({ "title": "t", "body": "secret" }))),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "other", "access": "owner", "columns": [{ "name": "v", "type": "text" }] })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let body_lock = |t: &Value| {
        t["columns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "body")
            .unwrap()["lock"]
            .clone()
    };
    let t = s.admin("GET", "/admin/tables/notes", None).await.body;
    assert_eq!(body_lock(&t)["constraint_ok"], true, "{t}");
    assert_eq!(t["policies_intact"], true);

    let pg = s.pg().await;
    pg.batch_execute(
        "ALTER TABLE notes DROP CONSTRAINT hs_lock_body;
         UPDATE notes SET body = 'dba planted plaintext';",
    )
    .await
    .unwrap();
    let t = s.admin("GET", "/admin/tables/notes", None).await.body;
    assert_eq!(body_lock(&t)["state"], "locked", "{t}");
    assert_eq!(body_lock(&t)["constraint_ok"], false, "{t}");
    assert_eq!(t["policies_intact"], false);
    let listed = s.admin("GET", "/admin/tables", None).await.body;
    let notes = listed["tables"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "notes")
        .unwrap()
        .clone();
    assert_eq!(notes["policies_intact"], false);

    // Every schema change on the table is refused; another table is not affected.
    let refused = [
        s.admin(
            "PUT",
            "/admin/tables/notes/access",
            Some(json!({ "access": "owner" })),
        )
        .await,
        s.admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "x", "type": "text" })),
        )
        .await,
        s.admin(
            "POST",
            "/admin/tables/notes/columns/title/lock",
            Some(json!({})),
        )
        .await,
        s.admin("DELETE", "/admin/tables/notes/columns/n", Some(json!({})))
            .await,
        s.admin(
            "DELETE",
            "/admin/tables/notes",
            Some(json!({ "confirm": "notes" })),
        )
        .await,
    ];
    for r in refused {
        assert_eq!(
            (r.status, r.code()),
            (409, "manifest_mismatch"),
            "{}",
            r.body
        );
    }
    let r = s
        .admin(
            "PUT",
            "/admin/tables/other/access",
            Some(json!({ "access": "owner" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // Policies rebuilt meanwhile (as at startup) still check the column: they come from the
    // manifest as well as from the constraints.
    {
        let mut conn = s.st().admin_pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        haystash_db::rebuild_policies(&tx, &s.st().roles, s.st().manifest_body().as_ref(), "notes")
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    for policy in ["hs_owner", "hs_owner_only"] {
        let check = policy_check(&s, "notes", policy).await;
        assert!(check.contains("body"), "{policy}: {check}");
    }

    // Repair refuses while a value is not a cell, and says how many.
    let repair = "/admin/tables/notes/policies/repair";
    let r = s.admin("POST", repair, Some(json!({}))).await;
    assert_eq!((r.status, r.code()), (409, "not_cells"), "{}", r.body);
    assert_eq!(r.body["count"], 1, "{}", r.body);
    assert!(
        !r.body.to_string().contains("dba planted"),
        "no value in the answer"
    );
    pg.batch_execute("UPDATE notes SET body = NULL")
        .await
        .unwrap();
    let r = s.admin("POST", repair, Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(body_lock(&r.body)["constraint_ok"], true, "{}", r.body);
    assert_eq!(r.body["policies_intact"], true);
    let err = pg
        .execute("UPDATE notes SET body = 'plain again'", &[])
        .await
        .unwrap_err();
    assert_eq!(
        err.as_db_error().unwrap().constraint(),
        Some("hs_lock_body")
    );
    let r = s
        .admin(
            "PUT",
            "/admin/tables/notes/access",
            Some(json!({ "access": "owner" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // A second hs_lock_ constraint on the column (here one that allows anything) is a mismatch
    // as well, whichever Postgres lists first; repair leaves only the server's.
    pg.batch_execute(
        "ALTER TABLE notes ADD CONSTRAINT hs_lock_body_too CHECK (body IS NULL OR length(body) > 0)",
    )
        .await
        .unwrap();
    let t = s.admin("GET", "/admin/tables/notes", None).await.body;
    assert_eq!(body_lock(&t)["constraint_ok"], false, "{t}");
    let r = s.admin("POST", repair, None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(body_lock(&r.body)["constraint_ok"], true, "{}", r.body);
    let names: Vec<String> = pg
        .query(
            "SELECT conname::text FROM pg_constraint WHERE conrelid = 'notes'::regclass
             AND starts_with(conname::text, 'hs_lock_')",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(names, ["hs_lock_body"]);
    assert_eq!(
        s.admin("POST", "/admin/tables/nope/policies/repair", None)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn scrub_route_rewrites_the_table_on_a_clean_connection() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let secret = format!("scrub-{}", s.st().project);
    let pg = s.pg().await;
    pg.batch_execute(
        "CREATE TABLE public.diary (id int PRIMARY KEY, owner text NOT NULL, entry text)",
    )
    .await
    .unwrap();
    pg.execute(
        "INSERT INTO diary VALUES (1, $1, $2)",
        &[&alice.user_id, &secret],
    )
    .await
    .unwrap();
    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns/entry/lock",
            Some(json!({})),
        )
        .await;
    assert_eq!(r.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    // The sealer's update leaves the Waiting cell's row version behind in the table file.
    let file = || async {
        pg.batch_execute("CHECKPOINT").await.unwrap();
        let path: String = pg
            .query_one(
                "SELECT current_setting('data_directory') || '/' || pg_relation_filepath('diary')",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        std::fs::read(path).ok()
    };
    let has = |bytes: &[u8]| bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
    let before = file().await;
    let r = s
        .admin("POST", "/admin/tables/diary/scrub", Some(json!({})))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "scrubbed": true }));
    // Readable when the tests run as the cluster's OS user or root.
    if let Some(before) = before {
        assert!(has(&before), "the search finds the old row version");
        // VACUUM FULL keeps a version some open transaction may still see (another test's
        // session, an autovacuum): it goes at a later scrub, once that transaction ends.
        let mut gone = false;
        for _ in 0..20 {
            if !has(&file().await.unwrap()) {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            let r = s.admin("POST", "/admin/tables/diary/scrub", None).await;
            assert_eq!(r.status, 200, "{}", r.body);
        }
        assert!(gone, "VACUUM FULL left the old row version");
    }
    // The connection it used went back to the pool clean.
    for _ in 0..4 {
        let c = s.st().pool.get().await.unwrap();
        let t: String = c.query_one("SHOW lock_timeout", &[]).await.unwrap().get(0);
        assert_eq!(t, "0");
    }
    assert_eq!(
        s.admin("POST", "/admin/tables/nope/scrub", None)
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn rows_view_shows_cells_exactly_as_stored() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let mut cells = Vec::new();
    for i in 0..3 {
        let row = s.lock(
            &alice,
            "notes",
            json!({ "title": format!("t{i}"), "n": i, "body": "secret" }),
        );
        cells.push(row["body"].clone());
        let r = s
            .write("POST", "/v1/rows/notes", As::User(&alice), Some(row))
            .await;
        assert_eq!(r.status, 201);
    }
    let r = s
        .admin("GET", "/admin/tables/notes/rows?limit=2&offset=0", None)
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["total"], 3);
    assert_eq!(r.rows().len(), 2);
    let r = s.admin("GET", "/admin/tables/notes/rows", None).await;
    let mut seen: Vec<Value> = r.rows().iter().map(|row| row["body"].clone()).collect();
    seen.sort_by_key(|v| v.to_string());
    cells.sort_by_key(|v| v.to_string());
    assert_eq!(seen, cells, "cells exactly as stored, never opened");
    assert!(!r.body.to_string().contains("secret"));
    let r = s
        .admin("GET", "/admin/tables/notes/rows?limit=5000&offset=1", None)
        .await;
    assert_eq!(r.rows().len(), 2, "limit is capped at 200, offset applies");
    for q in ["limit=abc", "offset=-1"] {
        let r = s
            .admin("GET", &format!("/admin/tables/notes/rows?{q}"), None)
            .await;
        assert_eq!(r.status, 400, "{q}");
    }
    assert_eq!(
        s.admin("GET", "/admin/tables/nope/rows", None).await.status,
        404
    );
}

#[tokio::test]
async fn bulk_insert_validates_every_row_before_any_sql() {
    let s = start().await;
    s.notes().await;
    s.import_user("imp_x", "x@example.com").await;
    let path = "/admin/tables/notes/rows";
    let count = || async {
        s.pg()
            .await
            .query_one("SELECT count(*) FROM notes", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let mut rows: Vec<Value> = (0..10)
        .map(|i| json!({ "owner": "imp_x", "title": format!("t{i}"), "n": i, "body": null }))
        .collect();
    rows[9]["body"] = json!("plaintext for a locked column");
    for (body, status, code) in [
        (json!(rows), 403, "locked_column"),
        (
            json!([{ "owner": "u", "title": "a" }, { "owner": "u" }]),
            400,
            "inconsistent_rows",
        ),
        (json!([{ "owner": "u", "nope": 1 }]), 400, "unknown_column"),
        (json!([]), 400, "invalid_body"),
        (json!({ "owner": "u" }), 400, "invalid_body"),
        (json!([1]), 400, "invalid_body"),
        (
            Value::Array(vec![json!({ "owner": "u" }); 5001]),
            400,
            "invalid_body",
        ),
    ] {
        let r = s.admin("POST", path, Some(body)).await;
        assert_eq!((r.status, r.code()), (status, code), "{}", r.body);
        assert_eq!(count().await, 0, "nothing is written when a row is refused");
    }
    rows[9]["body"] = Value::Null;
    let r = s.admin("POST", path, Some(json!(rows))).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "inserted": 10, "existing": 0, "unknown_owner": 0 })
    );
    let r = s
        .admin(
            "POST",
            path,
            Some(Value::Array(vec![json!({ "owner": "imp_x" }); 5000])),
        )
        .await;
    assert_eq!(
        r.body,
        json!({ "inserted": 5000, "existing": 0, "unknown_owner": 0 })
    );
    assert_eq!(count().await, 5010);
    assert_eq!(
        s.admin("POST", "/admin/tables/nope/rows", Some(json!([{}])))
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn bulk_insert_options_skip_existing_rows_and_unknown_owners() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    s.import_user("imp_gone", "gone@example.com").await;
    let r = send(with_token(
        &s,
        "DELETE",
        "/gate/admin/imports/imp_gone",
        &s.admin_token,
    ))
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let pg = s.pg().await;
    pg.batch_execute(
        "CREATE TABLE public.pets (code text PRIMARY KEY, owner text, data jsonb, secret text)",
    )
    .await
    .unwrap();
    let r = s
        .admin(
            "POST",
            "/admin/tables/pets/columns/secret/lock",
            Some(json!({})),
        )
        .await;
    assert_eq!(r.body["state"], "locked", "{}", r.body);
    let a = alice.user_id.as_str();
    let insert = |query: &'static str, rows: Value| {
        let s = &s;
        async move {
            s.admin(
                "POST",
                &format!("/admin/tables/pets/rows{query}"),
                Some(rows),
            )
            .await
        }
    };
    let data = |code: &'static str| {
        let pg = &pg;
        async move {
            pg.query_opt("SELECT data FROM pets WHERE code = $1", &[&code])
                .await
                .unwrap()
                .map(|r| r.get::<_, Option<Value>>(0))
        }
    };
    let count = || async {
        pg.query_one("SELECT count(*) FROM pets", &[])
            .await
            .unwrap()
            .get::<_, i64>(0)
    };

    // Without options a row whose owner the Key Gate does not know is refused, with how many and
    // up to five of them, and nothing is written: such a row would block every later lock.
    let rows = json!([
        { "code": "p1", "owner": a, "data": { "k": 1 }, "secret": null },
        { "code": "p2", "owner": "nobody", "data": null, "secret": null },
    ]);
    let r = insert("", rows.clone()).await;
    assert_eq!((r.status, r.code()), (400, "unknown_owner"), "{}", r.body);
    assert_eq!(r.body["count"], 1, "{}", r.body);
    assert_eq!(r.body["examples"], json!(["nobody"]), "{}", r.body);
    assert_eq!(count().await, 0);
    let many: Vec<Value> = (0..7)
        .map(|i| json!({ "code": format!("x{i}"), "owner": format!("ghost{i}") }))
        .chain([json!({ "code": "x7", "owner": null })])
        .collect();
    let r = insert("", json!(many)).await;
    assert_eq!((r.status, r.code()), (400, "unknown_owner"), "{}", r.body);
    assert_eq!(r.body["count"], 8, "{}", r.body);
    assert_eq!(
        r.body["examples"].as_array().unwrap().len(),
        5,
        "{}",
        r.body
    );
    assert_eq!(count().await, 0);
    let r = insert("?unknown_owners=maybe", rows.clone()).await;
    assert_eq!((r.status, r.code()), (400, "invalid_query"), "{}", r.body);

    // unknown_owners=allow inserts them anyway, and says how many; a JSON null is SQL NULL (also
    // in jsonb), and an existing key is refused with nothing written.
    let r = insert("?unknown_owners=allow", rows).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "inserted": 2, "existing": 0, "unknown_owner": 1 })
    );
    assert_eq!(data("p2").await, Some(None), "SQL NULL, not a JSON null");
    let r = insert(
        "",
        json!([{ "code": "p3", "owner": a }, { "code": "p1", "owner": a }]),
    )
    .await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(count().await, 2);

    // on_conflict=skip: existing keys are left as they are.
    let r = insert(
        "?on_conflict=skip",
        json!([
            { "code": "p1", "owner": a, "data": { "k": 2 } },
            { "code": "p3", "owner": "imp_bob", "data": null },
        ]),
    )
    .await;
    assert_eq!(
        r.body,
        json!({ "inserted": 1, "existing": 1, "unknown_owner": 0 })
    );
    assert_eq!(data("p1").await, Some(Some(json!({ "k": 1 }))));

    // unknown_owners=skip: no such user, a deleted import, and a null owner are left out.
    let r = insert(
        "?unknown_owners=skip",
        json!([
            { "code": "p4", "owner": a },
            { "code": "p5", "owner": "nobody" },
            { "code": "p6", "owner": "imp_gone" },
            { "code": "p7", "owner": null },
            { "code": "p8", "owner": "imp_bob" },
        ]),
    )
    .await;
    assert_eq!(
        r.body,
        json!({ "inserted": 2, "existing": 0, "unknown_owner": 3 })
    );
    for gone in ["p5", "p6", "p7"] {
        assert_eq!(data(gone).await, None, "{gone}");
    }

    // Both together.
    let r = insert(
        "?on_conflict=skip&unknown_owners=skip",
        json!([
            { "code": "p4", "owner": a },
            { "code": "p9", "owner": "nobody" },
            { "code": "p10", "owner": a },
        ]),
    )
    .await;
    assert_eq!(
        r.body,
        json!({ "inserted": 1, "existing": 1, "unknown_owner": 1 })
    );
    assert_eq!(count().await, 6);

    // Every check still applies to every row, the ones an option leaves out included.
    let r = insert(
        "?on_conflict=skip&unknown_owners=skip",
        json!([{ "code": "p1", "owner": "nobody", "secret": "plaintext" }]),
    )
    .await;
    assert_eq!((r.status, r.code()), (403, "locked_column"), "{}", r.body);
    let r = insert("?on_conflict=sometimes", json!([{ "code": "p11" }])).await;
    assert_eq!((r.status, r.code()), (400, "invalid_query"), "{}", r.body);
    assert_eq!(count().await, 6);
}

#[tokio::test]
async fn import_users_route_reports_skips() {
    let s = start().await;
    s.sign_up("taken@example.com").await;
    let users = json!([
        { "id": "u1", "email": "One@Example.com", "name": "One", "password_hash": IMPORTED_HASH },
        { "id": "u2", "email": "two@example.com", "password_hash": IMPORTED_HASH },
        { "id": "u3", "email": "one@example.com", "password_hash": IMPORTED_HASH },
        { "id": "u4", "email": "taken@example.com", "password_hash": IMPORTED_HASH },
        { "id": "u5", "email": "five@example.com", "password_hash": "md5$not-a-supported-hash" },
        { "id": "bad id!", "email": "six@example.com", "password_hash": IMPORTED_HASH },
        { "id": "u7", "email": "not an email", "password_hash": IMPORTED_HASH },
    ]);
    let r = s
        .admin("POST", "/admin/import/users", Some(users.clone()))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["imported"], 2);
    let skipped = r.body["skipped"].as_array().unwrap();
    let emails: Vec<&str> = skipped
        .iter()
        .map(|x| x["email"].as_str().unwrap())
        .collect();
    assert_eq!(
        emails,
        [
            "one@example.com",
            "taken@example.com",
            "five@example.com",
            "six@example.com",
            "not an email"
        ]
    );
    assert!(skipped
        .iter()
        .all(|x| x["reason"].as_str().is_some_and(|r| !r.is_empty())));
    assert!(!r.body.to_string().contains("$2b$"), "no hash is echoed");
    // Re-running imports nothing.
    let r = s.admin("POST", "/admin/import/users", Some(users)).await;
    assert_eq!(r.body["imported"], 0);
    // The imported user can claim with the old password.
    let one = s.claim("one@example.com").await;
    assert_eq!(one.user_id, "u1");
    for body in [
        json!({}),
        json!([{ "id": "x", "email": "x@example.com" }]),
        json!([{ "id": 1, "email": "x@example.com", "password_hash": "h" }]),
    ] {
        let r = s.admin("POST", "/admin/import/users", Some(body)).await;
        assert_eq!((r.status, r.code()), (400, "invalid_body"));
    }
}

#[tokio::test]
async fn service_key_rotation_invalidates_the_old_key() {
    let mut s = start().await;
    s.notes().await;
    let r = s.admin("GET", "/admin/keys", None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body["suffix"], s.service_key[s.service_key.len() - 4..]);
    assert!(r.body["created"].as_u64().unwrap() > 0);
    assert_eq!(s.get("/v1/rows/notes", As::Service).await.status, 200);

    let old = s.service_key.clone();
    let r = s.admin("POST", "/admin/keys/rotate", Some(json!({}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let new = r.body["key"].as_str().unwrap().to_string();
    assert!(new.starts_with("hsk_") && new.len() == 47 && new != old);
    let keys = s.admin("GET", "/admin/keys", None).await.body;
    assert_eq!(keys["suffix"], new[new.len() - 4..]);
    assert_eq!(keys["created"], r.body["created"]);
    assert!(
        !keys.to_string().contains(&new[4..]),
        "the key is shown once"
    );

    assert_eq!(
        s.get("/v1/rows/notes", As::Service).await.status,
        401,
        "old key"
    );
    s.service_key = new.clone();
    assert_eq!(
        s.get("/v1/rows/notes", As::Service).await.status,
        200,
        "new key"
    );
    let stored = std::fs::read_to_string(s.dir.join("service.key.hash")).unwrap();
    assert!(!stored.contains(&new[4..]) && !stored.contains(&old[4..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(s.dir.join("service.key.hash"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // It survives a restart; the old one stays dead.
    s.restart().await;
    assert_eq!(s.get("/v1/rows/notes", As::Service).await.status, 200);
    s.service_key = old;
    assert_eq!(s.get("/v1/rows/notes", As::Service).await.status, 401);
}

#[tokio::test]
async fn manifest_route() {
    let s = start().await;
    let r = s.admin("GET", "/admin/manifest", None).await;
    assert_eq!(
        r.body,
        json!({ "version": 0, "claim": null, "manifest": null })
    );
    s.notes().await;
    let r = s.admin("GET", "/admin/manifest", None).await;
    assert_eq!(r.body["version"], 1);
    assert_eq!(r.body["claim"]["kind"], "manifest");
    // The claim exactly as `/v1/manifest` serves it to devices, and its body decoded.
    let v1 = s.get("/v1/manifest", As::Anon).await;
    assert_eq!(r.body["claim"], v1.body["claim"]);
    let body = haystash_core::encoding::unb64(r.body["claim"]["body"].as_str().unwrap()).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(r.body["manifest"], body);
    assert_eq!(body["project"], s.st().project);
    assert_eq!(body["columns"][0]["column"], "body");
}

/// The device side of §3.1: accept the server's current manifest into `state`.
async fn device_accepts(
    s: &Server,
    state: &mut haystash_core::locked::ManifestState,
) -> Result<u64, haystash_core::locked::ManifestError> {
    let r = s.get("/v1/manifest", As::Anon).await;
    let claim: haystash_core::claim::Claim =
        serde_json::from_value(r.body["claim"].clone()).unwrap();
    state
        .accept(&claim, r.body["gate_key"].as_str().unwrap(), None, &[])
        .map(|b| b.version)
}

/// Copy every Key Gate table (schema `hs_gate`) into schema `to`, replacing what `to` held: a
/// backup of the gate's state, or (from the backup) a restore.
async fn copy_gate_tables(s: &Server, from: &str, to: &str) {
    let mut sql = format!("CREATE SCHEMA IF NOT EXISTS {to};");
    for t in haystash_gate::store::DATA_TABLES {
        if to == "hs_gate" {
            sql += &format!("TRUNCATE hs_gate.{t}; INSERT INTO hs_gate.{t} SELECT * FROM {from}.{t};");
        } else {
            sql += &format!("DROP TABLE IF EXISTS {to}.{t}; CREATE TABLE {to}.{t} AS TABLE {from}.{t};");
        }
    }
    s.pg().await.batch_execute(&sql).await.unwrap();
}

/// §3 "After restoring a backup": a restored Key Gate signs an older version than devices have
/// seen, and they refuse it; `POST /admin/manifest/skip` signs the same list further on, devices
/// accept it, and a write made against an older version is stale.
#[tokio::test]
async fn manifest_skip_recovers_from_a_restored_backup() {
    let mut s = start().await;
    let skip = |body: Value| {
        let s = &s;
        async move { s.admin("POST", "/admin/manifest/skip", Some(body)).await }
    };
    let r = skip(json!({ "by": 1, "confirm": "skip" })).await;
    assert_eq!((r.status, r.code()), (409, "no_manifest"), "{}", r.body);
    s.notes().await;
    assert_eq!(s.st().manifest_version(), 1);

    // Back up the Key Gate's tables at version 1.
    // The manifest anchor in the data directory is backed up with them (SELF_HOSTING.md).
    let cfg = s.stop().await;
    copy_gate_tables(&s, "hs_gate", "gate_backup").await;
    let anchor = s.dir.join("manifest.anchor");
    let anchor_backup = std::fs::read(&anchor).unwrap();
    s.resume(cfg).await;
    let mut device = haystash_core::locked::ManifestState::default();
    assert_eq!(device_accepts(&s, &mut device).await, Ok(1));
    let skip = |body: Value| {
        let s = &s;
        async move { s.admin("POST", "/admin/manifest/skip", Some(body)).await }
    };
    for (body, code) in [
        (json!({ "by": 1 }), "confirm_required"),
        (json!({ "by": 1, "confirm": "yes" }), "confirm_required"),
        (json!({ "by": 0, "confirm": "skip" }), "invalid_skip"),
        (
            json!({ "by": 1_000_001, "confirm": "skip" }),
            "invalid_skip",
        ),
        (json!({ "by": -1, "confirm": "skip" }), "invalid_skip"),
        (json!({ "by": "2", "confirm": "skip" }), "invalid_skip"),
        (json!({ "confirm": "skip" }), "invalid_skip"),
    ] {
        let r = skip(body.clone()).await;
        assert_eq!((r.status, r.code()), (400, code), "{body}: {}", r.body);
    }
    assert_eq!(s.st().manifest_version(), 1);
    let r = skip(json!({ "by": 1, "confirm": "skip" })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "manifest_version": 2 }));
    assert_eq!(device_accepts(&s, &mut device).await, Ok(2));

    // Restore the backup: version 1 again, which the device refuses.
    let cfg = s.stop().await;
    copy_gate_tables(&s, "gate_backup", "hs_gate").await;
    std::fs::write(&anchor, &anchor_backup).unwrap();
    s.resume(cfg).await;
    assert_eq!(s.st().manifest_version(), 1);
    assert_eq!(
        device_accepts(&s, &mut device).await,
        Err(haystash_core::locked::ManifestError::Rollback)
    );

    // The operator skips past every version devices may have seen.
    let r = s
        .admin(
            "POST",
            "/admin/manifest/skip",
            Some(json!({ "by": 5, "confirm": "skip" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "manifest_version": 6 }));
    assert_eq!(
        s.admin("GET", "/admin/manifest", None).await.body["version"],
        6
    );
    assert_eq!(device_accepts(&s, &mut device).await, Ok(6));
    assert_eq!(s.manifest().columns.len(), 1, "the same list");

    // A write made against an older version is stale; one at the new version goes through.
    let (alice, _) = s.sign_up("alice@example.com").await;
    let row = s.lock(&alice, "notes", json!({ "title": "t", "body": "b" }));
    let r = send(
        s.req("POST", "/v1/rows/notes", As::User(&alice))
            .header("x-haystash-manifest", "2")
            .json(&row),
    )
    .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"), "{}", r.body);
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&alice), Some(row))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.header("x-haystash-manifest"), Some("6"));
}

/// `HAYSTASH_SIGNUPS_PER_HOUR` (§1) reaches the Key Gate: sign-ups one address may start per
/// hour.
#[tokio::test]
async fn sign_ups_per_hour_reach_the_key_gate() {
    let s = start_configured(TestDb::create(), |c| c.signups_per_hour = 2.0).await;
    s.sign_up("one@example.com").await;
    s.sign_up("two@example.com").await;
    let third =
        haystash_sdk::Account::sign_up(&s.platform, "three@example.com", "T", PW, "d").await;
    assert!(third.is_err(), "a third sign-up within the hour is refused");
}

/// Device review L9: the Key Gate's user directory (anyone's public sealing key) is not served
/// by haystash-db, under either gate prefix.
#[tokio::test]
async fn the_key_gate_directory_is_not_served() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    for path in [
        "/gate/v1/directory",
        "/gate/directory",
        "/gate/v1/directory?q=alice",
    ] {
        let r = s.get(path, As::User(&alice)).await;
        assert_eq!(r.status, 404, "{path}: {}", r.body);
    }
    assert_eq!(s.get("/gate/v1/me", As::User(&alice)).await.status, 200);
}

/// `GET /admin/whoami` (§6.3): the project, for checking a token cheaply.
#[tokio::test]
async fn whoami_names_the_project() {
    let s = start().await;
    let r = s.admin("GET", "/admin/whoami", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "project": s.st().project }));
    let r = send(with_token(&s, "GET", "/admin/whoami", "wrong")).await;
    assert_eq!(r.status, 401);
}

/// A web directory of our own: what is served, and what is not.
#[tokio::test]
async fn static_files_are_served_safely() {
    let web = temp_dir();
    let console = web.join("apps/console");
    std::fs::create_dir_all(console.join("views")).unwrap();
    std::fs::create_dir_all(console.join("shots")).unwrap();
    std::fs::create_dir_all(web.join("packages/db/pkg")).unwrap();
    std::fs::create_dir_all(web.join("packages/db/test")).unwrap();
    std::fs::create_dir_all(web.join("packages/db/node_modules/x")).unwrap();
    std::fs::create_dir_all(web.join("apps/site/demo")).unwrap();
    std::fs::create_dir_all(web.join("apps/site/offline-demo")).unwrap();
    for (path, text) in [
        ("apps/site/demo/index.html", "<!doctype html>journal"),
        ("apps/site/offline-demo/index.html", "<!doctype html>notes"),
        ("apps/site/offline-demo/setup.mjs", "secret setup"),
        ("apps/console/index.html", "<!doctype html>console"),
        ("apps/console/app.js", "export {}"),
        ("apps/console/views/lock.js", "export {}"),
        ("apps/console/dev-mock.mjs", "secret mock"),
        ("apps/console/.env", "SECRET=1"),
        ("apps/console/README.md", "readme"),
        ("apps/console/shots/a.png", "png"),
        ("packages/db/db.js", "export const db = 1"),
        ("packages/db/index.d.ts", "export {}"),
        ("packages/db/pkg/x_bg.wasm", "\0asm"),
        ("packages/db/test/index.js", "test"),
        ("packages/db/node_modules/x/y.js", "dep"),
        ("packages/db/package.json", "{\"secret\": 1}"),
        ("apps/console/data.json", "{\"secret\": 1}"),
        ("outside.js", "outside"),
    ] {
        std::fs::write(web.join(path), text).unwrap();
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(web.join("outside.js"), console.join("escape.js")).unwrap();
        std::os::unix::fs::symlink(console.join("app.js"), console.join("alias.js")).unwrap();
        std::os::unix::fs::symlink(&web, console.join("up")).unwrap();
        // Visible names linking to hidden places inside the served directory.
        let sdk = web.join("packages/db");
        std::os::unix::fs::symlink(sdk.join("node_modules/x/y.js"), sdk.join("dep.js")).unwrap();
        std::os::unix::fs::symlink(sdk.join("test/index.js"), sdk.join("t.js")).unwrap();
        std::os::unix::fs::symlink(console.join(".env"), console.join("env.js")).unwrap();
    }
    let web_dir = web.clone();
    let s = start_configured(TestDb::create(), move |c| c.web_dir = web_dir).await;
    let plain = haystash_db::tls::http_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let get = |path: &str| send(plain.get(format!("{}{path}", s.base)));
    for (path, ty) in [
        ("/console/", "text/html; charset=utf-8"),
        ("/console/index.html", "text/html; charset=utf-8"),
        ("/console/app.js", "text/javascript; charset=utf-8"),
        ("/console/views/lock.js", "text/javascript; charset=utf-8"),
        ("/sdk/db.js", "text/javascript; charset=utf-8"),
        ("/sdk/index.d.ts", "application/typescript; charset=utf-8"),
        ("/sdk/pkg/x_bg.wasm", "application/wasm"),
    ] {
        let r = get(path).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("content-type"), Some(ty), "{path}");
        assert_eq!(r.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(r.header("referrer-policy"), Some("no-referrer"));
        let console = path.starts_with("/console/");
        assert_eq!(r.header("x-frame-options").is_some(), console, "{path}");
        // The SDK may be imported from any origin; nothing else is shared cross-origin.
        let sdk = path.starts_with("/sdk/");
        assert_eq!(
            r.header("access-control-allow-origin"),
            sdk.then_some("*"),
            "{path}"
        );
        if console {
            assert_eq!(r.header("x-frame-options"), Some("DENY"));
            assert!(r
                .header("content-security-policy")
                .unwrap()
                .contains("frame-ancestors 'none'"));
        }
    }
    #[cfg(unix)]
    assert_eq!(
        get("/console/alias.js").await.status,
        200,
        "a link inside stays inside"
    );
    for path in [
        "/console/dev-mock.mjs",
        "/console/.env",
        "/console/README.md",
        "/console/shots/a.png",
        "/console/views",
        "/console/views/",
        "/console/escape.js",
        "/console/up/outside.js",
        "/console/%2e%2e/outside.js",
        "/console/..%2Foutside.js",
        "/console/%2e%2e%2f%2e%2e%2fCargo.toml",
        "/sdk/test/index.js",
        "/sdk/node_modules/x/y.js",
        "/sdk/package.json",
        "/console/data.json",
        "/sdk/dep.js",
        "/sdk/t.js",
        "/console/env.js",
        "/sdk/",
        // The example app is off unless HAYSTASH_EXAMPLES=1 (L3).
        "/journal",
        "/journal/",
        "/journal/index.html",
        "/offline-notes/",
        "/offline-notes/index.html",
    ] {
        let r = get(path).await;
        assert_eq!(r.status, 404, "{path}: {}", r.body);
        assert!(!r.body.to_string().contains("secret") && !r.body.to_string().contains("outside"));
    }
    let r = get("/").await;
    assert!(r.status / 100 == 3, "{}", r.status);
    assert_eq!(r.header("location"), Some("/console/"));
    let r = get("/console").await;
    assert_eq!(r.header("location"), Some("/console/"));
    // The security headers are on every response.
    for path in ["/health", "/admin/overview", "/v1/manifest", "/gate/info"] {
        let r = get(path).await;
        assert!(r.header("access-control-allow-origin").is_none(), "{path}");
        assert_eq!(
            r.header("x-content-type-options"),
            Some("nosniff"),
            "{path}"
        );
        assert_eq!(r.header("referrer-policy"), Some("no-referrer"), "{path}");
    }
    drop(s);

    // With the example app on, it comes with the console's protections: no framing and a
    // content security policy (its own page's, which lets the SDK compile WebAssembly).
    let web_dir = web.clone();
    let s = start_configured(TestDb::create(), move |c| {
        c.web_dir = web_dir;
        c.examples = true;
    })
    .await;
    for path in [
        "/journal/",
        "/journal/index.html",
        "/offline-notes/",
        "/offline-notes/index.html",
    ] {
        let r = send(plain.get(format!("{}{path}", s.base))).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("x-frame-options"), Some("DENY"), "{path}");
        let csp = r.header("content-security-policy").unwrap_or_default();
        assert!(
            csp.contains("frame-ancestors 'none'") && csp.contains("default-src 'none'"),
            "{path}: {csp}"
        );
    }
    let r = send(plain.get(format!("{}/journal", s.base))).await;
    assert_eq!(r.header("location"), Some("/journal/"));
    let r = send(plain.get(format!("{}/offline-notes", s.base))).await;
    assert_eq!(r.header("location"), Some("/offline-notes/"));
    // Its setup script is not served.
    let r = send(plain.get(format!("{}/offline-notes/setup.mjs", s.base))).await;
    assert_eq!(r.status, 404);
    drop(s);
    let _ = std::fs::remove_dir_all(&web);
}

/// The repository's own console and SDK are served from the default web directory.
#[tokio::test]
async fn the_repository_console_and_sdk_are_served() {
    let s = start().await;
    for (path, ty) in [
        ("/console/", "text/html; charset=utf-8"),
        ("/console/styles.css", "text/css; charset=utf-8"),
        ("/sdk/db.js", "text/javascript; charset=utf-8"),
        ("/sdk/pkg/haystash_db_wasm_bg.wasm", "application/wasm"),
    ] {
        let r = send(s.http.get(format!("{}{path}", s.base))).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.header("content-type"), Some(ty), "{path}");
    }
    for path in [
        "/console/dev-mock.mjs",
        "/console/test.mjs",
        "/sdk/test/index.js",
        "/console/README.md",
    ] {
        assert_eq!(
            send(s.http.get(format!("{}{path}", s.base))).await.status,
            404,
            "{path}"
        );
    }
}

// ---- Task 4 follow-ups -----------------------------------------------------------------------

/// Another session holding `haystash.tables` cannot make a `/v1` request wait without limit.
#[tokio::test]
async fn a_locked_metadata_table_cannot_stall_a_request() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let mut pg = s.pg().await;
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE haystash.tables IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let t = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(15),
        s.get("/v1/rows/notes", As::User(&alice)),
    )
    .await
    .expect("the request must not wait without limit");
    assert_eq!((r.status, r.code()), (409, "busy"), "{}", r.body);
    assert!(t.elapsed() < Duration::from_secs(9));
    tx.rollback().await.unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&alice)).await.status, 200);
}

/// A restart takes no `ACCESS EXCLUSIVE` lock on `haystash.tables` (so readers do not stop it),
/// and a session holding that table makes startup fail within seconds, saying why.
#[tokio::test]
async fn startup_does_not_lock_the_metadata_table() {
    let mut s = start().await;
    s.notes().await;
    let mut pg = s.pg().await;
    {
        let tx = pg.transaction().await.unwrap();
        tx.batch_execute("SELECT count(*) FROM haystash.tables")
            .await
            .unwrap();
        let t = Instant::now();
        s.restart().await;
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
        tx.rollback().await.unwrap();
    }
    let run = s.run.take().unwrap();
    let cfg = run.state.cfg.clone();
    run.stop().await;
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE haystash.tables IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let t = Instant::now();
    let err = tokio::time::timeout(Duration::from_secs(20), haystash_db::start(cfg))
        .await
        .expect("startup must not wait without limit")
        .err()
        .expect("startup fails while the table is held");
    assert!(t.elapsed() < Duration::from_secs(12));
    let text = format!("{err:#}").to_lowercase();
    assert!(text.contains("lock") || text.contains("in use"), "{text}");
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn row_counts_past_their_time_budget_are_null() {
    let s = start_configured(TestDb::create(), |c| {
        c.admin_count_budget = Duration::from_millis(5)
    })
    .await;
    s.pg()
        .await
        .batch_execute(
            "CREATE TABLE public.big (id int PRIMARY KEY, owner text);
             INSERT INTO big SELECT g, 'o' FROM generate_series(1, 1000000) g;",
        )
        .await
        .unwrap();
    let r = s.admin("GET", "/admin/tables/big", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["row_count"], Value::Null, "{}", r.body);
    assert_eq!(r.body["name"], "big");
    let r = s.admin("GET", "/admin/tables", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["tables"][0]["row_count"], Value::Null);
    let r = s.admin("GET", "/admin/overview", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

/// A free port on 127.0.0.1 that nothing listens on (for now).
fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test]
async fn startup_waits_for_postgres_and_names_only_host_and_port() {
    let dir = temp_dir();
    let port = free_port();
    let mut cfg = haystash_db::Config::new(format!("postgres://hs:s3cret-pw@127.0.0.1:{port}/db"));
    cfg.data_dir = dir.join("a");
    cfg.port = 0;
    cfg.startup_wait = Duration::from_millis(1500);
    let started = Instant::now();
    let err = haystash_db::start(cfg)
        .await
        .err()
        .expect("no Postgres there");
    let message = format!("{err:#}");
    assert!(started.elapsed() >= Duration::from_millis(1400));
    assert!(message.contains(&format!("127.0.0.1:{port}")), "{message}");
    assert!(
        message.contains("did not accept connections within"),
        "{message}"
    );
    assert!(
        !message.contains("s3cret") && !message.contains("hs:"),
        "{message}"
    );

    // Postgres that starts accepting during the wait is used: a proxy to the dev cluster opens
    // on the port a second after the server starts.
    let db = TestDb::create();
    let proxy_port = free_port();
    let url = db.url.replacen(":54329/", &format!(":{proxy_port}/"), 1);
    let proxy = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let l = tokio::net::TcpListener::bind(("127.0.0.1", proxy_port))
            .await
            .unwrap();
        loop {
            let (mut inbound, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut out = tokio::net::TcpStream::connect("127.0.0.1:54329")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
            });
        }
    });
    let mut cfg = haystash_db::Config::new(url);
    cfg.data_dir = dir.join("b");
    cfg.port = 0;
    cfg.startup_wait = Duration::from_secs(20);
    let started = Instant::now();
    let run = haystash_db::start(cfg)
        .await
        .expect("starts once Postgres answers");
    assert!(started.elapsed() >= Duration::from_millis(900));
    run.stop().await;
    proxy.abort();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn data_directory_errors_name_the_path() {
    let dir = temp_dir();
    // A directory where the service key record should be: reading it fails.
    std::fs::create_dir_all(dir.join("service.key.hash")).unwrap();
    let db = TestDb::create();
    let mut cfg = config(&db, &dir, &[]);
    cfg.startup_wait = Duration::from_secs(5);
    let err = haystash_db::start(cfg).await.err().expect("refused");
    let message = format!("{err:#}");
    assert!(
        message.contains(&dir.join("service.key.hash").display().to_string()),
        "{message}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_binary_logs_plainly_and_says_where_the_secrets_are() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    let db = TestDb::create();
    let dir = temp_dir();
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_haystash-db"))
        .env("DATABASE_URL", &db.url)
        .env("HAYSTASH_DATA_DIR", &dir)
        .env("PORT", "0")
        .env_remove("NO_COLOR")
        .env_remove("RUST_LOG")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut out = String::new();
    let read_until_key = async {
        loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).await.unwrap() == 0 {
                break;
            }
            out.push_str(&line);
            if line.contains("rotate it later") {
                break;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(60), read_until_key)
        .await
        .expect("the server starts and prints its secrets");
    let pid = child.id().unwrap().to_string();
    let killed = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap();
    assert!(killed.success());
    let status = tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .expect("stops on SIGTERM")
        .unwrap();
    stdout.read_to_string(&mut out).await.unwrap();
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .await
        .unwrap();
    // The output holds this test server's secrets: assertions say what is wrong, never print it.
    assert!(status.success(), "{status:?}");
    assert!(
        !out.contains('\x1b') && !err.contains('\x1b'),
        "colour codes in piped output"
    );
    let token_file = dir.join("admin.token");
    assert!(
        out.contains(&format!("stored in {}", token_file.display())),
        "the token's file is named"
    );
    assert!(out.contains("shown only this once"), "the service key note");
    let token = std::fs::read_to_string(&token_file).unwrap();
    assert!(
        out.contains(token.trim()),
        "the admin token is shown on first start"
    );
    assert!(out.contains("shutting down"), "a clean stop is logged");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Upgrading from a release that kept the Key Gate in SQLite (SPEC §7): on start, `gate.db` moves into
/// Postgres whole and is renamed `gate.db.migrated`; the next start leaves it alone.
#[tokio::test]
async fn start_moves_an_old_gate_db_into_postgres_once() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../gate/tests/fixtures");
    let facts: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("gate-v3.json")).unwrap()).unwrap();
    let db = TestDb::create();
    let dir = temp_dir();
    std::fs::write(
        dir.join("gate.master.key"),
        facts["master"].as_str().unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dir.join("gate.master.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    std::fs::copy(fixtures.join("gate-v3.db"), dir.join("gate.db")).unwrap();
    // The fixture's manifest names the project it was made in; this database is another one,
    // which the server rightly refuses. Its accounts are what this test moves.
    rusqlite::Connection::open(dir.join("gate.db"))
        .unwrap()
        .execute("DELETE FROM manifest", [])
        .unwrap();
    let cfg = config(&db, &dir, &[]);

    let run = haystash_db::start(cfg.clone()).await.expect("starts and moves gate.db");
    assert!(!dir.join("gate.db").exists());
    assert!(dir.join("gate.db.migrated").exists());
    let users = |run: &haystash_db::Running| {
        let gate = run.state.gate.clone();
        let ids = [
            facts["ada"]["user_id"].as_str().unwrap().to_string(),
            facts["bob"]["user_id"].as_str().unwrap().to_string(),
        ];
        async move {
            let mut known = 0;
            for id in ids {
                known += gate.user_status(&id).await.is_some() as usize;
            }
            known
        }
    };
    assert_eq!(users(&run).await, 2, "both accounts moved");
    run.stop().await;

    let run = haystash_db::start(cfg).await.expect("starts again");
    let gate_files = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("gate.db"))
        .count();
    assert_eq!(gate_files, 1, "only gate.db.migrated");
    assert_eq!(users(&run).await, 2);
    run.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}
