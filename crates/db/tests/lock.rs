//! Locking a column that holds data (`docs/db/SPEC.md` §5): dry run and blockers, step 1, the
//! sealer, purge, retirement of names, and repair after an interruption.

mod common;

use common::*;
use haystash_core::locked::{encrypt, form, open, CellCtx, Origin, CHECK_LOCKED};
use haystash_db::catalog::LockState;
use haystash_db::lock::{begin_locked, Begin};
use haystash_db::schema::put_lock_constraint;
use haystash_db::{rebuild_policies, schema_guard, sealer};
use haystash_sdk::Account;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// `diary`: owner access, standard columns plus `entry text`.
async fn diary(s: &Server) {
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "diary", "access": "owner", "columns": [{ "name": "entry", "type": "text" }] })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
}

/// Insert `diary` rows as the owner role, plaintext as before any lock.
async fn diary_rows(s: &Server, rows: &[(&str, Option<&str>)]) {
    let pg = s.pg().await;
    for (owner, entry) in rows {
        pg.execute(
            "INSERT INTO diary(owner, entry) VALUES ($1, $2)",
            &[owner, entry],
        )
        .await
        .unwrap();
    }
}

async fn lock(s: &Server, table: &str, column: &str) -> Response {
    s.admin(
        "POST",
        &format!("/admin/tables/{table}/columns/{column}/lock"),
        Some(json!({})),
    )
    .await
}

async fn dry_run(s: &Server, table: &str, column: &str) -> Response {
    s.admin(
        "POST",
        &format!("/admin/tables/{table}/columns/{column}/lock"),
        Some(json!({ "dry_run": true })),
    )
    .await
}

/// Wait until the admin API reports `table.column` as `locked`.
async fn wait_locked(s: &Server, table: &str, column: &str) {
    let start = Instant::now();
    loop {
        if s.lock_of(table, column).await["state"] == "locked" {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{table}.{column} never became locked"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn manifest_state(s: &Server, table: &str, column: &str) -> Option<String> {
    s.st().manifest_body().and_then(|m| {
        m.columns
            .iter()
            .find(|c| c.table == table && c.column == column)
            .map(|c| c.state.clone())
    })
}

/// Open a cell of `table.column` owned by `owner` with `user`'s keys.
fn open_cell(s: &Server, user: &Account, table: &str, column: &str, cell: &str) -> (Value, Origin) {
    let ctx = CellCtx {
        project: &s.st().project,
        table,
        column,
        owner: &user.user_id,
    };
    open(user.keys(), &ctx, cell).expect("the cell opens for its owner")
}

/// The column's definition, constraints and rows, as Postgres has them.
async fn snapshot(s: &Server, table: &str) -> Vec<String> {
    let pg = s.pg().await;
    let mut out: Vec<String> = pg
        .query(
            "SELECT a.attname || ' ' || format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull
             FROM pg_attribute a WHERE a.attrelid = to_regclass($1) AND a.attnum > 0 AND NOT a.attisdropped
             UNION ALL SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = to_regclass($1)
             UNION ALL SELECT polname::text FROM pg_policy WHERE polrelid = to_regclass($1)",
            &[&format!("public.{table}")],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    out.sort();
    for r in pg
        .query(&format!("SELECT t::text FROM {table} t ORDER BY 1"), &[])
        .await
        .unwrap()
    {
        out.push(r.get(0));
    }
    out
}

#[tokio::test]
async fn dry_run_changes_nothing() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("a1")),
            (&alice.user_id, None),
            ("imp_bob", Some("b1")),
            ("imp_bob", Some("b2")),
        ],
    )
    .await;
    let before = snapshot(&s, "diary").await;
    let version = s.st().manifest_version();
    let r = dry_run(&s, "diary", "entry").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({
            "table": "diary", "column": "entry", "type": "text",
            "rows_total": 4, "rows_null": 1, "rows_sealable_now": 1,
            "rows_waiting": 2, "owners_waiting": 1, "rows_owner_deleted": 0,
            "rows_owner_without_keys": 0, "blockers": [],
        })
    );
    assert_eq!(snapshot(&s, "diary").await, before);
    assert_eq!(s.st().manifest_version(), version);
    assert_eq!(s.lock_of("diary", "entry").await, Value::Null);
    let missing = dry_run(&s, "diary", "nope").await;
    assert_eq!(missing.status, 404);
}

#[tokio::test]
async fn lock_empty_column_is_immediate() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    diary(&s).await;
    // Rows, but no value in the column.
    diary_rows(&s, &[(&alice.user_id, None)]).await;
    let v = s.st().manifest_version();
    let r = lock(&s, "diary", "entry").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "state": "locked", "manifest_version": v + 1 })
    );
    assert_eq!(
        manifest_state(&s, "diary", "entry").as_deref(),
        Some("locked")
    );
    assert_eq!(s.lock_of("diary", "entry").await["state"], "locked");

    // An empty table too; and a `jsonb` column holding only JSON nulls counts as empty.
    let pg = s.pg().await;
    pg.batch_execute(
        "CREATE TABLE public.empty (id int PRIMARY KEY, owner text, v integer);
         CREATE TABLE public.js (id int PRIMARY KEY, owner text, v jsonb);",
    )
    .await
    .unwrap();
    pg.execute(
        "INSERT INTO js VALUES (1, $1, 'null'), (2, $1, NULL)",
        &[&alice.user_id],
    )
    .await
    .unwrap();
    for t in ["empty", "js"] {
        let r = lock(&s, t, "v").await;
        assert_eq!(r.body["state"], "locked", "{t}: {}", r.body);
    }
    let types: Vec<String> = pg
        .query(
            "SELECT format_type(atttypid, atttypmod) FROM pg_attribute
             WHERE attname = 'v' AND attrelid IN ('empty'::regclass, 'js'::regclass)",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(types, ["text", "text"]);
    let js: Vec<Option<String>> = pg
        .query("SELECT v FROM js ORDER BY id", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(js, [None, None]);
    // Its type is kept in the manifest.
    let m = s.manifest();
    let e = m.columns.iter().find(|c| c.table == "empty").unwrap();
    assert_eq!(e.logical_type, "integer");
}

#[tokio::test]
async fn every_blocker_is_reported_and_blocks() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let pg = s.pg().await;
    pg.batch_execute(
        "CREATE TABLE public.nopk (owner text, v text);
         CREATE TABLE public.noowner (id int PRIMARY KEY, v text);
         CREATE TABLE public.intowner (id int PRIMARY KEY, owner integer, v text);
         CREATE TABLE public.other (id int PRIMARY KEY);
         CREATE TABLE public.many (id int PRIMARY KEY, owner text NOT NULL,
           indexed text, defaulted text DEFAULT 'x', fk int REFERENCES other(id),
           generated text GENERATED ALWAYS AS (owner || '!') STORED,
           spans interval, checked text CHECK (length(checked) > 0),
           num double precision, big text, ok text);
         CREATE INDEX many_indexed ON many(indexed);
         CREATE VIEW public.many_view AS SELECT ok FROM many;",
    )
    .await
    .unwrap();
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "pub", "access": "public_read", "columns": [{ "name": "v", "type": "text" }] })),
        )
        .await;
    assert_eq!(r.status, 201);
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "locked", "access": "owner", "columns": [{ "name": "v", "type": "text", "locked": true }] })),
        )
        .await;
    assert_eq!(r.status, 201);
    pg.execute(
        "INSERT INTO many(id, owner, num, big) VALUES (1, $1, 'NaN', repeat('x', 1100000)), (2, 'nobody', 1, 'y')",
        &[&alice.user_id],
    )
    .await
    .unwrap();

    let cases: &[(&str, &str, &str, u64)] = &[
        ("nopk", "v", "no_primary_key", 0),
        ("noowner", "v", "no_owner_column", 0),
        ("intowner", "v", "no_owner_column", 0),
        ("pub", "v", "access_public_read", 0),
        ("many", "id", "column_is_primary_key", 0),
        ("many", "owner", "column_is_owner", 0),
        ("locked", "v", "already_locked", 0),
        ("many", "indexed", "column_has_index", 1),
        ("many", "defaulted", "column_has_default", 0),
        ("many", "fk", "column_has_foreign_key", 1),
        ("many", "generated", "column_is_generated", 0),
        ("many", "spans", "unsupported_type", 0),
        ("many", "checked", "column_has_dependents", 1),
        ("many", "ok", "column_has_dependents", 1),
        ("many", "ok", "rows_without_owner", 1),
        ("many", "num", "unrepresentable_values", 1),
        ("many", "big", "value_too_large", 1),
    ];
    for (table, column, code, count) in cases {
        let r = dry_run(&s, table, column).await;
        assert_eq!(r.status, 200, "{table}.{column}: {}", r.body);
        let b = r.body["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["code"] == *code)
            .unwrap_or_else(|| panic!("{table}.{column}: no {code} in {}", r.body))
            .clone();
        assert_eq!(b["count"], *count, "{table}.{column}: {b}");
        assert!(b["detail"].as_str().is_some_and(|d| !d.is_empty()));

        // The real thing is refused with the same report and changes nothing.
        let before = snapshot(&s, table).await;
        let version = s.st().manifest_version();
        let r = lock(&s, table, column).await;
        assert_eq!(r.status, 409, "{table}.{column}: {}", r.body);
        assert_eq!(r.code(), "lock_blocked");
        assert!(r.body["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["code"] == *code));
        assert_eq!(snapshot(&s, table).await, before, "{table}.{column}");
        assert_eq!(s.st().manifest_version(), version);
    }
    // The blocker's detail names the dependent objects.
    let r = dry_run(&s, "many", "ok").await;
    assert!(r.body.to_string().contains("many_view"), "{}", r.body);
}

#[tokio::test]
async fn sealer_never_overwrites_a_newer_cell() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("alice's")),
            ("imp_bob", Some("bob's first")),
            ("imp_bob", Some("bob's second")),
        ],
    )
    .await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    let bob = s.claim("bob@example.com").await;
    assert_eq!(bob.user_id, "imp_bob");

    let pg = s.pg().await;
    let rows: Vec<(Value, String)> = pg
        .query(
            "SELECT to_jsonb(id), entry FROM diary WHERE owner = 'imp_bob' ORDER BY entry",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert!(rows.iter().all(|(_, c)| form(c) == Some(Origin::Waiting)));
    let ctx = CellCtx {
        project: &s.st().project,
        table: "diary",
        column: "entry",
        owner: "imp_bob",
    };
    // Between the sealer reading the first cell and writing it back, bob writes a newer value.
    let newer = encrypt(bob.keys(), &ctx, &json!("bob's newer")).unwrap();
    pg.execute(
        "UPDATE diary SET entry = $1 WHERE to_jsonb(id) = $2",
        &[&newer, &rows[0].0],
    )
    .await
    .unwrap();
    let box_public = s.st().gate.box_public("imp_bob").await.unwrap();
    let stale = haystash_core::locked::seal_for(&box_public, &ctx, &json!("bob's first")).unwrap();
    let n = sealer::replace_waiting(
        s.st(),
        "diary",
        "entry",
        rows[0].0.clone(),
        "imp_bob",
        &rows[0].1,
        Some(&stale),
    )
    .await
    .unwrap();
    assert_eq!(n, 0, "the sealer must not overwrite the newer cell");
    // Under another owner, the replacement does not apply either.
    let wrong_owner = sealer::replace_waiting(
        s.st(),
        "diary",
        "entry",
        rows[1].0.clone(),
        &alice.user_id,
        &rows[1].1,
        None,
    )
    .await
    .unwrap();
    assert_eq!(wrong_owner, 0, "the owner is part of the condition");
    // A newer Waiting cell (only the owner role can write one) is not replaced on the strength
    // of the older one; the next pass seals the newer value.
    pg.execute(
        "UPDATE diary SET entry = 'hs0.\"bob''s changed\"' WHERE to_jsonb(id) = $1",
        &[&rows[1].0],
    )
    .await
    .unwrap();
    let n = sealer::replace_waiting(
        s.st(),
        "diary",
        "entry",
        rows[1].0.clone(),
        "imp_bob",
        &rows[1].1,
        Some(&stale),
    )
    .await
    .unwrap();
    assert_eq!(n, 0, "the old cell is part of the condition");

    sealer::pass(s.st()).await.unwrap();
    wait_locked(&s, "diary", "entry").await;
    let cell: String = pg
        .query_one(
            "SELECT entry FROM diary WHERE to_jsonb(id) = $1",
            &[&rows[0].0],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(cell, newer);
    let second: String = pg
        .query_one(
            "SELECT entry FROM diary WHERE to_jsonb(id) = $1",
            &[&rows[1].0],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        open_cell(&s, &bob, "diary", "entry", &second),
        (json!("bob's changed"), Origin::Sealed)
    );
}

#[tokio::test]
async fn a_users_first_request_after_a_lock_seals_their_cells() {
    let s = start().await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(&s, &[("imp_bob", Some("b1")), ("imp_bob", Some("b2"))]).await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    let bob = s.claim("bob@example.com").await;
    // Nothing has sealed bob's cells yet: the background pass runs once a minute.
    assert!(s
        .cells("diary", "entry")
        .await
        .iter()
        .all(|(_, c)| c.as_deref().is_some_and(|c| c.starts_with("hs0."))));
    let r = s.get("/v1/rows/diary", As::User(&bob)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    for (_, c) in s.cells("diary", "entry").await {
        let c = c.unwrap();
        assert_eq!(form(&c), Some(Origin::Sealed), "{c}");
        let (v, _) = open_cell(&s, &bob, "diary", "entry", &c);
        assert!(v == json!("b1") || v == json!("b2"));
    }
    // The hook woke the background pass, which finishes the lock.
    wait_locked(&s, "diary", "entry").await;
}

#[tokio::test]
async fn the_first_request_hook_scans_only_for_owners_left_waiting() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let (erin, _) = s.sign_up("erin@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("a")),
            ("imp_bob", Some("b1")),
            ("imp_bob", Some("b2")),
        ],
    )
    .await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    let scans = || s.st().sealer.hook_scans.load(Ordering::SeqCst);
    assert_eq!(
        s.st().sealer.waiting_owners("diary", "entry"),
        ["imp_bob".to_string()].into()
    );
    // Users the pass did not leave waiting cost no query: one with sealed cells, one with none.
    for user in [&alice, &erin, &alice] {
        let r = s.get("/v1/rows/diary", As::User(user)).await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    assert_eq!(scans(), 0, "no table query for users who were not waiting");
    // Bob claims: his first request seals his cells (one scan), and he leaves the set.
    let bob = s.claim("bob@example.com").await;
    s.get("/v1/rows/diary", As::User(&bob)).await;
    assert_eq!(scans(), 1);
    for (owner, c) in s.cells("diary", "entry").await {
        if owner == "imp_bob" {
            assert_eq!(
                open_cell(&s, &bob, "diary", "entry", &c.unwrap()).1,
                Origin::Sealed
            );
        }
    }
    assert!(s.st().sealer.waiting_owners("diary", "entry").is_empty());
    s.get("/v1/rows/diary", As::User(&bob)).await;
    assert_eq!(scans(), 1, "once sealed, bob costs nothing more");
    wait_locked(&s, "diary", "entry").await;
}

#[tokio::test]
async fn a_read_whose_hook_completes_a_lock_carries_the_new_manifest_version() {
    let s = start().await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(&s, &[("imp_bob", Some("b1")), ("imp_bob", Some("b2"))]).await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    let v = s.st().manifest_version();
    let bob = s.claim("bob@example.com").await;
    // Bob's cells are the last Waiting ones: his first read seals them and completes the lock,
    // and its response already says so.
    let r = s.get("/v1/rows/diary", As::User(&bob)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let header: u64 = r.header("x-haystash-manifest").unwrap().parse().unwrap();
    assert_eq!(header, v + 1);
    assert_eq!(
        manifest_state(&s, "diary", "entry").as_deref(),
        Some("locked")
    );
    // The client settles with the version it was just given: accepted, not stale.
    let ctx = CellCtx {
        project: &s.st().project,
        table: "diary",
        column: "entry",
        owner: &bob.user_id,
    };
    let entries: Vec<Value> = r
        .rows()
        .iter()
        .map(|row| {
            let cell = encrypt(bob.keys(), &ctx, &json!("settled")).unwrap();
            let was = haystash_core::locked::cell_digest(row["entry"].as_str().unwrap());
            json!({ "pk": row["id"], "set": { "entry": { "cell": cell, "was": was } } })
        })
        .collect();
    let r = send(
        s.req("POST", "/v1/settle/diary", As::User(&bob))
            .header("x-haystash-manifest", header.to_string())
            .json(&json!(entries)),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "settled": 2 }));
}

#[tokio::test]
async fn a_pass_that_leaves_waiting_cells_never_locks_the_table() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(&s, &[(&alice.user_id, Some("a")), ("imp_bob", Some("b"))]).await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    let attempts = || s.st().sealer.finish_attempts.load(Ordering::SeqCst);
    for _ in 0..3 {
        sealer::pass(s.st()).await.unwrap();
    }
    assert_eq!(
        attempts(),
        0,
        "bob never signed in: no pass tries to finish"
    );

    // A session reading the table holds ACCESS SHARE until it commits. A pass asking for ACCESS
    // EXCLUSIVE would wait behind it, and every /v1 read would queue behind that request.
    let reader = s.pg().await;
    reader
        .batch_execute("BEGIN; SELECT count(*) FROM diary")
        .await
        .unwrap();
    let started = Instant::now();
    let st = s.st().clone();
    let pass = tokio::spawn(async move { sealer::pass(&st).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = s.get("/v1/rows/diary", As::User(&alice)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a /v1 read waited {:?} behind a pass",
        started.elapsed()
    );
    pass.await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the pass waited {:?} for the table",
        started.elapsed()
    );
    reader.batch_execute("COMMIT").await.unwrap();
    assert_eq!(attempts(), 0);

    // Once bob has keys, a pass seals his cell and only then finishes the lock.
    s.claim("bob@example.com").await;
    sealer::pass(s.st()).await.unwrap();
    assert!(attempts() >= 1);
    wait_locked(&s, "diary", "entry").await;
}

/// Make `user` an active account without a box public key, which the Key Gate should never
/// hold: an anomaly the sealer and purge must not paper over.
async fn break_box_key(s: &Server, user: &str) {
    let n = s
        .pg()
        .await
        .execute(
            "UPDATE hs_gate.users SET box_pub = '!' WHERE id = $1",
            &[&user],
        )
        .await
        .unwrap();
    assert_eq!(n, 1);
    // As the gate would have written it: a row changed outside the gate is refused instead.
    s.st().gate.resign_user_row(user).await.unwrap();
}

#[tokio::test]
async fn an_active_account_without_keys_is_reported_and_never_purged() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(&s, &[(&alice.user_id, Some("a")), ("imp_bob", Some("b"))]).await;
    break_box_key(&s, &alice.user_id).await;
    let r = dry_run(&s, "diary", "entry").await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["rows_owner_without_keys"], 1, "{}", r.body);
    assert_eq!(r.body["rows_sealable_now"], 0);
    assert_eq!(
        r.body["rows_waiting"], 1,
        "not folded into the waiting owners"
    );
    assert_eq!(r.body["owners_waiting"], 1);
    assert_eq!(r.body["blockers"], json!([]));

    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    let before = s.cells("diary", "entry").await;
    assert!(before
        .iter()
        .all(|(_, c)| c.as_deref().is_some_and(|c| c.starts_with("hs0."))));
    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns/entry/purge",
            Some(json!({ "dry_run": true })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "to_seal": 0, "to_remove": 1, "kept_for_active_users": 1 })
    );
    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns/entry/purge",
            Some(json!({ "confirm": "diary.entry" })),
        )
        .await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.code(), "purge_incomplete");
    let message = r.body["message"].as_str().unwrap();
    assert!(
        message.contains("1 Waiting cells belong to 1 accounts"),
        "{message}"
    );
    assert!(!message.contains(&alice.user_id), "ids go to the log only");
    assert_eq!(
        s.cells("diary", "entry").await,
        before,
        "nothing was purged"
    );
    assert_eq!(s.lock_of("diary", "entry").await["state"], "locking");
}

#[tokio::test]
async fn purge_seals_owners_with_keys_first_and_leaves_other_columns() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    s.import_user("imp_carol", "carol@example.com").await;
    diary(&s).await;
    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns",
            Some(json!({ "name": "mood", "type": "text" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let pg = s.pg().await;
    for (owner, entry) in [
        (alice.user_id.as_str(), "a"),
        ("imp_bob", "b1"),
        ("imp_bob", "b2"),
        ("imp_carol", "c1"),
        ("imp_carol", "c2"),
    ] {
        pg.execute(
            "INSERT INTO diary(owner, entry, mood) VALUES ($1, $2, $2 || ' mood')",
            &[&owner, &entry],
        )
        .await
        .unwrap();
    }
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    assert_eq!(lock(&s, "diary", "mood").await.body["state"], "locking");
    // Let the passes the locks woke run, so nothing but the purge seals what follows.
    sealer::pass(s.st()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    sealer::pass(s.st()).await.unwrap();
    // Carol claims her account after the passes: her cells are still Waiting, and she has keys.
    let carol = s.claim("carol@example.com").await;
    let mood_before = s.cells("diary", "mood").await;

    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns/entry/purge",
            Some(json!({ "confirm": "diary.entry" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["sealed"], 2, "{}", r.body);
    assert_eq!(r.body["purged"], 2, "{}", r.body);
    assert_eq!(r.body["state"], "locked");
    for (owner, c) in s.cells("diary", "entry").await {
        match owner.as_str() {
            "imp_bob" => assert_eq!(c, None),
            "imp_carol" => {
                let (v, origin) = open_cell(&s, &carol, "diary", "entry", &c.unwrap());
                assert_eq!(origin, Origin::Sealed);
                assert!(v == json!("c1") || v == json!("c2"), "{v}");
            }
            _ => assert_eq!(form(&c.unwrap()), Some(Origin::Sealed)),
        }
    }
    assert_eq!(
        s.cells("diary", "mood").await,
        mood_before,
        "the other locking column is untouched"
    );
    assert_eq!(s.lock_of("diary", "mood").await["state"], "locking");
}

#[tokio::test]
async fn purge_requires_confirmation_and_completes_the_lock() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("a")),
            ("imp_bob", Some("b1")),
            ("imp_bob", Some("b2")),
        ],
    )
    .await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    assert_eq!(s.lock_of("diary", "entry").await["state"], "locking");
    let path = "/admin/tables/diary/columns/entry/purge";
    for body in [
        None,
        Some(json!({})),
        Some(json!({ "confirm": "entry" })),
        Some(json!({ "confirm": "diary" })),
    ] {
        let r = s.admin("POST", path, body).await;
        assert_eq!(r.status, 400, "{}", r.body);
        assert_eq!(r.code(), "confirm_required");
    }
    assert_eq!(s.lock_of("diary", "entry").await["waiting_rows"], 2);
    let v = s.st().manifest_version();
    let r = s
        .admin("POST", path, Some(json!({ "confirm": "diary.entry" })))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "sealed": 0, "purged": 2, "state": "locked", "manifest_version": v + 1 })
    );
    assert_eq!(
        manifest_state(&s, "diary", "entry").as_deref(),
        Some("locked")
    );
    let cells = s.cells("diary", "entry").await;
    let re = regex::Regex::new(CHECK_LOCKED).unwrap();
    for (owner, c) in &cells {
        if owner == "imp_bob" {
            assert_eq!(c, &None);
        } else {
            assert!(re.is_match(c.as_deref().unwrap()));
        }
    }
    // Locked now: Postgres refuses a Waiting cell, and purge has nothing to do.
    let err = s
        .pg()
        .await
        .execute("UPDATE diary SET entry = 'hs0.\"x\"'", &[])
        .await
        .unwrap_err();
    assert_eq!(
        err.as_db_error().unwrap().constraint(),
        Some("hs_lock_entry")
    );
    let again = s
        .admin("POST", path, Some(json!({ "confirm": "diary.entry" })))
        .await;
    assert_eq!(again.status, 409);
    assert_eq!(again.code(), "not_locking");
}

/// §6.3: a purge's dry run changes nothing, needs no confirmation, and its numbers are what the
/// purge then does.
#[tokio::test]
async fn a_purge_dry_run_says_what_the_purge_does() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    s.import_user("imp_bob", "bob@example.com").await;
    s.import_user("imp_carol", "carol@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("a")),
            ("imp_bob", Some("b1")),
            ("imp_bob", Some("b2")),
            ("imp_carol", Some("c1")),
        ],
    )
    .await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    // Carol claims after the pass: her cell waits, and she has keys.
    s.claim("carol@example.com").await;
    let before = snapshot(&s, "diary").await;
    let version = s.st().manifest_version();
    let path = "/admin/tables/diary/columns/entry/purge";
    let r = s
        .admin("POST", path, Some(json!({ "dry_run": true })))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body,
        json!({ "to_seal": 1, "to_remove": 2, "kept_for_active_users": 0 })
    );
    assert_eq!(snapshot(&s, "diary").await, before, "nothing changed");
    assert_eq!(s.st().manifest_version(), version);
    let r = s
        .admin("POST", path, Some(json!({ "confirm": "diary.entry" })))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        (r.body["sealed"].clone(), r.body["purged"].clone()),
        (json!(1), json!(2))
    );
    let r = s
        .admin("POST", path, Some(json!({ "dry_run": true })))
        .await;
    assert_eq!((r.status, r.code()), (409, "not_locking"), "{}", r.body);
}

/// L4 (§4.4): reconcile adds to the manifest only `hs_lock_` constraints on tables the server
/// manages. One made by hand on any other table is logged and left alone, even a malformed
/// one, and does not stop the server from starting. A lock the server starts on such a table
/// makes it managed (`private`), so an interrupted lock there is still completed.
#[tokio::test]
async fn a_lock_constraint_made_by_hand_on_an_unmanaged_table_is_left_alone() {
    let mut s = start().await;
    s.pg()
        .await
        .batch_execute(&format!(
            "CREATE TABLE public.anything (x text CONSTRAINT hs_lock_x CHECK (x IS NULL OR x ~ '{CHECK_LOCKED}'));
             CREATE TABLE public.weird (y text CONSTRAINT hs_lock_y CHECK (y IS NULL OR length(y) > 0));"
        ))
        .await
        .unwrap();
    haystash_db::reconcile(s.st()).await.unwrap();
    assert_eq!(s.st().manifest_version(), 0, "nothing was signed in");
    s.restart().await;
    assert_eq!(s.st().manifest_version(), 0);

    // Locking a column of an unregistered table registers it.
    s.pg()
        .await
        .batch_execute("CREATE TABLE public.pets (code text PRIMARY KEY, owner text, secret text)")
        .await
        .unwrap();
    assert_eq!(lock(&s, "pets", "secret").await.body["state"], "locked");
    let access: String = s
        .pg()
        .await
        .query_one(
            "SELECT access FROM haystash.tables WHERE name = 'pets'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(access, "private");
}

/// §2.5 (device review C1, server half): a primary key moved onto a locked column by hand is
/// never reported as the key (`pk: null` in `/v1/schema` and the admin `Table`, which is flagged
/// as not intact), and a settle on that table is refused.
#[tokio::test]
async fn a_locked_column_is_never_reported_as_the_primary_key() {
    let s = start().await;
    s.notes().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let row = s.lock(&alice, "notes", json!({ "title": "t", "body": "secret" }));
    let cell = row["body"].clone();
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&alice), Some(row))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let pk = |schema: &Value| schema["tables"]["notes"]["pk"].clone();
    assert_eq!(pk(&s.get("/v1/schema", As::User(&alice)).await.body), "id");

    s.pg()
        .await
        .batch_execute(
            "ALTER TABLE notes DROP CONSTRAINT notes_pkey;
             ALTER TABLE notes ADD PRIMARY KEY (body);",
        )
        .await
        .unwrap();
    let schema = s.get("/v1/schema", As::User(&alice)).await;
    assert_eq!(schema.status, 200, "{}", schema.body);
    assert_eq!(pk(&schema.body), Value::Null, "{}", schema.body);
    let other = encrypt(
        alice.keys(),
        &CellCtx {
            project: &s.st().project,
            table: "notes",
            column: "body",
            owner: &alice.user_id,
        },
        &json!("other"),
    )
    .unwrap();
    let r = s
        .write(
            "POST",
            "/v1/settle/notes",
            As::User(&alice),
            Some(json!([{ "pk": cell, "set": { "body": other } }])),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (400, "locked_primary_key"),
        "{}",
        r.body
    );
    let t = s.admin("GET", "/admin/tables/notes", None).await.body;
    assert_eq!(t["pk"], Value::Null, "{t}");
    assert_eq!(t["policies_intact"], false, "{t}");
}

/// L1 (§5): a purge removes only the cells of owners it looked up and decided to remove. A user
/// who completes a claim after the purge looked owners up, and before it removes anything,
/// keeps their values: they are sealed on the purge's next round, not set to NULL.
#[tokio::test]
async fn a_purge_never_removes_the_values_of_a_user_who_claims_during_it() {
    let s = start().await;
    s.import_user("imp_bob", "bob@example.com").await;
    s.import_user("imp_carol", "carol@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            ("imp_bob", Some("b1")),
            ("imp_bob", Some("b2")),
            ("imp_carol", Some("c1")),
        ],
    )
    .await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();

    let pause = &s.st().sealer.purge_pause;
    pause.arm();
    let purge = tokio::spawn(
        s.http
            .post(format!("{}/admin/tables/diary/columns/entry/purge", s.base))
            .header("x-admin-token", &s.admin_token)
            .json(&json!({ "confirm": "diary.entry" }))
            .send(),
    );
    tokio::time::timeout(Duration::from_secs(10), pause.reached.notified())
        .await
        .expect("the purge looks its owners up");
    // Bob claims while the purge holds the owners it looked up (imp_bob: no keys yet).
    let bob = s.claim("bob@example.com").await;
    pause.resume.notify_one();
    let r = purge.await.unwrap().unwrap();
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(
        (body["sealed"].clone(), body["purged"].clone()),
        (json!(2), json!(1)),
        "{body}"
    );
    for (owner, c) in s.cells("diary", "entry").await {
        if owner == "imp_bob" {
            let (v, origin) = open_cell(&s, &bob, "diary", "entry", &c.expect("bob keeps it"));
            assert_eq!(origin, Origin::Sealed);
            assert!(v == json!("b1") || v == json!("b2"), "{v}");
        } else {
            assert_eq!(c, None, "carol never claimed");
        }
    }
}

/// The `pg_stats` row of `table.column` as text (`None` when Postgres keeps no statistics).
async fn stats_of(s: &Server, table: &str, column: &str) -> Option<String> {
    s.pg()
        .await
        .query_opt(
            "SELECT concat_ws(' ', most_common_vals::text, histogram_bounds::text)
             FROM pg_stats WHERE schemaname = 'public' AND tablename = $1 AND attname = $2",
            &[&table, &column],
        )
        .await
        .unwrap()
        .map(|r| r.get(0))
}

/// M2 (§5): planner statistics are a copy too. A lock sets the column's statistics target to 0
/// in its first `ALTER`, so an `ANALYZE` while cells are Waiting keeps no sample of them, and
/// scrub is `VACUUM (FULL, ANALYZE)`.
#[tokio::test]
async fn planner_statistics_keep_no_sample_of_a_locked_column() {
    let s = start().await;
    s.import_user("imp_bob", "bob@example.com").await;
    diary(&s).await;
    let pg = s.pg().await;
    pg.batch_execute(
        "INSERT INTO diary(owner, entry)
           SELECT 'imp_bob', CASE WHEN i % 3 = 0 THEN 'M2-bob-' || i ELSE 'M2-COMMON-VALUE' END
           FROM generate_series(1, 300) AS i;
         ANALYZE diary;",
    )
    .await
    .unwrap();
    assert!(
        stats_of(&s, "diary", "entry")
            .await
            .is_some_and(|t| t.contains("M2-COMMON-VALUE")),
        "the search finds samples before the lock"
    );
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    pg.batch_execute("ANALYZE diary").await.unwrap();
    let stats = stats_of(&s, "diary", "entry").await.unwrap_or_default();
    assert!(!stats.contains("M2-"), "Waiting cells sampled: {stats}");
    let target: i32 = pg
        .query_one(
            "SELECT coalesce(attstattarget::int, -1) FROM pg_attribute WHERE attrelid = 'diary'::regclass AND attname = 'entry'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(target, 0);

    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns/entry/purge",
            Some(json!({ "confirm": "diary.entry" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    // Rows added after the last ANALYZE show whether scrub analyzes.
    pg.batch_execute("INSERT INTO diary(owner) SELECT 'imp_zed' FROM generate_series(1, 900)")
        .await
        .unwrap();
    let r = s
        .admin("POST", "/admin/tables/diary/scrub", Some(json!({})))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let all: String = pg
        .query_one(
            "SELECT coalesce(string_agg(concat_ws(' ', attname, most_common_vals::text, histogram_bounds::text), ' '), '')
             FROM pg_stats WHERE schemaname = 'public' AND tablename = 'diary'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(all.contains("imp_zed"), "scrub analyzes the table: {all}");
    assert!(!all.contains("M2-"), "a sample survived: {all}");

    // A column created locked keeps no statistics either.
    s.notes().await;
    let target: i32 = pg
        .query_one(
            "SELECT coalesce(attstattarget::int, -1) FROM pg_attribute WHERE attrelid = 'notes'::regclass AND attname = 'body'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(target, 0);
}

#[tokio::test]
async fn rename_and_unlock_are_refused() {
    let mut s = start().await;
    s.notes().await; // body: locked
    let (alice, _) = s.sign_up("alice@example.com").await;
    let version = s.st().manifest_version();
    let before = snapshot(&s, "notes").await;
    // No admin route renames a table or column, or unlocks a column.
    for (method, path, body) in [
        ("PATCH", "/admin/tables/notes", json!({ "name": "renamed" })),
        ("PUT", "/admin/tables/notes", json!({ "name": "renamed" })),
        (
            "POST",
            "/admin/tables/notes/rename",
            json!({ "name": "renamed" }),
        ),
        (
            "PATCH",
            "/admin/tables/notes/columns/body",
            json!({ "name": "b2" }),
        ),
        (
            "PUT",
            "/admin/tables/notes/columns/body",
            json!({ "name": "b2" }),
        ),
        (
            "POST",
            "/admin/tables/notes/columns/body/rename",
            json!({ "name": "b2" }),
        ),
        ("POST", "/admin/tables/notes/columns/body/unlock", json!({})),
        ("DELETE", "/admin/tables/notes/columns/body/lock", json!({})),
        (
            "PUT",
            "/admin/tables/notes/columns/body/lock",
            json!({ "state": null }),
        ),
    ] {
        let r = s.admin(method, path, Some(body)).await;
        // PATCH on a table exists (it turns offline on and off) and refuses any other field.
        let refused = if (method, path) == ("PATCH", "/admin/tables/notes") {
            r.status == 400
        } else {
            r.status == 404 || r.status == 405
        };
        assert!(refused, "{method} {path}: {}", r.status);
    }
    // Locking it again is a blocker, not a second conversion; public_read is refused.
    let r = lock(&s, "notes", "body").await;
    assert_eq!(r.status, 409);
    assert!(r.body.to_string().contains("already_locked"));
    let r = s
        .admin(
            "PUT",
            "/admin/tables/notes/access",
            Some(json!({ "access": "public_read" })),
        )
        .await;
    assert_eq!(r.status, 400);
    assert_eq!(snapshot(&s, "notes").await, before);
    assert_eq!(s.st().manifest_version(), version);

    // Someone with psql can drop the constraint. The server still treats the column as locked
    // (the manifest says so), refuses plaintext, and will not reconcile or start until the
    // constraint is back.
    s.pg()
        .await
        .batch_execute("ALTER TABLE notes DROP CONSTRAINT hs_lock_body")
        .await
        .unwrap();
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&alice),
            Some(json!({ "title": "t", "body": "plain text" })),
        )
        .await;
    assert_eq!(r.status, 409, "{}", r.body);
    assert_eq!(r.code(), "manifest_stale");
    let e = haystash_db::reconcile(s.st()).await.unwrap_err();
    assert_eq!(e.code, "manifest_mismatch");
    let run = s.run.take().unwrap();
    let cfg = run.state.cfg.clone();
    let roles = run.state.roles.clone();
    run.stop().await;
    let err = haystash_db::start(cfg)
        .await
        .err()
        .expect("startup refuses");
    assert!(format!("{err:#}").contains("notes.body"), "{err:#}");

    // Put it back; a rename by psql then retires the old name, and the renamed column stays
    // locked under its new name (cells made for the old name do not open under it, L6).
    {
        let pg = s.pg().await;
        let mut conn = haystash_db::pg::pool(&s.db.url)
            .unwrap()
            .get()
            .await
            .unwrap();
        let tx = conn.transaction().await.unwrap();
        put_lock_constraint(&tx, "notes", "body", "text", LockState::Locked)
            .await
            .unwrap();
        rebuild_policies(&tx, &roles, None, "notes").await.unwrap();
        tx.commit().await.unwrap();
        pg.batch_execute("ALTER TABLE notes RENAME COLUMN body TO body2")
            .await
            .unwrap();
    }
    let cfg = {
        let mut c = config(&s.db, &s.dir, &[]);
        c.port = 0;
        c
    };
    let run = haystash_db::start(cfg)
        .await
        .expect("starts after the rename");
    s.base = run.base_url.clone();
    s.run = Some(run);
    assert_eq!(
        manifest_state(&s, "notes", "body").as_deref(),
        Some("dropped")
    );
    assert_eq!(
        manifest_state(&s, "notes", "body2").as_deref(),
        Some("locked")
    );
    let r = s
        .admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "body", "type": "text" })),
        )
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.code(), "name_retired");
}

#[tokio::test]
async fn dropping_a_locked_column_retires_its_name() {
    let s = start().await;
    s.notes().await; // title, n, body (locked)
    let r = s
        .admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "mood", "type": "integer", "locked": true })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let v = s.st().manifest_version();
    for body in [None, Some(json!({ "confirm": "body" }))] {
        let r = s
            .admin("DELETE", "/admin/tables/notes/columns/body", body)
            .await;
        assert_eq!(r.status, 400, "{}", r.body);
        assert_eq!(r.code(), "confirm_required");
    }
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes/columns/body",
            Some(json!({ "confirm": "notes.body" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["manifest_version"], v + 1);
    assert!(r.body["columns"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["name"] != "body"));
    assert_eq!(
        manifest_state(&s, "notes", "body").as_deref(),
        Some("dropped")
    );
    // An unlocked column drops without a confirmation.
    let r = s
        .admin("DELETE", "/admin/tables/notes/columns/n", None)
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    for locked in [false, true] {
        let r = s
            .admin(
                "POST",
                "/admin/tables/notes/columns",
                Some(json!({ "name": "body", "type": "text", "locked": locked })),
            )
            .await;
        assert_eq!(r.status, 409);
        assert_eq!(r.code(), "name_retired");
    }

    // Deleting the table retires its remaining locked columns and the table name.
    for body in [None, Some(json!({ "confirm": "NOTES" }))] {
        let r = s.admin("DELETE", "/admin/tables/notes", body).await;
        assert_eq!(r.code(), "confirm_required");
    }
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes",
            Some(json!({ "confirm": "notes" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        manifest_state(&s, "notes", "mood").as_deref(),
        Some("dropped")
    );
    assert_eq!(
        s.admin("GET", "/admin/tables/notes", None).await.status,
        404
    );
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "notes", "columns": [] })),
        )
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.code(), "name_retired");
    // A table that never had a locked column leaves its name free.
    for _ in 0..2 {
        let r = s
            .admin("POST", "/admin/tables", Some(json!({ "name": "plain" })))
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
        let r = s
            .admin(
                "DELETE",
                "/admin/tables/plain",
                Some(json!({ "confirm": "plain" })),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
}

#[tokio::test]
async fn a_drop_interrupted_before_the_manifest_is_completed_at_startup() {
    let mut s = start().await;
    s.notes().await; // body: locked
    diary(&s).await;
    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locked");
    // The drops commit in Postgres; the process stops before the manifest says `dropped`.
    s.pg()
        .await
        .batch_execute("ALTER TABLE notes DROP COLUMN body CASCADE; DROP TABLE diary")
        .await
        .unwrap();
    assert_eq!(
        manifest_state(&s, "notes", "body").as_deref(),
        Some("locked")
    );
    let v = s.st().manifest_version();
    s.restart().await;
    assert_eq!(
        manifest_state(&s, "notes", "body").as_deref(),
        Some("dropped")
    );
    assert_eq!(
        manifest_state(&s, "diary", "entry").as_deref(),
        Some("dropped")
    );
    assert_eq!(s.st().manifest_version(), v + 1);
    let r = s
        .admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "body", "type": "text" })),
        )
        .await;
    assert_eq!(r.code(), "name_retired", "{}", r.body);
    let r = s
        .admin("POST", "/admin/tables", Some(json!({ "name": "diary" })))
        .await;
    assert_eq!(r.code(), "name_retired", "{}", r.body);
    // The policies the drop took with it are back.
    let t = s.admin("GET", "/admin/tables/notes", None).await;
    assert_eq!(t.body["policies_intact"], true, "{}", t.body);
}

#[tokio::test]
async fn interrupted_lock_is_repaired_at_startup() {
    let mut s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[(&alice.user_id, Some("one")), (&alice.user_id, Some("two"))],
    )
    .await;

    // Step 1 commits; the process stops before the manifest is advanced.
    {
        let guard = schema_guard(s.st()).await.unwrap();
        match begin_locked(s.st(), &guard, "diary", "entry")
            .await
            .unwrap()
        {
            Begin::Started { state, .. } => assert_eq!(state, LockState::Locking),
            Begin::Blocked(r) => panic!("blocked: {r:?}"),
        }
    }
    assert_eq!(manifest_state(&s, "diary", "entry"), None);
    // Meanwhile the column is already treated as locked.
    let r = s
        .write(
            "POST",
            "/v1/rows/diary",
            As::User(&alice),
            Some(json!({ "entry": "plain" })),
        )
        .await;
    assert_eq!(r.code(), "manifest_stale");
    assert!(s
        .cells("diary", "entry")
        .await
        .iter()
        .all(|(_, c)| c.as_deref().is_some_and(|c| c.starts_with("hs0."))));

    // A fresh server on the same database and data directory lists it, seals it and locks it.
    s.restart().await;
    wait_locked(&s, "diary", "entry").await;
    assert_eq!(
        manifest_state(&s, "diary", "entry").as_deref(),
        Some("locked")
    );
    let mut values: Vec<Value> = Vec::new();
    for (_, c) in s.cells("diary", "entry").await {
        let (v, origin) = open_cell(&s, &alice, "diary", "entry", &c.unwrap());
        assert_eq!(origin, Origin::Sealed);
        values.push(v);
    }
    values.sort_by_key(|v| v.to_string());
    assert_eq!(values, [json!("one"), json!("two")]);

    // Interrupted after the final swap and before the manifest heard of it: also finished at
    // startup.
    let r = s
        .admin(
            "POST",
            "/admin/tables/diary/columns",
            Some(json!({ "name": "note", "type": "text" })),
        )
        .await;
    assert_eq!(r.status, 201);
    s.pg()
        .await
        .execute(
            "UPDATE diary SET note = 'n' WHERE owner = $1",
            &[&alice.user_id],
        )
        .await
        .unwrap();
    {
        let guard = schema_guard(s.st()).await.unwrap();
        begin_locked(s.st(), &guard, "diary", "note").await.unwrap();
    }
    haystash_db::advance_manifest(
        s.st(),
        &[haystash_core::locked::ManifestColumn {
            table: "diary".into(),
            column: "note".into(),
            logical_type: "text".into(),
            state: "locking".into(),
            since: 0,
        }],
    )
    .await
    .unwrap();
    // Seal by hand as the sealer would, swap the constraint, and stop before the advance.
    {
        let pg = s.pg().await;
        let rows = pg
            .query("SELECT id::text, note FROM diary", &[])
            .await
            .unwrap();
        let key = s.st().gate.box_public(&alice.user_id).await.unwrap();
        let ctx = CellCtx {
            project: &s.st().project,
            table: "diary",
            column: "note",
            owner: &alice.user_id,
        };
        for r in rows {
            let (id, cell): (String, String) = (r.get(0), r.get(1));
            let v: Value = serde_json::from_str(&cell[4..]).unwrap();
            let sealed = haystash_core::locked::seal_for(&key, &ctx, &v).unwrap();
            pg.execute(
                "UPDATE diary SET note = $1 WHERE id::text = $2",
                &[&sealed, &id],
            )
            .await
            .unwrap();
        }
        let pool = haystash_db::pg::pool(&s.db.url).unwrap();
        let mut conn = pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        put_lock_constraint(&tx, "diary", "note", "text", LockState::Locked)
            .await
            .unwrap();
        rebuild_policies(&tx, &s.st().roles, s.st().manifest_body().as_ref(), "diary")
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    assert_eq!(
        manifest_state(&s, "diary", "note").as_deref(),
        Some("locking")
    );
    let v = s.st().manifest_version();
    s.restart().await;
    assert_eq!(
        manifest_state(&s, "diary", "note").as_deref(),
        Some("locked")
    );
    assert_eq!(s.st().manifest_version(), v + 1);
}

#[tokio::test]
async fn deleted_users_waiting_cells_are_removed() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let (erin, _) = s.sign_up("erin@example.com").await;
    s.import_user("imp_carol", "carol@example.com").await;
    s.import_user("imp_dave", "dave@example.com").await;
    diary(&s).await;
    diary_rows(
        &s,
        &[
            (&alice.user_id, Some("alice")),
            (&erin.user_id, Some("erin")),
            ("imp_carol", Some("carol 1")),
            ("imp_carol", Some("carol 2")),
            ("imp_dave", Some("dave")),
        ],
    )
    .await;
    // Erin's account and Carol's import are deleted before the lock.
    let gate_admin = |method: &str, path: String| {
        s.http
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", s.base),
            )
            .header("x-admin-token", &s.admin_token)
    };
    let r = send(gate_admin(
        "DELETE",
        format!("/gate/admin/users/{}", erin.user_id),
    ))
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = send(gate_admin("DELETE", "/gate/admin/imports/imp_carol".into())).await;
    assert_eq!(r.status, 200, "{}", r.body);

    let report = dry_run(&s, "diary", "entry").await.body;
    assert_eq!(report["rows_sealable_now"], 1);
    assert_eq!(report["rows_owner_deleted"], 3);
    assert_eq!(report["rows_waiting"], 1);
    assert_eq!(report["blockers"], json!([]));

    assert_eq!(lock(&s, "diary", "entry").await.body["state"], "locking");
    sealer::pass(s.st()).await.unwrap();
    let cells = s.cells("diary", "entry").await;
    for (owner, c) in &cells {
        match owner.as_str() {
            o if o == alice.user_id => {
                assert_eq!(form(c.as_deref().unwrap()), Some(Origin::Sealed))
            }
            "imp_dave" => assert_eq!(c.as_deref(), Some("hs0.\"dave\"")),
            _ => assert_eq!(c, &None, "{owner}"),
        }
    }
    assert_eq!(s.lock_of("diary", "entry").await["state"], "locking");
    // Dave's import is deleted after the lock started: the next pass removes his cell and the
    // lock completes.
    let r = send(gate_admin("DELETE", "/gate/admin/imports/imp_dave".into())).await;
    assert_eq!(r.status, 200, "{}", r.body);
    sealer::pass(s.st()).await.unwrap();
    wait_locked(&s, "diary", "entry").await;
    let left: Vec<_> = s
        .cells("diary", "entry")
        .await
        .into_iter()
        .filter(|(_, c)| c.is_some())
        .collect();
    assert_eq!(left.len(), 1);
}

/// Lock a column of Postgres type `pg_type` holding `values` (SQL literals) for a signed-up
/// user, seal it, and open every cell on the user's "device": each must give back `expected`
/// with the JSON type §2.2 gives its logical type. `None` expects SQL `NULL`.
///
/// The database's own defaults are a time zone other than UTC and `extra_float_digits = 0`
/// (doubles printed to 15 digits): the conversion must not depend on them.
async fn round_trip(pg_type: &str, logical: &str, values: &[(&str, Option<Value>)]) {
    let db = TestDb::create();
    psql(&format!(
        "ALTER DATABASE {0} SET TimeZone = 'America/New_York'; ALTER DATABASE {0} SET extra_float_digits = 0",
        db.name
    ));
    let s = start_configured(db, |_| {}).await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let pg = s.pg().await;
    pg.batch_execute(&format!(
        "CREATE TABLE public.vals (id int PRIMARY KEY, owner text NOT NULL, v {pg_type})"
    ))
    .await
    .unwrap();
    for (i, (literal, _)) in values.iter().enumerate() {
        pg.execute(
            &format!("INSERT INTO vals VALUES ($1, $2, {literal})"),
            &[&(i as i32), &alice.user_id],
        )
        .await
        .unwrap_or_else(|e| panic!("{literal}: {e}"));
    }
    let r = dry_run(&s, "vals", "v").await;
    assert_eq!(r.body["blockers"], json!([]), "{pg_type}: {}", r.body);
    assert_eq!(r.body["type"], logical);
    let r = lock(&s, "vals", "v").await;
    assert_eq!(r.status, 200, "{pg_type}: {}", r.body);
    sealer::pass(s.st()).await.unwrap();
    wait_locked(&s, "vals", "v").await;
    let m = s.manifest();
    assert_eq!(
        m.columns
            .iter()
            .find(|c| c.table == "vals")
            .unwrap()
            .logical_type,
        logical
    );
    let rows = pg
        .query("SELECT id, v FROM vals ORDER BY id", &[])
        .await
        .unwrap();
    for r in rows {
        let (i, cell): (i32, Option<String>) = (r.get(0), r.get(1));
        let (literal, expected) = &values[i as usize];
        match (cell, expected) {
            (None, None) => {}
            (Some(c), Some(want)) => {
                let (got, origin) = open_cell(&s, &alice, "vals", "v", &c);
                assert_eq!(origin, Origin::Sealed);
                assert_eq!(&got, want, "{pg_type} {literal}");
                // Bit for bit, for floats.
                if let (Some(a), Some(b)) = (got.as_f64(), want.as_f64()) {
                    assert_eq!(a.to_bits(), b.to_bits(), "{pg_type} {literal}");
                }
            }
            (c, want) => panic!("{pg_type} {literal}: stored {c:?}, expected {want:?}"),
        }
    }
}

#[tokio::test]
async fn text_round_trips() {
    round_trip(
        "text",
        "text",
        &[
            ("''", Some(json!(""))),
            (
                "'héllo wörld ✓ 🙂 日本'",
                Some(json!("héllo wörld ✓ 🙂 日本")),
            ),
            (
                r#"E'quote " and back\\slash'"#,
                Some(json!("quote \" and back\\slash")),
            ),
            (
                r"E'line\nbreak\ttab\x01'",
                Some(json!("line\nbreak\ttab\u{1}")),
            ),
            (
                "'hs0.\"looks like a cell\"'",
                Some(json!("hs0.\"looks like a cell\"")),
            ),
            ("'null'", Some(json!("null"))),
            ("NULL", None),
        ],
    )
    .await;
}

#[tokio::test]
async fn varchar_and_char_round_trip_as_text() {
    round_trip("varchar(20)", "text", &[("'short'", Some(json!("short")))]).await;
    // `character(n)` keeps its padding, as Postgres prints it.
    round_trip("character(5)", "text", &[("'ab'", Some(json!("ab   ")))]).await;
}

#[tokio::test]
async fn integer_round_trips() {
    round_trip(
        "integer",
        "integer",
        &[
            ("0", Some(json!(0))),
            ("-2147483648", Some(json!(-2147483648i64))),
            ("2147483647", Some(json!(2147483647))),
        ],
    )
    .await;
    round_trip("smallint", "integer", &[("-32768", Some(json!(-32768)))]).await;
}

#[tokio::test]
async fn bigint_round_trips_as_a_string() {
    round_trip(
        "bigint",
        "bigint",
        &[
            ("-9223372036854775808", Some(json!("-9223372036854775808"))),
            ("9223372036854775807", Some(json!("9223372036854775807"))),
            ("0", Some(json!("0"))),
        ],
    )
    .await;
}

#[tokio::test]
async fn numeric_round_trips_as_a_string() {
    round_trip(
        "numeric",
        "numeric",
        &[
            ("-1.50", Some(json!("-1.50"))),
            (
                "123456789012345678901234567890.123456789012345678901234567890",
                Some(json!(
                    "123456789012345678901234567890.123456789012345678901234567890"
                )),
            ),
            (
                "0.000000000000000000000000000001",
                Some(json!("0.000000000000000000000000000001")),
            ),
        ],
    )
    .await;
    round_trip(
        "numeric(10,2)",
        "numeric",
        &[("12.3", Some(json!("12.30")))],
    )
    .await;
}

#[tokio::test]
async fn boolean_round_trips() {
    round_trip(
        "boolean",
        "boolean",
        &[("true", Some(json!(true))), ("false", Some(json!(false)))],
    )
    .await;
}

#[tokio::test]
async fn timestamptz_round_trips_in_utc() {
    round_trip(
        "timestamptz",
        "timestamptz",
        &[
            (
                "'2024-02-29 23:59:59.999999+05:30'",
                Some(json!("2024-02-29T18:29:59.999999+00:00")),
            ),
            (
                "'1970-01-01 00:00:00+00'",
                Some(json!("1970-01-01T00:00:00+00:00")),
            ),
            ("'infinity'", Some(json!("infinity"))),
        ],
    )
    .await;
}

#[tokio::test]
async fn date_round_trips() {
    round_trip(
        "date",
        "date",
        &[
            ("'2024-02-29'", Some(json!("2024-02-29"))),
            ("'0001-01-01'", Some(json!("0001-01-01"))),
            ("'0044-03-15 BC'", Some(json!("0044-03-15 BC"))),
        ],
    )
    .await;
}

#[tokio::test]
async fn jsonb_round_trips_and_a_json_null_becomes_null() {
    round_trip(
        "jsonb",
        "jsonb",
        &[
            (
                r#"'{"a": [1, null, {"b": "x\"y"}], "n": -1.5e3, "u": "é"}'"#,
                Some(json!({ "a": [1, null, { "b": "x\"y" }], "n": -1500, "u": "é" })),
            ),
            (r#"'"just a string"'"#, Some(json!("just a string"))),
            ("'[]'", Some(json!([]))),
            ("'false'", Some(json!(false))),
            (
                "'12345678901234567890'",
                Some(json!(12345678901234567890u64)),
            ),
            ("'0.1'", Some(json!(0.1))),
            ("'null'", None),
        ],
    )
    .await;
    // `json` normalises through jsonb: duplicate keys keep the last.
    round_trip(
        "json",
        "jsonb",
        &[(
            r#"'{"b": 1, "a": 2, "b": 3}'"#,
            Some(json!({ "a": 2, "b": 3 })),
        )],
    )
    .await;
}

#[tokio::test]
async fn uuid_round_trips() {
    round_trip(
        "uuid",
        "uuid",
        &[
            (
                "'00000000-0000-0000-0000-000000000000'",
                Some(json!("00000000-0000-0000-0000-000000000000")),
            ),
            (
                "'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'",
                Some(json!("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")),
            ),
        ],
    )
    .await;
}

#[tokio::test]
async fn double_precision_round_trips_bit_for_bit() {
    round_trip(
        "double precision",
        "double precision",
        &[
            ("0.1", Some(json!(0.1))),
            ("-2.5e-10", Some(json!(-2.5e-10))),
            (
                "1.7976931348623157e308",
                Some(json!(1.7976931348623157e308)),
            ),
            ("5e-324", Some(json!(5e-324))),
            ("1.2345678901234567", Some(json!(1.2345678901234567))),
            ("123456789.125", Some(json!(123456789.125))),
        ],
    )
    .await;
    round_trip("real", "double precision", &[("1.1", Some(json!(1.1)))]).await;
}

#[tokio::test]
async fn values_json_cannot_hold_are_blockers() {
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let pg = s.pg().await;
    pg.batch_execute(
        "CREATE TABLE public.odd (id int PRIMARY KEY, owner text NOT NULL, f float8, n numeric, j jsonb)",
    )
    .await
    .unwrap();
    for (i, f, n, j) in [
        (1, "'NaN'", "1", "'1'"),
        (2, "'Infinity'", "'NaN'", r#"'{"x": 1e400}'"#),
        (3, "'-Infinity'", "'-Infinity'", "'[0.1, 1e-400]'"),
        (4, "1", "'Infinity'", "'123456789012345678901234567890'"),
        (5, "2", "2", "'0.12345678901234567890123'"),
        // Strings and objects next to numbers are never cast; an out-of-range number among
        // them is a blocker, not a Postgres error, in whatever order conditions are evaluated.
        (6, "3", "3", r#"'["text", {"k": "1e400"}, 3, 2.5]'"#),
        (
            7,
            "4",
            "4",
            r#"'{"s": "x", "big": -1e400, "list": ["y", 1e-400]}'"#,
        ),
    ] {
        pg.execute(
            &format!("INSERT INTO odd VALUES ({i}, $1, {f}, {n}, {j})"),
            &[&alice.user_id],
        )
        .await
        .unwrap();
    }
    for (column, count) in [("f", 3), ("n", 3), ("j", 5)] {
        let r = dry_run(&s, "odd", column).await;
        let b = &r.body["blockers"][0];
        assert_eq!(b["code"], "unrepresentable_values", "{column}: {}", r.body);
        assert_eq!(b["count"], count, "{column}: {}", r.body);
    }
}
