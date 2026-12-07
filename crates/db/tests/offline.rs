//! Offline tables, server half (`docs/db/SPEC.md` §6.4): enabling and disabling, reserved
//! names, and properties O1, O2, O3, O9, O10, O11, O12 and O13 (§11).

mod common;

use common::*;
use haystash_core::locked::{
    cell_digest, open, open_row, seal_for, seal_for_self, CellCtx, Origin,
};
use haystash_db::{create_table, Access, ColumnSpec};
use haystash_sdk::Account;
use serde_json::{json, Value};
use std::time::Duration;

/// A fresh client-made row id.
fn id() -> String {
    let b = haystash_core::crypto::random::<16>();
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

/// A server with `notes` (owner, `body` locked) made offline.
async fn offline_notes() -> Server {
    let s = start().await;
    s.notes().await;
    let r = s
        .admin(
            "PATCH",
            "/admin/tables/notes",
            Some(json!({ "offline": true })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        r.body["offline"], true,
        "the index is built inline: {}",
        r.body
    );
    s
}

/// One page of the change feed.
async fn page(s: &Server, who: &Account, table: &str, since: Option<&str>) -> Response {
    let mut path = format!("/v1/changes/{table}?limit=1000");
    if let Some(c) = since {
        path.push_str(&format!("&since={}", urlencode(c)));
    }
    s.get(&path, As::User(who)).await
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Everything a sync from `since` brings until `more` is false: rows, deleted keys, the last
/// cursor.
async fn sync_all(
    s: &Server,
    who: &Account,
    table: &str,
    since: Option<&str>,
    limit: usize,
) -> (Vec<Value>, Vec<String>, String) {
    let (mut rows, mut deleted) = (Vec::new(), Vec::new());
    let mut cursor = since.map(str::to_string);
    for _ in 0..1000 {
        let mut path = format!("/v1/changes/{table}?limit={limit}");
        if let Some(c) = &cursor {
            path.push_str(&format!("&since={}", urlencode(c)));
        }
        let r = s.get(&path, As::User(who)).await;
        assert_eq!(r.status, 200, "{path}: {}", r.body);
        rows.extend(r.body["rows"].as_array().unwrap().iter().cloned());
        deleted.extend(
            r.body["deleted"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_str().unwrap().to_string()),
        );
        cursor = Some(r.body["cursor"].as_str().unwrap().to_string());
        if r.body["more"] == false {
            return (rows, deleted, cursor.unwrap());
        }
    }
    panic!("the feed never finished");
}

/// Sync from `since` again and again (other tests' transactions on the cluster can hold the
/// horizon back for a while) until `done` holds for everything gathered, at most 20 s.
async fn sync_until(
    s: &Server,
    who: &Account,
    table: &str,
    since: &str,
    done: impl Fn(&[Value], &[String]) -> bool,
) -> (Vec<Value>, Vec<String>, String) {
    let (mut rows, mut deleted, mut cursor) = (Vec::new(), Vec::new(), since.to_string());
    for _ in 0..200 {
        let (r, d, c) = sync_all(s, who, table, Some(&cursor), 1000).await;
        rows.extend(r);
        deleted.extend(d);
        cursor = c;
        if done(&rows, &deleted) {
            return (rows, deleted, cursor);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the feed never brought what was expected: {rows:?} {deleted:?}");
}

async fn insert(s: &Server, who: &Account, row: Value) -> Response {
    let row = s.lock(who, "notes", row);
    s.write("POST", "/v1/rows/notes", As::User(who), Some(row))
        .await
}

fn ids(rows: &[Value]) -> Vec<String> {
    let mut v: Vec<String> = rows
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    v.sort();
    v
}

fn ctx<'a>(s: &'a Server, who: &'a Account) -> CellCtx<'a> {
    CellCtx {
        project: &s.st().project,
        table: "notes",
        column: "body",
        owner: &who.user_id,
    }
}

/// The definition of `table`'s lock constraint on `column`.
async fn constraint_def(s: &Server, table: &str, column: &str) -> String {
    s.pg()
        .await
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = $1
             AND conrelid = to_regclass($2)",
            &[&format!("hs_lock_{column}"), &format!("public.{table}")],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn enabling_and_disabling_follow_the_rules() {
    let s = start().await;
    s.notes().await;
    let patch = |t: &str, on: bool| {
        let path = format!("/admin/tables/{t}");
        let s = &s;
        async move {
            s.admin("PATCH", &path, Some(json!({ "offline": on })))
                .await
        }
    };
    // Not owner access, no uuid key, a reserved column, the name `stream`.
    create_table(s.st(), "priv", Access::Private, &[col("x", "text")], false)
        .await
        .unwrap();
    let r = patch("priv", true).await;
    assert_eq!(
        (r.status, r.code()),
        (400, "offline_needs_owner"),
        "{}",
        r.body
    );
    create_table(
        s.st(),
        "keyed",
        Access::Owner,
        &[
            ColumnSpec {
                primary_key: true,
                ..col("k", "text")
            },
            col("owner", "text"),
        ],
        true,
    )
    .await
    .unwrap();
    let r = patch("keyed", true).await;
    assert_eq!(
        (r.status, r.code()),
        (400, "offline_needs_pk"),
        "{}",
        r.body
    );
    create_table(s.st(), "stream", Access::Owner, &[], false)
        .await
        .unwrap();
    let r = patch("stream", true).await;
    assert_eq!((r.status, r.code()), (400, "offline_reserved_name"));
    create_table(s.st(), "mine", Access::Owner, &[], false)
        .await
        .unwrap();
    s.pg()
        .await
        .batch_execute("ALTER TABLE public.mine ADD COLUMN _hs_x text")
        .await
        .unwrap();
    let r = patch("mine", true).await;
    assert_eq!((r.status, r.code()), (409, "offline_reserved_columns"));
    // Partitioned tables and partitions.
    s.pg()
        .await
        .batch_execute(
            "CREATE TABLE public.parted (id uuid PRIMARY KEY, owner text) PARTITION BY HASH (id);
             CREATE TABLE public.parted_0 PARTITION OF public.parted
               FOR VALUES WITH (MODULUS 1, REMAINDER 0)",
        )
        .await
        .unwrap();
    for t in ["parted", "parted_0"] {
        let r = patch(t, true).await;
        assert_eq!((r.status, r.code()), (400, "offline_partitioned"), "{t}: {}", r.body);
    }
    let r = s
        .admin(
            "PATCH",
            "/admin/tables/notes",
            Some(json!({ "offline": "yes" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_body"));

    // On: the column, the triggers, the index, the wider constraint and policies.
    let (a, _) = s.sign_up("a@example.com").await;
    let r = patch("notes", true).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["offline"], true);
    assert_eq!(r.body["offline_building"], false);
    assert!(
        !r.body.to_string().contains("_hs_xid"),
        "the admin table hides it"
    );
    let schema = s.get("/v1/schema", As::User(&a)).await;
    assert_eq!(schema.body["tables"]["notes"]["offline"], true);
    assert!(!schema.body.to_string().contains("_hs_"), "{}", schema.body);
    assert!(constraint_def(&s, "notes", "body").await.contains("[kso]"));
    // Widened NOT VALID (no full check under ACCESS EXCLUSIVE), validated right after.
    let validated = || async {
        s.pg()
            .await
            .query_one(
                "SELECT bool_and(convalidated) FROM pg_constraint
                 WHERE conrelid = 'public.notes'::regclass AND conname LIKE 'hs_lock_%'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    };
    assert!(validated().await);
    // Left NOT VALID (a server stopped in between): accepted, not offline until validated.
    s.pg()
        .await
        .batch_execute(&format!(
            "ALTER TABLE public.notes DROP CONSTRAINT hs_lock_body;
             ALTER TABLE public.notes ADD CONSTRAINT hs_lock_body {} NOT VALID",
            constraint_def(&s, "notes", "body").await
        ))
        .await
        .unwrap();
    let t = s.admin("GET", "/admin/tables/notes", None).await;
    assert_eq!(
        (t.body["offline"].clone(), t.body["offline_building"].clone()),
        (json!(false), json!(true)),
        "{}",
        t.body
    );
    assert_eq!(s.get("/v1/schema", As::User(&a)).await.body["tables"]["notes"]["offline"], false);
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!(r.status, 200, "still served: {}", r.body);
    assert_eq!(patch("notes", true).await.body["offline"], true);
    assert!(validated().await);
    let triggers: i64 = s
        .pg()
        .await
        .query_one(
            "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.notes'::regclass
             AND tgname LIKE 'hs_sync_%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(triggers, 4);
    // Again: a repair, still on.
    assert_eq!(patch("notes", true).await.body["offline"], true);
    // Access away from owner is refused while offline.
    let r = s
        .admin(
            "PUT",
            "/admin/tables/notes/access",
            Some(json!({ "access": "private" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (409, "offline_on"));

    // An Offline cell keeps it on until it is settled or cleared.
    let row_id = id();
    let cell = seal_for_self(a.keys().boxk.public(), &ctx(&s, &a), &json!("x")).unwrap();
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "id": row_id, "body": cell })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = patch("notes", false).await;
    assert_eq!((r.status, r.code()), (409, "offline_cells_remain"));
    assert_eq!(r.body["count"], 1);
    assert_eq!(r.body["columns"], json!(["body"]));
    let m = r.body["message"].as_str().unwrap();
    assert!(
        m.starts_with("1 row has") && m.contains("service key") && m.contains("\"body\": null"),
        "says how to clear them: {m}"
    );
    let r = s
        .write(
            "PATCH",
            &format!("/v1/rows/notes?id=eq.{row_id}"),
            As::User(&a),
            Some(json!({ "body": null })),
        )
        .await;
    assert_eq!(r.rows().len(), 1);

    // Off: everything goes, the constraint narrows again.
    let r = patch("notes", false).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["offline"], false);
    assert!(!constraint_def(&s, "notes", "body").await.contains("o]"));
    let pg = s.pg().await;
    let left: (i64, i64, i64) = {
        let r = pg
            .query_one(
                "SELECT (SELECT count(*) FROM pg_attribute WHERE attrelid = 'public.notes'::regclass
                          AND attname = '_hs_xid' AND NOT attisdropped),
                        (SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.notes'::regclass
                          AND tgname LIKE 'hs_sync_%'),
                        (SELECT count(*) FROM haystash_sync.state WHERE tbl = 'notes')",
                &[],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1), r.get(2))
    };
    assert_eq!(left, (0, 0, 0));
    let r = page(&s, &a, "notes", None).await;
    assert_eq!(r.status, 404, "the feed is gone with it");
    let r = s
        .admin(
            "PUT",
            "/admin/tables/notes/access",
            Some(json!({ "access": "private" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn reserved_names_never_reach_the_api() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    // As new names.
    let r = s
        .admin(
            "POST",
            "/admin/tables",
            Some(json!({ "name": "t2", "columns": [{ "name": "_hs_x", "type": "text" }] })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_name"));
    let r = s
        .admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "_hs_y", "type": "text" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_name"));
    // Through /v1: not selectable, filterable or writable, never returned.
    let r = insert(&s, &a, json!({ "id": id(), "title": "t", "body": "b" })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(r.rows()[0].get("_hs_xid").is_none(), "{}", r.body);
    let row_id = r.rows()[0]["id"].as_str().unwrap().to_string();
    for path in [
        "/v1/rows/notes?select=_hs_xid",
        "/v1/rows/notes?_hs_xid=eq.1",
        "/v1/rows/notes?order=_hs_xid",
    ] {
        let r = s.get(path, As::User(&a)).await;
        assert_eq!((r.status, r.code()), (400, "unknown_column"), "{path}");
    }
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert!(r.rows()[0].get("_hs_xid").is_none());
    assert!(r.rows()[0].get("title").is_some());
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "id": id(), "_hs_xid": "1" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "unknown_column"));
    let r = s
        .write(
            "PATCH",
            &format!("/v1/rows/notes?id=eq.{row_id}"),
            As::User(&a),
            Some(json!({ "title": "u" })),
        )
        .await;
    assert!(r.rows()[0].get("_hs_xid").is_none());
    let r = s
        .write(
            "PATCH",
            &format!("/v1/rows/notes?id=eq.{row_id}"),
            As::User(&a),
            Some(json!({ "_hs_xid": "1" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "unknown_column"));
    let r = s.admin("GET", "/admin/tables/notes/rows", None).await;
    assert!(!r.body.to_string().contains("_hs_xid"), "{}", r.body);
    let r = s
        .write(
            "DELETE",
            &format!("/v1/rows/notes?id=eq.{row_id}"),
            As::User(&a),
            None,
        )
        .await;
    assert_eq!(r.rows().len(), 1);
    assert!(r.rows()[0].get("_hs_xid").is_none());
}

/// O1: a user's feed holds only that user's rows and tombstones, through the API and as the
/// user role directly.
#[tokio::test]
async fn o1_the_feed_holds_only_the_callers_rows() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let (a1, a2, b1, b2) = (id(), id(), id(), id());
    for (who, ids) in [(&a, [&a1, &a2]), (&b, [&b1, &b2])] {
        for i in ids {
            let r = insert(&s, who, json!({ "id": i, "title": "x", "body": "secret" })).await;
            assert_eq!(r.status, 201, "{}", r.body);
        }
    }
    for (who, gone) in [(&a, &a2), (&b, &b2)] {
        let r = s
            .write(
                "DELETE",
                &format!("/v1/rows/notes?id=eq.{gone}"),
                As::User(who),
                None,
            )
            .await;
        assert_eq!(r.rows().len(), 1);
    }
    let (rows, _, cursor) = sync_all(&s, &a, "notes", None, 1000).await;
    assert_eq!(ids(&rows), vec![a1.clone()]);
    assert!(rows.iter().all(|r| r["owner"] == json!(a.user_id)));
    // An incremental range after more deletes: only A's tombstone.
    for (who, gone) in [(&a, &a1), (&b, &b1)] {
        s.write(
            "DELETE",
            &format!("/v1/rows/notes?id=eq.{gone}"),
            As::User(who),
            None,
        )
        .await;
    }
    let (rows, deleted, _) = sync_until(&s, &a, "notes", &cursor, |_, d| d.contains(&a1)).await;
    assert!(rows.is_empty());
    // (A tombstone from before the first sync may come again: the range starts at its `h`.)
    assert!(deleted.iter().all(|d| *d == a1 || *d == a2), "{deleted:?}");
    let (_, deleted_b, _) = {
        let (_, _, c) = sync_all(&s, &b, "notes", None, 1000).await;
        // B's feed from the start is empty now (its rows are gone); its tombstones are B's.
        let r = sync_all(&s, &b, "notes", Some(&c), 1000).await;
        r
    };
    assert!(!deleted_b.contains(&a1));

    // As the user role directly, with A's id set: only A's tombstones; nothing written.
    let mut pg = s.pg().await;
    let role = s.st().roles.user.clone();
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute(&format!("SET LOCAL ROLE {role}"))
        .await
        .unwrap();
    tx.execute("SELECT set_config('hs.uid', $1, true)", &[&a.user_id])
        .await
        .unwrap();
    let owners: Vec<String> = tx
        .query("SELECT DISTINCT owner FROM haystash_sync.tombstones", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(owners, vec![a.user_id.clone()]);
    let seen: i64 = tx
        .query_one("SELECT count(*) FROM public.notes", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(seen, 0);
    tx.batch_execute("SAVEPOINT s").await.unwrap();
    let e = tx
        .execute(
            "INSERT INTO haystash_sync.tombstones (tbl, owner, pk, xid) VALUES ('notes', $1, 'x', '1')",
            &[&a.user_id],
        )
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    tx.batch_execute("ROLLBACK TO SAVEPOINT s").await.unwrap();
    let e = tx
        .query("SELECT * FROM haystash_sync.state", &[])
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
    drop(tx);
    // With no user id, nothing at all.
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute(&format!("SET LOCAL ROLE {role}"))
        .await
        .unwrap();
    let n: i64 = tx
        .query_one("SELECT count(*) FROM haystash_sync.tombstones", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

/// O2: a row written by a transaction that commits after a later one is still delivered.
#[tokio::test]
async fn o2_a_late_commit_is_never_missed() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (_, _, cursor) = sync_all(&s, &a, "notes", None, 1000).await;
    // Transaction A starts and writes, and stays open.
    let mut pg = s.pg().await;
    let late = pg.transaction().await.unwrap();
    let late_id = id();
    late.execute(
        "INSERT INTO public.notes (id, owner, title) VALUES ($1::text::uuid, $2, 'late')",
        &[&late_id, &a.user_id],
    )
    .await
    .unwrap();
    // B writes and commits.
    let early_id = id();
    let r = insert(&s, &a, json!({ "id": early_id, "title": "early" })).await;
    assert_eq!(r.status, 201);
    // The device syncs: whatever it gets, the cursor stays below A's transaction.
    let (first, _, cursor) = sync_all(&s, &a, "notes", Some(&cursor), 1000).await;
    assert!(!ids(&first).contains(&late_id));
    // A commits; the next sync brings A's row (and B's, if it was not delivered yet).
    late.commit().await.unwrap();
    let have = ids(&first).len();
    let (second, _, _) = sync_until(&s, &a, "notes", &cursor, |r, _| have + r.len() >= 2).await;
    let mut all = ids(&first);
    all.extend(ids(&second));
    all.sort();
    let mut want = vec![early_id, late_id];
    want.sort();
    assert_eq!(all, want, "each row exactly once");
}

/// O3: deletes reach the device, a key that exists again is not deleted, an owner change is a
/// delete for the old owner, pages hold everything once, a purged range answers 410 and a full
/// sync converges.
#[tokio::test]
async fn o3_deletes_reach_the_device_and_a_purge_answers_410() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let mut made = Vec::new();
    for i in 0..7 {
        let row_id = id();
        insert(
            &s,
            &a,
            json!({ "id": row_id, "n": i, "body": format!("v{i}") }),
        )
        .await;
        made.push(row_id);
    }
    // Pages of 2: every row once, in order of change.
    let (rows, _, cursor) = sync_all(&s, &a, "notes", None, 2).await;
    let mut want = made.clone();
    want.sort();
    assert_eq!(ids(&rows), want);
    let p = page(&s, &a, "notes", Some(&cursor)).await;
    assert_eq!(p.body["full"], false);

    // A delete, and a delete followed by the same key again.
    let (gone, back) = (made[0].clone(), made[1].clone());
    for k in [&gone, &back] {
        s.write(
            "DELETE",
            &format!("/v1/rows/notes?id=eq.{k}"),
            As::User(&a),
            None,
        )
        .await;
    }
    insert(&s, &a, json!({ "id": back, "n": 99 })).await;
    // The service key moves a row to B: a delete for A, a row for B.
    let moved = made[2].clone();
    let r = s
        .write(
            "PATCH",
            &format!("/v1/rows/notes?id=eq.{moved}"),
            As::Service,
            Some(json!({ "owner": b.user_id, "body": null })),
        )
        .await;
    assert_eq!(r.rows().len(), 1, "{}", r.body);
    let (rows, deleted, cursor2) = sync_until(&s, &a, "notes", &cursor, |r, d| {
        d.contains(&gone) && d.contains(&moved) && ids(r).contains(&back)
    })
    .await;
    assert!(
        !deleted.contains(&back),
        "the key exists again: not deleted"
    );
    assert!(!ids(&rows).contains(&gone) && !ids(&rows).contains(&moved));
    let (rows_b, _, _) = sync_all(&s, &b, "notes", None, 1000).await;
    assert_eq!(ids(&rows_b), vec![moved.clone()]);

    // Purge: tombstones past the retention go, and a cursor from before them answers 410.
    s.pg()
        .await
        .batch_execute(
            "UPDATE haystash_sync.tombstones SET deleted_at = now() - interval '31 days'",
        )
        .await
        .unwrap();
    let m = haystash_db::sync::maintain(s.st()).await.unwrap();
    assert!(m.tombstones_expired >= 2, "{m:?}");
    let r = page(&s, &a, "notes", Some(&cursor)).await;
    assert_eq!((r.status, r.code()), (410, "resync_required"), "{}", r.body);
    // A cursor that had passed them goes on.
    let r = page(&s, &a, "notes", Some(&cursor2)).await;
    assert_eq!(r.status, 200, "{}", r.body);
    // The full sync converges on the table as it is.
    let (rows, deleted, _) = sync_all(&s, &a, "notes", None, 3).await;
    assert!(deleted.is_empty(), "a full sync sends no tombstones");
    let live: Vec<String> = s
        .get("/v1/rows/notes", As::User(&a))
        .await
        .rows()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .collect();
    let mut live = live;
    live.sort();
    assert_eq!(ids(&rows), live);

    // Account deletion purges that account's tombstones.
    s.write(
        "DELETE",
        &format!("/v1/rows/notes?id=eq.{moved}"),
        As::User(&b),
        None,
    )
    .await;
    let r = send(
        s.http
            .delete(format!("{}/gate/admin/users/{}", s.base, b.user_id))
            .header("x-admin-token", &s.admin_token),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let m = haystash_db::sync::maintain(s.st()).await.unwrap();
    assert_eq!(m.tombstones_of_deleted_accounts, 1, "{m:?}");
    // Dropping the table purges the rest.
    let r = s
        .admin(
            "DELETE",
            "/admin/tables/notes",
            Some(json!({ "confirm": "notes" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let n: i64 = s
        .pg()
        .await
        .query_one(
            "SELECT (SELECT count(*) FROM haystash_sync.tombstones)
                  + (SELECT count(*) FROM haystash_sync.state)",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0);
}

/// O12: a cursor answers 410 after anything that could make it wrong, and when tampered with or
/// used by another user or on another table.
#[tokio::test]
async fn o12_the_cursor_survives_nothing_it_should_not() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    insert(&s, &a, json!({ "id": id(), "title": "x" })).await;
    create_table(s.st(), "other", Access::Owner, &[col("x", "text")], false)
        .await
        .unwrap();
    let r = s
        .admin(
            "PATCH",
            "/admin/tables/other",
            Some(json!({ "offline": true })),
        )
        .await;
    assert_eq!(r.status, 200);
    let fresh = || async { sync_all(&s, &a, "notes", None, 1000).await.2 };
    let gone = |r: &Response| (r.status, r.code().to_string()) == (410, "resync_required".into());

    let c = fresh().await;
    assert_eq!(page(&s, &a, "notes", Some(&c)).await.status, 200);
    // Tampered, garbage, another user, another table.
    let mut bytes = c.clone().into_bytes();
    let i = bytes.len() / 2;
    bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
    let tampered = String::from_utf8(bytes).unwrap();
    assert!(gone(&page(&s, &a, "notes", Some(&tampered)).await));
    assert!(gone(&page(&s, &a, "notes", Some("not-a-cursor")).await));
    assert!(gone(&page(&s, &b, "notes", Some(&c)).await));
    assert!(gone(&page(&s, &a, "other", Some(&c)).await));

    // A restore (another cluster): another system_identifier. The table's state is reset for
    // that cluster, so back on this one the old cursor is gone too.
    *s.st().sync.fake_system_identifier.lock().unwrap() = Some("42".into());
    assert!(gone(&page(&s, &a, "notes", Some(&c)).await));
    let on_42 = fresh().await;
    assert_eq!(page(&s, &a, "notes", Some(&on_42)).await.status, 200);
    *s.st().sync.fake_system_identifier.lock().unwrap() = None;
    assert!(gone(&page(&s, &a, "notes", Some(&c)).await));
    assert!(gone(&page(&s, &a, "notes", Some(&on_42)).await));
    let c = fresh().await;
    assert_eq!(page(&s, &a, "notes", Some(&c)).await.status, 200);
    // A database that went back in time: a cursor above the current xmax.
    // (Simulated by a cursor from a later generation of the same table is not possible to
    // forge; the generation and identity checks cover restores.)

    // Generation changes: TRUNCATE, a schema change, offline off and on.
    s.pg()
        .await
        .batch_execute("TRUNCATE public.notes")
        .await
        .unwrap();
    assert!(gone(&page(&s, &a, "notes", Some(&c)).await));
    let c = fresh().await;
    let r = s
        .admin(
            "POST",
            "/admin/tables/notes/columns",
            Some(json!({ "name": "extra", "type": "text" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(gone(&page(&s, &a, "notes", Some(&c)).await));
    let c = fresh().await;
    for on in [false, true] {
        let r = s
            .admin(
                "PATCH",
                "/admin/tables/notes",
                Some(json!({ "offline": on })),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
    }
    assert!(gone(&page(&s, &a, "notes", Some(&c)).await));
    // The feed itself: sessions only; not for tables that are not offline.
    let r = s.get("/v1/changes/notes", As::Service).await;
    assert_eq!((r.status, r.code()), (403, "session_required"));
    assert_eq!(s.get("/v1/changes/notes", As::Anon).await.status, 401);
    let r = s
        .admin(
            "PATCH",
            "/admin/tables/other",
            Some(json!({ "offline": false })),
        )
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(page(&s, &a, "other", None).await.status, 404);
    let r = s.get("/v1/changes/notes?limit=0", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (400, "invalid_query"));
}

/// A restored `haystash_sync.state` (another cluster's `system_identifier`, or a watermark
/// above anything this cluster has reached) resets the table once: new generation, watermark 0,
/// no tombstones; then cursors work again instead of answering 410 forever.
#[tokio::test]
async fn a_restored_watermark_resets_the_table_once() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let row_id = id();
    insert(&s, &a, json!({ "id": row_id, "title": "x" })).await;
    s.write(
        "DELETE",
        &format!("/v1/rows/notes?id=eq.{row_id}"),
        As::User(&a),
        None,
    )
    .await;
    let gone = |r: &Response| (r.status, r.code().to_string()) == (410, "resync_required".into());
    let state = || async {
        let r = s
            .pg()
            .await
            .query_one(
                "SELECT generation, watermark::text, sid,
                        (SELECT count(*) FROM haystash_sync.tombstones WHERE tbl = 'notes'),
                        (SELECT system_identifier::text FROM pg_control_system())
                 FROM haystash_sync.state WHERE tbl = 'notes'",
                &[],
            )
            .await
            .unwrap();
        let (g, w, sid, t, real): (i64, String, Option<String>, i64, String) =
            (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4));
        (g, w, sid == Some(real), t)
    };
    let (g0, _, same, tombs) = state().await;
    assert!(same, "turning offline on records the cluster");
    assert_eq!(tombs, 1);

    for restore in [
        // A dump restored from another cluster.
        "UPDATE haystash_sync.state SET sid = '7000000000000000001' WHERE tbl = 'notes'",
        // Its watermark from that cluster's (higher) transaction counter.
        "UPDATE haystash_sync.state SET watermark = '9000000000000' WHERE tbl = 'notes'",
    ] {
        let (_, _, c) = sync_all(&s, &a, "notes", None, 1000).await;
        let (g_before, ..) = state().await;
        s.pg().await.batch_execute(restore).await.unwrap();
        assert!(gone(&page(&s, &a, "notes", Some(&c)).await), "{restore}");
        let (g, w, same, tombs) = state().await;
        assert!(g > g_before && g > g0, "{restore}: a new generation");
        assert_eq!((w.as_str(), same, tombs), ("0", true, 0), "{restore}");
        // Once: a full sync, then its cursor goes on.
        let (_, _, c) = sync_all(&s, &a, "notes", None, 1000).await;
        assert_eq!(page(&s, &a, "notes", Some(&c)).await.status, 200, "{restore}");
        assert_eq!(state().await.0, g, "{restore}: reset only once");
    }
    // A state from before `sid` was recorded just records it.
    let (_, _, c) = sync_all(&s, &a, "notes", None, 1000).await;
    s.pg()
        .await
        .batch_execute("UPDATE haystash_sync.state SET sid = NULL")
        .await
        .unwrap();
    let (g_before, ..) = state().await;
    assert_eq!(page(&s, &a, "notes", Some(&c)).await.status, 200);
    let (g, _, same, _) = state().await;
    assert_eq!((g, same), (g_before, true));
}

/// Reads server-sent events from a response until `want` matches one, or `wait` passes.
async fn next_event(
    stream: &mut reqwest::Response,
    buf: &mut String,
    wait: Duration,
) -> Option<(String, String)> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if let Some(end) = buf.find("\n\n") {
            let block: String = buf.drain(..end + 2).collect();
            let (mut event, mut data) = (None, String::new());
            for line in block.lines() {
                if let Some(e) = line.strip_prefix("event: ") {
                    event = Some(e.to_string());
                } else if let Some(d) = line.strip_prefix("data: ") {
                    data.push_str(d);
                }
            }
            match event {
                Some(e) => return Some((e, data)),
                None => continue, // a comment (keep-alive)
            }
        }
        let chunk = tokio::time::timeout_at(deadline, stream.chunk())
            .await
            .ok()?
            .ok()??;
        buf.push_str(&String::from_utf8_lossy(&chunk));
    }
}

async fn open_stream(s: &Server, who: &Account, tables: &str) -> reqwest::Response {
    s.req(
        "GET",
        &format!("/v1/changes/stream?tables={tables}"),
        As::User(who),
    )
    .send()
    .await
    .unwrap()
}

/// O9: a ping names the table only and reaches only the streams of the rows' owners; streams
/// are limited per session and end with `closed` when the session does.
#[tokio::test]
async fn o9_pings_reach_only_the_owners_streams() {
    let s = start_configured(TestDb::create(), |c| {
        c.stream_recheck = Duration::from_millis(500);
        c.stream_keepalive = Duration::from_millis(300);
    })
    .await;
    s.notes().await;
    s.admin(
        "PATCH",
        "/admin/tables/notes",
        Some(json!({ "offline": true })),
    )
    .await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let ra = open_stream(&s, &a, "notes").await;
    assert_eq!(ra.status(), 200);
    assert_eq!(
        ra.headers()["content-type"].to_str().unwrap(),
        "text/event-stream"
    );
    let rb = open_stream(&s, &b, "notes").await;
    let (mut sa, mut sb) = (ra, rb);
    let (mut ba, mut bb) = (String::new(), String::new());
    let short = Duration::from_secs(5);
    assert_eq!(
        next_event(&mut sa, &mut ba, short).await.unwrap().0,
        "ready"
    );
    assert_eq!(
        next_event(&mut sb, &mut bb, short).await.unwrap().0,
        "ready"
    );

    // A writes: A's stream hears the table's name and nothing else; B's hears nothing.
    insert(
        &s,
        &a,
        json!({ "id": id(), "title": "private title", "body": "x" }),
    )
    .await;
    let (event, data) = next_event(&mut sa, &mut ba, short).await.unwrap();
    assert_eq!(
        (event.as_str(), data.as_str()),
        ("changed", r#"{"table":"notes"}"#)
    );
    assert!(
        next_event(&mut sb, &mut bb, Duration::from_millis(1200))
            .await
            .is_none(),
        "B hears nothing of A's write (keep-alives only)"
    );
    // The service key writes B's row: B hears it, A does not.
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::Service,
            Some(json!({ "id": id(), "owner": b.user_id, "title": "t" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let (event, data) = next_event(&mut sb, &mut bb, short).await.unwrap();
    assert_eq!(
        (event.as_str(), data.as_str()),
        ("changed", r#"{"table":"notes"}"#)
    );
    assert!(next_event(&mut sa, &mut ba, Duration::from_millis(800))
        .await
        .is_none());

    // Limits: two per session.
    let second = open_stream(&s, &a, "notes").await;
    assert_eq!(second.status(), 200);
    let third = open_stream(&s, &a, "notes").await;
    assert_eq!(third.status(), 429);
    drop(second);
    // Not offline, or unknown: 404. No tables: 400.
    assert_eq!(open_stream(&s, &a, "nope").await.status(), 404);
    let r = s
        .req("GET", "/v1/changes/stream", As::User(&a))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = s
        .req("GET", "/v1/changes/stream?tables=notes", As::Service)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);

    // B is suspended: B's stream closes with the session's error at the next check.
    let r = s
        .admin_post(&format!("/gate/admin/users/{}/suspend", b.user_id))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let (event, data) = next_event(&mut sb, &mut bb, short).await.unwrap();
    assert_eq!(event, "closed");
    let code: Value = serde_json::from_str(&data).unwrap();
    assert!(
        ["unauthorized", "account_not_active"].contains(&code["code"].as_str().unwrap()),
        "{data}"
    );
    assert!(next_event(&mut sb, &mut bb, Duration::from_millis(800))
        .await
        .is_none());
}

/// O10: Offline cells are accepted only on offline tables, only from a session (the row's
/// owner), and open only with that owner's keys.
#[tokio::test]
async fn o10_offline_cells_only_from_the_owner_on_offline_tables() {
    let s = offline_notes().await;
    create_table(
        s.st(),
        "diary",
        Access::Owner,
        &[ColumnSpec {
            locked: true,
            ..col("body", "text")
        }],
        false,
    )
    .await
    .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let cell = seal_for_self(
        a.keys().boxk.public(),
        &ctx(&s, &a),
        &json!("written offline"),
    )
    .unwrap();
    let row_id = id();
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "id": row_id, "body": cell })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let stored = r.rows()[0]["body"].as_str().unwrap().to_string();
    assert_eq!(
        open(a.keys(), &ctx(&s, &a), &stored).unwrap(),
        (json!("written offline"), Origin::Offline)
    );
    assert!(open(b.keys(), &ctx(&s, &a), &stored).is_err());
    // Not on a table that is not offline, through the API or in Postgres.
    let diary_ctx = CellCtx {
        table: "diary",
        ..ctx(&s, &a)
    };
    let c2 = seal_for_self(a.keys().boxk.public(), &diary_ctx, &json!("x")).unwrap();
    let r = s
        .write(
            "POST",
            "/v1/rows/diary",
            As::User(&a),
            Some(json!({ "body": c2 })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "not_offline"), "{}", r.body);
    let e = s
        .pg()
        .await
        .execute(
            "INSERT INTO public.diary (owner, body) VALUES ($1, $2)",
            &[&a.user_id, &c2],
        )
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
    );
    // Not from the service key.
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::Service,
            Some(json!({ "owner": a.user_id, "body": cell })),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "locked_column"));
    // Not into another user's row: B's write reaches no row, and A's cell is unchanged.
    let cb = seal_for_self(b.keys().boxk.public(), &ctx(&s, &a), &json!("planted")).unwrap();
    let r = s
        .write(
            "PATCH",
            &format!("/v1/rows/notes?id=eq.{row_id}"),
            As::User(&b),
            Some(json!({ "body": cb })),
        )
        .await;
    assert_eq!((r.status, r.rows().len()), (200, 0));
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&b),
            Some(json!({ "owner": a.user_id, "body": cb })),
        )
        .await;
    assert_eq!(r.status, 403);
    let cells = s.cells("notes", "body").await;
    assert_eq!(cells, vec![(a.user_id.clone(), Some(stored))]);
    // As the user role directly with B's id: A's row cannot be changed.
    let mut pg = s.pg().await;
    let tx = pg.transaction().await.unwrap();
    tx.batch_execute(&format!("SET LOCAL ROLE {}", s.st().roles.user))
        .await
        .unwrap();
    tx.execute("SELECT set_config('hs.uid', $1, true)", &[&b.user_id])
        .await
        .unwrap();
    let n = tx
        .execute(
            "UPDATE public.notes SET body = $1 WHERE id = $2::text::uuid",
            &[&cb, &row_id],
        )
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// O11: settling is compare-and-swap, for Offline and Sealed cells alike.
#[tokio::test]
async fn o11_settle_refuses_a_changed_cell() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let m = s.manifest();
    for kind in ["o", "s"] {
        let seal = |v: &str| {
            if kind == "o" {
                seal_for_self(a.keys().boxk.public(), &ctx(&s, &a), &json!(v)).unwrap()
            } else {
                seal_for(a.keys().boxk.public(), &ctx(&s, &a), &json!(v)).unwrap()
            }
        };
        let row_id = id();
        if kind == "o" {
            s.write(
                "POST",
                "/v1/rows/notes",
                As::User(&a),
                Some(json!({ "id": row_id, "body": seal("first") })),
            )
            .await;
        } else {
            // Sealed cells come from the server (migration): written as the owner role.
            s.pg()
                .await
                .execute(
                    "INSERT INTO public.notes (id, owner, body) VALUES ($1::text::uuid, $2, $3)",
                    &[&row_id, &a.user_id, &seal("first")],
                )
                .await
                .unwrap();
        }
        // The device reads the row and gets its settle set.
        let r = s
            .get(&format!("/v1/rows/notes?id=eq.{row_id}"), As::User(&a))
            .await;
        let mut row = r.rows()[0].as_object().unwrap().clone();
        let set = open_row(a.keys(), &m, "notes", &a.user_id, &mut row).unwrap();
        assert_eq!(row["body"], "first");
        // Meanwhile the cell changes (another device wrote while offline).
        let newer = seal("second");
        s.pg()
            .await
            .execute(
                "UPDATE public.notes SET body = $1 WHERE id = $2::text::uuid",
                &[&newer, &row_id],
            )
            .await
            .unwrap();
        let settle = |set: serde_json::Map<String, Value>| {
            let s = &s;
            let a = &a;
            let row_id = row_id.clone();
            async move {
                s.write(
                    "POST",
                    "/v1/settle/notes",
                    As::User(a),
                    Some(json!([{ "pk": row_id, "set": set }])),
                )
                .await
            }
        };
        let r = settle(set.clone()).await;
        assert_eq!(
            r.body,
            json!({ "settled": 0 }),
            "{kind}: a changed cell is left alone"
        );
        let stored: String = s
            .pg()
            .await
            .query_one(
                "SELECT body FROM public.notes WHERE id = $1::text::uuid",
                &[&row_id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(stored, newer);
        // The shape before compare-and-swap is refused.
        let bare = json!({ "body": set["body"]["cell"] });
        let r = settle(bare.as_object().unwrap().clone()).await;
        assert_eq!((r.status, r.code()), (400, "invalid_cell"));
        // Read again: settles.
        let r = s
            .get(&format!("/v1/rows/notes?id=eq.{row_id}"), As::User(&a))
            .await;
        let mut row = r.rows()[0].as_object().unwrap().clone();
        let set = open_row(a.keys(), &m, "notes", &a.user_id, &mut row).unwrap();
        assert_eq!(set["body"]["was"], json!(cell_digest(&newer)));
        let r = settle(set).await;
        assert_eq!(r.body, json!({ "settled": 1 }), "{kind}");
        let stored = s
            .get(&format!("/v1/rows/notes?id=eq.{row_id}"), As::User(&a))
            .await
            .rows()[0]["body"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            open(a.keys(), &ctx(&s, &a), &stored).unwrap(),
            (json!("second"), Origin::Device)
        );
    }
}

/// O13: a replayed operation is applied once and answered with its first outcome; `row_gone`.
#[tokio::test]
async fn o13_a_replayed_operation_is_applied_once() {
    let s = offline_notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let with_op = |method: &str, path: &str, op: &str, body: Option<Value>| {
        let mut rb = s
            .req(method, path, As::User(&a))
            .header("x-haystash-manifest", s.st().manifest_version().to_string())
            .header("x-haystash-op", op);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        send(rb)
    };
    let row_id = id();
    let body = s.lock(
        &a,
        "notes",
        json!({ "id": row_id, "title": "once", "body": "b" }),
    );
    let first = with_op("POST", "/v1/rows/notes", "op-1", Some(body.clone())).await;
    assert_eq!(first.status, 201, "{}", first.body);
    assert!(first.header("x-haystash-replayed").is_none());
    let again = with_op("POST", "/v1/rows/notes", "op-1", Some(body.clone())).await;
    assert_eq!(again.status, 201);
    assert_eq!(again.header("x-haystash-replayed"), Some("1"));
    assert_eq!(again.body, json!({ "rows": [] }), "no row data is kept for replays");
    assert_eq!(s.cells("notes", "body").await.len(), 1, "applied once");
    // Made against an older manifest: a recorded operation still gets its recorded answer
    // (not manifest_stale, which would have the device rewrite it into op_reused); a new one is
    // refused as before.
    let stale = |op: &str, body: Value| {
        send(
            s.req("POST", "/v1/rows/notes", As::User(&a))
                .header("x-haystash-manifest", "0")
                .header("x-haystash-op", op)
                .json(&body),
        )
    };
    let r = stale("op-1", body.clone()).await;
    assert_eq!((r.status, r.header("x-haystash-replayed")), (201, Some("1")), "{}", r.body);
    let r = stale("op-new", json!({ "id": id(), "title": "new" })).await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
    // The same id for another request.
    let other = s.lock(&a, "notes", json!({ "id": id(), "title": "other" }));
    let r = with_op("POST", "/v1/rows/notes", "op-1", Some(other)).await;
    assert_eq!((r.status, r.code()), (409, "op_reused"));
    // An update applied once, replayed with its first answer after a later change.
    let path = format!("/v1/rows/notes?id=eq.{row_id}");
    let r = with_op("PATCH", &path, "op-2", Some(json!({ "n": 1 }))).await;
    assert_eq!(r.rows()[0]["n"], 1);
    s.write("PATCH", &path, As::User(&a), Some(json!({ "n": 5 })))
        .await;
    let r = with_op("PATCH", &path, "op-2", Some(json!({ "n": 1 }))).await;
    assert_eq!((r.status, r.header("x-haystash-replayed")), (200, Some("1")));
    assert_eq!(
        s.get(&path, As::User(&a)).await.rows()[0]["n"],
        5,
        "not applied twice"
    );
    // Delete, then the same delete replayed: the first answer, not row_gone.
    let r = with_op("DELETE", &path, "op-3", None).await;
    assert_eq!(r.rows().len(), 1);
    let r = with_op("DELETE", &path, "op-3", None).await;
    assert_eq!((r.status, r.header("x-haystash-replayed")), (200, Some("1")));
    // An operation on a row that is gone: row_gone, recorded too.
    let r = with_op("PATCH", &path, "op-4", Some(json!({ "n": 2 }))).await;
    assert_eq!((r.status, r.code()), (404, "row_gone"));
    let r = with_op("PATCH", &path, "op-4", Some(json!({ "n": 2 }))).await;
    assert_eq!((r.status, r.code()), (404, "row_gone"));
    assert_eq!(r.header("x-haystash-replayed"), Some("1"));
    let r = with_op("DELETE", &path, "op-5", None).await;
    assert_eq!((r.status, r.code()), (404, "row_gone"));
    // Without an op id, as before.
    let r = s
        .write("PATCH", &path, As::User(&a), Some(json!({ "n": 2 })))
        .await;
    assert_eq!((r.status, r.rows().len()), (200, 0));
    // Bad ids, and the service key.
    for bad in ["", "has space", &"x".repeat(65)] {
        let r = with_op("PATCH", &path, bad, Some(json!({ "n": 2 }))).await;
        assert_eq!((r.status, r.code()), (400, "invalid_op"), "{bad:?}");
    }
    let r = send(
        s.req("PATCH", &path, As::Service)
            .header("x-haystash-op", "op-9")
            .json(&json!({ "n": 2 })),
    )
    .await;
    assert_eq!((r.status, r.code()), (400, "invalid_op"));
    // Recorded operations are the user's own, and purged after 30 days.
    let n: i64 = s
        .pg()
        .await
        .query_one("SELECT count(*) FROM haystash_sync.applied", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 5);
    s.pg()
        .await
        .batch_execute("UPDATE haystash_sync.applied SET at = now() - interval '31 days'")
        .await
        .unwrap();
    let m = haystash_db::sync::maintain(s.st()).await.unwrap();
    assert_eq!(m.applied_removed, 5);
}

#[tokio::test]
async fn connections_end_idle_transactions_and_the_overview_shows_the_lag() {
    let s = offline_notes().await;
    let conn = s.st().pool.get().await.unwrap();
    let v: String = conn
        .query_one("SHOW idle_in_transaction_session_timeout", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(v, "1min");
    // Set after connecting (PgBouncer refuses it as a startup option), and again after a reset.
    let pid: i32 = conn.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
    drop(conn);
    let conn = s.st().pool.get().await.unwrap();
    let (again, v): (i32, String) = {
        let r = conn
            .query_one(
                "SELECT pg_backend_pid(), current_setting('idle_in_transaction_session_timeout')",
                &[],
            )
            .await
            .unwrap();
        (r.get(0), r.get(1))
    };
    assert_eq!((again, v.as_str()), (pid, "1min"), "the same connection, reset");
    drop(conn);
    let r = s.admin("GET", "/admin/overview", None).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["offline_tables"], 1);
    assert!(r.body["sync_lag"]["xids"].as_i64().is_some(), "{}", r.body);
}
