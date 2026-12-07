//! The data API (`docs/db/SPEC.md` §6.2) against a real server and Postgres.

mod common;

use common::*;
use haystash_core::locked::{cell_digest, seal_for, waiting, CellCtx};
use haystash_db::{
    create_table, create_table_locked, reconcile, reconcile_locked, schema_guard, set_access,
    set_access_locked, Access, ColumnSpec,
};
use serde_json::{json, Value};

fn titles(r: &Response) -> Vec<String> {
    let mut t: Vec<String> = r
        .rows()
        .iter()
        .map(|row| row["title"].as_str().unwrap_or("<null>").to_string())
        .collect();
    t.sort();
    t
}

async fn seed_fruit(s: &Server, who: As<'_>) {
    for (title, n) in [
        (json!("apple"), 1),
        (json!("banana"), 2),
        (json!("cherry"), 3),
        (json!("Apricot"), 4),
        (Value::Null, 5),
    ] {
        let r = s
            .write(
                "POST",
                "/v1/rows/notes",
                who,
                Some(json!({ "title": title, "n": n })),
            )
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
    }
}

#[tokio::test]
async fn crud_round_trip_per_filter_operator() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "title": "first", "n": 0 })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let row = &r.rows()[0];
    assert_eq!(row["owner"], json!(a.user_id));
    assert!(row["id"].is_string() && row["created_at"].is_string());
    let r = s
        .write("DELETE", "/v1/rows/notes?n=eq.0", As::User(&a), None)
        .await;
    assert_eq!(r.rows().len(), 1);

    seed_fruit(&s, As::User(&a)).await;
    let q = |query: &'static str| {
        let s = &s;
        let a = &a;
        async move { s.get(&format!("/v1/rows/notes?{query}"), As::User(a)).await }
    };
    let cases: [(&str, &[&str]); 12] = [
        ("n=eq.2", &["banana"]),
        ("n=neq.2", &["<null>", "Apricot", "apple", "cherry"]),
        ("n=gt.2", &["<null>", "Apricot", "cherry"]),
        ("n=gte.2", &["<null>", "Apricot", "banana", "cherry"]),
        ("n=lt.2", &["apple"]),
        ("n=lte.2", &["apple", "banana"]),
        ("title=like.a%25", &["apple"]),
        ("title=ilike.a%25", &["Apricot", "apple"]),
        ("n=in.(1,3)", &["apple", "cherry"]),
        ("title=is.null", &["<null>"]),
        (
            "title=not.is.null",
            &["Apricot", "apple", "banana", "cherry"],
        ),
        ("n=gt.1&n=lt.4", &["banana", "cherry"]),
    ];
    for (query, want) in cases {
        let r = q(query).await;
        assert_eq!(r.status, 200, "{query}: {}", r.body);
        assert_eq!(titles(&r), want, "{query}");
    }

    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes?n=eq.2",
            As::User(&a),
            Some(json!({ "title": "blueberry" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(titles(&r), ["blueberry"]);
    assert_eq!(titles(&q("n=eq.2").await), ["blueberry"]);

    let r = s
        .write("DELETE", "/v1/rows/notes?n=in.(2,3)", As::User(&a), None)
        .await;
    assert_eq!(titles(&r), ["blueberry", "cherry"]);
    assert!(q("n=in.(2,3)").await.rows().is_empty());

    // Updates and deletes need a filter.
    let r = s
        .write("DELETE", "/v1/rows/notes", As::User(&a), None)
        .await;
    assert_eq!((r.status, r.code()), (400, "filter_required"));
    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "title": "x" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "filter_required"));
}

#[tokio::test]
async fn select_projection() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    seed_fruit(&s, As::User(&a)).await;
    let r = s
        .get("/v1/rows/notes?select=title,n&n=eq.1", As::User(&a))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "rows": [{ "title": "apple", "n": 1 }] }));
    let r = s.get("/v1/rows/notes?select=*", As::User(&a)).await;
    let keys: Vec<&String> = r.rows()[0].as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 6, "{keys:?}");
    let r = s
        .get("/v1/rows/notes?select=title,nope", As::User(&a))
        .await;
    assert_eq!((r.status, r.code()), (400, "unknown_column"));
}

#[tokio::test]
async fn order_limit_offset() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    seed_fruit(&s, As::User(&a)).await;
    let ns =
        |r: &Response| -> Vec<i64> { r.rows().iter().map(|r| r["n"].as_i64().unwrap()).collect() };
    let r = s
        .get("/v1/rows/notes?order=n.desc&limit=2&offset=1", As::User(&a))
        .await;
    assert_eq!(ns(&r), [4, 3]);
    let r = s
        .get("/v1/rows/notes?order=n.asc&limit=3", As::User(&a))
        .await;
    assert_eq!(ns(&r), [1, 2, 3]);
    let r = s
        .get(
            "/v1/rows/notes?order=title.desc,n.asc&limit=1",
            As::User(&a),
        )
        .await;
    assert_eq!(ns(&r), [5], "nulls sort first descending");
    let r = s.get("/v1/rows/notes?limit=-1", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (400, "invalid_query"));
    let r = s.get("/v1/rows/notes?order=nope.asc", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (400, "unknown_column"));
}

#[tokio::test]
async fn locked_column_cannot_filter_or_order() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    for query in [
        "body=is.null",
        "body=eq.x",
        "order=body.asc",
        "order=n.asc,body.desc",
    ] {
        let r = s
            .get(&format!("/v1/rows/notes?{query}"), As::User(&a))
            .await;
        assert_eq!((r.status, r.code()), (400, "locked_column"), "{query}");
        let r = s.get(&format!("/v1/rows/notes?{query}"), As::Service).await;
        assert_eq!((r.status, r.code()), (400, "locked_column"), "{query}");
    }
    let r = s
        .write("DELETE", "/v1/rows/notes?body=is.null", As::User(&a), None)
        .await;
    assert_eq!((r.status, r.code()), (400, "locked_column"));
}

#[tokio::test]
async fn plaintext_or_stale_writes_are_manifest_stale() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let m = s.manifest();
    let ctx = CellCtx {
        project: &m.project,
        table: "notes",
        column: "body",
        owner: &a.user_id,
    };
    let sealed = seal_for(a.keys().boxk.public(), &ctx, &json!("x")).unwrap();
    let wait = waiting(&json!("x")).unwrap();
    for body in [
        json!("plain"),
        json!(sealed),
        json!(wait),
        json!(5),
        json!({ "a": 1 }),
        json!("hs1.k.1.!!"),
    ] {
        let r = s
            .write(
                "POST",
                "/v1/rows/notes",
                As::User(&a),
                Some(json!({ "title": "t", "body": body })),
            )
            .await;
        assert_eq!((r.status, r.code()), (409, "manifest_stale"), "{body}");
    }
    let cell = s.lock(&a, "notes", json!({ "title": "t", "body": "secret" }));
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&a), Some(cell.clone()))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert!(r.rows()[0]["body"]
        .as_str()
        .unwrap()
        .starts_with("hs1.k.1."));
    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes?title=eq.t",
            As::User(&a),
            Some(json!({ "body": "plain" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes?title=eq.t",
            As::User(&a),
            Some(json!({ "body": null })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);

    // A write made against an older manifest is refused before its body is even read: an
    // unparseable body gets 409, not 400.
    assert_eq!(s.st().manifest_version(), 1);
    for header in [Some("0"), None] {
        let mut rb = s
            .req("POST", "/v1/rows/notes", As::User(&a))
            .header("content-type", "application/json")
            .body("{ not json");
        if let Some(h) = header {
            rb = rb.header("x-haystash-manifest", h);
        }
        let r = send(rb).await;
        assert_eq!((r.status, r.code()), (409, "manifest_stale"), "{header:?}");
        let mut rb = s.req("POST", "/v1/rows/notes", As::User(&a)).json(&cell);
        if let Some(h) = header {
            rb = rb.header("x-haystash-manifest", h);
        }
        assert_eq!(send(rb).await.code(), "manifest_stale");
    }
    let r = send(
        s.req("DELETE", "/v1/rows/notes?title=eq.t", As::User(&a))
            .header("x-haystash-manifest", "0"),
    )
    .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
    let r = send(
        s.req("POST", "/v1/rows/notes", As::User(&a))
            .header("x-haystash-manifest", "1")
            .header("content-type", "application/json")
            .body("{ not json"),
    )
    .await;
    assert_eq!((r.status, r.code()), (400, "invalid_json"));

    // Nothing refused was stored.
    let pg = s.pg().await;
    let n: i64 = pg
        .query_one("SELECT count(*) FROM notes", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 1);
}

#[tokio::test]
async fn service_key_writes_only_null_to_locked_columns() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let cell = s.lock(
        &a,
        "notes",
        json!({ "owner": a.user_id, "title": "t", "body": "secret" }),
    );
    let r = s
        .write("POST", "/v1/rows/notes", As::Service, Some(cell))
        .await;
    assert_eq!((r.status, r.code()), (403, "locked_column"));
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::Service,
            Some(json!({ "owner": a.user_id, "title": "t", "body": "plain" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "locked_column"));
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::Service,
            Some(json!({ "owner": a.user_id, "title": "t", "body": null })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = s
        .write(
            "PATCH",
            "/v1/rows/notes?title=eq.t",
            As::Service,
            Some(json!({ "body": "plain" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "locked_column"));
    // The service key reaches every row, and the user sees the row the service wrote for them.
    assert_eq!(s.get("/v1/rows/notes", As::Service).await.rows().len(), 1);
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.rows().len(), 1);
    // A wrong service key is refused, never treated as anonymous.
    let r = send(
        s.req("GET", "/v1/rows/notes", As::Anon)
            .header("apikey", "hsk_wrong"),
    )
    .await;
    assert_eq!(r.status, 401);
}

#[tokio::test]
async fn owner_column_is_defaulted_and_cannot_change() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "title": "mine" })),
        )
        .await;
    assert_eq!(r.rows()[0]["owner"], json!(a.user_id));
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "title": "own", "owner": a.user_id })),
        )
        .await;
    assert_eq!(r.status, 201);
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!([{ "title": "x", "owner": b.user_id }])),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "owner_column"));
    for owner in [&b.user_id, &a.user_id] {
        let r = s
            .write(
                "PATCH",
                "/v1/rows/notes?title=eq.mine",
                As::User(&a),
                Some(json!({ "owner": owner })),
            )
            .await;
        assert_eq!((r.status, r.code()), (403, "owner_column"));
    }
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert!(r.rows().iter().all(|row| row["owner"] == json!(a.user_id)));
    assert!(s
        .get("/v1/rows/notes", As::User(&b))
        .await
        .rows()
        .is_empty());
}

#[tokio::test]
async fn private_table_is_unreachable_for_users_and_anon() {
    let s = start().await;
    create_table(
        s.st(),
        "secrets",
        Access::Private,
        &[col("v", "text")],
        false,
    )
    .await
    .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/secrets",
            As::Service,
            Some(json!({ "owner": a.user_id, "v": "x" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(s.get("/v1/rows/secrets", As::Service).await.rows().len(), 1);
    for who in [As::User(&a), As::Anon] {
        assert_eq!(s.get("/v1/rows/secrets", who).await.status, 404);
    }
    let r = s
        .write(
            "POST",
            "/v1/rows/secrets",
            As::User(&a),
            Some(json!({ "v": "y" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (404, "not_found"));
    let r = s
        .write("DELETE", "/v1/rows/secrets?v=eq.x", As::User(&a), None)
        .await;
    assert_eq!(r.status, 404);
    let r = s
        .write(
            "POST",
            "/v1/rows/secrets",
            As::Anon,
            Some(json!({ "v": "y" })),
        )
        .await;
    assert_eq!(r.status, 401);
    let schema = s.get("/v1/schema", As::User(&a)).await;
    assert!(schema.body["tables"].get("secrets").is_none());
    let schema = s.get("/v1/schema", As::Service).await;
    assert_eq!(schema.body["tables"]["secrets"]["access"], json!("private"));
}

#[tokio::test]
async fn public_read_is_readable_by_anon() {
    let s = start().await;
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
    let r = s
        .write(
            "POST",
            "/v1/rows/posts",
            As::User(&a),
            Some(json!({ "title": "hello" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = s.get("/v1/rows/posts", As::Anon).await;
    assert_eq!(titles(&r), ["hello"]);
    assert_eq!(
        titles(&s.get("/v1/rows/posts", As::User(&b)).await),
        ["hello"]
    );
    let schema = s.get("/v1/schema", As::Anon).await;
    assert_eq!(
        schema.body["tables"]["posts"]["access"],
        json!("public_read")
    );
    let r = s
        .write(
            "POST",
            "/v1/rows/posts",
            As::Anon,
            Some(json!({ "title": "x" })),
        )
        .await;
    assert_eq!(r.status, 401);
    // Another user reads the post but cannot change or delete it.
    let r = s
        .write(
            "PATCH",
            "/v1/rows/posts?title=eq.hello",
            As::User(&b),
            Some(json!({ "title": "mine now" })),
        )
        .await;
    assert_eq!(r.body, json!({ "rows": [] }));
    let r = s
        .write(
            "DELETE",
            "/v1/rows/posts?title=eq.hello",
            As::User(&b),
            None,
        )
        .await;
    assert_eq!(r.body, json!({ "rows": [] }));
    assert_eq!(titles(&s.get("/v1/rows/posts", As::Anon).await), ["hello"]);
    // A table with a locked column cannot be made public_read.
    s.notes().await;
    let e = set_access(s.st(), "notes", Access::PublicRead)
        .await
        .unwrap_err();
    assert_eq!(e.code, "access_public_read");
}

#[tokio::test]
async fn identifiers_are_quoted_or_refused() {
    let s = start().await;
    let pg = s.pg().await;
    pg.batch_execute(
        r#"CREATE TABLE public."we""ird; x" (id serial PRIMARY KEY, owner text NOT NULL, "co""l;--" text);
           CREATE SCHEMA other;
           CREATE TABLE other.hidden (id int);"#,
    )
    .await
    .unwrap();
    set_access(s.st(), "we\"ird; x", Access::Owner)
        .await
        .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let path = "/v1/rows/we%22ird%3B%20x";
    let r = s
        .write("POST", path, As::User(&a), Some(json!({ "co\"l;--": "v" })))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(
        r.rows()[0]["id"],
        json!(1),
        "the serial sequence is usable by hs_user"
    );
    let r = s
        .get(
            &format!("{path}?co%22l%3B--=eq.v&order=co%22l%3B--.desc"),
            As::User(&a),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.rows().len(), 1);

    for (p, who) in [
        ("/v1/rows/notes%22%3B%20DROP%20TABLE%20x%3B--", As::Service),
        ("/v1/rows/haystash.tables", As::Service),
        ("/v1/rows/meta", As::Service),
        ("/v1/rows/tables", As::Service),
        ("/v1/rows/other.hidden", As::Service),
        ("/v1/rows/hidden", As::Service),
        ("/v1/rows/pg_class", As::Service),
    ] {
        let r = s.get(p, who).await;
        assert_eq!((r.status, r.code()), (404, "not_found"), "{p}");
    }
    for q in ["x%22%3B--=eq.1", "select=id,%22x", "order=%22id%22.asc"] {
        let r = s.get(&format!("{path}?{q}"), As::User(&a)).await;
        assert_eq!((r.status, r.code()), (400, "unknown_column"), "{q}");
    }
    let r = s
        .write("POST", path, As::User(&a), Some(json!({ "nope\"": "v" })))
        .await;
    assert_eq!((r.status, r.code()), (400, "unknown_column"));
    let schema = s.get("/v1/schema", As::Service).await;
    assert!(schema.body["tables"].get("we\"ird; x").is_some());
    assert!(schema.body["tables"].get("hidden").is_none());
}

#[tokio::test]
async fn cors_only_for_configured_origins() {
    let s = start_with(&["https://app.example"]).await;
    let origin = |path: &str, o: &str| s.req("GET", path, As::Anon).header("origin", o.to_string());
    let r = send(origin("/v1/schema", "https://app.example")).await;
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    assert_eq!(
        r.header("access-control-expose-headers"),
        Some("x-haystash-manifest, x-haystash-replayed")
    );
    let r = send(origin("/v1/schema", "https://evil.example")).await;
    assert_eq!(r.status, 200);
    assert!(r.header("access-control-allow-origin").is_none());
    let r = send(origin("/gate/v1/info", "https://app.example")).await;
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://app.example")
    );

    let preflight = |path: &str| {
        s.req("OPTIONS", path, As::Anon)
            .header("origin", "https://app.example")
            .header("access-control-request-method", "POST")
            .header(
                "access-control-request-headers",
                "authorization, x-haystash-manifest",
            )
    };
    let r = send(preflight("/v1/rows/notes")).await;
    assert_eq!(r.status, 204);
    assert_eq!(
        r.header("access-control-allow-origin"),
        Some("https://app.example")
    );
    let allowed = r.header("access-control-allow-headers").unwrap();
    for h in [
        "authorization",
        "apikey",
        "content-type",
        "x-haystash-manifest",
    ] {
        assert!(allowed.contains(h), "{h} in {allowed}");
    }
    for p in [
        "/admin/tables",
        "/gate/admin/users",
        "/gate/v1/admin/users",
        "/health",
    ] {
        let r = send(preflight(p)).await;
        assert!(
            r.headers
                .keys()
                .all(|k| !k.as_str().starts_with("access-control-")),
            "{p}"
        );
        let r = send(origin(p, "https://app.example")).await;
        assert!(
            r.headers
                .keys()
                .all(|k| !k.as_str().starts_with("access-control-")),
            "{p}"
        );
    }

    // No origins configured: no CORS headers anywhere.
    let s2 = start().await;
    let r = send(
        s2.req("GET", "/v1/schema", As::Anon)
            .header("origin", "https://app.example"),
    )
    .await;
    assert!(r.header("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn every_v1_response_carries_the_manifest_version() {
    let s = start().await;
    let r = s.get("/v1/schema", As::Anon).await;
    assert_eq!(r.header("x-haystash-manifest"), Some("0"));
    let r = s.get("/v1/manifest", As::Anon).await;
    assert_eq!(r.body["claim"], Value::Null);
    assert_eq!(r.body["project"], json!(s.st().project));
    s.notes().await;
    for p in ["/v1/schema", "/v1/rows/nope", "/v1/rows/notes"] {
        let r = s.get(p, As::Anon).await;
        assert_eq!(r.header("x-haystash-manifest"), Some("1"), "{p}");
    }
    let r = s.get("/v1/manifest", As::Anon).await;
    assert_eq!(r.body["project"], json!(s.st().project));
    assert_eq!(r.body["gate_key"], json!(s.st().gate.public_key()));
    assert_eq!(r.body["claim"]["kind"], json!("manifest"));
    assert!(r.body["project"].as_str().unwrap().starts_with("p_"));
    assert_eq!(r.body["project"].as_str().unwrap().len(), 18);
}

#[tokio::test]
async fn schema_describes_reachable_tables() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let r = s.get("/v1/schema", As::User(&a)).await;
    let notes = &r.body["tables"]["notes"];
    assert_eq!(notes["access"], json!("owner"));
    assert_eq!(notes["pk"], json!("id"));
    let col = |name: &str| {
        notes["columns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == json!(name))
            .unwrap()
            .clone()
    };
    assert_eq!(
        col("body"),
        json!({ "name": "body", "type": "text", "nullable": true, "locked": "locked" })
    );
    assert_eq!(
        col("n"),
        json!({ "name": "n", "type": "integer", "nullable": true, "locked": null })
    );
    assert_eq!(col("owner")["nullable"], json!(false));
    assert_eq!(col("created_at")["type"], json!("timestamptz"));
    assert!(s.get("/v1/schema", As::Anon).await.body["tables"]
        .get("notes")
        .is_none());
}

#[tokio::test]
async fn settle_upgrades_only_sealed_or_waiting_cells_of_callers_rows() {
    let s = start().await;
    s.letters_locking().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let m = s.manifest();
    let sealed_for = |acct: &haystash_sdk::Account| {
        let ctx = CellCtx {
            project: &m.project,
            table: "letters",
            column: "body",
            owner: &acct.user_id,
        };
        seal_for(acct.keys().boxk.public(), &ctx, &json!("migrated")).unwrap()
    };
    let device = |acct: &haystash_sdk::Account| {
        s.lock(acct, "letters", json!({ "body": "fresh" }))["body"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let pg = s.pg().await;
    let insert = "INSERT INTO letters(owner, body) VALUES ($1, $2) RETURNING id::text";
    let id = |row: tokio_postgres::Row| row.get::<_, String>(0);
    let a_sealed_cell = sealed_for(&a);
    let a_sealed = id(pg
        .query_one(insert, &[&a.user_id, &a_sealed_cell])
        .await
        .unwrap());
    let a_waiting_cell = waiting(&json!("w")).unwrap();
    let a_waiting = id(pg
        .query_one(insert, &[&a.user_id, &a_waiting_cell])
        .await
        .unwrap());
    let a_device_cell = device(&a);
    let a_device = id(pg
        .query_one(insert, &[&a.user_id, &a_device_cell])
        .await
        .unwrap());
    let b_sealed_cell = sealed_for(&b);
    let b_sealed = id(pg
        .query_one(insert, &[&b.user_id, &b_sealed_cell])
        .await
        .unwrap());

    let new = [device(&a), device(&a), device(&a), device(&a)];
    // Each names the cell it replaces (compare-and-swap, §2.5).
    let was = [
        &a_sealed_cell,
        &a_waiting_cell,
        &a_device_cell,
        &b_sealed_cell,
    ];
    let entries: Vec<Value> = [&a_sealed, &a_waiting, &a_device, &b_sealed]
        .iter()
        .zip(new.iter().zip(was))
        .map(|(pk, (cell, was))| {
            json!({ "pk": pk, "set": { "body": { "cell": cell, "was": cell_digest(was) } } })
        })
        .collect();
    let r = s
        .write(
            "POST",
            "/v1/settle/letters",
            As::User(&a),
            Some(json!(entries)),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "settled": 2 }));
    // Settling is a write: one made against an older manifest is refused.
    let r = send(
        s.req("POST", "/v1/settle/letters", As::User(&a))
            .header("x-haystash-manifest", "0")
            .json(&json!(entries)),
    )
    .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
    let stored = |pk: String| {
        let pg = &pg;
        async move {
            pg.query_one("SELECT body FROM letters WHERE id::text = $1", &[&pk])
                .await
                .unwrap()
                .get::<_, String>(0)
        }
    };
    assert_eq!(stored(a_sealed).await, new[0]);
    assert_eq!(stored(a_waiting).await, new[1]);
    assert_eq!(
        stored(a_device).await,
        a_device_cell,
        "a Device cell is never replaced"
    );
    assert_eq!(
        stored(b_sealed.clone()).await,
        b_sealed_cell,
        "another user's cell is untouched"
    );

    let one = |cell: Value, column: &str| json!([{ "pk": b_sealed, "set": { column: { "cell": cell, "was": cell_digest(&b_sealed_cell) } } }]);
    let r = s
        .write(
            "POST",
            "/v1/settle/letters",
            As::User(&a),
            Some(one(json!("plain"), "body")),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_cell"));
    let r = s
        .write(
            "POST",
            "/v1/settle/letters",
            As::User(&a),
            Some(one(json!(new[0]), "owner")),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "not_locked"));
    let r = s
        .write(
            "POST",
            "/v1/settle/letters",
            As::Service,
            Some(one(json!(new[0]), "body")),
        )
        .await;
    assert_eq!((r.status, r.code()), (403, "session_required"));
}

#[tokio::test]
async fn pooled_connections_hold_no_role_or_uid() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    for _ in 0..3 {
        s.write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "title": "t" })),
        )
        .await;
        s.get("/v1/rows/notes", As::User(&a)).await;
        s.get("/v1/rows/notes", As::Anon).await;
        // A request that fails inside its transaction, after the role was set.
        let r = s
            .write(
                "POST",
                "/v1/rows/notes",
                As::User(&a),
                Some(json!({ "n": "not a number" })),
            )
            .await;
        assert_eq!(r.status, 400);
    }
    let pool = &s.st().pool;
    let size = pool.status().size;
    assert!(size >= 1);
    let mut held = Vec::new();
    for _ in 0..size {
        held.push(pool.get().await.unwrap());
    }
    for c in &held {
        let row = c
            .query_one(
                "SELECT current_user::text, session_user::text, coalesce(current_setting('hs.uid', true), '')",
                &[],
            )
            .await
            .unwrap();
        let (current, session, uid): (String, String, String) =
            (row.get(0), row.get(1), row.get(2));
        assert_eq!(current, session, "no role is left set");
        assert_eq!(uid, "", "no hs.uid is left set");
    }
}

#[tokio::test]
async fn bodies_over_8_mib_are_refused() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let big = json!({ "title": "x".repeat(9 << 20) });
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&a), Some(big))
        .await;
    assert_eq!((r.status, r.code()), (413, "body_too_large"));
}

#[tokio::test]
async fn postgres_errors_map_to_codes_without_sql_or_values() {
    let s = start().await;
    let mut nick = col("nick", "text");
    nick.nullable = false;
    create_table(
        s.st(),
        "people",
        Access::Owner,
        &[col("email", "text"), col("age", "integer"), nick],
        false,
    )
    .await
    .unwrap();
    s.pg()
        .await
        .batch_execute("CREATE UNIQUE INDEX people_email ON people(email)")
        .await
        .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let row = json!({ "email": "secret-value@example.com", "age": 3, "nick": "n" });
    let r = s
        .write("POST", "/v1/rows/people", As::User(&a), Some(row.clone()))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let mut errors = Vec::new();
    let r = s
        .write("POST", "/v1/rows/people", As::User(&a), Some(row))
        .await;
    assert_eq!((r.status, r.code()), (409, "conflict"));
    errors.push(r);
    let r = s
        .write(
            "POST",
            "/v1/rows/people",
            As::User(&a),
            Some(json!({ "email": "e", "age": "secret-value", "nick": "n" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_value"));
    errors.push(r);
    let r = s
        .get("/v1/rows/people?age=eq.secret-value", As::User(&a))
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_value"));
    errors.push(r);
    let r = s
        .write(
            "POST",
            "/v1/rows/people",
            As::User(&a),
            Some(json!({ "email": "f" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "not_null_violation"));
    assert!(
        r.body["message"].as_str().unwrap().contains("nick"),
        "{}",
        r.body
    );
    errors.push(r);
    for r in errors {
        let text = r.body.to_string();
        for leak in [
            "secret-value",
            "SELECT",
            "INSERT",
            "postgres://",
            "jsonb_populate",
        ] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
    }
}

/// M1 (§6): a unique, primary-key or foreign-key violation is a generic `409 conflict` for a
/// signed-in caller (it may be about another user's row); the service key and the admin API get
/// the detailed form. A signed-in caller cannot change a primary key.
#[tokio::test]
async fn conflicts_are_generic_for_users_and_detailed_for_the_service_key() {
    let s = start().await;
    for name in ["parents", "kids"] {
        create_table(
            s.st(),
            name,
            Access::Owner,
            &[col("handle", "text"), col("parent", "uuid")],
            false,
        )
        .await
        .unwrap();
    }
    s.pg()
        .await
        .batch_execute(
            "CREATE UNIQUE INDEX parents_handle_key ON parents (handle);
             ALTER TABLE kids ADD CONSTRAINT kids_parent_fk FOREIGN KEY (parent) REFERENCES parents (id);
             ALTER TABLE parents ADD COLUMN span int4range,
               ADD CONSTRAINT parents_span_excl EXCLUDE USING gist (span WITH &&);",
        )
        .await
        .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/parents",
            As::User(&a),
            Some(json!({ "handle": "h1", "span": "[1,5)" })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let id = r.rows()[0]["id"].as_str().unwrap().to_string();
    let missing = "00000000-0000-4000-8000-000000000000";
    let cases = [
        (
            "parents",
            json!({ "handle": "h1" }),
            "unique_violation",
            "parents_handle_key",
        ),
        (
            "parents",
            json!({ "id": id, "handle": "h2" }),
            "unique_violation",
            "parents_pkey",
        ),
        (
            "kids",
            json!({ "parent": missing }),
            "foreign_key_violation",
            "kids_parent_fk",
        ),
        (
            "parents",
            json!({ "handle": "h9", "span": "[2,3)" }),
            "exclusion_violation",
            "parents_span_excl",
        ),
    ];
    let mut generic = Vec::new();
    for (table, row, code, constraint) in &cases {
        let path = format!("/v1/rows/{table}");
        let r = s
            .write("POST", &path, As::User(&a), Some(row.clone()))
            .await;
        assert_eq!((r.status, r.code()), (409, "conflict"), "{}", r.body);
        let text = r.body.to_string();
        assert!(!text.contains(constraint) && !text.contains("h1"), "{text}");
        generic.push(r.body);

        let mut row = row.clone();
        row["owner"] = json!(a.user_id);
        let r = s.write("POST", &path, As::Service, Some(row.clone())).await;
        assert_eq!((r.status, r.code()), (409, *code), "{}", r.body);
        assert!(
            r.body["message"].as_str().unwrap().contains(constraint),
            "{}",
            r.body
        );
        let r = s
            .admin(
                "POST",
                &format!("/admin/tables/{table}/rows"),
                Some(json!([row])),
            )
            .await;
        assert_eq!((r.status, r.code()), (409, *code), "{}", r.body);
    }
    assert!(generic.iter().all(|g| *g == generic[0]), "{generic:?}");

    // A user's update that would break a reference is generic too.
    let r = s
        .write(
            "POST",
            "/v1/rows/kids",
            As::User(&a),
            Some(json!({ "parent": id })),
        )
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = s
        .write(
            "PATCH",
            "/v1/rows/kids?handle=is.null",
            As::User(&a),
            Some(json!({ "parent": missing })),
        )
        .await;
    assert_eq!(r.body, generic[0]);

    // The primary key: immutable for a user, not for the service key.
    let by_id = format!("/v1/rows/parents?id=eq.{id}");
    let r = s
        .write(
            "PATCH",
            &by_id,
            As::User(&a),
            Some(json!({ "id": missing })),
        )
        .await;
    assert_eq!(
        (r.status, r.code()),
        (400, "immutable_column"),
        "{}",
        r.body
    );
    let r = s
        .write(
            "PATCH",
            &by_id,
            As::User(&a),
            Some(json!({ "handle": "h3" })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = s
        .write(
            "PATCH",
            "/v1/rows/kids?handle=is.null",
            As::Service,
            Some(json!({ "parent": null })),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = s
        .write("PATCH", &by_id, As::Service, Some(json!({ "id": missing })))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
}

#[tokio::test]
async fn startup_reconciles_constraints_with_the_manifest() {
    let mut s = start().await;
    create_table(
        s.st(),
        "t",
        Access::Owner,
        &[col("c", "text"), col("d", "text")],
        false,
    )
    .await
    .unwrap();
    // A lock interrupted between its two steps (§5): constraint present, manifest not advanced.
    s.pg()
        .await
        .batch_execute(&format!(
            "ALTER TABLE t ADD CONSTRAINT hs_lock_c CHECK (c IS NULL OR c ~ '{}');
             COMMENT ON CONSTRAINT hs_lock_c ON t IS 'integer';",
            haystash_core::locked::CHECK_LOCKING
        ))
        .await
        .unwrap();
    let cfg = config(&s.db, &s.dir, &[]);
    s.run.take().unwrap().stop().await;
    // Files restored with wider permissions are tightened again at start.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let widen = |p: std::path::PathBuf, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };
        widen(s.dir.clone(), 0o755);
        for f in ["gate.master.key", "admin.token", "service.key.hash"] {
            widen(s.dir.join(f), 0o644);
        }
    }
    let run = haystash_db::start(cfg.clone()).await.unwrap();
    assert!(
        run.service_key.is_none() && !run.new_admin_token,
        "secrets are made once"
    );
    let m = run.state.manifest_body().unwrap();
    assert_eq!(m.columns.len(), 1);
    let c = &m.columns[0];
    assert_eq!(
        (
            c.table.as_str(),
            c.column.as_str(),
            c.logical_type.as_str(),
            c.state.as_str()
        ),
        ("t", "c", "integer", "locking")
    );
    run.stop().await;

    // A locked column whose constraint has gone is a hard error, naming the column.
    s.pg()
        .await
        .batch_execute("ALTER TABLE t DROP CONSTRAINT hs_lock_c")
        .await
        .unwrap();
    let err = haystash_db::start(cfg)
        .await
        .err()
        .expect("refuses to start");
    assert!(format!("{err:#}").contains("t.c"), "{err:#}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(s.dir.clone()), 0o700);
        for f in ["gate.master.key", "admin.token", "service.key.hash"] {
            assert_eq!(mode(s.dir.join(f)), 0o600, "{f}");
        }
    }
    let stored = std::fs::read_to_string(s.dir.join("service.key.hash")).unwrap();
    assert!(
        !stored.contains(&s.service_key[4..]),
        "only the key's hash is stored"
    );
}

#[tokio::test]
async fn bulk_insert_with_one_plaintext_row_is_refused_whole() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let good = s.lock(&a, "notes", json!({ "title": "one", "body": "fine" }));
    let bad = json!({ "title": "two", "body": "plaintext" });
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!([good, bad])),
        )
        .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
    let n: i64 = s
        .pg()
        .await
        .query_one("SELECT count(*) FROM notes", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(n, 0, "nothing of a refused insert is stored");
}

#[tokio::test]
async fn admin_token_grants_nothing_on_v1() {
    let s = start().await;
    create_table(
        s.st(),
        "secrets",
        Access::Private,
        &[col("v", "text")],
        false,
    )
    .await
    .unwrap();
    s.notes().await;
    let admin = |method: &str, path: &str| {
        s.req(method, path, As::Anon)
            .header("x-admin-token", &s.admin_token)
            .header("x-haystash-manifest", "1")
    };
    for p in ["/v1/rows/secrets", "/v1/rows/notes"] {
        assert_eq!(send(admin("GET", p)).await.status, 404, "{p}");
        let r = send(admin("POST", p).json(&json!({ "v": "x" }))).await;
        assert_eq!(r.status, 401, "{p}");
    }
    let schema = send(admin("GET", "/v1/schema")).await;
    assert_eq!(schema.body["tables"], json!({}));
}

#[tokio::test]
async fn request_limits() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let filters: Vec<String> = (0..51).map(|_| "n=gt.0".to_string()).collect();
    let r = s
        .get(
            &format!("/v1/rows/notes?{}", filters.join("&")),
            As::User(&a),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "too_many_filters"));
    let r = s
        .get(
            &format!("/v1/rows/notes?{}", filters[..50].join("&")),
            As::User(&a),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let values: Vec<String> = (0..501).map(|i| i.to_string()).collect();
    let r = s
        .get(
            &format!("/v1/rows/notes?n=in.({})", values.join(",")),
            As::User(&a),
        )
        .await;
    assert_eq!((r.status, r.code()), (400, "too_many_filters"));
    let r = s
        .get("/v1/rows/notes?offset=9223372036854775807", As::User(&a))
        .await;
    assert_eq!((r.status, r.code()), (400, "invalid_query"));

    // More than 32 MiB of rows is refused, not built in memory.
    s.pg()
        .await
        .execute(
            "INSERT INTO notes(owner, title) SELECT $1, repeat('x', 7000000) FROM generate_series(1, 5)",
            &[&a.user_id],
        )
        .await
        .unwrap();
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (400, "response_too_large"));
    let r = s.get("/v1/rows/notes?limit=4", As::User(&a)).await;
    assert_eq!(r.rows().len(), 4);
}

#[tokio::test]
async fn busy_when_no_connection_frees_up() {
    let s = start().await;
    s.notes().await;
    let pool = &s.st().pool;
    let mut held = Vec::new();
    while held.len() < pool.status().max_size {
        held.push(pool.get().await.unwrap());
    }
    // The admin API has connections of its own (§6).
    let started = std::time::Instant::now();
    let admin = s.admin("GET", "/admin/tables/notes/rows", None).await;
    assert_eq!(admin.status, 200, "{}", admin.body);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "the admin API waited {:?} for a connection",
        started.elapsed()
    );
    let started = std::time::Instant::now();
    let r = s.get("/v1/rows/notes", As::Service).await;
    assert_eq!((r.status, r.code()), (503, "busy"));
    assert!(started.elapsed() >= std::time::Duration::from_secs(5));
    drop(held);
    assert_eq!(s.get("/v1/rows/notes", As::Service).await.status, 200);
}

/// H1 (§6): one address keeps a table's requests waiting (here on a lock held by another
/// session). It gets at most 8 requests in flight (`429` beyond); another address's `/v1`
/// requests and the admin API, which has connections of its own, still answer at once.
#[tokio::test]
async fn one_address_cannot_take_every_connection() {
    let s = start_configured(TestDb::create(), |c| c.trust_proxy = true).await;
    for name in ["posts", "news"] {
        create_table(
            s.st(),
            name,
            Access::PublicRead,
            &[col("title", "text")],
            false,
        )
        .await
        .unwrap();
    }
    let mut pg = s.pg().await;
    let hold = pg.transaction().await.unwrap();
    hold.batch_execute("LOCK TABLE posts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let from = |ip: &str, path: &str| {
        s.req("GET", path, As::Anon)
            .header("x-forwarded-for", ip.to_string())
    };
    let attack: Vec<_> = (0..20)
        .map(|_| tokio::spawn(send(from("203.0.113.1", "/v1/rows/posts"))))
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let started = std::time::Instant::now();
    let other = send(from("203.0.113.2", "/v1/rows/news")).await;
    assert_eq!(other.status, 200, "{}", other.body);
    let admin = s.admin("GET", "/admin/tables/news", None).await;
    assert_eq!(admin.status, 200, "{}", admin.body);
    let rows = s.admin("GET", "/admin/tables/news/rows", None).await;
    assert_eq!(rows.status, 200, "{}", rows.body);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "took {:?}",
        started.elapsed()
    );
    hold.rollback().await.unwrap();
    let mut statuses = Vec::new();
    for t in attack {
        let r = t.await.unwrap();
        if r.status == 429 {
            assert_eq!(r.code(), "rate_limited");
        }
        statuses.push(r.status);
    }
    statuses.sort();
    assert_eq!(
        statuses.iter().filter(|s| **s == 429).count(),
        12,
        "8 in flight, the rest refused: {statuses:?}"
    );
    assert!(statuses[..8].iter().all(|s| *s == 200), "{statuses:?}");
}

/// The indexes of `table`, as `name: definition`.
async fn indexes(s: &Server, table: &str) -> Vec<String> {
    s.pg()
        .await
        .query(
            "SELECT indexname || ': ' || indexdef FROM pg_indexes
             WHERE schemaname = 'public' AND tablename = $1 ORDER BY 1",
            &[&table],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect()
}

/// H1 (§6): a table given owner or public_read access gets an index on `owner`
/// (`hs_owner_<table>`, within Postgres's 63 bytes), unless one already leads with `owner`;
/// startup adds any that is missing.
#[tokio::test]
async fn owner_and_public_read_tables_get_an_owner_index() {
    let mut s = start().await;
    let owner_index = |t: &str| {
        format!("hs_owner_{t}: CREATE INDEX hs_owner_{t} ON public.{t} USING btree (owner)")
    };
    s.notes().await;
    assert!(
        indexes(&s, "notes").await.contains(&owner_index("notes")),
        "{:?}",
        indexes(&s, "notes").await
    );
    let long = "p".repeat(55);
    create_table(s.st(), &long, Access::PublicRead, &[], false)
        .await
        .unwrap();
    let found = indexes(&s, &long).await;
    let named: Vec<&String> = found
        .iter()
        .filter(|i| i.starts_with("hs_owner_") && i.ends_with("USING btree (owner)"))
        .collect();
    assert_eq!(named.len(), 1, "{found:?}");
    let name = named[0].split(':').next().unwrap();
    assert!(name.len() <= 63, "{name}");

    create_table(s.st(), "plain", Access::Private, &[], false)
        .await
        .unwrap();
    assert!(!indexes(&s, "plain")
        .await
        .iter()
        .any(|i| i.contains("(owner)")));
    set_access(s.st(), "plain", Access::Owner).await.unwrap();
    assert!(indexes(&s, "plain").await.contains(&owner_index("plain")));

    create_table(s.st(), "keyed", Access::Private, &[col("k", "text")], false)
        .await
        .unwrap();
    s.pg()
        .await
        .batch_execute("CREATE INDEX keyed_by_owner ON keyed (owner, k)")
        .await
        .unwrap();
    set_access(s.st(), "keyed", Access::PublicRead)
        .await
        .unwrap();
    let found = indexes(&s, "keyed").await;
    assert!(
        !found.iter().any(|i| i.starts_with("hs_owner_")),
        "{found:?}"
    );

    // A relation that already has the index's name is left alone (and said in the log).
    s.pg()
        .await
        .batch_execute("CREATE TABLE public.hs_owner_clash (n int); CREATE TABLE public.hs_owner_later (n int)")
        .await
        .unwrap();
    create_table(s.st(), "clash", Access::Owner, &[], false)
        .await
        .unwrap();
    create_table(s.st(), "later", Access::Private, &[], false)
        .await
        .unwrap();
    set_access(s.st(), "later", Access::Owner).await.unwrap();
    for t in ["clash", "later"] {
        let found = indexes(&s, t).await;
        assert!(!found.iter().any(|i| i.contains("(owner)")), "{found:?}");
        assert_eq!(
            s.pg()
                .await
                .query_one(&format!("SELECT count(*)::int8 FROM hs_owner_{t}"), &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
    }

    // Startup leaves missing indexes to the background builder, which adds them shortly.
    s.pg()
        .await
        .batch_execute("DROP INDEX hs_owner_notes")
        .await
        .unwrap();
    s.restart().await;
    wait_for_index(&s, "notes").await;
    assert!(indexes(&s, "notes").await.contains(&owner_index("notes")));
}

/// Whether `hs_owner_<table>` exists and is valid (a build in progress is listed, invalid).
async fn owner_index_valid(s: &Server, table: &str) -> bool {
    s.pg()
        .await
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_index i
               WHERE i.indexrelid = to_regclass(format('public.%I', 'hs_owner_' || $1::text))
                 AND i.indisvalid)",
            &[&table],
        )
        .await
        .unwrap()
        .get(0)
}

/// Wait up to 30 s for `table` to have a valid `hs_owner_<table>`.
async fn wait_for_index(s: &Server, table: &str) {
    for _ in 0..300 {
        if owner_index_valid(s, table).await {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!(
        "no valid index on owner after 30 s: {:?}",
        indexes(s, table).await
    );
}

/// H1 (§6), review Important 1: a missing index on `owner` never holds up startup. An old
/// transaction idle in a snapshot (here REPEATABLE READ, holding a lock on another table) makes
/// `CREATE INDEX CONCURRENTLY` wait for it; the server starts and serves at once anyway, and
/// the index is built in the background once the transaction ends.
#[tokio::test]
async fn startup_never_waits_for_an_owner_index() {
    let mut s = start().await;
    s.notes().await;
    s.pg()
        .await
        .batch_execute("DROP INDEX hs_owner_notes; CREATE TABLE public.scratch (n int)")
        .await
        .unwrap();
    let cfg = s.stop().await;
    let mut pg = s.pg().await;
    let old = pg
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .start()
        .await
        .unwrap();
    old.batch_execute("SELECT count(*) FROM public.scratch")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(20), s.resume(cfg))
        .await
        .expect("the server starts while an old transaction is open");
    let r = s.get("/v1/rows/notes", As::Service).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "start and first answer took {:?}",
        started.elapsed()
    );
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(
        !owner_index_valid(&s, "notes").await,
        "not built while the old transaction is open"
    );
    // Schema changes do not wait for the builder either.
    let started = std::time::Instant::now();
    create_table(s.st(), "other", Access::Owner, &[], false)
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    old.rollback().await.unwrap();
    wait_for_index(&s, "notes").await;
}

/// Send `n` requests at once; return how many were rate limited.
async fn burst(s: &Server, n: usize, forwarded: Option<&str>) -> usize {
    let mut tasks = Vec::new();
    for _ in 0..n {
        let mut rb = s.req("GET", "/v1/manifest", As::Anon);
        if let Some(f) = forwarded {
            rb = rb.header("x-forwarded-for", f);
        }
        tasks.push(tokio::spawn(send(rb)));
    }
    let mut limited = 0;
    for t in tasks {
        let r = t.await.unwrap();
        if r.status == 429 {
            assert_eq!(r.code(), "rate_limited");
            assert!(r.header("x-haystash-manifest").is_some());
            limited += 1;
        } else {
            assert_eq!(r.status, 200);
        }
    }
    limited
}

#[tokio::test]
async fn v1_is_rate_limited_per_address() {
    let s = start().await;
    let limited = burst(&s, 150, None).await;
    assert!(
        (20..=50).contains(&limited),
        "{limited} of 150 limited (burst 100)"
    );
    // Without a trusted proxy, x-forwarded-for does not buy a fresh allowance.
    assert!(burst(&s, 20, Some("10.0.0.9")).await > 0);

    let p = start_configured(TestDb::create(), |c| c.trust_proxy = true).await;
    assert!(burst(&p, 150, Some("10.0.0.1")).await > 0);
    assert_eq!(
        burst(&p, 50, Some("10.0.0.2")).await,
        0,
        "another client has its own allowance"
    );
    // Only the entry the proxy appended (the last) counts: a client cannot pick its address
    // by sending its own header, which the proxy keeps in front.
    assert!(
        burst(&p, 20, Some("10.0.0.2, 10.0.0.1")).await > 0,
        "a forged first entry bought a fresh allowance"
    );
    assert_eq!(burst(&p, 20, Some("10.0.0.1, 10.0.0.3")).await, 0);
}

#[tokio::test]
async fn tables_the_server_does_not_manage_are_left_alone() {
    let other = TestRole::create("NOLOGIN");
    let mut s = start().await;
    s.pg()
        .await
        .batch_execute(&format!(
            "CREATE TABLE public.legacy (id int, v text); GRANT SELECT ON public.legacy TO {}",
            other.name
        ))
        .await
        .unwrap();
    let cfg = config(&s.db, &s.dir, &[]);
    s.run.take().unwrap().stop().await;
    let run = haystash_db::start(cfg).await.unwrap();
    let row = s
        .pg()
        .await
        .query_one(
            "SELECT has_table_privilege($1, 'public.legacy', 'SELECT'), c.relrowsecurity,
                    (SELECT count(*) FROM pg_policies WHERE tablename = 'legacy')
             FROM pg_class c WHERE c.oid = 'public.legacy'::regclass",
            &[&other.name],
        )
        .await
        .unwrap();
    let (granted, rls, policies): (bool, bool, i64) = (row.get(0), row.get(1), row.get(2));
    assert!(
        granted && !rls && policies == 0,
        "an unmanaged table is untouched by a restart"
    );
    run.stop().await;
}

#[tokio::test]
async fn row_level_security_switched_off_by_hand_fails_closed() {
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
    for t in ["notes", "posts"] {
        let r = s
            .write(
                "POST",
                &format!("/v1/rows/{t}"),
                As::User(&a),
                Some(json!({ "title": "x" })),
            )
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
    }
    s.pg()
        .await
        .batch_execute(
            "ALTER TABLE notes DISABLE ROW LEVEL SECURITY; ALTER TABLE posts DISABLE ROW LEVEL SECURITY",
        )
        .await
        .unwrap();
    for t in ["notes", "posts"] {
        let p = format!("/v1/rows/{t}");
        assert_eq!(s.get(&p, As::User(&a)).await.status, 404, "{t}");
        assert_eq!(s.get(&p, As::Anon).await.status, 404, "{t}");
        let r = s
            .write("POST", &p, As::User(&a), Some(json!({ "title": "y" })))
            .await;
        assert_eq!(r.status, 404, "{t}");
        assert_eq!(s.get(&p, As::Service).await.status, 200, "{t}");
    }
    let schema = s.get("/v1/schema", As::User(&a)).await;
    assert_eq!(schema.body["tables"], json!({}));
}

#[tokio::test]
async fn schema_changes_wait_at_most_5_s_for_a_table() {
    let mut s = start().await;
    s.notes().await;
    let mut holder = s.pg().await;
    let tx = holder.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE notes IN ACCESS SHARE MODE")
        .await
        .unwrap();
    let e = set_access(s.st(), "notes", Access::Private)
        .await
        .unwrap_err();
    assert_eq!((e.status.as_u16(), e.code.as_str()), (409, "busy"));

    // At startup, a managed table held too long stops the server with its name.
    let cfg = config(&s.db, &s.dir, &[]);
    s.run.take().unwrap().stop().await;
    let err = haystash_db::start(cfg.clone())
        .await
        .err()
        .expect("refuses to start");
    assert!(format!("{err:#}").contains("\"notes\""), "{err:#}");
    tx.rollback().await.unwrap();
    haystash_db::start(cfg).await.unwrap().stop().await;
}

#[tokio::test]
async fn reconcile_drops_missing_columns_and_refuses_altered_constraints() {
    let s = start().await;
    s.notes().await;
    create_table(
        s.st(),
        "diary",
        Access::Owner,
        &[ColumnSpec {
            locked: true,
            ..col("entry", "text")
        }],
        false,
    )
    .await
    .unwrap();
    let pg = s.pg().await;
    pg.batch_execute("DROP TABLE diary").await.unwrap();
    reconcile(s.st()).await.unwrap();
    let m = s.manifest();
    let state = |t: &str, c: &str| {
        m.columns
            .iter()
            .find(|x| x.table == t && x.column == c)
            .map(|x| x.state.clone())
    };
    assert_eq!(state("diary", "entry").as_deref(), Some("dropped"));
    assert_eq!(state("notes", "body").as_deref(), Some("locked"));

    // A constraint changed by hand is not the server's: refused, naming the column.
    pg.batch_execute(
        "ALTER TABLE notes DROP CONSTRAINT hs_lock_body;
         ALTER TABLE notes ADD CONSTRAINT hs_lock_body CHECK (body IS NULL OR body ~ '^hs');",
    )
    .await
    .unwrap();
    let e = reconcile(s.st()).await.unwrap_err();
    assert_eq!(e.code, "manifest_mismatch");
    assert!(e.message.contains("notes.body"), "{}", e.message);
    // Meanwhile the column is still treated as locked.
    let (a, _) = s.sign_up("a@example.com").await;
    let r = s
        .write(
            "POST",
            "/v1/rows/notes",
            As::User(&a),
            Some(json!({ "body": "plain" })),
        )
        .await;
    assert_eq!((r.status, r.code()), (409, "manifest_stale"));
}

#[tokio::test]
async fn runs_as_a_non_superuser_database_owner() {
    let role = TestRole::create("LOGIN CREATEROLE");
    let s = start_configured(TestDb::create_owned_by(Some(&role)), |_| {}).await;
    let who: (String, bool) = {
        let c = s.st().pool.get().await.unwrap();
        let row = c
            .query_one(
                "SELECT current_user::text, rolsuper FROM pg_roles WHERE rolname = current_user",
                &[],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(who, (role.name.clone(), false));
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let row = s.lock(&a, "notes", json!({ "title": "t", "body": "secret" }));
    let r = s
        .write("POST", "/v1/rows/notes", As::User(&a), Some(row))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!(r.rows().len(), 1);
    assert!(r.rows()[0]["body"]
        .as_str()
        .unwrap()
        .starts_with("hs1.k.1."));
    let r = s.get("/v1/rows/notes", As::Anon).await;
    assert_eq!(r.status, 404);
}

/// H3 (§4.1): the API roles are this project's own, nobody else on the cluster may connect to
/// the database, and only the server's role is a member of the API roles; another member stops
/// the next start, naming it.
#[tokio::test]
async fn api_roles_are_the_projects_own_and_the_database_is_closed() {
    let other = TestRole::create("NOLOGIN");
    let role = TestRole::create("LOGIN CREATEROLE");
    let mut s = start_configured(TestDb::create_owned_by(Some(&role)), |_| {}).await;
    let id = s.st().project.strip_prefix("p_").unwrap().to_lowercase();
    assert_eq!(id.len(), 16);
    assert_eq!(s.st().roles.user, format!("hs_user_{id}"));
    assert_eq!(s.st().roles.anon, format!("hs_anon_{id}"));
    let pg = s.pg().await;
    let open: bool = pg
        .query_one(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')
                 OR has_database_privilege('public', current_database(), 'TEMPORARY')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!open, "PUBLIC may not connect or make temporary tables");
    for api in [&s.st().roles.user, &s.st().roles.anon] {
        // DISTINCT: from Postgres 16 the server's role appears twice, once as the role's
        // creator (admin option) and once for the `WITH SET TRUE` grant it gave itself.
        let members: Vec<String> = pg
            .query(
                "SELECT DISTINCT member::regrole::text FROM pg_auth_members WHERE roleid = $1::text::regrole",
                &[api],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(members, [role.name.as_str()], "members of {api}");
    }
    drop(pg);

    psql(&format!("GRANT {} TO {}", s.st().roles.user, other.name));
    let cfg = s.stop().await;
    let err = haystash_db::start(cfg.clone())
        .await
        .err()
        .expect("startup refuses");
    let err = format!("{err:#}");
    assert!(err.contains(&other.name) && err.contains("member"), "{err}");
    psql(&format!("REVOKE hs_user_{id} FROM {}", other.name));
    s.resume(cfg).await;
}

/// H3: two projects on one cluster get different roles, and neither project's server role nor
/// API roles can act in the other's database.
#[tokio::test]
async fn two_projects_on_one_cluster_share_no_role() {
    let role_a = TestRole::create("LOGIN CREATEROLE");
    let role_b = TestRole::create("LOGIN CREATEROLE");
    let a = start_configured(TestDb::create_owned_by(Some(&role_a)), |_| {}).await;
    let b = start_configured(TestDb::create_owned_by(Some(&role_b)), |_| {}).await;
    let (ra, rb) = (a.st().roles.clone(), b.st().roles.clone());
    assert_ne!(ra.user, rb.user);
    assert_ne!(ra.anon, rb.anon);
    a.notes().await;
    b.notes().await;

    // B's server role cannot even connect to A's database.
    let url = a.db.url.replacen(
        &format!("://{}@", role_a.name),
        &format!("://{}@", role_b.name),
        1,
    );
    let refused = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .err()
        .expect("B's role cannot connect to A's database");
    assert_eq!(
        refused.as_db_error().map(|e| e.code().clone()),
        Some(tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
        "{refused}"
    );
    // Nor become A's API roles, anywhere.
    let pg_b = b.pg().await;
    for api in [&ra.user, &ra.anon] {
        let e = pg_b
            .batch_execute(&format!("SET ROLE {api}"))
            .await
            .expect_err("B's role is not a member of A's roles");
        assert_eq!(
            e.as_db_error().map(|e| e.code().clone()),
            Some(tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
            "{e}"
        );
    }
    // A's API roles hold nothing in B's database, and B's nothing in A's (checked as the
    // cluster's superuser; USAGE on schema public that every role has through PUBLIC aside).
    for (db, foreign) in [(&b.db.name, &ra), (&a.db.name, &rb)] {
        for api in [&foreign.user, &foreign.anon] {
            let r = psql_in(
                db,
                &format!(
                    "SELECT has_database_privilege('{api}', current_database(), 'CONNECT'),
                            EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a
                                    WHERE a.grantee = '{api}'::regrole),
                            has_table_privilege('{api}', 'public.notes', 'SELECT')"
                ),
            )
            .unwrap();
            assert_eq!(r, "f|f|f", "{api} in {db}");
            let e = psql_in(
                db,
                &format!("SET ROLE {api}; SELECT count(*) FROM public.notes"),
            )
            .expect_err("a foreign API role reads nothing");
            assert!(e.contains("permission denied"), "{e}");
        }
    }
}

/// Column names that are also the aliases a statement might use for its rows or table: every
/// verb and the admin row view still return the columns as they are.
#[tokio::test]
async fn columns_named_like_row_aliases_round_trip() {
    let s = start().await;
    let names = ["r", "t", "row", "rows", "x", "s"];
    let columns: Vec<ColumnSpec> = names.iter().map(|n| col(n, "text")).collect();
    create_table(s.st(), "odd", Access::Owner, &columns, false)
        .await
        .unwrap();
    let (a, _) = s.sign_up("a@example.com").await;
    let row = json!({ "r": "1", "t": "2", "row": "3", "rows": "4", "x": "5", "s": "6" });
    let fields = |v: &Value| -> Vec<Value> { names.iter().map(|n| v[*n].clone()).collect() };
    for who in [As::User(&a), As::Service] {
        let mut row = row.clone();
        if let As::Service = who {
            row["owner"] = json!(a.user_id);
        }
        let r = s
            .write("POST", "/v1/rows/odd", who, Some(row.clone()))
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
        assert_eq!(fields(&r.rows()[0]), fields(&row), "insert returns the row");
        let r = s.get("/v1/rows/odd?t=eq.2&order=r.asc", who).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(fields(&r.rows()[0]), fields(&row), "select");
        let r = s.get("/v1/rows/odd?select=r,row,s", who).await;
        assert_eq!(
            r.rows()[0],
            json!({ "r": "1", "row": "3", "s": "6" }),
            "projection"
        );
        let r = s
            .write(
                "PATCH",
                "/v1/rows/odd?x=eq.5",
                who,
                Some(json!({ "r": "9", "s": "7" })),
            )
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(
            (&r.rows()[0]["r"], &r.rows()[0]["s"]),
            (&json!("9"), &json!("7"))
        );
        assert_eq!(r.rows()[0]["rows"], json!("4"), "update");
        let view = s.admin("GET", "/admin/tables/odd/rows", None).await;
        assert_eq!(view.status, 200, "{}", view.body);
        assert_eq!(view.rows()[0]["r"], json!("9"), "admin row view");
        assert_eq!(view.rows()[0]["row"], json!("3"), "admin row view");
        let r = s.write("DELETE", "/v1/rows/odd?x=eq.5", who, None).await;
        assert_eq!(r.status, 200, "{}", r.body);
        assert_eq!(r.rows().len(), 1, "{}", r.body);
        assert_eq!(r.rows()[0]["t"], json!("2"), "delete");
    }
}

/// L2 (§4.1): one server per database. A second start on the same database is refused with a
/// clear message; once the first stops, a new one starts.
#[tokio::test]
async fn a_second_server_on_the_same_database_is_refused() {
    let mut s = start().await;
    let cfg = s.st().cfg.clone();
    let err = haystash_db::start(cfg.clone())
        .await
        .err()
        .expect("a second server is refused");
    let err = format!("{err:#}");
    assert!(
        err.contains("another haystash-db server") && err.contains("database"),
        "{err}"
    );
    assert_eq!(
        s.get("/health", As::Anon).await.status,
        200,
        "the first serves on"
    );
    let cfg = s.stop().await;
    s.resume(cfg).await;
    assert_eq!(s.get("/health", As::Anon).await.status, 200);
}

/// L2: the lock is held on a connection of its own. If that connection drops, the server takes
/// the lock again and serves on; if another session took it meanwhile, the server stops serving.
#[tokio::test]
async fn the_server_lock_is_taken_again_or_the_server_stops() {
    let s = start().await;
    let pg = s.pg().await;
    let kill = "SELECT count(pg_terminate_backend(pid))::int8 FROM pg_stat_activity
                WHERE datname = current_database() AND application_name = 'haystash-db lock'";
    let killed: i64 = pg.query_one(kill, &[]).await.unwrap().get(0);
    assert_eq!(killed, 1, "one lock connection");
    let held = || async {
        pg.query_one(
            "SELECT count(*)::int8 FROM pg_locks WHERE locktype = 'advisory' AND granted
               AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let mut retaken = false;
    for _ in 0..100 {
        if held().await == 1 {
            retaken = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(retaken, "the lock is taken again");
    assert_eq!(s.get("/health", As::Anon).await.status, 200);
    let run = s.run.as_ref().unwrap();
    assert!(!run.lock_lost());

    // Now another session takes it while the server's lock connection is down.
    let killed: i64 = pg.query_one(kill, &[]).await.unwrap().get(0);
    assert_eq!(killed, 1);
    pg.execute(
        "SELECT pg_advisory_lock($1)",
        &[&haystash_db::pg::SERVER_LOCK_KEY],
    )
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), run.stopped())
        .await
        .expect("the server stops serving");
    assert!(run.lock_lost());
    assert!(
        s.http
            .get(format!("{}/health", s.base))
            .send()
            .await
            .is_err(),
        "nothing listens any more"
    );
}

/// Whether the user API role may use sequence `seq`.
async fn usable(s: &Server, seq: &str) -> bool {
    s.pg()
        .await
        .query_one(
            "SELECT has_sequence_privilege($1, $2, 'USAGE')",
            &[&s.st().roles.user, &seq],
        )
        .await
        .unwrap()
        .get(0)
}

/// The API roles may use a sequence in `public` only while an owner or public_read table's
/// column default draws from it; any other grant is taken back (at an access change, and at
/// startup).
#[tokio::test]
async fn api_roles_use_only_the_sequences_their_tables_need() {
    let mut s = start().await;
    create_table(s.st(), "tally", Access::Private, &[], false)
        .await
        .unwrap();
    s.pg()
        .await
        .batch_execute(
            "ALTER TABLE tally ADD COLUMN n serial;
             CREATE SEQUENCE public.stray;
             CREATE TABLE public.loose (n serial);",
        )
        .await
        .unwrap();
    assert!(!usable(&s, "public.tally_n_seq").await);
    set_access(s.st(), "tally", Access::Owner).await.unwrap();
    assert!(
        usable(&s, "public.tally_n_seq").await,
        "an owner table's default needs it"
    );
    set_access(s.st(), "tally", Access::Private).await.unwrap();
    assert!(
        !usable(&s, "public.tally_n_seq").await,
        "a private table's does not"
    );

    set_access(s.st(), "tally", Access::Owner).await.unwrap();
    s.pg()
        .await
        .batch_execute(&format!(
            "GRANT USAGE ON SEQUENCE public.stray, public.loose_n_seq TO {}",
            s.st().roles.user
        ))
        .await
        .unwrap();
    s.restart().await;
    assert!(usable(&s, "public.tally_n_seq").await);
    assert!(
        !usable(&s, "public.stray").await,
        "a grant by hand is taken back at startup"
    );
    assert!(
        !usable(&s, "public.loose_n_seq").await,
        "an unmanaged table's sequence too"
    );
}

#[tokio::test]
async fn reconcile_racing_create_table_never_retires_a_live_column() {
    let s = start().await;
    let st = s.st().clone();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let looping = {
        let (st, stop) = (st.clone(), stop.clone());
        tokio::spawn(async move {
            let mut runs = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let _ = reconcile(&st).await;
                runs += 1;
            }
            runs
        })
    };
    for i in 0..40 {
        create_table(
            &st,
            &format!("race_{i}"),
            Access::Owner,
            &[ColumnSpec {
                locked: true,
                ..col("secret", "text")
            }],
            false,
        )
        .await
        .unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let runs = looping.await.unwrap();
    assert!(runs >= 20, "reconcile ran only {runs} times alongside");
    reconcile(&st).await.unwrap();
    let dropped: Vec<String> = s
        .manifest()
        .columns
        .iter()
        .filter(|c| c.state == "dropped")
        .map(|c| c.table.clone())
        .collect();
    assert!(dropped.is_empty(), "live columns retired: {dropped:?}");
    assert_eq!(s.manifest().columns.len(), 40);
}

#[tokio::test]
async fn a_dropped_column_back_with_its_constraint_stops_reconcile_with_advice() {
    let s = start().await;
    create_table(
        s.st(),
        "diary",
        Access::Owner,
        &[ColumnSpec {
            locked: true,
            ..col("entry", "text")
        }],
        false,
    )
    .await
    .unwrap();
    let pg = s.pg().await;
    pg.batch_execute("DROP TABLE diary").await.unwrap();
    reconcile(s.st()).await.unwrap();
    // The name comes back by hand, constraint and all.
    pg.batch_execute(
        "CREATE TABLE public.diary (id uuid PRIMARY KEY, owner text NOT NULL, entry text)",
    )
    .await
    .unwrap();
    {
        let mut conn = s.st().pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        haystash_db::schema::put_lock_constraint(
            &tx,
            "diary",
            "entry",
            "text",
            haystash_db::catalog::LockState::Locked,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let e = reconcile(s.st()).await.unwrap_err();
    assert_eq!(e.code, "manifest_mismatch");
    assert!(
        e.message.contains("diary.entry is dropped")
            && e.message
                .contains(r#"ALTER TABLE public."diary" DROP COLUMN "entry""#),
        "{}",
        e.message
    );
    // Following the advice clears it. The server may be building the table's index on owner at
    // this moment (in the background, `CONCURRENTLY`), and Postgres may then stop this statement
    // as the deadlock victim: an operator runs it again, and so does the test.
    let mut tries = 0;
    loop {
        match pg
            .batch_execute("ALTER TABLE diary DROP COLUMN entry")
            .await
        {
            Ok(()) => break,
            Err(e)
                if e.code() == Some(&tokio_postgres::error::SqlState::T_R_DEADLOCK_DETECTED)
                    && tries < 5 =>
            {
                tries += 1
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    reconcile(s.st()).await.unwrap();
}

#[tokio::test]
async fn hitting_the_response_cap_cancels_the_query() {
    let s = start().await;
    response_cap_cancels_the_query(&s).await;
}

/// The query behind a response over the cap is cancelled in Postgres, not left running.
async fn response_cap_cancels_the_query(s: &Server) {
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let pg = s.pg().await;
    // Five rows that pass the 32 MiB cap, then rows that each take 100 ms to check.
    pg.execute(
        "INSERT INTO notes(owner, title) SELECT $1, repeat('x', 7000000) FROM generate_series(1, 5)",
        &[&a.user_id],
    )
    .await
    .unwrap();
    pg.execute(
        "INSERT INTO notes(owner, title) SELECT $1, 'small' FROM generate_series(1, 80)",
        &[&a.user_id],
    )
    .await
    .unwrap();
    pg.batch_execute(&format!(
        "CREATE POLICY slow ON notes AS RESTRICTIVE FOR SELECT TO {}
           USING (length(title) > 1000 OR pg_sleep(0.1) IS NOT NULL)",
        s.st().roles.user
    ))
    .await
    .unwrap();
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (400, "response_too_large"));
    let running = || async {
        pg.query_one(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND state = 'active' AND pid <> pg_backend_pid()
               AND query LIKE '%to_json%'",
            &[],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let started = std::time::Instant::now();
    while running().await > 0 {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the abandoned query is still running in Postgres"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// A TLS front for the pg-dev cluster, standing in for a hosted Postgres that requires TLS:
/// a certificate for `localhost` from a CA of its own, made with the `openssl` command. It
/// counts cancel requests by whether they came inside TLS.
struct TlsFront {
    /// `DATABASE_URL` for `db` through the front, with `sslmode=verify-full`.
    url: String,
    dir: std::path::PathBuf,
    cancels_in_tls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    cancels_plain: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TlsFront {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const SSL_REQUEST: u32 = 80_877_103;
const CANCEL_REQUEST: u32 = 80_877_102;

async fn tls_front(db: &TestDb) -> TlsFront {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls;
    let dir = temp_dir();
    let openssl = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .current_dir(&dir)
            .output()
            .expect("the openssl command");
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "1",
        "-subj",
        "/CN=haystash test CA",
    ]);
    openssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "server.key",
        "-out",
        "server.csr",
        "-subj",
        "/CN=localhost",
    ]);
    std::fs::write(
        dir.join("server.ext"),
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n",
    )
    .unwrap();
    openssl(&[
        "x509",
        "-req",
        "-in",
        "server.csr",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-out",
        "server.pem",
        "-days",
        "1",
        "-extfile",
        "server.ext",
    ]);
    let pem = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let certs = rustls_pemfile::certs(&mut pem("server.pem").as_slice())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut pem("server.key").as_slice())
        .unwrap()
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let upstream = db
        .url
        .split('@')
        .nth(1)
        .unwrap()
        .split('/')
        .next()
        .unwrap()
        .to_string();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (in_tls, plain) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let counters = (in_tls.clone(), plain.clone());
    let front = upstream.clone();
    let task = tokio::spawn(async move {
        let upstream = front;
        while let Ok((mut client, _)) = listener.accept().await {
            let (acceptor, upstream) = (acceptor.clone(), upstream.clone());
            let (in_tls, plain) = counters.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 8];
                client.read_exact(&mut head).await?;
                let code = |h: &[u8; 8]| u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
                let mut server = tokio::net::TcpStream::connect(&upstream).await?;
                if code(&head) == SSL_REQUEST {
                    client.write_all(b"S").await?;
                    let mut client = acceptor.accept(client).await?;
                    client.read_exact(&mut head).await?;
                    if code(&head) == CANCEL_REQUEST {
                        in_tls.fetch_add(1, Ordering::SeqCst);
                    }
                    server.write_all(&head).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
                } else {
                    if code(&head) == CANCEL_REQUEST {
                        plain.fetch_add(1, Ordering::SeqCst);
                    }
                    server.write_all(&head).await?;
                    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
                }
                std::io::Result::Ok(())
            });
        }
    });
    let url = format!(
        "{}?sslmode=verify-full&sslrootcert={}",
        db.url.replacen(&upstream, &format!("localhost:{port}"), 1),
        dir.join("ca.pem").display()
    );
    TlsFront {
        url,
        dir,
        cancels_in_tls: in_tls,
        cancels_plain: plain,
        task,
    }
}

/// M4 (earlier review): over a TLS connection to Postgres, the cancel request for an over-size
/// response goes over TLS as well, so Postgres (which requires TLS here) honours it.
#[tokio::test]
async fn the_cancel_request_uses_the_connections_tls() {
    let db = TestDb::create();
    let front = tls_front(&db).await;
    let url = front.url.clone();
    let s = start_configured(db, move |c| c.database_url = url).await;
    response_cap_cancels_the_query(&s).await;
    let n = |c: &std::sync::atomic::AtomicUsize| c.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(n(&front.cancels_in_tls), 1);
    assert_eq!(n(&front.cancels_plain), 0);
}

#[tokio::test]
async fn v1_requests_wait_at_most_5_s_for_a_schema_change() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let mut holder = s.pg().await;
    let tx = holder.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE notes IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let r = s.get("/v1/rows/notes", As::User(&a)).await;
    assert_eq!((r.status, r.code()), (409, "busy"), "{}", r.body);
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_secs(5) && waited < std::time::Duration::from_secs(9),
        "{waited:?}"
    );
    tx.rollback().await.unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.status, 200);
}

#[tokio::test]
async fn tables_without_the_restrictive_policies_are_unreachable() {
    let s = start().await;
    let (a, _) = s.sign_up("a@example.com").await;
    // Registered by hand, with only a permissive policy: no server restrictive policy.
    s.pg()
        .await
        .batch_execute(&format!(
            "CREATE TABLE public.hand (id serial PRIMARY KEY, owner text NOT NULL, v text);
             INSERT INTO haystash.tables VALUES ('hand', 'owner');
             ALTER TABLE public.hand ENABLE ROW LEVEL SECURITY;
             GRANT SELECT, INSERT ON public.hand TO {user};
             CREATE POLICY wide ON public.hand FOR ALL TO {user} USING (true) WITH CHECK (true);",
            user = s.st().roles.user
        ))
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/hand", As::User(&a)).await.status, 404);
    let schema = s.get("/v1/schema", As::User(&a)).await;
    assert_eq!(schema.body["tables"], json!({}));
    set_access(s.st(), "hand", Access::Owner).await.unwrap();
    assert_eq!(s.get("/v1/rows/hand", As::User(&a)).await.status, 200);

    // A public_read table missing one of its three is unreachable to users and anonymous
    // callers alike, and still served to the service key.
    create_table(
        s.st(),
        "posts",
        Access::PublicRead,
        &[col("title", "text")],
        false,
    )
    .await
    .unwrap();
    assert_eq!(s.get("/v1/rows/posts", As::Anon).await.status, 200);
    s.pg()
        .await
        .batch_execute("DROP POLICY hs_update_only ON posts")
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/posts", As::Anon).await.status, 404);
    assert_eq!(s.get("/v1/rows/posts", As::User(&a)).await.status, 404);
    assert_eq!(s.get("/v1/rows/posts", As::Service).await.status, 200);
    set_access(s.st(), "posts", Access::PublicRead)
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/posts", As::Anon).await.status, 200);
}

#[tokio::test]
async fn a_request_checks_the_table_definition_its_statement_runs_against() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    for who in [&a, &b] {
        let r = s
            .write(
                "POST",
                "/v1/rows/notes",
                As::User(who),
                Some(json!({ "title": "mine" })),
            )
            .await;
        assert_eq!(r.status, 201, "{}", r.body);
    }
    // A schema change in progress switches row-level security off while a request arrives.
    let mut holder = s.pg().await;
    let tx = holder.transaction().await.unwrap();
    tx.batch_execute(
        "LOCK TABLE notes IN ACCESS EXCLUSIVE MODE; ALTER TABLE notes DISABLE ROW LEVEL SECURITY",
    )
    .await
    .unwrap();
    let request = tokio::spawn(send(s.req("GET", "/v1/rows/notes", As::User(&a))));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    tx.commit().await.unwrap();
    let r = request.await.unwrap();
    // The request waited for the change and judged the table as it now is: not reachable.
    // Checked against the old definition, it would have run unprotected and shown b's row.
    assert_eq!(r.status, 404, "{}", r.body);
}

#[tokio::test]
async fn a_caller_who_cannot_reach_a_table_is_not_kept_waiting_on_its_lock() {
    let s = start().await;
    create_table(s.st(), "vault", Access::Private, &[col("v", "text")], false)
        .await
        .unwrap();
    let mut holder = s.pg().await;
    let tx = holder.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE vault IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let r = s.get("/v1/rows/vault", As::Anon).await;
    assert_eq!(r.status, 404, "{}", r.body);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "waited {:?} on a table it can never reach",
        started.elapsed()
    );
    let (a, _) = s.sign_up("a@example.com").await;
    assert_eq!(s.get("/v1/rows/vault", As::User(&a)).await.status, 404);
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn a_restrictive_policy_altered_by_hand_does_not_count() {
    let s = start().await;
    s.notes().await;
    let (a, _) = s.sign_up("a@example.com").await;
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.status, 200);
    // Same name, same kind, but it lets every row through.
    s.pg()
        .await
        .batch_execute(&format!(
            "DROP POLICY hs_owner_only ON notes;
             CREATE POLICY hs_owner_only ON notes AS RESTRICTIVE FOR ALL TO {}
               USING (true) WITH CHECK (true);",
            s.st().roles.user
        ))
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.status, 404);
    set_access(s.st(), "notes", Access::Owner).await.unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.status, 200);
    // Same expression for the wrong roles does not count either.
    s.pg()
        .await
        .batch_execute(&format!(
            "DROP POLICY hs_owner_only ON notes;
             CREATE POLICY hs_owner_only ON notes AS RESTRICTIVE FOR SELECT TO {}
               USING (owner = nullif(current_setting('hs.uid', true), ''));",
            s.st().roles.anon
        ))
        .await
        .unwrap();
    assert_eq!(s.get("/v1/rows/notes", As::User(&a)).await.status, 404);
}

#[tokio::test]
async fn the_schema_lock_waits_at_most_5_s_and_has_locked_variants() {
    let s = start().await;
    let guard = schema_guard(s.st()).await.unwrap();
    // A caller holding the guard uses the _locked variants and does not wait on itself.
    create_table_locked(
        s.st(),
        &guard,
        "t1",
        Access::Owner,
        &[col("v", "text")],
        false,
    )
    .await
    .unwrap();
    set_access_locked(s.st(), &guard, "t1", Access::PublicRead)
        .await
        .unwrap();
    reconcile_locked(s.st(), &guard).await.unwrap();
    // Anyone else waits at most 5 s, then gets 409 busy.
    let started = std::time::Instant::now();
    let e = create_table(s.st(), "t2", Access::Owner, &[col("v", "text")], false)
        .await
        .unwrap_err();
    assert_eq!((e.status.as_u16(), e.code.as_str()), (409, "busy"));
    let waited = started.elapsed();
    assert!(
        waited >= std::time::Duration::from_secs(5) && waited < std::time::Duration::from_secs(8),
        "{waited:?}"
    );
    drop(guard);
    create_table(s.st(), "t2", Access::Owner, &[col("v", "text")], false)
        .await
        .unwrap();
}

/// H1 (§6), review Important 2: a request's place counts until its database work has ended.
/// One address sends 8 requests that wait in Postgres (on a table another session holds),
/// closes them, and sends 8 more, four times over: the server cancels each abandoned query and
/// frees its place only once its connection is free, so at no time do more than 8 of that
/// address's queries run, the abandoned ones end at once, and another address is served.
#[tokio::test]
async fn a_client_that_goes_away_keeps_its_places_until_postgres_is_done() {
    use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use std::sync::Arc;
    let s = start_configured(TestDb::create(), |c| c.trust_proxy = true).await;
    for name in ["posts", "news"] {
        create_table(
            s.st(),
            name,
            Access::PublicRead,
            &[col("title", "text")],
            false,
        )
        .await
        .unwrap();
    }
    let mut pg = s.pg().await;
    let hold = pg.transaction().await.unwrap();
    hold.batch_execute("LOCK TABLE posts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let probe = Arc::new(s.pg().await);
    let waiting = {
        let probe = probe.clone();
        move || {
            let probe = probe.clone();
            async move {
                probe
                    .query_one(
                        "SELECT count(*)::int8 FROM pg_stat_activity
                         WHERE datname = current_database() AND wait_event_type = 'Lock'
                           AND query LIKE 'LOCK TABLE public.%posts%'",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get::<_, i64>(0)
            }
        }
    };
    let (most, done) = (
        Arc::new(AtomicI64::new(0)),
        Arc::new(AtomicBool::new(false)),
    );
    let sampler = {
        let (most, done, waiting) = (most.clone(), done.clone(), waiting.clone());
        tokio::spawn(async move {
            while !done.load(Ordering::SeqCst) {
                most.fetch_max(waiting().await, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
    };
    let from = |ip: &str, path: &str| {
        s.req("GET", path, As::Anon)
            .header("x-forwarded-for", ip.to_string())
    };
    for _ in 0..4 {
        let sent: Vec<_> = (0..8)
            .map(|_| tokio::spawn(send(from("203.0.113.1", "/v1/rows/posts"))))
            .collect();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        for t in sent {
            t.abort();
        }
    }
    let started = std::time::Instant::now();
    let other = send(from("203.0.113.2", "/v1/rows/news")).await;
    assert_eq!(other.status, 200, "{}", other.body);
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    // Well before the 5 s lock timeout: the abandoned queries were cancelled.
    let mut left = waiting().await;
    for _ in 0..40 {
        if left == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        left = waiting().await;
    }
    done.store(true, Ordering::SeqCst);
    sampler.await.unwrap();
    assert_eq!(left, 0, "abandoned queries still waiting in Postgres");
    let most = most.load(Ordering::SeqCst);
    assert!(
        (1..=8).contains(&most),
        "at most 8 of one address's queries at once, saw {most}"
    );
    hold.rollback().await.unwrap();
}

/// L2 (§4.1), review Important 3: stopping releases the server lock only after the work in
/// flight has drained. While a request still runs on the first server, a second one is refused;
/// once that request ends and the first has stopped, the second starts.
#[tokio::test]
async fn the_server_lock_is_released_only_after_draining() {
    let mut s = start().await;
    create_table(
        s.st(),
        "posts",
        Access::PublicRead,
        &[col("title", "text")],
        false,
    )
    .await
    .unwrap();
    let mut pg = s.pg().await;
    let hold = pg.transaction().await.unwrap();
    hold.batch_execute("LOCK TABLE posts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let slow = tokio::spawn(send(s.req("GET", "/v1/rows/posts", As::Anon)));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let run = s.run.take().unwrap();
    let cfg = run.state.cfg.clone();
    let stopping = tokio::spawn(run.stop());
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !stopping.is_finished(),
        "the first server is still draining"
    );
    let err = haystash_db::start(cfg.clone())
        .await
        .err()
        .expect("a second server is refused while the first drains");
    assert!(
        format!("{err:#}").contains("another haystash-db server"),
        "{err:#}"
    );
    hold.rollback().await.unwrap();
    let r = slow.await.unwrap();
    assert_eq!(
        r.status, 200,
        "the request in flight is answered: {}",
        r.body
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), stopping)
        .await
        .expect("the first server stops")
        .unwrap();
    s.resume(cfg).await;
    assert_eq!(s.get("/health", As::Anon).await.status, 200);
}

/// M1 (§6), review Minor 2: a settle's unique violation is the generic `409 conflict` for a
/// user, also when the constraint is checked at commit (deferred).
#[tokio::test]
async fn settle_conflicts_are_generic_for_users() {
    let s = start().await;
    s.letters_locking().await;
    let (a, _) = s.sign_up("a@example.com").await;
    let (b, _) = s.sign_up("b@example.com").await;
    let pg = s.pg().await;
    let insert = "INSERT INTO letters(owner, body) VALUES ($1, $2) RETURNING id::text";
    let (wa, wb) = (
        waiting(&json!("wa")).unwrap(),
        waiting(&json!("wb")).unwrap(),
    );
    let a_row: String = pg
        .query_one(insert, &[&a.user_id, &wa])
        .await
        .unwrap()
        .get(0);
    let b_row: String = pg
        .query_one(insert, &[&b.user_id, &wb])
        .await
        .unwrap()
        .get(0);
    pg.batch_execute(
        "ALTER TABLE letters ADD CONSTRAINT letters_body_key UNIQUE (body) DEFERRABLE INITIALLY DEFERRED",
    )
    .await
    .unwrap();
    let cell = s.lock(&a, "letters", json!({ "body": "same" }))["body"]
        .as_str()
        .unwrap()
        .to_string();
    let settle = |who, pk: &str, was: &str| {
        s.write(
            "POST",
            "/v1/settle/letters",
            As::User(who),
            Some(
                json!([{ "pk": pk, "set": { "body": { "cell": cell, "was": cell_digest(was) } } }]),
            ),
        )
    };
    let r = settle(&a, &a_row, &wa).await;
    assert_eq!(r.body, json!({ "settled": 1 }));
    let deferred = settle(&b, &b_row, &wb).await;
    assert_eq!(
        (deferred.status, deferred.code()),
        (409, "conflict"),
        "{}",
        deferred.body
    );
    assert!(!deferred.body.to_string().contains("letters_body_key"));
    pg.batch_execute(
        "ALTER TABLE letters DROP CONSTRAINT letters_body_key;
         CREATE UNIQUE INDEX letters_body_now ON letters (body)",
    )
    .await
    .unwrap();
    let at_once = settle(&b, &b_row, &wb).await;
    assert_eq!(at_once.body, deferred.body, "the same answer either way");
}

/// §4.1, review Minor 3: an API role that can log in, is a superuser, bypasses row-level
/// security or is a member of another role stops startup, named.
#[tokio::test]
async fn api_roles_with_more_than_they_need_stop_startup() {
    let mut s = start().await;
    let roles = s.st().roles.clone();
    let cfg = s.stop().await;
    let (user, anon) = (&roles.user, &roles.anon);
    for (change, undo, said) in [
        (
            format!("ALTER ROLE {user} LOGIN"),
            format!("ALTER ROLE {user} NOLOGIN"),
            "can log in",
        ),
        (
            format!("ALTER ROLE {anon} SUPERUSER"),
            format!("ALTER ROLE {anon} NOSUPERUSER"),
            "is a superuser",
        ),
        (
            format!("ALTER ROLE {user} BYPASSRLS"),
            format!("ALTER ROLE {user} NOBYPASSRLS"),
            "bypasses row-level security",
        ),
        (
            format!("GRANT pg_read_all_data TO {anon}"),
            format!("REVOKE pg_read_all_data FROM {anon}"),
            "is a member of role pg_read_all_data",
        ),
    ] {
        psql(&change);
        let err = haystash_db::start(cfg.clone()).await.err();
        psql(&undo);
        let err = format!("{:#}", err.expect(&change));
        assert!(err.contains(said), "{change}: {err}");
        assert!(err.contains(user) || err.contains(anon), "{err}");
    }
    s.resume(cfg).await;
    assert_eq!(s.get("/health", As::Anon).await.status, 200);
}
