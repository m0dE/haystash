//! Sign-in by the app (`docs/db/SPEC.md` §7 item 17): the service key mints tickets at
//! `POST /v1/auth/ticket`, `HAYSTASH_PASSWORD_SIGNIN=off` closes the password routes, and
//! `POST /admin/import/users` takes external rows. Also `HAYSTASH_KEEPER` (§7 item 19), the
//! other on/off switch on the Key Gate's routes.

mod common;

use common::*;
use serde_json::{json, Value};

async fn mint(s: &Server, who: As<'_>, body: Value) -> Response {
    send(s.req("POST", "/v1/auth/ticket", who).json(&body)).await
}

async fn gate(s: &Server, path: &str, body: Value) -> Response {
    send(
        s.req("POST", &format!("/gate/v1{path}"), As::Anon)
            .json(&body),
    )
    .await
}

#[tokio::test]
async fn the_service_key_mints_a_ticket_and_nobody_else_can() {
    let s = start().await;
    let r = mint(&s, As::Service, json!({ "id": "app_1", "email": null })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.body["expires_in"], 60);
    let ticket = r.body["ticket"].as_str().expect("a ticket").to_string();
    assert_eq!(r.body.as_object().unwrap().len(), 2, "{}", r.body);
    assert!(r.header("x-haystash-manifest").is_some(), "a /v1 route");

    // The device redeems it once.
    let r = gate(&s, "/ticket", json!({ "ticket": ticket })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["user_id"], "app_1");
    assert_eq!(r.body["enrolled"], false);
    let r = gate(&s, "/ticket", json!({ "ticket": ticket })).await;
    assert_eq!(r.status, 401, "{}", r.body);

    let (alice, _) = s.sign_up("alice@example.com").await;
    for who in [As::User(&alice), As::Anon] {
        let r = mint(&s, who, json!({ "id": "app_1" })).await;
        assert_eq!(
            (r.status, r.code()),
            (403, "service_key_required"),
            "{}",
            r.body
        );
        assert!(r.body.get("ticket").is_none());
    }
    let r = send(
        s.http
            .post(format!("{}/v1/auth/ticket", s.base))
            .header("apikey", "hsk_not-the-key")
            .json(&json!({ "id": "app_1" })),
    )
    .await;
    assert_eq!(r.status, 401, "{}", r.body);

    for bad in [
        json!({}),
        json!([]),
        json!({ "id": 5 }),
        json!({ "id": "app_1", "email": 5 }),
        json!({ "id": "app_1", "name": [] }),
        json!({ "id": "app_1", "extra": "x" }),
    ] {
        let r = mint(&s, As::Service, bad.clone()).await;
        assert_eq!(
            (r.status, r.code()),
            (400, "invalid_body"),
            "{bad}: {}",
            r.body
        );
    }
}

#[tokio::test]
async fn mint_errors_have_their_codes() {
    let s = start().await;
    for id in ["", "bad id!", &"x".repeat(65)] {
        let r = mint(&s, As::Service, json!({ "id": id })).await;
        assert_eq!(
            (r.status, r.code()),
            (400, "invalid_id"),
            "{id:?}: {}",
            r.body
        );
    }

    let (bob, _) = s.sign_up("bob@example.com").await;
    let r = s
        .admin_post(&format!("/gate/admin/users/{}/suspend", bob.user_id))
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = mint(&s, As::Service, json!({ "id": bob.user_id })).await;
    assert_eq!((r.status, r.code()), (403, "user_suspended"), "{}", r.body);

    s.import_user("imp_gone", "gone@example.com").await;
    let r = s
        .admin("DELETE", "/gate/admin/imports/imp_gone", None)
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = mint(&s, As::Service, json!({ "id": "imp_gone" })).await;
    assert_eq!((r.status, r.code()), (409, "user_deleted"), "{}", r.body);
    assert!(r.body["message"].as_str().is_some_and(|m| !m.is_empty()));
}

#[tokio::test]
async fn a_minted_id_is_a_known_owner() {
    let s = start().await;
    s.pg()
        .await
        .batch_execute("CREATE TABLE public.pets (code text PRIMARY KEY, owner text)")
        .await
        .unwrap();
    let insert = |owner: &'static str| {
        let s = &s;
        async move {
            s.admin(
                "POST",
                "/admin/tables/pets/rows",
                Some(json!([{ "code": owner, "owner": owner }])),
            )
            .await
        }
    };
    let r = insert("app_7").await;
    assert_eq!((r.status, r.code()), (400, "unknown_owner"), "{}", r.body);

    let r = mint(&s, As::Service, json!({ "id": "app_7", "name": "Seven" })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = insert("app_7").await;
    assert_eq!(r.status, 201, "{}", r.body);
    assert_eq!(r.body["inserted"], 1, "{}", r.body);
}

#[tokio::test]
async fn password_signin_off_closes_signup_and_login_but_not_tickets() {
    let s = start_configured(TestDb::create(), |c| c.password_signin = false).await;
    let r = gate(
        &s,
        "/login",
        json!({ "email": "someone@example.com", "password": PW }),
    )
    .await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(r.body["code"], "password_signin_off", "{}", r.body);
    // A sign-up as a device makes it (its body has to parse before the gate answers).
    let e = haystash_sdk::Account::sign_up(&s.platform, "someone@example.com", "S", PW, "d")
        .await
        .err()
        .expect("sign-up is refused");
    let e = format!("{e:?}");
    assert!(
        e.contains("403") && e.contains("password_signin_off"),
        "{e}"
    );

    let r = mint(&s, As::Service, json!({ "id": "app_1" })).await;
    assert_eq!(r.status, 201, "{}", r.body);
    let r = gate(&s, "/ticket", json!({ "ticket": r.body["ticket"] })).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["user_id"], "app_1");
}

#[tokio::test]
async fn the_keeper_setting_opens_or_closes_the_keeper_routes() {
    // Off (the default): `403 keeper_off`, even with a live session.
    let s = start().await;
    let (alice, _) = s.sign_up("alice@example.com").await;
    let r = send(s.req("GET", "/gate/v1/keeper", As::User(&alice))).await;
    assert_eq!(r.status, 403, "{}", r.body);
    assert_eq!(r.body["code"], "keeper_off", "{}", r.body);

    // On: the route answers; nothing is set yet.
    let s = start_configured(TestDb::create(), |c| c.keeper = true).await;
    let (bob, _) = s.sign_up("bob@example.com").await;
    let r = send(s.req("GET", "/gate/v1/keeper", As::User(&bob))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body, json!({ "set": false }));
}

#[tokio::test]
async fn external_rows_import_without_a_hash() {
    let s = start().await;
    let r = s
        .admin(
            "POST",
            "/admin/import/users",
            Some(json!([
                { "id": "ext_1", "external": true },
                { "id": "ext_2", "email": "Two@Example.com", "name": "Two", "external": true },
                { "id": "ext_3", "email": "not an email", "external": true },
                { "id": "imp_4", "email": "four@example.com", "password_hash": IMPORTED_HASH, "external": false },
                { "id": "ext_5", "email": null, "name": null, "external": true },
            ])),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.body["imported"], 4, "{}", r.body);
    assert_eq!(
        r.body["skipped"],
        json!([{ "id": "ext_3", "email": "not an email", "reason": r.body["skipped"][0]["reason"] }]),
        "{}",
        r.body
    );
    // An imported external user is a known owner and signs in by ticket.
    let r = mint(&s, As::Service, json!({ "id": "ext_1" })).await;
    let r = gate(&s, "/ticket", json!({ "ticket": r.body["ticket"] })).await;
    assert_eq!(
        (r.status, &r.body["user_id"]),
        (200, &json!("ext_1")),
        "{}",
        r.body
    );

    // A repeated email: each skip names its own row.
    let r = s
        .admin(
            "POST",
            "/admin/import/users",
            Some(json!([
                { "id": "ext_6", "email": "two@example.com", "external": true },
                { "id": "ext_7", "email": "TWO@example.com", "password_hash": IMPORTED_HASH },
            ])),
        )
        .await;
    assert_eq!(r.body["imported"], 0, "{}", r.body);
    let ids: Vec<&str> = r.body["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ext_6", "ext_7"], "{}", r.body);

    for (bad, says) in [
        (
            json!([{ "id": "x1", "email": "x1@example.com" }]),
            "external",
        ),
        (
            json!([{ "id": "x2", "email": "x2@example.com", "password_hash": IMPORTED_HASH, "external": true }]),
            "both",
        ),
        (json!([{ "id": "x3", "external": "yes" }]), "external"),
    ] {
        let r = s
            .admin("POST", "/admin/import/users", Some(bad.clone()))
            .await;
        assert_eq!(
            (r.status, r.code()),
            (400, "invalid_body"),
            "{bad}: {}",
            r.body
        );
        let message = r.body["message"].as_str().unwrap();
        assert!(message.contains(says), "{bad}: {message}");
        assert!(!message.contains("$2b$"), "no hash is echoed");
    }
}
