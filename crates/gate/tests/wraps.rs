//! Extra wraps of an account's keys: passkeys and the Keeper wrap (`docs/db/SPEC.md` §7 items
//! 18 and 19). Against a real gate on a random port, with real user keys, proofs and wraps.

use haystash_core::claim::Claim;
use haystash_core::crypto::{Secret, SigningKey};
use haystash_core::custody::{
    DirectoryEntry, RecoveryProof, UserKeys, Wrap, WrapProof, KIND_DIRECTORY, KIND_RECOVERY,
    KIND_WRAP,
};
use haystash_core::encoding::b64;
use haystash_core::hlc::now_ms;
use haystash_gate::test_util::TestDb;
use haystash_gate::{Gate, GateConfig, GateOptions};
use serde_json::{json, Value};
use std::sync::Arc;

const ADMIN: &str = "admin-token";
const PW: &str = "a long enough password";

struct TestGate {
    base: String,
    http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    _gate: Arc<Gate>,
    db: TestDb,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn start_with(opts: GateOptions) -> TestGate {
    let db = TestDb::create();
    let cfg = GateConfig {
        pool: db.pool(),
        schema: "hs_gate".into(),
        master_key: [7; 32],
        admin_token: ADMIN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
        manifest_anchor: db.anchor.clone(),
    };
    let gate = Gate::open_with(cfg, opts).await.unwrap();
    gate.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestGate {
        base,
        http: haystash_gate::tls::http_client(),
        server,
        _gate: gate,
        db,
    }
}

async fn start() -> TestGate {
    start_with(GateOptions::default()).await
}

async fn start_keeper() -> TestGate {
    start_with(GateOptions {
        keeper: true,
        ..GateOptions::default()
    })
    .await
}

/// An account's keys, as only its devices hold them.
struct Account {
    user: String,
    email: String,
    keys: UserKeys,
}

/// What a device sends to record a wrap: the proof's fields other than `user` and `ts`.
struct Add<'a> {
    kind: &'a str,
    r#ref: &'a str,
    name: &'a str,
    wrap: String,
    ticket: String,
}

impl TestGate {
    async fn call(
        &self,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut req = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(s) = auth {
            req = req.header("authorization", format!("Bearer {s}"));
        }
        if path.starts_with("/admin") {
            req = req.header("x-admin-token", ADMIN);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let r = req.send().await.unwrap();
        let status = r.status().as_u16();
        (status, r.json().await.unwrap_or(Value::Null))
    }

    /// A finished account and the sign-up's session (tied to its first device).
    async fn account(&self, email: &str) -> (Account, String) {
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
        let key = SigningKey::generate();
        let (st, r) = self
            .call(
                "POST",
                "/signup",
                None,
                Some(
                    json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                    "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                    "device": { "name": "first", "key": b64(key.public()) } }),
                ),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let user: String = r["user_id"].as_str().unwrap().into();
        let session: String = r["session"].as_str().unwrap().into();
        let (st, r) = self
            .call(
                "POST",
                "/signup/complete",
                Some(&session),
                Some(json!({ "device_id": r["device_id"], "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let a = Account {
            user,
            email: email.into(),
            keys,
        };
        (a, session)
    }

    /// `/login`: a session tied to no device yet.
    async fn login(&self, a: &Account) -> String {
        let (st, r) = self
            .call(
                "POST",
                "/login",
                None,
                Some(json!({ "email": a.email, "password": PW })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        r["session"].as_str().unwrap().into()
    }

    /// `/wraps/new`: a fresh gate half and its ticket.
    async fn new_half(&self, session: &str) -> (Secret, String) {
        let (st, r) = self.call("POST", "/wraps/new", Some(session), None).await;
        assert_eq!(st, 200, "{r}");
        assert_eq!(r.as_object().unwrap().len(), 2, "{r}");
        (
            Secret::from_b64(r["gate_secret"].as_str().unwrap()).unwrap(),
            r["ticket"].as_str().unwrap().into(),
        )
    }

    /// Send `add` to `method path`, signed by `signer` for `user` at `ts`.
    #[allow(clippy::too_many_arguments)]
    async fn send_add(
        &self,
        method: &str,
        path: &str,
        session: &str,
        signer: &SigningKey,
        user: &str,
        ts: u64,
        add: &Add<'_>,
    ) -> (u16, Value) {
        let proof = Claim::sign(
            signer,
            KIND_WRAP,
            &WrapProof {
                user: user.into(),
                kind: add.kind.into(),
                r#ref: add.r#ref.into(),
                name: add.name.into(),
                wrap: add.wrap.clone(),
                ticket: add.ticket.clone(),
                ts,
            },
        );
        self.call(method, path, Some(session), Some(json!({ "proof": proof })))
            .await
    }

    /// Record a real passkey wrap of `a`'s keys for `credential`; returns the answer and the
    /// PRF output and gate half it opens with.
    async fn add_passkey(
        &self,
        a: &Account,
        session: &str,
        credential: &str,
    ) -> ((u16, Value), Secret, Secret) {
        let (gate, ticket) = self.new_half(session).await;
        let prf = Secret::random();
        let wrap = Wrap::Passkey {
            prf: &prf,
            gate_secret: &gate,
            user: &a.user,
            credential,
        }
        .seal(&a.keys);
        let add = Add {
            kind: "passkey",
            r#ref: credential,
            name: "  My phone  ",
            wrap,
            ticket,
        };
        let r = self
            .send_add(
                "POST",
                "/passkeys",
                session,
                &a.keys.signing,
                &a.user,
                now_ms(),
                &add,
            )
            .await;
        (r, prf, gate)
    }

    /// Set a real Keeper wrap of `a`'s keys; returns the answer and the two secrets.
    async fn set_keeper(&self, a: &Account, session: &str) -> ((u16, Value), Secret, Secret) {
        let (gate, ticket) = self.new_half(session).await;
        let keeper = Secret::random();
        let wrap = Wrap::Keeper {
            keeper_secret: &keeper,
            gate_secret: &gate,
            user: &a.user,
        }
        .seal(&a.keys);
        let add = Add {
            kind: "keeper",
            r#ref: "",
            name: "Keeper",
            wrap,
            ticket,
        };
        let r = self
            .send_add(
                "PUT",
                "/keeper",
                session,
                &a.keys.signing,
                &a.user,
                now_ms(),
                &add,
            )
            .await;
        (r, keeper, gate)
    }

    async fn me(&self, session: &str) -> Value {
        let (st, r) = self.call("GET", "/me", Some(session), None).await;
        assert_eq!(st, 200, "{r}");
        r
    }

    /// The kinds of the account's logged events, oldest first.
    async fn events(&self, session: &str) -> Vec<String> {
        let (st, r) = self.call("GET", "/events", Some(session), None).await;
        assert_eq!(st, 200, "{r}");
        r["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap().to_string())
            .collect()
    }
}

/// Open `answer` (`{gate_secret, wrap}`) as the passkey wrap of `a` for `credential`.
fn opens_as_passkey(a: &Account, answer: &Value, prf: &Secret, credential: &str) -> bool {
    let gate = Secret::from_b64(answer["gate_secret"].as_str().unwrap()).unwrap();
    Wrap::Passkey {
        prf,
        gate_secret: &gate,
        user: &a.user,
        credential,
    }
    .open(answer["wrap"].as_str().unwrap())
    .is_ok_and(|k| k.sign_public_b64() == a.keys.sign_public_b64())
}

const CRED: &str = "AQIDBAUGBwgJCgsMDQ4PEA-_x";

#[tokio::test]
async fn a_passkey_wrap_is_added_listed_opened_and_removed() {
    let t = start().await;
    let (a, session) = t.account("ada@x.com").await;
    assert_eq!(t.me(&session).await["passkeys"], 0);

    let ((st, r), prf, gate) = t.add_passkey(&a, &session, CRED).await;
    assert_eq!((st, &r), (201, &json!({ "id": CRED })));
    assert_eq!(t.me(&session).await["passkeys"], 1);

    // Listed for any live session of the account, even one that belongs to no device yet.
    let fresh = t.login(&a).await;
    let (st, r) = t.call("GET", "/passkeys", Some(&fresh), None).await;
    assert_eq!(st, 200, "{r}");
    let list = r["passkeys"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["id"], CRED);
    assert_eq!(list[0]["name"], "My phone", "trimmed");
    assert!(list[0]["created"].as_u64().unwrap() > 0);
    assert_eq!(list[0]["last_used"], Value::Null);
    assert_eq!(list[0].as_object().unwrap().len(), 4);

    // Opened from a new sign-in: the stored wrap and the gate half `/wraps/new` gave.
    let (st, r) = t
        .call(
            "POST",
            "/passkeys/open",
            Some(&fresh),
            Some(json!({ "id": CRED })),
        )
        .await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r.as_object().unwrap().len(), 2, "{r}");
    assert!(Secret::from_b64(r["gate_secret"].as_str().unwrap()).unwrap() == gate);
    assert!(opens_as_passkey(&a, &r, &prf, CRED));
    assert!(!opens_as_passkey(&a, &r, &Secret::random(), CRED));
    let (_, r) = t.call("GET", "/passkeys", Some(&fresh), None).await;
    assert!(r["passkeys"][0]["last_used"].as_u64().unwrap() > 0);

    // An unknown credential.
    let (st, r) = t
        .call(
            "POST",
            "/passkeys/open",
            Some(&fresh),
            Some(json!({ "id": "nope" })),
        )
        .await;
    assert_eq!(
        (st, &r),
        (
            404,
            &json!({ "error": "no such passkey", "code": "no_such_passkey" })
        )
    );

    // Removed from a device's session.
    let (st, r) = t
        .call("DELETE", &format!("/passkeys/{CRED}"), Some(&session), None)
        .await;
    assert_eq!((st, &r), (200, &json!({ "ok": true })));
    assert_eq!(t.me(&session).await["passkeys"], 0);
    let (st, r) = t
        .call("DELETE", &format!("/passkeys/{CRED}"), Some(&session), None)
        .await;
    assert_eq!((st, r["code"].as_str()), (404, Some("no_such_passkey")));
    let (st, _) = t
        .call(
            "POST",
            "/passkeys/open",
            Some(&fresh),
            Some(json!({ "id": CRED })),
        )
        .await;
    assert_eq!(st, 404);

    let events = t.events(&session).await;
    for kind in [
        "passkey_added",
        "passkey_recovery_started",
        "passkey_removed",
    ] {
        assert_eq!(events.iter().filter(|k| *k == kind).count(), 1, "{kind}");
    }
}

#[tokio::test]
async fn adding_or_removing_a_passkey_needs_a_device_session_and_the_users_key() {
    let t = start().await;
    let (a, session) = t.account("ada@x.com").await;
    let (b, _) = t.account("bob@x.com").await;
    let nodevice = t.login(&a).await;
    let device_required =
        json!({ "error": "finish signing in on this device first", "code": "device_required" });

    // A session that belongs to no device can neither get a half nor add nor remove.
    let (st, r) = t.call("POST", "/wraps/new", Some(&nodevice), None).await;
    assert_eq!((st, &r), (403, &device_required));
    let ((st, r), _, _) = t.add_passkey(&a, &session, CRED).await;
    assert_eq!(st, 201, "{r}");
    let (_, ticket) = t.new_half(&session).await;
    let add = |ticket: String| Add {
        kind: "passkey",
        r#ref: "Y3JlZDI",
        name: "laptop",
        wrap: b64(b"a wrap"),
        ticket,
    };
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &nodevice,
            &a.keys.signing,
            &a.user,
            now_ms(),
            &add(ticket.clone()),
        )
        .await;
    assert_eq!((st, &r), (403, &device_required));
    let (st, r) = t
        .call(
            "DELETE",
            &format!("/passkeys/{CRED}"),
            Some(&nodevice),
            None,
        )
        .await;
    assert_eq!((st, &r), (403, &device_required));

    // From a device's session, a proof signed by another key, for another user, or stale.
    let refused = |st: u16, r: &Value| {
        assert_eq!(st, 403, "{r}");
        assert!(!r.to_string().contains(&ticket), "no ticket in the error");
    };
    let other = SigningKey::generate();
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &other,
            &a.user,
            now_ms(),
            &add(ticket.clone()),
        )
        .await;
    refused(st, &r);
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &b.user,
            now_ms(),
            &add(ticket.clone()),
        )
        .await;
    refused(st, &r);
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &a.user,
            now_ms() - 10 * 60_000,
            &add(ticket.clone()),
        )
        .await;
    refused(st, &r);
    // A claim of another kind (a recovery replacement) is not a wrap claim.
    let recovery = Claim::sign(
        &a.keys.signing,
        KIND_RECOVERY,
        &RecoveryProof {
            user: a.user.clone(),
            wrap: b64(b"a wrap"),
            ticket: ticket.clone(),
            ts: now_ms(),
        },
    );
    let (st, r) = t
        .call(
            "POST",
            "/passkeys",
            Some(&session),
            Some(json!({ "proof": recovery })),
        )
        .await;
    refused(st, &r);

    // A ticket from `/recovery/new` is not a wrap ticket, and a wrap ticket does not replace
    // the recovery code.
    let (st, r) = t.call("POST", "/recovery/new", Some(&session), None).await;
    assert_eq!(st, 200, "{r}");
    let recovery_ticket = r["ticket"].as_str().unwrap().to_string();
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &a.user,
            now_ms(),
            &add(recovery_ticket.clone()),
        )
        .await;
    assert_eq!(st, 400, "{r}");
    assert!(!r.to_string().contains(&recovery_ticket));
    let replace = Claim::sign(
        &a.keys.signing,
        KIND_RECOVERY,
        &RecoveryProof {
            user: a.user.clone(),
            wrap: b64(b"a wrap"),
            ticket: ticket.clone(),
            ts: now_ms(),
        },
    );
    let (st, _) = t
        .call(
            "PUT",
            "/recovery",
            Some(&session),
            Some(json!({ "proof": replace })),
        )
        .await;
    assert_eq!(st, 400);
    // Another user's ticket is not this user's.
    let (_, cy_session) = t.account("cy@x.com").await;
    let (_, cy_ticket) = t.new_half(&cy_session).await;
    let (st, _) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &a.user,
            now_ms(),
            &add(cy_ticket),
        )
        .await;
    assert_eq!(st, 400);

    // Bad credential ids and names.
    for (cred, name) in [
        ("", "ok"),
        ("not base64url!", "ok"),
        ("a+b/c", "ok"),
        (&"A".repeat(1401)[..], "ok"),
        ("Y3JlZDI", "   "),
        ("Y3JlZDI", &"n".repeat(81)[..]),
    ] {
        let add = Add {
            kind: "passkey",
            r#ref: cred,
            name,
            wrap: b64(b"a wrap"),
            ticket: ticket.clone(),
        };
        let (st, r) = t
            .send_add(
                "POST",
                "/passkeys",
                &session,
                &a.keys.signing,
                &a.user,
                now_ms(),
                &add,
            )
            .await;
        assert_eq!(st, 400, "{cred:?} {name:?}: {r}");
    }
    // A Keeper claim is not a passkey claim.
    let keeper = Add {
        kind: "keeper",
        r#ref: "Y3JlZDI",
        name: "x",
        wrap: b64(b"a wrap"),
        ticket: ticket.clone(),
    };
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &a.user,
            now_ms(),
            &keeper,
        )
        .await;
    refused(st, &r);

    // Nothing was recorded but the first; the longest id allowed is.
    assert_eq!(t.me(&session).await["passkeys"], 1);
    let longest = "A".repeat(1400);
    let ok = Add {
        kind: "passkey",
        r#ref: &longest,
        name: &"n".repeat(80),
        wrap: b64(b"a wrap"),
        ticket: ticket.clone(),
    };
    let (st, r) = t
        .send_add(
            "POST",
            "/passkeys",
            &session,
            &a.keys.signing,
            &a.user,
            now_ms(),
            &ok,
        )
        .await;
    assert_eq!(st, 201, "{r}");
    let events = t.events(&session).await;
    assert!(events.iter().any(|k| k == "wrap_denied"));
}

#[tokio::test]
async fn a_passkey_is_recorded_once_and_at_most_ten_per_account() {
    let t = start().await;
    let (a, session) = t.account("ada@x.com").await;
    let ((st, _), _, _) = t.add_passkey(&a, &session, "c0").await;
    assert_eq!(st, 201);
    let ((st, r), _, _) = t.add_passkey(&a, &session, "c0").await;
    assert_eq!(st, 409, "{r}");
    assert_eq!(r["code"], "passkey_exists");
    for i in 1..10 {
        let ((st, r), _, _) = t.add_passkey(&a, &session, &format!("c{i}")).await;
        assert_eq!(st, 201, "{r}");
    }
    let ((st, r), _, _) = t.add_passkey(&a, &session, "c10").await;
    assert_eq!(st, 400, "{r}");
    assert_eq!(r["code"], "too_many_passkeys");
    assert_eq!(t.me(&session).await["passkeys"], 10);
    // The same credential id may be recorded for another account.
    let (b, b_session) = t.account("bob@x.com").await;
    let ((st, _), _, _) = t.add_passkey(&b, &b_session, "c0").await;
    assert_eq!(st, 201);
    // Removing one makes room.
    let (st, _) = t.call("DELETE", "/passkeys/c3", Some(&session), None).await;
    assert_eq!(st, 200);
    let ((st, _), _, _) = t.add_passkey(&a, &session, "c10").await;
    assert_eq!(st, 201);
}

#[tokio::test]
async fn opening_is_for_the_sessions_own_account_only() {
    let t = start_keeper().await;
    let (a, a_session) = t.account("ada@x.com").await;
    let (b, b_session) = t.account("bob@x.com").await;
    let ((st, _), _, _) = t.add_passkey(&a, &a_session, CRED).await;
    assert_eq!(st, 201);
    let ((st, _), _, _) = t.set_keeper(&a, &a_session).await;
    assert_eq!(st, 200);

    let (st, r) = t.call("GET", "/passkeys", Some(&b_session), None).await;
    assert_eq!((st, &r), (200, &json!({ "passkeys": [] })));
    let (st, r) = t
        .call(
            "POST",
            "/passkeys/open",
            Some(&b_session),
            Some(json!({ "id": CRED })),
        )
        .await;
    assert_eq!((st, r["code"].as_str()), (404, Some("no_such_passkey")));
    let (st, r) = t
        .call(
            "DELETE",
            &format!("/passkeys/{CRED}"),
            Some(&b_session),
            None,
        )
        .await;
    assert_eq!((st, r["code"].as_str()), (404, Some("no_such_passkey")));
    let (st, r) = t.call("GET", "/keeper", Some(&b_session), None).await;
    assert_eq!((st, &r), (200, &json!({ "set": false })));
    let (st, r) = t.call("POST", "/keeper/open", Some(&b_session), None).await;
    assert_eq!((st, r["code"].as_str()), (404, Some("keeper_not_set")));
    let (st, r) = t.call("DELETE", "/keeper", Some(&b_session), None).await;
    assert_eq!((st, r["code"].as_str()), (404, Some("keeper_not_set")));
    // Without a session, nothing.
    for (m, p) in [
        ("GET", "/passkeys"),
        ("POST", "/passkeys/open"),
        ("GET", "/keeper"),
        ("POST", "/keeper/open"),
        ("POST", "/wraps/new"),
    ] {
        let (st, _) = t.call(m, p, None, Some(json!({ "id": CRED }))).await;
        assert_eq!(st, 401, "{m} {p}");
    }
    // A's are untouched.
    assert_eq!(t.me(&a_session).await["passkeys"], 1);
    assert_eq!(t.me(&a_session).await["keeper"], true);
    assert_eq!(t.me(&b_session).await["keeper"], false);
    let _ = b;
}

#[tokio::test]
async fn opens_share_the_recovery_budget() {
    let t = start_keeper().await;
    let (a, session) = t.account("ada@x.com").await;
    let ((st, _), _, _) = t.add_passkey(&a, &session, CRED).await;
    assert_eq!(st, 201);
    let ((st, _), _, _) = t.set_keeper(&a, &session).await;
    assert_eq!(st, 200);
    let open_passkey = || {
        t.call(
            "POST",
            "/passkeys/open",
            Some(&session),
            Some(json!({ "id": CRED })),
        )
    };
    // Five a day by default, all three kinds together.
    assert_eq!(
        t.call("POST", "/recover", Some(&session), None).await.0,
        200
    );
    assert_eq!(open_passkey().await.0, 200);
    assert_eq!(
        t.call("POST", "/keeper/open", Some(&session), None).await.0,
        200
    );
    assert_eq!(open_passkey().await.0, 200);
    assert_eq!(
        t.call("POST", "/recover", Some(&session), None).await.0,
        200
    );
    let limited = json!({ "error": "too many recovery attempts today" });
    let (st, r) = t.call("POST", "/recover", Some(&session), None).await;
    assert_eq!((st, &r), (429, &limited));
    let (st, r) = open_passkey().await;
    assert_eq!((st, &r), (429, &limited));
    let (st, r) = t.call("POST", "/keeper/open", Some(&session), None).await;
    assert_eq!((st, &r), (429, &limited));
    let events = t.events(&session).await;
    assert_eq!(events.iter().filter(|k| *k == "recovery_denied").count(), 3);
    assert_eq!(
        events
            .iter()
            .filter(|k| *k == "keeper_recovery_started")
            .count(),
        1
    );
}

#[tokio::test]
async fn keeper_routes_are_off_by_default() {
    let t = start().await;
    let (a, session) = t.account("ada@x.com").await;
    let off = json!({ "error": "the Keeper is turned off on this platform", "code": "keeper_off" });
    for (m, p) in [
        ("GET", "/keeper"),
        ("PUT", "/keeper"),
        ("POST", "/keeper/open"),
        ("DELETE", "/keeper"),
    ] {
        // Off is answered first, with or without a session.
        for auth in [Some(session.as_str()), None] {
            let (st, r) = t.call(m, p, auth, Some(json!({}))).await;
            assert_eq!((st, &r), (403, &off), "{m} {p}");
        }
    }
    let ((st, r), _, _) = t.set_keeper(&a, &session).await;
    assert_eq!((st, &r), (403, &off));
    assert_eq!(t.me(&session).await["keeper"], false);
}

#[tokio::test]
async fn a_keeper_wrap_is_set_replaced_opened_and_removed() {
    let t = start_keeper().await;
    let (a, session) = t.account("ada@x.com").await;
    let fresh = t.login(&a).await;
    assert_eq!(t.me(&session).await["keeper"], false);
    let (st, r) = t.call("GET", "/keeper", Some(&fresh), None).await;
    assert_eq!((st, &r), (200, &json!({ "set": false })));
    let (st, r) = t.call("POST", "/keeper/open", Some(&fresh), None).await;
    assert_eq!(
        (st, &r),
        (
            404,
            &json!({ "error": "no Keeper wrap is set for this account", "code": "keeper_not_set" })
        )
    );

    // Setting needs a device's session.
    let (st, r) = t
        .call("PUT", "/keeper", Some(&fresh), Some(json!({})))
        .await;
    assert_eq!((st, r["code"].as_str()), (403, Some("device_required")));
    let ((st, r), _, _) = t.set_keeper(&a, &session).await;
    assert_eq!((st, &r), (200, &json!({ "ok": true })));
    let ((st, r), keeper, gate) = t.set_keeper(&a, &session).await;
    assert_eq!(
        (st, &r),
        (200, &json!({ "ok": true })),
        "replaces the one before"
    );
    assert_eq!(t.me(&session).await["keeper"], true);
    assert_eq!(
        t.me(&session).await["passkeys"],
        0,
        "a Keeper wrap is not a passkey"
    );
    let (st, r) = t.call("GET", "/keeper", Some(&fresh), None).await;
    assert_eq!((st, &r), (200, &json!({ "set": true })));

    // A Keeper claim with a ref, or a passkey claim, is refused.
    let (_, ticket) = t.new_half(&session).await;
    for (kind, r#ref) in [("keeper", "x"), ("passkey", "")] {
        let add = Add {
            kind,
            r#ref,
            name: "Keeper",
            wrap: b64(b"w"),
            ticket: ticket.clone(),
        };
        let (st, r) = t
            .send_add(
                "PUT",
                "/keeper",
                &session,
                &a.keys.signing,
                &a.user,
                now_ms(),
                &add,
            )
            .await;
        assert_eq!(st, 403, "{kind} {ref}: {r}");
    }
    let other = Add {
        kind: "keeper",
        r#ref: "",
        name: "Keeper",
        wrap: b64(b"w"),
        ticket: ticket.clone(),
    };
    let (st, _) = t
        .send_add(
            "PUT",
            "/keeper",
            &session,
            &SigningKey::generate(),
            &a.user,
            now_ms(),
            &other,
        )
        .await;
    assert_eq!(st, 403);

    // Opened from a new sign-in: the latest wrap.
    let (st, r) = t.call("POST", "/keeper/open", Some(&fresh), None).await;
    assert_eq!(st, 200, "{r}");
    assert_eq!(r.as_object().unwrap().len(), 2, "{r}");
    let half = Secret::from_b64(r["gate_secret"].as_str().unwrap()).unwrap();
    assert!(half == gate);
    let keys = Wrap::Keeper {
        keeper_secret: &keeper,
        gate_secret: &half,
        user: &a.user,
    }
    .open(r["wrap"].as_str().unwrap())
    .unwrap();
    assert_eq!(keys.box_public_b64(), a.keys.box_public_b64());

    // Removed from a device's session only.
    let (st, r) = t.call("DELETE", "/keeper", Some(&fresh), None).await;
    assert_eq!((st, r["code"].as_str()), (403, Some("device_required")));
    let (st, r) = t.call("DELETE", "/keeper", Some(&session), None).await;
    assert_eq!((st, &r), (200, &json!({ "ok": true })));
    assert_eq!(t.me(&session).await["keeper"], false);
    let (st, _) = t.call("POST", "/keeper/open", Some(&fresh), None).await;
    assert_eq!(st, 404);

    let events = t.events(&session).await;
    for (kind, n) in [
        ("keeper_set", 2),
        ("keeper_recovery_started", 1),
        ("keeper_removed", 1),
    ] {
        assert_eq!(events.iter().filter(|k| *k == kind).count(), n, "{kind}");
    }
}

#[tokio::test]
async fn deleting_an_account_removes_its_wraps() {
    let t = start_keeper().await;
    let (a, session) = t.account("ada@x.com").await;
    let (b, b_session) = t.account("bob@x.com").await;
    for (acc, s) in [(&a, &session), (&b, &b_session)] {
        let ((st, _), _, _) = t.add_passkey(acc, s, CRED).await;
        assert_eq!(st, 201);
        let ((st, _), _, _) = t.set_keeper(acc, s).await;
        assert_eq!(st, 200);
    }
    let (st, r) = t
        .call("DELETE", &format!("/admin/users/{}", a.user), None, None)
        .await;
    assert_eq!(st, 200, "{r}");
    // The rows are gone: read the gate's tables directly (the account can no longer sign in).
    let db = t.db.client().await;
    let count = |user: String| {
        let db = &db;
        async move {
            db.query_one("SELECT COUNT(*) FROM wraps WHERE user_id=$1", &[&user])
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    assert_eq!(count(a.user.clone()).await, 0);
    assert_eq!(count(b.user.clone()).await, 2, "another account's stay");
    assert_eq!(t.me(&b_session).await["passkeys"], 1);
}

/// A wrap row moved to another credential in SQL (SPEC §7 storage: rows that grant power carry
/// a MAC) is refused, not opened.
#[tokio::test]
async fn a_wrap_row_changed_in_sql_is_refused() {
    let t = start().await;
    let (a, session) = t.account("ada@x.com").await;
    let ((st, _), _, _) = t.add_passkey(&a, &session, CRED).await;
    assert_eq!(st, 201);
    t.db
        .client()
        .await
        .execute("UPDATE wraps SET ref='other'", &[])
        .await
        .unwrap();
    let (st, r) = t
        .call("POST", "/passkeys/open", Some(&session), Some(json!({ "id": "other" })))
        .await;
    assert_ne!(st, 200, "{r}");
    assert!(r.get("gate_secret").is_none(), "{r}");
}
