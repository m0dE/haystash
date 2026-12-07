//! The plain-Rust client behind the WebAssembly bindings, against an in-process Key Gate on a
//! random port: manifests the gate really signs, accounts the gate really holds.

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::encoding::b64;
use haystash_core::locked::{
    form, seal_for, waiting, CellCtx, ManifestBody, ManifestColumn, ManifestState, Origin,
    KIND_MANIFEST,
};
use haystash_db_wasm::{Client, DbError, Merged, Options, SignInOutcome};
use haystash_gate::test_util::TestDb;
use haystash_gate::{Gate, GateOptions, ImportUser};
use haystash_sdk::transport::native::Native;
use haystash_sdk::Platform;
use serde_json::{json, Value};
use std::sync::Arc;

const PW: &str = "a long enough password";
const P: &str = "p_TESTPROJECT0000";

struct TestGate {
    gate: Arc<Gate>,
    /// The gate's own signing key, re-derived from its master key: what a compromised gate
    /// could sign. Only used to make manifests the real gate never would.
    sign: SigningKey,
    base: String,
    server: tokio::task::JoinHandle<()>,
    _db: TestDb,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
        self.gate.close();
    }
}

async fn start() -> TestGate {
    start_with(GateOptions::default()).await
}

async fn start_with(opts: GateOptions) -> TestGate {
    let db = TestDb::create();
    let cfg = db.config();
    let master = cfg.master_key;
    let gate = Gate::open_with(cfg, opts).await.unwrap();
    gate.set_failure_floor_ms(0);
    let sign = SigningKey::from_seed(&crypto::hkdf32(&master, "gate-sign"));
    assert_eq!(b64(sign.public()), gate.public_key(), "gate key derivation");
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    TestGate {
        gate,
        sign,
        base,
        server,
        _db: db,
    }
}

impl TestGate {
    fn client_with(&self, state: ManifestState, gate_key: Option<&str>, pins: &[&str]) -> Client {
        Client::new(
            Platform::new(&self.base, Native::new(std::time::Duration::from_secs(10))),
            state,
            Options {
                gate_key: gate_key.map(String::from),
                pins: pins.iter().map(|p| p.to_string()).collect(),
                device_name: "test device".into(),
                keeper_url: None,
            },
        )
    }
    fn client(&self) -> Client {
        self.client_with(ManifestState::default(), None, &[])
    }
    /// `GET /v1/manifest` as the server answers it (§6.2).
    fn response(&self, claim: Option<&Claim>) -> String {
        json!({ "project": P, "gate_key": self.gate.public_key(), "claim": claim }).to_string()
    }
    async fn advance(&self, changes: &[(&str, &str, &str, &str)]) -> Claim {
        self.gate.manifest_advance(P, &cols(changes)).await.unwrap()
    }
    async fn current(&self) -> ManifestBody {
        let key = crypto::VerifyKey::from_bytes(self.sign.public()).unwrap();
        self.gate
            .manifest().await
            .unwrap()
            .open(KIND_MANIFEST, &key)
            .unwrap()
    }
}

fn cols(changes: &[(&str, &str, &str, &str)]) -> Vec<ManifestColumn> {
    changes
        .iter()
        .map(|(t, c, ty, st)| ManifestColumn {
            table: t.to_string(),
            column: c.to_string(),
            logical_type: ty.to_string(),
            state: st.to_string(),
            since: 0,
        })
        .collect()
}

fn signed_in(o: SignInOutcome) -> haystash_db_wasm::Enrolled {
    match o {
        SignInOutcome::SignedIn(e) => e,
        _ => panic!("expected to be signed in"),
    }
}

fn code<T>(r: Result<T, DbError>) -> &'static str {
    r.err().expect("expected an error").code
}

#[tokio::test]
async fn lock_rows_then_open_rows_with_a_gate_signed_manifest() {
    let t = start().await;
    let c = t.client();
    let up = c
        .sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap();
    let me = up.user.id.clone();
    let v1 = t.advance(&[
        ("notes", "body", "text", "locked"),
        ("notes", "score", "integer", "locking"),
    ]).await;
    assert_eq!(c.apply_manifest(&t.response(Some(&v1))).unwrap(), 1);
    assert_eq!(c.manifest_version(), 1);

    let plain = json!([{ "title": "Monday", "body": "only I can read this", "score": 7 }]);
    let locked = c.lock_rows("notes", &plain).unwrap();
    let row = &locked[0];
    assert_eq!(row["title"], "Monday", "unlocked columns are untouched");
    for col in ["body", "score"] {
        assert_eq!(form(row[col].as_str().unwrap()), Some(Origin::Device));
    }
    assert!(!locked.to_string().contains("only I can read this"));

    // As the server returns it: with its id and owner.
    let mut stored = row.clone();
    stored["id"] = json!("r1");
    stored["owner"] = json!(me);
    let opened = c.open_rows("notes", &json!([stored])).unwrap();
    assert_eq!(
        opened.rows,
        vec![
            json!({ "id": "r1", "owner": me, "title": "Monday", "body": "only I can read this", "score": 7 })
        ]
    );
    assert!(opened.settle.is_empty());

    // Sealed and Waiting cells open and come back re-encrypted for settling (§2.5).
    let boxp = t.gate.box_public(&me).await.unwrap();
    let ctx = CellCtx {
        project: P,
        table: "notes",
        column: "body",
        owner: &me,
    };
    let rows = json!([
        { "id": "r1", "owner": me, "body": null },
        { "id": "r2", "owner": me, "body": seal_for(&boxp, &ctx, &json!("sealed")).unwrap(), "score": waiting(&json!(3)).unwrap() },
    ]);
    let opened = c.open_rows("notes", &rows).unwrap();
    assert_eq!(opened.rows[1]["body"], "sealed");
    assert_eq!(opened.rows[1]["score"], 3);
    assert_eq!(
        opened.settle.len(),
        0,
        "no primary key known: nothing to settle"
    );
    c.use_schema(r#"{"tables":{"notes":{"pk":"id"}}}"#).unwrap();
    let opened = c.open_rows("notes", &rows).unwrap();
    assert_eq!(opened.settle.len(), 1);
    let (key, set) = &opened.settle[0];
    assert_eq!(*key, json!("r2"), "named by its key as the server sent it");
    for col in ["body", "score"] {
        assert_eq!(form(set[col]["cell"].as_str().unwrap()), Some(Origin::Device));
        assert_eq!(set[col]["was"].as_str().unwrap().len(), 64, "the digest of the cell opened");
    }
    let back = c
        .open_rows(
            "notes",
            &json!([{ "owner": me, "body": set["body"]["cell"], "score": set["score"]["cell"] }]),
        )
        .unwrap();
    assert_eq!(
        back.rows[0],
        json!({ "owner": me, "body": "sealed", "score": 3 })
    );

    // A value that is not a cell is an error, never data.
    let err = c
        .open_rows("notes", &json!([{ "owner": me, "body": "plaintext" }]))
        .err()
        .unwrap();
    assert_eq!(err.code, "bad_cell");
    assert!(!err.message.contains("plaintext"));
    // A value that does not fit the column's type is refused before any request.
    assert_eq!(
        code(c.lock_rows("notes", &json!([{ "score": "7" }]))),
        "invalid_value"
    );
}

#[tokio::test]
async fn owner_is_the_rows_own_owner() {
    let t = start().await;
    let c = t.client();
    let me = c
        .sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap()
        .user
        .id;
    c.apply_manifest(&t.response(Some(&t.advance(&[("notes", "body", "text", "locked")]).await)))
        .unwrap();

    // Writing a row for someone else would make a cell its owner can never open.
    for owner in [json!("someone-else"), json!(7)] {
        assert_eq!(
            code(c.lock_rows("notes", &json!([{ "owner": owner, "body": null }]))),
            "owner_mismatch"
        );
    }
    // Rows with no locked column are the server's business.
    let other = json!([{ "owner": "someone-else", "title": "x" }]);
    assert_eq!(c.lock_rows("notes", &other).unwrap(), other);
    assert_eq!(c.lock_rows("other", &other).unwrap(), other);
    let cell = c
        .lock_rows("notes", &json!([{ "owner": me, "body": "x" }]))
        .unwrap()[0]["body"]
        .clone();
    // Read with the row's own owner: a cell moved to another owner's row does not open.
    assert_eq!(
        code(c.open_rows("notes", &json!([{ "owner": "someone-else", "body": cell }]))),
        "bad_cell"
    );
    // A row selected without its owner column is one of the caller's own (§4.3).
    let opened = c.open_rows("notes", &json!([{ "body": cell }])).unwrap();
    assert_eq!(opened.rows[0]["body"], "x");
}

#[tokio::test]
async fn nothing_locked_yet_and_not_signed_in() {
    let t = start().await;
    let c = t.client();
    assert_eq!(c.apply_manifest(&t.response(None)).unwrap(), 0);
    let rows = json!([{ "body": "anything" }]);
    assert_eq!(c.lock_rows("notes", &rows).unwrap(), rows);
    assert_eq!(
        c.open_rows("notes", &rows).unwrap().rows,
        vec![rows[0].clone()]
    );

    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    c.apply_manifest(&t.response(Some(&v1))).unwrap();
    // No keys: a locked value cannot be written or read, but other tables and nulls can.
    assert_eq!(code(c.lock_rows("notes", &rows)), "not_signed_in");
    assert_eq!(
        code(c.open_rows("notes", &json!([{ "body": "hs1.k.1.AAAA" }]))),
        "not_signed_in"
    );
    assert!(c
        .lock_rows("notes", &json!([{ "title": "t", "body": null }]))
        .is_ok());
    assert!(c.lock_rows("other", &rows).is_ok());

    // A server that once had a manifest and now has none is rolling back.
    assert_eq!(
        code(c.apply_manifest(&t.response(None))),
        "manifest_rollback"
    );
    // A pinned column with no manifest at all is missing.
    let pinned = t.client_with(ManifestState::default(), None, &["notes.body"]);
    assert_eq!(
        code(pinned.apply_manifest(&t.response(None))),
        "manifest_pin_missing"
    );
}

#[tokio::test]
async fn locked_columns_cannot_be_filtered_or_ordered() {
    let t = start().await;
    let c = t.client();
    c.apply_manifest(&t.response(Some(&t.advance(&[
        ("notes", "body", "text", "locked"),
        ("notes", "mood", "text", "locking"),
    ]).await)))
    .unwrap();
    let cols = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(c
        .check_columns("notes", &cols(&["id", "created_at"]))
        .is_ok());
    assert!(c.check_columns("other", &cols(&["body"])).is_ok());
    for col in ["body", "mood"] {
        let e = c.check_columns("notes", &cols(&["id", col])).err().unwrap();
        assert_eq!(e.code, "locked_column");
        assert!(e.message.contains(&format!("notes.{col}")));
    }
}

#[tokio::test]
async fn freshness_header() {
    let t = start().await;
    let c = t.client();
    c.apply_manifest(&t.response(Some(&t.advance(&[("notes", "body", "text", "locked")]).await)))
        .unwrap();
    assert!(!c.is_stale("1"));
    assert!(!c.is_stale("0"));
    assert!(!c.is_stale("not a number"));
    assert!(c.is_stale("2"));
    assert!(c.is_stale(" 2 "));
}

/// L5: each device rule is a distinct error, and a refused client refuses everything after.
#[tokio::test]
async fn l5_refusals_are_distinct_and_final() {
    let t = start().await;
    let v1 = t.advance(&[
        ("notes", "body", "text", "locked"),
        ("notes", "title", "text", "locking"),
    ]).await;
    let v2 = t.advance(&[("notes", "title", "text", "locked")]).await;
    let body = t.current().await;
    let sign = |b: &ManifestBody| Claim::sign(&t.sign, KIND_MANIFEST, b);
    let next = |f: &dyn Fn(&mut ManifestBody)| {
        let mut b = body.clone();
        b.version += 1;
        f(&mut b);
        sign(&b)
    };
    let other = SigningKey::generate();
    let other_key = b64(other.public());
    let good = t.response(Some(&v2));

    let cases: Vec<(&str, String, &[&str])> = vec![
        (
            "manifest_bad_signature",
            t.response(Some(&Claim::sign(&other, KIND_MANIFEST, &body))),
            &[],
        ),
        (
            "manifest_gate_key_changed",
            json!({ "project": P, "gate_key": other_key, "claim": Claim::sign(&other, KIND_MANIFEST, &body) }).to_string(),
            &[],
        ),
        (
            "manifest_wrong_project",
            t.response(Some(&next(&|b| b.project = "p_SOMEONEELSE0000".into()))),
            &[],
        ),
        ("manifest_rollback", t.response(Some(&v1)), &[]),
        (
            "manifest_downgrade",
            t.response(Some(&next(&|b| b.columns.retain(|c| c.column != "title")))),
            &[],
        ),
        ("manifest_pin_missing", good.clone(), &["notes.body", "notes.secret"]),
        (
            "manifest_malformed",
            t.response(Some(&next(&|b| {
                let dup = b.columns[0].clone();
                b.columns.push(dup)
            }))),
            &[],
        ),
        (
            "manifest_state_backwards",
            t.response(Some(&next(&|b| {
                for c in b.columns.iter_mut().filter(|c| c.column == "title") {
                    c.state = "locking".into();
                }
            }))),
            &[],
        ),
        (
            "manifest_state_backwards",
            t.response(Some(&next(&|b| b.columns[0].state = "frozen".into()))),
            &[],
        ),
        ("manifest_malformed", "not json".into(), &[]),
        ("manifest_malformed", json!({ "gate_key": 1, "claim": {} }).to_string(), &[]),
    ];
    for (want, bad, pins) in cases {
        // A device that has already accepted v2, as a reload would find it in storage.
        let mut state = ManifestState::default();
        state.accept(&v2, &t.gate.public_key(), None, &[]).unwrap();
        let c = t.client_with(state.clone(), None, pins);
        let e = c.apply_manifest(&bad).err().unwrap();
        assert_eq!(e.code, want, "{}", e.message);
        assert_eq!(
            c.manifest_state(),
            state,
            "a refusal changes nothing stored"
        );
        // Every later call returns the same error, even with a good manifest.
        assert_eq!(c.check().err(), Some(e.clone()));
        assert_eq!(c.apply_manifest(&good).err(), Some(e.clone()));
        assert_eq!(c.lock_rows("x", &json!([])).err(), Some(e.clone()));
        assert_eq!(c.open_rows("x", &json!([])).err(), Some(e.clone()));
        assert_eq!(c.check_columns("x", &[]).err(), Some(e.clone()));
        assert_eq!(
            c.sign_in("ada@x.com", PW, None, c.generation()).await.err(),
            Some(e.clone())
        );
    }

    // A pinned gate key is used over the one the server offers.
    let c = t.client_with(ManifestState::default(), Some(&other_key), &[]);
    assert_eq!(code(c.apply_manifest(&good)), "manifest_gate_key_changed");
}

#[tokio::test]
async fn manifest_state_survives_a_reload() {
    let t = start().await;
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    let v2 = t.advance(&[("notes", "title", "text", "locked")]).await;
    let a = t.client();
    a.apply_manifest(&t.response(Some(&v2))).unwrap();
    let saved = serde_json::to_string(&a.manifest_state()).unwrap();

    let b = t.client_with(serde_json::from_str(&saved).unwrap(), None, &[]);
    assert_eq!(
        code(b.apply_manifest(&t.response(Some(&v1)))),
        "manifest_rollback"
    );
    let c = t.client_with(serde_json::from_str(&saved).unwrap(), None, &[]);
    assert_eq!(c.apply_manifest(&t.response(Some(&v2))).unwrap(), 2);
}

#[tokio::test]
async fn new_device_by_recovery_code_and_by_approval() {
    let t = start().await;
    let a = t.client();
    let up = a
        .sign_up("Ada@X.com", PW, "Ada", a.generation())
        .await
        .unwrap();
    assert_eq!(up.user.email, "ada@x.com");
    let code_a = up.recovery_code.clone().unwrap();
    assert_eq!(a.user().unwrap(), up.user);
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    a.apply_manifest(&t.response(Some(&v1))).unwrap();
    let row = a
        .lock_rows("notes", &json!([{ "body": "from A" }]))
        .unwrap();

    // The same device signs in again with its stored factors.
    let again = t.client();
    let e = signed_in(
        again
            .sign_in("ada@x.com", PW, Some(up.creds.clone()), again.generation())
            .await
            .unwrap(),
    );
    assert!(e.recovery_code.is_none());
    again.apply_manifest(&t.response(Some(&v1))).unwrap();
    assert_eq!(
        again.open_rows("notes", &row).unwrap().rows[0]["body"],
        "from A"
    );

    // A new device with the recovery code.
    let b = t.client();
    match b
        .sign_in("ada@x.com", PW, None, b.generation())
        .await
        .unwrap()
    {
        SignInOutcome::NewDevice { user, refused, .. } => {
            assert_eq!(user, up.user);
            assert!(!refused, "no factors were given");
        }
        _ => panic!("expected a new device"),
    }
    assert!(
        b.user().is_none(),
        "not signed in until the device is enrolled"
    );
    assert_eq!(
        code(
            b.recover("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", b.generation())
                .await
        ),
        "recovery_failed"
    );
    let enrolled = b.recover(&code_a, b.generation()).await.unwrap();
    assert_eq!(enrolled.user, up.user);
    b.apply_manifest(&t.response(Some(&v1))).unwrap();
    assert_eq!(
        b.open_rows("notes", &row).unwrap().rows[0]["body"],
        "from A"
    );

    // A new device approved by a signed-in one.
    let c = t.client();
    assert!(matches!(
        c.sign_in("ada@x.com", PW, None, c.generation())
            .await
            .unwrap(),
        SignInOutcome::NewDevice { .. }
    ));
    let (shown, attempt) = c.request_approval(c.generation()).await.unwrap();
    assert!(c
        .poll_approval(c.generation(), attempt)
        .await
        .unwrap()
        .is_none());
    let pending = a.pending_devices().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert!(
        pending[0].get("code").is_none(),
        "the code is typed, never listed"
    );
    let id = pending[0]["id"].as_str().unwrap().to_string();
    a.approve_device(&id, &shown).await.unwrap();
    let enrolled = c
        .poll_approval(c.generation(), attempt)
        .await
        .unwrap()
        .expect("approved");
    assert_eq!(enrolled.user, up.user);
    c.apply_manifest(&t.response(Some(&v1))).unwrap();
    assert_eq!(
        c.open_rows("notes", &row).unwrap().rows[0]["body"],
        "from A"
    );

    // A new recovery code needs the password; the old one stops working.
    assert_eq!(
        code(a.new_recovery_code("wrong password").await),
        "invalid_credentials"
    );
    let fresh = a.new_recovery_code(PW).await.unwrap();
    assert!(fresh != code_a, "a different code"); // assert_ne! would print both codes
    let d = t.client();
    d.sign_in("ada@x.com", PW, None, d.generation())
        .await
        .unwrap();
    assert_eq!(
        code(d.recover(&code_a, d.generation()).await),
        "recovery_failed"
    );
    assert!(d.recover(&fresh, d.generation()).await.is_ok());

    // Sign out forgets the keys.
    a.sign_out(true).await.unwrap();
    assert!(a.user().is_none() && a.session().is_none());
    assert_eq!(
        code(a.lock_rows("notes", &json!([{ "body": "x" }]))),
        "not_signed_in"
    );
}

#[tokio::test]
async fn imported_user_gets_a_recovery_code_on_first_sign_in() {
    let t = start().await;
    // bcrypt (cost 4) of "an imported password", as another system would have stored it.
    let hash = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
    let report = t.gate.import_users(vec![ImportUser {
        id: "u_old_1".into(),
        email: Some("old@x.com".into()),
        name: Some("Old".into()),
        password_hash: Some(hash.into()),
        ..Default::default()
    }]).await;
    assert_eq!(report.imported, 1);
    let c = t.client();
    let e = signed_in(
        c.sign_in("old@x.com", "an imported password", None, c.generation())
            .await
            .unwrap(),
    );
    assert_eq!(e.user.id, "u_old_1");
    assert!(e.recovery_code.is_some());
}

#[tokio::test]
async fn auth_errors_carry_codes_and_no_secrets() {
    let t = start().await;
    let c = t.client();
    c.sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap();
    let e = t
        .client()
        .sign_in("ada@x.com", "the wrong password", None, 0)
        .await
        .err()
        .unwrap();
    assert_eq!((e.code, e.status), ("invalid_credentials", 401));
    let shown = format!("{e} {e:?}");
    assert!(!shown.contains("the wrong password") && !shown.contains(PW));
    assert_eq!(code(t.client().recover("x", 0).await), "not_signing_in");
    assert_eq!(code(t.client().pending_devices().await), "not_signed_in");
    let dup = t
        .client()
        .sign_up("ada@x.com", PW, "Ada", 0)
        .await
        .err()
        .unwrap();
    assert_eq!((dup.code, dup.status), ("email_taken", 409));
}

#[test]
fn rows_must_be_an_array_of_objects() {
    let c = Client::new(
        Platform::new(
            "http://127.0.0.1:9",
            Native::new(std::time::Duration::from_secs(1)),
        ),
        ManifestState::default(),
        Options::default(),
    );
    for bad in [json!({}), json!([1]), json!("x"), Value::Null] {
        assert_eq!(code(c.lock_rows("t", &bad)), "invalid_rows");
        assert_eq!(code(c.open_rows("t", &bad)), "invalid_rows");
    }
}

#[test]
fn pins_must_name_a_table_and_a_column() {
    let pins = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(haystash_db_wasm::check_pins(&pins(&["notes.body", "a.b"])).is_ok());
    for bad in ["notes", ".body", "notes.", "a.b.c", ""] {
        assert_eq!(
            code(haystash_db_wasm::check_pins(&pins(&["notes.body", bad]))),
            "bad_pin",
            "{bad}"
        );
    }
}

#[tokio::test]
async fn names_differing_only_in_case_are_refused() {
    let t = start().await;
    let c = t.client();
    c.apply_manifest(&t.response(Some(&t.advance(&[("notes", "body", "text", "locked")]).await)))
        .unwrap();
    let e = c.check_columns("notes", &["Body".into()]).err().unwrap();
    assert_eq!(e.code, "locked_column");
    assert!(e.message.contains("notes.body"));
    // Signed out or not, a row key that is a case twin of a locked column is never sent.
    assert_eq!(
        code(c.lock_rows("notes", &json!([{ "Body": "plaintext" }]))),
        "invalid_rows"
    );
    c.sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap();
    assert_eq!(
        code(c.lock_rows("notes", &json!([{ "title": "t", "BODY": "plaintext" }]))),
        "invalid_rows"
    );
    assert!(c.check_columns("notes", &["title".into()]).is_ok());
}

/// SPEC §3.1: the gate-key rule applies to `claim: null` as to any other response.
#[tokio::test]
async fn empty_manifest_with_another_gate_key_is_refused() {
    let t = start().await;
    let other =
        json!({ "project": P, "gate_key": b64(SigningKey::generate().public()), "claim": null })
            .to_string();
    // A device that only ever saw `claim: null`, with the real key.
    let c = t.client();
    assert_eq!(c.apply_manifest(&t.response(None)).unwrap(), 0);
    let stored = c.manifest_state();
    assert_eq!(
        stored.gate_key.as_deref(),
        Some(t.gate.public_key().as_str())
    );
    assert_eq!(
        stored.project, None,
        "the project is not stored from an unsigned response"
    );
    let again = t.client_with(stored, None, &[]);
    assert_eq!(
        code(again.apply_manifest(&other)),
        "manifest_gate_key_changed"
    );
    // A device that accepted a signed manifest: the key rule is checked first.
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    let mut state = ManifestState::default();
    state.accept(&v1, &t.gate.public_key(), None, &[]).unwrap();
    let seen = t.client_with(state, None, &[]);
    assert_eq!(
        code(seen.apply_manifest(&other)),
        "manifest_gate_key_changed"
    );
    // A pinned gate key that differs from the offered one.
    let pinned = t.client_with(ManifestState::default(), Some("pinned-key"), &[]);
    assert_eq!(
        code(pinned.apply_manifest(&t.response(None))),
        "manifest_gate_key_changed"
    );
}

#[tokio::test]
async fn resume_with_a_stored_session() {
    let t = start().await;
    let a = t.client();
    let up = a
        .sign_up("ada@x.com", PW, "Ada", a.generation())
        .await
        .unwrap();
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    a.apply_manifest(&t.response(Some(&v1))).unwrap();
    let row = a.lock_rows("notes", &json!([{ "body": "kept" }])).unwrap();
    let session = a.session().unwrap();

    // A reload: no password, only the stored session and device factors.
    let b = t.client();
    b.apply_manifest(&t.response(Some(&v1))).unwrap();
    let e = b
        .resume("ada@x.com", &session, up.creds.clone(), b.generation())
        .await
        .unwrap();
    assert_eq!(e.user, up.user);
    assert!(e.recovery_code.is_none());
    assert_eq!(b.open_rows("notes", &row).unwrap().rows[0]["body"], "kept");

    // Signed out: the stored session is refused.
    a.sign_out(true).await.unwrap();
    let c = t.client();
    let e = c
        .resume("ada@x.com", &session, up.creds.clone(), c.generation())
        .await
        .err()
        .unwrap();
    assert_eq!(e.code, "session_refused");
    assert!(c.user().is_none());
    // Unreachable: a network error, not a refusal.
    let gone = Client::new(
        Platform::new(
            "http://127.0.0.1:9",
            Native::new(std::time::Duration::from_secs(1)),
        ),
        ManifestState::default(),
        Options::default(),
    );
    assert_eq!(
        code(
            gone.resume("ada@x.com", &session, up.creds, gone.generation())
                .await
        ),
        "network"
    );
}

/// A sign-out cancels every auth call made before it (§8, "Order of auth calls"): they install
/// nothing, and end a gate session only if they created it.
#[tokio::test]
async fn calls_made_before_a_sign_out_are_cancelled() {
    let t = start().await;
    let a = t.client();
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let session = a.session().unwrap();
    let other = t.client().sign_up("bob@x.com", PW, "Bob", 0).await.unwrap();

    // Sign-out while a resume is on its way: nothing installed, the given session left alone.
    let b = t.client();
    let mut resuming = Box::pin(b.resume("ada@x.com", &session, up.creds.clone(), 0));
    assert!(futures::poll!(resuming.as_mut()).is_pending());
    b.sign_out(true).await.unwrap();
    assert!(resuming.await.unwrap().cancelled);
    assert!(b.user().is_none() && b.session().is_none());
    assert!(
        a.pending_devices().await.is_ok(),
        "the shared session still works"
    );

    // A call made before a sign-out, started after it, does not start.
    let g = b.generation();
    b.sign_out(true).await.unwrap();
    assert_eq!(
        code(b.sign_in("ada@x.com", PW, Some(up.creds.clone()), g).await),
        "cancelled"
    );
    assert!(b.user().is_none());

    // A sign-up overtaken by a sign-out still hands back what must not be lost, and ends the
    // session it created.
    let d = t.client();
    let mut signing_up = Box::pin(d.sign_up("cy@x.com", PW, "Cy", 0));
    assert!(futures::poll!(signing_up.as_mut()).is_pending());
    d.sign_out(true).await.unwrap();
    let e = signing_up.await.unwrap();
    assert!(e.cancelled && e.recovery_code.is_some());
    assert!(d.user().is_none());

    // Nothing is installed over a signed-in user.
    let c = t.client();
    signed_in(
        c.sign_in("bob@x.com", PW, Some(other.creds.clone()), 0)
            .await
            .unwrap(),
    );
    let e = c
        .resume("ada@x.com", &session, up.creds.clone(), 0)
        .await
        .unwrap();
    assert!(e.cancelled);
    assert_eq!(c.user().unwrap(), other.user);
    assert!(a.pending_devices().await.is_ok());
}

/// An approval polls only the new-device sign-in it was requested for.
#[tokio::test]
async fn approval_belongs_to_its_new_device_sign_in() {
    let t = start().await;
    let a = t.client();
    a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let c = t.client();
    c.sign_in("ada@x.com", PW, None, 0).await.unwrap();
    let (_, first) = c.request_approval(0).await.unwrap();
    c.sign_in("ada@x.com", PW, None, 0).await.unwrap();
    let (_, second) = c.request_approval(0).await.unwrap();
    assert_ne!(first, second);
    assert_eq!(code(c.poll_approval(0, first).await), "cancelled");
    assert!(c.poll_approval(0, second).await.unwrap().is_none());
    // Someone else signs in here: the new-device sign-in is dropped, and so is its approval.
    let bo = t.client().sign_up("bo@x.com", PW, "Bo", 0).await.unwrap();
    signed_in(c.sign_in("bo@x.com", PW, Some(bo.creds), 0).await.unwrap());
    assert_eq!(code(c.poll_approval(0, second).await), "cancelled");
    assert_eq!(c.user().unwrap(), bo.user);
}

/// Only a 401 or 403 is a refusal; a 404 (here: no gate at that path) can be retried.
#[tokio::test]
async fn resume_refuses_only_on_401_or_403() {
    let t = start().await;
    let a = t.client();
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let session = a.session().unwrap();
    let lost = Client::new(
        Platform::new(
            &format!("{}/elsewhere", t.base),
            Native::new(std::time::Duration::from_secs(5)),
        ),
        ManifestState::default(),
        Options::default(),
    );
    assert_eq!(
        code(lost.resume("ada@x.com", &session, up.creds, 0).await),
        "resume_failed"
    );
}

/// Delivers every `/signup/complete` and loses its answer; everything else goes through.
struct LosesCompletion(haystash_sdk::Http);

impl haystash_sdk::Transport for LosesCompletion {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> haystash_sdk::transport::Fut<Result<haystash_sdk::Response, String>> {
        let sent = self.0.request(method, url, headers, body);
        if !url.ends_with("/signup/complete") {
            return sent;
        }
        Box::pin(async move {
            sent.await?;
            Err("connection reset".into())
        })
    }
    fn sleep(&self, ms: u64) -> haystash_sdk::transport::Fut<()> {
        self.0.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.0.now()
    }
}

#[tokio::test]
async fn an_unconfirmed_sign_up_signs_nobody_in() {
    let t = start().await;
    let flaky = Client::new(
        Platform::new(
            &t.base,
            Arc::new(LosesCompletion(Native::new(
                std::time::Duration::from_secs(5),
            ))),
        ),
        ManifestState::default(),
        Options::default(),
    );
    let e = flaky.sign_up(" Ada@X.com", PW, "Ada", 0).await.unwrap();
    assert_eq!(e.unconfirmed.as_ref().map(|u| u.code), Some("unconfirmed"));
    assert!(!e.cancelled);
    assert_eq!(e.user.email, "ada@x.com");
    let code = e.recovery_code.clone().expect("the code is returned");
    assert!(!e.unconfirmed.unwrap().message.contains(&code));
    assert!(flaky.user().is_none() && flaky.session().is_none());

    // The kept factors sign in on a working connection, as an enrolled device.
    let c = t.client();
    let back = signed_in(
        c.sign_in("ada@x.com", PW, Some(e.creds), c.generation())
            .await
            .unwrap(),
    );
    assert_eq!(back.user, e.user);
    assert!(back.unconfirmed.is_none());

    // A claim: the same outcome from sign_in.
    t.gate.import_users(vec![ImportUser {
        id: "legacy-1".into(),
        email: Some("old@x.com".into()),
        name: None,
        password_hash: Some("$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW".into()),
        ..Default::default()
    }]).await;
    match flaky
        .sign_in("old@x.com", "an imported password", None, 0)
        .await
        .unwrap()
    {
        SignInOutcome::Unconfirmed(e) => {
            assert_eq!(e.user.id, "legacy-1");
            assert!(e.recovery_code.is_some());
        }
        _ => panic!("expected an unconfirmed claim"),
    }
    assert!(flaky.user().is_none());
}

#[test]
fn stored_state_must_be_one_a_device_could_write() {
    let parse = |s: &str| serde_json::from_str::<ManifestState>(s).unwrap();
    for ok in [
        r#"{"gate_key":null,"project":null,"version":0,"seen":[]}"#,
        r#"{"gate_key":"k","project":null,"version":0,"seen":[]}"#,
        r#"{"gate_key":"k","project":"p","version":2,"seen":[["notes","body"]]}"#,
    ] {
        assert!(haystash_db_wasm::check_state(&parse(ok)).is_ok(), "{ok}");
    }
    for bad in [
        r#"{"gate_key":null,"project":"p","version":2,"seen":[]}"#,
        r#"{"gate_key":"k","project":null,"version":2,"seen":[]}"#,
        r#"{"gate_key":"k","project":null,"version":0,"seen":[["notes","body"]]}"#,
        r#"{"gate_key":"k","project":"p","version":0,"seen":[]}"#,
    ] {
        assert_eq!(
            code(haystash_db_wasm::check_state(&parse(bad))),
            "storage_unreadable",
            "{bad}"
        );
    }
}

/// Never delivers `/signup/complete`; everything else goes through.
struct DropsCompletion(haystash_sdk::Http);

impl haystash_sdk::Transport for DropsCompletion {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> haystash_sdk::transport::Fut<Result<haystash_sdk::Response, String>> {
        if url.ends_with("/signup/complete") {
            return Box::pin(async { Err("connection reset".into()) });
        }
        self.0.request(method, url, headers, body)
    }
    fn sleep(&self, ms: u64) -> haystash_sdk::transport::Fut<()> {
        self.0.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.0.now()
    }
}

/// A session ended on the server (here: its device revoked) answers `unauthorized`; the client
/// signs out only if that session is still its own (SPEC §8, "When the session ends").
#[tokio::test]
async fn a_session_ended_on_the_server_is_unauthorized() {
    let t = start().await;
    let a = t.client();
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let session = a.session().unwrap();
    let p = Platform::new(&t.base, Native::new(std::time::Duration::from_secs(5)));
    p.gate(
        "DELETE",
        &format!("/devices/{}", up.creds.device_id),
        Some(&session),
        None,
    )
    .await
    .unwrap();
    for e in [
        a.pending_devices().await.err().unwrap(),
        a.approve_device("p_x", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
            .await
            .err()
            .unwrap(),
        a.new_recovery_code(PW).await.err().unwrap(),
    ] {
        assert_eq!((e.code, e.status), ("unauthorized", 401));
    }
    assert!(
        a.user().is_some(),
        "nothing changes until the app reports it"
    );
    assert!(
        !a.session_ended("another session"),
        "not this device's session"
    );
    assert!(a.user().is_some());
    assert!(a.session_ended(&session));
    assert!(a.user().is_none() && a.session().is_none());
    assert!(!a.session_ended(&session), "once");
}

/// A revoked device's sign-in is offered the new-device path; an unfinished sign-up cannot be
/// signed in to (SPEC §7 items 10 and 14, §8 "A revoked device").
#[tokio::test]
async fn a_revoked_device_signs_in_again_as_a_new_device() {
    let t = start().await;
    let a = t.client();
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let p = Platform::new(&t.base, Native::new(std::time::Duration::from_secs(5)));
    p.gate(
        "DELETE",
        &format!("/devices/{}", up.creds.device_id),
        Some(&a.session().unwrap()),
        None,
    )
    .await
    .unwrap();

    let b = t.client();
    match b
        .sign_in("ada@x.com", PW, Some(up.creds.clone()), 0)
        .await
        .unwrap()
    {
        SignInOutcome::NewDevice { user, refused, .. } => {
            assert_eq!(user, up.user);
            assert!(
                refused,
                "the stored factors are reported refused, to keep (§8)"
            );
        }
        _ => panic!("expected a new device"),
    }
    assert!(b.user().is_none());
    let code = up.recovery_code.clone().unwrap();
    let e = b.recover(&code, 0).await.unwrap();
    assert_eq!(e.user, up.user);
    assert_ne!(e.creds.device_id, up.creds.device_id, "enrolled afresh");

    // A sign-up whose last step never reached the gate cannot be finished by a sign-in: `/login`
    // answers as for a wrong password (SPEC §7 item 14).
    let flaky = Client::new(
        Platform::new(
            &t.base,
            Arc::new(DropsCompletion(Native::new(
                std::time::Duration::from_secs(5),
            ))),
        ),
        ManifestState::default(),
        Options::default(),
    );
    let e = flaky.sign_up("bo@x.com", PW, "Bo", 0).await.unwrap();
    assert!(e.unconfirmed.is_some());
    let refused = t
        .client()
        .sign_in("bo@x.com", PW, Some(e.creds), 0)
        .await
        .err()
        .unwrap();
    assert_eq!((refused.code, refused.status), ("invalid_credentials", 401));
}

/// C1 (SPEC §2.5, §3.2): the row to settle is named by its primary key as the server sent it,
/// paired in Rust before anything is opened. A server that names a manifest column (in any
/// state, or one differing only in letter case) as the primary key gets the rows refused and
/// nothing to settle, so it can never receive an opened value back as a "key".
#[tokio::test]
async fn settle_key_is_the_primary_key_as_received() {
    let t = start().await;
    let c = t.client();
    let me = c
        .sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap()
        .user
        .id;
    t.advance(&[
        ("notes", "body", "text", "locked"),
        ("notes", "title", "text", "locking"),
        ("notes", "old", "text", "locked"),
    ]).await;
    let v2 = t.advance(&[("notes", "old", "text", "dropped")]).await;
    c.apply_manifest(&t.response(Some(&v2))).unwrap();
    let cell = c
        .lock_rows("notes", &json!([{ "owner": me, "body": "TOP-SECRET" }]))
        .unwrap()[0]["body"]
        .clone();
    let rows = json!([
        { "id": "r1", "owner": me, "body": cell, "title": waiting(&json!("bait")).unwrap() },
        { "id": null, "owner": me, "body": cell, "title": waiting(&json!("bait")).unwrap() },
    ]);

    // No schema yet: no key, so nothing to settle, but the rows open.
    assert!(c.schema_wanted("notes"));
    assert!(
        !c.schema_wanted("other"),
        "no manifest column: no schema needed"
    );
    let o = c.open_rows("notes", &rows).unwrap();
    assert_eq!(o.rows[0]["body"], "TOP-SECRET");
    assert!(o.settle.is_empty());

    // The honest schema: the key is `id`, and its value is the one the server sent.
    c.use_schema(r#"{"tables":{"notes":{"pk":"id"},"other":{"pk":"x"}}}"#)
        .unwrap();
    assert!(!c.schema_wanted("notes"));
    let o = c.open_rows("notes", &rows).unwrap();
    assert_eq!(o.settle.len(), 1, "a row with no key value is not settled");
    assert_eq!(o.settle[0].0, json!("r1"));
    assert_eq!(
        form(o.settle[0].1["title"]["cell"].as_str().unwrap()),
        Some(Origin::Device)
    );
    assert!(!json!(o.settle).to_string().contains("TOP-SECRET"));

    // A key named after a manifest column, in any state: refused, nothing settled.
    for pk in ["body", "title", "old", "BODY"] {
        c.use_schema(&json!({ "tables": { "notes": { "pk": pk } } }).to_string())
            .unwrap();
        let e = c.open_rows("notes", &rows).err().expect("refused");
        assert_eq!(e.code, "locked_primary_key", "{pk}");
        assert!(!e.message.contains("TOP-SECRET"));
        assert_eq!(code(c.open_rows("notes", &json!([]))), "locked_primary_key");
        assert_eq!(
            c.read_select("notes", "title,body"),
            "title,body",
            "never asks for it"
        );
    }
    // Other tables are not affected.
    assert!(c.open_rows("other", &json!([{ "x": 1 }])).is_ok());
    // A schema that is not JSON is ignored (nothing settles).
    assert!(c.use_schema("not json").is_err());
}

/// Item 6: a read of a manifest column that leaves out the primary key asks for it too, so
/// Sealed and Waiting cells still settle, and the key is not returned to the app.
#[tokio::test]
async fn a_read_without_the_key_still_settles() {
    let t = start().await;
    let c = t.client();
    let me = c
        .sign_up("ada@x.com", PW, "Ada", c.generation())
        .await
        .unwrap()
        .user
        .id;
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    c.apply_manifest(&t.response(Some(&v1))).unwrap();
    // Unknown key: nothing added.
    assert_eq!(c.read_select("notes", "title,body"), "title,body");
    c.use_schema(r#"{"tables":{"notes":{"pk":"id"}}}"#).unwrap();
    assert_eq!(c.read_select("notes", "title,body"), "title,body,id");
    assert_eq!(c.read_select("notes", "body"), "body,id");
    for same in ["*", "title", "id,body", "body,id", "", "title,owner"] {
        assert_eq!(c.read_select("notes", same), same);
    }
    assert_eq!(c.read_select("other", "title,body"), "title,body");

    let boxp = t.gate.box_public(&me).await.unwrap();
    let ctx = CellCtx {
        project: P,
        table: "notes",
        column: "body",
        owner: &me,
    };
    let sealed = seal_for(&boxp, &ctx, &json!("sealed")).unwrap();
    let received = json!([{ "title": "t", "body": sealed, "owner": me, "id": 7 }]);
    let o = c
        .open_rows_selected("notes", &received, Some("title,body,owner"))
        .unwrap();
    assert_eq!(
        o.rows,
        vec![json!({ "title": "t", "body": "sealed", "owner": me })]
    );
    assert_eq!(o.hidden.as_deref(), Some("id"));
    assert_eq!(o.settle.len(), 1);
    assert_eq!(o.settle[0].0, json!(7));
    // Asked for by the app: kept.
    let o = c
        .open_rows_selected("notes", &received, Some("id,body"))
        .unwrap();
    assert_eq!(o.rows[0]["id"], 7);
    assert_eq!(o.hidden, None);
}

/// C1 and L1: filters and orders on a manifest column are refused whatever its state.
#[tokio::test]
async fn filters_on_any_manifest_column_are_refused() {
    let t = start().await;
    let c = t.client();
    t.advance(&[("notes", "old", "text", "locked")]).await;
    let v2 = t.advance(&[("notes", "old", "text", "dropped")]).await;
    c.apply_manifest(&t.response(Some(&v2))).unwrap();
    assert_eq!(
        code(c.check_columns("notes", &["old".into()])),
        "locked_column"
    );
}

/// Answers `GET /gate/v1/pending/{id}` with a root sealed to the box key the device sent, as a
/// server that knows that key can; everything else goes through.
struct PlantsRoot {
    inner: haystash_sdk::Http,
    box_pub: std::sync::Mutex<Option<Vec<u8>>>,
}

impl haystash_sdk::Transport for PlantsRoot {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> haystash_sdk::transport::Fut<Result<haystash_sdk::Response, String>> {
        if method == "POST" && url.ends_with("/gate/v1/pending") {
            let v: Value = serde_json::from_slice(body.as_deref().unwrap()).unwrap();
            let boxp = haystash_core::encoding::unb64(v["box_pub"].as_str().unwrap()).unwrap();
            *self.box_pub.lock().unwrap() = Some(boxp);
        } else if let (Some(boxp), Some((_, id))) = (
            self.box_pub.lock().unwrap().clone(),
            url.split_once("/gate/v1/pending/"),
        ) {
            let planted = haystash_core::custody::UserKeys::generate();
            let sealed = planted
                .seal_root_to(&boxp, &format!("approval|{id}"))
                .unwrap();
            let body = json!({ "status": "approved", "sealed": b64(&sealed) });
            return Box::pin(async move {
                Ok(haystash_sdk::Response {
                    status: 200,
                    body: body.to_string().into_bytes(),
                })
            });
        }
        self.inner.request(method, url, headers, body)
    }
    fn sleep(&self, ms: u64) -> haystash_sdk::transport::Fut<()> {
        self.inner.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

/// H1 (SPEC §8): a root that does not open with the device's code gives the request up, with
/// its own code, every time after.
#[tokio::test]
async fn a_planted_root_abandons_the_approval() {
    let t = start().await;
    let a = t.client();
    a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let b = Client::new(
        Platform::new(
            &t.base,
            Arc::new(PlantsRoot {
                inner: Native::new(std::time::Duration::from_secs(5)),
                box_pub: std::sync::Mutex::new(None),
            }),
        ),
        ManifestState::default(),
        Options {
            device_name: "tablet".into(),
            ..Options::default()
        },
    );
    b.sign_in("ada@x.com", PW, None, 0).await.unwrap();
    let (shown, id) = b.request_approval(0).await.unwrap();
    assert_eq!(shown.len(), 29, "six groups of four");
    for _ in 0..2 {
        assert_eq!(code(b.poll_approval(0, id).await), "approval_abandoned");
    }
    assert!(b.user().is_none());
}

/// H2 (SPEC §3.1): tabs share one stored manifest state and merge it, never overwrite it. A tab
/// whose merged state is ahead of its manifest sends nothing until it holds one that new; one
/// shown an older manifest than another tab saw calls it a rollback.
/// Rule 7 (§3.1), and review fix-d I1: the server signs two different lists at one version.
/// Tab B holds the short one; tab A, on the same storage, is shown the other: it refuses it and
/// stores only the columns it names, so tab B is behind and sends nothing. No lasting mark: a
/// fresh tab accepts the next covering version. And a tab whose manifest lacks a column the
/// state has seen, at an equal version, is behind.
#[tokio::test]
async fn rule_7_two_lists_at_one_version_leave_no_lasting_mark() {
    let t = start().await;
    t.advance(&[("notes", "a", "text", "locked")]).await;
    let mut short = t.current().await;
    short.version += 1;
    short.columns[0].state = "locking".into();
    let short = Claim::sign(&t.sign, KIND_MANIFEST, &short);
    let b = t.client(); // tab B: shown the short v2 first
    b.apply_manifest(&t.response(Some(&short))).unwrap();
    let stored = serde_json::to_string(&b.manifest_state()).unwrap();
    let v2 = t.advance(&[("notes", "body", "text", "locked")]).await;

    let a = t.client(); // tab A: merges what B stored, then is shown the real v2
    a.merge_stored(Some(&stored)).unwrap();
    assert_eq!(
        code(a.apply_manifest(&t.response(Some(&v2)))),
        "manifest_equivocation"
    );
    let m = a.merge_stored(Some(&stored)).unwrap();
    assert!(
        m.write,
        "the columns it learnt are stored, for the other tabs"
    );
    let stored = serde_json::to_string(&a.manifest_state()).unwrap();

    // Tab B is behind now: it sends nothing until it holds a list that covers `body`, and the
    // short list it is shown again is refused.
    assert!(b.merge_stored(Some(&stored)).unwrap().ahead);
    assert_eq!(
        code(b.lock_rows("notes", &json!([{ "body": "plain" }]))),
        "manifest_refresh_failed"
    );
    assert_eq!(
        code(b.check_columns("notes", &[])),
        "manifest_refresh_failed"
    );
    assert!(b.apply_manifest(&t.response(Some(&short))).is_err());

    // No lasting mark: a fresh tab on this storage accepts the next, covering version.
    let v3 = t.advance(&[("notes", "mood", "text", "locking")]).await;
    let d = t.client();
    d.merge_stored(Some(&stored)).unwrap();
    assert_eq!(d.apply_manifest(&t.response(Some(&v3))).unwrap(), 3);
    assert!(!d.merge_stored(Some(&stored)).unwrap().ahead);

    // Coverage, without any equivocation: a state that has seen `body` at version 2, and a
    // tab holding a version-2 manifest without it, is behind.
    let c = t.client();
    c.apply_manifest(&t.response(Some(&short))).unwrap();
    let mut knows = c.manifest_state();
    knows
        .seen
        .insert(("notes".into(), "body".into()), Some("locked".into()));
    let m = c
        .merge_stored(Some(&serde_json::to_string(&knows).unwrap()))
        .unwrap();
    assert!(
        m.ahead,
        "behind: body is missing from the manifest it holds"
    );
    assert_eq!(
        code(c.lock_rows("notes", &json!([{ "body": "plain" }]))),
        "manifest_refresh_failed"
    );
    assert_eq!(
        code(c.check_columns("notes", &[])),
        "manifest_refresh_failed"
    );
}

#[tokio::test]
async fn tabs_merge_their_manifest_state() {
    let t = start().await;
    let v1 = t.advance(&[("notes", "title", "text", "locked")]).await;
    let b = t.client(); // tab B, opened at v1
    b.apply_manifest(&t.response(Some(&v1))).unwrap();
    let v2 = t.advance(&[("notes", "body", "text", "locked")]).await;
    let a = t.client(); // tab A, at v2
    a.apply_manifest(&t.response(Some(&v2))).unwrap();
    let stored = serde_json::to_string(&a.manifest_state()).unwrap();

    // Tab B reads what tab A stored: it knows nothing more, and it is behind.
    assert_eq!(
        b.merge_stored(Some(&stored)).unwrap(),
        Merged {
            write: false,
            ahead: true
        }
    );
    assert_eq!(b.manifest_state(), a.manifest_state());
    // Until it holds v2 it locks no row and checks no filter, so it sends nothing.
    assert_eq!(
        code(b.lock_rows("notes", &json!([{ "body": "plain" }]))),
        "manifest_refresh_failed"
    );
    assert_eq!(
        code(b.check_columns("notes", &[])),
        "manifest_refresh_failed"
    );
    // Shown v1 again, it calls it a rollback.
    let d = t.client();
    d.apply_manifest(&t.response(Some(&v1))).unwrap();
    d.merge_stored(Some(&stored)).unwrap();
    assert_eq!(
        code(d.apply_manifest(&t.response(Some(&v1)))),
        "manifest_rollback"
    );
    // Given v2, it is back in step: `body` is a manifest column now.
    b.apply_manifest(&t.response(Some(&v2))).unwrap();
    assert!(!b.merge_stored(Some(&stored)).unwrap().ahead);
    assert_eq!(
        code(b.check_columns("notes", &["body".into()])),
        "locked_column"
    );

    // A tab that knows more than what is stored is told to write it.
    let fresh = t.client();
    assert_eq!(
        fresh.merge_stored(None).unwrap(),
        Merged {
            write: false,
            ahead: false
        }
    );
    assert!(a.merge_stored(None).unwrap().write);
    assert!(a
        .merge_stored(Some(&serde_json::to_string(&b.manifest_state()).unwrap()))
        .is_ok_and(|m| !m.write && !m.ahead));
    // Unreadable stored state: its own error, and the client goes on.
    assert_eq!(
        code(fresh.merge_stored(Some("not json"))),
        "storage_unreadable"
    );
    assert!(fresh.check().is_ok());
    // A stored state under another gate key stops the client, as a refused manifest does.
    let mut other = a.manifest_state();
    other.gate_key = Some("someone else's key".into());
    let c = t.client();
    c.apply_manifest(&t.response(Some(&v2))).unwrap();
    assert_eq!(
        code(c.merge_stored(Some(&serde_json::to_string(&other).unwrap()))),
        "manifest_gate_key_changed"
    );
    assert_eq!(code(c.check()), "manifest_gate_key_changed");
}

#[tokio::test]
async fn sign_in_with_a_ticket() {
    let t = start().await;
    let ticket = |id: &str| {
        let (gate, id) = (t.gate.clone(), id.to_string());
        async move { gate.mint_ticket(&id, None, None).await.unwrap().ticket }
    };
    let a = t.client();
    let first = signed_in(
        a.sign_in_ticket("app_U1", &ticket("app_U1").await, vec![], &[], a.generation())
            .await
            .unwrap(),
    );
    let code_a = first
        .recovery_code
        .clone()
        .expect("the first device's code");
    assert_eq!(first.user.id, "app_U1");
    assert_eq!(first.user.email, "id:app_U1");
    assert_eq!(a.user().unwrap(), first.user);
    // JavaScript sees no email for an account that signs in with tickets.
    assert_eq!(json!(first.user), json!({ "id": "app_U1", "email": null }));
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    a.apply_manifest(&t.response(Some(&v1))).unwrap();
    let row = a
        .lock_rows("notes", &json!([{ "body": "from A" }]))
        .unwrap();

    // The same device, with its stored factors; then the stored session resumes.
    let again = t.client();
    let e = signed_in(
        again
            .sign_in_ticket(
                "app_U1",
                &ticket("app_U1").await,
                vec![first.creds.clone()],
                &[],
                again.generation(),
            )
            .await
            .unwrap(),
    );
    assert!(e.recovery_code.is_none());
    let resumed = t.client();
    let r = resumed
        .resume(
            "id:app_U1",
            &again.session().unwrap(),
            first.creds.clone(),
            resumed.generation(),
        )
        .await
        .unwrap();
    assert_eq!(r.user, first.user);

    // A new device recovers with the code, through the same ticket's session.
    let b = t.client();
    match b
        .sign_in_ticket("app_U1", &ticket("app_U1").await, vec![], &[], b.generation())
        .await
        .unwrap()
    {
        SignInOutcome::NewDevice { user, refused, .. } => {
            assert_eq!(user, first.user);
            assert!(!refused);
        }
        _ => panic!("expected a new device"),
    }
    let enrolled = b.recover(&code_a, b.generation()).await.unwrap();
    assert_eq!(enrolled.user, first.user);
    b.apply_manifest(&t.response(Some(&v1))).unwrap();
    assert_eq!(
        b.open_rows("notes", &row).unwrap().rows[0]["body"],
        "from A"
    );

    // A ticket for someone else: wrong_user, nobody signed in.
    let c = t.client();
    assert_eq!(
        code(
            c.sign_in_ticket("app_U1", &ticket("other").await, vec![], &[], c.generation())
                .await
        ),
        "wrong_user"
    );
    assert!(c.user().is_none());

    // A new recovery code with a ticket; the old one stops working.
    assert_eq!(
        code(a.new_recovery_code_with_ticket(&ticket("other").await).await),
        "wrong_user"
    );
    let fresh = a
        .new_recovery_code_with_ticket(&ticket("app_U1").await)
        .await
        .unwrap();
    let d = t.client();
    d.sign_in_ticket("app_U1", &ticket("app_U1").await, vec![], &[], d.generation())
        .await
        .unwrap();
    assert_eq!(
        code(d.recover(&code_a, d.generation()).await),
        "recovery_failed"
    );
    assert!(d.recover(&fresh, d.generation()).await.is_ok());
}

/// Never delivers a `/signup/complete`: the gate never finishes the account.
struct NeverCompletes(haystash_sdk::Http);

impl haystash_sdk::Transport for NeverCompletes {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> haystash_sdk::transport::Fut<Result<haystash_sdk::Response, String>> {
        if url.ends_with("/signup/complete") {
            return Box::pin(async { Err("connection reset".into()) });
        }
        self.0.request(method, url, headers, body)
    }
    fn sleep(&self, ms: u64) -> haystash_sdk::transport::Fut<()> {
        self.0.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.0.now()
    }
}

#[tokio::test]
async fn a_ticket_enrols_again_over_unconfirmed_factors_and_they_are_replaced() {
    let t = start().await;
    let ticket = |id: &str| {
        let (gate, id) = (t.gate.clone(), id.to_string());
        async move { gate.mint_ticket(&id, None, None).await.unwrap().ticket }
    };
    let lossy = Client::new(
        Platform::new(
            &t.base,
            Arc::new(NeverCompletes(Native::new(std::time::Duration::from_secs(
                5,
            )))),
        ),
        ManifestState::default(),
        Options::default(),
    );
    let first = match lossy
        .sign_in_ticket("u1", &ticket("u1").await, vec![], &[], 0)
        .await
        .unwrap()
    {
        SignInOutcome::Unconfirmed(e) => e,
        _ => panic!("expected an unconfirmed enrolment"),
    };
    assert!(first.creds.unconfirmed && first.replaces);
    assert!(lossy.user().is_none());

    let c = t.client();
    let again = signed_in(
        c.sign_in_ticket(
            "u1",
            &ticket("u1").await,
            vec![first.creds.clone()],
            &["u1".to_string()],
            c.generation(),
        )
        .await
        .unwrap(),
    );
    assert!(again.recovery_code.is_some(), "enrolled again");
    assert!(
        again.replaces,
        "the new factors are stored over the unconfirmed ones"
    );
    assert!(!again.creds.unconfirmed);
    assert_ne!(again.creds.device_id, first.creds.device_id);
}

// ---- passkeys and the Keeper (SPEC §7 items 18 and 19, §8) ------------------------------------

#[path = "../../sdk/tests/keeper_support/mod.rs"]
mod keeper_support;

/// `has_passkey` and `has_keeper` of a new-device outcome.
fn ways_in(o: SignInOutcome) -> (bool, bool) {
    match o {
        SignInOutcome::NewDevice {
            has_passkey,
            has_keeper,
            ..
        } => (has_passkey, has_keeper),
        _ => panic!("expected a new device"),
    }
}

#[tokio::test]
async fn a_new_device_recovers_with_a_passkey() {
    let t = start().await;
    let a = t.client();
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    a.apply_manifest(&t.response(Some(&v1))).unwrap();
    let row = a
        .lock_rows("notes", &json!([{ "body": "from A" }]))
        .unwrap();

    let b = t.client();
    assert_eq!(
        code(b.add_passkey("cred-1", "phone", &[1; 32]).await),
        "not_signed_in"
    );
    assert_eq!(
        ways_in(b.sign_in("ada@x.com", PW, None, 0).await.unwrap()),
        (false, false),
        "no passkey yet; the Keeper is off on this platform"
    );
    assert_eq!(code(b.new_device_passkeys(0)), "no_passkey");

    let params = a.passkey_params();
    assert_eq!(params.salt, crypto::sha256(b"haystash-passkey-prf:v1"));
    assert_ne!(params.challenge, a.passkey_params().challenge, "random");
    let prf = crypto::random::<32>();
    assert!(a.known_passkeys().is_empty(), "not filled yet");
    a.refresh_passkeys().await.unwrap();
    assert_eq!(
        a.add_passkey("cred-1", "phone", &prf).await.unwrap(),
        "cred-1"
    );
    assert_eq!(
        a.known_passkeys(),
        ["cred-1"],
        "what addPasskey excludes next"
    );
    assert_eq!(
        code(a.add_passkey("cred-1", "again", &prf).await),
        "passkey_exists"
    );
    let listed = a.list_passkeys().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], "cred-1");
    assert_eq!(listed[0]["name"], "phone");
    assert!(listed[0]["lastUsed"].is_null());

    let c = t.client();
    assert_eq!(
        ways_in(c.sign_in("ada@x.com", PW, None, 0).await.unwrap()),
        (true, false)
    );
    assert_eq!(c.new_device_passkeys(0).unwrap(), ["cred-1"]);
    assert_eq!(
        code(c.use_passkey("cred-1", &crypto::random::<32>(), 0).await),
        "passkey_failed"
    );
    assert!(c.user().is_none());
    let e = c.use_passkey("cred-1", &prf, 0).await.unwrap();
    assert_eq!(e.user, up.user);
    assert!(e.replaces, "a completed recovery replaces stored factors");
    assert_eq!(c.user().unwrap(), up.user);
    c.apply_manifest(&t.response(Some(&v1))).unwrap();
    assert_eq!(
        c.open_rows("notes", &row).unwrap().rows[0]["body"],
        "from A"
    );
    assert_eq!(
        code(c.use_passkey("cred-1", &prf, 0).await),
        "not_signing_in"
    );

    assert!(
        c.known_passkeys().is_empty(),
        "another session's list is not this one's"
    );
    assert_eq!(c.list_passkeys().await.unwrap().len(), 1);
    assert_eq!(c.known_passkeys(), ["cred-1"]);
    c.remove_passkey("cred-1").await.unwrap();
    assert!(c.known_passkeys().is_empty());
    assert!(c.list_passkeys().await.unwrap().is_empty());
    assert_eq!(code(c.remove_passkey("cred-1").await), "no_passkey");
}

#[tokio::test]
async fn a_new_device_recovers_with_the_keeper() {
    let t = start_with(GateOptions {
        keeper: true,
        ..GateOptions::default()
    })
    .await;
    let k = keeper_support::start_keeper().await;
    let client = |keeper: Option<&str>| {
        Client::new(
            Platform::new(&t.base, Native::new(std::time::Duration::from_secs(10))),
            ManifestState::default(),
            Options {
                device_name: "test device".into(),
                keeper_url: keeper.map(String::from),
                ..Options::default()
            },
        )
    };
    let a = client(Some(&k.url));
    let up = a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    // Without the option, every Keeper call is keeper_unconfigured.
    let plain = client(None);
    assert_eq!(code(plain.keeper_nonce()), "keeper_unconfigured");
    assert_eq!(
        code(a.set_keeper("a.b.c").await),
        "keeper_failed",
        "no nonce made yet"
    );

    let nonce = a.keeper_nonce().unwrap();
    a.set_keeper(&k.token("google-ada", &nonce)).await.unwrap();
    // The one-time key is dropped after a success.
    assert_eq!(
        code(a.set_keeper(&k.token("google-ada", &nonce)).await),
        "keeper_failed"
    );

    let b = client(Some(&k.url));
    // The app gets its id token before it signs in: the one-time key outlives the sign-in.
    let nonce = b.keeper_nonce().unwrap();
    assert_eq!(
        ways_in(b.sign_in("ada@x.com", PW, None, 0).await.unwrap()),
        (false, true)
    );
    let refused = b
        .use_keeper(&k.token("google-ada", "another nonce"), 0)
        .await;
    assert_eq!(code(refused), "keeper_refused");
    let e = b
        .use_keeper(&k.token("google-ada", &nonce), 0)
        .await
        .unwrap();
    assert_eq!(e.user, up.user);
    assert_eq!(b.user().unwrap(), up.user);
    assert_eq!(
        code(b.set_keeper(&k.token("google-ada", &nonce)).await),
        "keeper_failed",
        "dropped after the success; the refusal before had kept it"
    );

    b.remove_keeper().await.unwrap();
    assert_eq!(code(b.remove_keeper().await), "keeper_not_set");
    // A sign-out by the app forgets the one-time key.
    b.sign_out(true).await.unwrap();
    let g = b.generation();
    b.sign_in("ada@x.com", PW, None, g).await.unwrap();
    assert_eq!(code(b.use_keeper("a.b.c", g).await), "keeper_failed");
}

/// A transport that records each gate request as `"METHOD /path"` and, with `refuse`, answers
/// `GET /passkeys` and `GET /keeper` with a 500.
struct Watch {
    inner: haystash_sdk::Http,
    refuse: bool,
    seen: Arc<std::sync::Mutex<Vec<String>>>,
}

impl haystash_sdk::Transport for Watch {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> haystash_sdk::transport::Fut<Result<haystash_sdk::Response, String>> {
        let path = url.split("/gate/v1").nth(1).unwrap_or(url).to_string();
        self.seen.lock().unwrap().push(format!("{method} {path}"));
        if self.refuse && method == "GET" && (path == "/passkeys" || path == "/keeper") {
            return Box::pin(async {
                Ok(haystash_sdk::Response {
                    status: 500,
                    body: br#"{"error":"down"}"#.to_vec(),
                })
            });
        }
        self.inner.request(method, url, headers, body)
    }
    fn sleep(&self, ms: u64) -> haystash_sdk::transport::Fut<()> {
        self.inner.sleep(ms)
    }
    fn now(&self) -> u64 {
        self.inner.now()
    }
}

#[tokio::test]
async fn ways_in_are_false_when_the_gate_cannot_say_and_keeper_is_asked_only_when_configured() {
    let t = start_with(GateOptions {
        keeper: true,
        ..GateOptions::default()
    })
    .await;
    let a = t.client();
    a.sign_up("ada@x.com", PW, "Ada", 0).await.unwrap();
    a.add_passkey("cred-1", "phone", &[7; 32]).await.unwrap();
    let watched = |refuse: bool, keeper: Option<&str>| {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let c = Client::new(
            Platform::new(
                &t.base,
                Arc::new(Watch {
                    inner: Native::new(std::time::Duration::from_secs(10)),
                    refuse,
                    seen: seen.clone(),
                }),
            ),
            ManifestState::default(),
            Options {
                device_name: "tablet".into(),
                keeper_url: keeper.map(String::from),
                ..Options::default()
            },
        );
        (c, seen)
    };
    // Both answers fail: a new device all the same, with nothing to offer but the code.
    let (b, _) = watched(true, Some("http://127.0.0.1:9"));
    assert_eq!(
        ways_in(b.sign_in("ada@x.com", PW, None, 0).await.unwrap()),
        (false, false)
    );
    assert_eq!(code(b.new_device_passkeys(0)), "no_passkey");
    // Without the keeper option no /keeper request is made (the gate would answer 403 where the
    // Keeper is off, which browsers log as an error).
    let (c, seen) = watched(false, None);
    assert_eq!(
        ways_in(c.sign_in("ada@x.com", PW, None, 0).await.unwrap()),
        (true, false)
    );
    let seen = seen.lock().unwrap().clone();
    assert!(seen.contains(&"GET /passkeys".to_string()), "{seen:?}");
    assert!(!seen.iter().any(|r| r.contains("/keeper")), "{seen:?}");
}

/// Review 2, Minor 1: on one client (a shared browser), user A's passkey list never reaches user
/// B. A listing of A's still on its way when A signs out and B signs in is dropped, B's own
/// listing is kept, and A's ids never become what B's `addPasskey` excludes.
#[tokio::test]
async fn known_passkeys_belong_to_the_signed_in_user() {
    let t = start().await;
    let x = t.client();
    x.sign_up("ada@x.com", PW, "Ada", x.generation())
        .await
        .unwrap();
    x.add_passkey("cred-ada", "phone", &[1; 32]).await.unwrap();
    x.refresh_passkeys().await.unwrap();
    assert_eq!(x.known_passkeys(), ["cred-ada"]);

    let stale = x.list_passkeys(); // A's, not yet sent
    let ending = x.sign_out(true); // A's session is ended only when this is awaited
    assert!(x.known_passkeys().is_empty());
    x.sign_up("bob@x.com", PW, "Bob", x.generation())
        .await
        .unwrap();
    assert!(x.known_passkeys().is_empty(), "nothing of A's");
    let listing = x.refresh_passkeys(); // B's, made before A's arrives
    assert_eq!(stale.await.unwrap().len(), 1, "A's listing arrives first");
    listing.await.unwrap();
    ending.await.unwrap();
    x.add_passkey("cred-bob", "laptop", &[2; 32]).await.unwrap();
    assert_eq!(
        x.known_passkeys(),
        ["cred-bob"],
        "B's listing kept; A's never offered"
    );
}

/// Offline tables (§8): the local copy's records open only for their user, store and key; with
/// the keys closed (a strict offline restart) locked values read as locked and writes become
/// Offline cells to the box key stored at the last unlock; the next unlock opens and settles them.
#[tokio::test]
async fn offline_local_copy_and_offline_cells() {
    use haystash_core::locked::cell_digest;
    let t = start().await;
    let a = t.client();
    let up = a
        .sign_up("off@x.com", PW, "Off", a.generation())
        .await
        .unwrap();
    let uid = up.user.id.clone();
    let v1 = t.advance(&[("notes", "body", "text", "locked")]).await;
    a.apply_manifest(&t.response(Some(&v1))).unwrap();
    a.use_schema(r#"{"tables":{"notes":{"pk":"id"}}}"#).unwrap();
    let key = a.local_open(&uid, None).unwrap();
    assert!(a.local_keys_open());
    let boxrec = a.local_box_record().unwrap().unwrap();
    let rec = a
        .local_seal("row:notes", "r1", br#"{"title":"x"}"#)
        .unwrap();
    let k = a
        .lock_local(
            "notes",
            &json!([{ "id": "r1", "title": "t", "body": "secret" }]),
        )
        .unwrap();
    assert_eq!(form(k[0]["body"].as_str().unwrap()), Some(Origin::Device));

    // A strict offline restart: no sign-in, only the stored storage key and records.
    let b = t.client();
    b.apply_manifest(&t.response(Some(&v1))).unwrap();
    b.local_open(&uid, Some(&key)).unwrap();
    assert!(!b.local_keys_open());
    assert_eq!(
        b.local_unseal("row:notes", "r1", &rec).unwrap(),
        br#"{"title":"x"}"#
    );
    assert_eq!(
        b.local_unseal("row:notes", "r2", &rec).unwrap_err().code,
        "storage_unreadable"
    );
    // Ordinary columns are written as they are; a locked one needs the stored box key.
    let plain = b.lock_local("notes", &json!([{ "title": "t" }])).unwrap();
    assert_eq!(plain[0]["title"], "t");
    assert_eq!(
        b.lock_local("notes", &json!([{ "body": "x" }]))
            .unwrap_err()
            .code,
        "keys_closed"
    );
    b.local_use_box_record(&boxrec).unwrap();
    let o = b
        .lock_local(
            "notes",
            &json!([{ "id": "r2", "title": "t", "body": "written offline" }]),
        )
        .unwrap();
    let cell = o[0]["body"].as_str().unwrap().to_string();
    assert_eq!(form(&cell), Some(Origin::Offline));
    assert!(!cell.contains("written offline"));
    assert_eq!(
        b.lock_local("notes", &json!([{ "owner": "someone else", "body": "x" }]))
            .unwrap_err()
            .code,
        "owner_mismatch"
    );
    let row = json!([{ "id": "r2", "owner": uid, "title": "t", "body": cell }]);
    let shown = b.open_local("notes", &row, true).unwrap();
    assert_eq!(shown["rows"][0]["body"], json!({ "locked": true }));
    assert_eq!(shown["rows"][0]["title"], "t");
    assert_eq!(shown["settle"], json!([]));

    // The next unlock opens the Offline cell and settles it, compare-and-swap.
    let opened = a.open_local("notes", &row, true).unwrap();
    assert_eq!(opened["rows"][0]["body"], "written offline");
    let entry = &opened["settle"][0];
    assert_eq!(entry["pk"], "r2");
    assert_eq!(
        form(entry["set"]["body"]["cell"].as_str().unwrap()),
        Some(Origin::Device)
    );
    assert_eq!(entry["set"]["body"]["was"], cell_digest(&cell));

    // The form check, with no keys: a value that is not a cell, or a Waiting cell outside
    // `locking`, may not be stored.
    let page = json!([
        { "id": "a", "body": cell },
        { "id": "b", "body": "plain" },
        { "id": "c", "body": null },
        { "id": "d", "body": "hs0.\"x\"" },
        { "id": "e", "body": 5 },
    ]);
    assert_eq!(b.local_check("notes", &page).unwrap(), vec![1, 3, 4]);
    assert_eq!(
        b.manifest_states("notes"),
        vec![("body".to_string(), "locked".to_string())]
    );

    // The box record opens only under its user's storage key and for that user.
    let c = t.client();
    c.local_open("someone-else", Some(&key)).unwrap();
    assert_eq!(
        c.local_use_box_record(&boxrec).unwrap_err().code,
        "storage_unreadable"
    );
    c.local_close();
    assert_eq!(
        c.local_seal("meta", "x", b"{}").unwrap_err().code,
        "local_closed"
    );
}
