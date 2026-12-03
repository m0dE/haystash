//! A real Key Gate for the `packages/db` tests, on a random 127.0.0.1 port. Not shipped.
//!
//! Serves `/gate/v1/*` (the gate's own router) and `GET /v1/manifest` in the shape of
//! `docs/db/SPEC.md` §6.2, plus test-only control routes:
//!
//! - `POST /test/advance` `{"changes": [{table, column, type, state}]}`: the gate signs a new
//!   manifest version, exactly as the server would ask it to.
//! - `POST /test/serve` `{"mode": …}`: what `/v1/manifest` answers. `good` is the gate's current
//!   manifest. The others are what a compromised server or gate could send: `bad_signature`
//!   (signed by another key), `gate_key_changed` (another key, offered as the gate's),
//!   `wrong_project`, `rollback` (the previous version), `downgrade` (a column missing),
//!   `malformed` (a column listed twice), `backwards` (a `locked` column back to `locking`),
//!   `unknown_state` (a column in a state no device knows) and `garbage` (not a claim). All but
//!   the first two are signed with the gate's own key.
//! - `POST /test/import` `{"id", "email"}`: an imported user whose password is
//!   "an imported password".
//! - `POST /test/seal` `{"user", "table", "column", "value"}`: a Sealed cell of `value` for that
//!   user's row (`owner` = `user`), as the server's sealer or a database administrator holding
//!   the user's box public key could make one: `{"cell": "hs1.s.…"}`.
//!
//! The gate's admin token is `test-admin-token`, so tests can use `/gate/v1/admin/*` (for
//! example to sign a user out everywhere).
//!
//! Prints its base URL on the first line of stdout. Stops on SIGTERM, SIGINT or when stdin
//! closes, and removes its data directory.

use axum::extract::State;
use axum::http::{header::HeaderName, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey, VerifyKey};
use haystash_core::encoding::b64;
use haystash_core::locked::{seal_for, CellCtx, ManifestBody, ManifestColumn, KIND_MANIFEST};
use haystash_gate::{Gate, GateConfig, ImportUser};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const PROJECT: &str = "p_TESTGATE0000000";
const ADMIN_TOKEN: &str = "test-admin-token";
/// bcrypt (cost 4) of "an imported password".
const IMPORTED_HASH: &str = "$2b$04$29K3EsX8yZLgC9y8j57vJ.tG8GIC5EwnNiYwwx3Dp4OTnAMcg6LVW";
const MODES: [&str; 10] = [
    "good",
    "bad_signature",
    "gate_key_changed",
    "wrong_project",
    "rollback",
    "downgrade",
    "malformed",
    "backwards",
    "unknown_state",
    "garbage",
];

struct Test {
    gate: Arc<Gate>,
    /// The gate's own signing key, re-derived from its master key.
    sign: SigningKey,
    /// Another key, for forgeries.
    other: SigningKey,
    /// Every claim the gate signed, oldest first.
    history: Mutex<Vec<Claim>>,
    mode: Mutex<String>,
}

type S = State<Arc<Test>>;

impl Test {
    fn body(&self, c: &Claim) -> ManifestBody {
        c.open(
            KIND_MANIFEST,
            &VerifyKey::from_bytes(self.sign.public()).unwrap(),
        )
        .expect("the gate's own manifest verifies")
    }

    /// What `/v1/manifest` answers in the current mode: `(gate_key, claim, version)`.
    fn manifest(&self) -> (String, Value, u64) {
        let history = self.history.lock().unwrap();
        let mode = self.mode.lock().unwrap().clone();
        let Some(latest) = history.last() else {
            return (self.gate.public_key(), Value::Null, 0);
        };
        let current = self.body(latest);
        let mut next = current.clone();
        next.version += 1;
        let signed = |key: &SigningKey, b: &ManifestBody| {
            (json!(Claim::sign(key, KIND_MANIFEST, b)), b.version)
        };
        let (key, (claim, version)) = match mode.as_str() {
            "bad_signature" => (self.gate.public_key(), signed(&self.other, &next)),
            "gate_key_changed" => (b64(self.other.public()), signed(&self.other, &next)),
            "wrong_project" => {
                next.project = "p_SOMEONEELSE0000".into();
                (self.gate.public_key(), signed(&self.sign, &next))
            }
            "rollback" => {
                let prev = &history[history.len().saturating_sub(2)];
                (
                    self.gate.public_key(),
                    (json!(prev), self.body(prev).version),
                )
            }
            "downgrade" => {
                next.columns.pop();
                (self.gate.public_key(), signed(&self.sign, &next))
            }
            "malformed" => {
                let dup = next.columns[0].clone();
                next.columns.push(dup);
                (self.gate.public_key(), signed(&self.sign, &next))
            }
            "backwards" => {
                for c in next.columns.iter_mut().filter(|c| c.state == "locked") {
                    c.state = "locking".into();
                }
                (self.gate.public_key(), signed(&self.sign, &next))
            }
            "unknown_state" => {
                next.columns[0].state = "frozen".into();
                (self.gate.public_key(), signed(&self.sign, &next))
            }
            "garbage" => (
                self.gate.public_key(),
                (json!({ "not": "a claim" }), next.version),
            ),
            _ => (self.gate.public_key(), (json!(latest), current.version)),
        };
        (key, claim, version)
    }
}

async fn manifest(State(t): S) -> Response {
    let (gate_key, claim, version) = t.manifest();
    (
        [(
            HeaderName::from_static("x-haystash-manifest"),
            version.to_string(),
        )],
        Json(json!({ "project": PROJECT, "gate_key": gate_key, "claim": claim })),
    )
        .into_response()
}

async fn advance(State(t): S, Json(v): Json<Value>) -> Response {
    let changes: Vec<ManifestColumn> = match v["changes"].as_array() {
        Some(a) => a
            .iter()
            .map(|c| ManifestColumn {
                table: c["table"].as_str().unwrap_or("").into(),
                column: c["column"].as_str().unwrap_or("").into(),
                logical_type: c["type"].as_str().unwrap_or("").into(),
                state: c["state"].as_str().unwrap_or("").into(),
                since: 0,
            })
            .collect(),
        None => return (StatusCode::BAD_REQUEST, "changes: [...]").into_response(),
    };
    match t.gate.manifest_advance(PROJECT, &changes) {
        Ok(claim) => {
            let version = t.body(&claim).version;
            t.history.lock().unwrap().push(claim);
            Json(json!({ "version": version })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

async fn serve(State(t): S, Json(v): Json<Value>) -> Response {
    let mode = v["mode"].as_str().unwrap_or("");
    if !MODES.contains(&mode) {
        return (StatusCode::BAD_REQUEST, "unknown mode").into_response();
    }
    if mode != "good" && t.history.lock().unwrap().is_empty() {
        return (StatusCode::CONFLICT, "advance the manifest first").into_response();
    }
    *t.mode.lock().unwrap() = mode.into();
    Json(json!({ "mode": mode })).into_response()
}

async fn import(State(t): S, Json(v): Json<Value>) -> Response {
    let report = t.gate.import_users(vec![ImportUser {
        id: v["id"].as_str().unwrap_or("").into(),
        email: Some(v["email"].as_str().unwrap_or("").into()),
        name: None,
        password_hash: Some(IMPORTED_HASH.into()),
        ..Default::default()
    }]);
    Json(json!({ "imported": report.imported })).into_response()
}

async fn seal(State(t): S, Json(v): Json<Value>) -> Response {
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let (user, table, column) = (s("user"), s("table"), s("column"));
    let Some(boxp) = t.gate.box_public(&user) else {
        return (StatusCode::NOT_FOUND, "no such user").into_response();
    };
    let ctx = CellCtx {
        project: PROJECT,
        table: &table,
        column: &column,
        owner: &user,
    };
    match seal_for(&boxp, &ctx, &v["value"]) {
        Ok(cell) => Json(json!({ "cell": cell })).into_response(),
        Err(_) => (StatusCode::BAD_REQUEST, "cannot seal that value").into_response(),
    }
}

/// Removes the data directory however the process ends.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let dir = std::env::temp_dir().join(format!(
        "haystash-test-gate-{}",
        b64(&crypto::random::<9>())
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let cleanup = Cleanup(dir.clone());
    let master = crypto::random::<32>();
    let gate = Gate::open(GateConfig {
        db_path: dir.join("gate.db"),
        master_key: master,
        admin_token: ADMIN_TOKEN.into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec: 0.0,
        trust_forwarded: false,
        max_deletes_ceiling: 20,
    })
    .expect("gate opens");
    gate.set_failure_floor_ms(0);
    let sign = SigningKey::from_seed(&crypto::hkdf32(&master, "gate-sign"));
    assert_eq!(b64(sign.public()), gate.public_key(), "gate key derivation");
    let t = Arc::new(Test {
        gate: gate.clone(),
        sign,
        other: SigningKey::generate(),
        history: Mutex::new(vec![]),
        mode: Mutex::new("good".into()),
    });
    let app = Router::new().nest("/gate/v1", gate.router()).merge(
        Router::new()
            .route("/v1/manifest", get(manifest))
            .route("/test/advance", post(advance))
            .route("/test/serve", post(serve))
            .route("/test/import", post(import))
            .route("/test/seal", post(seal))
            .with_state(t),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    println!("http://{}", listener.local_addr().unwrap());

    let stop = async {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        let stdin_closed = async {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 64];
            let mut stdin = tokio::io::stdin();
            while matches!(stdin.read(&mut buf).await, Ok(n) if n > 0) {}
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
            _ = stdin_closed => {}
        }
    };
    // No graceful shutdown: open keep-alive connections would hold it up.
    tokio::select! {
        r = axum::serve(listener, app) => r.expect("serve"),
        _ = stop => {}
    }
    drop(cleanup);
    std::process::exit(0);
}
