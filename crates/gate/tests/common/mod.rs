//! What the gate's tests share: a gate on a fresh database served on a random port
//! ([`TestGate`], or [`serve`] for a gate opened by the test), requests to it, sign-up bodies
//! with real keys, finished accounts, and the `gate.db` fixture from the last SQLite release.
#![allow(dead_code)]

use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UnlockProof, UserKeys, KIND_DIRECTORY, KIND_UNLOCK};
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::test_util::{TestDb, ADMIN_TOKEN};
use haystash_gate::{Gate, GateConfig, GateOptions};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const PW: &str = "a long enough password";

/// A gate served on a random port (with the client's address, as a server gives it), its
/// failure floor at 0 so tests stay fast.
pub struct Served {
    pub gate: Arc<Gate>,
    pub base: String,
    pub http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.server.abort();
    }
}

pub async fn serve(gate: Arc<Gate>) -> Served {
    gate.set_failure_floor_ms(0);
    let app = axum::Router::new().nest("/gate/v1", gate.clone().router());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/gate/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Served {
        gate,
        base,
        http: haystash_gate::tls::http_client(),
        server,
    }
}

/// `method path` at the gate at `base` with `http`: the status and the JSON answer (`null` if
/// there is none). `auth` is a session; paths under `/admin` carry the admin token.
pub async fn request(
    http: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let mut req = http.request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{base}{path}"),
    );
    if let Some(s) = auth {
        req = req.header("authorization", format!("Bearer {s}"));
    }
    if path.starts_with("/admin") {
        req = req.header("x-admin-token", ADMIN_TOKEN);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }
    let r = req.send().await.unwrap();
    let status = r.status().as_u16();
    (status, r.json().await.unwrap_or(Value::Null))
}

impl Served {
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        request(&self.http, &self.base, method, path, auth, body).await
    }

    /// Change the policy through the admin API.
    pub async fn set_policy(&self, f: impl FnOnce(&mut Value)) {
        let (_, mut p) = self.call("GET", "/admin/policy", None, None).await;
        f(&mut p);
        let (st, r) = self.call("PUT", "/admin/policy", None, Some(p)).await;
        assert_eq!(st, 200, "{r}");
    }

    /// `/signup/complete` for the sign-up answer `r`, with fixed wraps.
    pub async fn complete(&self, r: &Value) -> (u16, Value) {
        self.call(
            "POST",
            "/signup/complete",
            r["session"].as_str(),
            Some(complete_body(r, b"device wrap", b"recovery wrap")),
        )
        .await
    }

    /// A finished account: (user id, device id, device key, the sign-up's answer).
    pub async fn account(&self, email: &str) -> (String, String, SigningKey, Value) {
        let (body, _, device) = new_signup(email, "Someone", PW, None);
        let (st, r) = self.call("POST", "/signup", None, Some(body)).await;
        assert_eq!(st, 200, "{r}");
        let (st, c) = self.complete(&r).await;
        assert_eq!(st, 200, "{c}");
        (
            r["user_id"].as_str().unwrap().into(),
            r["device_id"].as_str().unwrap().into(),
            device,
            r,
        )
    }

    pub async fn login(&self, email: &str, password: &str) -> (u16, Value) {
        self.call(
            "POST",
            "/login",
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await
    }

    pub async fn unlock(
        &self,
        user: &str,
        device: &str,
        key: &SigningKey,
        session: &str,
    ) -> (u16, Value) {
        self.call(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": device, "proof": unlock_proof(key, user, device) })),
        )
        .await
    }
}

/// A gate opened on a fresh test database and served; it derefs to its [`Served`].
pub struct TestGate {
    served: Served,
    /// The gate's configuration, to open it again on the same database.
    pub cfg: GateConfig,
    pub db: TestDb,
}

impl Deref for TestGate {
    type Target = Served;
    fn deref(&self) -> &Served {
        &self.served
    }
}

impl TestGate {
    /// A gate with [`TestDb::config`] and the default options.
    pub async fn start() -> TestGate {
        TestGate::start_with(|cfg| cfg, GateOptions::default()).await
    }

    /// A gate with the configuration `config` makes of [`TestDb::config`], and `opts`.
    pub async fn start_with(
        config: impl FnOnce(GateConfig) -> GateConfig,
        opts: GateOptions,
    ) -> TestGate {
        let db = TestDb::create();
        let cfg = config(db.config());
        let gate = Gate::open_with(cfg.clone(), opts).await.unwrap();
        TestGate {
            served: serve(gate).await,
            cfg,
            db,
        }
    }

    /// A plain connection to the gate's database (`search_path` is `hs_gate`).
    pub async fn sql(&self) -> tokio_postgres::Client {
        self.db.client().await
    }
}

/// The `directory` claim of an account's keys, naming it `identity`.
pub fn directory_entry(keys: &UserKeys, identity: &str) -> Claim {
    Claim::sign(
        &keys.signing,
        KIND_DIRECTORY,
        &DirectoryEntry {
            email: identity.into(),
            sign_pub: keys.sign_public_b64(),
            box_pub: keys.box_public_b64(),
        },
    )
}

/// A `/signup` body with fresh account keys and a fresh first device ("laptop"), and those
/// keys. The entry names the email as the gate stores it (trimmed, lower-case).
pub fn new_signup(
    email: &str,
    name: &str,
    password: &str,
    invite: Option<&str>,
) -> (Value, UserKeys, SigningKey) {
    let keys = UserKeys::generate();
    let entry = directory_entry(&keys, &email.trim().to_lowercase());
    let device = SigningKey::generate();
    let body = json!({ "email": email, "name": name, "password": password, "entry": entry, "sign_pub": keys.sign_public_b64(),
                       "box_pub": keys.box_public_b64(), "device": { "name": "laptop", "key": b64(device.public()) }, "invite": invite });
    (body, keys, device)
}

/// [`new_signup`]'s body alone.
pub fn signup_body(email: &str, name: &str, password: &str, invite: Option<&str>) -> Value {
    new_signup(email, name, password, invite).0
}

/// The `/signup/complete` body for the sign-up answer `r`, with these wraps.
pub fn complete_body(r: &Value, device_wrap: &[u8], recovery_wrap: &[u8]) -> Value {
    json!({ "device_id": r["device_id"], "device_wrap": b64(device_wrap), "recovery_wrap": b64(recovery_wrap) })
}

/// A fresh `unlock` claim by device `key`.
pub fn unlock_proof(key: &SigningKey, user: &str, device: &str) -> Claim {
    Claim::sign(
        key,
        KIND_UNLOCK,
        &UnlockProof {
            user: user.into(),
            device: device.into(),
            ts: now_ms(),
        },
    )
}

/// An Argon2 hash of `pw` with the default parameters, as another system would export it.
pub fn argon2_hash(pw: &str) -> String {
    Argon2::default()
        .hash_password(
            pw.as_bytes(),
            &SaltString::encode_b64(&crypto::random::<16>()).unwrap(),
        )
        .unwrap()
        .to_string()
}

pub async fn count(db: &TestDb, sql: &str) -> i64 {
    db.client().await.query_one(sql, &[]).await.unwrap().get(0)
}

/// The fixture, copied into a directory of its own.
pub struct Fixture {
    pub dir: PathBuf,
    pub facts: Value,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    pub fn copy() -> Fixture {
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let dir =
            std::env::temp_dir().join(format!("gate-migrate-{}", b64(&crypto::random::<9>())));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(here.join("gate-v3.db"), dir.join("gate.db")).unwrap();
        let facts =
            serde_json::from_slice(&std::fs::read(here.join("gate-v3.json")).unwrap()).unwrap();
        Fixture { dir, facts }
    }

    pub fn master(&self) -> [u8; 32] {
        unb64(self.facts["master"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    pub fn db(&self) -> PathBuf {
        self.dir.join("gate.db")
    }
}
