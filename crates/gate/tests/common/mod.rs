//! What the gate's storage tests share: a gate served on a random port, finished accounts,
//! and the `gate.db` fixture from the last SQLite release.
#![allow(dead_code)]

use haystash_core::claim::Claim;
use haystash_core::crypto::{self, SigningKey};
use haystash_core::custody::{DirectoryEntry, UnlockProof, UserKeys, KIND_DIRECTORY, KIND_UNLOCK};
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::test_util::{TestDb, ADMIN_TOKEN};
use haystash_gate::Gate;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const PW: &str = "a long enough password";


pub struct Served {
    pub gate: Arc<Gate>,
    pub base: String,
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
        axum::serve(listener, app).await.unwrap();
    });
    Served { gate, base, server }
}

impl Served {
    pub async fn call(&self, method: &str, path: &str, auth: Option<&str>, body: Option<Value>) -> (u16, Value) {
        let mut req = haystash_gate::tls::http_client().request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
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

    /// A finished account: (user id, device id, device key, the sign-up's answer).
    pub async fn account(&self, email: &str) -> (String, String, SigningKey, Value) {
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
        let device = SigningKey::generate();
        let (st, r) = self
            .call(
                "POST",
                "/signup",
                None,
                Some(json!({ "email": email, "name": "Someone", "password": PW, "entry": entry,
                    "sign_pub": keys.sign_public_b64(), "box_pub": keys.box_public_b64(),
                    "device": { "name": "first", "key": b64(device.public()) } })),
            )
            .await;
        assert_eq!(st, 200, "{r}");
        let (st, c) = self
            .call(
                "POST",
                "/signup/complete",
                r["session"].as_str(),
                Some(json!({ "device_id": r["device_id"], "device_wrap": b64(b"device wrap"), "recovery_wrap": b64(b"recovery wrap") })),
            )
            .await;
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

    pub async fn unlock(&self, user: &str, device: &str, key: &SigningKey, session: &str) -> (u16, Value) {
        let proof = Claim::sign(
            key,
            KIND_UNLOCK,
            &UnlockProof {
                user: user.into(),
                device: device.into(),
                ts: now_ms(),
            },
        );
        self.call(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": device, "proof": proof })),
        )
        .await
    }
}

/// A tree head signed by `gate`'s log key, opened.
pub fn head(gate: &Gate, c: &Claim) -> haystash_core::kt::TreeHead {
    let key = crypto::VerifyKey::from_bytes(&unb64(&gate.public_key()).unwrap()).unwrap();
    haystash_core::kt::open_head(c, &key).expect("signed by the gate")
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
        let dir = std::env::temp_dir().join(format!("gate-migrate-{}", b64(&crypto::random::<9>())));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(here.join("gate-v3.db"), dir.join("gate.db")).unwrap();
        let facts = serde_json::from_slice(&std::fs::read(here.join("gate-v3.json")).unwrap()).unwrap();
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
