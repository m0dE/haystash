//! An in-process Keeper (`haystash_keeper::router`, SPEC §13) on 127.0.0.1, trusting a local
//! fake issuer whose ES256 key signs the test's id tokens (as `crates/keeper/tests/keeper.rs`
//! does). No outside network. Shared by the SDK and db-wasm tests.

#![allow(dead_code)]

use axum::routing::get;
use axum::{Json, Router};
use haystash_core::encoding::b64;
use haystash_keeper::{router, Issuer, KeeperConfig};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::json;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ISS: &str = "https://issuer.test";
pub const AUD: &str = "haystash-test-app";
const KID: &str = "test-key-1";

/// A running Keeper and the key of the issuer it trusts. Both servers stop with the test's
/// runtime.
pub struct TestKeeper {
    pub url: String,
    key: EcdsaKeyPair,
}

async fn serve(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    base
}

pub async fn start_keeper() -> TestKeeper {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let p = key.public_key().as_ref();
    let jwk = json!({"kty": "EC", "crv": "P-256", "kid": KID, "use": "sig", "alg": "ES256",
                     "x": b64(&p[1..33]), "y": b64(&p[33..65])});
    let issuer = serve(Router::new().route(
        "/jwks",
        get(move || {
            let body = json!({ "keys": [jwk.clone()] });
            async move { Json(body) }
        }),
    ))
    .await;
    let keeper = router(KeeperConfig {
        master: haystash_core::crypto::random::<32>(),
        issuers: vec![Issuer {
            app: "test-app".into(),
            issuer: vec![ISS.into()],
            jwks_uri: format!("{issuer}/jwks"),
            audiences: vec![AUD.into()],
        }],
        origins: vec![],
        trust_proxy: false,
    });
    TestKeeper {
        url: serve(keeper).await,
        key,
    }
}

impl TestKeeper {
    /// An id token for the person `sub`, carrying `nonce`, as Google or Apple would sign it.
    pub fn token(&self, sub: &str, nonce: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let header = json!({"alg": "ES256", "kid": KID, "typ": "JWT"});
        let claims = json!({"iss": ISS, "aud": AUD, "sub": sub, "nonce": nonce,
                            "iat": now, "exp": now + 600});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let sig = self
            .key
            .sign(&SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", b64(sig.as_ref()))
    }
}
