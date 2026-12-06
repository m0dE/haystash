//! The Keeper (`docs/db/SPEC.md` §13) against a local fake issuer: an axum server on 127.0.0.1
//! serving a JWKS, with tokens signed here by `ring`. No outside network.

use axum::routing::get;
use axum::{Json, Router};
use haystash_core::crypto::{box_open, hmac, BoxKey};
use haystash_core::encoding::{b64, unb64, Transcript};
use haystash_keeper::{nonce_for, router, Issuer, KeeperConfig};
use reqwest::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents, ECDSA_P256_SHA256_FIXED_SIGNING,
    RSA_PKCS1_SHA256,
};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// A fixed 2048-bit RSA test key (PKCS#8 DER, base64url): ring 0.17 cannot generate RSA keys.
/// Used only by these tests.
const RSA_PKCS8: &str = concat!(
    "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQCRzFQy6n1Sa16rNZQsqA15Z4mGMeGhD8kSRpXnrV0duPJG",
    "BglGhReb00jMOe9uVLbmirLt1of_Bcg211LIwasBvH4bNE2yzPNuxvaX1JRIp3YMe-yQkxIZK_3BSXEbyZ2enXlheiYHjkYL",
    "xZKYb_fCtF8RzAevOoui8Zz7Sz5IZyqgRCXu8t-8MsU9FUiVbJJKI631_-Ft7uKhauIG20ZftzXzIiztu7Qzt6y_L3mgZUKU",
    "B3h1tS4D4wom6ckD75jI75uKdJ_PiXdQ82k0oTIlw2ohAR4trrlOM3xZZNuz6Ducfp2NJBpyZytDfNDIUOhg3Y0L5nYRj60d",
    "FKQyY8SPAgMBAAECggEACXNXi9ta1z3CBxtz6NuxPZ0iRXJZABspVn6SqWInWRbLs8izGIDmLO-F6LMHQHQVKGcsdPryvjR3",
    "YtKmHdw-KGCVQpl0ZeAfzNWC6Sz-3sXly8rvv_ub8O3na2oPWl3Tdu6rxQZpaV2KUBcryvAvoV_NkhGuih7adLUUxal9_6xc",
    "WS_SNjl4529YKzHNyT5AIUdmIjMlg8rQg3H-NtON3I8dH8B3AnbqU4ruEKtQgKOIZPNhw3DNP9_hA4GcOdQMmBRYhju4kCsE",
    "-Bv4bFWEgg4TfVTx77MkKYrRPDyMSfo-TDymDNGJQp5hDmYyPbjrmKzp63ZuKH_erP3yqN7rRQKBgQDJswlB7ozlvC20_Kj1",
    "duquhi5UBVJwemm0_mGzrtHJoMg4W4a7ccOZRZtMCATiwAn8rHbUbjLdp5tkW9IYlwXHNQLC5oySrEgf6p_MwQh05-iVDgdS",
    "gv4aHxRCQQ84hs9IfI8UntFyRRGVwtUyIHtbHgleOrrmlInj2tawOcpqqwKBgQC5DKARsNhJe8V3nNZp9uiHaCnrJUhm-0HN",
    "rcQ7IEuQA7LzCYHAWLLR7_fFNdvNhkZRH31DErj6Vnymq3SulAZCOg5BcNqADEx-oJL3fFnoYG6QQWP6ujqMvtzOGeWuSNMu",
    "9C3774F2nnOpZw_29DHHCMPifBNPd8T6-ImjV40NrQKBgQC4jcdEur_VXc_8sMrwfzTRKBmv64a5QGkEoVZIkQeIFEPfvW-U",
    "h83Pqu8kLJo72DfLKQs56PNF-ZynwZSFx3oUAp9aMpYhht4fxhEdyuqv_ZrE-CcfCpjy0ck5rkn9EO0NiFtrJL7EbgpfG_zz",
    "duEoSF2OCPMHFJbvFEgoy1g5LQKBgQCGUWW2sZis7gxNYCg6TiBGeRNEPZGqPmJrOuAe0rhGVokD5DisNzXFMNu15_wd2IMd",
    "yy-PCf3-p9xe1kEhnwxT8fP7CEFxhHvZxhAnV7mi9KwMRYqeqaJqGvgHGcEfmni_sjnWjuh4A1eM9OQfquyevfwBX3Jc0mDG",
    "krTFPX2DGQKBgQCKxub1h9glKMo_FLQ6NQHi1CI7bCVc_6nMcicZ3Ac479QY3cnjDTWbASphh__D9L04RyLOXQhlavIJuhJ2",
    "7IzgEeKfY1xMX5DA8hp6liDZywwBpe7KQVGv3E-zB_7jvQy829lHlcPrlXVk65tu2f5hvYNFuW3yGptlptumqPFaAA",
);

const MASTER: [u8; 32] = [7; 32];
const ISS: &str = "https://issuer.test";
const ISS_OTHER_SPELLING: &str = "issuer.test";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

struct Es {
    kp: EcdsaKeyPair,
    kid: String,
}

impl Es {
    fn new(kid: &str) -> Es {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Es {
            kp,
            kid: kid.into(),
        }
    }
    fn point(&self) -> &[u8] {
        self.kp.public_key().as_ref()
    }
    fn jwk(&self) -> Value {
        let p = self.point();
        json!({"kty": "EC", "crv": "P-256", "kid": self.kid, "use": "sig", "alg": "ES256",
               "x": b64(&p[1..33]), "y": b64(&p[33..65])})
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.kp
            .sign(&SystemRandom::new(), msg)
            .unwrap()
            .as_ref()
            .to_vec()
    }
    fn token(&self, claims: &Value) -> String {
        jwt(
            &json!({"alg": "ES256", "kid": self.kid, "typ": "JWT"}),
            claims,
            |m| self.sign(m),
        )
    }
}

struct Rs {
    kp: RsaKeyPair,
    kid: String,
}

impl Rs {
    fn new(kid: &str) -> Rs {
        Rs {
            kp: RsaKeyPair::from_pkcs8(&unb64(RSA_PKCS8).unwrap()).unwrap(),
            kid: kid.into(),
        }
    }
    fn jwk(&self) -> Value {
        let c = RsaPublicKeyComponents::<Vec<u8>>::from(self.kp.public());
        json!({"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
               "n": b64(&c.n), "e": b64(&c.e)})
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let mut sig = vec![0; self.kp.public().modulus_len()];
        self.kp
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), msg, &mut sig)
            .unwrap();
        sig
    }
    fn token(&self, claims: &Value) -> String {
        jwt(
            &json!({"alg": "RS256", "kid": self.kid, "typ": "JWT"}),
            claims,
            |m| self.sign(m),
        )
    }
}

fn jwt(header: &Value, claims: &Value, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> String {
    let input = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = sign(input.as_bytes());
    format!("{input}.{}", b64(&sig))
}

fn claims(iss: &str, aud: impl Into<Value>, sub: &str, key: &BoxKey) -> Value {
    json!({"iss": iss, "aud": aud.into(), "sub": sub, "nonce": nonce_for(key.public()),
           "iat": now(), "exp": now() + 600})
}

/// A fake issuer: serves `{"keys": [...]}` at `/jwks` and counts the fetches.
struct FakeIssuer {
    jwks_uri: String,
    keys: Arc<Mutex<Vec<Value>>>,
    hits: Arc<AtomicUsize>,
}

async fn fake_issuer(keys: Vec<Value>) -> FakeIssuer {
    let keys = Arc::new(Mutex::new(keys));
    let hits = Arc::new(AtomicUsize::new(0));
    let (k, h) = (keys.clone(), hits.clone());
    let app = Router::new().route(
        "/jwks",
        get(move || {
            h.fetch_add(1, Ordering::SeqCst);
            let body = json!({ "keys": k.lock().unwrap().clone() });
            async move { Json(body) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    FakeIssuer {
        jwks_uri: format!("http://127.0.0.1:{port}/jwks"),
        keys,
        hits,
    }
}

impl FakeIssuer {
    /// An entry for the app `notes`.
    fn issuer(&self, iss: &[&str], audiences: &[&str]) -> Issuer {
        self.entry("notes", iss, audiences)
    }
    fn entry(&self, app: &str, iss: &[&str], audiences: &[&str]) -> Issuer {
        Issuer {
            app: app.into(),
            issuer: iss.iter().map(|s| s.to_string()).collect(),
            jwks_uri: self.jwks_uri.clone(),
            audiences: audiences.iter().map(|s| s.to_string()).collect(),
        }
    }
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A Keeper on 127.0.0.1, served with the peer address (as the binary does). It stops with the
/// test's runtime.
struct Keeper {
    base: String,
    http: reqwest::Client,
}

async fn keeper(issuers: Vec<Issuer>, origins: &[&str]) -> Keeper {
    keeper_with(issuers, origins, false).await
}

async fn keeper_with(issuers: Vec<Issuer>, origins: &[&str], trust_proxy: bool) -> Keeper {
    let app = router(KeeperConfig {
        master: MASTER,
        issuers,
        origins: origins.iter().map(|s| s.to_string()).collect(),
        trust_proxy,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    Keeper {
        base: format!("http://127.0.0.1:{port}"),
        http: haystash_keeper::tls::http_client(),
    }
}

impl Keeper {
    async fn post(&self, token: &str, key: &BoxKey) -> (StatusCode, Value) {
        self.post_raw(json!({"id_token": token, "key": b64(key.public())}))
            .await
    }
    async fn post_raw(&self, body: Value) -> (StatusCode, Value) {
        let res = self
            .http
            .post(format!("{}/v1/secret", self.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = res.status();
        (status, res.json().await.unwrap_or(Value::Null))
    }
    /// The secret for `token`, opened with `key`; panics on any refusal.
    async fn secret(&self, token: &str, key: &BoxKey) -> Vec<u8> {
        let (status, body) = self.post(token, key).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let sealed = unb64(body["sealed"].as_str().unwrap()).unwrap();
        box_open(key, &sealed, "haystash-keeper-secret:v1").unwrap()
    }
}

fn expected_k(issuer: &str, app: &str, sub: &str) -> Vec<u8> {
    let mut t = Transcript::new("haystash-keeper:v1");
    t.str(issuer).str(app).str(sub);
    hmac(&MASTER, &t.into_bytes()).to_vec()
}

#[tokio::test]
async fn a_valid_token_gets_the_same_secret_every_time_sealed_to_its_key() {
    let es = Es::new("es-1");
    let fake = fake_issuer(vec![es.jwk()]).await;
    let k = keeper(
        vec![fake.issuer(&[ISS, ISS_OTHER_SPELLING], &["web-id", "ios-id"])],
        &[],
    )
    .await;
    let secret = |iss: &'static str, aud: Value, sub: &'static str| {
        let key = BoxKey::generate();
        let token = es.token(&claims(iss, aud, sub, &key));
        let k = &k;
        async move { k.secret(&token, &key).await }
    };

    let first = secret(ISS, json!("web-id"), "user-1").await;
    let again = secret(ISS, json!("web-id"), "user-1").await;
    assert_eq!(first.len(), 32);
    assert_eq!(first, again, "same identity, same K");
    assert_eq!(
        first,
        expected_k(ISS, "notes", "user-1"),
        "K as §13 derives it"
    );

    // The app's iPhone client id gives the same K as its web one.
    assert_eq!(first, secret(ISS, json!("ios-id"), "user-1").await);
    // The second spelling of the issuer derives with the canonical one.
    assert_eq!(
        first,
        secret(ISS_OTHER_SPELLING, json!("web-id"), "user-1").await
    );
    // `aud` as an array naming one of the app's audiences.
    assert_eq!(
        first,
        secret(ISS, json!(["unknown-app", "ios-id", "web-id"]), "user-1").await
    );
    assert_ne!(
        first,
        secret(ISS, json!("web-id"), "user-2").await,
        "another sub, another K"
    );

    // Sealed to its key: another key cannot open the answer.
    let (key1, key2) = (BoxKey::generate(), BoxKey::generate());
    let (status, body) = k
        .post(&es.token(&claims(ISS, "web-id", "user-1", &key1)), &key1)
        .await;
    assert_eq!(status, StatusCode::OK);
    let sealed = unb64(body["sealed"].as_str().unwrap()).unwrap();
    assert!(box_open(&key2, &sealed, "haystash-keeper-secret:v1").is_err());
}

#[tokio::test]
async fn another_app_gives_another_k_and_order_never_changes_it() {
    let es = Es::new("es-1");
    let fake = fake_issuer(vec![es.jwk()]).await;
    let notes = |auds: &[&str]| fake.entry("notes", &[ISS], auds);
    let todo = fake.entry("todo", &[ISS], &["todo-web"]);
    let a = keeper(vec![notes(&["web-id", "ios-id"]), todo.clone()], &[]).await;
    let b = keeper(vec![todo, notes(&["ios-id", "web-id"])], &[]).await;

    let mut ks = Vec::new();
    for k in [&a, &b] {
        for aud in ["web-id", "ios-id", "todo-web"] {
            let key = BoxKey::generate();
            ks.push(
                k.secret(&es.token(&claims(ISS, aud, "user-1", &key)), &key)
                    .await,
            );
        }
    }
    let notes_k = expected_k(ISS, "notes", "user-1");
    let todo_k = expected_k(ISS, "todo", "user-1");
    assert_ne!(notes_k, todo_k, "another app, another K");
    let (n, t) = (notes_k, todo_k);
    assert_eq!(ks, [&n, &n, &t, &n, &n, &t].map(|k| k.clone()));
}

#[test]
fn overlapping_audiences_refuse_to_start() {
    let entry = |app: &str, auds: &[&str]| Issuer {
        app: app.into(),
        issuer: vec![ISS.into()],
        jwks_uri: "http://127.0.0.1:9/jwks".into(),
        audiences: auds.iter().map(|s| s.to_string()).collect(),
    };
    let start = |issuers: Vec<Issuer>| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            router(KeeperConfig {
                master: MASTER,
                issuers,
                origins: vec![],
                trust_proxy: false,
            })
        }))
        .is_ok()
    };
    assert!(start(vec![
        entry("notes", &["web-id"]),
        entry("todo", &["todo-web"])
    ]));
    assert!(!start(vec![
        entry("notes", &["web-id", "shared"]),
        entry("todo", &["shared"])
    ]));
    assert!(!start(vec![entry("Not An App", &["web-id"])]));
    assert!(!start(vec![]));
}

#[tokio::test]
async fn a_token_is_good_only_for_the_key_in_its_nonce() {
    let es = Es::new("es-1");
    let fake = fake_issuer(vec![es.jwk()]).await;
    let k = keeper(vec![fake.issuer(&[ISS], &["app-a"])], &[]).await;
    let (mine, other) = (BoxKey::generate(), BoxKey::generate());
    let token = es.token(&claims(ISS, "app-a", "user-1", &mine));

    let (status, body) = k.post(&token, &other).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    k.secret(&token, &mine).await;
}

#[tokio::test]
async fn bad_tokens_all_get_the_same_answer() {
    let es = Es::new("es-1");
    let rs = Rs::new("rs-1");
    let fake = fake_issuer(vec![es.jwk(), rs.jwk()]).await;
    let k = keeper(
        vec![
            fake.entry("notes", &[ISS], &["app-a"]),
            fake.entry("other", &[ISS], &["app-o"]),
        ],
        &[],
    )
    .await;
    let key = BoxKey::generate();
    let good = claims(ISS, "app-a", "user-1", &key);
    let with = |field: &str, v: Value| {
        let mut c = good.clone();
        c[field] = v;
        c
    };
    let without = |field: &str| {
        let mut c = good.clone();
        c.as_object_mut().unwrap().remove(field);
        c
    };
    // The unchanged token is accepted by both keys, so each refusal below is its mutation's.
    k.secret(&es.token(&good), &key).await;
    k.secret(&rs.token(&good), &key).await;

    let es_token = es.token(&good);
    let (input, sig) = es_token.rsplit_once('.').unwrap();
    let mut bad_sig = unb64(sig).unwrap();
    bad_sig[10] ^= 1;
    let unknown = Es::new("es-unknown");

    let cases: Vec<(&str, String)> = vec![
        ("expired", es.token(&with("exp", json!(now() - 120)))),
        ("future iat", es.token(&with("iat", json!(now() + 300)))),
        (
            "wrong iss",
            es.token(&with("iss", json!("https://evil.test"))),
        ),
        ("wrong aud", es.token(&with("aud", json!("app-z")))),
        (
            "wrong aud array",
            es.token(&with("aud", json!(["app-y", "app-z"]))),
        ),
        (
            "audiences of two apps",
            es.token(&with("aud", json!(["app-a", "app-o"]))),
        ),
        ("no aud", es.token(&without("aud"))),
        ("no sub", es.token(&without("sub"))),
        ("empty sub", es.token(&with("sub", json!("")))),
        ("no nonce", es.token(&without("nonce"))),
        ("no exp", es.token(&without("exp"))),
        ("bad signature", format!("{input}.{}", b64(&bad_sig))),
        ("unknown kid", unknown.token(&good)),
        (
            "alg none",
            jwt(&json!({"alg": "none", "kid": "es-1"}), &good, |_| vec![]),
        ),
        (
            "alg none, no signature part",
            es_token.rsplit_once('.').unwrap().0.to_string() + ".",
        ),
        (
            "HS256 with the public key bytes",
            jwt(&json!({"alg": "HS256", "kid": "es-1"}), &good, |m| {
                let hk = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, es.point());
                ring::hmac::sign(&hk, m).as_ref().to_vec()
            }),
        ),
        (
            "RS256 header on an EC key",
            jwt(&json!({"alg": "RS256", "kid": "es-1"}), &good, |m| {
                rs.sign(m)
            }),
        ),
        (
            "ES256 header on an RSA key",
            jwt(&json!({"alg": "ES256", "kid": "rs-1"}), &good, |m| {
                es.sign(m)
            }),
        ),
        (
            "critical header",
            jwt(
                &json!({"alg": "ES256", "kid": "es-1", "crit": ["x"], "x": 1}),
                &good,
                |m| es.sign(m),
            ),
        ),
        ("garbage", "not-a-token".into()),
        ("garbage parts", "a.b.c".into()),
        ("empty", String::new()),
        ("four parts", format!("{es_token}.x")),
        (
            "over 8 KB",
            es.token(&with("pad", json!("x".repeat(9 * 1024)))),
        ),
    ];
    let mut answers = Vec::new();
    for (name, token) in &cases {
        let (status, body) = k.post(token, &key).await;
        answers.push((name, status, body));
    }
    let (_, status, body) = &answers[0];
    assert_eq!(*status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");
    for (name, s, b) in &answers {
        assert_eq!((s, b), (status, body), "{name}");
    }
}

#[tokio::test]
async fn rsa_and_ecdsa_issuers_both_verify() {
    let es = Es::new("es-1");
    let rs = Rs::new("rs-1");
    let ec_issuer = fake_issuer(vec![es.jwk()]).await;
    let rsa_issuer = fake_issuer(vec![rs.jwk()]).await;
    let k = keeper(
        vec![
            ec_issuer.issuer(&["https://ec.test"], &["app-a"]),
            rsa_issuer.issuer(&["https://rsa.test"], &["app-a"]),
        ],
        &[],
    )
    .await;
    let (k1, k2) = (BoxKey::generate(), BoxKey::generate());
    let from_ec = k
        .secret(
            &es.token(&claims("https://ec.test", "app-a", "u", &k1)),
            &k1,
        )
        .await;
    let from_rsa = k
        .secret(
            &rs.token(&claims("https://rsa.test", "app-a", "u", &k2)),
            &k2,
        )
        .await;
    assert_eq!(from_ec, expected_k("https://ec.test", "notes", "u"));
    assert_eq!(from_rsa, expected_k("https://rsa.test", "notes", "u"));

    // A key is looked up only at the issuer the token names.
    let k3 = BoxKey::generate();
    let (status, _) = k
        .post(
            &rs.token(&claims("https://ec.test", "app-a", "u", &k3)),
            &k3,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let info: Value = k
        .http
        .get(format!("{}/v1/info", k.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        info,
        json!({"sealed": false, "issuers": [
            {"app": "notes", "issuer": "https://ec.test", "audiences": ["app-a"]},
            {"app": "notes", "issuer": "https://rsa.test", "audiences": ["app-a"]},
        ]})
    );
    let health = k
        .http
        .get(format!("{}/health", k.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
}

#[tokio::test]
async fn unknown_kid_refetches_at_most_once_a_minute() {
    let first = Es::new("kid-1");
    let fake = fake_issuer(vec![first.jwk()]).await;
    let k = keeper(vec![fake.issuer(&[ISS], &["app-a"])], &[]).await;
    let key = BoxKey::generate();
    let good = claims(ISS, "app-a", "u", &key);

    k.secret(&first.token(&good), &key).await;
    k.secret(&first.token(&good), &key).await;
    assert_eq!(fake.hits(), 1, "kept, not fetched per request");

    // The issuer publishes a new key: an unknown kid fetches again, once.
    let second = Es::new("kid-2");
    fake.keys.lock().unwrap().push(second.jwk());
    k.secret(&second.token(&good), &key).await;
    assert_eq!(fake.hits(), 2);

    // Within the minute, further unknown kids are refused without fetching.
    let third = Es::new("kid-3");
    fake.keys.lock().unwrap().push(third.jwk());
    for _ in 0..3 {
        let (status, _) = k.post(&third.token(&good), &key).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(fake.hits(), 2, "at most one refetch a minute");
    k.secret(&first.token(&good), &key).await;
    assert_eq!(fake.hits(), 2);
}

#[tokio::test]
async fn requests_are_limited_per_address() {
    let es = Es::new("es-1");
    let fake = fake_issuer(vec![es.jwk()]).await;
    let k = keeper(vec![fake.issuer(&[ISS], &["app-a"])], &[]).await;
    let key = BoxKey::generate();
    let token = es.token(&claims(ISS, "app-a", "u", &key));
    for i in 0..30 {
        let (status, _) = k.post(&token, &key).await;
        assert_eq!(status, StatusCode::OK, "request {i}");
    }
    let (status, body) = k.post(&token, &key).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "rate_limited");
    let info = k
        .http
        .get(format!("{}/v1/info", k.base))
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), StatusCode::TOO_MANY_REQUESTS);
    let health = k
        .http
        .get(format!("{}/health", k.base))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK, "health is not limited");
}

#[tokio::test]
async fn behind_a_trusted_proxy_the_forwarded_address_is_counted() {
    let fake = fake_issuer(vec![]).await;
    let info = |k: &Keeper, xff: &str| {
        k.http
            .get(format!("{}/v1/info", k.base))
            .header("x-forwarded-for", xff)
            .send()
    };
    let trusted = keeper_with(vec![fake.issuer(&[ISS], &["app-a"])], &[], true).await;
    for i in 0..30 {
        let res = info(&trusted, &format!("192.0.2.{i}, 203.0.113.5"))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "request {i}");
    }
    let res = info(&trusted, "198.51.100.1, 203.0.113.5").await.unwrap();
    assert_eq!(
        res.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a forged first entry changes nothing"
    );
    let res = info(&trusted, "203.0.113.6").await.unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "another client behind the proxy"
    );

    // Off by default: the header is ignored and the peer is counted.
    let untrusted = keeper(vec![fake.issuer(&[ISS], &["app-a"])], &[]).await;
    for i in 0..30 {
        let res = info(&untrusted, &format!("203.0.113.{i}")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "request {i}");
    }
    let res = info(&untrusted, "203.0.113.99").await.unwrap();
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn cors_only_for_listed_origins() {
    let fake = fake_issuer(vec![]).await;
    let issuers = || vec![fake.issuer(&[ISS], &["app-a"])];
    let listed = keeper(issuers(), &["https://app.test"]).await;
    let any = keeper(issuers(), &["*"]).await;
    let none = keeper(issuers(), &[]).await;

    let preflight = |k: &Keeper, origin: &str| {
        k.http
            .request(reqwest::Method::OPTIONS, format!("{}/v1/secret", k.base))
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .header("access-control-request-headers", "content-type")
            .send()
    };
    let allow = |res: &reqwest::Response| {
        res.headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap().to_string())
    };

    let res = preflight(&listed, "https://app.test").await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert_eq!(allow(&res).as_deref(), Some("https://app.test"));
    let methods = res.headers()["access-control-allow-methods"]
        .to_str()
        .unwrap();
    assert!(methods.contains("POST"), "{methods}");
    let headers = res.headers()["access-control-allow-headers"]
        .to_str()
        .unwrap();
    assert!(headers.contains("content-type"), "{headers}");

    let res = preflight(&listed, "https://evil.test").await.unwrap();
    assert_eq!(allow(&res), None);
    assert_ne!(res.status(), StatusCode::NO_CONTENT);
    let res = preflight(&none, "https://app.test").await.unwrap();
    assert_eq!(allow(&res), None);
    let res = preflight(&any, "https://whoever.test").await.unwrap();
    assert_eq!(allow(&res).as_deref(), Some("https://whoever.test"));

    let get = |k: &Keeper, origin: &str| {
        k.http
            .get(format!("{}/v1/info", k.base))
            .header("origin", origin)
            .send()
    };
    let res = get(&listed, "https://app.test").await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(allow(&res).as_deref(), Some("https://app.test"));
    let res = get(&listed, "https://evil.test").await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(allow(&res), None);
}

#[tokio::test]
async fn malformed_requests_get_invalid_request() {
    let fake = fake_issuer(vec![]).await;
    let k = keeper(vec![fake.issuer(&[ISS], &["app-a"])], &[]).await;
    let key = b64(BoxKey::generate().public());
    for body in [
        json!({}),
        json!({"id_token": "x"}),
        json!({"key": key}),
        json!({"id_token": 1, "key": key}),
        json!({"id_token": "x", "key": "not base64!"}),
        json!({"id_token": "x", "key": b64(&[1, 2, 3])}),
        json!({"id_token": "x".repeat(17 * 1024), "key": key}),
    ] {
        let (status, answer) = k.post_raw(body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(answer["error"], "invalid_request");
    }
    assert_eq!(fake.hits(), 0);
}
