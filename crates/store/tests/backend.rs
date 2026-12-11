//! One suite for every place the store can keep its objects.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::put;
use haystash_store::backend::Backend;
use haystash_store::s3::S3;
use haystash_store::system_clock;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

async fn conformance(b: Backend, prefix: &str) {
    let key = |name: &str| format!("{prefix}/e/{name}");
    assert_eq!(b.get(&key("1")).await.unwrap(), None);
    // Create-only: the first write wins and the second changes nothing.
    assert!(b.put_if_absent(&key("1"), b"first".to_vec()).await.unwrap());
    assert!(!b
        .put_if_absent(&key("1"), b"second".to_vec())
        .await
        .unwrap());
    assert_eq!(b.get(&key("1")).await.unwrap().unwrap(), b"first");
    // A plain write replaces.
    b.put(&key("1"), b"third".to_vec()).await.unwrap();
    assert_eq!(b.get(&key("1")).await.unwrap().unwrap(), b"third");
    // Deleting twice is fine, and the name can be created again.
    b.delete(&key("1")).await.unwrap();
    b.delete(&key("1")).await.unwrap();
    assert_eq!(b.get(&key("1")).await.unwrap(), None);
    assert!(b.put_if_absent(&key("1"), b"again".to_vec()).await.unwrap());

    // Fifty writers race for one name: exactly one creates it, and its bytes are what is read.
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..50u8 {
        let (b, k) = (b.clone(), key("raced"));
        tasks.spawn(async move { (n, b.put_if_absent(&k, vec![n; 2000]).await.unwrap()) });
    }
    let mut winners = Vec::new();
    while let Some(done) = tasks.join_next().await {
        let (n, created) = done.unwrap();
        if created {
            winners.push(n);
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(
        b.get(&key("raced")).await.unwrap().unwrap(),
        vec![winners[0]; 2000]
    );
    // An empty object and a large one.
    b.put(&key("empty"), Vec::new()).await.unwrap();
    assert_eq!(b.get(&key("empty")).await.unwrap().unwrap(), b"");
    let big = vec![7u8; 3 << 20];
    b.put(&key("big"), big.clone()).await.unwrap();
    assert_eq!(b.get(&key("big")).await.unwrap().unwrap(), big);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_and_folder() {
    conformance(Backend::memory(), "log").await;
    let dir = tempfile::tempdir().unwrap();
    conformance(Backend::folder(dir.path()), "log").await;
}

type Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

/// A stand-in bucket: the same answers a bucket gives to the three requests the store makes.
/// It checks that requests are signed, not that the signature is right (the unit test in
/// `s3.rs` checks the signing against Amazon's published example).
async fn stand_in_bucket() -> String {
    async fn write(
        State(o): State<Objects>,
        Path(key): Path<String>,
        h: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        if !h.contains_key("authorization") || !h.contains_key("x-amz-content-sha256") {
            return StatusCode::FORBIDDEN;
        }
        let mut map = o.lock().unwrap();
        if h.get("if-none-match").is_some_and(|v| v == "*") && map.contains_key(&key) {
            return StatusCode::PRECONDITION_FAILED;
        }
        map.insert(key, body.to_vec());
        StatusCode::OK
    }
    async fn read(
        State(o): State<Objects>,
        Path(key): Path<String>,
    ) -> Result<Vec<u8>, StatusCode> {
        o.lock()
            .unwrap()
            .get(&key)
            .cloned()
            .ok_or(StatusCode::NOT_FOUND)
    }
    async fn remove(State(o): State<Objects>, Path(key): Path<String>) -> StatusCode {
        o.lock().unwrap().remove(&key);
        StatusCode::NO_CONTENT
    }
    let app = axum::Router::new()
        .route("/bucket/*key", put(write).get(read).delete(remove))
        .layer(axum::extract::DefaultBodyLimit::max(8 << 20))
        .with_state(Objects::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_s3_interface_against_a_stand_in_bucket() {
    let url = stand_in_bucket().await;
    let s3 = S3::new(&url, "bucket", "auto", "key", "secret", system_clock()).unwrap();
    conformance(Backend::S3(Arc::new(s3)), "log").await;
}

/// The same suite against a real bucket. Not run by default: it needs
/// `HAYSTASH_TEST_S3_ENDPOINT`, `HAYSTASH_TEST_S3_BUCKET`, `AWS_ACCESS_KEY_ID` and
/// `AWS_SECRET_ACCESS_KEY` (and `HAYSTASH_TEST_S3_REGION` if not `auto`).
/// `cargo test -p haystash-store --test backend -- --ignored`
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn the_s3_interface_against_a_real_bucket() {
    let env = |n: &str| std::env::var(n).unwrap_or_else(|_| panic!("{n} is not set"));
    let region = std::env::var("HAYSTASH_TEST_S3_REGION").unwrap_or_else(|_| "auto".into());
    let s3 = S3::new(
        &env("HAYSTASH_TEST_S3_ENDPOINT"),
        &env("HAYSTASH_TEST_S3_BUCKET"),
        &region,
        &env("AWS_ACCESS_KEY_ID"),
        &env("AWS_SECRET_ACCESS_KEY"),
        system_clock(),
    )
    .unwrap();
    let prefix = format!("conformance-{}", std::process::id());
    conformance(Backend::S3(Arc::new(s3)), &prefix).await;
}
