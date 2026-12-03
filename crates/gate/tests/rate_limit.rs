//! The gate's per-client rate limit against a real gate on a random port: behind a trusted
//! proxy only the entry the proxy appended to `x-forwarded-for` counts (SPEC §1).

use haystash_core::crypto;
use haystash_core::encoding::b64;
use haystash_gate::{Gate, GateConfig};
use std::net::SocketAddr;

struct TestGate {
    base: String,
    dir: std::path::PathBuf,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start(rate_per_sec: f64, trust_forwarded: bool) -> TestGate {
    let dir = std::env::temp_dir().join(format!("gate-rate-{}", b64(&crypto::random::<9>())));
    std::fs::create_dir_all(&dir).unwrap();
    let gate = Gate::open(GateConfig {
        db_path: dir.join("gate.db"),
        master_key: crypto::random::<32>(),
        admin_token: "admin-token".into(),
        services: vec![],
        witnesses: vec![],
        rate_per_sec,
        trust_forwarded,
        max_deletes_ceiling: 20,
    })
    .unwrap();
    let app = axum::Router::new().nest("/gate/v1", gate.router());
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
    TestGate { base, dir, server }
}

/// How many of `n` back-to-back `/info` requests are served, each sent with `xff(i)`.
async fn served(g: &TestGate, n: usize, xff: impl Fn(usize) -> Option<String>) -> usize {
    let http = reqwest::Client::new();
    let mut ok = 0;
    for i in 0..n {
        let mut req = http.get(format!("{}/info", g.base));
        if let Some(v) = xff(i) {
            req = req.header("x-forwarded-for", v);
        }
        match req.send().await.unwrap().status().as_u16() {
            200 => ok += 1,
            429 => {}
            s => panic!("unexpected status {s}"),
        }
    }
    ok
}

#[tokio::test]
async fn a_client_cannot_pick_its_own_address_with_a_forged_first_entry() {
    // Rate 2/s, burst 4: 20 quick requests from one client get about 4 through.
    let g = start(2.0, true).await;
    let ok = served(&g, 20, |i| Some(format!("192.0.2.{i}, 203.0.113.9"))).await;
    assert!(
        ok <= 6,
        "{ok} of 20 served: the forged first entry was counted"
    );
}

#[tokio::test]
async fn without_a_trusted_proxy_the_header_is_ignored() {
    let g = start(2.0, false).await;
    let ok = served(&g, 20, |i| Some(format!("192.0.2.{i}"))).await;
    assert!(ok <= 6, "{ok} of 20 served");
}

#[tokio::test]
async fn distinct_proxy_added_addresses_have_their_own_buckets() {
    let g = start(2.0, true).await;
    let ok = served(&g, 20, |i| Some(format!("198.51.100.1, 192.0.2.{i}"))).await;
    assert_eq!(ok, 20);
}
