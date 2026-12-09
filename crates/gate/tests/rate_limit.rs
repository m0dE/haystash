//! The gate's per-client rate limit against a real gate on a random port: behind a trusted
//! proxy only the entry the proxy appended to `x-forwarded-for` counts (SPEC §1).

mod common;

use common::TestGate;
use haystash_gate::{GateConfig, GateOptions};

async fn start(rate_per_sec: f64, trust_forwarded: bool) -> TestGate {
    let config = |cfg| GateConfig {
        rate_per_sec,
        trust_forwarded,
        ..cfg
    };
    TestGate::start_with(config, GateOptions::default()).await
}

/// How many of `n` back-to-back `/info` requests are served, each sent with `xff(i)`.
async fn served(g: &TestGate, n: usize, xff: impl Fn(usize) -> Option<String>) -> usize {
    let mut ok = 0;
    for i in 0..n {
        let mut req = g.http.get(format!("{}/info", g.base));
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
