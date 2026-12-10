//! Attack tests for the anchor's order routes: only fresh requests signed by the coordinator
//! and addressed to this anchor are taken, each at most once.

use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_node::auth::{sign_request, AUTH_HEADER, FRESHNESS_MS};
use haystash_node::client::AnchorClient;
use haystash_node::test_util::{start_anchor_standalone, NodeOpts};
use haystash_node::wire::{routes, StoreOrder, StoreOutcome, StorePiece, KIND_STORE_ORDER};
use haystash_node::{Clock, ManualClock};
use haystash_pieces::coding::{cut, Code};
use haystash_pieces::{Bytes, PieceDescriptor};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn attack_anchor_orders_need_a_fresh_coordinator_signature() {
    let coord = SigningKey::generate();
    let clock = ManualClock::new(1_800_000_000_000);
    let mut opts = NodeOpts::new("op-x");
    opts.clock = clock.clone();
    let anchor = start_anchor_standalone(VerifyKey::from_bytes(coord.public()).unwrap(), opts)
        .await
        .unwrap();
    let url = anchor.url.clone().unwrap();
    let data: Vec<u8> = (0..20_000u32).map(|i| (i * 13) as u8).collect();
    let c = cut(&data, Code::DEFAULT).unwrap();
    let desc = PieceDescriptor {
        blind_id: haystash_pieces::blind_id(&c.layout.segment_hash),
        index: 2,
        root: c.layout.roots[2],
        piece_size: c.layout.piece_size,
    };
    let sp = StorePiece {
        order: Claim::sign(
            &coord,
            KIND_STORE_ORDER,
            &StoreOrder {
                node: anchor.id().into(),
                piece: desc,
                placed_epoch: 0,
                recut: None,
            },
        ),
        bytes: Bytes(c.pieces[2].clone()),
    };
    let body = serde_json::to_vec(&sp).unwrap();
    let http = haystash_core::tls::http_client_builder().build().unwrap();
    let send = |header: Option<String>| {
        let mut rb = http
            .post(format!("{url}{}", routes::ANCHOR_PIECES))
            .header("content-type", "application/json")
            .body(body.clone());
        if let Some(h) = header {
            rb = rb.header(AUTH_HEADER, h);
        }
        async move { rb.send().await.unwrap().status().as_u16() }
    };
    let now = clock.now_ms();
    let path = routes::ANCHOR_PIECES;
    // No signature, a stranger's signature, or one addressed to another node: refused.
    assert_eq!(send(None).await, 401);
    let stranger = SigningKey::generate();
    assert_eq!(
        send(Some(sign_request(
            &stranger,
            anchor.id(),
            "POST",
            path,
            &body,
            now
        )))
        .await,
        401
    );
    assert_eq!(
        send(Some(sign_request(
            &coord,
            "another-node",
            "POST",
            path,
            &body,
            now
        )))
        .await,
        401
    );
    // Stale.
    let old = sign_request(
        &coord,
        anchor.id(),
        "POST",
        path,
        &body,
        now - FRESHNESS_MS - 1,
    );
    assert_eq!(send(Some(old)).await, 401);
    // The real one is taken once; the same request again is a replay.
    let h = sign_request(&coord, anchor.id(), "POST", path, &body, now);
    assert_eq!(send(Some(h.clone())).await, 200);
    assert!(anchor.holds(&desc.blind_id, 2));
    assert_eq!(send(Some(h)).await, 401, "replay");
    // The coordinator's client signs each request afresh.
    let client = AnchorClient::new(url).with_auth(coord.clone(), clock.clone(), anchor.id());
    assert_eq!(
        client.store(&sp).await.unwrap().outcome,
        StoreOutcome::Stored
    );
}
