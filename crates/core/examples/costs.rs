//! Per-write CPU cost breakdown: `cargo run --release -p haystash-core --example costs`
use haystash_core::audit::issue_receipts;
use haystash_core::crypto::SigningKey;
use haystash_core::{Claim, DocChange, HybridClock, Replica, StreamKeys};
use std::time::Instant;

fn main() {
    let n = 400;
    let keys = StreamKeys::generate();
    let node = SigningKey::generate();
    let node_vk = haystash_core::crypto::VerifyKey::from_bytes(node.public()).unwrap();
    let mut r = Replica::new(keys.clone());
    let mut c = HybridClock::random();
    let t = Instant::now();
    let ops: Vec<Claim> = (0..n)
        .map(|i| {
            r.change(
                &mut c,
                None,
                vec![DocChange::set(
                    "t",
                    &format!("d{i}"),
                    [("v".to_string(), serde_json::json!("x".repeat(200)))],
                )],
            )
            .unwrap()
        })
        .collect();
    let client_write = t.elapsed() / n;
    let t = Instant::now();
    for rc in &ops {
        haystash_core::stream::check_op(rc, keys.verify_key()).unwrap();
    }
    let node_verify = t.elapsed() / n;
    let t = Instant::now();
    for op in &ops {
        let _ = op.id();
    }
    println!("claim id {:?}", t.elapsed() / n);
    let t = Instant::now();
    for op in &ops {
        let _: haystash_core::stream::OpBody = op.open("op", keys.verify_key()).unwrap();
    }
    println!("open op again {:?}", t.elapsed() / n);
    let t = Instant::now();
    let leaves: Vec<(String, Vec<String>)> = ops
        .iter()
        .map(|o| (keys.id.clone(), vec![o.id()]))
        .collect();
    let rcs: Vec<_> = leaves
        .chunks(64)
        .flat_map(|b| issue_receipts(&node, b, 1))
        .collect(); // a busy node batches ~64 pushes
    let node_receipt = t.elapsed() / n;
    let t = Instant::now();
    for rc in &rcs {
        rc.verify(&node_vk).unwrap();
    }
    let client_receipt = t.elapsed() / n;
    let t = Instant::now();
    for op in &ops {
        let s = serde_json::to_vec(op).unwrap();
        let _: Claim = serde_json::from_slice(&s).unwrap();
    }
    let json = t.elapsed() / n;
    let mut fresh = Replica::new(keys.clone());
    let t = Instant::now();
    for op in &ops {
        fresh.ingest(op.clone()).unwrap();
    }
    let reader = t.elapsed() / n;
    println!("client write (encrypt + hybrid sign) {client_write:?}\nnode Rule N (hybrid verify)          {node_verify:?}\nnode receipt (one hybrid sign per batch of 64) {node_receipt:?}\nclient receipt check (hybrid verify) {client_receipt:?}\nJSON roundtrip of one op             {json:?}\nreader Rule R (verify + decrypt)     {reader:?}\nop size on the wire: {} bytes", serde_json::to_vec(&ops[0]).unwrap().len());
}
