//! Story 5, nobody else can read: a marker written on the hotel's devices, and delivered by the
//! platform's booking fetcher, appears nowhere on the disks of the relays, the coordinator, any
//! storage node, the gate, the escrow or the platform's backend: not raw, not base64, not hex.
//! (Its own file because it also runs the demo platform backend.)

use haystash_demo_pms::testing;
use haystash_device::{DeviceNode, INBOX};
use haystash_devnet::{find_marker, Devnet};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::time::Duration;

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn sync_all(ds: &[&DeviceNode]) {
    for _ in 0..2 {
        for d in ds {
            d.sync().await.expect("sync");
        }
    }
}

// 5 -----------------------------------------------------------------------------------------------
// Nobody else can read: a marker written on a device (and delivered by the booking fetcher)
// appears nowhere on the disks of the relays, the coordinator, any storage node, the gate, the
// escrow or the platform's backend: not raw, not base64, not hex.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_else_can_read() {
    let dn = Devnet::start().await.unwrap();
    let marker = format!(
        "GUEST-{}",
        haystash_core::encoding::b64(&haystash_core::crypto::random::<9>())
            .replace(['-', '_'], "x")
    );

    // The platform's backend (the demo PMS) with its availability database, its gate and its
    // grant desk, on this network; the hotel enrols its first desk with it.
    let platform_dir = dn.tmp.path().join("pms-platform");
    std::fs::create_dir_all(&platform_dir).unwrap();
    let pms = testing::start_platform(
        &platform_dir,
        dn.relay_urls(),
        dn.coordinator_url(),
        Some(dn.escrow.url.clone()),
        &dn.net.platforms[0].id,
        dn.net.platforms[0].key.clone(),
        dn.device_clock(),
    )
    .await;
    let desk_dir = dn.dir("pms-desk");
    std::fs::create_dir_all(&desk_dir).unwrap();
    let desk =
        testing::enrol_first_device(&pms.url, "harbour-view", &desk_dir, dn.device_clock()).await;
    // A booking with the marker in the guest's details goes through the platform's fetcher.
    testing::book(&pms.url, "harbour-view", &marker).await;

    // The hotel's own devices write the marker in records too.
    let d = dn.space(2).await.unwrap();
    let (a, b) = (&d[0], &d[1]);
    let fetcher = dn.sender(a, &["booking"]).await.unwrap();
    dn.deliver(
        0,
        a.space(),
        &fetcher,
        "booking",
        json!({"guest": marker}).to_string().as_bytes(),
    )
    .await
    .unwrap();
    for i in 0..5 {
        a.put(
            "guests",
            &format!("g{i}"),
            obj(json!({"name": format!("{marker} {i}"), "notes": marker})),
        )
        .unwrap();
    }
    b.put(
        "notes",
        "n1",
        obj(json!({"text": format!("call {marker} back")})),
    )
    .unwrap();
    sync_all(&[a, b]).await;
    desk.sync().await.unwrap();
    assert!(desk
        .list(INBOX, None)
        .iter()
        .any(|(_, f)| Value::Object(f.clone()).to_string().contains(&marker)));
    // Everything goes to the hot and cold tiers: segments, pieces on anchors and light nodes,
    // a snapshot on the relays, audits.
    a.close_segment().await.unwrap().unwrap();
    b.close_segment().await.unwrap().unwrap();
    desk.close_segment().await.unwrap().unwrap();
    a.make_snapshot().await.unwrap();
    dn.settle().await;
    dn.advance_epoch().await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut dirs = dn.service_dirs();
    dirs.push(platform_dir.clone());
    let hits = find_marker(&dirs, &marker);
    assert!(hits.is_empty(), "the marker leaked: {hits:?}");
    let files: usize = dirs
        .iter()
        .map(|d| haystash_devnet::all_files(d).len())
        .sum();
    assert!(files > 50, "the scan covered the services' files ({files})");

    // The scan itself works: it finds the marker in what the device exports on purpose, and in
    // a base64 and a hex copy of it.
    let probe = dn.tmp.path().join("probe");
    std::fs::create_dir_all(&probe).unwrap();
    let export = serde_json::to_vec(&a.export()).unwrap();
    std::fs::write(probe.join("export.json"), &export).unwrap();
    std::fs::write(
        probe.join("export.b64"),
        haystash_core::encoding::b64(&export),
    )
    .unwrap();
    let hex: String = export.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(probe.join("export.hex"), hex).unwrap();
    let found: BTreeSet<&str> = find_marker(&[probe], &marker)
        .into_iter()
        .map(|h| h.1)
        .collect();
    assert!(
        found.contains("raw") && found.contains("base64url") && found.contains("hex"),
        "{found:?}"
    );
}
