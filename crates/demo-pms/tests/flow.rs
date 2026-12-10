//! The overview's example end to end, in-process against the devnet: a booking arrives while
//! the property is offline, availability changes at once, the front desks come online and get
//! it, a room assigned on one shows on the other, and the platform's disk holds no guest detail.

use haystash_demo_pms::{testing, Frontdesk, FrontdeskConfig, SAMPLE_PROPERTY};
use haystash_devnet::{find_marker, Devnet};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

const MARKER: &str = "GUEST-MARKER-5c1e7a";

fn desk_cfg(dn: &Devnet, dir: &Path, platform: &str, join: Option<&str>) -> FrontdeskConfig {
    let mut c = FrontdeskConfig::new(dir, platform, SAMPLE_PROPERTY, dn.device_clock());
    c.long_poll_ms = 1_000;
    c.join_from = join.map(String::from);
    c
}

async fn launch(cfg: FrontdeskConfig) -> Frontdesk {
    let fd = Frontdesk::launch(cfg).await.unwrap();
    fd.wait_ready(Duration::from_secs(60)).await.unwrap();
    fd
}

async fn get(url: &str) -> Value {
    let r = haystash_demo_pms::frontdesk::client()
        .get(url)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{url}: {}", r.status());
    r.json().await.unwrap()
}

async fn post(url: &str, body: Value) -> (u16, Value) {
    let r = haystash_demo_pms::frontdesk::client()
        .post(url)
        .json(&body)
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// Poll a front desk's bookings until `pred` holds for booking `r`.
async fn wait_booking(fd: &Frontdesk, r: &str, pred: impl Fn(&Value) -> bool) -> Value {
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let v = get(&format!("{}/api/bookings", fd.url())).await;
        if let Some(b) = v["bookings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["ref"] == r)
        {
            if pred(b) {
                return b.clone();
            }
        }
        assert!(
            tokio::time::Instant::now() < end,
            "booking {r} not as expected at {}: {v}",
            fd.url()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn available(v: &Value, room_type: &str) -> Value {
    v["room_types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["room_type"] == room_type)
        .unwrap()["available"]
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn booking_while_offline_reaches_both_desks_and_the_platform_keeps_no_guest_details() {
    let dn = Devnet::start().await.unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let pdir = tmp.path().join("platform");
    let pms = testing::start_platform(
        &pdir,
        dn.relay_urls(),
        dn.coordinator_url(),
        Some(dn.escrow.url.clone()),
        &dn.net.platforms[0].id,
        dn.net.platforms[0].key.clone(),
        dn.device_clock(),
    )
    .await;
    let p = pms.url.clone();
    let book_url = format!("{p}/mock/channel/book");
    let booking = |room_type: &str, from: &str, to: &str| {
        json!({"property": SAMPLE_PROPERTY, "room_type": room_type, "from": from, "to": to,
               "guest": testing::guest(MARKER)})
    };

    // Before any device enrolled: refused, nothing taken.
    let (s, _) = post(&book_url, booking("double", "2030-03-14", "2030-03-16")).await;
    assert_eq!(s, 409);

    // First front desk creates the space and enrols; the second joins through it.
    let (da, db) = (tmp.path().join("desk-a"), tmp.path().join("desk-b"));
    let a = launch(desk_cfg(&dn, &da, &p, None)).await;
    let b = launch(desk_cfg(&dn, &db, &p, Some(a.url()))).await;
    let members = get(&format!("{}/api/members", a.url())).await;
    assert_eq!(members["devices"].as_array().unwrap().len(), 2, "{members}");
    assert_eq!(members["senders"].as_array().unwrap().len(), 1);

    // The property goes offline; a guest books through the channel manager.
    a.stop();
    b.stop();
    let booked = testing::book(&p, SAMPLE_PROPERTY, MARKER).await;
    let r = booked["ref"].as_str().unwrap().to_string();
    assert!(booked["position"].is_u64(), "{booked}");
    assert!(!booked.to_string().contains(MARKER));
    let av = get(&format!(
        "{p}/availability/{SAMPLE_PROPERTY}?from=2030-03-13&nights=4"
    ))
    .await;
    assert_eq!(available(&av, "double"), json!([5, 4, 4, 5]));
    // The one suite: a second overlapping booking is refused.
    let (s, _) = post(&book_url, booking("suite", "2030-03-14", "2030-03-15")).await;
    assert_eq!(s, 200);
    let (s, v) = post(&book_url, booking("suite", "2030-03-14", "2030-03-16")).await;
    assert_eq!(s, 409, "{v}");
    assert!(!v.to_string().contains(MARKER));

    // The property comes online: both desks get the booking.
    let a = launch(desk_cfg(&dn, &da, &p, None)).await;
    let b = launch(desk_cfg(&dn, &db, &p, None)).await;
    let on_a = wait_booking(&a, &r, |_| true).await;
    assert_eq!(on_a["guest"]["name"], format!("Ada Lovelace {MARKER}"));
    assert_eq!(on_a["from"], "2030-03-14");
    wait_booking(&b, &r, |_| true).await;

    // A room assigned on one desk shows on the other; the platform hears the room status only.
    let (s, v) = post(
        &format!("{}/api/bookings/{r}/assign", a.url()),
        json!({"room": "204"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = post(
        &format!("{}/api/bookings/{r}/note", a.url()),
        json!({"notes": "prefers the sea view"}),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let on_b = wait_booking(&b, &r, |b| b["room"] == "204" && b["notes"].is_string()).await;
    assert_eq!(on_b["status"], "room assigned");
    let (s, v) = post(&format!("{}/api/bookings/{r}/checkin", b.url()), json!({})).await;
    assert_eq!(s, 200, "{v}");
    wait_booking(&a, &r, |b| b["status"] == "checked in").await;
    // The booking stayed one record (no second create overwrote room, notes or status).
    let all = get(&format!("{}/api/bookings", a.url())).await;
    assert_eq!(
        all["bookings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["ref"] == r)
            .count(),
        1
    );
    // Local search finds it by the guest's email.
    let found = get(&format!("{}/api/bookings?q=ada.{MARKER}", b.url())).await;
    assert!(found["bookings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|b| b["ref"] == r));
    let none = get(&format!("{}/api/bookings?q=nobody-by-this-name", b.url())).await;
    assert!(none["bookings"].as_array().unwrap().is_empty());

    // A walk-in: the platform takes a twin for the dates, the guest stays local.
    let (s, v) = post(
        &format!("{}/api/walkins", b.url()),
        json!({"room_type": "twin", "from": "2030-03-14", "to": "2030-03-15", "room": "101",
               "guest": {"name": format!("Walk In {MARKER}")}}),
    )
    .await;
    assert_eq!(s, 200, "{v}");

    let about = get(&format!("{}/api/platform", a.url())).await;
    let rooms = about["rooms"].to_string();
    assert!(
        rooms.contains("204") && rooms.contains("occupied"),
        "{about}"
    );
    assert_eq!(about["emails_sent"], 2);
    assert_eq!(
        available(&about["availability"], "twin")
            .as_array()
            .unwrap()[0],
        2
    );
    assert!(!about.to_string().contains(MARKER));

    // No guest detail on the platform's disk (SQLite files, keys, log), in any encoding.
    let hits = find_marker(std::slice::from_ref(&pdir), MARKER);
    assert!(
        hits.is_empty(),
        "guest marker on the platform's disk: {hits:?}"
    );
    let log = std::fs::read_to_string(pdir.join("platform.log")).unwrap();
    assert!(log.contains(&r) && log.contains(SAMPLE_PROPERTY), "{log}");
    // The same scan does find the marker where it belongs: the front desk's bookings.
    let scan = tmp.path().join("scan");
    std::fs::create_dir_all(&scan).unwrap();
    std::fs::write(scan.join("bookings.json"), all.to_string()).unwrap();
    assert!(!find_marker(&[scan], MARKER).is_empty());

    a.stop();
    b.stop();
}
