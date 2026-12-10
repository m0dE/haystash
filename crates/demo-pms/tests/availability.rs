//! Double-booking protection in the availability database, directly and over HTTP.

use haystash_core::crypto::SigningKey;
use haystash_demo_pms::avail::{Avail, AvailError, RoomType, Stay};
use haystash_demo_pms::util::parse_date;
use haystash_demo_pms::{Platform, PlatformConfig};
use serde_json::{json, Value};
use std::sync::{Arc, Barrier};

fn stay(t: &str, from: &str, to: &str) -> Stay {
    Stay {
        room_type: t.into(),
        from: parse_date(from).unwrap(),
        to: parse_date(to).unwrap(),
    }
}

fn one_room() -> Avail {
    let a = Avail::open(None).unwrap();
    a.seed_property(
        "p",
        "Test",
        &[RoomType {
            room_type: "single".into(),
            total: 1,
            price_cents: 5_000,
        }],
    )
    .unwrap();
    a
}

#[test]
fn overlapping_stays_are_refused_and_adjacent_ones_accepted() {
    let a = one_room();
    a.reserve("p", &[stay("single", "2030-05-10", "2030-05-12")])
        .unwrap();
    // Overlaps the night of the 11th.
    assert!(matches!(
        a.reserve("p", &[stay("single", "2030-05-11", "2030-05-13")]),
        Err(AvailError::Full { .. })
    ));
    assert!(matches!(
        a.reserve("p", &[stay("single", "2030-05-09", "2030-05-11")]),
        Err(AvailError::Full { .. })
    ));
    // Arrives the day the first guest leaves; leaves the day the first arrives.
    a.reserve("p", &[stay("single", "2030-05-12", "2030-05-14")])
        .unwrap();
    a.reserve("p", &[stay("single", "2030-05-08", "2030-05-10")])
        .unwrap();
    // A refused multi-stay request takes nothing (all or nothing).
    assert!(a
        .reserve(
            "p",
            &[
                stay("single", "2030-06-01", "2030-06-02"),
                stay("single", "2030-05-10", "2030-05-11"),
            ],
        )
        .is_err());
    a.reserve("p", &[stay("single", "2030-06-01", "2030-06-02")])
        .unwrap();
    // Releasing gives the nights back.
    a.release("p", &stay("single", "2030-05-10", "2030-05-12"))
        .unwrap();
    a.reserve("p", &[stay("single", "2030-05-11", "2030-05-12")])
        .unwrap();
    // Unknown things and bad dates.
    assert_eq!(
        a.reserve("p", &[stay("double", "2030-05-10", "2030-05-11")]),
        Err(AvailError::UnknownRoomType("double".into()))
    );
    assert_eq!(
        a.reserve("q", &[stay("single", "2030-05-10", "2030-05-11")]),
        Err(AvailError::UnknownProperty)
    );
    assert!(matches!(
        a.reserve("p", &[stay("single", "2030-05-10", "2030-05-10")]),
        Err(AvailError::BadDates(_))
    ));
}

#[test]
fn concurrent_bookings_take_exactly_the_rooms_there_are() {
    let dir = tempfile::tempdir().unwrap();
    let a = Arc::new(Avail::open(Some(&dir.path().join("a.sqlite"))).unwrap());
    a.seed_sample().unwrap();
    let n = 12;
    let gate = Arc::new(Barrier::new(n));
    let handles: Vec<_> = (0..n)
        .map(|_| {
            let (a, gate) = (a.clone(), gate.clone());
            std::thread::spawn(move || {
                gate.wait();
                a.reserve("harbour-view", &[stay("twin", "2030-07-01", "2030-07-04")])
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 3);
    assert!(results
        .iter()
        .filter_map(|r| r.as_ref().err())
        .all(|e| matches!(e, AvailError::Full { .. })));
    let v = a
        .availability("harbour-view", parse_date("2030-06-30").unwrap(), 5)
        .unwrap();
    let twin = v["room_types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["room_type"] == "twin")
        .unwrap();
    assert_eq!(twin["available"], json!([3, 0, 0, 0, 3]));
}

/// Over HTTP: concurrent walk-ins on a 3-room type, and a booking for a property that has not
/// enrolled. Neither needs a relay, so the platform runs without a network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_walk_ins_over_http_and_unenrolled_property() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = PlatformConfig {
        data: dir.path().to_path_buf(),
        relays: vec!["http://127.0.0.1:9".into()],
        coordinator: "http://127.0.0.1:9".into(),
        escrow: None,
        platform_id: "plat-test".into(),
        platform_key: SigningKey::generate(),
        admin_token: Some("t".into()),
        enroll_token: None,
        escrow_enroll_token: None,
        clock: Arc::new(haystash_relay::SystemClock),
    };
    let (_p, url, _task) = Platform::serve(cfg, "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let http = haystash_demo_pms::frontdesk::client();
    let tries = (0..8).map(|_| {
        let (http, url) = (http.clone(), url.clone());
        tokio::spawn(async move {
            http.post(format!("{url}/open/harbour-view/rooms"))
                .json(&json!({"walk_ins": [{"room_type": "twin", "from": "2030-08-01", "to": "2030-08-03"}]}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        })
    });
    let mut codes = vec![];
    for t in tries {
        codes.push(t.await.unwrap());
    }
    codes.sort();
    assert_eq!(codes, vec![200, 200, 200, 409, 409, 409, 409, 409]);

    let r = http
        .post(format!("{url}/mock/channel/book"))
        .json(
            &json!({"property": "harbour-view", "room_type": "double", "from": "2030-08-01",
                      "to": "2030-08-02", "guest": {"name": "SECRET-NAME-91"}}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 409);
    let body: Value = r.json().await.unwrap();
    assert!(!body.to_string().contains("SECRET-NAME-91"));
    // A malformed booking is refused without echoing what was sent.
    let r = http
        .post(format!("{url}/mock/channel/book"))
        .header("content-type", "application/json")
        .body(r#"{"property": "harbour-view", "guest": "SECRET-NAME-92", "from": 3}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert!(!r.text().await.unwrap().contains("SECRET-NAME-92"));
    // Availability did not move for the refused booking.
    let v: Value = http
        .get(format!(
            "{url}/availability/harbour-view?from=2030-08-01&nights=2"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let twin = &v["room_types"][0];
    assert_eq!(twin["room_type"], "twin");
    assert_eq!(twin["available"], json!([0, 0]));
    assert_eq!(v["room_types"][1]["available"], json!([5, 5]));
}
