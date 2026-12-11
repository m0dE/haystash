//! The stress test: a hotel run hard.
//!
//! Four front desks and two booking channels work at the same time against two copies of the
//! store over one folder of files. While they work: front desks restart from their files, a
//! copy of the store is stopped and started again and again, snapshots trim the log, a fifth
//! front desk joins, one is removed. Then everyone syncs, and:
//!
//! - every front desk holds the same hotel, byte for byte;
//! - no room is held by two bookings on the same night;
//! - every reservation a channel got a receipt for is there, once;
//! - every booking and payment written by a front desk that is still listed is there, once;
//! - no guest's name or address is in any file the store keeps.
//!
//! `HOTEL_STRESS=5 cargo test -p haystash-hotel --test stress -- --nocapture` runs it five
//! times as large.

use haystash_client::{Error, SigningKey};
use haystash_hotel::{Change, Channel, FrontDesk, Hotel, Reservation};
use haystash_store::test_util::{start_at, Running};
use haystash_store::{system_clock, Backend, Config};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const ROOMS: u32 = 12;
const DAYS: u32 = 45;
/// Every guest is called this, so the files can be searched for it.
const SURNAME: &str = "Featherstonehaugh";

struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn below(&mut self, n: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as u32
    }
}

async fn copy(addr: &str, files: &Path, key: &SigningKey) -> Running {
    start_at(
        addr,
        Backend::folder(files),
        key.clone(),
        Config::default(),
        system_clock(),
    )
    .await
}

/// What one front desk did, to check against the hotel at the end.
#[derive(Default)]
struct Did {
    booked: Vec<String>,
    paid: Vec<(String, i64)>,
    restarts: u32,
    snapshots: u32,
    removed: bool,
}

/// Sync, treating an unreachable store as "later". `Ok(false)` if this desk was removed.
async fn sync(desk: &mut FrontDesk) -> Result<bool, Error> {
    match desk.sync().await {
        Ok(_) | Err(Error::Offline(_)) => Ok(true),
        Err(Error::Removed) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A front desk at work: `steps` things done, syncing now and then.
async fn work(mut desk: FrontDesk, dir: PathBuf, n: u64, steps: u32) -> (Option<FrontDesk>, Did) {
    let mut rng = Rng::new(n + 1);
    let mut did = Did::default();
    for step in 0..steps {
        let known: Vec<String> = desk.hotel.bookings.keys().cloned().collect();
        let pick = |rng: &mut Rng| known[rng.below(known.len() as u32) as usize].clone();
        let change = match rng.below(100) {
            0..=44 => {
                let id = format!("desk{n}-{step}");
                let from = rng.below(DAYS);
                did.booked.push(id.clone());
                Some(Change::Book {
                    id,
                    guest: format!("Guest {n}-{step} {SURNAME}"),
                    email: format!("guest{step}@{}.example", SURNAME.to_lowercase()),
                    room: rng.below(ROOMS),
                    from,
                    to: from + 1 + rng.below(4),
                })
            }
            _ if known.is_empty() => None,
            45..=59 => Some(Change::Move {
                id: pick(&mut rng),
                room: rng.below(ROOMS),
            }),
            60..=69 => Some(Change::CheckIn { id: pick(&mut rng) }),
            70..=74 => Some(Change::CheckOut { id: pick(&mut rng) }),
            75..=79 => Some(Change::Cancel { id: pick(&mut rng) }),
            80..=92 => {
                let (id, cents) = (pick(&mut rng), 1 + rng.below(50_000) as i64);
                did.paid.push((id.clone(), cents));
                Some(Change::Pay { id, cents })
            }
            _ => Some(Change::Note {
                id: pick(&mut rng),
                text: format!("note {n}-{step}"),
            }),
        };
        if let Some(change) = change {
            desk.write(&change).expect("a change is saved");
        }
        match rng.below(20) {
            // The process dies and starts again from its files.
            0 => {
                drop(desk);
                desk = FrontDesk::open(&dir).unwrap().expect("its files are there");
                did.restarts += 1;
            }
            // Read, then die before applying anything.
            1 => {
                let _ = desk.dev.sync().await;
                drop(desk);
                desk = FrontDesk::open(&dir).unwrap().expect("its files are there");
                did.restarts += 1;
            }
            2 if n == 0 => {
                if desk.sync().await.is_ok() && desk.snapshot().await.is_ok() {
                    did.snapshots += 1;
                }
            }
            3..=9 => {}
            _ => match sync(&mut desk).await {
                Ok(true) => {}
                Ok(false) => {
                    did.removed = true;
                    return (None, did);
                }
                Err(e) => panic!("front desk {n}: {e}"),
            },
        }
        tokio::task::yield_now().await;
    }
    (Some(desk), did)
}

/// A channel at work: `count` reservations, each posted until the store gives a receipt, and
/// some of them posted again after that.
async fn sell(mut channel: Channel, name: &'static str, count: u32) -> Vec<String> {
    let mut rng = Rng::new(name.len() as u64 * 7919);
    let mut delivered = Vec::new();
    for i in 0..count {
        let from = rng.below(DAYS);
        let reservation = Reservation {
            reference: format!("{i}"),
            guest: format!("Web {name}-{i} {SURNAME}"),
            email: format!("web{i}@{}.example", SURNAME.to_lowercase()),
            from,
            to: from + 1 + rng.below(3),
        };
        let bytes = serde_json::to_vec(&reservation).unwrap();
        // Sealed once; the same sealed delivery is posted until it is taken.
        let sealed = loop {
            match channel.0.seal(&bytes).await {
                Ok(sealed) => break sealed,
                Err(Error::Offline(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(e) => panic!("channel {name}: {e}"),
            }
        };
        let repeats = 1 + rng.below(4) / 3;
        for _ in 0..repeats {
            loop {
                match channel.0.post(&sealed).await {
                    Ok(_) => break,
                    Err(Error::Offline(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
                    Err(e) => panic!("channel {name}: {e}"),
                }
            }
        }
        delivered.push(format!("{name}:{i}"));
    }
    delivered
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_hotel_stays_whole() {
    let scale: u32 = std::env::var("HOTEL_STRESS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let (steps, sold) = (120 * scale, 120 * scale);
    let started = Instant::now();
    let tmp = tempfile::tempdir().unwrap();
    let files = tmp.path().join("store");
    std::fs::create_dir_all(&files).unwrap();
    let key = SigningKey::generate();
    let first = copy("127.0.0.1:0", &files, &key).await;
    let second = copy("127.0.0.1:0", &files, &key).await;
    let (url_a, url_b) = (first.url.clone(), second.url.clone());
    let desk_dir = |n: usize| {
        let dir = tmp.path().join(format!("desk{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    };

    // The hotel, four front desks (two of them reaching the store through its second copy),
    // two channels.
    let (mut lobby, root) = FrontDesk::create(&desk_dir(0), &url_a, ROOMS)
        .await
        .unwrap();
    lobby.sync().await.unwrap();
    let mut desks = Vec::new();
    for n in 1..4 {
        let mut desk = lobby.admit(&desk_dir(n), n == 1).await.unwrap();
        desk.sync().await.unwrap();
        desks.push(desk);
    }
    let site = lobby.add_channel(&url_a, "site").await.unwrap();
    let agency = lobby.add_channel(&url_b, "agency").await.unwrap();
    let late_dir = desk_dir(4);
    let late = lobby.admit(&late_dir, false).await.unwrap();
    let leaving = desks[2].dev.id().to_string();

    // The second copy of the store goes down and comes back while everyone works.
    let done = Arc::new(AtomicBool::new(false));
    let flapping = {
        let (done, files, key) = (done.clone(), files.clone(), key.clone());
        let addr = url_b.trim_start_matches("http://").to_string();
        tokio::spawn(async move {
            let mut running = Some(second);
            let mut flaps = 0;
            while !done.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(150)).await;
                match running.take() {
                    Some(up) => up.stop().await,
                    None => running = Some(copy(&addr, &files, &key).await),
                }
                flaps += 1;
            }
            if running.is_none() {
                running = Some(copy(&addr, &files, &key).await);
            }
            (running.unwrap(), flaps)
        })
    };

    let mut working = Vec::new();
    for (i, desk) in desks.into_iter().enumerate() {
        let n = i + 1;
        working.push(tokio::spawn(work(desk, desk_dir(n), n as u64, steps)));
    }
    working.push(tokio::spawn(work(late, late_dir, 4, steps / 2)));
    let selling = [
        tokio::spawn(sell(site, "site", sold)),
        tokio::spawn(sell(agency, "agency", sold)),
    ];
    // The lobby works too, and part-way through removes a front desk.
    let lobby_dir = desk_dir(0);
    let half = work(lobby, lobby_dir.clone(), 0, steps / 2).await;
    let (mut lobby, mut lobby_did) = (half.0.unwrap(), half.1);
    loop {
        match lobby.dev.remove(&leaving).await {
            Ok(()) => break,
            Err(Error::Offline(_)) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(e) => panic!("removing a front desk: {e}"),
        }
    }
    let rest = work(lobby, lobby_dir, 0, steps / 2).await;
    let lobby = rest.0.unwrap();
    lobby_did.booked.extend(rest.1.booked);
    lobby_did.paid.extend(rest.1.paid);
    lobby_did.snapshots += rest.1.snapshots;
    lobby_did.restarts += rest.1.restarts;

    let mut all = vec![(lobby_did, true)];
    let mut left = Vec::new();
    for task in working {
        let (desk, did) = task.await.unwrap();
        let listed = desk.as_ref().is_some_and(|d| d.dev.id() != leaving);
        all.push((did, listed));
        left.extend(desk);
    }
    let mut delivered = Vec::new();
    for task in selling {
        delivered.extend(task.await.unwrap());
    }
    done.store(true, Ordering::SeqCst);
    let (second, flaps) = flapping.await.unwrap();

    // Everyone syncs until nothing moves. The removed desk finds out here if not before.
    let mut desks = vec![lobby];
    desks.extend(left);
    for _ in 0..3 {
        let mut i = 0;
        while i < desks.len() {
            match desks[i].sync().await {
                Ok(_) => i += 1,
                Err(Error::Removed) => {
                    assert_eq!(desks[i].dev.id(), leaving, "only the removed desk is out");
                    desks.remove(i);
                }
                Err(e) => panic!("the last sync: {e}"),
            }
        }
    }

    // Every front desk holds the same hotel.
    let hotel: Hotel = desks[0].hotel.clone();
    let same = serde_json::to_vec(&hotel).unwrap();
    for desk in &desks {
        assert!(desk.dev.unsent().is_empty(), "a change was left unsent");
        assert_eq!(
            serde_json::to_vec(&desk.hotel).unwrap(),
            same,
            "two front desks disagree"
        );
    }
    hotel.check().unwrap();
    assert_eq!(hotel.rooms, ROOMS);

    // Nothing lost, nothing twice.
    for id in &delivered {
        assert!(
            hotel.bookings.contains_key(id),
            "a delivered reservation is missing: {id}"
        );
    }
    let from_channels = hotel.bookings.keys().filter(|id| id.contains(':')).count();
    assert_eq!(from_channels, delivered.len());
    let mut expected_paid = std::collections::BTreeMap::<String, i64>::new();
    let (mut restarts, mut snapshots, mut written) = (0, 0, 0);
    for (did, listed) in &all {
        restarts += did.restarts;
        snapshots += did.snapshots;
        if !listed {
            continue; // what a removed desk had not sent is allowed to be gone
        }
        written += did.booked.len() + did.paid.len();
        for id in &did.booked {
            assert!(
                hotel.bookings.contains_key(id),
                "a booking is missing: {id}"
            );
        }
        for (id, cents) in &did.paid {
            *expected_paid.entry(id.clone()).or_default() += cents;
        }
    }
    if all.iter().all(|(_, listed)| *listed) {
        for (id, b) in &hotel.bookings {
            assert_eq!(
                b.paid_cents,
                expected_paid.get(id).copied().unwrap_or(0),
                "{id}"
            );
        }
    } else {
        for (id, cents) in &expected_paid {
            assert!(
                hotel.bookings[id].paid_cents >= *cents,
                "a payment is missing on {id}"
            );
        }
    }

    // A front desk that starts from nothing but the root key sees the same hotel.
    let fresh_dir = tmp.path().join("fresh");
    std::fs::create_dir_all(&fresh_dir).unwrap();
    let mut fresh = FrontDesk::recover(&root, &fresh_dir, &url_a).await.unwrap();
    fresh.sync().await.unwrap();
    assert_eq!(serde_json::to_vec(&fresh.hotel).unwrap().len(), same.len());
    assert_eq!(fresh.hotel.bookings, hotel.bookings);

    // The store's files hold no guest.
    let mut stored = Vec::new();
    files_under(&files, &mut stored);
    let (mut bytes, needle) = (0usize, SURNAME.as_bytes());
    let lower = SURNAME.to_lowercase();
    for path in &stored {
        let content = std::fs::read(path).unwrap();
        bytes += content.len();
        let found = |n: &[u8]| content.windows(n.len()).any(|w| w == n);
        assert!(
            !found(needle) && !found(lower.as_bytes()),
            "a guest in {path:?}"
        );
    }

    let end = first.store.status(&desks[0].dev.log()).await.unwrap();
    println!(
        "{} entries in {:.1}s: {} bookings ({} without a room), {} changes by listed desks, \
         {} deliveries, {} restarts, {} snapshots (trimmed to {}), {} store stops and starts, \
         {} store files, {} KB",
        end.position,
        started.elapsed().as_secs_f32(),
        hotel.bookings.len(),
        hotel.unassigned().count(),
        written,
        delivered.len(),
        restarts,
        snapshots,
        end.trimmed_to,
        flaps,
        stored.len(),
        bytes / 1024,
    );
    assert!(
        snapshots > 0 && restarts > 0 && flaps > 0,
        "the test must exercise all three"
    );
    drop(second);
}
