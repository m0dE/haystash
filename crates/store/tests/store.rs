//! The store: receipts, refusals, crashes, two copies at once, trimming, limits.

mod common;
use common::*;
use haystash_core::crypto::{key_id, sha256, SigningKey, VerifyKey};
use haystash_log::auth;
use haystash_log::entry::{entry_id, Op};
use haystash_log::keys;
use haystash_log::state::Reason;
use haystash_log::{ChainRef, H32};
use haystash_store::backend::{Faulty, Memory};
use haystash_store::{system_clock, Backend, Config, Refusal, Store};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn an_entry_gets_one_position_and_a_receipt() {
    let s = store(Backend::memory());
    let w = World::created(&s).await;
    let entry = w.data(&s, b"one").await;
    let receipt = s.append(&w.log, entry.clone()).await.unwrap();
    let key = VerifyKey::from_bytes(s.public_key()).unwrap();
    let r = auth::verify_receipt(&receipt, &key).unwrap();
    assert_eq!(
        (r.log, r.position, r.entry),
        (w.log, 2, entry_id(&entry).unwrap())
    );

    // The same entry again: the first receipt's position, and nothing new in the log.
    let again = auth::verify_receipt(&s.append(&w.log, entry).await.unwrap(), &key).unwrap();
    assert_eq!((again.position, again.head), (r.position, r.head));
    assert_eq!(s.status(&w.log).await.unwrap().position, 2);
    // Creating the same log again changes nothing either.
    s.create(w.genesis.clone(), None).await.unwrap();

    let (state, records) = verified(&s, &w.log).await;
    assert_eq!((records.len(), state.chain_ref().head), (2, r.head));
}

#[tokio::test]
async fn the_store_refuses_what_the_rules_refuse() {
    let s = store(Backend::memory());
    let w = World::created(&s).await;
    let stranger = World::new();
    let seen = w.seen(&s).await;
    let by_stranger = keys::data(
        &stranger.dev.signing,
        &stranger.ring,
        &w.log,
        0,
        seen,
        1,
        b"x",
    )
    .unwrap();
    assert!(matches!(
        s.append(&w.log, by_stranger).await,
        Err(Refusal::Rule(Reason::UnknownSigner))
    ));
    // What a device says it saw has to be what the log held.
    let lying = w.data_at(
        ChainRef {
            position: 1,
            head: H32([3; 32]),
        },
        b"x",
    );
    assert!(matches!(
        s.append(&w.log, lying).await,
        Err(Refusal::Bad(_))
    ));
    assert!(matches!(
        s.append(&H32([1; 32]), w.data_at(seen, b"x")).await,
        Err(Refusal::NoLog)
    ));
    assert_eq!(s.status(&w.log).await.unwrap().position, 1);
}

/// Run `steps` appends against a backend that fails at operation `fail_at`. Whenever a call
/// fails, a new store starts on the same objects (a restart) and the same entry is sent again.
async fn crash_run(fail_at: i64, after_effect: bool) -> (Arc<Store>, World, Vec<H32>) {
    let objects = Memory::default();
    let faulty = Backend::Faulty(Faulty::new(
        Backend::Memory(objects.clone()),
        fail_at,
        after_effect,
    ));
    let key = SigningKey::generate();
    let open = |b: Backend| {
        Store::new(
            b,
            SigningKey::from_seed(&key.seed()),
            Config::default(),
            system_clock(),
        )
    };
    let mut s = open(faulty);
    let w = World::new();
    if s.create(w.genesis.clone(), None).await.is_err() {
        s = open(Backend::Memory(objects.clone()));
        s.create(w.genesis.clone(), None).await.unwrap();
    }
    let sender = SigningKey::generate();
    let mut ids = Vec::new();
    for step in 0..6u8 {
        // A device's entry has to name what the device saw, so it is built per attempt from
        // the status; a delivery (odd steps) is the same bytes on every attempt.
        let mut fixed = None;
        loop {
            let entry = match (step, fixed.clone()) {
                (_, Some(e)) => e,
                (0, None) => {
                    let Ok(st) = s.status(&w.log).await else {
                        s = open(Backend::Memory(objects.clone()));
                        continue;
                    };
                    keys::control(
                        &w.dev.signing,
                        &w.log,
                        &w.log,
                        Some(ChainRef {
                            position: st.position,
                            head: st.head,
                        }),
                        vec![World::sender_op(&sender, 100)],
                    )
                }
                (n, None) if n % 2 == 1 => {
                    let box_pub = {
                        let (state, _) =
                            verified(&open(Backend::Memory(objects.clone())), &w.log).await;
                        state.box_pub(0).unwrap().to_vec()
                    };
                    keys::delivery(&sender, &w.log, 0, &box_pub, &[n]).unwrap()
                }
                (n, None) => {
                    let Ok(st) = s.status(&w.log).await else {
                        s = open(Backend::Memory(objects.clone()));
                        continue;
                    };
                    w.data_at(
                        ChainRef {
                            position: st.position,
                            head: st.head,
                        },
                        &[n],
                    )
                }
            };
            fixed = Some(entry.clone());
            match s.append(&w.log, entry.clone()).await {
                Ok(_) => {
                    ids.push(entry_id(&entry).unwrap());
                    break;
                }
                Err(Refusal::Storage(_)) => s = open(Backend::Memory(objects.clone())),
                Err(other) => panic!("step {step}: {other}"),
            }
        }
    }
    (open(Backend::Memory(objects)), w, ids)
}

#[tokio::test]
async fn a_crash_at_any_step_leaves_a_log_that_checks() {
    for after_effect in [false, true] {
        // Far more operations than a clean run makes, so every one gets its turn to fail.
        for fail_at in 1..=40 {
            let (s, w, ids) = crash_run(fail_at, after_effect).await;
            let (state, records) = verified(&s, &w.log).await;
            // Every entry is there exactly once, in the order it was sent.
            let got: Vec<H32> = records[1..]
                .iter()
                .map(|r| entry_id(&r.entry).unwrap())
                .collect();
            assert_eq!(got, ids, "fail_at {fail_at}, after_effect {after_effect}");
            assert_eq!(state.position(), 7);
            // And the index is whole: sending any of them again appends nothing.
            for rec in &records[1..] {
                s.append(&w.log, rec.entry.clone()).await.unwrap();
            }
            assert_eq!(s.status(&w.log).await.unwrap().position, 7);
        }
    }
}

async fn race(backend: Backend) {
    let key = SigningKey::generate();
    let open = || {
        Store::new(
            backend.clone(),
            SigningKey::from_seed(&key.seed()),
            Config::default(),
            system_clock(),
        )
    };
    let (a, b) = (open(), open());
    let w = World::created(&a).await;
    let sender = SigningKey::generate();
    a.append(
        &w.log,
        w.control(&a, w.log, vec![World::sender_op(&sender, 10_000)])
            .await,
    )
    .await
    .unwrap();
    let box_pub = verified(&a, &w.log).await.0.box_pub(0).unwrap().to_vec();

    // Two copies of the store, the same objects, forty deliveries at once.
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..40u8 {
        let store = if n % 2 == 0 { a.clone() } else { b.clone() };
        let entry = keys::delivery(&sender, &w.log, 0, &box_pub, &[n]).unwrap();
        let log = w.log;
        tasks.spawn(async move { store.append(&log, entry).await.map(|_| ()) });
    }
    while let Some(done) = tasks.join_next().await {
        done.unwrap().unwrap();
    }
    // Whichever copy is asked, the log is one line: 42 positions, no two entries sharing one.
    for s in [open(), a, b] {
        let (state, records) = verified(&s, &w.log).await;
        assert_eq!(state.position(), 42);
        let mut ids: Vec<H32> = records
            .iter()
            .map(|r| entry_id(&r.entry).unwrap())
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 42);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_copies_of_the_store_never_hand_out_the_same_position() {
    race(Backend::memory()).await;
    let dir = tempfile::tempdir().unwrap();
    race(Backend::folder(dir.path())).await;
}

#[tokio::test]
async fn a_log_survives_a_restart_on_a_folder() {
    let dir = tempfile::tempdir().unwrap();
    let w = {
        let s = store(Backend::folder(dir.path()));
        let w = World::created(&s).await;
        for n in 0..5u8 {
            s.append(&w.log, w.data(&s, &[n]).await).await.unwrap();
        }
        w
    };
    let s = store(Backend::folder(dir.path()));
    assert_eq!(s.status(&w.log).await.unwrap().position, 6);
    s.append(&w.log, w.data(&s, b"after").await).await.unwrap();
    assert_eq!(verified(&s, &w.log).await.0.position(), 7);
    // No stray temporary files are left beside the records.
    let stray = std::fs::read_dir(dir.path().join(w.log.to_string()).join("e"))
        .unwrap()
        .filter(|f| {
            f.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with('.')
        })
        .count();
    assert_eq!(stray, 0);
}

#[tokio::test]
async fn trimming_deletes_the_data_keeps_the_control_line_and_says_so() {
    let objects = Memory::default();
    let s = store(Backend::Memory(objects.clone()));
    let w = World::created(&s).await;
    assert!(matches!(s.trim(&w.log, 1).await, Err(Refusal::Bad(_))));

    s.append(&w.log, w.data(&s, b"guest: Ada Lovelace").await)
        .await
        .unwrap();
    let sender = SigningKey::generate();
    let control = w
        .control(&s, w.log, vec![World::sender_op(&sender, 10)])
        .await;
    s.append(&w.log, control.clone()).await.unwrap();
    s.append(&w.log, w.data(&s, b"guest: Alan Turing").await)
        .await
        .unwrap();

    // A snapshot of the state at position 4, then two more changes.
    let at = w.seen(&s).await;
    let (blob, sealed) = w.ring.seal_blob(&w.log, 0, b"state at 4").unwrap();
    s.put_blob(&w.log, &blob, sealed).await.unwrap();
    let marker = keys::snapshot(
        &w.dev.signing,
        &w.log,
        0,
        at,
        entry_id(&control).unwrap(),
        blob,
    );
    s.append(&w.log, marker).await.unwrap();
    s.append(&w.log, w.data(&s, b"later").await).await.unwrap();

    assert!(matches!(s.trim(&w.log, 5).await, Err(Refusal::Bad(_))));
    let status = s.trim(&w.log, 4).await.unwrap();
    assert_eq!((status.trimmed_to, status.position), (4, 6));
    assert_eq!(status.snapshot.unwrap().covers, 4);

    // Positions 2 and 4 (changes) hold only a marker now; 1 and 3 (control) remain.
    let left: Vec<u64> = {
        let map = objects.0.lock().unwrap();
        map.iter()
            .filter(|(k, v)| k.contains("/e/") && !v.starts_with(b"trimmed"))
            .map(|(k, _)| k.rsplit('/').next().unwrap().parse().unwrap())
            .collect()
    };
    assert_eq!(left, vec![1, 3, 5, 6]);
    let (records, _) = s.read(&w.log, 0, 100, 0).await.unwrap();
    assert_eq!(
        records.iter().map(|r| r.position).collect::<Vec<_>>(),
        vec![1, 3, 5, 6]
    );
    let (control_line, _) = s.control(&w.log).await.unwrap();
    assert_eq!(
        control_line.iter().map(|r| r.position).collect::<Vec<_>>(),
        vec![1, 3]
    );

    // A fresh copy of the store loads the trimmed log and goes on.
    let fresh = store(Backend::Memory(objects.clone()));
    assert_eq!(fresh.status(&w.log).await.unwrap(), status);
    fresh
        .append(&w.log, w.data(&fresh, b"after the trim").await)
        .await
        .unwrap();
    // An entry that says it saw a record that is trimmed is told to seal again: the store can
    // no longer check what it says.
    let old = w.data_at(
        ChainRef {
            position: 2,
            head: H32([9; 32]),
        },
        b"x",
    );
    assert!(matches!(
        fresh.append(&w.log, old).await,
        Err(Refusal::StaleSeen)
    ));
}

/// Found by the client's random-schedule test. A copy of the store that has not looked at the
/// log for a while holds an old position. If a trim removed the objects, that copy's "write
/// only if absent" at its next position would succeed, in the middle of the trimmed log.
#[tokio::test]
async fn a_copy_that_is_behind_cannot_write_into_what_was_trimmed() {
    let objects = Memory::default();
    let key = SigningKey::generate();
    let open = || {
        Store::new(
            Backend::Memory(objects.clone()),
            key.clone(),
            Config::default(),
            system_clock(),
        )
    };
    let (ahead, behind) = (open(), open());
    let w = World::created(&ahead).await;
    ahead
        .append(&w.log, w.data(&ahead, b"one").await)
        .await
        .unwrap();
    // `behind` loads the log here, at position 2, and then hears nothing.
    let late = w.data(&behind, b"sealed at 2").await;
    assert_eq!(behind.status(&w.log).await.unwrap().position, 2);

    for i in 0..5 {
        let entry = w.data(&ahead, format!("more {i}").as_bytes()).await;
        ahead.append(&w.log, entry).await.unwrap();
    }
    let at = w.seen(&ahead).await;
    let (blob, sealed) = w.ring.seal_blob(&w.log, 0, b"state at 7").unwrap();
    ahead.put_blob(&w.log, &blob, sealed).await.unwrap();
    let marker = keys::snapshot(&w.dev.signing, &w.log, 0, at, w.log, blob);
    ahead.append(&w.log, marker).await.unwrap();
    ahead.trim(&w.log, at.position).await.unwrap();

    // `behind` is asked to append. It must not take position 3.
    let refused = behind.append(&w.log, late).await;
    assert!(matches!(refused, Err(Refusal::StaleSeen)));
    let fresh = w.data(&behind, b"sealed at the end").await;
    let receipt = behind.append(&w.log, fresh).await.unwrap();
    let body = haystash_log::auth::verify_receipt(
        &receipt,
        &haystash_core::crypto::VerifyKey::from_bytes(key.public()).unwrap(),
    )
    .unwrap();
    assert_eq!(body.position, 9);
    // Both copies and a third, new one agree on the whole log.
    let third = open();
    let end = ahead.status(&w.log).await.unwrap();
    assert_eq!(end.position, 9);
    assert_eq!(behind.status(&w.log).await.unwrap(), end);
    assert_eq!(third.status(&w.log).await.unwrap(), end);
    let (records, _) = third.read(&w.log, at.position, 100, 0).await.unwrap();
    assert_eq!(records.len(), 2);

    // Even if the `trim` object were lost, the markers say how far the log is trimmed.
    objects.0.lock().unwrap().remove(&format!("{}/trim", w.log));
    let fourth = open();
    let (records, status) = fourth.read(&w.log, 0, 100, 0).await.unwrap();
    assert_eq!(status.trimmed_to, at.position);
    assert_eq!(
        records.iter().map(|r| r.position).collect::<Vec<_>>(),
        [1, 8, 9]
    );
}

#[tokio::test]
async fn an_interrupted_trim_is_finished_on_the_next_load() {
    let objects = Memory::default();
    let key = SigningKey::generate();
    let open = |b: Backend| {
        Store::new(
            b,
            SigningKey::from_seed(&key.seed()),
            Config::default(),
            system_clock(),
        )
    };
    let s = open(Backend::Memory(objects.clone()));
    let w = World::created(&s).await;
    for n in 0..20u8 {
        s.append(&w.log, w.data(&s, &[n]).await).await.unwrap();
    }
    let at = w.seen(&s).await;
    let (blob, _) = w.ring.seal_blob(&w.log, 0, b"state").unwrap();
    s.append(
        &w.log,
        keys::snapshot(&w.dev.signing, &w.log, 0, at, w.log, blob),
    )
    .await
    .unwrap();

    // The store dies part of the way through deleting.
    let dying = open(Backend::Faulty(Faulty::new(
        Backend::Memory(objects.clone()),
        12,
        false,
    )));
    assert!(dying.trim(&w.log, at.position).await.is_err());
    let count = || {
        objects
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, v)| k.contains("/e/") && !v.starts_with(b"trimmed"))
            .count()
    };
    assert!(count() > 2 && count() < 22);
    // The next copy says the log is trimmed, and finishes the deleting.
    let next = open(Backend::Memory(objects.clone()));
    assert_eq!(next.status(&w.log).await.unwrap().trimmed_to, at.position);
    assert_eq!(count(), 2);
}

/// `head` and `trim` are hints. Whatever they say (nothing, something old), a copy of the store
/// that loads the log ends up where the records and the markers say it is.
#[tokio::test]
async fn stale_hints_do_no_harm() {
    let objects = Memory::default();
    let s = store(Backend::Memory(objects.clone()));
    let w = World::created(&s).await;
    let sender = SigningKey::generate();
    s.append(&w.log, w.data(&s, b"one").await).await.unwrap();
    // A control entry in the middle of what will be trimmed: it stays, between markers.
    let add = w
        .control(&s, w.log, vec![World::sender_op(&sender, 10)])
        .await;
    s.append(&w.log, add).await.unwrap();
    let old_hints: Vec<(String, Vec<u8>)> = {
        let map = objects.0.lock().unwrap();
        let hint = |k: &&String| k.ends_with("/head") || k.ends_with("/trim");
        let found = map.keys().filter(hint);
        found.map(|k| (k.clone(), map[k].clone())).collect()
    };
    s.append(&w.log, w.data(&s, b"two").await).await.unwrap();
    s.append(&w.log, w.data(&s, b"three").await).await.unwrap();
    // The snapshot's entry directly follows what it covers, as a device makes it.
    let at = w.seen(&s).await;
    let state = verified(&s, &w.log).await.0;
    let (control_at, box_pub) = (state.control_tip(), state.box_pub(0).unwrap().to_vec());
    let (blob, sealed) = w.ring.seal_blob(&w.log, 0, b"state").unwrap();
    s.put_blob(&w.log, &blob, sealed).await.unwrap();
    let snapshot = keys::snapshot(&w.dev.signing, &w.log, 0, at, control_at, blob);
    s.append(&w.log, snapshot).await.unwrap();
    s.trim(&w.log, at.position).await.unwrap();
    s.append(&w.log, w.data(&s, b"four").await).await.unwrap();
    let status = s.status(&w.log).await.unwrap();
    assert_eq!((status.position, status.trimmed_to), (7, 5));
    assert_eq!(status.snapshot.unwrap().covers, 5);

    let hints = |put: &[(String, Vec<u8>)]| {
        let mut map = objects.0.lock().unwrap();
        map.retain(|k, _| !k.ends_with("/head") && !k.ends_with("/trim"));
        map.extend(put.iter().cloned());
    };
    // No hints at all, then the hints as they were at position 3, before the trim.
    for stale in [&[][..], &old_hints[..]] {
        hints(stale);
        let fresh = store(Backend::Memory(objects.clone()));
        assert_eq!(fresh.status(&w.log).await.unwrap(), status);
        let (line, _) = fresh.control(&w.log).await.unwrap();
        assert_eq!(line.iter().map(|r| r.position).collect::<Vec<_>>(), [1, 3]);
    }
    // And it goes on from there: the sender added at 3 is known, the next position is 8.
    hints(&old_hints);
    let fresh = store(Backend::Memory(objects.clone()));
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"booking").unwrap();
    let receipt = fresh.append(&w.log, delivery).await.unwrap();
    let store_key = VerifyKey::from_bytes(fresh.public_key()).unwrap();
    assert_eq!(
        auth::verify_receipt(&receipt, &store_key).unwrap().position,
        8
    );
}

#[tokio::test]
async fn a_sender_has_a_daily_limit() {
    let now = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let s = Store::new(
        Backend::memory(),
        SigningKey::generate(),
        Config::default(),
        clock,
    );
    let w = World::created(&s).await;
    let sender = SigningKey::generate();
    s.append(
        &w.log,
        w.control(&s, w.log, vec![World::sender_op(&sender, 3)])
            .await,
    )
    .await
    .unwrap();
    let box_pub = verified(&s, &w.log).await.0.box_pub(0).unwrap().to_vec();
    let deliver = |n: u8| keys::delivery(&sender, &w.log, 0, &box_pub, &[n]).unwrap();
    for n in 0..3 {
        s.append(&w.log, deliver(n)).await.unwrap();
    }
    assert!(matches!(
        s.append(&w.log, deliver(3)).await,
        Err(Refusal::Quota)
    ));
    now.fetch_add(86_400_000, Ordering::SeqCst);
    s.append(&w.log, deliver(4)).await.unwrap();
}

#[tokio::test]
async fn limits_tokens_and_blobs() {
    let cfg = Config {
        max_entry_bytes: 60_000,
        max_blob_bytes: 1000,
        create_tokens: vec!["let-me-in".into()],
        ..Config::default()
    };
    let s = Store::new(
        Backend::memory(),
        SigningKey::generate(),
        cfg,
        system_clock(),
    );
    let w = World::new();
    assert!(matches!(
        s.create(w.genesis.clone(), None).await,
        Err(Refusal::Forbidden(_))
    ));
    assert!(matches!(
        s.create(w.genesis.clone(), Some("guess")).await,
        Err(Refusal::Forbidden(_))
    ));
    s.create(w.genesis.clone(), Some("let-me-in"))
        .await
        .unwrap();
    assert!(matches!(
        s.append(&w.log, w.data(&s, &[0; 90_000]).await).await,
        Err(Refusal::TooLarge)
    ));

    let bytes = b"sealed bytes".to_vec();
    let id = H32(sha256(&bytes));
    assert!(matches!(
        s.put_blob(&w.log, &H32([1; 32]), bytes.clone()).await,
        Err(Refusal::Bad(_))
    ));
    s.put_blob(&w.log, &id, bytes.clone()).await.unwrap();
    assert_eq!(s.get_blob(&w.log, &id).await.unwrap(), Some(bytes));
    s.delete_blob(&w.log, &id).await.unwrap();
    assert_eq!(s.get_blob(&w.log, &id).await.unwrap(), None);
    let big = vec![0; 2000];
    assert!(matches!(
        s.put_blob(&w.log, &H32(sha256(&big)), big).await,
        Err(Refusal::TooLarge)
    ));
}

#[tokio::test]
async fn reading_needs_a_request_signed_by_a_listed_key() {
    let now = Arc::new(AtomicU64::new(1_800_000_000_000));
    let clock = {
        let now = now.clone();
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let running = haystash_store::test_util::start_with(
        Backend::memory(),
        SigningKey::generate(),
        Config::default(),
        clock,
    )
    .await;
    let s = &running.store;
    let w = World::created(s).await;
    let sender = SigningKey::generate();
    let other = keys::Identity::generate();
    let add = Op::AddDevice {
        sign_pub: other.signing.public().to_vec(),
        box_pub: other.boxk.public().to_vec(),
        admin: false,
        secrets: w
            .ring
            .seal_all_to(&w.log, &other.id(), other.boxk.public())
            .unwrap(),
    };
    let first = w
        .control(s, w.log, vec![World::sender_op(&sender, 10), add])
        .await;
    s.append(&w.log, first.clone()).await.unwrap();

    let http = haystash_core::tls::http_client();
    let entries = format!("/v1/logs/{}/entries?after=0", w.log);
    let control = format!("/v1/logs/{}/control", w.log);
    let get = |path: &str, header: Option<String>| {
        let mut req = http.get(format!("{}{path}", running.url));
        if let Some(h) = header {
            req = req.header(auth::AUTH_HEADER, h);
        }
        async move { req.send().await.unwrap().status().as_u16() }
    };
    let t = now.load(Ordering::SeqCst);
    let sign = |key: &SigningKey, path: &str, at: u64| {
        Some(auth::sign_request(key, s.id(), "GET", path, b"", at))
    };

    assert_eq!(get(&entries, None).await, 401);
    assert_eq!(get(&entries, sign(&w.dev.signing, &entries, t)).await, 200);
    assert_eq!(get(&entries, sign(&w.root.signing, &entries, t)).await, 200);
    assert_eq!(get(&entries, sign(&other.signing, &entries, t)).await, 200);
    // A sender reads the control line (for the key to seal to) and nothing else.
    assert_eq!(get(&control, sign(&sender, &control, t)).await, 200);
    assert_eq!(get(&entries, sign(&sender, &entries, t)).await, 403);
    // A key the log does not list; a request signed for another route, store or time.
    assert_eq!(
        get(&entries, sign(&SigningKey::generate(), &entries, t)).await,
        403
    );
    assert_eq!(get(&entries, sign(&w.dev.signing, &control, t)).await, 401);
    let elsewhere = auth::sign_request(&w.dev.signing, "another-store", "GET", &entries, b"", t);
    assert_eq!(get(&entries, Some(elsewhere)).await, 401);
    assert_eq!(
        get(&entries, sign(&w.dev.signing, &entries, t - 10 * 60_000)).await,
        401
    );

    // Once a device is removed, the store serves it nothing.
    let left: Vec<_> = verified(s, &w.log)
        .await
        .0
        .recipients()
        .into_iter()
        .filter(|r| r.0 != other.id())
        .collect();
    let (epoch, _) = keys::start_epoch(&w.log, 1, &left).unwrap();
    let removal = w
        .control(
            s,
            entry_id(&first).unwrap(),
            vec![
                Op::Remove {
                    key: key_id(other.signing.public()),
                },
                Op::Epoch(epoch),
            ],
        )
        .await;
    s.append(&w.log, removal).await.unwrap();
    assert_eq!(get(&entries, sign(&other.signing, &entries, t)).await, 403);
    assert_eq!(get(&entries, sign(&w.dev.signing, &entries, t)).await, 200);
}

#[tokio::test]
async fn a_reader_can_wait_for_the_next_entry() {
    let s = store(Backend::memory());
    let w = World::created(&s).await;
    let entry = w.data(&s, b"news").await;
    let (waiting, log) = (s.clone(), w.log);
    let reader = tokio::spawn(async move { waiting.read(&log, 1, 10, 5_000).await.unwrap().0 });
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    s.append(&w.log, entry).await.unwrap();
    assert_eq!(reader.await.unwrap().len(), 1);
    // With nothing new, the wait ends and returns nothing.
    assert!(s.read(&w.log, 2, 10, 30).await.unwrap().0.is_empty());
}

#[tokio::test]
async fn a_second_copy_of_the_store_sees_what_the_first_did() {
    let objects = Memory::default();
    let key = SigningKey::generate();
    let open = || {
        Store::new(
            Backend::Memory(objects.clone()),
            SigningKey::from_seed(&key.seed()),
            Config::default(),
            system_clock(),
        )
    };
    let (a, b) = (open(), open());
    let w = World::created(&a).await;
    let other = keys::Identity::generate();
    let add = Op::AddDevice {
        sign_pub: other.signing.public().to_vec(),
        box_pub: other.boxk.public().to_vec(),
        admin: false,
        secrets: w
            .ring
            .seal_all_to(&w.log, &other.id(), other.boxk.public())
            .unwrap(),
    };
    let first = w.control(&a, w.log, vec![add]).await;
    a.append(&w.log, first.clone()).await.unwrap();
    let path = format!("/v1/logs/{}/entries", w.log);
    let now = system_clock()();
    let request = || auth::sign_request(&other.signing, b.id(), "GET", &path, b"", now);
    // Copy B loads the log while the device is still listed.
    b.authorize(
        &w.log,
        Some(&request()),
        "GET",
        &path,
        b"",
        haystash_store::Need::Read,
    )
    .await
    .unwrap();

    // The device is removed through copy A. Copy B refuses it at once, to read or to write.
    let left: Vec<_> = verified(&a, &w.log)
        .await
        .0
        .recipients()
        .into_iter()
        .filter(|r| r.0 != other.id())
        .collect();
    let (epoch, _) = keys::start_epoch(&w.log, 1, &left).unwrap();
    let seen = w.seen(&a).await;
    let stale = keys::data(&other.signing, &w.ring, &w.log, 0, seen, 1, b"x").unwrap();
    let removal = w
        .control(
            &a,
            entry_id(&first).unwrap(),
            vec![Op::Remove { key: other.id() }, Op::Epoch(epoch)],
        )
        .await;
    a.append(&w.log, removal).await.unwrap();
    assert!(matches!(
        b.authorize(
            &w.log,
            Some(&request()),
            "GET",
            &path,
            b"",
            haystash_store::Need::Read
        )
        .await,
        Err(Refusal::Forbidden(_))
    ));
    assert!(matches!(
        b.append(&w.log, stale).await,
        Err(Refusal::Rule(Reason::Removed))
    ));
    assert_eq!(b.status(&w.log).await.unwrap().position, 3);
}
