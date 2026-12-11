//! The store when things go wrong around it: two copies where one is behind, a `head` hint
//! that lags behind a trim, storage errors between the writes of one append, and requests at
//! the edge of the limits.

mod common;
use common::*;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_log::auth;
use haystash_log::entry::{entry_id, Op};
use haystash_log::keys::{self, Identity};
use haystash_store::backend::{Faulty, Memory};
use haystash_store::{system_clock, Backend, Config, Store};
use std::sync::atomic::Ordering;
use std::sync::Arc;

const NEVER: i64 = i64::MAX / 2;

fn opener(objects: &Memory, key: &SigningKey) -> impl Fn() -> Arc<Store> {
    let (objects, seed) = (objects.clone(), key.seed());
    move || {
        Store::new(
            Backend::Memory(objects.clone()),
            SigningKey::from_seed(&seed),
            Config::default(),
            system_clock(),
        )
    }
}

fn add_device(w: &World, other: &Identity, admin: bool) -> Op {
    Op::AddDevice {
        sign_pub: other.signing.public().to_vec(),
        box_pub: other.boxk.public().to_vec(),
        admin,
        secrets: w
            .ring
            .seal_all_to(&w.log, &other.id(), other.boxk.public())
            .unwrap(),
    }
}

/// A device that read through one copy of the store appends through another, which is behind.
/// The copy looks for what it has not seen before it judges the entry.
#[tokio::test]
async fn a_copy_that_is_behind_looks_before_it_refuses_what_a_device_saw() {
    let (objects, key) = (Memory::default(), SigningKey::generate());
    let open = opener(&objects, &key);
    let (a, b) = (open(), open());
    let w = World::created(&a).await;
    assert_eq!(b.status(&w.log).await.unwrap().position, 1);
    a.append(&w.log, w.data(&a, b"one").await).await.unwrap();

    // The device has read position 2 (through A) and says so.
    let entry = w.data(&a, b"two").await;
    let r = b.append(&w.log, entry).await;
    assert!(r.is_ok(), "copy B, which is behind, refused: {r:?}");
}

/// The same, for a key that was added through the other copy.
#[tokio::test]
async fn a_copy_that_is_behind_looks_before_it_calls_a_new_key_unknown() {
    let (objects, key) = (Memory::default(), SigningKey::generate());
    let open = opener(&objects, &key);
    let (a, b) = (open(), open());
    let w = World::created(&a).await;
    assert_eq!(b.status(&w.log).await.unwrap().position, 1);

    let sender = SigningKey::generate();
    let add = w
        .control(&a, w.log, vec![World::sender_op(&sender, 10)])
        .await;
    a.append(&w.log, add).await.unwrap();
    let box_pub = verified(&a, &w.log).await.0.box_pub(0).unwrap().to_vec();
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"booking").unwrap();
    let r = b.append(&w.log, delivery).await;
    assert!(r.is_ok(), "copy B, which is behind, refused: {r:?}");
}

/// The `head` object is a hint and may lag, here to before a trim (put back by hand; in
/// service a second copy's late write of it does the same). A control entry lies between the
/// first record after the trim and the snapshot's entry. The copy that loads must take it as
/// every device did.
#[tokio::test]
async fn a_hint_that_lags_behind_a_trim_loads_the_same_control_line() {
    let (objects, key) = (Memory::default(), SigningKey::generate());
    let open = opener(&objects, &key);
    let s = open();
    let w = World::created(&s).await;

    // 2: a second device with the admin right.
    let other = Identity::generate();
    let c0 = w
        .control(&s, w.log, vec![add_device(&w, &other, true)])
        .await;
    s.append(&w.log, c0.clone()).await.unwrap();
    let hint_key = format!("{}/head", w.log);
    let hint_at_2 = objects.0.lock().unwrap().get(&hint_key).unwrap().clone();
    let seen_2 = w.seen(&s).await;
    // 3, 4: changes. The snapshot will cover 3.
    s.append(&w.log, w.data(&s, b"three").await).await.unwrap();
    let at = w.seen(&s).await;
    s.append(&w.log, w.data(&s, b"four").await).await.unwrap();
    // 5: the second admin, which had read to 2, adds a sender.
    let sender = SigningKey::generate();
    let c1 = keys::control(
        &other.signing,
        &w.log,
        &entry_id(&c0).unwrap(),
        Some(seen_2),
        vec![World::sender_op(&sender, 10)],
    );
    s.append(&w.log, c1).await.unwrap();
    // 6: the snapshot entry for position 3; then the trim.
    let (blob, sealed) = w.ring.seal_blob(&w.log, 0, b"state at 3").unwrap();
    s.put_blob(&w.log, &blob, sealed).await.unwrap();
    let snap = keys::snapshot(&w.dev.signing, &w.log, 0, at, entry_id(&c0).unwrap(), blob);
    s.append(&w.log, snap).await.unwrap();
    s.trim(&w.log, at.position).await.unwrap();

    let positions = |line: &[haystash_log::entry::Record]| -> Vec<u64> {
        line.iter().map(|r| r.position).collect()
    };
    let (line, status) = s.control(&w.log).await.unwrap();
    assert_eq!(positions(&line), [1, 2, 5]);

    // A late write of the hint as it was at position 2; then a copy of the store starts.
    objects.0.lock().unwrap().insert(hint_key, hint_at_2);
    let fresh = open();
    let (fresh_line, fresh_status) = fresh.control(&w.log).await.unwrap();
    assert_eq!(fresh_status.position, status.position);
    let box_pub = line
        .iter()
        .find_map(|r| {
            (r.position == 1).then(|| {
                haystash_log::state::LogState::genesis(w.log, r)
                    .unwrap()
                    .box_pub(0)
                    .unwrap()
                    .to_vec()
            })
        })
        .unwrap();
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"booking").unwrap();
    let taken = fresh.append(&w.log, delivery).await;
    assert!(
        positions(&fresh_line) == [1, 2, 5] && taken.is_ok(),
        "the copy that loaded holds the control line {:?} (the log's is [1, 2, 5]) and \
         answers the sender added at 5 with: {:?}",
        positions(&fresh_line),
        taken.map(|_| ())
    );
}

/// A read from the largest position there is.
#[tokio::test]
async fn reading_after_the_largest_position_returns_nothing() {
    let s = store(Backend::memory());
    let w = World::created(&s).await;
    for n in 0..5u8 {
        s.append(&w.log, w.data(&s, &[n]).await).await.unwrap();
    }
    let (records, _) = s.read(&w.log, u64::MAX, 2, 0).await.unwrap();
    assert!(records.is_empty(), "{} records", records.len());
}

/// A sender added with a limit of none a day.
#[tokio::test]
async fn a_sender_limited_to_nothing_delivers_nothing() {
    let s = store(Backend::memory());
    let w = World::created(&s).await;
    let sender = SigningKey::generate();
    let add = w
        .control(&s, w.log, vec![World::sender_op(&sender, 0)])
        .await;
    s.append(&w.log, add).await.unwrap();
    let box_pub = verified(&s, &w.log).await.0.box_pub(0).unwrap().to_vec();
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"x").unwrap();
    let r = s.append(&w.log, delivery).await;
    assert!(r.is_err(), "a sender with per_day = 0 delivered");
}

/// A delivery has only its `i/` line against being added twice. Two storage errors: copy A
/// writes the record and fails to write the line; copy B, reading that record, fails to write
/// the line too. The sender's next try still gets the first position.
#[tokio::test]
async fn a_delivery_retried_after_storage_errors_is_in_the_log_once() {
    let (objects, key) = (Memory::default(), SigningKey::generate());
    let setup = opener(&objects, &key)();
    let w = World::created(&setup).await;
    let sender = SigningKey::generate();
    let add = w
        .control(&setup, w.log, vec![World::sender_op(&sender, 100)])
        .await;
    setup.append(&w.log, add).await.unwrap();
    let box_pub = verified(&setup, &w.log)
        .await
        .0
        .box_pub(0)
        .unwrap()
        .to_vec();
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"booking").unwrap();
    let id = entry_id(&delivery).unwrap();
    let has = |name: String| objects.0.lock().unwrap().contains_key(&name);
    let (record_3, line) = (
        format!("{}/e/{:020}", w.log, 3),
        format!("{}/i/{}", w.log, id),
    );

    let copy = || {
        let f = Faulty::new(Backend::Memory(objects.clone()), NEVER, false);
        let s = Store::new(
            Backend::Faulty(f.clone()),
            SigningKey::from_seed(&key.seed()),
            Config::default(),
            system_clock(),
        );
        (s, f)
    };
    let ((a, fa), (b, fb)) = (copy(), copy());
    assert_eq!(a.status(&w.log).await.unwrap().position, 2);
    assert_eq!(b.status(&w.log).await.unwrap().position, 2);

    // Copy A: look for a newer record (none), read the line (none), write the record, fail
    // to write the line.
    fa.countdown.store(4, Ordering::SeqCst);
    assert!(a.append(&w.log, delivery.clone()).await.is_err());
    fa.countdown.store(NEVER, Ordering::SeqCst);
    assert!(
        has(record_3.clone()) && !has(line.clone()),
        "setup: A wrote the record and not the line"
    );

    // The sender retries through copy B: it finds the record at 3 and fails to write the line.
    fb.countdown.store(2, Ordering::SeqCst);
    assert!(b.append(&w.log, delivery.clone()).await.is_err());
    fb.countdown.store(NEVER, Ordering::SeqCst);
    assert!(!has(line.clone()), "setup: B did not write the line either");

    // The sender retries once more. Storage is healthy from here on.
    let receipt = b.append(&w.log, delivery).await.unwrap();
    let store_key = VerifyKey::from_bytes(b.public_key()).unwrap();
    let body = auth::verify_receipt(&receipt, &store_key).unwrap();
    assert_eq!(
        (body.position, b.status(&w.log).await.unwrap().position),
        (3, 3),
        "the same sealed delivery was given a second position"
    );
}

/// One storage error and one copy: the delivery's record is written, its `i/` line is not,
/// and a second append was already waiting. The sender, told 503, sends the same sealed
/// delivery again and gets the first position.
#[tokio::test]
async fn a_delivery_retried_after_one_storage_error_is_in_the_log_once() {
    let dir = tempfile::tempdir().unwrap();
    let faulty = Faulty::new(Backend::folder(dir.path()), NEVER, false);
    let s = Store::new(
        Backend::Faulty(faulty.clone()),
        SigningKey::generate(),
        Config::default(),
        system_clock(),
    );
    let w = World::created(&s).await;
    let sender = SigningKey::generate();
    let add = w
        .control(&s, w.log, vec![World::sender_op(&sender, 100)])
        .await;
    s.append(&w.log, add).await.unwrap();
    let box_pub = verified(&s, &w.log).await.0.box_pub(0).unwrap().to_vec();
    let delivery = keys::delivery(&sender, &w.log, 0, &box_pub, b"booking").unwrap();
    let change = w.data(&s, b"a change").await;

    // Two appends at once. The delivery goes first: it looks for a newer record (none), reads
    // its `i/` line (none), writes the record at 3, and the write of its `i/` line fails. The
    // change waits for the lock.
    faulty.countdown.store(4, Ordering::SeqCst);
    let (first, second) =
        tokio::join!(s.append(&w.log, delivery.clone()), s.append(&w.log, change));
    faulty.countdown.store(NEVER, Ordering::SeqCst);
    assert!(
        first.is_err(),
        "setup: the delivery's append reports the error"
    );
    let store_key = VerifyKey::from_bytes(s.public_key()).unwrap();
    let position = |r: &haystash_core::Claim| auth::verify_receipt(r, &store_key).unwrap().position;
    assert_eq!(
        position(&second.unwrap()),
        4,
        "setup: the change follows it"
    );

    // The sender retries. Nothing fails from here on.
    let again = s.append(&w.log, delivery).await.unwrap();
    assert_eq!(
        (position(&again), s.status(&w.log).await.unwrap().position),
        (3, 4),
        "the same sealed delivery was given a second position"
    );
}

/// The routes that take an entry read no more than an entry may be, signed or not.
#[tokio::test]
async fn an_unsigned_post_over_the_entry_limit_is_refused_by_its_size() {
    let running = haystash_store::test_util::start(Backend::memory()).await;
    let url = format!(
        "{}/v1/logs/{}/entries",
        running.url,
        haystash_log::H32([1; 32])
    );
    let r = haystash_core::tls::http_client()
        .post(url)
        .body(vec![b'x'; 3 << 20])
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status().as_u16(),
        413,
        "3 MiB sent to a log that does not exist, with no signature"
    );
}
