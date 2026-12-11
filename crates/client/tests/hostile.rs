//! A store that misbehaves. Each thing it can try is either noticed by a device, which stops
//! with `Error::Store`, or has no effect.
//!
//! The store here is the real one; the test plays the operator who edits its objects or runs
//! a second copy on an older set of them.

mod common;
use common::*;
use haystash_client::{Error, Joining, MemVault, Sender, SigningKey, H32};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_log::entry::{chain, entry_id, Record, KIND_CONTROL, KIND_GENESIS};
use haystash_log::keys;
use haystash_store::backend::Memory;

fn key_e(log: &H32, position: u64) -> String {
    format!("{log}/e/{position:020}")
}

fn record(mem: &Memory, log: &H32, position: u64) -> Option<Record> {
    let held = mem.0.lock().unwrap();
    held.get(&key_e(log, position))
        .map(|b| serde_json::from_slice(b).unwrap())
}

fn put(mem: &Memory, log: &H32, rec: &Record) {
    let bytes = serde_json::to_vec(rec).unwrap();
    mem.0
        .lock()
        .unwrap()
        .insert(key_e(log, rec.position), bytes);
}

fn last(mem: &Memory, log: &H32) -> Record {
    let mut position = 1;
    while record(mem, log, position + 1).is_some() {
        position += 1;
    }
    record(mem, log, position).unwrap()
}

/// Chain `entry` at the next position without asking whether it counts.
fn force(mem: &Memory, log: &H32, entry: Claim) -> u64 {
    let tip = last(mem, log);
    let is_control = tip.entry.kind == KIND_CONTROL || tip.entry.kind == KIND_GENESIS;
    let position = tip.position + 1;
    let rec = Record {
        position,
        at_ms: tip.at_ms,
        control_before: if is_control {
            tip.position
        } else {
            tip.control_before
        },
        head: chain(log, &tip.head, position, &entry_id(&entry).unwrap()),
        entry,
    };
    put(mem, log, &rec);
    position
}

fn is_caught<T: std::fmt::Debug>(r: Result<T, Error>) -> bool {
    matches!(r, Err(Error::Store(_)))
}

#[tokio::test]
async fn a_store_that_goes_back_in_time_is_caught() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    a.write("one");
    a.sync().await.unwrap();
    let earlier = mem.fork();
    a.write("two");
    a.sync().await.unwrap();

    // A second copy of the store, with the same key, on the objects as they were.
    let old = store(&earlier, &key).await;
    a.repoint(&old.url);
    assert!(is_caught(a.sync().await));
    // A device that never saw the later entries cannot tell: to it the store is only slow.
    a.repoint(&s.url);
    a.sync().await.unwrap();
}

#[tokio::test]
async fn a_store_that_shows_two_histories_is_caught() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.sync().await.unwrap();
    b.sync().await.unwrap();

    // From here the store keeps two logs and shows a one and b the other.
    let other = mem.fork();
    let s2 = store(&other, &key).await;
    b.repoint(&s2.url);
    a.write("a's side");
    a.sync().await.unwrap();
    b.write("b's side");
    b.sync().await.unwrap();
    assert_ne!(
        a.seen, b.seen,
        "each has read a different history, so far unnoticed"
    );

    // The moment either is shown anything the other wrote after the split, it stops.
    a.write("more from a");
    a.sync().await.unwrap();
    b.repoint(&s.url);
    assert!(is_caught(b.sync().await));
    a.repoint(&s2.url);
    assert!(is_caught(a.sync().await));

    // Even an entry chained correctly onto b's own history does it: it says what its author
    // had seen, and that is not what b holds. Our own store will not serve such a log at all
    // (it checks what it loads); a store that did would stop the device with the same finding
    // (`Fatal::Split`, tested in haystash-log's `rules.rs`).
    let mut c = a_reader_of(&s2.url, &mut b).await;
    let mem3 = other.fork();
    let stolen = last(&mem, &a.dev.log());
    force(&mem3, &a.dev.log(), stolen.entry);
    let s3 = store(&mem3, &key).await;
    c.repoint(&s3.url);
    let refused = c.dev.sync().await.unwrap_err().to_string();
    assert!(refused.contains("split history"), "{refused}");
}

/// Put `b` back on `url` and give it a fresh look at its own history.
async fn a_reader_of(url: &str, b: &mut App) -> App {
    let mut c = App::of(
        haystash_client::Device::open(Box::new(b.vault.clone()))
            .unwrap()
            .unwrap(),
        b.vault.clone(),
    );
    c.seen = b.seen.clone();
    c.at = b.at;
    c.repoint(url);
    c.sync().await.unwrap();
    c
}

#[tokio::test]
async fn an_entry_changed_in_the_store_is_caught() {
    for part in ["body", "sig"] {
        let (mem, key) = (Memory::default(), SigningKey::generate());
        let s = store(&mem, &key).await;
        let (mut a, _root) = App::create(&s.url).await;
        let mut b = a.admit(false).await;
        a.write("the truth");
        a.sync().await.unwrap();
        let log = a.dev.log();

        let mut rec = last(&mem, &log);
        let field = if part == "body" {
            &mut rec.entry.body
        } else {
            &mut rec.entry.sig
        };
        let mut bytes = unb64(field).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        *field = b64(&bytes);
        put(&mem, &log, &rec);

        // A fresh copy of the store serves what is on disk now.
        let s2 = store(&mem, &key).await;
        b.repoint(&s2.url);
        assert!(
            is_caught(b.sync().await),
            "a changed {part} must stop the reader"
        );
        assert!(b.seen.is_empty());
    }
}

#[tokio::test]
async fn entries_the_store_makes_up_or_repeats_have_no_effect() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    let sender_key = SigningKey::generate();
    a.dev
        .add_sender(sender_key.public(), "bookings", 100)
        .await
        .unwrap();
    let mut sender = Sender::new(&s.url, a.dev.log(), sender_key);
    a.write("pay 100");
    a.sync().await.unwrap();
    sender.deliver(b"booking").await.unwrap();
    a.sync().await.unwrap();
    let log = a.dev.log();
    let (change, delivery) = (
        record(&mem, &log, a.at - 1).unwrap().entry,
        record(&mem, &log, a.at).unwrap().entry,
    );

    // The store repeats a's change, and adds an entry signed by a key the log does not list.
    force(&mem, &log, change.clone());
    let stranger = keys::Identity::generate();
    let made_up = Claim::sign(&stranger.signing, "log/data", &"anything");
    force(&mem, &log, made_up);
    force(&mem, &log, change);
    let s2 = store(&mem, &key).await;
    a.repoint(&s2.url);
    b.repoint(&s2.url);
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    assert_eq!(texts(&a), ["c:pay 100", "d:bookings:booking"]);
    assert_eq!(a.seen, b.seen, "the change counts once, for everyone");

    // The log goes on from there.
    b.write("thanks");
    b.sync().await.unwrap();
    a.sync().await.unwrap();
    assert_eq!(a.seen, b.seen);
    assert_eq!(a.seen.len(), 3);

    // A delivery has no memory behind it: repeated by the store, it is shown twice, with one
    // id. That is the one thing an app has to tell apart itself.
    force(&mem, &log, delivery);
    let s3 = store(&mem, &key).await;
    a.repoint(&s3.url);
    let items = a.dev.sync().await.unwrap();
    assert_eq!(items.len(), 1);
    let original = record(&mem, &log, 5).unwrap();
    assert_eq!(items[0].id, entry_id(&original.entry).unwrap());
}

#[tokio::test]
async fn a_snapshot_the_log_does_not_name_is_not_taken() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    for i in 0..5 {
        a.write(&format!("n{i}"));
    }
    a.sync().await.unwrap();
    a.snapshot().await.unwrap();
    a.sync().await.unwrap();
    let mut b = a.admit(false).await;
    let log = a.dev.log();

    // The store swaps the snapshot's sealed bytes for other bytes.
    let blob_key = {
        let held = mem.0.lock().unwrap();
        let prefix = format!("{log}/b/");
        held.keys()
            .find(|k| k.starts_with(&prefix))
            .unwrap()
            .clone()
    };
    let real = mem.0.lock().unwrap().get(&blob_key).unwrap().clone();
    let mut swapped = real.clone();
    swapped[40] ^= 1;
    mem.0.lock().unwrap().insert(blob_key.clone(), swapped);
    assert!(is_caught(b.sync().await));
    assert!(b.seen.is_empty(), "nothing from it reached the app");

    // With the true bytes back, the device starts.
    mem.0.lock().unwrap().insert(blob_key, real);
    b.sync().await.unwrap();
    assert_eq!(b.seen, a.seen);
}

/// An admin that was removed still holds its key. With the store's help it can sign another
/// continuation of the control line from just before its removal, and the store can show
/// that line to someone who has only the log's id. A joining device has more than the id:
/// its approver tells it, in the welcome only the two of them can make and open, which
/// control entry it was admitted by. It takes no control line without that entry.
#[tokio::test]
async fn a_new_device_takes_no_control_line_without_its_admission() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut removed = a.admit(true).await;
    a.sync().await.unwrap();
    removed.sync().await.unwrap();
    let earlier = mem.fork();
    a.dev.remove(removed.dev.id()).await.unwrap();

    let (joining, request, code) = Joining::start();
    let welcome = a.dev.approve(&request, &code, false).await.unwrap();

    // The store goes back to the log as it was before the removal, and the removed admin
    // admits the new device there. (It uses the code here only to make the entry; the entry
    // itself needs no code.)
    let at = addr(&s);
    s.stop().await;
    let _fork = store_at(&at, &earlier, &key).await;
    removed.dev.approve(&request, &code, false).await.unwrap();

    let vault = MemVault::default();
    let dev = joining.finish(&welcome, Box::new(vault.clone())).unwrap();
    let mut new = App::of(dev, vault);
    let shown = new.sync().await;
    assert!(matches!(shown, Err(Error::Store(_))), "{shown:?}");
    assert!(new.seen.is_empty());
}

fn epoch_of(sealed: &Claim) -> u64 {
    let body: serde_json::Value = serde_json::from_slice(&unb64(&sealed.body).unwrap()).unwrap();
    body["epoch"].as_u64().unwrap()
}

/// A sender keeps the control line it last checked. A store that then serves the line as it
/// was before a device was removed would have it seal to the old key, which the removed
/// device holds. The sender takes only a line that continues the one it has.
#[tokio::test]
async fn a_sender_does_not_go_back_to_a_control_line_it_has_seen_replaced() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let b = a.admit(false).await;
    let sender_key = SigningKey::generate();
    a.dev
        .add_sender(sender_key.public(), "bookings", 1000)
        .await
        .unwrap();
    let mut sender = Sender::new(&s.url, a.dev.log(), sender_key);
    assert_eq!(epoch_of(&sender.seal(b"one").await.unwrap()), 0);
    let earlier = mem.fork();

    a.dev.remove(b.dev.id()).await.unwrap();
    assert_eq!(
        epoch_of(&sender.seal(b"two").await.unwrap()),
        1,
        "the sender has seen the removal and the new epoch"
    );

    // The store now serves the log as it was before the removal.
    let at = addr(&s);
    s.stop().await;
    let _old = store_at(&at, &earlier, &key).await;
    match sender.seal(b"three").await {
        Err(Error::Store(_)) => {}
        Err(e) => panic!("expected the sender to report the store, got: {e}"),
        Ok(sealed) => panic!(
            "the sender sealed under epoch {} again, after it had sealed under epoch 1",
            epoch_of(&sealed)
        ),
    }
}
