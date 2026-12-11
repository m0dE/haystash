//! The device's queue of unsent changes, when things go wrong around it: a storage error
//! between sealing a change and sending it, a control entry by the same device in between, a
//! store that restarts, a snapshot and a trim while the device is away, a restart of the
//! device before the app has acknowledged, and a store that chains a change out of its turn.
//! In each, every change ends up in the log once, and the device says which were its own.

mod common;
use common::*;
use haystash_client::{Device, Error, Kind, MemVault, Sender, SigningKey, MAX_BODY};
use haystash_core::Claim;
use haystash_log::entry::{chain, entry_id, Record};
use haystash_store::backend::{Faulty, Memory};
use haystash_store::test_util::{start_at, Running};
use haystash_store::{system_clock, Backend, Config};
use std::sync::atomic::Ordering;

const NEVER: i64 = i64::MAX / 2;

fn first_unsent_is_sealed(app: &App) -> bool {
    let slot = app.vault.0.lock().unwrap();
    let saved: serde_json::Value = serde_json::from_slice(slot.as_ref().unwrap()).unwrap();
    saved["unsent"]
        .as_array()
        .is_some_and(|u| !u.is_empty() && !u[0]["sealed"].is_null())
}

struct Setup {
    mem: Memory,
    key: SigningKey,
    s: Running,
    a: App,
    b: App,
}

/// `a` (admin) and `b` share a log. `a` writes "kept?"; its sync reads fine, seals the change,
/// saves it, and then the store answers the append with a 503 (one storage error, before
/// anything is written). `b` then writes one change, and `a` adds a sender (a control entry).
/// Nothing here is dishonest: one transient storage error and ordinary use.
async fn setup() -> Setup {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let faulty = Faulty::new(Backend::Memory(mem.clone()), NEVER, false);
    let s = start_at(
        "127.0.0.1:0",
        Backend::Faulty(faulty.clone()),
        key.clone(),
        Config::default(),
        system_clock(),
    )
    .await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    let log = a.dev.log();
    let before = s.store.status(&log).await.unwrap().position;

    a.write("kept?");
    // Fail the k-th storage operation of the sync, for the first k at which the device had
    // already sealed and saved the change (the read went through, the append did not).
    let mut k = 1;
    loop {
        faulty.countdown.store(k, Ordering::SeqCst);
        let r = a.sync().await;
        faulty.countdown.store(NEVER, Ordering::SeqCst);
        assert!(matches!(r, Err(Error::Offline(_))), "setup, k={k}: {r:?}");
        if first_unsent_is_sealed(&a) {
            break;
        }
        k += 1;
        assert!(k < 20, "setup: the change was never sealed");
    }
    assert_eq!(
        s.store.status(&log).await.unwrap().position,
        before,
        "setup: the change must not be in the log"
    );
    assert_eq!(a.dev.unsent().len(), 1);

    b.write("b1");
    b.sync().await.unwrap();
    a.dev
        .add_sender(SigningKey::generate().public(), "bookings", 10)
        .await
        .unwrap();
    Setup { mem, key, s, a, b }
}

/// The control entry is not one of the device's numbered changes, so the change sealed before
/// it is still the device's next one.
#[tokio::test]
async fn a_change_sealed_before_a_control_entry_of_the_same_device_is_still_sent() {
    let Setup {
        s: _s,
        mut a,
        mut b,
        ..
    } = setup().await;
    for round in 0..3 {
        let r = a.sync().await;
        assert!(
            r.is_ok(),
            "sync {round} after the store came back: {r:?} (unsent: {:?})",
            a.dev.unsent()
        );
    }
    b.sync().await.unwrap();
    assert!(b.seen.contains(&"c:kept?".to_string()), "{:?}", b.seen);
}

/// The same start, but the store process restarts before `a` syncs again.
#[tokio::test]
async fn a_store_restart_does_not_make_the_store_accept_what_devices_ignore() {
    let Setup {
        mem,
        key,
        s,
        mut a,
        mut b,
    } = setup().await;
    let at = addr(&s);
    s.stop().await;
    let _s = store_at(&at, &mem, &key).await;
    for _ in 0..3 {
        a.sync().await.unwrap();
        b.sync().await.unwrap();
    }
    assert!(
        a.seen.contains(&"c:kept?".to_string()) && b.seen.contains(&"c:kept?".to_string()),
        "the store took the change (its sync returned Ok) and no device applied it: \
         a.seen={:?} b.seen={:?} a.unsent={:?}",
        a.seen,
        b.seen,
        a.dev.unsent()
    );
}

/// The same start, but `a` is away while `b` makes a snapshot and the log is trimmed. On its
/// return `a` starts from the snapshot, which says how many of `a`'s changes had counted: not
/// this one, so it is still sent.
#[tokio::test]
async fn a_change_that_never_counted_is_not_dropped_when_starting_from_a_snapshot() {
    let Setup {
        s: _s,
        mut a,
        mut b,
        ..
    } = setup().await;
    b.sync().await.unwrap();
    b.write("b2");
    b.sync().await.unwrap();
    b.snapshot().await.unwrap();

    for _ in 0..3 {
        a.sync().await.unwrap();
        b.sync().await.unwrap();
    }
    assert_eq!(a.seen, b.seen);
    let times = a.seen.iter().filter(|l| *l == "c:kept?").count();
    assert!(
        times == 1 || !a.dev.unsent().is_empty(),
        "the change is neither in the log ({times} times) nor in the queue ({:?}); seen={:?}",
        a.dev.unsent(),
        a.seen
    );
}

/// A change the store would never take must not get into the queue, where it would stop
/// everything behind it. The largest change `write` takes is one a store does take.
#[tokio::test]
async fn the_largest_change_goes_through_and_a_larger_one_is_refused_at_once() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.sync().await.unwrap();
    b.sync().await.unwrap();

    let too_large = a.dev.write(&vec![7u8; MAX_BODY + 1]);
    assert!(matches!(too_large, Err(Error::Bad(_))));
    assert!(a.dev.unsent().is_empty());

    a.dev.write(&vec![7u8; MAX_BODY]).unwrap();
    a.write("small");
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    assert!(a.dev.unsent().is_empty());
    assert!(b.seen.contains(&"c:small".to_string()), "{:?}", b.seen);
    assert_eq!(a.seen.len(), b.seen.len());

    // The same for a sender.
    let sender_key = SigningKey::generate();
    a.dev
        .add_sender(sender_key.public(), "bookings", 10)
        .await
        .unwrap();
    let mut sender = Sender::new(&s.url, a.dev.log(), sender_key);
    let too_large = sender.deliver(&vec![7u8; MAX_BODY + 1]).await;
    assert!(matches!(too_large, Err(Error::Bad(_))));
    sender.deliver(&vec![7u8; MAX_BODY]).await.unwrap();
}

/// The app stops after a sync and before it has applied and acknowledged what the sync handed
/// it. The device hands the same items out again, and still says which change was its own.
#[tokio::test]
async fn a_restart_before_ack_hands_the_change_out_again_as_this_devices() {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let s = store(&mem, &key).await;
    let (mut a, _root) = App::create(&s.url).await;
    let ticket = a.write("mine");
    let own = |items: &[haystash_client::Item]| -> Vec<Option<u64>> {
        let changes = items.iter().filter_map(|i| match &i.kind {
            Kind::Change { mine, .. } => Some(*mine),
            _ => None,
        });
        changes.collect()
    };
    let handed = a.dev.sync().await.unwrap();
    assert_eq!(own(&handed), [Some(ticket)]);
    assert!(a.dev.unsent().is_empty(), "it is in the log");

    a.reopen();
    let again = a.dev.sync().await.unwrap();
    assert_eq!(own(&again), [Some(ticket)]);
    assert_eq!(again, handed);
    a.apply(again);
    a.reopen();
    assert!(a.dev.sync().await.unwrap().is_empty());
    assert!(a.dev.unsent().is_empty());
    assert_eq!(s.store.status(&a.dev.log()).await.unwrap().position, 2);
}

/// A store that misbehaves chains a device's second change and not its first. The second has
/// no effect anywhere while it is out of turn. The device, reading it back with no effect,
/// seals both again, and both count once, in the order they were written.
#[tokio::test]
async fn a_change_chained_out_of_turn_is_sealed_again() {
    let (mem, faulty, s, mut a, mut b) = two_on_a_faulty_store().await;
    a.write("first");
    a.write("second");
    seal_and_fail_to_send(&mut a, &faulty).await;
    let second: Claim =
        serde_json::from_value(saved(&a)["unsent"][1]["sealed"]["entry"].clone()).unwrap();
    chain_by_hand(&mem, &s, a.dev.log(), second).await;

    for _ in 0..2 {
        a.sync().await.unwrap();
        b.sync().await.unwrap();
    }
    assert_eq!(texts(&a), ["c:first", "c:second"]);
    assert_eq!(a.seen, b.seen);
    assert_eq!(a.tickets, [1, 2]);
    assert!(a.dev.unsent().is_empty());
}

/// `a` and `b` on a store whose storage can be made to fail.
async fn two_on_a_faulty_store() -> (Memory, Faulty, Running, App, App) {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let faulty = Faulty::new(Backend::Memory(mem.clone()), NEVER, false);
    let backend = Backend::Faulty(faulty.clone());
    let s = start_at(
        "127.0.0.1:0",
        backend,
        key,
        Config::default(),
        system_clock(),
    )
    .await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    (mem, faulty, s, a, b)
}

/// Sync until what `app` has written is sealed and saved, with a storage error at the append:
/// nothing of it is in the log.
async fn seal_and_fail_to_send(app: &mut App, faulty: &Faulty) {
    let mut k = 1;
    while !first_unsent_is_sealed(app) {
        faulty.countdown.store(k, Ordering::SeqCst);
        assert!(app.sync().await.is_err());
        faulty.countdown.store(NEVER, Ordering::SeqCst);
        k += 1;
        assert!(k < 20, "the change was never sealed");
    }
}

fn saved(app: &App) -> serde_json::Value {
    serde_json::from_slice(app.vault.0.lock().unwrap().as_ref().unwrap()).unwrap()
}

/// Write `entry` into the log by hand, after its last record, as an operator could.
async fn chain_by_hand(mem: &Memory, s: &Running, log: haystash_client::H32, entry: Claim) {
    let tip = s.store.status(&log).await.unwrap();
    let position = tip.position + 1;
    let rec = Record {
        position,
        at_ms: 0,
        control_before: 2,
        head: chain(&log, &tip.head, position, &entry_id(&entry).unwrap()),
        entry,
    };
    let bytes = serde_json::to_vec(&rec).unwrap();
    let name = format!("{log}/e/{position:020}");
    mem.0.lock().unwrap().insert(name, bytes);
}

/// A store tells a device that a change must be sealed again, and then chains the entry it
/// refused. The device has sealed the change a second time by then. A change keeps its number
/// through every sealing, so only one of the two entries can count, and the device knows
/// either of them as its own.
#[tokio::test]
async fn a_change_sealed_twice_counts_once_whichever_entry_the_store_chains() {
    for refused_entry_first in [true, false] {
        let (mem, faulty, s, mut a, mut b) = two_on_a_faulty_store().await;
        let ticket = a.write("pay 50");
        seal_and_fail_to_send(&mut a, &faulty).await;
        let refused: Claim =
            serde_json::from_value(saved(&a)["unsent"][0]["sealed"]["entry"].clone()).unwrap();
        // What a refusal does: the entry is dropped, the change and its number stay.
        let mut vault = saved(&a);
        vault["unsent"][0]["sealed"] = serde_json::Value::Null;
        *a.vault.0.lock().unwrap() = Some(serde_json::to_vec(&vault).unwrap());
        a.reopen();

        if refused_entry_first {
            chain_by_hand(&mem, &s, a.dev.log(), refused).await;
            a.sync().await.unwrap();
        } else {
            a.sync().await.unwrap();
            chain_by_hand(&mem, &s, a.dev.log(), refused).await;
        }
        for _ in 0..2 {
            a.sync().await.unwrap();
            b.sync().await.unwrap();
        }
        assert_eq!(texts(&a), ["c:pay 50"], "first: {refused_entry_first}");
        assert_eq!(a.seen, b.seen);
        assert_eq!(a.tickets, [ticket]);
        assert!(a.dev.unsent().is_empty());
    }
}

/// Not something an app should do: a device's vault is copied and both copies are used. Both
/// number their next change the same. One counts; the other copy sees that its number went to
/// a change that is not its own, takes the next number and sends its change again. Nothing
/// is lost and nothing counts twice.
#[tokio::test]
async fn two_holders_of_one_devices_key_both_get_their_changes_in() {
    let (_mem, faulty, _s, mut a, mut b) = two_on_a_faulty_store().await;
    let copy = MemVault::default();
    *copy.0.lock().unwrap() = a.vault.0.lock().unwrap().clone();
    let twin = Device::open(Box::new(copy.clone())).unwrap().unwrap();
    let mut twin = App::of(twin, copy);
    (twin.seen, twin.at) = (a.seen.clone(), a.at);

    a.write("from the first");
    seal_and_fail_to_send(&mut a, &faulty).await;
    twin.write("from the copy");
    twin.sync().await.unwrap();
    for _ in 0..2 {
        a.sync().await.unwrap();
        twin.sync().await.unwrap();
        b.sync().await.unwrap();
    }
    assert_eq!(texts(&b), ["c:from the copy", "c:from the first"]);
    assert_eq!((&a.seen, &twin.seen), (&b.seen, &b.seen));
    assert!(a.dev.unsent().is_empty() && twin.dev.unsent().is_empty());
}
