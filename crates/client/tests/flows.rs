//! What an app does with the library, against a real store over HTTP.

mod common;
use common::*;
use haystash_client::{Device, Error, Joining, Kind, MemVault, RootKey, Sender, SigningKey};
use haystash_store::backend::Memory;

async fn world() -> (haystash_store::test_util::Running, Memory, SigningKey) {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    (store(&mem, &key).await, mem, key)
}

#[tokio::test]
async fn two_devices_read_the_same_log_in_the_same_order() {
    let (s, _, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let ticket = a.write("a1");
    assert_eq!(a.dev.unsent(), vec![ticket]);
    a.sync().await.unwrap();
    assert_eq!(texts(&a), ["c:a1"]);
    assert_eq!(a.tickets, [ticket], "its own change comes back marked");
    assert!(a.dev.unsent().is_empty());

    let mut b = a.admit(false).await;
    b.sync().await.unwrap();
    assert_eq!(
        texts(&b),
        ["c:a1"],
        "a new device reads what was written before it"
    );

    // Both write without talking to the store, then sync in any order.
    b.write("b1");
    a.write("a2");
    a.write("a3");
    b.sync().await.unwrap();
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    assert_eq!(a.seen, b.seen);
    assert_eq!(texts(&a), ["c:a1", "c:b1", "c:a2", "c:a3"]);
    assert_eq!(a.dev.position(), b.dev.position());
    assert_eq!(a.dev.members().len(), 3, "the root and two devices");
}

#[tokio::test]
async fn the_code_ties_a_new_device_to_its_approver() {
    let (s, _, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let (joining, request, code) = Joining::start();
    let (other, other_request, other_code) = Joining::start();

    // Someone relaying the request swaps in another device's keys: the code does not match.
    let swapped = a.dev.approve(&other_request, &code, false).await;
    assert!(matches!(swapped, Err(Error::Bad(_))));
    assert!(a.dev.approve(&request, "AAAA-BBBB", false).await.is_err());
    assert_eq!(a.dev.members().len(), 2, "nobody was added");

    let welcome = a.dev.approve(&request, &code, false).await.unwrap();
    let again = a.dev.approve(&request, &code, false).await.unwrap();
    assert_eq!(a.dev.members().len(), 3, "approving twice adds once");

    // A welcome opens only for the device and code it was made for.
    let _ = other_code;
    assert!(other
        .finish(&welcome, Box::new(MemVault::default()))
        .is_err());
    let mut b = App::of(
        joining
            .finish(&again, Box::new(MemVault::default()))
            .unwrap(),
        MemVault::default(),
    );
    a.write("hello");
    a.sync().await.unwrap();
    let items = b.dev.sync().await.unwrap();
    b.apply(items);
    assert_eq!(texts(&b), ["c:hello"]);

    // Without the admin right a device cannot change the lists.
    let (_, request, code) = Joining::start();
    let refused = b.dev.approve(&request, &code, false).await;
    assert!(matches!(refused, Err(Error::Refused { code, .. }) if code == "not-allowed"));
    let refused = b.dev.remove(a.dev.id()).await;
    assert!(matches!(refused, Err(Error::Refused { code, .. }) if code == "not-allowed"));
}

#[tokio::test]
async fn a_sender_delivers_and_a_sealed_delivery_never_expires() {
    let (s, mem, key) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    let sender_key = SigningKey::generate();
    let mut sender = Sender::new(&s.url, a.dev.log(), sender_key.clone());

    // Not on the list yet: the store tells it nothing and takes nothing.
    assert!(matches!(
        sender.deliver(b"early").await,
        Err(Error::Removed)
    ));
    a.dev
        .add_sender(sender_key.public(), "bookings", 1000)
        .await
        .unwrap();
    let receipt = sender.deliver(b"booking 1").await.unwrap();
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    assert_eq!(texts(&a), ["d:bookings:booking 1"]);
    assert_eq!(a.seen, b.seen);
    assert_eq!(receipt.body.position, a.at);

    // Sealed now, posted after the key has changed twice: it still opens.
    let kept = sender.seal(b"booking 2").await.unwrap();
    a.dev.remove(b.dev.id()).await.unwrap();
    let mut c = a.admit(false).await;
    a.dev.remove(c.dev.id()).await.unwrap();
    let first = sender.post(&kept).await.unwrap();
    let second = sender.post(&kept).await.unwrap();
    assert_eq!(
        first.body.position, second.body.position,
        "posting twice adds once"
    );
    a.sync().await.unwrap();
    assert_eq!(texts(&a), ["d:bookings:booking 1", "d:bookings:booking 2"]);

    // The store is down: the sender seals with the key it last saw, and posts when it is back.
    let at = addr(&s);
    s.stop().await;
    let offline = sender.seal(b"booking 3").await.unwrap();
    assert!(matches!(
        sender.post(&offline).await,
        Err(Error::Offline(_))
    ));
    let s = store_at(&at, &mem, &key).await;
    sender.post(&offline).await.unwrap();
    a.sync().await.unwrap();
    assert_eq!(a.seen.last().unwrap(), "d:bookings:booking 3");

    // The removed devices get nothing more.
    assert!(matches!(b.sync().await, Err(Error::Removed)));
    assert!(matches!(c.sync().await, Err(Error::Removed)));

    // A removed sender is refused.
    a.dev.remove(&sender.id()).await.unwrap();
    assert!(matches!(sender.deliver(b"late").await, Err(Error::Removed)));
    assert!(
        sender.post(&offline).await.is_ok(),
        "what it holds a receipt for stays"
    );
    drop(s);
}

#[tokio::test]
async fn a_removed_device_is_out_and_its_queue_goes_nowhere() {
    let (s, _, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(true).await;
    b.sync().await.unwrap();
    b.write("from b, before");
    b.sync().await.unwrap();

    a.dev.remove(b.dev.id()).await.unwrap();
    a.write("after b left");
    a.sync().await.unwrap();
    assert_eq!(texts(&a), ["c:from b, before", "c:after b left"]);

    b.write("from b, after");
    assert!(matches!(b.sync().await, Err(Error::Removed)));
    assert!(matches!(
        b.dev.remove(a.dev.id()).await,
        Err(Error::Removed)
    ));
    a.sync().await.unwrap();
    assert_eq!(
        a.seen.len(),
        2,
        "nothing of b's arrived after it was removed"
    );
    let listed = a.dev.members();
    assert!(listed.iter().any(|m| m.id == b.dev.id() && m.removed));
}

#[tokio::test]
async fn a_snapshot_replaces_the_entries_before_it() {
    let (s, _, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    b.sync().await.unwrap();
    for i in 0..20 {
        a.write(&format!("a{i}"));
    }
    a.sync().await.unwrap();

    // b writes one change that gets into the log, and stops before reading it back.
    b.write("b-early");
    let _unapplied = b.dev.sync().await.unwrap();
    b.reopen();
    // And one that never left the device.
    b.write("b-late");

    a.sync().await.unwrap();
    assert_eq!(a.seen.len(), 21);
    a.snapshot().await.unwrap();
    let status = s.store.status(&a.dev.log()).await.unwrap();
    assert_eq!(status.trimmed_to, a.at);
    a.write("a-after");
    a.sync().await.unwrap();

    // A new device starts from the snapshot.
    let mut c = a.admit(false).await;
    let items = c.dev.sync().await.unwrap();
    assert!(matches!(items[0].kind, Kind::Snapshot { .. }));
    c.apply(items);
    assert_eq!(c.seen, a.seen);

    // b was away while the log was trimmed: it starts from the snapshot too. The change that
    // was already in the log is not sent again; the one that was not, is.
    b.sync().await.unwrap();
    a.sync().await.unwrap();
    c.sync().await.unwrap();
    assert_eq!(b.seen, a.seen);
    assert_eq!(c.seen, a.seen);
    assert_eq!(a.seen.iter().filter(|l| *l == "c:b-early").count(), 1);
    assert_eq!(a.seen.iter().filter(|l| *l == "c:b-late").count(), 1);
    assert!(b.dev.unsent().is_empty());

    // A second snapshot: the first one's blob is gone, and a newer device still starts.
    a.snapshot().await.unwrap();
    let mut d = a.admit(false).await;
    d.sync().await.unwrap();
    assert_eq!(d.seen, a.seen);
}

#[tokio::test]
async fn the_root_key_restores_when_every_device_is_lost() {
    let (s, _, _) = world().await;
    let (mut a, root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.write("one");
    a.sync().await.unwrap();
    a.dev.remove(b.dev.id()).await.unwrap(); // a second epoch
    a.write("two");
    a.sync().await.unwrap();
    a.snapshot().await.unwrap();
    a.write("three");
    a.sync().await.unwrap();
    let kept = root.export();
    let before = a.seen.clone();
    drop(a);
    assert!(matches!(b.sync().await, Err(Error::Removed)));

    let root = RootKey::parse(&kept).unwrap();
    assert!(RootKey::parse("haystash-root-AAAA").is_err());
    let vault = MemVault::default();
    let dev = root.recover(&s.url, Box::new(vault.clone())).await.unwrap();
    let mut d = App::of(dev, vault);
    d.sync().await.unwrap();
    assert_eq!(d.seen, before);

    // The restored device has the admin right and carries on.
    d.write("four");
    let mut e = d.admit(false).await;
    d.sync().await.unwrap();
    e.sync().await.unwrap();
    assert_eq!(e.seen, d.seen);
    assert_eq!(d.seen.last().unwrap(), "c:four");
}

#[tokio::test]
async fn restarts_and_an_unreachable_store_lose_nothing() {
    let (s, mem, key) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    a.write("one");
    a.sync().await.unwrap();

    // Handed out but not acknowledged: handed out again after a restart.
    let first = b.dev.sync().await.unwrap();
    assert_eq!(first.len(), 2, "the entry that added b, and one change");
    b.reopen();
    let again = b.dev.sync().await.unwrap();
    assert_eq!(first, again);
    b.apply(again);
    b.reopen();
    assert!(
        b.dev.sync().await.unwrap().is_empty(),
        "acknowledged: not again"
    );

    // The store goes away. Writes queue in the vault, across restarts.
    let at = addr(&s);
    s.stop().await;
    a.write("two");
    assert!(matches!(a.sync().await, Err(Error::Offline(_))));
    a.reopen();
    a.write("three");
    assert!(matches!(a.sync().await, Err(Error::Offline(_))));
    assert_eq!(a.dev.unsent().len(), 2);

    let _s = store_at(&at, &mem, &key).await;
    a.sync().await.unwrap();
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    assert_eq!(texts(&a), ["c:one", "c:two", "c:three"]);
    assert_eq!(a.seen, b.seen);

    // An empty vault holds no device.
    assert!(Device::open(Box::new(MemVault::default()))
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn waiting_returns_when_something_arrives() {
    let (s, _, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    b.sync().await.unwrap();
    let waiting = tokio::spawn(async move {
        let started = std::time::Instant::now();
        let items = b.dev.wait(20_000).await.unwrap();
        (items, started.elapsed())
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    a.write("ping");
    a.sync().await.unwrap();
    let (items, took) = waiting.await.unwrap();
    assert_eq!(items.len(), 1);
    assert!(took < std::time::Duration::from_secs(10));
}

#[tokio::test]
async fn blobs_are_sealed_beside_the_log() {
    let (s, mem, _) = world().await;
    let (mut a, _root) = App::create(&s.url).await;
    let mut b = a.admit(false).await;
    b.sync().await.unwrap();
    let scan = vec![7u8; 100_000];
    let blob = a.dev.put_blob(&scan).await.unwrap();
    a.write(&serde_json::to_string(&blob).unwrap());
    a.sync().await.unwrap();
    b.sync().await.unwrap();
    let named = serde_json::from_str(b.seen[0].strip_prefix("c:").unwrap()).unwrap();
    assert_eq!(b.dev.get_blob(&named).await.unwrap(), scan);
    let plain_run = [7u8; 64];
    let leaked = {
        let held = mem.0.lock().unwrap();
        held.values().any(|v| v.windows(64).any(|w| w == plain_run))
    };
    assert!(!leaked, "the store holds no run of the blob's plaintext");
    a.dev.delete_blob(&blob).await.unwrap();
    assert!(b.dev.get_blob(&named).await.is_err());
}
