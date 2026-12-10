//! The member list is one line (decision D5): a store takes a member entry only on top of the
//! newest one it holds. Times written by a signer never decide who is a member.

mod common;
use common::*;

use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_space::chain::{Action, DeviceStatus, EntryBody, KIND_MEMBER};
use haystash_space::inbox::Quota;
use haystash_space::relay_view::{check_member_entries, check_member_entry, NOT_THE_HEAD};
use haystash_space::store::{LocalStore, MemStore};
use haystash_space::sync::{apply, heads, plan, Applied, Batch, Ingress, Limits, FORK_REASON};
use haystash_space::{resolve, DeviceKeys, EntryId, Error, Hash32, Hlc, MemberView, Sender};

const HOUR: u64 = 3_600_000;

fn id(c: &Claim) -> EntryId {
    Hash32(c.signed_hash().unwrap())
}

fn store_with(fx: &Fx) -> MemStore {
    let mut s = MemStore::new();
    s.put_genesis(&fx.genesis).unwrap();
    for e in &fx.entries {
        s.put_member_entry(id(e), e).unwrap();
    }
    s
}

fn sign_entry(
    key: &SigningKey,
    view: &MemberView,
    prev: (EntryId, u64),
    at: Hlc,
    action: Action,
) -> Claim {
    Claim::sign(
        key,
        KIND_MEMBER,
        &EntryBody {
            v: 1,
            space: view.space.clone(),
            prev: prev.0,
            seq: prev.1 + 1,
            at_hlc: at,
            action,
        },
    )
}

fn push(store: &mut MemStore, es: &[Claim], ingress: Ingress, now: u64) -> Applied {
    let b = Batch {
        member_entries: es.to_vec(),
        ..Default::default()
    };
    apply(store, &b, ingress, 0, now).unwrap()
}

/// Pull everything `from` has that `to` lacks.
fn pull(to: &mut MemStore, from: &MemStore, now: u64) -> Applied {
    let b = plan(from, &heads(to, 0).unwrap(), Limits::default()).unwrap();
    apply(to, &b, Ingress::Replicated, 0, now).unwrap()
}

fn revoked(v: &MemberView, d: &haystash_space::DeviceId) -> bool {
    matches!(v.device(d).unwrap().status, DeviceStatus::Revoked { .. })
}

/// Test 1. R (= A) revokes D (= C). D still holds its key and signs "revoke R" on the old parent,
/// stamped before R's revoke. A store that holds R's revoke refuses it in every ingress mode and
/// reports a fork; the member view does not change. Same with an accomplice.
#[test]
fn back_dated_counter_revoke_is_a_fork_in_every_ingress() {
    let mut fx = Fx::new();
    let v0 = fx.view();
    let (p, pseq, _) = v0.head_pos();
    let (ida, idc) = (fx.a.id().clone(), fx.c.id().clone());
    let rk = fx.a.revoke(&v0, &idc, None, T0 + HOUR).unwrap();
    let now = T0 + HOUR + 1000;
    let mut relay = store_with(&fx);
    let got = push(&mut relay, &rk, Ingress::Pushed, now);
    assert_eq!(got.new_entries.len(), 2);
    let v1 = got.view.clone();
    assert!(revoked(&v1, &idc));

    // Within the 5-minute window, so only the line rule can stop it.
    let back = Hlc::new(T0 + HOUR - 1000, 0);
    let counter = sign_entry(
        &fx.c.keys().sign,
        &v0,
        (p, pseq),
        back,
        Action::Revoke {
            device: ida.clone(),
            last_ok: None,
            last_ok_seq: 0,
        },
    );
    // Ordered by stamps alone, it would have won: this is the attack.
    let mut all = fx.entries.clone();
    all.extend(rk.iter().cloned());
    all.push(counter.clone());
    assert!(revoked(&resolve(&fx.genesis, &all).unwrap(), &ida));

    // Relay push check.
    let held = relay.member_entries().unwrap();
    assert!(matches!(
        check_member_entry(&fx.genesis, &held, &counter, now),
        Err(Error::NotAuthorised(NOT_THE_HEAD))
    ));
    // Every ingress, into the relay and into a device that holds the same line.
    let mut device = store_with(&fx);
    push(&mut device, &rk, Ingress::Replicated, now);
    let (mut relay2, mut device2) = (relay.clone(), device.clone());
    for (store, ingress) in [
        (&mut relay, Ingress::Pushed),
        (&mut relay2, Ingress::Replicated),
        (&mut device2, Ingress::Pushed),
        (&mut device, Ingress::Replicated),
    ] {
        let got = push(store, std::slice::from_ref(&counter), ingress, now);
        assert!(got.new_entries.is_empty());
        assert_eq!(got.member_forks.len(), 1, "{ingress:?}");
        let f = &got.member_forks[0];
        assert_eq!((f.id, f.prev, &f.signer), (id(&counter), p, &idc));
        assert!(f.signed_by_member, "D's signature is evidence");
        assert!(got.rejected.iter().any(|r| r.reason == FORK_REASON));
        assert_eq!(got.view.accepted, v1.accepted);
        assert!(got.view.device(&ida).unwrap().is_active());
        assert!(revoked(&got.view, &idc));
    }
    // Stamped far back (a relay would also refuse it as stale): replicated, still a fork.
    let old = sign_entry(
        &fx.c.keys().sign,
        &v0,
        (p, pseq),
        Hlc::new(T0 + 30, 0),
        Action::Revoke {
            device: ida.clone(),
            last_ok: None,
            last_ok_seq: 0,
        },
    );
    let got = push(&mut device, &[old], Ingress::Replicated, now);
    assert_eq!(got.member_forks.len(), 1);
    assert!(got.view.device(&ida).unwrap().is_active());

    // With an accomplice: D back-dates "add X" on the old parent, X signs "revoke R" on it.
    let x = DeviceKeys::generate();
    let add = sign_entry(
        &fx.c.keys().sign,
        &v0,
        (p, pseq),
        Hlc::new(T0 + HOUR - 2000, 0),
        Action::Add {
            sign_key: x.sign.public().to_vec(),
            box_key: x.boxk.public().to_vec(),
            secrets: fx.c.keyring().seal_all(&v0.space, x.boxk.public()).unwrap(),
        },
    );
    let by_x = sign_entry(
        &x.sign,
        &v0,
        (id(&add), pseq + 1),
        back,
        Action::Revoke {
            device: ida.clone(),
            last_ok: None,
            last_ok_seq: 0,
        },
    );
    let pair = [add.clone(), by_x.clone()];
    assert!(matches!(
        check_member_entries(&fx.genesis, &held, &pair, now),
        Err(Error::NotAuthorised(NOT_THE_HEAD))
    ));
    for ingress in [Ingress::Pushed, Ingress::Replicated] {
        for store in [&mut relay.clone(), &mut device.clone()] {
            let got = push(store, &pair, ingress, now);
            assert!(got.new_entries.is_empty());
            let forks: Vec<_> = got.member_forks.iter().map(|f| f.id).collect();
            assert_eq!(forks.len(), 2);
            assert!(forks.contains(&id(&add)) && forks.contains(&id(&by_x)));
            let fx_ = got.member_forks.iter().find(|f| f.id == id(&by_x)).unwrap();
            assert!(!fx_.signed_by_member, "X is not on the line");
            assert_eq!(got.view.accepted, v1.accepted);
            assert!(got.view.device(&x.id()).is_none());
            assert!(got.view.device(&ida).unwrap().is_active());
        }
    }

    // D, told it is no longer a member, cannot even create an entry.
    let v = fx.publish(rk);
    assert!(matches!(
        fx.c.revoke(&v, &ida, None, now),
        Err(Error::NotAuthorised(_))
    ));
    assert!(matches!(fx.c.rekey(&v, now), Err(Error::NotAuthorised(_))));
}

/// Test 2. Two members append on the same head at a relay: the first applied wins, the second
/// is refused as "not the head" and reported as a fork; re-created on the new head, it is taken.
#[test]
fn race_at_a_relay_first_applied_wins_then_retry() {
    let mut fx = Fx::new();
    let v = fx.view();
    let (s1, s2) = (Sender::generate(), Sender::generate());
    let now = T0 + 1000;
    // B's entry has the later stamp; it arrives first, and wins anyway.
    let ea =
        fx.a.add_sender(&v, s1.public(), &["booking"], Quota::default(), now)
            .unwrap();
    let eb =
        fx.b.add_sender(&v, s2.public(), &["booking"], Quota::default(), now + 50)
            .unwrap();
    let mut relay = store_with(&fx);
    check_member_entry(&fx.genesis, &relay.member_entries().unwrap(), &eb, now + 60).unwrap();
    relay.put_member_entry(id(&eb), &eb).unwrap();
    assert!(matches!(
        check_member_entry(&fx.genesis, &relay.member_entries().unwrap(), &ea, now + 60),
        Err(Error::NotAuthorised(NOT_THE_HEAD))
    ));
    let got = push(
        &mut relay,
        std::slice::from_ref(&ea),
        Ingress::Pushed,
        now + 60,
    );
    assert!(got.new_entries.is_empty());
    assert_eq!(got.member_forks.len(), 1);
    assert_eq!(got.member_forks[0].id, id(&ea));
    assert!(got.view.senders.contains_key(s2.id()) && !got.view.senders.contains_key(s1.id()));

    // A fetches, re-creates on the new head, pushes, and stores it once accepted.
    let mut da = store_with(&fx);
    let pulled = pull(&mut da, &relay, now + 100);
    assert_eq!(pulled.new_entries, vec![id(&eb)]);
    let ea2 =
        fx.a.add_sender(
            &pulled.view,
            s1.public(),
            &["booking"],
            Quota::default(),
            now + 100,
        )
        .unwrap();
    let rv = check_member_entry(
        &fx.genesis,
        &relay.member_entries().unwrap(),
        &ea2,
        now + 110,
    )
    .unwrap();
    relay.put_member_entry(id(&ea2), &ea2).unwrap();
    let mine = push(&mut da, &[ea2], Ingress::Replicated, now + 120);
    assert_eq!(mine.new_entries.len(), 1);
    assert!(mine.member_forks.is_empty());
    assert_eq!(mine.view.accepted, rv.accepted);
    assert!(mine.view.senders.contains_key(s1.id()) && mine.view.senders.contains_key(s2.id()));
}

/// Test 3. Two relays were split: each took a different entry on the same head. A device that
/// holds a line keeps it and reports the other relay's version.
#[test]
fn a_device_keeps_its_line_and_reports_another_relays() {
    let mut fx = Fx::new();
    let v = fx.view();
    let (s1, s2) = (Sender::generate(), Sender::generate());
    let now = T0 + 1000;
    let ea =
        fx.a.add_sender(&v, s1.public(), &["booking"], Quota::default(), now)
            .unwrap();
    let eb =
        fx.b.add_sender(&v, s2.public(), &["booking"], Quota::default(), now)
            .unwrap();
    let (mut r1, mut r2) = (store_with(&fx), store_with(&fx));
    assert_eq!(
        push(&mut r1, std::slice::from_ref(&ea), Ingress::Pushed, now)
            .new_entries
            .len(),
        1
    );
    assert_eq!(
        push(&mut r2, std::slice::from_ref(&eb), Ingress::Pushed, now)
            .new_entries
            .len(),
        1
    );
    let mut dc = store_with(&fx);
    let first = pull(&mut dc, &r1, now + 10);
    assert_eq!(first.new_entries, vec![id(&ea)]);
    let second = pull(&mut dc, &r2, now + 20);
    assert!(second.new_entries.is_empty());
    assert_eq!(second.member_forks.len(), 1);
    let f = &second.member_forks[0];
    assert_eq!((f.id, f.prev, &f.signer), (id(&eb), v.head(), fx.b.id()));
    assert!(f.signed_by_member);
    assert_eq!(second.view.accepted, first.view.accepted);
    assert!(!second.view.senders.contains_key(s2.id()));
    assert_eq!(dc.member_entries().unwrap().len(), fx.entries.len() + 1);
}

/// Test 4. A store with no line yet, handed a batch that holds a fork, picks the same line
/// whatever the batch order (resolve's order is the last resort) and reports the other branch.
#[test]
fn a_fresh_store_resolves_a_forked_batch_deterministically() {
    let mut fx = Fx::new();
    let v = fx.view();
    let (ida, idb) = (fx.a.id().clone(), fx.b.id().clone());
    let ra = fx.a.revoke(&v, &idb, None, T0 + 1000).unwrap();
    let rb = fx.b.revoke(&v, &ida, None, T0 + 1001).unwrap();
    let mut base = fx.entries.clone();
    base.extend(ra.iter().cloned());
    base.extend(rb.iter().cloned());
    let mut lines = vec![];
    for seed in 1..6u64 {
        let mut es = base.clone();
        shuffle(&mut es, seed);
        let mut fresh = MemStore::new();
        let b = Batch {
            genesis: Some(fx.genesis.clone()),
            member_entries: es,
            ..Default::default()
        };
        let got = apply(&mut fresh, &b, Ingress::Replicated, 0, T0 + 2000).unwrap();
        assert_eq!(got.member_forks.len(), 2, "B's revoke and its rekey");
        let forks: Vec<_> = got.member_forks.iter().map(|f| f.id).collect();
        assert!(forks.contains(&id(&rb[0])) && forks.contains(&id(&rb[1])));
        assert!(revoked(&got.view, &idb) && got.view.device(&ida).unwrap().is_active());
        assert_eq!(fresh.member_entries().unwrap().len(), fx.entries.len() + 2);
        lines.push(got.view.accepted);
    }
    assert!(lines.iter().all(|l| *l == lines[0]));
}

/// Test 6. Device A, a relay and device B converge after adds, a revoke and a rekey, each made
/// the documented way: create, push, store on acceptance; the other side pulls.
#[test]
fn sync_converges_after_adds_revoke_and_rekey() {
    let mut fx = Fx::new();
    let mut da = store_with(&fx);
    let mut relay = store_with(&fx);
    let mut db = store_with(&fx);
    let mut now = T0 + 1000;
    // Create on `from`'s view, push to the relay, store on acceptance.
    let commit = |from: &mut MemStore, relay: &mut MemStore, es: &[Claim], now: u64| {
        let pushed = push(relay, es, Ingress::Pushed, now);
        assert_eq!(pushed.new_entries.len(), es.len(), "{:?}", pushed.rejected);
        let mine = push(from, es, Ingress::Replicated, now);
        assert_eq!(mine.new_entries.len(), es.len());
        mine.view
    };
    // A adds a device D.
    let kd = DeviceKeys::generate();
    let v = pull(&mut da, &relay, now).view;
    let add =
        fx.a.add_device(&v, kd.sign.public(), kd.boxk.public(), now)
            .unwrap();
    commit(&mut da, &mut relay, &[add], now);
    // B pulls, then revokes C.
    now += 1000;
    let v = pull(&mut db, &relay, now).view;
    let mut dd = haystash_space::Device::join(kd, &v).unwrap();
    let rk = fx.b.revoke(&v, &fx.c.id().clone(), None, now).unwrap();
    let held = relay.member_entries().unwrap();
    check_member_entries(&fx.genesis, &held, &rk, now).unwrap();
    commit(&mut db, &mut relay, &rk, now);
    // A pulls, then the new device D rekeys.
    now += 1000;
    let v = pull(&mut da, &relay, now).view;
    dd.absorb(&v).unwrap();
    let mut dstore = MemStore::new();
    pull(&mut dstore, &relay, now);
    let k = dd.rekey(&v, now).unwrap();
    commit(&mut dstore, &mut relay, &[k], now);
    now += 1000;
    let va = pull(&mut da, &relay, now);
    let vb = pull(&mut db, &relay, now);
    assert!(va.member_forks.is_empty() && vb.member_forks.is_empty());
    let hs: Vec<_> = [&da, &db, &relay, &dstore]
        .iter()
        .map(|s| heads(*s, 0).unwrap().member_entries)
        .collect();
    assert!(hs.iter().all(|h| *h == hs[0]));
    assert_eq!(va.view.accepted, vb.view.accepted);
    assert_eq!(va.view.epoch, 2);
    assert!(revoked(&va.view, fx.c.id()));
    assert_eq!(va.view.active_devices().count(), 3);
}
