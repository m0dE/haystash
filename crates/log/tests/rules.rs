//! The rules of the log, one test per rule or attack.

mod common;
use common::*;
use haystash_core::crypto::SigningKey;
use haystash_core::encoding::{b64, unb64};
use haystash_log::entry::*;
use haystash_log::keys::{self, Identity, KeyRing};
use haystash_log::state::*;
use haystash_log::{ChainRef, H32};

fn ignored(a: &Accepted) -> Option<&Reason> {
    match &a.what {
        What::Ignored(r) => Some(r),
        _ => None,
    }
}

fn counted(a: &Accepted) -> bool {
    ignored(a).is_none()
}

#[test]
fn a_change_and_a_delivery_reach_every_device_and_nobody_else() {
    let (mut c, _root, a) = Chain::new();
    let sender = SigningKey::generate();
    c.append(a.control(&c, vec![sender_op(&sender)])).unwrap();

    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);

    let change = c.append(a.data(&c, b"room 12 is clean")).unwrap();
    let booking = c.append(deliver(&c, &sender, 0, b"guest: Ada")).unwrap();

    for dev in [&a, &b] {
        let What::Data(body) = &change.what else {
            panic!()
        };
        assert_eq!(
            dev.ring.open_data(&change.author, body).unwrap(),
            b"room 12 is clean"
        );
        let What::Delivery(body) = &booking.what else {
            panic!()
        };
        assert_eq!(
            dev.ring.open_delivery(&booking.author, body).unwrap(),
            b"guest: Ada"
        );
    }
    // A device that was never added holds no secret and opens nothing.
    let stranger = Dev::new();
    let What::Data(body) = &change.what else {
        panic!()
    };
    assert!(stranger.ring.open_data(&change.author, body).is_err());
    // Neither body carries the plaintext.
    let raw = serde_json::to_string(&c.records).unwrap();
    assert!(!raw.contains(&b64(b"room 12 is clean")) && !raw.contains("room 12"));
}

#[test]
fn a_sealed_body_does_not_open_as_another_authors_or_in_another_log() {
    let (mut c, _root, a) = Chain::new();
    let x = c.append(a.data(&c, b"secret")).unwrap();
    let What::Data(body) = &x.what else { panic!() };
    assert!(a.ring.open_data("someone-else", body).is_err());
    let mut moved = body.clone();
    moved.log = H32([7; 32]);
    assert!(a.ring.open_data(&x.author, &moved).is_err());
}

#[test]
fn a_removed_device_writes_nothing_that_counts_and_opens_nothing_new() {
    let (mut c, _root, mut a) = Chain::new();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, true)]))
        .unwrap();
    b.absorb(&c, &added);

    let (ops, _) = remove_ops(&c, &b.key_id());
    let removal = c.append(a.control(&c, ops)).unwrap();
    a.absorb(&c, &removal);
    assert_eq!(c.state.epoch(), 1);

    // The store refuses the removed device, whatever it writes.
    assert_eq!(
        c.append(b.data_in(&c, 0, b"x")).unwrap_err(),
        Reason::Removed
    );
    assert_eq!(
        c.append(b.control(&c, vec![sender_op(&SigningKey::generate())]))
            .unwrap_err(),
        Reason::Removed
    );
    // A careless store that appends it anyway changes nothing: every reader ignores it.
    let forced = c.force(b.data_in(&c, 0, b"x"));
    assert_eq!(ignored(&forced), Some(&Reason::Removed));

    // The new epoch's secret was not sealed to it.
    let What::Control(ops) = &removal.what else {
        panic!()
    };
    let Op::Epoch(e) = ops.last().unwrap() else {
        panic!()
    };
    assert!(b.ring.absorb_epoch(&c.log, &b.id, e).is_err());
    let later = c.append(a.data(&c, b"after the removal")).unwrap();
    let What::Data(body) = &later.what else {
        panic!()
    };
    assert!(b.ring.open_data(&later.author, body).is_err());
    assert_eq!(
        a.ring.open_data(&later.author, body).unwrap(),
        b"after the removal"
    );
}

#[test]
fn a_removed_sender_cannot_deliver_even_with_an_old_epoch() {
    let (mut c, _root, a) = Chain::new();
    let sender = SigningKey::generate();
    c.append(a.control(&c, vec![sender_op(&sender)])).unwrap();
    let queued = deliver(&c, &sender, 0, b"sealed before the removal");
    let id = haystash_core::crypto::key_id(sender.public());
    c.append(a.control(&c, vec![Op::Remove { key: id }]))
        .unwrap();
    assert_eq!(c.append(queued.clone()).unwrap_err(), Reason::Removed);
    assert_eq!(ignored(&c.force(queued)), Some(&Reason::Removed));
}

#[test]
fn a_sealed_delivery_never_expires_but_a_stale_change_is_refused() {
    let (mut c, _root, mut a) = Chain::new();
    let sender = SigningKey::generate();
    c.append(a.control(&c, vec![sender_op(&sender)])).unwrap();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);

    // Sealed in epoch 0 and still waiting to be sent.
    let queued = deliver(&c, &sender, 0, b"late booking");
    let stale = a.data(&c, b"written before the key change");

    // Two key changes pass.
    for _ in 0..2 {
        let (epoch, _) =
            keys::start_epoch(&c.log, c.state.epoch() + 1, &c.state.recipients()).unwrap();
        let x = c.append(a.control(&c, vec![Op::Epoch(epoch)])).unwrap();
        a.absorb(&c, &x);
        b.absorb(&c, &x);
    }
    assert_eq!(c.state.epoch(), 2);

    let late = c.append(queued).unwrap();
    let What::Delivery(body) = &late.what else {
        panic!()
    };
    assert_eq!(body.epoch, 0);
    assert_eq!(
        b.ring.open_delivery(&late.author, body).unwrap(),
        b"late booking"
    );

    // A device still holds its change, so it is told to seal it again.
    assert_eq!(c.append(stale.clone()).unwrap_err(), Reason::StaleEpoch);
    assert_eq!(ignored(&c.force(stale)), Some(&Reason::StaleEpoch));
    assert!(c.append(a.data(&c, b"sealed again")).is_ok());
    // An epoch the log has not had is refused for a delivery too.
    let future = keys::delivery(&sender, &c.log, 9, c.state.box_pub(0).unwrap(), b"x").unwrap();
    assert_eq!(c.append(future).unwrap_err(), Reason::UnknownEpoch);
}

#[test]
fn a_new_device_reads_every_epoch_and_a_wrong_secret_is_refused() {
    let (mut c, _root, mut a) = Chain::new();
    let old = c.append(a.data(&c, b"epoch 0")).unwrap();
    let (epoch, _) = keys::start_epoch(&c.log, 1, &c.state.recipients()).unwrap();
    let x = c.append(a.control(&c, vec![Op::Epoch(epoch)])).unwrap();
    a.absorb(&c, &x);
    let new = c.append(a.data(&c, b"epoch 1")).unwrap();

    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);
    for (entry, text) in [(&old, &b"epoch 0"[..]), (&new, &b"epoch 1"[..])] {
        let What::Data(body) = &entry.what else {
            panic!()
        };
        assert_eq!(b.ring.open_data(&entry.author, body).unwrap(), text);
    }

    // An admin that publishes one key and seals another secret is caught by the recipient.
    let (mut lying, _) = keys::start_epoch(&c.log, 2, &c.state.recipients()).unwrap();
    let (other, _) = keys::start_epoch(&c.log, 2, &c.state.recipients()).unwrap();
    lying.box_pub = other.box_pub;
    assert!(b.ring.absorb_epoch(&c.log, &b.id, &lying).is_err());
}

#[test]
fn control_entries_form_one_line() {
    let (mut c, _root, a) = Chain::new();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, true)]))
        .unwrap();
    b.absorb(&c, &added);

    // Two admins act at once, both naming the same latest control entry.
    let first = a.control(&c, vec![sender_op(&SigningKey::generate())]);
    let second = b.control(&c, vec![sender_op(&SigningKey::generate())]);
    c.append(first).unwrap();
    assert_eq!(c.append(second.clone()).unwrap_err(), Reason::StaleControl);
    let before = c.state.members().count();
    assert_eq!(ignored(&c.force(second)), Some(&Reason::StaleControl));
    assert_eq!(c.state.members().count(), before);
    // The second admin reads on and tries again.
    assert!(c
        .append(b.control(&c, vec![sender_op(&SigningKey::generate())]))
        .is_ok());
}

#[test]
fn each_key_writes_only_its_kind() {
    let (mut c, root, a) = Chain::new();
    let sender = SigningKey::generate();
    c.append(a.control(&c, vec![sender_op(&sender)])).unwrap();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);

    // A device that is not an admin cannot change the lists.
    let op = sender_op(&SigningKey::generate());
    assert_eq!(
        c.append(b.control(&c, vec![op.clone()])).unwrap_err(),
        Reason::NotAllowed
    );
    // A sender cannot write a change or a control entry; a device cannot write a delivery.
    let as_data = keys::data(&sender, &a.ring, &c.log, 0, c.seen(), 1, b"x").unwrap();
    assert_eq!(c.append(as_data).unwrap_err(), Reason::NotAllowed);
    let as_control = keys::control(
        &sender,
        &c.log,
        &c.state.control_tip(),
        None,
        vec![op.clone()],
    );
    assert_eq!(c.append(as_control).unwrap_err(), Reason::NotAllowed);
    assert_eq!(
        c.append(deliver(&c, &a.id.signing, 0, b"x")).unwrap_err(),
        Reason::NotAllowed
    );
    // A key the log does not list writes nothing.
    let stranger = Dev::new();
    assert_eq!(
        c.append(deliver(&c, &stranger.id.signing, 0, b"x"))
            .unwrap_err(),
        Reason::UnknownSigner
    );
    // The root may change the lists and needs no chain memory.
    let by_root = keys::control(
        &root.signing,
        &c.log,
        &c.state.control_tip(),
        None,
        vec![op],
    );
    assert!(c.append(by_root).is_ok());
}

#[test]
fn control_entries_that_break_a_rule_do_not_count() {
    let (mut c, root, a) = Chain::new();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);
    let bad = |c: &Chain, ops: Vec<Op>| match c.state.check(&a.control(c, ops)) {
        Err(Reason::BadOps(_)) => true,
        other => panic!("expected a refusal, got {other:?}"),
    };

    // Removing a device without a new epoch.
    assert!(bad(&c, vec![Op::Remove { key: b.key_id() }]));
    // A new epoch that leaves a device out, or still includes the one removed.
    let all = c.state.recipients();
    let without_a: Vec<_> = all.iter().filter(|r| r.0 != a.key_id()).cloned().collect();
    let (short, _) = keys::start_epoch(&c.log, 1, &without_a).unwrap();
    assert!(bad(&c, vec![Op::Epoch(short)]));
    let (still_all, _) = keys::start_epoch(&c.log, 1, &all).unwrap();
    assert!(bad(
        &c,
        vec![Op::Remove { key: b.key_id() }, Op::Epoch(still_all.clone())]
    ));
    // An epoch that is not the next one, or not last.
    let (skipped, _) = keys::start_epoch(&c.log, 5, &all).unwrap();
    assert!(bad(&c, vec![Op::Epoch(skipped)]));
    assert!(bad(
        &c,
        vec![Op::Epoch(still_all), sender_op(&SigningKey::generate())]
    ));
    // A new device without every epoch's secret; a key listed twice; the root removed; nothing.
    let n = Identity::generate();
    assert!(bad(
        &c,
        vec![Op::AddDevice {
            sign_pub: n.signing.public().to_vec(),
            box_pub: n.boxk.public().to_vec(),
            admin: false,
            secrets: vec![],
        }]
    ));
    assert!(bad(&c, vec![a.add_op(&c, &b.id, false)]));
    assert!(bad(&c, vec![Op::Remove { key: root.id() }]));
    assert!(bad(
        &c,
        vec![Op::Remove {
            key: "nobody".into()
        }]
    ));
    assert!(bad(&c, vec![]));
    // A removed key cannot be listed again.
    let (ops, _) = remove_ops(&c, &b.key_id());
    c.append(a.control(&c, ops)).unwrap();
    assert!(bad(&c, vec![Op::Remove { key: b.key_id() }]));
}

#[test]
fn an_entry_for_another_log_does_not_count() {
    let (mut c, _root, a) = Chain::new();
    let (other, _, _) = Chain::new();
    let foreign = keys::data(&a.id.signing, &a.ring, &other.log, 0, c.seen(), 1, b"x").unwrap();
    assert_eq!(c.append(foreign).unwrap_err(), Reason::WrongLog);
}

#[test]
fn a_changed_signature_and_a_changed_body_both_stop_the_reader() {
    let (mut c, _root, a) = Chain::new();
    let good = a.data(&c, b"hello");

    // The id does not cover the signature, so the chain still holds. A reader that ignored
    // the entry would disagree with one that was shown the true signature: it stops instead.
    let mut sig = unb64(&good.sig).unwrap();
    sig[100] ^= 1;
    let mut bad_sig = good.clone();
    bad_sig.sig = b64(&sig);
    assert_eq!(c.state.check(&bad_sig).unwrap_err(), Reason::BadSignature);
    let spoiled = c.next(bad_sig);
    assert_eq!(
        c.state.clone().accept(&spoiled).unwrap_err(),
        Fatal::Signature { position: 2 }
    );

    // A store that changes a body after chaining it is caught by the chain.
    c.append(a.data(&c, b"real")).unwrap();
    let mut reader = LogState::genesis(c.log, &c.records[0]).unwrap();
    let mut altered = c.records[1].clone();
    altered.entry = a.data(&c, b"fake");
    assert_eq!(reader.accept(&altered), Err(Fatal::Chain { position: 2 }));
    assert_eq!(reader.position(), 1);
}

#[test]
fn a_store_cannot_reorder_drop_or_replay_records() {
    let (mut c, _root, a) = Chain::new();
    for i in 0..4u8 {
        c.append(a.data(&c, &[i])).unwrap();
    }
    let mut r = LogState::genesis(c.log, &c.records[0]).unwrap();
    r.accept(&c.records[1]).unwrap();
    // Dropped.
    assert_eq!(
        r.accept(&c.records[3]),
        Err(Fatal::Gap {
            expected: 3,
            got: 4
        })
    );
    // Replayed.
    assert_eq!(
        r.accept(&c.records[1]),
        Err(Fatal::Gap {
            expected: 3,
            got: 2
        })
    );
    // Reordered: record 4's entry served as position 3.
    let mut swapped = c.records[3].clone();
    swapped.position = 3;
    assert_eq!(r.accept(&swapped), Err(Fatal::Chain { position: 3 }));
    assert!(r.accept(&c.records[2]).is_ok());
}

#[test]
fn a_devices_change_counts_once_and_in_its_turn() {
    let (mut c, _root, a) = Chain::new();
    let first = a.data(&c, b"charge 50");
    assert!(counted(&c.force(first.clone())));
    let second = a.data(&c, b"charge 20");
    assert!(counted(&c.force(second.clone())));

    // A store chains a change it already has, under a fresh position: the newest, an older one.
    assert_eq!(ignored(&c.force(second)), Some(&Reason::OutOfTurn));
    assert_eq!(ignored(&c.force(first)), Some(&Reason::OutOfTurn));
    assert_eq!(c.state.count(&a.key_id()), 2);

    // A store chains the device's fourth change before its third: the fourth has no effect
    // there, the third counts, and the fourth counts when it is chained in its turn.
    let seen = c.seen();
    let make = |n, text: &[u8]| keys::data(&a.id.signing, &a.ring, &c.log, 0, seen, n, text);
    let (third, fourth) = (make(3, b"x").unwrap(), make(4, b"y").unwrap());
    assert_eq!(ignored(&c.force(fourth.clone())), Some(&Reason::OutOfTurn));
    assert!(counted(&c.force(third)));
    assert!(counted(&c.force(fourth)));

    // Control and snapshot entries are not numbered, and do not disturb the count.
    c.append(a.control(&c, vec![sender_op(&Identity::generate().signing)]))
        .unwrap();
    assert!(counted(&c.force(a.data(&c, b"charge 5"))));
    // A reader from the first record agrees on every one of them.
    assert_eq!(c.replay().0, c.state);
}

#[test]
fn a_control_entry_and_a_snapshot_chained_again_change_nothing() {
    let (mut c, _root, a) = Chain::new();
    let add = a.control(&c, vec![sender_op(&Identity::generate().signing)]);
    c.append(add.clone()).unwrap();
    assert_eq!(ignored(&c.force(add)), Some(&Reason::StaleControl));

    c.append(a.data(&c, b"1")).unwrap();
    let snapshot = |c: &Chain, state: &[u8]| {
        let (blob, _) = a.ring.seal_blob(&c.log, 0, state).unwrap();
        let tip = c.state.control_tip();
        keys::snapshot(&a.id.signing, &c.log, 0, c.seen(), tip, blob)
    };
    let old = snapshot(&c, b"an older state");
    c.append(old.clone()).unwrap();
    c.append(a.data(&c, b"2")).unwrap();
    let covers = c.seen().position;
    c.append(snapshot(&c, b"a newer state")).unwrap();
    let latest = c.state.snapshot();
    // The older snapshot's entry, chained again: the latest snapshot is still the latest.
    c.force(old);
    assert_eq!(c.state.snapshot(), latest);
    assert_eq!(latest.unwrap().covers, covers);
}

#[test]
fn only_the_root_may_leave_out_what_it_saw() {
    let (mut c, root, a) = Chain::new();
    let op = || vec![sender_op(&Identity::generate().signing)];
    let tip = c.state.control_tip();
    let blind = keys::control(&a.id.signing, &c.log, &tip, None, op());
    assert!(matches!(c.append(blind), Err(Reason::BadOps(_))));
    let by_root = keys::control(&root.signing, &c.log, &tip, None, op());
    assert!(c.append(by_root).is_ok());
}

#[test]
fn two_histories_are_exposed_when_an_entry_crosses_over() {
    let (mut c, _root, a) = Chain::new();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, false)]))
        .unwrap();
    b.absorb(&c, &added);

    // The store shows A one history and B another from here on.
    let mut for_a = Chain {
        log: c.log,
        records: c.records.clone(),
        state: c.state.clone(),
    };
    let mut for_b = Chain {
        log: c.log,
        records: c.records.clone(),
        state: c.state.clone(),
    };
    for_a.append(a.data(&for_a, b"only A sees this")).unwrap();
    for_b.append(b.data(&for_b, b"only B sees this")).unwrap();

    // B writes again, naming what it saw. The moment the store shows that entry to A, A stops.
    let from_b = b.data(&for_b, b"B again");
    let rec = {
        let position = for_a.state.position() + 1;
        let id = entry_id(&from_b).unwrap();
        Record {
            position,
            at_ms: 0,
            control_before: 0,
            head: chain(&c.log, &for_a.seen().head, position, &id),
            entry: from_b,
        }
    };
    assert!(matches!(for_a.state.accept(&rec), Err(Fatal::Split { .. })));
}

#[test]
fn an_entry_cannot_claim_to_have_seen_the_future() {
    let (mut c, _root, a) = Chain::new();
    let ahead = ChainRef {
        position: 99,
        head: H32([1; 32]),
    };
    let entry = keys::data(&a.id.signing, &a.ring, &c.log, 0, ahead, 1, b"x").unwrap();
    assert_eq!(c.append(entry).unwrap_err(), Reason::SeenAhead);
}

#[test]
fn a_state_resumed_from_the_control_line_equals_one_replayed_from_the_start() {
    let (mut c, _root, mut a) = Chain::new();
    let sender = SigningKey::generate();
    c.append(a.data(&c, b"1")).unwrap();
    c.append(a.control(&c, vec![sender_op(&sender)])).unwrap();
    let mut b = Dev::new();
    let added = c
        .append(a.control(&c, vec![a.add_op(&c, &b.id, true)]))
        .unwrap();
    b.absorb(&c, &added);
    c.append(b.data(&c, b"2")).unwrap();

    // A snapshot of the state at this position.
    let at = c.seen();
    let (blob, sealed) = a.ring.seal_blob(&c.log, 0, b"the state").unwrap();
    let marker = keys::snapshot(&a.id.signing, &c.log, 0, at, c.state.control_tip(), blob);
    let snap = c.append(marker).unwrap();
    assert_eq!(c.state.snapshot().unwrap().covers, at.position);
    assert_eq!(
        a.ring.open_blob(&c.log, 0, &blob, &sealed).unwrap(),
        b"the state"
    );

    let (ops, _) = remove_ops(&c, &b.key_id());
    let x = c.append(a.control(&c, ops)).unwrap();
    a.absorb(&c, &x);
    c.append(deliver(&c, &sender, 1, b"3")).unwrap();

    // A new reader starts at the snapshot and finds the snapshot entry in the chain.
    let What::Snapshot(body) = &snap.what else {
        panic!()
    };
    let resume = Resume {
        position: body.seen.position,
        head: body.seen.head,
        control_at: body.control_at,
    };
    let mut r = LogState::resume(c.log, &c.control_records(), resume).unwrap();
    let mut found = false;
    for rec in &c.records[at.position as usize..] {
        let acc = r.accept(rec).unwrap();
        found |= acc.id == snap.id && matches!(acc.what, What::Snapshot(_));
    }
    assert!(found);
    let (full, _) = c.replay();
    assert_eq!(
        serde_json::to_value(&r).unwrap()["members"],
        serde_json::to_value(&full).unwrap()["members"]
    );
    assert_eq!(r.chain_ref(), full.chain_ref());
    assert_eq!(r.control(), full.control());
    assert_eq!(r.epoch(), full.epoch());

    // A snapshot naming the wrong control entry does not count.
    let wrong = keys::snapshot(&a.id.signing, &c.log, 1, c.seen(), c.log, blob);
    assert_eq!(c.append(wrong).unwrap_err(), Reason::BadSnapshot);
    // A control line that is cut short, or belongs to another log, is refused.
    let cut = &c.control_records()[..2];
    assert!(LogState::resume(
        c.log,
        cut,
        Resume {
            position: 99,
            head: H32::ZERO,
            control_at: c.state.control_tip()
        }
    )
    .is_err());
    let (other, _, _) = Chain::new();
    assert!(LogState::genesis(other.log, &c.records[0]).is_err());
}

#[test]
fn the_root_key_reads_everything_and_admits_a_new_device() {
    let (mut c, root, mut a) = Chain::new();
    let first = c.append(a.data(&c, b"before")).unwrap();
    let (epoch, _) = keys::start_epoch(&c.log, 1, &c.state.recipients()).unwrap();
    let x = c.append(a.control(&c, vec![Op::Epoch(epoch)])).unwrap();
    a.absorb(&c, &x);
    let second = c.append(a.data(&c, b"after")).unwrap();

    // Every device is lost. The root rebuilds its key ring from the control line alone.
    let mut ring = KeyRing::new();
    let g: GenesisBody = serde_json::from_slice(&unb64(&c.records[0].entry.body).unwrap()).unwrap();
    keys::open_genesis(&mut ring, &root, &g).unwrap();
    let (_, all) = c.replay();
    for acc in &all {
        if let What::Control(ops) = &acc.what {
            for op in ops {
                if let Op::Epoch(e) = op {
                    ring.absorb_epoch(&c.log, &root, e).unwrap();
                }
            }
        }
    }
    for (entry, text) in [(&first, &b"before"[..]), (&second, &b"after"[..])] {
        let What::Data(body) = &entry.what else {
            panic!()
        };
        assert_eq!(ring.open_data(&entry.author, body).unwrap(), text);
    }

    // It admits a new device, which then reads everything too.
    let mut n = Dev::new();
    let op = Op::AddDevice {
        sign_pub: n.id.signing.public().to_vec(),
        box_pub: n.id.boxk.public().to_vec(),
        admin: true,
        secrets: ring
            .seal_all_to(&c.log, &n.key_id(), n.id.boxk.public())
            .unwrap(),
    };
    let entry = keys::control(
        &root.signing,
        &c.log,
        &c.state.control_tip(),
        None,
        vec![op],
    );
    let added = c.append(entry).unwrap();
    n.absorb(&c, &added);
    let What::Data(body) = &first.what else {
        panic!()
    };
    assert_eq!(n.ring.open_data(&first.author, body).unwrap(), b"before");
    assert!(c.append(n.data(&c, b"back in business")).is_ok());
}

#[test]
fn the_genesis_of_a_log_cannot_be_swapped() {
    let (c, _root, _a) = Chain::new();
    // Another root signs a genesis; it has another id, so it is another log.
    let (other, _, _) = Chain::new();
    assert_ne!(c.log, other.log);
    assert!(matches!(
        LogState::genesis(c.log, &other.records[0]),
        Err(Fatal::Genesis(_))
    ));
    // The right genesis at the wrong position or with the wrong chain value is refused.
    let mut moved = c.records[0].clone();
    moved.head = H32([9; 32]);
    assert_eq!(
        LogState::genesis(c.log, &moved).unwrap_err(),
        Fatal::Chain { position: 1 }
    );
}
