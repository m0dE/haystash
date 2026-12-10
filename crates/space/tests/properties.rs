//! Property tests for the guarantees design 01 states for this layer (G2, G3, G7 and the
//! member-chain, inbox, rekey and segment rules). Signing is the slow part, so most properties
//! build their signed objects once and let proptest vary orders, subsets and positions.

mod common;
use common::*;

use haystash_core::Claim;
use haystash_space::chain::{Action, DeviceStatus, EntryBody};
use haystash_space::change::{
    check_clock, check_link, verify_change, ChainTip, Payload, VerifiedChange,
};
use haystash_space::hlc::{Hlc, MAX_AHEAD_MS};
use haystash_space::inbox::{verify_delivery, DeliveryRef, Quota, QuotaUsage};
use haystash_space::member::{Device, DeviceKeys};
use haystash_space::order::{OpenedChange, Replica};
use haystash_space::relay_view::{check_change, check_delivery};
use haystash_space::segment;
use haystash_space::store::{LocalStore, MemStore, StoredChange};
use haystash_space::sync::{apply, Batch, Ingress};
use haystash_space::{resolve, DeliveryId, Error, Hash32, MemberView, Sender};
use proptest::prelude::*;
use serde_json::json;
use std::sync::OnceLock;

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

/// A chain of `n` changes by `dev`, stamped `start + i * step`.
fn chain(
    dev: &Device,
    view: &MemberView,
    n: usize,
    start: u64,
    step: u64,
    p: impl Fn(usize) -> Payload,
) -> Vec<VerifiedChange> {
    let mut out: Vec<VerifiedChange> = vec![];
    for i in 0..n {
        let prev = out.last().map(|c| c.id);
        out.push(forge(
            dev,
            view,
            i as u64 + 1,
            prev,
            Hlc::new(start + i as u64 * step, 0),
            &p(i),
        ));
    }
    out
}

// ---- G3: same changes, any order, same state -------------------------------------------------

struct Pool {
    before_revoke: MemberView,
    after_revoke: MemberView,
    changes: Vec<OpenedChange>,
    booking: DeliveryRef,
}

fn pool() -> &'static Pool {
    static P: OnceLock<Pool> = OnceLock::new();
    P.get_or_init(|| {
        let mut fx = Fx::new();
        let v = fx.view();
        let s = Sender::generate();
        let e =
            fx.a.add_sender(&v, s.public(), &["booking"], Quota::default(), T0 + 5)
                .unwrap();
        let v = fx.publish([e]);
        let booking = DeliveryRef {
            sender: s.id().clone(),
            id: DeliveryId([9; 16]),
        };
        let mut x: u64 = 0x9e37_79b9;
        let mut rnd = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % m
        };
        let mut all = vec![];
        for (k, dev) in [&fx.a, &fx.b, &fx.c].into_iter().enumerate() {
            let mut prev = None;
            let mut t = T0 + 1000 + k as u64;
            for i in 0..7u64 {
                t += 1 + rnd(40);
                let rec = format!("r{}", rnd(3));
                let mut ops = vec![if rnd(6) == 0 {
                    haystash_space::records::RecordOp::delete("rooms", &rec).to_value()
                } else {
                    set("rooms", &rec, &format!("f{}", rnd(2)), json!(rnd(100)))
                }];
                let mut p = payload(vec![]);
                // A and B both turn the same delivery into a booking with their own record id.
                if i == 3 && k < 2 {
                    ops.push(set("bookings", &format!("bk-{k}"), "room", json!(101)));
                    p.from_delivery = Some(booking.clone());
                }
                p.ops = ops;
                let c = forge(dev, &v, i + 1, prev, Hlc::new(t, rnd(3) as u16), &p);
                prev = Some(c.id);
                all.push(fx.a.open(&c).unwrap());
            }
        }
        // C is revoked after its third change; its changes 4..7 must not count.
        let c3 = all
            .iter()
            .find(|c| c.device == *fx.c.id() && c.seq == 3)
            .unwrap();
        let tip = ChainTip {
            seq: 3,
            id: c3.id,
            hlc: c3.hlc,
        };
        let [r, k] =
            fx.a.revoke(&v, &fx.c.id().clone(), Some(tip), T0 + 5000)
                .unwrap();
        let after = fx.publish([r, k]);
        Pool {
            before_revoke: v,
            after_revoke: after,
            changes: all,
            booking,
        }
    })
}

#[test]
fn pool_facts() {
    let p = pool();
    let mut r = Replica::new(p.after_revoke.clone(), 1);
    for c in &p.changes {
        r.insert(c.clone());
    }
    let counted = r.ordered();
    assert_eq!(
        counted.len(),
        7 + 7 + 3,
        "C's changes after last_ok do not count"
    );
    assert_eq!(
        r.store().list("bookings").len(),
        1,
        "the delivery took effect once"
    );
    let first_taker = counted
        .iter()
        .find(|c| c.payload.from_delivery.as_ref() == Some(&p.booking))
        .unwrap();
    // The pool holds 7 changes per device, A then B then C.
    let k = p
        .changes
        .iter()
        .position(|c| c.id == first_taker.id)
        .unwrap()
        / 7;
    assert_eq!(r.store().list("bookings")[0].0, format!("bk-{k}"));
}

proptest! {
    #![proptest_config(cfg(64))]

    /// G3: two devices that receive the same changes in any order (with duplicates, and with
    /// the revoke arriving mid-way on one of them) compute the same state.
    #[test]
    fn same_changes_any_order_same_state(seed1 in any::<u64>(), seed2 in any::<u64>(), dup in any::<u64>(), switch in 0usize..21) {
        let p = pool();
        let canonical = {
            let mut r = Replica::new(p.after_revoke.clone(), 1);
            for c in &p.changes { r.insert(c.clone()); }
            r.state_hash()
        };
        let mut o1 = p.changes.clone();
        shuffle(&mut o1, seed1);
        let mut r1 = Replica::new(p.after_revoke.clone(), 1);
        for (i, c) in o1.iter().enumerate() {
            r1.insert(c.clone());
            if dup >> (i % 64) & 1 == 1 { prop_assert!(!r1.insert(c.clone())); }
        }
        let mut o2 = p.changes.clone();
        shuffle(&mut o2, seed2);
        let mut r2 = Replica::new(p.before_revoke.clone(), 1);
        for (i, c) in o2.iter().enumerate() {
            if i == switch { r2.set_view(p.after_revoke.clone()); }
            r2.insert(c.clone());
        }
        if switch >= o2.len() { r2.set_view(p.after_revoke.clone()); }
        prop_assert_eq!(r1.state_hash(), canonical);
        prop_assert_eq!(r2.state_hash(), canonical);
        prop_assert_eq!(r1.store().list("bookings").len(), 1);
    }
}

// ---- G7 and the chain rule ---------------------------------------------------------------------

fn fixed() -> &'static (Fx, MemberView, Vec<VerifiedChange>) {
    static F: OnceLock<(Fx, MemberView, Vec<VerifiedChange>)> = OnceLock::new();
    F.get_or_init(|| {
        let fx = Fx::new();
        let v = fx.view();
        let cs = chain(&fx.a, &v, 8, T0 + 10_000, 1000, |i| note(i as i64));
        (fx, v, cs)
    })
}

proptest! {
    #![proptest_config(cfg(64))]

    /// G7: a change stamped more than 5 minutes ahead of the receiver is refused by the relay
    /// check and by sync; anything else passes.
    #[test]
    fn future_stamps_refused(ahead in 0u64..2 * MAX_AHEAD_MS) {
        let (fx, v, _) = fixed();
        let now = T0 + 100_000;
        let c = forge(&fx.b, v, 1, None, Hlc::new(now + ahead, 0), &note(1));
        let ok = ahead <= MAX_AHEAD_MS;
        prop_assert_eq!(check_change(v, &c.claim, None, now).is_ok(), ok);
        prop_assert_eq!(check_clock(&c, now).is_ok(), ok);
        let mut s = MemStore::new();
        s.put_genesis(&fx.genesis).unwrap();
        for e in &fx.entries { s.put_member_entry(Hash32(e.signed_hash().unwrap()), e).unwrap(); }
        let got = apply(&mut s, &Batch { changes: vec![c.claim.clone()], ..Default::default() }, Ingress::Replicated, 0, now).unwrap();
        prop_assert_eq!(got.new_changes.len() == 1, ok);
    }

    /// A device cannot backdate along its own chain: the next change must be stamped strictly
    /// later than its previous one, for the relay, for sync, and for the replica.
    #[test]
    fn no_backdating_along_own_chain(offset in -5_000i64..5_000) {
        let (fx, v, cs) = fixed();
        let prev = &cs[2];
        let hlc = Hlc((prev.body.hlc.0 as i64 + offset) as u64);
        let next = forge(&fx.a, v, 4, Some(prev.id), hlc, &note(42));
        let ok = hlc > prev.body.hlc;
        prop_assert_eq!(check_link(Some(&prev.tip()), &next).is_ok(), ok);
        prop_assert_eq!(check_change(v, &next.claim, Some(&prev.tip()), T0 + 100_000).is_ok(), ok);
        let mut r = Replica::new(v.clone(), 1);
        for c in &cs[..3] { r.insert(fx.a.open(c).unwrap()); }
        r.insert(fx.a.open(&next).unwrap());
        prop_assert_eq!(r.ordered().len() == 4, ok);
    }
}

// ---- revocation --------------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(16))]

    /// Nothing from a revoked device after `last_ok` counts: not at a relay, not in sync, not
    /// in a replica, even when stamped before the revoke.
    #[test]
    fn nothing_after_last_ok_counts(k in 0usize..=6) {
        let mut fx = Fx::new();
        let v = fx.view();
        let cs = chain(&fx.c, &v, 6, T0 + 1000, 10, |i| note(i as i64));
        let last_ok = (k > 0).then(|| cs[k - 1].tip());
        let [r, rk] = fx.a.revoke(&v, &fx.c.id().clone(), last_ok, T0 + 100_000).unwrap();
        let v2 = fx.publish([r, rk]);
        let mut tip: Option<ChainTip> = None;
        for (i, c) in cs.iter().enumerate() {
            let ok = i < k;
            prop_assert_eq!(check_change(&v2, &c.claim, tip.as_ref(), T0 + 200_000).is_ok(), ok);
            tip = Some(c.tip());
        }
        let mut rep = Replica::new(v2.clone(), 1);
        for c in cs.iter().rev() { rep.insert(fx.a.open(c).unwrap()); }
        prop_assert_eq!(rep.ordered().len(), k);
        // A fork by the revoked device at a counted place does not count either.
        if k >= 2 {
            let fork = forge(&fx.c, &v, k as u64, Some(cs[k - 2].id), cs[k - 1].body.hlc, &note(99));
            rep.insert(fx.a.open(&fork).unwrap());
            prop_assert_eq!(rep.ordered().len(), k);
            prop_assert!(rep.ordered().iter().all(|c| c.id != fork.id));
        }
    }

    /// `resolve` (the last resort of a store with no line yet, handed a forked batch): two devices
    /// revoking each other resolve the same way whatever the order: the first in
    /// `(at_hlc, signer)` order wins. A store that holds a line never gets here (next property).
    #[test]
    fn mutual_revoke_resolves_the_same_everywhere(da in 1u64..50, db in 1u64..50, seeds in prop::collection::vec(any::<u64>(), 4)) {
        let mut fx = Fx::new();
        let v = fx.view();
        let (ida, idb) = (fx.a.id().clone(), fx.b.id().clone());
        let ra = fx.a.revoke(&v, &idb, None, T0 + 1000 + da).unwrap();
        let rb = fx.b.revoke(&v, &ida, None, T0 + 1000 + db).unwrap();
        let at = |c: &Claim| serde_json::from_slice::<EntryBody>(&haystash_core::encoding::unb64(&c.body).unwrap()).unwrap().at_hlc;
        let a_first = (at(&ra[0]), ida.clone()) < (at(&rb[0]), idb.clone());
        let mut base = fx.entries.clone();
        base.extend(ra.iter().cloned());
        base.extend(rb.iter().cloned());
        let views: Vec<MemberView> = seeds.iter().map(|s| {
            let mut es = base.clone();
            es.push(base[base.len() - 1 - (*s as usize % 4)].clone());
            shuffle(&mut es, *s);
            resolve(&fx.genesis, &es).unwrap()
        }).collect();
        for w in &views {
            prop_assert_eq!(&w.accepted, &views[0].accepted);
            prop_assert_eq!(w.epoch, 1);
            prop_assert_eq!(w.current_box(), views[0].current_box());
        }
        let (winner, loser) = if a_first { (&ida, &idb) } else { (&idb, &ida) };
        prop_assert!(views[0].device(winner).unwrap().is_active());
        let revoked = matches!(views[0].device(loser).unwrap().status, DeviceStatus::Revoked { .. });
        prop_assert!(revoked);
    }

    /// A store that holds a line: of two devices revoking each other on the same head, the
    /// first applied wins whatever the stamps say; the other pair is reported as forks and the
    /// store still holds one line. Duplicates and re-sends change nothing.
    #[test]
    fn mutual_revoke_at_a_store_first_applied_wins(da in 1u64..50, db in 1u64..50, a_first in any::<bool>(), resend in any::<bool>()) {
        let mut fx = Fx::new();
        let v = fx.view();
        let (ida, idb) = (fx.a.id().clone(), fx.b.id().clone());
        let ra = fx.a.revoke(&v, &idb, None, T0 + 1000 + da).unwrap();
        let rb = fx.b.revoke(&v, &ida, None, T0 + 1000 + db).unwrap();
        let mut s = MemStore::new();
        s.put_genesis(&fx.genesis).unwrap();
        for e in &fx.entries { s.put_member_entry(Hash32(e.signed_hash().unwrap()), e).unwrap(); }
        let (first, second) = if a_first { (&ra, &rb) } else { (&rb, &ra) };
        let now = T0 + 2000;
        let batch = |es: &[Claim]| Batch { member_entries: es.to_vec(), ..Default::default() };
        let got1 = apply(&mut s, &batch(first), Ingress::Pushed, 0, now).unwrap();
        prop_assert_eq!(got1.new_entries.len(), 2);
        let got2 = apply(&mut s, &batch(second), Ingress::Pushed, 0, now).unwrap();
        prop_assert!(got2.new_entries.is_empty());
        prop_assert_eq!(got2.member_forks.len(), 2);
        if resend {
            let mut all = first.to_vec();
            all.extend(second.iter().cloned());
            let again = apply(&mut s, &batch(&all), Ingress::Replicated, 0, now).unwrap();
            prop_assert!(again.new_entries.is_empty());
            prop_assert_eq!(&again.view.accepted, &got2.view.accepted);
        }
        let (winner, loser) = if a_first { (&ida, &idb) } else { (&idb, &ida) };
        prop_assert!(got2.view.device(winner).unwrap().is_active());
        let revoked = matches!(got2.view.device(loser).unwrap().status, DeviceStatus::Revoked { .. });
        prop_assert!(revoked);
        prop_assert_eq!(s.member_entries().unwrap().len(), fx.entries.len() + 2);
        prop_assert_eq!(got2.view.epoch, 1);
    }
}

// ---- one line: arrival order does not matter -----------------------------------------------------

/// A line of 6 entries on top of the fixture, signed in turn by A, B and C.
fn line() -> &'static (Fx, Vec<Claim>, MemberView) {
    static L: OnceLock<(Fx, Vec<Claim>, MemberView)> = OnceLock::new();
    L.get_or_init(|| {
        let mut fx = Fx::new();
        let mut es = vec![];
        for i in 0..6u64 {
            let v = fx.view();
            let s = Sender::generate();
            let dev = [&mut fx.a, &mut fx.b, &mut fx.c][i as usize % 3].add_sender(
                &v,
                s.public(),
                &["booking"],
                Quota::default(),
                T0 + 1000 + i * 10,
            );
            let e = dev.unwrap();
            fx.entries.push(e.clone());
            es.push(e);
        }
        let v = fx.view();
        fx.entries.truncate(fx.entries.len() - es.len());
        (fx, es, v)
    })
}

proptest! {
    #![proptest_config(cfg(32))]

    /// One line, any arrival order, split over any batches: once every entry has been offered
    /// (a sync round re-offers what is missing), the store holds the same line and view.
    #[test]
    fn one_line_any_arrival_order_same_view(seed in any::<u64>(), cuts in prop::collection::vec(0usize..7, 0..4)) {
        let (fx, es, want) = line();
        let mut order = es.clone();
        shuffle(&mut order, seed);
        let mut s = MemStore::new();
        s.put_genesis(&fx.genesis).unwrap();
        for e in &fx.entries { s.put_member_entry(Hash32(e.signed_hash().unwrap()), e).unwrap(); }
        let mut cuts = cuts.clone();
        cuts.push(order.len());
        cuts.sort_unstable();
        let mut from = 0;
        let now = T0 + 5000;
        for c in cuts {
            let b = Batch { member_entries: order[from..c.max(from)].to_vec(), ..Default::default() };
            let got = apply(&mut s, &b, Ingress::Replicated, 0, now).unwrap();
            // Out of order is "prev unknown", never a different line.
            prop_assert!(got.view.accepted.iter().all(|id| want.accepted.contains(id)));
            from = c.max(from);
        }
        let b = Batch { member_entries: order.clone(), ..Default::default() };
        let got = apply(&mut s, &b, Ingress::Replicated, 0, now).unwrap();
        prop_assert!(got.member_forks.is_empty());
        prop_assert_eq!(&got.view.accepted, &want.accepted);
        // One batch in any order needs no second round.
        let mut s2 = MemStore::new();
        s2.put_genesis(&fx.genesis).unwrap();
        for e in &fx.entries { s2.put_member_entry(Hash32(e.signed_hash().unwrap()), e).unwrap(); }
        let got = apply(&mut s2, &Batch { member_entries: order, ..Default::default() }, Ingress::Replicated, 0, now).unwrap();
        prop_assert_eq!(got.new_entries.len(), es.len());
        prop_assert_eq!(&got.view.accepted, &want.accepted);
    }
}

// ---- the relay accepts what a member accepts ---------------------------------------------------

type Cands = (MemberView, Vec<VerifiedChange>, Vec<Option<OpenedChange>>);

fn candidates() -> &'static Cands {
    static C: OnceLock<Cands> = OnceLock::new();
    C.get_or_init(|| {
        let mut fx = Fx::new();
        let v = fx.view();
        let mut out = chain(&fx.a, &v, 5, T0 + 1000, 100, |i| note(i as i64));
        // Same place, different content (a fork), a backdated one, a future one.
        out.push(forge(
            &fx.a,
            &v,
            3,
            Some(out[1].id),
            Hlc::new(T0 + 1250, 0),
            &note(77),
        ));
        out.push(forge(
            &fx.a,
            &v,
            6,
            Some(out[4].id),
            Hlc::new(T0 + 1, 0),
            &note(78),
        ));
        out.push(forge(
            &fx.a,
            &v,
            6,
            Some(out[4].id),
            Hlc::new(T0 + 3_600_000, 0),
            &note(79),
        ));
        // C writes, then is revoked after its second change; B retires after its first.
        let cc = chain(&fx.c, &v, 4, T0 + 1000, 100, |i| note(i as i64));
        let bc = chain(&fx.b, &v, 3, T0 + 1000, 5000, |i| note(i as i64));
        let [r, k] =
            fx.a.revoke(&v, &fx.c.id().clone(), Some(cc[1].tip()), T0 + 6000)
                .unwrap();
        let v = fx.publish([r, k]);
        let ret = fx.a.retire(&v, &fx.b.id().clone(), T0 + 7000).unwrap();
        let v = fx.publish([ret]);
        out.extend(cc);
        out.extend(bc);
        // An outsider, and a member of another space.
        let outsider = Fx::new();
        out.push(forge(
            &outsider.a,
            &outsider.view(),
            1,
            None,
            Hlc::new(T0 + 1000, 0),
            &note(5),
        ));
        // A tampered copy of A's first change.
        let mut t = out[0].clone();
        t.claim.body = t.claim.body.replacen('A', "B", 1);
        out.push(t);
        let opened = out.iter().map(|c| fx.a.open(c).ok()).collect();
        (v, out, opened)
    })
}

proptest! {
    #![proptest_config(cfg(64))]

    /// For every sequence of pushes, a relay (view only, no secret) admits exactly the changes
    /// a member admits, and the member can open every one it admits.
    #[test]
    fn relay_accepts_exactly_what_a_member_accepts(picks in prop::collection::vec(0usize..100, 1..30)) {
        let (v, cands, opened) = candidates();
        let mut admitted = vec![];
        let now = T0 + 10_000;
        // Relay: its own newest change per device. Member: the stored change its prev names.
        let mut relay_tips: std::collections::BTreeMap<_, ChainTip> = Default::default();
        let mut member = MemStore::new();
        for i in picks {
            let i = i % cands.len();
            let c = &cands[i];
            let tip = relay_tips.get(&c.body.device).copied();
            let relay_ok = check_change(v, &c.claim, tip.as_ref(), now);
            if let Ok(vc) = &relay_ok { relay_tips.insert(vc.body.device.clone(), vc.tip()); }
            let member_ok = (|| -> haystash_space::Result<VerifiedChange> {
                let vc = verify_change(v, &c.claim, false)?;
                check_clock(&vc, now)?;
                let prev = match vc.body.prev {
                    None => None,
                    Some(p) => Some(member.change(&p)?.ok_or(Error::Gap)?.tip()),
                };
                check_link(prev.as_ref(), &vc)?;
                // A member also refuses a second change at a filled place.
                if member.changes_after(&vc.body.device, vc.body.seq - 1, 1)?.iter().any(|s| s.seq >= vc.body.seq) {
                    return Err(Error::Chain("place already filled"));
                }
                Ok(vc)
            })();
            prop_assert_eq!(relay_ok.is_ok(), member_ok.is_ok(), "{:?} vs {:?}", relay_ok.err(), member_ok.err());
            if let Ok(vc) = member_ok {
                member.put_change(&StoredChange::from(&vc)).unwrap();
                admitted.push(i);
            }
        }
        // A member's replica counts every admitted change, and can open each one.
        let mut rep = Replica::new(v.clone(), 1);
        for i in &admitted {
            let o = opened[*i].clone();
            prop_assert!(o.is_some());
            rep.insert(o.unwrap());
        }
        prop_assert_eq!(rep.ordered().len(), admitted.len());
    }
}

// ---- inbox -------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(32))]

    /// A delivery that two (or three) devices each turn into changes takes effect once, in
    /// every arrival order, and the taker is the first such change in the total order.
    #[test]
    fn a_delivery_takes_effect_once(stamps in prop::collection::vec(0u64..100, 3), takers in 2usize..=3, seed in any::<u64>()) {
        let (fx, v, _) = fixed();
        let r = DeliveryRef { sender: haystash_space::SenderId("s".into()), id: DeliveryId([3; 16]) };
        let devs = [&fx.a, &fx.b, &fx.c];
        let mut cs = vec![];
        for i in 0..takers {
            let mut p = payload(vec![set("bookings", &format!("bk-{i}"), "room", json!(101))]);
            p.from_delivery = Some(r.clone());
            let c = forge(devs[i], v, 1, None, Hlc::new(T0 + 1000 + stamps[i], 0), &p);
            cs.push(fx.a.open(&c).unwrap());
        }
        let first = cs.iter().min_by_key(|c| c.order_key()).unwrap().device.clone();
        let mut r1 = Replica::new(v.clone(), 1);
        for c in &cs { r1.insert(c.clone()); }
        let mut o = cs.clone();
        shuffle(&mut o, seed);
        let mut r2 = Replica::new(v.clone(), 1);
        for c in &o { r2.insert(c.clone()); }
        prop_assert_eq!(r1.state_hash(), r2.state_hash());
        let list = r1.store().list("bookings");
        prop_assert_eq!(list.len(), 1);
        let idx = devs.iter().position(|d| *d.id() == first).unwrap();
        prop_assert_eq!(&list[0].0, &format!("bk-{idx}"));
    }

    /// A sender not on the list is refused; a listed sender is refused once over its daily
    /// count, and refused after it is removed.
    #[test]
    fn unlisted_or_over_quota_senders_refused(per_day in 1u32..5, n in 0usize..8) {
        let (v, listed, removed, stranger) = senders();
        let q = Quota { per_day, ..Quota::default() };
        let mut v = v.clone();
        v.senders.get_mut(listed.id()).unwrap().quota = q;
        let mut usage = QuotaUsage::default();
        let mut accepted = 0;
        for _ in 0..n {
            let d = listed.deliver(&v.space, v.current_box(), v.epoch, DeliveryId::random(), "booking", b"x", T0 + 9000).unwrap();
            if let Ok((_, u)) = check_delivery(&v, &d, usage, T0 + 9000) { usage = u; accepted += 1; }
        }
        prop_assert_eq!(accepted, n.min(per_day as usize));
        for s in [removed, stranger] {
            let d = s.deliver(&v.space, v.current_box(), v.epoch, DeliveryId::random(), "booking", b"x", T0 + 9000).unwrap();
            let refused = matches!(check_delivery(&v, &d, QuotaUsage::default(), T0 + 9000), Err(Error::NotAuthorised(_)));
            prop_assert!(refused);
        }
    }
}

fn senders() -> &'static (MemberView, Sender, Sender, Sender) {
    static S: OnceLock<(MemberView, Sender, Sender, Sender)> = OnceLock::new();
    S.get_or_init(|| {
        let mut fx = Fx::new();
        let (listed, removed, stranger) =
            (Sender::generate(), Sender::generate(), Sender::generate());
        let v = fx.view();
        let e1 =
            fx.a.add_sender(
                &v,
                listed.public(),
                &["booking"],
                Quota::default(),
                T0 + 100,
            )
            .unwrap();
        let v = fx.publish([e1]);
        let e2 =
            fx.b.add_sender(
                &v,
                removed.public(),
                &["booking"],
                Quota::default(),
                T0 + 200,
            )
            .unwrap();
        let v = fx.publish([e2]);
        let e3 = fx.c.remove_sender(&v, removed.id(), T0 + 300).unwrap();
        let v = fx.publish([e3]);
        (v, listed, removed, stranger)
    })
}

// ---- rekey -------------------------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(8))]

    /// A removed member cannot open a change, a delivery or a segment sealed after the rekey,
    /// even after taking every secret the member chain still seals to anyone.
    #[test]
    fn removed_member_cannot_open_after_rekey(text in "[a-z]{1,40}") {
        let mut fx = Fx::new();
        let v = fx.view();
        let s = Sender::generate();
        let e = fx.a.add_sender(&v, s.public(), &["booking"], Quota::default(), T0 + 50).unwrap();
        let v = fx.publish([e]);
        let [r, k] = fx.a.revoke(&v, &fx.c.id().clone(), None, T0 + 100).unwrap();
        let v = fx.publish([r, k]);
        prop_assert_eq!(v.epoch, 1);
        prop_assert!(fx.c.keyring().candidates(1).is_empty());
        let p = payload(vec![set("t", "1", "x", json!(text.clone()))]);
        let c = fx.a.write(&v, &p, T0 + 200).unwrap();
        prop_assert_eq!(c.body.epoch, 1);
        let no_key = matches!(fx.c.open(&c), Err(Error::NoKey));
        prop_assert!(no_key);
        prop_assert_eq!(fx.b.open(&c).unwrap().payload, p);
        let d = s.deliver(&v.space, v.current_box(), v.epoch, DeliveryId::random(), "booking", text.as_bytes(), T0 + 200).unwrap();
        prop_assert!(fx.c.open_delivery(&v, &d, T0 + 200).is_err());
        prop_assert_eq!(fx.b.open_delivery(&v, &d, T0 + 200).unwrap().payload, text.as_bytes());
        let seg = fx.a.seal_segment(&v, std::slice::from_ref(&c)).unwrap();
        prop_assert!(segment::open_changes(fx.c.keyring(), &v, &seg.id, &seg.bytes, &seg.change_hashes).is_err());
        prop_assert!(fx.b.open_segment(&v, &seg.id, &seg.bytes, &seg.change_hashes).is_ok());
    }
}

// ---- segments and tampering --------------------------------------------------------------------

proptest! {
    #![proptest_config(cfg(64))]

    /// A segment opens back to its changes; a segment in which one change was replaced (by a
    /// member re-sealing it) fails against the manifest's change list; any flipped byte fails.
    #[test]
    fn segment_round_trip_and_alteration(n in 1usize..8, which in 0usize..8, pos in any::<prop::sample::Index>(), flip in 1u8..=255) {
        let (fx, v, cs) = fixed();
        let keys = fx.a.keyring().published(v.epoch, v.current_box()).unwrap();
        let seg = segment::seal_changes(keys, &cs[..n]).unwrap();
        let back = segment::open_changes(fx.b.keyring(), v, &seg.id, &seg.bytes, &seg.change_hashes).unwrap();
        prop_assert_eq!(back.iter().map(|c| c.id).collect::<Vec<_>>(), seg.change_hashes.clone());
        let mut alt = cs[..n].to_vec();
        let i = which % n;
        alt[i] = forge(&fx.a, v, cs[i].body.seq, cs[i].body.prev, cs[i].body.hlc, &note(-1));
        let bad = segment::seal_changes(keys, &alt).unwrap();
        prop_assert!(segment::open_changes(fx.b.keyring(), v, &bad.id, &bad.bytes, &seg.change_hashes).is_err());
        let mut bytes = seg.bytes.clone();
        let at = pos.index(bytes.len());
        bytes[at] ^= flip;
        prop_assert!(segment::open_changes(fx.b.keyring(), v, &seg.id, &bytes, &seg.change_hashes).is_err());
        prop_assert!(segment::open_changes(fx.b.keyring(), v, &Hash32::of(&bytes), &bytes, &seg.change_hashes).is_err());
    }

    /// Flipping any byte of a change, a delivery or a member entry (as JSON on the wire) is
    /// detected: it no longer parses, or no longer verifies, or (for entries) no longer counts.
    #[test]
    fn tampering_any_byte_is_detected(pos in any::<prop::sample::Index>(), flip in 1u8..=255, what in 0u8..3) {
        let (v, delivery, entry, genesis, entries) = tamper_targets();
        let (fx, _, cs) = fixed();
        let _ = fx;
        let original: Claim = match what { 0 => cs[0].claim.clone(), 1 => delivery.clone(), _ => entry.clone() };
        let mut bytes = serde_json::to_vec(&original).unwrap();
        let i = pos.index(bytes.len());
        bytes[i] ^= flip;
        let Ok(t) = serde_json::from_slice::<Claim>(&bytes) else { return Ok(()); };
        if t == original { return Ok(()); }
        match what {
            0 => prop_assert!(verify_change(v, &t, false).is_err()),
            1 => prop_assert!(verify_delivery(v, &t, T0 + 9000, false).is_err()),
            _ => {
                let mut es = entries.clone();
                let idx = es.iter().position(|e| e == entry).unwrap();
                es[idx] = t.clone();
                let w = resolve(genesis, &es).unwrap();
                let id = t.signed_hash().ok().map(Hash32);
                prop_assert!(id.is_none_or(|id| !w.accepted.contains(&id)));
            }
        }
    }
}

fn tamper_targets() -> &'static (
    MemberView,
    Claim,
    Claim,
    haystash_space::Genesis,
    Vec<Claim>,
) {
    static T: OnceLock<(
        MemberView,
        Claim,
        Claim,
        haystash_space::Genesis,
        Vec<Claim>,
    )> = OnceLock::new();
    T.get_or_init(|| {
        let (fx, _, _) = fixed();
        let (sv, listed, _, _) = senders();
        let _ = sv;
        // Re-list the sender in the fixed space so its delivery verifies there.
        let mut v = fx.view();
        let src = senders().0.senders.get(listed.id()).unwrap().clone();
        v.senders.insert(listed.id().clone(), src);
        let d = listed
            .deliver(
                &v.space,
                v.current_box(),
                v.epoch,
                DeliveryId([4; 16]),
                "booking",
                b"payload",
                T0 + 9000,
            )
            .unwrap();
        assert!(verify_delivery(&v, &d, T0 + 9000, false).is_ok());
        // The last member entry (C's add); its payload includes sealed secrets.
        let entry = fx.entries.last().unwrap().clone();
        assert!(matches!(
            serde_json::from_slice::<EntryBody>(
                &haystash_core::encoding::unb64(&entry.body).unwrap()
            )
            .unwrap()
            .action,
            Action::Add { .. }
        ));
        (v, d, entry, fx.genesis.clone(), fx.entries.clone())
    })
}

#[test]
fn keys_are_never_needed_by_relay_functions() {
    // Compile-time property, stated as a test: the relay checks take only public data.
    fn _relay_signatures() {
        let _: fn(
            &MemberView,
            &Claim,
            Option<&ChainTip>,
            u64,
        ) -> haystash_space::Result<VerifiedChange> = check_change;
        let _: fn(&MemberView, &Claim, QuotaUsage, u64) -> haystash_space::Result<_> =
            check_delivery;
    }
    let _ = DeviceKeys::generate;
}
