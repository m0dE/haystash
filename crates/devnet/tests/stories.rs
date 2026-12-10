//! End-to-end stories: the whole network in one process (`Devnet`): two peered relays, a
//! coordinator with 16 anchors (4 operators) and 32 light nodes (4 platforms), the platform's
//! gate and grant desk, a recovery escrow, and member devices whose cold tier is the
//! coordinator. One manual clock drives everything; nothing waits on real time except network
//! round trips and light-node polls.
//!
//! The stories run one at a time (each starts its own network of ~50 services).

use haystash_coordinator::types::SlotState;
use haystash_core::crypto::{key_id, SigningKey};
use haystash_device::recovery::{self, Via};
use haystash_device::{CoordinatorCold, DeviceError, DeviceNode, Event, INBOX};
use haystash_devnet::{Dev, Devnet};
use haystash_ledger::invoice::build_invoice;
use haystash_ledger::recount::recount;
use haystash_ledger::{commitment, PartyId, PlatformId};
use haystash_pieces::registry::NodeKind;
use haystash_pieces::repair::Health;
use haystash_pieces::H32;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn sync_all(ds: &[&DeviceNode]) {
    for _ in 0..2 {
        for d in ds {
            d.sync().await.expect("sync");
        }
    }
}

const DEAD: &str = "http://127.0.0.1:9";

// 1 -----------------------------------------------------------------------------------------------
// Two front desks of one hotel edit the same records, converge, work offline, converge again.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_front_desks() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let d = dn.space(2).await.unwrap();
    let (desk1, desk2) = (&d[0], &d[1]);

    // Both desks work at once on different and on the same records.
    desk1
        .put("bookings", "B-1", obj(json!({"guest": "Ada", "nights": 2})))
        .unwrap();
    desk2
        .put("bookings", "B-2", obj(json!({"guest": "Bo", "nights": 1})))
        .unwrap();
    desk1
        .patch("bookings", "B-2", obj(json!({"room": "204"})))
        .unwrap();
    desk2
        .patch("bookings", "B-2", obj(json!({"note": "late arrival"})))
        .unwrap();
    sync_all(&[desk1, desk2]).await;
    assert_eq!(desk1.state_hash(), desk2.state_hash());
    let b2 = desk2.get("bookings", "B-2").unwrap();
    assert_eq!(
        (b2["room"].clone(), b2["note"].clone()),
        (json!("204"), json!("late arrival"))
    );

    // The internet goes down at the hotel: both desks keep working on their own copy.
    let relays = dn.relay_urls();
    for d in [desk1, desk2] {
        d.set_relays(vec![DEAD.into()]).unwrap();
    }
    desk1
        .patch("bookings", "B-1", obj(json!({"status": "checked-in"})))
        .unwrap();
    desk2
        .put(
            "bookings",
            "B-3",
            obj(json!({"guest": "Cy", "walk_in": true})),
        )
        .unwrap();
    assert!(matches!(desk1.sync().await, Err(DeviceError::Offline)));
    assert!(desk1.warnings().iter().any(|w| w.kind == "relay-down"));
    assert!(
        desk2.get("bookings", "B-3").is_some(),
        "local writes apply at once"
    );
    assert!(desk1.get("bookings", "B-3").is_none());

    // Back online: everything converges.
    for d in [desk1, desk2] {
        d.set_relays(relays.clone()).unwrap();
    }
    sync_all(&[desk1, desk2]).await;
    assert_eq!(desk1.state_hash(), desk2.state_hash());
    assert_eq!(desk1.list("bookings", None).len(), 3);
    assert_eq!(
        desk2.get("bookings", "B-1").unwrap()["status"],
        json!("checked-in")
    );
}

// 2 -----------------------------------------------------------------------------------------------
// The booking fetcher delivers three bookings while every device of the hotel is off. A desk
// comes online and gets exactly three, once.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn booking_while_closed() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let d = dn.space(2).await.unwrap();
    let (desk1, desk2) = (&d[0], &d[1]);
    let fetcher = dn.sender(desk1, &["booking"]).await.unwrap();
    desk2.sync().await.unwrap();

    // The hotel is closed: no device syncs. Three bookings arrive, through either relay.
    for (i, relay) in [0usize, 1, 0].into_iter().enumerate() {
        let out = dn
            .deliver(
                relay,
                desk1.space(),
                &fetcher,
                "booking",
                json!({"ref": format!("R{i}"), "guest": format!("Guest {i}")})
                    .to_string()
                    .as_bytes(),
            )
            .await
            .unwrap();
        assert!(out.position.is_some(), "queued");
    }
    tokio::time::sleep(Duration::from_millis(300)).await; // relays copy to each other

    // Morning: the first desk comes online.
    let mut events = desk1.subscribe();
    let r = desk1.sync().await.unwrap();
    assert_eq!(r.new_deliveries, 3);
    let r = desk1.sync().await.unwrap();
    assert_eq!(r.new_deliveries, 0, "taken once");
    let mut keys = vec![];
    while let Ok((_, e)) = events.try_recv() {
        if let Event::Inbox { key, kind, .. } = e {
            assert_eq!(kind, "booking");
            keys.push(key);
        }
    }
    assert_eq!(keys.len(), 3, "{keys:?}");
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 3);
    assert_eq!(desk1.list(INBOX, None).len(), 3);
    assert_eq!(desk1.status().inbox_waiting, 0, "acknowledged");

    // The second desk gets the same three, as records, not as new deliveries.
    sync_all(&[desk2, desk1]).await;
    assert_eq!(desk2.list(INBOX, None).len(), 3);
    assert_eq!(desk1.state_hash(), desk2.state_hash());
    let r = desk2.sync().await.unwrap();
    assert_eq!(r.new_deliveries, 0);
}

/// Every piece of a segment: (index, node) for healthy pieces.
async fn holders(dn: &Devnet, blind: &H32) -> Vec<(u16, String)> {
    let st = dn.net.client.status(blind).await.unwrap();
    st.pieces
        .iter()
        .filter(|p| p.state.piece_state().is_healthy())
        .filter_map(|p| p.node.clone().map(|n| (p.index, n)))
        .collect()
}

/// Check the spread rule ourselves from the node list (D3): at most 6 per vouching group and
/// per internet provider, at most 3 per release slot, at most 1 per customer site, at least 6
/// on anchors.
async fn assert_spread(dn: &Devnet, blind: &H32) {
    let st = dn.net.client.status(blind).await.unwrap();
    assert!(!st.under_spread, "{st:?}");
    assert!(st.breaches.is_empty(), "{:?}", st.breaches);
    let info = dn.net.client.info().await.unwrap();
    let list = dn.net.client.epoch_list(info.epoch).await.unwrap().list;
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut anchors = 0;
    let placed: Vec<_> = st.pieces.iter().filter_map(|p| p.node.clone()).collect();
    assert_eq!(placed.len(), 30, "every piece placed");
    assert_eq!(
        placed.iter().collect::<BTreeSet<_>>().len(),
        30,
        "one piece per node"
    );
    for n in &placed {
        let e = list.get(n).expect("holder in the node list");
        *by.entry(format!("group/{}", e.group)).or_default() += 1;
        *by.entry(format!("isp/{}", e.isp)).or_default() += 1;
        *by.entry(format!("slot/{}", e.release_slot)).or_default() += 1;
        if let Some(s) = &e.site {
            *by.entry(format!("site/{s}")).or_default() += 1;
        }
        if e.kind == NodeKind::Anchor {
            anchors += 1;
        }
    }
    for (k, v) in &by {
        let cap = match k.split('/').next().unwrap() {
            "group" | "isp" => 6,
            "slot" => 3,
            _ => 1,
        };
        assert!(*v <= cap, "{k} holds {v} pieces (cap {cap})");
    }
    assert!(anchors >= 6, "{anchors} pieces on anchors");
}

// 3 -----------------------------------------------------------------------------------------------
// Backup and loss: closed segments are cut into 30 pieces on anchors and light nodes under the
// spread rule; audits pass; nodes die, repair brings health back; then every device is wiped and
// the recovery kit restores the whole state from the cold tier through the coordinator.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backup_and_loss() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let d = dn.space(2).await.unwrap();
    let (desk1, desk2) = (&d[0], &d[1]);
    let kit = desk1.create_recovery_kit().await.unwrap();
    for i in 0..6 {
        desk1
            .put(
                "bookings",
                &format!("A{i}"),
                obj(json!({"guest": format!("Guest A{i}"), "nights": i})),
            )
            .unwrap();
    }
    for i in 0..4 {
        desk2
            .put(
                "rooms",
                &format!("{}", 100 + i),
                obj(json!({"status": "clean"})),
            )
            .unwrap();
    }
    desk2
        .patch("bookings", "A0", obj(json!({"room": "101"})))
        .unwrap();
    sync_all(&[desk1, desk2]).await;

    // Each desk archives its own chain: two segments go to the cold tier.
    desk1
        .close_segment()
        .await
        .unwrap()
        .expect("desk 1 closes a segment");
    desk2
        .close_segment()
        .await
        .unwrap()
        .expect("desk 2 closes a segment");
    let space = desk1.space().to_string();
    let blinds = dn.desk.service.list(&space);
    assert_eq!(blinds.len(), 2, "the platform's desk lists both segments");
    dn.settle().await; // light nodes take their pieces
    for b in &blinds {
        let st = dn.net.client.status(b).await.unwrap();
        assert!(
            st.pieces.iter().all(|p| p.state == SlotState::Ok),
            "{:?}",
            st.pieces
        );
        assert_spread(&dn, b).await;
    }

    // Audits: issued at the epoch start, answered, checked when the epoch closes.
    let mut passed = 0;
    for _ in 0..2 {
        let rep = dn.advance_epoch().await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(rep.audits_failed, 0);
        passed += rep.audits_passed;
    }
    assert!(passed > 0, "audits ran and passed");

    // Nine holders of the first segment die (3 anchors, 6 light nodes): below the repair point.
    let target = blinds[0];
    let hs = holders(&dn, &target).await;
    let kind = |id: &str| dn.net.node(id).unwrap().kind();
    let mut victims: Vec<String> = hs
        .iter()
        .filter(|h| kind(&h.1) == NodeKind::Anchor)
        .take(3)
        .map(|h| h.1.clone())
        .collect();
    victims.extend(
        hs.iter()
            .filter(|h| kind(&h.1) == NodeKind::Light)
            .take(6)
            .map(|h| h.1.clone()),
    );
    for v in &victims {
        assert!(dn.kill_node(v).await);
    }
    let mut repaired = false;
    for _ in 0..6 {
        let rep = dn.advance_epoch().await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        if rep.repaired.contains(&target) {
            repaired = true;
            break;
        }
    }
    assert!(repaired, "repair ran");
    let st = dn.net.client.status(&target).await.unwrap();
    assert_eq!(st.health.healthy, 30, "{st:?}");
    assert_eq!(st.health.health, Health::Healthy);
    let still: Vec<_> = st
        .pieces
        .iter()
        .filter(|p| p.node.as_ref().is_some_and(|n| victims.contains(n)))
        .map(|p| (p.index, p.state, kind(p.node.as_ref().unwrap())))
        .collect();
    assert!(still.is_empty(), "a killed node still holds: {still:?}");

    // The fire: every device of the hotel is gone.
    let reference = desk1.state_hash();
    assert_eq!(desk2.state_hash(), reference);
    let before = desk1.export()["collections"].clone();
    for dev in d {
        dn.wipe(dev).unwrap();
    }

    // The recovery kit, with the platform's help (gate, and a read grant for the kit's reader
    // key), reads the member list from a relay and every segment from the cold tier: pieces
    // from anchors and light nodes through the coordinator, rebuilt and checked.
    let reader = SigningKey::generate();
    let cold = CoordinatorCold::new(dn.coordinator_url(), Some(&dn.desk.url), dn.device_clock());
    cold.set_reader(
        reader.clone(),
        Some(
            dn.desk
                .service
                .grant_for_key_id(&space, &key_id(reader.public())),
        ),
    );
    let clock = dn.device_clock();
    let r = recovery::recover(&kit.kit, &kit.code, Via::Gate, clock.as_ref(), &cold)
        .await
        .unwrap();
    assert_eq!(r.segments, 2);
    assert_eq!(r.state_hash, reference, "the same state, bit for bit");
    assert_eq!(r.export(0)["collections"], before);

    // The hotel starts again from the recovered records on a new PC.
    let fresh = dn.dir("new-pc");
    std::fs::create_dir_all(&fresh).unwrap();
    let n = r
        .into_new_space(&fresh, dn.config(), dn.device_clock(), None)
        .await
        .unwrap();
    assert_eq!(n.export()["collections"], before);
}

// 4 -----------------------------------------------------------------------------------------------
// A stolen laptop: revoked, it cannot read anything written after; frozen at the gate, it cannot
// unlock after a restart; unfreezing restores it.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stolen_laptop() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let d = dn.space(3).await.unwrap();
    let (desk, manager, laptop) = (&d[0], &d[1], &d[2]);
    desk.put("bookings", "B-1", obj(json!({"guest": "Ada"})))
        .unwrap();
    sync_all(&[desk, manager, laptop]).await;
    assert!(laptop.get("bookings", "B-1").is_some());

    // The laptop is stolen: the manager revokes it (a new space key epoch).
    manager.revoke(laptop.device_id()).await.unwrap();
    desk.sync().await.unwrap(); // the desk learns of the revoke (and the new key)
    desk.put(
        "bookings",
        "B-2",
        obj(json!({"guest": "Bo, passport X123"})),
    )
    .unwrap();
    sync_all(&[desk, manager]).await;
    assert_eq!(
        manager.get("bookings", "B-2").unwrap()["guest"],
        json!("Bo, passport X123")
    );
    assert!(laptop.sync().await.is_err(), "the relays turn it away");
    assert!(laptop.get("bookings", "B-2").is_none());
    let newest = desk.own_changes().unwrap().pop().unwrap();
    assert!(
        laptop.try_open(&newest).is_err(),
        "and the bytes do not open with its keys"
    );
    assert!(manager.try_open(&newest).is_ok());

    // The manager's own PC is frozen by the platform (say, the account is suspended).
    let space = desk.space().to_string();
    let mid = manager.device_id().to_string();
    let Dev { name, node, .. } = d.into_iter().nth(1).unwrap();
    node.shutdown();
    drop(node);
    dn.gate.service.freeze(&space, Some(&mid)).unwrap();
    assert!(matches!(dn.reopen(&name).await, Err(DeviceError::Frozen)));
    dn.gate.service.unfreeze(&space, Some(&mid)).unwrap();
    let back = dn.reopen(&name).await.unwrap();
    assert_eq!(
        back.get("bookings", "B-2").unwrap()["guest"],
        json!("Bo, passport X123")
    );
    back.sync().await.unwrap();
}

// 6 -----------------------------------------------------------------------------------------------
// A relay goes down: sync carries on through the other one.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_goes_down() {
    let _one = ONE_AT_A_TIME.lock().await;
    let mut dn = Devnet::start().await.unwrap();
    let d = dn.space(2).await.unwrap();
    let (desk1, desk2) = (&d[0], &d[1]);
    let fetcher = dn.sender(desk1, &["booking"]).await.unwrap();
    sync_all(&[desk1, desk2]).await;

    dn.kill_relay(0).await;
    desk1
        .put("bookings", "B-9", obj(json!({"guest": "Dee"})))
        .unwrap();
    let r = desk1.sync().await.unwrap();
    assert_eq!((r.relays_ok, r.relays_failed), (1, 1));
    let r = desk2.sync().await.unwrap();
    assert_eq!(r.relays_ok, 1);
    assert_eq!(desk2.get("bookings", "B-9").unwrap()["guest"], json!("Dee"));
    assert!(desk2.warnings().iter().any(|w| w.kind == "relay-down"));
    // The booking fetcher delivers through the relay that is up.
    dn.deliver(1, desk1.space(), &fetcher, "booking", b"{\"ref\":\"R-1\"}")
        .await
        .unwrap();
    desk2.sync().await.unwrap();
    sync_all(&[desk2, desk1]).await;
    assert_eq!(desk1.list(INBOX, None).len(), 1);
    assert_eq!(desk1.state_hash(), desk2.state_hash());

    // The relay comes back and catches up from its peer.
    dn.revive_relay(0).await.unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    sync_all(&[desk1, desk2]).await;
    assert!(!desk1.warnings().iter().any(|w| w.kind == "relay-down"));
    desk1
        .put("bookings", "B-10", obj(json!({"guest": "Eve"})))
        .unwrap();
    let r = desk1.sync().await.unwrap();
    assert_eq!((r.relays_ok, r.relays_failed), (2, 0));
}

// 7 -----------------------------------------------------------------------------------------------
// The bill: after several epochs the settlement balances, the platform's invoice renders, an
// operator's payout proof verifies, and the platform's light nodes' earnings are netted
// against its bill. Dollars only: no token anywhere.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bill() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let d = dn.space(1).await.unwrap();
    let desk = &d[0];
    for i in 0..50 {
        desk.put(
            "bookings",
            &format!("B{i}"),
            obj(json!({"guest": "x".repeat(2000), "i": i})),
        )
        .unwrap();
    }
    desk.sync().await.unwrap();
    desk.close_segment().await.unwrap().unwrap();
    dn.settle().await;
    let mut settled = vec![];
    for _ in 0..3 {
        let rep = dn.advance_epoch().await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        settled.extend(rep.settled);
    }
    let epoch = *settled.last().unwrap();
    let rec = dn.net.client.settlement(epoch).await.unwrap();
    let report = &rec.report;
    report.verify_integrity().unwrap();
    let params = dn.net.coordinator().ledger().params().settlement.clone();
    let rc = recount(report, &rec.input, &rec.terms, &rec.prices, &params).unwrap();
    assert!(rc.exact(), "{rc:?}");
    // It balances: what platforms pay is exactly what is paid out (operators, coordinator,
    // auditors, treasury), and what they pay is their gross less light-node earnings.
    let t = &report.totals;
    assert!(t.consumed_gross.as_micros() > 0);
    let nets: i64 = report.platforms.iter().map(|p| p.net_due.as_micros()).sum();
    let paid: i64 = report.payouts.iter().map(|l| l.amount.as_micros()).sum();
    assert_eq!(nets, t.consumed_net.as_micros());
    assert_eq!(paid, nets, "payouts conserve what platforms pay");
    assert_eq!(
        t.consumed_net.as_micros() + t.light_node_offset.as_micros(),
        t.consumed_gross.as_micros()
    );
    let pools = t.operator_pool.as_micros()
        + t.coordination_pool.as_micros()
        + t.protocol_fee_pool.as_micros();
    assert!(
        pools <= t.consumed_gross.as_micros() && t.consumed_gross.as_micros() - pools < 10,
        "rounding dust only"
    );

    // The hotel's platform: its light nodes held pieces, their earnings come off its bill.
    let plat = &dn.net.platforms[0].id;
    let line = report
        .platforms
        .iter()
        .find(|p| p.platform.as_str() == plat)
        .expect("the platform is billed");
    assert!(line.gross.as_micros() > 0);
    assert!(line.light_node_earned.as_micros() > 0, "{line:?}");
    assert!(line.offset.as_micros() > 0);
    assert_eq!(
        line.net_due.as_micros(),
        line.gross.as_micros() - line.offset.as_micros()
    );
    assert!(line.net_due < line.gross);

    // The invoice for the period.
    let mut reports = vec![];
    for e in &settled {
        reports.push(dn.net.client.settlement(*e).await.unwrap().report);
    }
    let inv = build_invoice(&PlatformId::new(plat), "devnet period", &reports).unwrap();
    let text = inv.render();
    assert!(text.contains("invoice") && text.contains(plat), "{text}");
    assert!(text.contains('$'));

    // An operator checks its payout against the published root.
    let mut proof = None;
    for op in &dn.net.operators {
        if let Ok(p) = dn
            .net
            .client
            .payout_proof(epoch, &PartyId::operator(&op.id))
            .await
        {
            proof = Some(p);
            break;
        }
    }
    let p = proof.expect("an operator was paid");
    assert!(p.line.amount.as_micros() > 0);
    assert_eq!(p.payout_root, report.payout_root);
    assert!(commitment::verify(&p.payout_root, epoch, &p.line, &p.proof));
    let mut forged = p.line.clone();
    forged.amount = haystash_ledger::Usd(forged.amount.as_micros() + 1);
    assert!(!commitment::verify(
        &p.payout_root,
        epoch,
        &forged,
        &p.proof
    ));

    // Dollars only.
    let all = format!("{text}\n{}", serde_json::to_string(&rec).unwrap()).to_lowercase();
    // (The record names `staked_operators_paid`: stake is held in dollars, D6.)
    for word in ["token", "coin", "wallet"] {
        assert!(!all.contains(word), "{word:?} in the bill");
    }
}

// 8 -----------------------------------------------------------------------------------------------
// A removed device tries to come back: it signs a revoke of the device that removed it, dated
// before its own removal. Both relays refuse it and the members' list does not move.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removed_device_tries_to_come_back() {
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let mut d = dn.space(3).await.unwrap();
    let laptop = d.pop().unwrap();
    let (desk, manager) = (&d[0], &d[1]);
    let thief_name = laptop.name.clone();
    let thief_id = laptop.device_id().clone();
    sync_all(&[desk, manager, &laptop]).await;
    let removed_at = dn.now();
    dn.advance(60_000);
    manager.revoke(&thief_id).await.unwrap();
    let epoch = manager.members().epoch;

    // The thief restarts the laptop with its clock set back before the revoke, and revokes the
    // manager.
    let thief = {
        let Dev { node, .. } = laptop;
        node.shutdown();
        drop(node);
        let back = Arc::new(BackClock(dn.device_clock(), 61_000));
        dn.reopen_with_clock(&thief_name, back).await.unwrap()
    };
    assert!(thief.status().members.epoch <= epoch);
    let r = thief.revoke(manager.device_id()).await;
    assert!(
        r.is_err(),
        "the member relay refuses the back-dated revoke: {r:?}"
    );
    assert!(dn.now() > removed_at);

    // Nothing changed for the hotel, on either relay.
    for url in dn.relay_urls() {
        let view = haystash_relay::RelayClient::new(&url)
            .view(desk.space())
            .await
            .unwrap();
        assert!(
            view.device(manager.device_id()).unwrap().is_active(),
            "{url}"
        );
        assert!(!view.device(&thief_id).unwrap().is_active(), "{url}");
    }
    desk.sync().await.unwrap();
    let m = desk.members();
    assert!(m
        .devices
        .iter()
        .any(|x| x.id == manager.device_id().as_str() && x.status == "active"));
    assert!(m
        .devices
        .iter()
        .any(|x| x.id == thief_id.as_str() && x.status == "revoked"));
    // And the thief cannot sync or write anything that counts.
    thief
        .put("bookings", "forged", obj(json!({"guest": "nobody"})))
        .unwrap();
    assert!(thief.sync().await.is_err());
    sync_all(&[desk, manager]).await;
    assert!(desk.get("bookings", "forged").is_none());
}

/// A clock running `behind` ms late.
struct BackClock(Arc<dyn haystash_relay::clock::Clock>, u64);

impl haystash_relay::clock::Clock for BackClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms() - self.1
    }
}

// 9 -----------------------------------------------------------------------------------------------
// The platform's grant desk signs billing grants only for active devices of the space, and
// lists in a space only segments the coordinator holds for that space.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_grant_desk_refuses_strangers() {
    use haystash_core::Claim;
    use haystash_device::cold_coordinator::{
        GrantIn, GrantRequestBody, IndexIn, KIND_GRANT_REQUEST,
    };
    let _one = ONE_AT_A_TIME.lock().await;
    let dn = Devnet::start().await.unwrap();
    let hotel = dn.create("hotel").await.unwrap();
    let other = dn.create("other-hotel").await.unwrap();
    let desk = &dn.desk.service;
    let ask = |key: &SigningKey, space: &str, at_ms: u64| GrantIn {
        space: space.into(),
        member_key: haystash_core::encoding::b64(key.public()),
        proof: Claim::sign(
            key,
            KIND_GRANT_REQUEST,
            &GrantRequestBody {
                space: space.into(),
                at_ms,
            },
        ),
    };
    // A key that is not a device of the space gets nothing.
    let stranger = SigningKey::generate();
    let space = hotel.space().to_string();
    assert!(desk.issue(&ask(&stranger, &space, dn.now())).await.is_err());
    // A proof signed by another key than the one named.
    let mut forged = ask(&stranger, &space, dn.now());
    forged.member_key = haystash_core::encoding::b64(SigningKey::generate().public());
    assert!(desk.issue(&forged).await.is_err());
    // The device itself got its grant at its first segment, and it names its key.
    hotel.put("rooms", "1", obj(json!({"v": 1}))).unwrap();
    hotel.sync().await.unwrap();
    hotel.close_segment().await.unwrap().unwrap();
    let grant = hotel.cold.grant().expect("granted");
    let body: haystash_coordinator::types::BillingGrant =
        serde_json::from_slice(&haystash_core::encoding::unb64(&grant.body).unwrap()).unwrap();
    assert_eq!(body.member, hotel.device_id().as_str());
    assert_eq!(body.space, space);
    // Another hotel cannot slip this hotel's segment into its own list (or the reverse).
    let blind = dn.desk.service.list(&space)[0];
    assert!(desk
        .record(&IndexIn {
            space: other.space().to_string(),
            blind_id: blind,
        })
        .await
        .is_err());
    assert!(desk.list(other.space().as_str()).is_empty());
    assert!(desk
        .record(&IndexIn {
            space: space.clone(),
            blind_id: H32([7; 32]),
        })
        .await
        .is_err());
    assert_eq!(desk.list(&space).len(), 1);
}
