//! Property tests for every rule the design states as a guarantee, and one test per attack in
//! design 01 §9 that this crate answers.

use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::encoding::b64;
use haystash_core::Claim;
use haystash_pieces::audit::{
    answer, check_fault, pick_audits, verify_answer, AuditParams, Challenge, FaultKind,
    FaultReport, Verdict,
};
use haystash_pieces::placement::{check_caps, Cap, EpochLists};
use haystash_pieces::recut::{
    countersign_recut, make_recut, open_recut, verify_recut_bytes, Recut, KIND_RECUT,
};
use haystash_pieces::registry::release_slot;
use haystash_pieces::*;
use proptest::prelude::*;
use std::collections::{BTreeMap, HashMap};

// ---- helpers ------------------------------------------------------------------------------

fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

fn input() -> ManifestInput {
    ManifestInput {
        space: "space-1".into(),
        kind: SegmentKind::Changes,
        key_epoch: 2,
        change_hashes: vec![H32([1; 32]), H32([2; 32])],
        sidecar: b"sealed sidecar".to_vec(),
        placed_epoch: 1,
    }
}

fn vk(k: &SigningKey) -> VerifyKey {
    VerifyKey::from_bytes(k.public()).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn entry(
    node: String,
    kind: NodeKind,
    group: &str,
    isp: &str,
    site: Option<String>,
    region: &str,
    epoch: u64,
) -> ListEntry {
    ListEntry {
        release_slot: release_slot(&node, 15),
        node,
        kind,
        group: group.into(),
        isp: isp.into(),
        site,
        region: region.into(),
        capacity: 1 << 30,
        version: "1.0.0".into(),
        status: NodeStatus::Active,
        since_epoch: epoch,
    }
}

/// A cell: `platforms` platforms with `light` light nodes each (3 PCs per site),
/// `operators` operators with `anchors` anchors each, spread over `isps` providers.
fn network(
    tag: &str,
    platforms: usize,
    light: usize,
    operators: usize,
    anchors: usize,
    isps: usize,
) -> Vec<ListEntry> {
    let mut v = Vec::new();
    let mut i = 0usize;
    for p in 0..platforms {
        for j in 0..light {
            v.push(entry(
                format!("{tag}-l{p}-{j}"),
                NodeKind::Light,
                &format!("platform{p}"),
                &format!("AS{}", i % isps.max(1)),
                Some(format!("site-{p}-{}", j / 3)),
                "eu",
                1,
            ));
            i += 1;
        }
    }
    for o in 0..operators {
        for j in 0..anchors {
            v.push(entry(
                format!("{tag}-a{o}-{j}"),
                NodeKind::Anchor,
                &format!("operator{o}"),
                &format!("AS{}", i % isps.max(1)),
                None,
                "eu",
                1,
            ));
            i += 1;
        }
    }
    v
}

fn list(epoch: u64, entries: Vec<ListEntry>) -> NodeList {
    NodeList::new("cell-1", "eu", epoch, entries).unwrap()
}

fn request(blind: H32) -> PlacementRequest {
    PlacementRequest {
        blind,
        piece_size: 4096,
        own_site: Some("site-0-0".into()),
        region: None,
        anchors_only: false,
        policy: UnderSpreadPolicy::FillEvenly,
    }
}

fn holders<'a>(l: &'a NodeList, p: &Placement) -> Vec<&'a ListEntry> {
    p.assignments
        .iter()
        .map(|a| l.get(&a.node).unwrap())
        .collect()
}

const ALL: std::ops::Range<u16> = 0..30;

// ---- coding ---------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// G4: any k of n pieces rebuild the exact segment, for tiny and non-aligned sizes; fewer
    /// than k never do.
    #[test]
    fn any_k_rebuild_fewer_never(
        len in prop_oneof![0usize..64, 64usize..70_000],
        k in 1u16..12,
        extra in 1u16..20,
        seed in any::<u64>(),
        pick in proptest::sample::subsequence((0u16..31).collect::<Vec<_>>(), 0..31),
    ) {
        let code = Code::new(k, k + extra).unwrap();
        let data = bytes(len, seed);
        let c = cut(&data, code).unwrap();
        let again = cut(&data, code).unwrap();
        prop_assert_eq!(&c.pieces, &again.pieces);
        // A deterministic choice of exactly k distinct indices from the random subsequence.
        let mut idx: Vec<u16> = pick.into_iter().filter(|i| *i < code.n).collect();
        for i in 0..code.n {
            if idx.len() >= k as usize { break; }
            if !idx.contains(&i) { idx.push(i); }
        }
        idx.truncate(k as usize);
        let given: Vec<(u16, &[u8])> = idx.iter().map(|&i| (i, c.pieces[i as usize].as_slice())).collect();
        let r = rebuild(&c.layout, &given).unwrap();
        prop_assert_eq!(r.segment, data);
        let fewer = &given[..given.len() - 1];
        prop_assert!(
            matches!(rebuild(&c.layout, fewer), Err(Error::NotEnoughPieces { .. })),
            "fewer than k pieces must never rebuild"
        );
    }

    /// G4: a corrupted piece is detected by its root and excluded.
    #[test]
    fn corrupted_piece_is_excluded(
        len in 1usize..50_000,
        seed in any::<u64>(),
        bad in 0u16..30,
        at in any::<usize>(),
        truncate in any::<bool>(),
    ) {
        let data = bytes(len, seed);
        let c = cut(&data, Code::DEFAULT).unwrap();
        let mut corrupt = c.pieces[bad as usize].clone();
        if truncate {
            corrupt.pop();
        } else {
            let at = at % corrupt.len();
            corrupt[at] ^= 0x01;
        }
        prop_assert!(!c.layout.check_piece(bad, &corrupt));
        // The corrupt piece plus 10 good ones: rebuilt, corrupt one rejected.
        let mut given: Vec<(u16, &[u8])> = vec![(bad, corrupt.as_slice())];
        given.extend(ALL.filter(|&i| i != bad).take(10).map(|i| (i, c.pieces[i as usize].as_slice())));
        let r = rebuild(&c.layout, &given).unwrap();
        prop_assert_eq!(r.segment, data);
        prop_assert_eq!(r.rejected, vec![bad]);
        prop_assert!(!r.used.contains(&bad));
        // The corrupt piece plus only 9 good ones: refused, never a wrong segment.
        let short = &given[..10];
        let refused = matches!(rebuild(&c.layout, short), Err(Error::NotEnoughPieces { have: 9, need: 10 }));
        prop_assert!(refused);
    }
}

// ---- manifest -------------------------------------------------------------------------------

fn retamper(claim: &Claim, f: impl Fn(&mut serde_json::Value)) -> Claim {
    let body = haystash_core::encoding::unb64(&claim.body).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    f(&mut v);
    let mut c = claim.clone();
    c.body = b64(&serde_json::to_vec(&v).unwrap());
    c
}

fn alter(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value::*;
    match v {
        String(s) => {
            if s == "changes" {
                String("snapshot-chunk".into())
            } else if let Ok(h) = H32::from_b64(s) {
                let mut b = h.0;
                b[0] ^= 1;
                String(H32(b).to_b64())
            } else {
                String(format!("{s}x"))
            }
        }
        Number(n) => Number((n.as_u64().unwrap() + 1).into()),
        Array(a) => {
            let mut a = a.clone();
            if a.is_empty() {
                a.push(String(H32([3; 32]).to_b64()));
            } else {
                a[0] = alter(&a[0]);
            }
            Array(a)
        }
        other => other.clone(),
    }
}

/// Every field of the manifest is covered by the member's signature.
#[test]
fn manifest_with_any_altered_field_fails() {
    let member = SigningKey::generate();
    let mvk = vk(&member);
    let (m, _) = Manifest::prepare(&bytes(12_345, 1), Code::DEFAULT, input()).unwrap();
    let claim = m.sign(&member);
    assert_eq!(Manifest::open(&claim, &mvk).unwrap(), m);
    let body: serde_json::Value = serde_json::to_value(&m).unwrap();
    let fields: Vec<String> = body.as_object().unwrap().keys().cloned().collect();
    assert_eq!(fields.len(), 13, "every §3.8 field is in the body");
    for f in fields {
        let t = retamper(&claim, |v| {
            let new = alter(&v[&f]);
            v[&f] = new;
        });
        assert_ne!(t.body, claim.body, "{f} changed");
        assert!(Manifest::open(&t, &mvk).is_err(), "altered {f} must fail");
    }
    // Removing a piece root or a change hash also fails.
    let t = retamper(&claim, |v| {
        v["piece_roots"].as_array_mut().unwrap().pop();
    });
    assert!(Manifest::open(&t, &mvk).is_err());
    // Signed by someone else: fails.
    assert!(Manifest::open(&m.sign(&SigningKey::generate()), &mvk).is_err());
    // A member signing a manifest whose segment id differs from the hash: refused by check.
    let mut bad = m.clone();
    bad.segment = H32([9; 32]);
    assert!(Manifest::open(&bad.sign(&member), &mvk).is_err());
}

// ---- recut ----------------------------------------------------------------------------------

#[test]
fn recut_must_match_the_segment_hash() {
    let member = SigningKey::generate();
    let (repairer, coord) = (SigningKey::generate(), SigningKey::generate());
    let (rvk, cvk) = (vk(&repairer), vk(&coord));
    let data = bytes(40_000, 7);
    let (m, c) = Manifest::prepare(&data, Code::DEFAULT, input()).unwrap();
    let m = Manifest::open(&m.sign(&member), &vk(&member)).unwrap();
    let state = SegmentState::from_manifest(&m);

    // Honest repair: rebuild from 10, recut indices 3 and 17 at epoch 5.
    let given: Vec<(u16, &[u8])> = (10..20u16)
        .map(|i| (i, c.pieces[i as usize].as_slice()))
        .collect();
    let rebuilt = rebuild(&state.layout(), &given).unwrap().segment;
    let (rc, recut_cut) =
        make_recut(&repairer, &state, &rebuilt, Code::DEFAULT, vec![17, 3], 5).unwrap();
    assert_eq!(
        recut_cut.pieces[3], c.pieces[3],
        "repair regenerates the same piece"
    );
    let signed = countersign_recut(&coord, &rc, &rvk, &state).unwrap();
    let r = open_recut(&signed, &rvk, &cvk, &state).unwrap();
    let mut s2 = state.clone();
    s2.apply(&r).unwrap();
    assert_eq!(s2.placed_epochs[3], 5);
    assert_eq!(s2.placed_epochs[4], 1);

    // Bytes that are not the segment: the repairer refuses to recut them.
    let mut wrong = rebuilt.clone();
    wrong[0] ^= 1;
    assert!(make_recut(&repairer, &state, &wrong, Code::DEFAULT, vec![3], 5).is_err());

    // A forged recut naming another segment hash: refused by coordinator and nodes.
    let forged = Recut {
        segment_hash: H32([1; 32]),
        ..r.clone()
    };
    let fc = Claim::sign(&repairer, KIND_RECUT, &forged);
    assert!(countersign_recut(&coord, &fc, &rvk, &state).is_err());
    let mut fs = signed.clone();
    fs.recut = fc;
    assert!(open_recut(&fs, &rvk, &cvk, &state).is_err());

    // Same code with other roots: refused (same bytes must give same pieces).
    let mut roots = r.piece_roots.clone();
    roots[3] = H32([2; 32]);
    let fc = Claim::sign(
        &repairer,
        KIND_RECUT,
        &Recut {
            piece_roots: roots,
            ..r.clone()
        },
    );
    assert!(countersign_recut(&coord, &fc, &rvk, &state).is_err());

    // Missing or mismatched countersignature: refused.
    let other = countersign_recut(
        &coord,
        &make_recut(&repairer, &state, &rebuilt, Code::DEFAULT, vec![4], 5)
            .unwrap()
            .0,
        &rvk,
        &state,
    )
    .unwrap();
    let mixed = SignedRecut {
        recut: signed.recut.clone(),
        countersign: other.countersign,
    };
    assert!(open_recut(&mixed, &rvk, &cvk, &state).is_err());
    assert!(
        open_recut(&signed, &rvk, &rvk, &state).is_err(),
        "repairer cannot countersign itself"
    );

    // A new code (16-of-48) with bogus roots: caught with the bytes, and any rebuild under it
    // fails the member-signed hash, so a bad recut can lose data but never change it.
    let new = Code::new(16, 48).unwrap();
    let (good, _) = make_recut(&repairer, &state, &rebuilt, new, (0..48).collect(), 6).unwrap();
    let good_r: Recut = good.open(KIND_RECUT, &rvk).unwrap();
    verify_recut_bytes(&good_r, &rebuilt).unwrap();
    let other_cut = cut(&bytes(40_000, 8), new).unwrap();
    let bogus = Recut {
        piece_roots: other_cut.layout.roots.clone(),
        ..good_r.clone()
    };
    assert!(verify_recut_bytes(&bogus, &rebuilt).is_err());
    let mut s3 = state.clone();
    s3.apply(&bogus).unwrap(); // structurally fine, so a node cannot tell...
    let from_other: Vec<(u16, &[u8])> = (0..16u16)
        .map(|i| (i, other_cut.pieces[i as usize].as_slice()))
        .collect();
    assert!(
        rebuild(&s3.layout(), &from_other).is_err(),
        "...but the rebuild is refused"
    );
}

// ---- audits ---------------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// An honest node passes; a node with an altered or truncated piece fails exactly when a
    /// damaged block is asked for, and a signed wrong answer is provable evidence.
    #[test]
    fn audit_honest_passes_damaged_fails(
        len in 1usize..400_000,
        seed in any::<u64>(),
        index in 0u16..30,
        epoch in 1u64..1000,
        damage in 0usize..3,
        at in any::<usize>(),
    ) {
        let node = SigningKey::generate();
        let nvk = vk(&node);
        let (m, c) = Manifest::prepare(&bytes(len, seed), Code::DEFAULT, input()).unwrap();
        let d = m.descriptor(index).unwrap();
        let beacon = H32(bytes(32, seed ^ epoch).try_into().unwrap());
        let ch = Challenge::derive(&beacon, epoch, &nvk.id(), &d, 8);
        let honest = answer(&node, &ch, &c.pieces[index as usize]);
        prop_assert_eq!(verify_answer(&honest, &nvk, &ch, &d).unwrap(), Verdict::Pass);

        let mut held = c.pieces[index as usize].clone();
        let damaged_blocks: Vec<u32> = match damage {
            0 => { // flip one byte
                let at = at % held.len();
                held[at] ^= 0x80;
                vec![(at / 4096) as u32]
            }
            1 => { // keep only the first half
                let keep = held.len() / 2;
                held.truncate(keep);
                ((keep / 4096) as u32..merkle_blocks(d.piece_size)).collect()
            }
            _ => { // keep nothing
                held.clear();
                (0..merkle_blocks(d.piece_size)).collect()
            }
        };
        let hit = ch.blocks.iter().any(|b| damaged_blocks.contains(b));
        // A smart cheater keeps the true tree hashes and swaps in what it holds: it passes
        // exactly when no damaged block is asked (detection is by sampling, §7.1).
        let mut smart: haystash_pieces::audit::Answer = honest.open(haystash_pieces::audit::KIND_AUDIT_ANSWER, &nvk).unwrap();
        for bp in &mut smart.blocks {
            bp.bytes = Bytes(haystash_pieces::merkle::block(&held, bp.block as usize).to_vec());
        }
        let smart = Claim::sign(&node, haystash_pieces::audit::KIND_AUDIT_ANSWER, &smart);
        prop_assert_eq!(verify_answer(&smart, &nvk, &ch, &d).unwrap() == Verdict::Pass, !hit);
        // A naive one recomputes proofs from what it holds, and fails whenever it is hit.
        let a = answer(&node, &ch, &held);
        let v = verify_answer(&a, &nvk, &ch, &d).unwrap();
        if hit {
            prop_assert_ne!(v, Verdict::Pass);
            let checker = SigningKey::generate();
            let ev = FaultReport { challenge: ch.clone(), piece: d, fault: FaultKind::WrongAnswer { answer: a }, at_ms: 1 }.sign(&checker);
            let f = check_fault(&ev, &vk(&checker), &nvk, &d, &beacon, &AuditParams::default()).unwrap();
            prop_assert!(f.provable);
        }
    }
}

fn merkle_blocks(piece_size: u64) -> u32 {
    haystash_pieces::merkle::block_count(piece_size as usize) as u32
}

#[test]
fn an_honest_answer_cannot_be_framed_and_silence_is_not_provable() {
    let node = SigningKey::generate();
    let nvk = vk(&node);
    let checker = SigningKey::generate();
    let (m, c) = Manifest::prepare(&bytes(100_000, 3), Code::DEFAULT, input()).unwrap();
    let d = m.descriptor(4).unwrap();
    let beacon = H32([5; 32]);
    let ch = Challenge::derive(&beacon, 9, &nvk.id(), &d, 8);
    let honest = answer(&node, &ch, &c.pieces[4]);
    let framed = FaultReport {
        challenge: ch.clone(),
        piece: d,
        fault: FaultKind::WrongAnswer { answer: honest },
        at_ms: 1,
    }
    .sign(&checker);
    assert!(check_fault(
        &framed,
        &vk(&checker),
        &nvk,
        &d,
        &beacon,
        &AuditParams::default()
    )
    .is_err());
    let silent = FaultReport {
        challenge: ch.clone(),
        piece: d,
        fault: FaultKind::NoAnswer,
        at_ms: 1,
    }
    .sign(&checker);
    let f = check_fault(
        &silent,
        &vk(&checker),
        &nvk,
        &d,
        &beacon,
        &AuditParams::default(),
    )
    .unwrap();
    assert!(!f.provable);
    // A checker cannot invent a challenge the beacon did not produce.
    let mut invented = ch.clone();
    invented.blocks = vec![0, 1, 2, 3, 4, 5, 6, 7];
    let ev = FaultReport {
        challenge: invented,
        piece: d,
        fault: FaultKind::NoAnswer,
        at_ms: 1,
    }
    .sign(&checker);
    assert!(check_fault(
        &ev,
        &vk(&checker),
        &nvk,
        &d,
        &beacon,
        &AuditParams::default()
    )
    .is_err());
}

// ---- placement ------------------------------------------------------------------------------

/// Two independent callers, one holding the list as received over the wire in another order,
/// compute the same placement; and a third party can verify it.
#[test]
fn same_placement_from_two_callers() {
    let entries = network("x", 6, 20, 4, 6, 12);
    let a = list(3, entries.clone());
    let mut shuffled = entries;
    shuffled.reverse();
    let wire = serde_json::to_string(&list(3, shuffled)).unwrap();
    let b: NodeList = serde_json::from_str(&wire).unwrap();
    assert_eq!(a.root(), b.root());
    let beacon = H32([42; 32]);
    let p = SpreadParams::default();
    for s in 0..20u8 {
        let req = request(blind_id(&H32([s; 32])));
        let pa = place(&a, &beacon, &req, &p, 30, &[], &ALL.collect::<Vec<_>>());
        let pb = place(&b, &beacon, &req, &p, 30, &[], &ALL.collect::<Vec<_>>());
        assert_eq!(pa, pb);
        assert!(
            pa.is_full(),
            "a well-spread network places legally: {:?}",
            pa.unmet_caps()
        );
        verify_placement(
            &b,
            &beacon,
            &req,
            &p,
            30,
            &[],
            &ALL.collect::<Vec<_>>(),
            &pa.pairs(),
        )
        .unwrap();
        let mut wrong = pa.pairs();
        wrong.swap(0, 1);
        let (i0, i1) = (wrong[0].0, wrong[1].0);
        wrong[0].0 = i1;
        wrong[1].0 = i0;
        assert!(verify_placement(
            &b,
            &beacon,
            &req,
            &p,
            30,
            &[],
            &ALL.collect::<Vec<_>>(),
            &wrong
        )
        .is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    /// G5: no legal assignment ever breaks a cap; a full placement has no breach as a whole;
    /// an under-spread one reports every cap it breaks, never silently.
    #[test]
    fn no_legal_placement_breaks_a_cap(
        platforms in 0usize..8,
        light in 1usize..25,
        operators in 0usize..6,
        anchors in 1usize..10,
        isps in 1usize..12,
        seed in any::<u8>(),
        leave in any::<bool>(),
    ) {
        let l = list(1, network("p", platforms, light, operators, anchors, isps));
        let p = SpreadParams::default();
        let mut req = request(blind_id(&H32([seed; 32])));
        if leave { req.policy = UnderSpreadPolicy::LeaveUnplaced; }
        let pl = place(&l, &H32([seed; 32]), &req, &p, 30, &[], &ALL.collect::<Vec<_>>());
        let legal: Vec<&ListEntry> = pl.assignments.iter().filter(|a| a.breaches.is_empty()).map(|a| l.get(&a.node).unwrap()).collect();
        let legal_breaks: Vec<_> = check_caps(&legal, &p).into_iter().filter(|b| b.cap != Cap::AnchorMinimum).collect();
        prop_assert!(legal_breaks.is_empty(), "legal assignments broke {:?}", legal_breaks);
        // No node holds two pieces; the own site never holds one.
        let hs = holders(&l, &pl);
        let mut nodes: Vec<&str> = hs.iter().map(|e| e.node.as_str()).collect();
        nodes.sort();
        nodes.dedup();
        prop_assert_eq!(nodes.len(), hs.len());
        prop_assert!(hs.iter().all(|e| e.site.as_deref() != Some("site-0-0")));
        // Every cap broken by the whole placement was reported.
        let reported = pl.unmet_caps();
        let anchor_index_unplaced = pl.unplaced.iter().any(|u| u.index() < p.anchor_pieces);
        for b in check_caps(&hs, &p) {
            let ok = reported.contains(&b.cap) || (b.cap == Cap::AnchorMinimum && anchor_index_unplaced);
            prop_assert!(ok, "unreported breach {:?}", b);
        }
        if pl.is_full() {
            prop_assert!(check_caps(&hs, &p).is_empty());
            prop_assert_eq!(pl.assignments.len(), 30);
        }
        if leave {
            prop_assert!(pl.assignments.iter().all(|a| a.breaches.is_empty()));
        }
        prop_assert_eq!(pl.assignments.len() + pl.unplaced.len(), 30);
    }
}

/// D3: one platform and one operator cannot meet the spread rule. The planner says so and
/// lists every cap it breaks; nothing is broken silently.
#[test]
fn one_platform_one_operator_is_under_spread() {
    let l = list(1, network("e", 1, 60, 1, 30, 20));
    let p = SpreadParams::default();
    let beacon = H32([1; 32]);
    let req = request(blind_id(&H32([1; 32])));

    let strict = place(
        &l,
        &beacon,
        &PlacementRequest {
            policy: UnderSpreadPolicy::LeaveUnplaced,
            ..req.clone()
        },
        &p,
        30,
        &[],
        &ALL.collect::<Vec<_>>(),
    );
    assert!(strict.is_under_spread());
    assert_eq!(
        strict.assignments.len(),
        12,
        "6 on the operator's anchors, 6 on the platform's PCs"
    );
    assert!(check_caps(&holders(&l, &strict), &p).is_empty());
    assert!(strict.unmet_caps().contains(&Cap::Group));
    assert!(strict.unsatisfiable.contains(&Cap::Group));

    let filled = place(&l, &beacon, &req, &p, 30, &[], &ALL.collect::<Vec<_>>());
    assert!(filled.is_under_spread());
    assert_eq!(filled.assignments.len(), 30);
    let hs = holders(&l, &filled);
    let breaks = check_caps(&hs, &p);
    assert!(!breaks.is_empty());
    for b in &breaks {
        assert!(filled.unmet_caps().contains(&b.cap), "unreported {b:?}");
    }
    // Most even spread: both groups end at 15.
    let mut per: HashMap<&str, usize> = HashMap::new();
    for e in &hs {
        *per.entry(e.group.as_str()).or_default() += 1;
    }
    assert_eq!(per.values().copied().max(), Some(15));
    // The first six indices are on anchors.
    for a in filled.assignments.iter().filter(|a| a.index < 6) {
        assert_eq!(l.get(&a.node).unwrap().kind, NodeKind::Anchor);
    }
}

/// D3/§6.4: a segment at the repair trigger (22 healthy) that loses two whole groups in any
/// dimension still has 10 pieces and rebuilds.
#[test]
fn trigger_survives_two_group_losses() {
    let l = list(1, network("t", 6, 30, 5, 8, 14));
    let p = SpreadParams::default();
    let data = bytes(200_000, 11);
    let (m, c) = Manifest::prepare(&data, Code::DEFAULT, input()).unwrap();
    let rp = RepairParams::default();
    let mut checked = 0;
    for s in 0..30u8 {
        let beacon = H32([s; 32]);
        let pl = place(
            &l,
            &beacon,
            &request(m.blind_id()),
            &p,
            30,
            &[],
            &ALL.collect::<Vec<_>>(),
        );
        assert!(pl.is_full());
        // Lose 8 pieces (any), leaving 22: the trigger.
        let mut alive: Vec<(u16, &ListEntry)> = pl
            .assignments
            .iter()
            .map(|a| (a.index, l.get(&a.node).unwrap()))
            .collect();
        alive.retain(|(i, _)| (*i as usize + s as usize) % 30 >= 8);
        let states: Vec<PieceState> = ALL
            .map(|i| {
                if alive.iter().any(|a| a.0 == i) {
                    PieceState::Ok
                } else {
                    PieceState::Lost
                }
            })
            .collect();
        assert_eq!(
            classify(Code::DEFAULT, &states, &rp).health,
            Health::RepairDue
        );
        type Key = fn(&ListEntry) -> String;
        let dims: [Key; 3] = [
            |e| e.group.clone(),
            |e| e.isp.clone(),
            |e| e.release_slot.to_string(),
        ];
        for dim in dims {
            // The two biggest groups among the survivors.
            let mut count: HashMap<String, usize> = HashMap::new();
            for (_, e) in &alive {
                *count.entry(dim(e)).or_default() += 1;
            }
            let mut groups: Vec<(usize, String)> = count.into_iter().map(|(g, n)| (n, g)).collect();
            groups.sort();
            let gone: Vec<String> = groups.iter().rev().take(2).map(|x| x.1.clone()).collect();
            let left: Vec<u16> = alive
                .iter()
                .filter(|(_, e)| !gone.contains(&dim(e)))
                .map(|a| a.0)
                .collect();
            assert!(left.len() >= 10, "only {} left", left.len());
            let given: Vec<(u16, &[u8])> = left
                .iter()
                .map(|&i| (i, c.pieces[i as usize].as_slice()))
                .collect();
            assert_eq!(rebuild(&m.layout(), &given).unwrap().segment, data);
            checked += 1;
        }
    }
    assert_eq!(checked, 90);
}

/// D3 sticky placement: a change in the node list does not move placed pieces. Repair at a
/// later epoch places only the lost indices, and the whole history can be replayed by anyone.
#[test]
fn membership_change_does_not_move_pieces() {
    let p = SpreadParams::default();
    let member = SigningKey::generate();
    let (repairer, coord) = (SigningKey::generate(), SigningKey::generate());
    let data = bytes(30_000, 5);
    let (m, c) = Manifest::prepare(&data, Code::DEFAULT, input()).unwrap();
    let m = Manifest::open(&m.sign(&member), &vk(&member)).unwrap();
    let req = request(m.blind_id());

    let e1 = list(1, network("s", 6, 20, 5, 6, 12));
    let mut lists: BTreeMap<u64, (NodeList, H32)> = BTreeMap::new();
    lists.insert(1, (e1.clone(), H32([1; 32])));
    let mut state = SegmentState::from_manifest(&m);
    let before = locate(&state, &req, &p, &lists).unwrap();
    assert!(before.iter().all(|h| h.is_some()));

    // Epoch 2: many nodes join, some leave, the beacon changes. Find two holders to lose.
    let lost_idx = [2u16, 20];
    let lost_nodes: Vec<String> = lost_idx
        .iter()
        .map(|&i| before[i as usize].clone().unwrap().node)
        .collect();
    let mut e2_entries: Vec<ListEntry> = e1
        .entries
        .iter()
        .filter(|e| !lost_nodes.contains(&e.node))
        .cloned()
        .collect();
    // Drop some non-holders too, and add new nodes.
    let holder_ids: Vec<String> = before.iter().map(|h| h.clone().unwrap().node).collect();
    let mut dropped = 0;
    e2_entries.retain(|e| {
        if !holder_ids.contains(&e.node) && dropped < 15 {
            dropped += 1;
            false
        } else {
            true
        }
    });
    e2_entries.extend(network("new", 3, 30, 2, 6, 9));
    let e2 = list(2, e2_entries);
    lists.insert(2, (e2.clone(), H32([2; 32])));

    // Without a recut, nothing moves: lookup still uses epoch 1's list.
    assert_eq!(locate(&state, &req, &p, &lists).unwrap(), before);

    // Repair the two lost indices at epoch 2.
    let given: Vec<(u16, &[u8])> = (10..20u16)
        .map(|i| (i, c.pieces[i as usize].as_slice()))
        .collect();
    let rebuilt = rebuild(&state.layout(), &given).unwrap().segment;
    let (rc, _) = make_recut(
        &repairer,
        &state,
        &rebuilt,
        Code::DEFAULT,
        lost_idx.to_vec(),
        2,
    )
    .unwrap();
    let signed = countersign_recut(&coord, &rc, &vk(&repairer), &state).unwrap();
    let r = open_recut(&signed, &vk(&repairer), &vk(&coord), &state).unwrap();
    state.apply(&r).unwrap();

    let after = locate(&state, &req, &p, &lists).unwrap();
    for i in ALL {
        if lost_idx.contains(&i) {
            let h = after[i as usize].clone().unwrap();
            assert!(!lost_nodes.contains(&h.node));
            assert!(e2.get(&h.node).is_some());
        } else {
            assert_eq!(after[i as usize], before[i as usize], "index {i} moved");
        }
    }
    let hs: Vec<&ListEntry> = after.iter().map(|h| h.as_ref().unwrap()).collect();
    assert!(check_caps(&hs, &p).is_empty(), "repair kept every cap");

    // The repair planner gives the same answer the replay does.
    let states: Vec<repair::PieceHealth> = ALL
        .map(|i| repair::PieceHealth {
            index: i,
            state: if lost_idx.contains(&i) {
                PieceState::Lost
            } else {
                PieceState::Ok
            },
            on_anchor: false,
        })
        .collect();
    let mut plan = plan_repair(Code::DEFAULT, &states, &RepairParams::default());
    assert!(
        plan.rebuild.is_empty(),
        "28 healthy: lazy, nothing to do yet"
    );
    plan.rebuild = lost_idx.to_vec();
    let pr = repair::place_repair(&plan, &before, &e2, &lists.beacon(2).unwrap(), &req, &p, 30);
    for &i in &lost_idx {
        assert_eq!(
            pr.node_for(i),
            after[i as usize].as_ref().map(|e| e.node.as_str())
        );
    }
}

#[test]
fn residency_and_anchor_only_are_respected() {
    let mut entries = network("r", 6, 20, 5, 6, 12);
    for (i, e) in entries.iter_mut().enumerate() {
        if i % 2 == 0 {
            e.region = "us".into();
        }
    }
    let l = list(1, entries);
    let p = SpreadParams::default();
    let mut req = request(H32([3; 32]));
    req.region = Some("eu".into());
    let pl = place(
        &l,
        &H32([1; 32]),
        &req,
        &p,
        30,
        &[],
        &ALL.collect::<Vec<_>>(),
    );
    assert!(holders(&l, &pl).iter().all(|e| e.region == "eu"));
    req.anchors_only = true;
    let pl = place(
        &l,
        &H32([1; 32]),
        &req,
        &p,
        30,
        &[],
        &ALL.collect::<Vec<_>>(),
    );
    assert!(holders(&l, &pl)
        .iter()
        .all(|e| e.region == "eu" && e.kind == NodeKind::Anchor));
    assert!(
        pl.is_under_spread(),
        "15 eu anchors cannot take 30 pieces legally"
    );
}

// ---- attacks (design 01 §9) -----------------------------------------------------------------

/// §9.1 Sybil: one platform vouches for a thousand junk nodes, 85% of the cell. It still gets
/// at most 6 pieces of any segment, and it cannot steer which segments it gets.
#[test]
fn attack_sybil_is_bounded_by_the_caps() {
    let mut entries = network("honest", 5, 20, 4, 6, 12);
    for j in 0..1000 {
        entries.push(entry(
            format!("sybil-{j}"),
            NodeKind::Light,
            "evil-platform",
            &format!("ASX{}", j % 50),
            Some(format!("evil-site-{j}")),
            "eu",
            1,
        ));
    }
    let l = list(1, entries);
    let p = SpreadParams::default();
    let mut max = 0;
    let mut sets = Vec::new();
    for s in 0..60u8 {
        let req = request(blind_id(&H32([s; 32])));
        let pl = place(
            &l,
            &H32([77; 32]),
            &req,
            &p,
            30,
            &[],
            &ALL.collect::<Vec<_>>(),
        );
        assert!(pl.is_full());
        let evil: Vec<u16> = pl
            .assignments
            .iter()
            .filter(|a| a.node.starts_with("sybil"))
            .map(|a| a.index)
            .collect();
        max = max.max(evil.len());
        sets.push(evil);
    }
    assert!(max <= 6, "a Sybil group got {max} pieces");
    assert!(
        max >= 5,
        "the Sybil does fill its cap, which is the point of the cap"
    );
    // A different beacon gives different holdings: grinding ids before the beacon is useless.
    let req = request(blind_id(&H32([0; 32])));
    let other = place(
        &l,
        &H32([78; 32]),
        &req,
        &p,
        30,
        &[],
        &ALL.collect::<Vec<_>>(),
    );
    let evil_other: Vec<u16> = other
        .assignments
        .iter()
        .filter(|a| a.node.starts_with("sybil"))
        .map(|a| a.index)
        .collect();
    let first = place(
        &l,
        &H32([77; 32]),
        &req,
        &p,
        30,
        &[],
        &ALL.collect::<Vec<_>>(),
    );
    assert_ne!(first.pairs(), other.pairs());
    let _ = evil_other;
}

/// §9.2: a node that takes pieces and discards them is caught by audit within a few epochs
/// (G6), and a staked node that answers wrongly leaves provable evidence.
#[test]
fn attack_discarding_node_is_caught() {
    let node = SigningKey::generate();
    let nvk = vk(&node);
    let p = AuditParams::default();
    let mut held: Vec<(PieceDescriptor, Vec<u8>)> = Vec::new();
    for s in 0..6u64 {
        let (m, c) = Manifest::prepare(&bytes(300_000, s), Code::DEFAULT, input()).unwrap();
        let i = (s % 30) as u16;
        held.push((m.descriptor(i).unwrap(), c.pieces[i as usize].clone()));
    }
    // The node keeps only half of each piece's blocks (every other block is zeroed).
    let cheat = |b: &[u8]| -> Vec<u8> {
        let mut v = b.to_vec();
        for (k, chunk) in v.chunks_mut(4096).enumerate() {
            if k % 2 == 1 {
                chunk.fill(0);
            }
        }
        v
    };
    let descriptors: Vec<PieceDescriptor> = held.iter().map(|h| h.0).collect();
    let mut caught_at = None;
    for epoch in 1..=4u64 {
        let beacon = H32(bytes(32, 1000 + epoch).try_into().unwrap());
        for d in pick_audits(&beacon, epoch, &nvk.id(), &descriptors, p.pieces_per_node) {
            let piece = &held.iter().find(|h| h.0 == d).unwrap().1;
            let ch = Challenge::derive(&beacon, epoch, &nvk.id(), &d, p.blocks_per_challenge);
            let a = answer(&node, &ch, &cheat(piece));
            if verify_answer(&a, &nvk, &ch, &d).unwrap() != Verdict::Pass {
                caught_at.get_or_insert(epoch);
            }
            // The honest node always passes the same challenge.
            assert_eq!(
                verify_answer(&answer(&node, &ch, piece), &nvk, &ch, &d).unwrap(),
                Verdict::Pass
            );
        }
    }
    assert_eq!(
        caught_at,
        Some(1),
        "keeping half the blocks fails in the first epoch"
    );
    // A node that discarded a piece entirely cannot answer at all.
    let (d, _) = &held[0];
    let beacon = H32([9; 32]);
    let ch = Challenge::derive(&beacon, 1, &nvk.id(), d, 8);
    assert_ne!(
        verify_answer(&answer(&node, &ch, &[]), &nvk, &ch, d).unwrap(),
        Verdict::Pass
    );
}

/// §9.5 replay applied to audits: last epoch's answer, or another holder's answer, is not an
/// answer to this challenge. Neither is it evidence against the node.
#[test]
fn attack_replayed_audit_answers_are_refused() {
    let node = SigningKey::generate();
    let nvk = vk(&node);
    let peer = SigningKey::generate();
    let (m, c) = Manifest::prepare(&bytes(80_000, 2), Code::DEFAULT, input()).unwrap();
    let d = m.descriptor(7).unwrap();
    let old = Challenge::derive(&H32([1; 32]), 1, &nvk.id(), &d, 8);
    let now = Challenge::derive(&H32([2; 32]), 2, &nvk.id(), &d, 8);
    let old_answer = answer(&node, &old, &c.pieces[7]);
    assert_eq!(
        verify_answer(&old_answer, &nvk, &old, &d).unwrap(),
        Verdict::Pass
    );
    assert!(
        verify_answer(&old_answer, &nvk, &now, &d).is_err(),
        "replay across epochs"
    );
    // Same beacon and epoch, but the answer was made for another node's challenge.
    let peer_ch = Challenge::derive(&H32([2; 32]), 2, &vk(&peer).id(), &d, 8);
    let peer_answer = answer(&peer, &peer_ch, &c.pieces[7]);
    assert!(
        verify_answer(&peer_answer, &nvk, &now, &d).is_err(),
        "another node's answer"
    );
    // Re-signing a peer's answer with its own key still names the peer's challenge.
    let reused: haystash_pieces::audit::Answer = peer_answer
        .open(haystash_pieces::audit::KIND_AUDIT_ANSWER, &vk(&peer))
        .unwrap();
    let resigned = Claim::sign(&node, haystash_pieces::audit::KIND_AUDIT_ANSWER, &reused);
    assert!(verify_answer(&resigned, &nvk, &now, &d).is_err());
    // Every index is a different piece: a node cannot borrow another index's piece.
    let other = answer(&node, &now, &c.pieces[8]);
    assert_ne!(
        verify_answer(&other, &nvk, &now, &d).unwrap(),
        Verdict::Pass
    );
}

/// A dishonest checker stores bytes under another root than the manifest's (the node checks
/// bytes only against the root in its order), then challenges the node. The node's honest
/// answer is about the root it holds; it must not become slashable evidence against the
/// manifest's root, and a challenge naming the manifest's root is one the node refuses.
#[test]
fn attack_fault_cannot_be_forged_by_storing_other_bytes() {
    let node = SigningKey::generate();
    let nvk = vk(&node);
    let checker = SigningKey::generate();
    let (m, c) = Manifest::prepare(&bytes(80_000, 3), Code::DEFAULT, input()).unwrap();
    let trusted = m.descriptor(4).unwrap();
    // What the node was actually ordered to hold: piece 5's bytes under blind id / index 4.
    let held = PieceDescriptor {
        root: haystash_pieces::merkle::piece_root(&c.pieces[5]),
        ..trusted
    };
    let beacon = H32([7; 32]);
    let ch_held = Challenge::derive(&beacon, 3, &nvk.id(), &held, 8);
    assert!(ch_held.is_for(&held));
    let honest = answer(&node, &ch_held, &c.pieces[5]);
    assert_eq!(
        verify_answer(&honest, &nvk, &ch_held, &held).unwrap(),
        Verdict::Pass
    );
    // Against the manifest's root it is not an answer at all, let alone a wrong one.
    let ch_trusted = Challenge::derive(&beacon, 3, &nvk.id(), &trusted, 8);
    assert!(!ch_trusted.is_for(&held), "the node refuses this challenge");
    assert!(verify_answer(&honest, &nvk, &ch_trusted, &trusted).is_err());
    let ev = FaultReport {
        challenge: ch_trusted,
        piece: trusted,
        fault: FaultKind::WrongAnswer { answer: honest },
        at_ms: 0,
    }
    .sign(&checker);
    assert!(check_fault(
        &ev,
        &vk(&checker),
        &nvk,
        &trusted,
        &beacon,
        &AuditParams::default()
    )
    .is_err());
}

/// §3.10: the space head's 7 anchors are found from the space id alone, by anyone.
#[test]
fn space_head_holders_are_computed() {
    let l = list(1, network("h", 2, 5, 3, 4, 4));
    let a = haystash_pieces::placement::head_holders("space-1", &l, 7);
    assert_eq!(a.len(), 7);
    assert!(a.iter().all(|e| e.kind == NodeKind::Anchor));
    let again = haystash_pieces::placement::head_holders("space-1", &l, 7);
    assert_eq!(a, again);
    assert_ne!(
        a,
        haystash_pieces::placement::head_holders("space-2", &l, 7)
    );
}
