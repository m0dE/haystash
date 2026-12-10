//! Segments, snapshots, the space head, gc and restore (design 01 §3.7–§3.10, §4.4, §7.3).
//!
//! - **Segments.** Each device archives its own chain: when its unarchived changes reach
//!   `segment_max_bytes` or the oldest is `segment_max_age_ms` old (or at a snapshot), it seals
//!   them (`Device::seal_segment`), prepares and signs the manifest (`pieces::Manifest`, 10-of-30)
//!   with the full hybrid signature, uploads segment + manifest to the hot tier (every relay
//!   reachable) and hands both to the cold tier ([`ColdStore`]).
//! - **Snapshots** are made by member devices only: chunks go the same way, then the snapshot
//!   head, then a signed space head.
//! - **gc**: after a snapshot plus the grace period, a member signs `gc` for the changes
//!   segments the snapshot covers; relays drop their hot copies.
//! - **Restore** from the hot tier (snapshot head + chunks, then every change since through
//!   sync) or from the cold tier (manifests → `fetch_segment` → `segment::open_changes` checked
//!   against the manifest's change list).

use crate::cold::{manifest_body, ColdStore};
use crate::error::{invalid, DeviceError, Result};
use crate::events::Warning;
use crate::node::{put_sealed, DeviceNode, SegmentRecord, SCHEMA};
use haystash_core::crypto;
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use haystash_pieces::{Code, Manifest, ManifestInput, SegmentKind as PKind, H32};
use haystash_space::chain::MemberView;
use haystash_space::change::VerifiedChange;
use haystash_space::ids::SegmentId;
use haystash_space::secrets::Keyring;
use haystash_space::segment::{self, SealedSegment, SegmentKind};
use haystash_space::snapshot::{GcBody, PlacedSegment, SnapshotHeadBody, KIND_GC};
use haystash_space::store::{LocalStore, StoredChange};
use haystash_space::Hash32;
use std::collections::BTreeMap;

/// What a restore did.
#[derive(Clone, Debug, Default)]
pub struct RestoreReport {
    pub snapshot: bool,
    pub segments: usize,
    pub changes: usize,
}

fn pkind(k: SegmentKind) -> PKind {
    match k {
        SegmentKind::Changes => PKind::Changes,
        SegmentKind::SnapshotChunk => PKind::SnapshotChunk,
    }
}

/// Manifest for a sealed segment, signed by the device (full hybrid signature). The sidecar
/// (covers) is sealed under the epoch's content key: members read it, nodes do not.
fn manifest_for(
    node: &DeviceNode,
    keys: &haystash_core::crypto::SigningKey,
    content: &[u8; 32],
    seg: &SealedSegment,
    placed_epoch: u64,
) -> Result<Claim> {
    let covers = serde_json::to_vec(&seg.covers)?;
    let (iv, ct) = crypto::seal(
        &crypto::hkdf32(content, "haystash-device/segment-sidecar"),
        &crypto::pad(&covers),
        &seg.id.0,
    );
    let sidecar = [iv.to_vec(), ct].concat();
    let (m, _) = Manifest::prepare(
        &seg.bytes,
        Code::DEFAULT,
        ManifestInput {
            space: node.space().to_string(),
            kind: pkind(seg.kind),
            key_epoch: seg.epoch as u64,
            change_hashes: seg.change_hashes.iter().map(|h| H32(h.0)).collect(),
            sidecar,
            placed_epoch,
        },
    )?;
    Ok(m.sign(keys))
}

/// Check a manifest claim against the member list (full hybrid signature by a device the line
/// knows, this space) and read it. On restore, [`cold_changes_checked`] also requires every
/// change in the segment to be the signer's own and to count in the line (a revoked signer's
/// only up to its `last_ok`).
pub fn open_manifest(view: &MemberView, claim: &Claim) -> Result<Manifest> {
    let signer = haystash_space::DeviceId(claim.signer.clone());
    let rec = view
        .device(&signer)
        .ok_or_else(|| DeviceError::Invalid("manifest signed by a non-member".into()))?;
    if claim.kind != haystash_pieces::manifest::KIND_MANIFEST {
        return invalid("not a manifest");
    }
    let m = Manifest::open(claim, &rec.key)?;
    if m.space != view.space.as_str() {
        return invalid("manifest of another space");
    }
    Ok(m)
}

/// Every changes segment of a space in the cold tier, rebuilt from pieces, checked against its
/// member-signed manifest and opened: the archived (classically signed) change claims. Strict:
/// `Err` if any segment is refused (use [`cold_changes_checked`] to go on and get the report).
pub async fn cold_changes(
    cold: &dyn ColdStore,
    view: &MemberView,
    keyring: &Keyring,
) -> Result<(usize, Vec<VerifiedChange>)> {
    let r = cold_changes_checked(cold, view, keyring).await?;
    if let Some(first) = r.refused.first() {
        return invalid(format!("a cold segment was refused: {first}"));
    }
    Ok((r.segments, r.changes))
}

/// What [`cold_changes_checked`] read from the cold tier.
#[derive(Default)]
pub struct ColdRead {
    /// Changes segments taken.
    pub segments: usize,
    /// Their changes, each checked (see [`cold_changes_checked`]), without duplicates.
    pub changes: Vec<VerifiedChange>,
    /// Segments refused, with the reason (bad or unknown signer, a change that is not the
    /// signer's own or does not count, pieces that do not rebuild, ...).
    pub refused: Vec<String>,
    /// Holes in a device's chain after reading everything (a segment withheld or refused).
    pub gaps: Vec<String>,
}

/// Most manifests read for one space (a cold store cannot make a restore run for ever).
const MAX_MANIFESTS: usize = 1_000_000;

/// Read every changes segment from the cold tier, checking at each step: the manifest's full
/// hybrid signature by a device the member line knows; the rebuilt bytes against the
/// manifest's segment hash; the changes against the manifest's list, each change's classical
/// signature and that it counts in the line (`segment::open_changes`, which is where a revoked
/// device's changes after its `last_ok` are refused); and every change being the manifest
/// signer's own (each device archives only its own chain, so a member cannot vouch for
/// someone else's changes). A segment that fails is skipped and reported, not fatal: a
/// malicious cold store cannot stop a restore with one bad manifest. Holes left in any chain
/// are reported in `gaps`.
pub async fn cold_changes_checked(
    cold: &dyn ColdStore,
    view: &MemberView,
    keyring: &Keyring,
) -> Result<ColdRead> {
    let mut r = ColdRead::default();
    let mut seen = std::collections::BTreeSet::new();
    let manifests = cold.manifests(view.space.as_str()).await?;
    for claim in manifests.into_iter().take(MAX_MANIFESTS) {
        // Read first (cheap), verify the hybrid signature only for segments we use.
        let Ok(body) = manifest_body(&claim) else {
            r.refused.push("unreadable manifest".into());
            continue;
        };
        if body.kind != PKind::Changes {
            continue;
        }
        let seg = body.segment.to_b64();
        let res: Result<Vec<VerifiedChange>> = async {
            let m = open_manifest(view, &claim)?;
            let bytes = cold.fetch_segment(&m).await?;
            let id = Hash32(m.segment.0);
            let expected: Vec<Hash32> = m.change_hashes.iter().map(|h| Hash32(h.0)).collect();
            let cs = segment::open_changes(keyring, view, &id, &bytes, &expected)?;
            if cs.iter().any(|c| c.body.device.as_str() != claim.signer) {
                return invalid("the segment holds changes of another device than its signer");
            }
            Ok(cs)
        }
        .await;
        match res {
            Ok(cs) => {
                r.segments += 1;
                for c in cs {
                    if seen.insert(c.id) {
                        r.changes.push(c);
                    }
                }
            }
            Err(e) => r.refused.push(format!("segment {seg}: {e}")),
        }
    }
    r.gaps = chain_gaps(&r.changes);
    Ok(r)
}

/// Holes in each device's chain among `changes` (from seq 1 up to the highest held).
pub(crate) fn chain_gaps(changes: &[VerifiedChange]) -> Vec<String> {
    let mut by: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    for c in changes {
        by.entry(c.body.device.as_str())
            .or_default()
            .push(c.body.seq);
    }
    let mut out = vec![];
    for (d, mut seqs) in by {
        seqs.sort_unstable();
        seqs.dedup();
        let mut want = 1;
        for s in seqs {
            if s > want {
                out.push(format!("device {d}: changes {want} to {} missing", s - 1));
            }
            want = s + 1;
        }
    }
    out
}

impl DeviceNode {
    /// If the member line ends on a revoke whose rekey has not arrived (nothing can be sealed
    /// then), pull the member list once; if it still does, keep the warning and refuse with the
    /// space crate's `REKEY_PENDING`.
    pub(crate) async fn settle_rekey(&self) -> Result<()> {
        let pending = |n: &DeviceNode| n.s.st.lock().unwrap().view.rekey_pending();
        if !pending(self) {
            return Ok(());
        }
        let _ = self.refresh_members().await;
        let mut st = self.s.st.lock().unwrap();
        let now = self.now();
        st.view_warnings(&self.s.events, now);
        if st.view.rekey_pending() {
            return Err(haystash_space::Error::NotAuthorised(
                haystash_space::member::REKEY_PENDING,
            )
            .into());
        }
        Ok(())
    }

    /// Hand a closed segment to every relay reachable and to the cold tier.
    async fn upload(&self, seg: &SealedSegment, manifest: &Claim) -> (bool, bool) {
        let mut hot = false;
        for i in 0..self.relay_count() {
            if let Ok(s) = self.session(i).await {
                if s.put_segment(&seg.bytes, manifest).await.is_ok() {
                    hot = true;
                }
            }
        }
        let cold = match &self.s.cold {
            Some(c) => c
                .store_segment(self.space().as_str(), &seg.bytes, manifest)
                .await
                .is_ok(),
            None => false,
        };
        (hot, cold)
    }

    async fn placement_epoch(&self) -> u64 {
        match &self.s.cold {
            Some(c) => c.placement_epoch().await.unwrap_or(0),
            None => 0,
        }
    }

    /// Close a segment now if the size or age rule says so.
    pub async fn maintain(&self) -> Result<()> {
        let (bytes, oldest) = {
            let st = self.s.st.lock().unwrap();
            let cs = st
                .store
                .changes_after(&self.s.me, st.meta.archived_seq, usize::MAX)?;
            let bytes: usize = cs
                .iter()
                .map(|c| serde_json::to_vec(&c.claim).map(|v| v.len()).unwrap_or(0))
                .sum();
            (bytes, cs.first().map(|c| c.hlc.ms()))
        };
        let cfg = self.config();
        let Some(oldest) = oldest else { return Ok(()) };
        if bytes >= cfg.segment_max_bytes || oldest + cfg.segment_max_age_ms <= self.now() {
            self.close_segment().await?;
        }
        Ok(())
    }

    /// Seal this device's unarchived changes into a segment, sign its manifest, upload it to
    /// the hot and cold tiers, publish a new space head. `None` if there was nothing to close.
    pub async fn close_segment(&self) -> Result<Option<SegmentId>> {
        self.settle_rekey().await?;
        let placed = self.placement_epoch().await;
        let (seg, manifest, last) = {
            let st = self.s.st.lock().unwrap();
            let cs = st
                .store
                .changes_after(&self.s.me, st.meta.archived_seq, usize::MAX)?;
            if cs.is_empty() {
                return Ok(None);
            }
            let vcs: Vec<VerifiedChange> = cs
                .iter()
                .filter_map(|c| crate::node::verify_stored(&st.view, &c.claim))
                .collect();
            if vcs.len() != cs.len() {
                return invalid("an own change no longer verifies");
            }
            let seg = st.device.seal_segment(&st.view, &vcs)?;
            let content = st
                .device
                .keyring()
                .published(st.view.epoch, st.view.current_box())
                .ok_or(haystash_space::Error::NoKey)?
                .content;
            let manifest = manifest_for(self, &st.device.keys().sign, &content, &seg, placed)?;
            (seg, manifest, (cs[0].seq, cs[cs.len() - 1].seq))
        };
        let (hot, cold) = self.upload(&seg, &manifest).await;
        if !hot && !cold {
            return Err(DeviceError::Offline);
        }
        {
            let mut st = self.s.st.lock().unwrap();
            st.meta.archived_seq = st.meta.archived_seq.max(last.1);
            st.meta.segments.push(SegmentRecord {
                id: seg.id,
                kind: "changes".into(),
                epoch: seg.epoch,
                placed_epoch: placed,
                closed_ms: self.now(),
                seqs: last,
                hot,
                cold,
            });
            let st = &mut *st;
            self.save_meta(st)?;
        }
        self.publish_space_head().await;
        Ok(Some(seg.id))
    }

    /// Make a snapshot of the whole state (member devices only, never a server): close the
    /// current segment, upload the chunks, then the snapshot head and a new space head.
    pub async fn make_snapshot(&self) -> Result<Hash32> {
        self.settle_rekey().await?;
        let _ = self.close_segment().await;
        let placed = self.placement_epoch().await;
        let chunk = self.config().snapshot_chunk_bytes;
        let (chunks, head, manifests) = {
            let st = self.s.st.lock().unwrap();
            let (chunks, head) =
                st.device
                    .make_snapshot(&st.view, &st.replica, SCHEMA, chunk, self.now())?;
            let content = st
                .device
                .keyring()
                .published(st.view.epoch, st.view.current_box())
                .ok_or(haystash_space::Error::NoKey)?
                .content;
            let ms = chunks
                .iter()
                .map(|c| manifest_for(self, &st.device.keys().sign, &content, c, placed))
                .collect::<Result<Vec<_>>>()?;
            (chunks, head, ms)
        };
        for (c, m) in chunks.iter().zip(&manifests) {
            self.upload(c, m).await;
        }
        let mut ok = false;
        for i in 0..self.relay_count() {
            if let Ok(s) = self.session(i).await {
                ok |= s.put_snapshot_head(&head).await.is_ok();
            }
        }
        if !ok {
            return Err(DeviceError::Offline);
        }
        let id = Hash32(head.signed_hash()?);
        {
            let mut st = self.s.st.lock().unwrap();
            st.meta.snapshot = Some(head);
            let now = self.now();
            for c in &chunks {
                st.meta.segments.push(SegmentRecord {
                    id: c.id,
                    kind: "snapshot-chunk".into(),
                    epoch: c.epoch,
                    placed_epoch: placed,
                    closed_ms: now,
                    seqs: (0, 0),
                    hot: true,
                    cold: self.s.cold.is_some(),
                });
            }
            let st = &mut *st;
            self.save_meta(st)?;
        }
        self.publish_space_head().await;
        Ok(id)
    }

    /// Sign and publish the space head (§3.10): current snapshot, segments since, member head,
    /// every chain head.
    pub async fn publish_space_head(&self) {
        let head = {
            let st = self.s.st.lock().unwrap();
            let snap = st
                .meta
                .snapshot
                .as_ref()
                .and_then(|h| h.signed_hash().ok().map(Hash32));
            let segs = st
                .meta
                .segments
                .iter()
                .filter(|s| s.kind == "changes")
                .map(|s| PlacedSegment {
                    id: s.id,
                    placed_epoch: s.placed_epoch,
                })
                .collect();
            let Ok(tips) = st.store.tips() else { return };
            st.device
                .space_head(&st.view, snap, segs, &tips, self.now())
        };
        for i in 0..self.relay_count() {
            if let Ok(s) = self.session(i).await {
                let _ = s.put_space_head(&head).await;
            }
        }
    }

    /// After the newest snapshot plus the grace period, sign `gc` for the changes segments the
    /// relays hold; each relay drops those the snapshot covers. Returns the segments dropped.
    /// The cold tier keeps its copies (cold restore replays changes segments; see NOTES).
    pub async fn gc(&self) -> Result<Vec<SegmentId>> {
        let s = self.session(0).await?;
        let Some(head) = s.snapshot_head().await? else {
            return Ok(vec![]);
        };
        let body: SnapshotHeadBody = serde_json::from_slice(&unb64(&head.body)?)?;
        if self.now() < body.made_ms + self.config().gc_grace_ms {
            return Ok(vec![]);
        }
        let segs: Vec<SegmentId> = s
            .segments()
            .await?
            .into_iter()
            .filter(|m| m.kind == "changes")
            .map(|m| m.id)
            .collect();
        if segs.is_empty() {
            return Ok(vec![]);
        }
        let claim = {
            let st = self.s.st.lock().unwrap();
            st.device.sign_claim(
                KIND_GC,
                &GcBody {
                    space: self.space().clone(),
                    segments: segs,
                    snapshot: body.snapshot,
                    at_ms: self.now(),
                },
            )
        };
        let mut dropped = vec![];
        for i in 0..self.relay_count() {
            if let Ok(s) = self.session(i).await {
                if let Ok(out) = s.gc(&claim).await {
                    for d in out.dropped {
                        if !dropped.contains(&d) {
                            dropped.push(d);
                        }
                    }
                }
            }
        }
        Ok(dropped)
    }

    /// Restore the state from the hot tier: the newest snapshot (head + chunks, opened and
    /// checked), then every change since through an ordinary sync.
    ///
    /// Every relay is asked for its snapshot head; the newest that opens is used. A head that
    /// does not open (signed by a revoked device, chunks missing or not matching, covers not
    /// what the sealed snapshot holds) is skipped with a `restore` warning and the next older
    /// one is tried; with none, every change is replayed through sync. A relay showing an older
    /// snapshot than another is reported (`snapshot-rollback`). Relays keep every change claim,
    /// so an older snapshot still ends in the full state.
    pub async fn restore_from_hot(&self) -> Result<RestoreReport> {
        let mut report = RestoreReport::default();
        // (made_ms, relay index, head)
        let mut heads: Vec<(u64, usize, Claim)> = vec![];
        for i in 0..self.relay_count() {
            let Ok(s) = self.session(i).await else {
                continue;
            };
            let Ok(Some(head)) = s.snapshot_head().await else {
                continue;
            };
            let made = unb64(&head.body)
                .ok()
                .and_then(|b| serde_json::from_slice::<SnapshotHeadBody>(&b).ok())
                .map_or(0, |b| b.made_ms);
            heads.push((made, i, head));
        }
        heads.sort_by_key(|h| std::cmp::Reverse(h.0));
        let now = self.now();
        if let (Some(newest), Some(oldest)) = (heads.first(), heads.last()) {
            if newest.0 != oldest.0 {
                let url = self.relay_url(oldest.1);
                let mut st = self.s.st.lock().unwrap();
                st.warn(
                    &self.s.events,
                    &format!("snapshot-rollback/{url}"),
                    Warning {
                        kind: "snapshot-rollback".into(),
                        relay: Some(url),
                        detail: "this relay shows an older snapshot than another relay".into(),
                        at_ms: now,
                    },
                );
            }
        }
        let mut problems = vec![];
        for (_, i, head) in &heads {
            match self.try_snapshot(*i, head).await {
                Ok(n) => {
                    report.snapshot = true;
                    report.segments = n;
                    break;
                }
                Err(e) => problems.push(format!("snapshot from {}: {e}", self.relay_url(*i))),
            }
        }
        if !problems.is_empty() {
            let mut st = self.s.st.lock().unwrap();
            st.warn(
                &self.s.events,
                "restore/snapshot",
                Warning {
                    kind: "restore".into(),
                    relay: None,
                    detail: format!("snapshot refused, fell back: {}", problems.join("; ")),
                    at_ms: now,
                },
            );
        }
        let r = self.sync().await?;
        report.changes = r.new_changes;
        Ok(report)
    }

    /// Fetch one snapshot's chunks from relay `i` and open it (head signature, signer not
    /// revoked, chunk ids and order, covers). On success it becomes this device's base.
    async fn try_snapshot(&self, i: usize, head: &Claim) -> Result<usize> {
        let s = self.session(i).await?;
        let body: SnapshotHeadBody = serde_json::from_slice(&unb64(&head.body)?)?;
        if body.chunks.len() > 100_000 {
            return invalid("a snapshot with too many chunks");
        }
        let mut chunks = BTreeMap::new();
        for id in &body.chunks {
            let seg = s.segment(id).await?;
            chunks.insert(*id, seg.bytes);
        }
        let mut st = self.s.st.lock().unwrap();
        let snap = st.device.open_snapshot(&st.view, head, &chunks)?;
        let st = &mut *st;
        put_sealed(st, self.space(), "base", &snap.base)?;
        st.rebuild_replica(self.space())?;
        Ok(chunks.len())
    }

    /// Restore from the cold tier alone (the hot tier no longer has the data): every changes
    /// segment of the space, rebuilt from any 10 of its pieces and checked at every step
    /// ([`cold_changes_checked`]). Refused segments and holes are shown as `restore` warnings.
    pub async fn restore_from_cold(&self) -> Result<RestoreReport> {
        let cold = self
            .s
            .cold
            .clone()
            .ok_or_else(|| DeviceError::Cold("no cold tier configured".into()))?;
        let (view, keyring) = {
            let st = self.s.st.lock().unwrap();
            (st.view.clone(), st.device.keyring().clone())
        };
        let read = cold_changes_checked(cold.as_ref(), &view, &keyring).await?;
        let (segments, changes) = (read.segments, read.changes);
        let mut st = self.s.st.lock().unwrap();
        let st = &mut *st;
        let now = self.now();
        for (key, what, list) in [
            ("restore/refused", "cold segments refused", &read.refused),
            (
                "restore/gaps",
                "changes missing after a cold restore",
                &read.gaps,
            ),
        ] {
            if !list.is_empty() {
                let mut shown: Vec<String> = list.iter().take(20).cloned().collect();
                if list.len() > 20 {
                    shown.push(format!("and {} more", list.len() - 20));
                }
                st.warn(
                    &self.s.events,
                    key,
                    Warning {
                        kind: "restore".into(),
                        relay: None,
                        detail: format!("{what}: {}", shown.join("; ")),
                        at_ms: now,
                    },
                );
            }
        }
        let mut n = 0;
        for vc in changes {
            if st.store.put_change(&StoredChange::from(&vc))? {
                n += 1;
            }
            if let Ok(oc) = st.device.open(&vc) {
                st.insert(oc, &self.s.events);
            }
        }
        self.save_meta(st)?;
        Ok(RestoreReport {
            snapshot: false,
            segments,
            changes: n,
        })
    }
}
