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

/// Check a manifest claim against the member list (signer is a device the line knows) and
/// read it.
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
/// member-signed manifest and opened: the archived (classically signed) change claims.
pub async fn cold_changes(
    cold: &dyn ColdStore,
    view: &MemberView,
    keyring: &Keyring,
) -> Result<(usize, Vec<VerifiedChange>)> {
    let mut out = vec![];
    let mut n = 0;
    for claim in cold.manifests(view.space.as_str()).await? {
        // Read first (cheap), verify the hybrid signature only for segments we use.
        let body = manifest_body(&claim)?;
        if body.kind != PKind::Changes {
            continue;
        }
        let m = open_manifest(view, &claim)?;
        let bytes = cold.fetch_segment(&m).await?;
        let id = Hash32(m.segment.0);
        let expected: Vec<Hash32> = m.change_hashes.iter().map(|h| Hash32(h.0)).collect();
        out.extend(segment::open_changes(
            keyring, view, &id, &bytes, &expected,
        )?);
        n += 1;
    }
    Ok((n, out))
}

impl DeviceNode {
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
    pub async fn restore_from_hot(&self) -> Result<RestoreReport> {
        let mut report = RestoreReport::default();
        let mut snapshot = None;
        for i in 0..self.relay_count() {
            let Ok(s) = self.session(i).await else {
                continue;
            };
            let Ok(Some(head)) = s.snapshot_head().await else {
                continue;
            };
            let body: SnapshotHeadBody = serde_json::from_slice(&unb64(&head.body)?)?;
            let mut chunks = BTreeMap::new();
            for id in &body.chunks {
                let seg = s.segment(id).await?;
                chunks.insert(*id, seg.bytes);
            }
            snapshot = Some((head, chunks));
            break;
        }
        if let Some((head, chunks)) = snapshot {
            let mut st = self.s.st.lock().unwrap();
            let snap = st.device.open_snapshot(&st.view, &head, &chunks)?;
            report.snapshot = true;
            report.segments = chunks.len();
            let st = &mut *st;
            put_sealed(st, self.space(), "base", &snap.base)?;
            st.rebuild_replica(self.space())?;
        }
        let r = self.sync().await?;
        report.changes = r.new_changes;
        Ok(report)
    }

    /// Restore from the cold tier alone (the hot tier no longer has the data): every changes
    /// segment of the space, rebuilt from any 10 of its pieces and checked against its manifest.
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
        let (segments, changes) = cold_changes(cold.as_ref(), &view, &keyring).await?;
        let mut st = self.s.st.lock().unwrap();
        let st = &mut *st;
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
