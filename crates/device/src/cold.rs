//! The cold tier, behind a trait (design 01 §3.8, §5.2; D3).
//!
//! The device closes a segment, signs its manifest (`haystash_pieces::Manifest`, 10-of-30 by
//! default) and hands both to a [`ColdStore`]. A real implementation is the coordinator's client
//! (placement, cutting, distribution to nodes, audits, repair); it is plugged in later. [`MemCold`]
//! is the in-process implementation for tests and the command line: it really cuts with
//! `haystash_pieces::coding::cut`, keeps the pieces (in memory, or as files in a directory) and
//! rebuilds from any `k` of them with `rebuild`, checked against the manifest's piece roots and
//! segment hash.

use crate::error::{DeviceError, Result};
use async_trait::async_trait;
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use haystash_pieces::{cut, rebuild, Code, Manifest, H32};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// What the device needs from the cold tier.
#[async_trait]
pub trait ColdStore: Send + Sync {
    /// The registry epoch whose node list will place a segment handed over now. It goes into
    /// the member-signed manifest as `placed_epoch` (§3.8, §5.4).
    async fn placement_epoch(&self) -> Result<u64>;
    /// Cut `sealed` into pieces as `manifest` says (its `k`, `n` and piece roots) and place them.
    /// `space` is who is billed (the coordinator meters per space); the manifest claim is the
    /// member-signed one (kind `segment`), which the coordinator keeps as the open manifest.
    async fn store_segment(&self, space: &str, sealed: &[u8], manifest: &Claim) -> Result<()>;
    /// Every manifest claim held for a space (how a restoring device finds its segments).
    async fn manifests(&self, space: &str) -> Result<Vec<Claim>>;
    /// Rebuild a segment from any `k` pieces, checked against the manifest (piece roots, then
    /// the segment hash). The caller has verified the manifest's member signature.
    async fn fetch_segment(&self, manifest: &Manifest) -> Result<Vec<u8>>;
    /// Delete a segment's pieces, on a member-signed `gc` claim (kind `gc`) that lists it.
    async fn delete_segment(&self, space: &str, segment: &H32, gc: &Claim) -> Result<()>;
}

/// Read a manifest claim's body without checking the signature (the caller checks it against
/// the member key; a cold store does not know members).
pub fn manifest_body(claim: &Claim) -> Result<Manifest> {
    let m: Manifest = serde_json::from_slice(&unb64(&claim.body)?)?;
    m.check()?;
    Ok(m)
}

struct Held {
    space: String,
    manifest: Claim,
    body: Manifest,
    /// `None` where a piece was thrown away (tests) or lost.
    pieces: Vec<Option<Vec<u8>>>,
}

/// An in-process cold tier: real erasure coding, pieces in memory or in a directory.
pub struct MemCold {
    held: Mutex<BTreeMap<H32, Held>>,
    dir: Option<PathBuf>,
    epoch: u64,
}

impl Default for MemCold {
    fn default() -> Self {
        Self::new()
    }
}

impl MemCold {
    pub fn new() -> Self {
        MemCold {
            held: Mutex::new(BTreeMap::new()),
            dir: None,
            epoch: 1,
        }
    }

    /// Keep pieces as files under `dir` (`<blind id>/<index>`, manifests under `manifests/`),
    /// loading what is there. For the command line and the devnet until the coordinator exists.
    pub fn in_dir(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir.join("manifests"))?;
        let mut held = BTreeMap::new();
        for e in std::fs::read_dir(dir.join("manifests"))? {
            let e = e?;
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(e.path())?)?;
            let manifest: Claim = serde_json::from_value(v["manifest"].clone())?;
            let space = v["space"].as_str().unwrap_or_default().to_string();
            let body = manifest_body(&manifest)?;
            let blind = body.blind_id().to_b64();
            let pieces = (0..body.n)
                .map(|i| std::fs::read(dir.join(&blind).join(i.to_string())).ok())
                .collect();
            held.insert(
                body.segment,
                Held {
                    space,
                    manifest,
                    body,
                    pieces,
                },
            );
        }
        Ok(MemCold {
            held: Mutex::new(held),
            dir: Some(dir.to_path_buf()),
            epoch: 1,
        })
    }

    /// Throw away pieces so that only `keep` of each segment remain (spread over the indices,
    /// parity pieces kept first so a rebuild really decodes). Returns how many were dropped.
    pub fn drop_pieces(&self, keep: usize) -> usize {
        let mut dropped = 0;
        let mut held = self.held.lock().unwrap();
        for h in held.values_mut() {
            let n = h.pieces.len();
            // Keep the last `keep` indices (parity first), drop the rest.
            for (i, p) in h.pieces.iter_mut().enumerate() {
                if i < n.saturating_sub(keep) && p.take().is_some() {
                    dropped += 1;
                    if let Some(dir) = &self.dir {
                        let _ = std::fs::remove_file(
                            dir.join(h.body.blind_id().to_b64()).join(i.to_string()),
                        );
                    }
                }
            }
        }
        dropped
    }

    /// Every piece held (tests: scan for plaintext).
    pub fn all_pieces(&self) -> Vec<Vec<u8>> {
        self.held
            .lock()
            .unwrap()
            .values()
            .flat_map(|h| h.pieces.iter().flatten().cloned())
            .collect()
    }

    /// Number of segments held.
    pub fn len(&self) -> usize {
        self.held.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl ColdStore for MemCold {
    async fn placement_epoch(&self) -> Result<u64> {
        Ok(self.epoch)
    }

    async fn store_segment(&self, space: &str, sealed: &[u8], manifest: &Claim) -> Result<()> {
        let body = manifest_body(manifest)?;
        if body.space != space {
            return Err(DeviceError::Cold("manifest is for another space".into()));
        }
        let c = cut(
            sealed,
            Code {
                k: body.k,
                n: body.n,
            },
        )?;
        if c.layout.segment_hash != body.segment_hash || c.layout.roots != body.piece_roots {
            return Err(DeviceError::Cold(
                "pieces do not match the manifest's roots".into(),
            ));
        }
        if let Some(dir) = &self.dir {
            let pdir = dir.join(body.blind_id().to_b64());
            std::fs::create_dir_all(&pdir)?;
            for (i, p) in c.pieces.iter().enumerate() {
                std::fs::write(pdir.join(i.to_string()), p)?;
            }
            std::fs::write(
                dir.join("manifests").join(body.segment.to_b64()),
                serde_json::to_vec(&serde_json::json!({"space": space, "manifest": manifest}))?,
            )?;
        }
        self.held.lock().unwrap().insert(
            body.segment,
            Held {
                space: space.into(),
                manifest: manifest.clone(),
                body,
                pieces: c.pieces.into_iter().map(Some).collect(),
            },
        );
        Ok(())
    }

    async fn manifests(&self, space: &str) -> Result<Vec<Claim>> {
        Ok(self
            .held
            .lock()
            .unwrap()
            .values()
            .filter(|h| h.space == space)
            .map(|h| h.manifest.clone())
            .collect())
    }

    async fn fetch_segment(&self, manifest: &Manifest) -> Result<Vec<u8>> {
        let held = self.held.lock().unwrap();
        let h = held
            .get(&manifest.segment)
            .ok_or_else(|| DeviceError::NotFound("segment not in the cold tier".into()))?;
        if h.body != *manifest {
            return Err(DeviceError::Cold("a different manifest is held".into()));
        }
        let pieces: Vec<(u16, &[u8])> = h
            .pieces
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.as_deref().map(|b| (i as u16, b)))
            .collect();
        let r = rebuild(&manifest.layout(), &pieces)?;
        Ok(r.segment)
    }

    async fn delete_segment(&self, space: &str, segment: &H32, gc: &Claim) -> Result<()> {
        if gc.kind != haystash_space::snapshot::KIND_GC {
            return Err(DeviceError::Cold("not a gc claim".into()));
        }
        let mut held = self.held.lock().unwrap();
        if let Some(h) = held.get(segment) {
            if h.space != space {
                return Err(DeviceError::Cold("another space's segment".into()));
            }
            if let Some(dir) = &self.dir {
                let _ = std::fs::remove_dir_all(dir.join(h.body.blind_id().to_b64()));
                let _ = std::fs::remove_file(dir.join("manifests").join(segment.to_b64()));
            }
            held.remove(segment);
        }
        Ok(())
    }
}
