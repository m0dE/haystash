//! Segments (design 01 §3.7): immutable sealed bundles of changes, or chunks of a snapshot.
//!
//! Bundle plaintext: the change claims with their ML-DSA halves removed (Ed25519 half, hash
//! chain and HLC stay). Sealed body:
//! `"HSEG" ‖ version ‖ kind ‖ epoch (u32) ‖ nonce (16) ‖ iv (12) ‖ AES-256-GCM(seg_key, pad(bundle))`
//! with `seg_key = HKDF(content_e, "segment/" ‖ base64url(nonce))` and the header as associated
//! data. `segment id = SHA-256(sealed body)`. The re-sealing hides device ids, chain links and
//! clocks from the cold tier; only the epoch number and the padded size show.
//!
//! The manifest (piece roots, the hybrid signature over the segment hash and the change hashes)
//! is built by `haystash-pieces` from a [`SealedSegment`]: its `change_hashes` are what the
//! manifest must list, and [`open_changes`] checks a segment against that list.

use crate::chain::MemberView;
use crate::change::{change_id, verify_change, VerifiedChange};
use crate::error::{Error, Result};
use crate::ids::{ChangeId, DeviceId, Hash32, SegmentId};
use crate::secrets::{EpochKeys, Keyring};
use haystash_core::crypto::{self, hkdf32};
use haystash_core::encoding::b64;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const MAGIC: &[u8; 4] = b"HSEG";
pub const SEGMENT_V: u8 = 1;
const HEADER: usize = 4 + 1 + 1 + 4 + 16;
/// A segment closes at 4 MB of bundle, after 7 days, or at a snapshot (§3.7).
pub const SEGMENT_MAX_BYTES: usize = 4 * 1024 * 1024;
pub const SEGMENT_MAX_AGE_MS: u64 = 7 * 86_400_000;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SegmentKind {
    Changes,
    SnapshotChunk,
}

impl SegmentKind {
    fn byte(self) -> u8 {
        match self {
            SegmentKind::Changes => 1,
            SegmentKind::SnapshotChunk => 2,
        }
    }
    fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(SegmentKind::Changes),
            2 => Ok(SegmentKind::SnapshotChunk),
            _ => Err(Error::Invalid("unknown segment kind".into())),
        }
    }
}

/// Per device, the first and last seq a changes segment holds (the manifest's `covers`).
pub type Covers = BTreeMap<DeviceId, (u64, u64)>;

/// A closed segment, ready for the manifest and for cutting into pieces.
#[derive(Clone, Debug)]
pub struct SealedSegment {
    pub id: SegmentId,
    pub kind: SegmentKind,
    pub epoch: u32,
    /// The whole sealed body (what is erasure-coded; its SHA-256 is `id`).
    pub bytes: Vec<u8>,
    /// For changes: the id of every change, in bundle order. Empty for snapshot chunks.
    pub change_hashes: Vec<ChangeId>,
    pub covers: Covers,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Bundle {
    Changes {
        changes: Vec<Claim>,
    },
    SnapshotChunk {
        tag: Hash32,
        chunk: u32,
        #[serde(with = "crate::ids::b64bytes")]
        data: Vec<u8>,
    },
}

fn seg_key(content: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    hkdf32(content, &format!("segment/{}", b64(nonce)))
}

fn seal(keys: &EpochKeys, kind: SegmentKind, bundle: &Bundle) -> Result<(SegmentId, Vec<u8>)> {
    let nonce = crypto::random::<16>();
    let mut out = Vec::with_capacity(HEADER + 12);
    out.extend_from_slice(MAGIC);
    out.push(SEGMENT_V);
    out.push(kind.byte());
    out.extend_from_slice(&keys.epoch.to_be_bytes());
    out.extend_from_slice(&nonce);
    let plain = crypto::pad(&serde_json::to_vec(bundle)?);
    let (iv, ct) = crypto::seal(&seg_key(&keys.content, &nonce), &plain, &out[..HEADER]);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok((Hash32::of(&out), out))
}

/// Bundle full change claims into a changes segment, stripping their post-quantum halves.
pub fn seal_changes(keys: &EpochKeys, changes: &[VerifiedChange]) -> Result<SealedSegment> {
    let mut stripped = Vec::with_capacity(changes.len());
    let mut covers: Covers = BTreeMap::new();
    for c in changes {
        stripped.push(c.claim.strip_post_quantum()?);
        let e = covers
            .entry(c.body.device.clone())
            .or_insert((c.body.seq, c.body.seq));
        e.0 = e.0.min(c.body.seq);
        e.1 = e.1.max(c.body.seq);
    }
    let (id, bytes) = seal(
        keys,
        SegmentKind::Changes,
        &Bundle::Changes { changes: stripped },
    )?;
    Ok(SealedSegment {
        id,
        kind: SegmentKind::Changes,
        epoch: keys.epoch,
        bytes,
        change_hashes: changes.iter().map(|c| c.id).collect(),
        covers,
    })
}

/// Cut serialized snapshot bytes into snapshot-chunk segments of at most `chunk_size` bytes.
/// `tag` (random) ties the chunks of one snapshot together inside the seal.
pub fn seal_snapshot_chunks(
    keys: &EpochKeys,
    tag: Hash32,
    data: &[u8],
    chunk_size: usize,
) -> Result<Vec<SealedSegment>> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(chunk_size.max(1)).collect()
    };
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, part)| {
            let (id, bytes) = seal(
                keys,
                SegmentKind::SnapshotChunk,
                &Bundle::SnapshotChunk {
                    tag,
                    chunk: i as u32,
                    data: part.to_vec(),
                },
            )?;
            Ok(SealedSegment {
                id,
                kind: SegmentKind::SnapshotChunk,
                epoch: keys.epoch,
                bytes,
                change_hashes: vec![],
                covers: BTreeMap::new(),
            })
        })
        .collect()
}

/// Check the id, read the header and open the body with any held key of its epoch.
fn open(keyring: &Keyring, id: &SegmentId, bytes: &[u8]) -> Result<(SegmentKind, Bundle)> {
    if Hash32::of(bytes) != *id {
        return Err(Error::Invalid("segment does not match its id".into()));
    }
    if bytes.len() < HEADER + 12 + 16 || &bytes[..4] != MAGIC || bytes[4] != SEGMENT_V {
        return Err(Error::Invalid("not a segment".into()));
    }
    let kind = SegmentKind::from_byte(bytes[5])?;
    let epoch = u32::from_be_bytes(bytes[6..10].try_into().unwrap());
    let nonce: [u8; 16] = bytes[10..HEADER].try_into().unwrap();
    let iv: [u8; 12] = bytes[HEADER..HEADER + 12].try_into().unwrap();
    let ct = &bytes[HEADER + 12..];
    for k in keyring.candidates(epoch) {
        if let Ok(p) = crypto::open(&seg_key(&k.content, &nonce), &iv, ct, &bytes[..HEADER]) {
            let bundle: Bundle = serde_json::from_slice(crypto::unpad(&p)?)?;
            return Ok((kind, bundle));
        }
    }
    Err(Error::NoKey)
}

/// Open a changes segment and verify it: the id, every change's classical signature and
/// membership, and that the changes are exactly `expected` (the manifest's change hashes), in
/// order. The manifest's hybrid signature over that list is the caller's check
/// (`haystash-pieces`), which is where post-quantum integrity comes from.
pub fn open_changes(
    keyring: &Keyring,
    view: &MemberView,
    id: &SegmentId,
    bytes: &[u8],
    expected: &[ChangeId],
) -> Result<Vec<VerifiedChange>> {
    let (kind, bundle) = open(keyring, id, bytes)?;
    let Bundle::Changes { changes } = bundle else {
        return Err(Error::Invalid("not a changes segment".into()));
    };
    if kind != SegmentKind::Changes || changes.len() != expected.len() {
        return Err(Error::Invalid(
            "segment does not match its change list".into(),
        ));
    }
    let mut out = Vec::with_capacity(changes.len());
    for (c, want) in changes.iter().zip(expected) {
        if change_id(c)? != *want {
            return Err(Error::Invalid(
                "segment does not match its change list".into(),
            ));
        }
        out.push(verify_change(view, c, true)?);
    }
    Ok(out)
}

/// Open a snapshot chunk: `(tag, chunk number, bytes)`.
pub fn open_snapshot_chunk(
    keyring: &Keyring,
    id: &SegmentId,
    bytes: &[u8],
) -> Result<(Hash32, u32, Vec<u8>)> {
    match open(keyring, id, bytes)? {
        (SegmentKind::SnapshotChunk, Bundle::SnapshotChunk { tag, chunk, data }) => {
            Ok((tag, chunk, data))
        }
        _ => Err(Error::Invalid("not a snapshot chunk".into())),
    }
}
