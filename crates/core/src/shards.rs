//! Erasure coding: an archive is split into `k + m` shards, any `k` of which rebuild it.
//! Each shard is a `shard` claim signed by the stream key and stored on a different node.

use crate::claim::Claim;
use crate::crypto::{self, VerifyKey};
use crate::encoding::{b64, unb64};
use crate::error::{invalid, Error, Result};
use crate::stream::StreamKeys;
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};

pub const KIND_SHARD: &str = "shard";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Shard {
    pub stream: String,
    pub archive: String,
    pub index: u8,
    pub k: u8,
    pub m: u8,
    pub len: u64,
    pub data: String,
}

pub fn archive_id(blob: &[u8]) -> String {
    b64(&crypto::sha256(blob)[..16])
}

pub fn check_shard(c: &Claim, stream_key: &VerifyKey) -> Result<Shard> {
    let s: Shard = c.open(KIND_SHARD, stream_key)?;
    if s.k == 0
        || s.index >= s.k.saturating_add(s.m)
        || s.stream != crate::stream::stream_id_of(&stream_key.id())
    {
        return invalid("bad shard");
    }
    Ok(s)
}

pub fn encode(keys: &StreamKeys, blob: &[u8], k: u8, m: u8) -> Result<Vec<Claim>> {
    let rs = ReedSolomon::new(k as usize, m as usize)
        .map_err(|_| Error::Invalid("bad erasure parameters".into()))?;
    let size = blob.len().div_ceil(k as usize).max(1);
    let mut parts: Vec<Vec<u8>> = (0..(k + m) as usize)
        .map(|i| {
            let mut v = if i < k as usize {
                blob.get(i * size..((i + 1) * size).min(blob.len()))
                    .unwrap_or(&[])
                    .to_vec()
            } else {
                vec![]
            };
            v.resize(size, 0);
            v
        })
        .collect();
    rs.encode(&mut parts)
        .map_err(|_| Error::Invalid("erasure encoding failed".into()))?;
    let archive = archive_id(blob);
    Ok(parts
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            keys.sign_claim(
                KIND_SHARD,
                &Shard {
                    stream: keys.id.clone(),
                    archive: archive.clone(),
                    index: i as u8,
                    k,
                    m,
                    len: blob.len() as u64,
                    data: b64(&d),
                },
            )
        })
        .collect())
}

/// Rebuild from any `k` verified shards; the content address is re-checked.
pub fn decode(shards: &[Shard]) -> Result<Vec<u8>> {
    let first = shards
        .first()
        .ok_or_else(|| Error::Invalid("no shards".into()))?;
    let (k, m, len, archive) = (
        first.k as usize,
        first.m as usize,
        first.len as usize,
        first.archive.clone(),
    );
    let rs = ReedSolomon::new(k, m).map_err(|_| Error::Invalid("bad erasure parameters".into()))?;
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; k + m];
    for s in shards
        .iter()
        .filter(|s| s.archive == archive && s.k as usize == k && s.m as usize == m)
    {
        slots[s.index as usize] = Some(unb64(&s.data)?);
    }
    if slots.iter().filter(|s| s.is_some()).count() < k {
        return Err(Error::Invalid(format!("need {k} shards to rebuild")));
    }
    rs.reconstruct_data(&mut slots)
        .map_err(|_| Error::Invalid("could not rebuild archive".into()))?;
    let mut out: Vec<u8> = slots.into_iter().take(k).flat_map(|s| s.unwrap()).collect();
    out.truncate(len);
    if archive_id(&out) != archive {
        return Err(Error::Crypto(
            "rebuilt archive does not match its content address",
        ));
    }
    Ok(out)
}
