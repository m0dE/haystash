//! Reed–Solomon coding of a sealed segment into `n` pieces, any `k` of which rebuild it
//! (design 01 §5.2), and rebuild with every piece checked against its Merkle root and the
//! result checked against the whole-segment hash (G4).
//!
//! Cutting is deterministic: the data pieces are the segment split into `k` equal parts,
//! padded at the end with a keystream from the segment hash, and the parity pieces are a fixed
//! function of those. Anyone who cuts
//! the same bytes with the same code gets the same pieces and the same roots, which is what
//! lets a repairer regenerate a lost index without a member online (§3.8).

use crate::error::{invalid, Error, Result};
use crate::hash::{sha256, H32};
use crate::merkle;
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};

/// Smallest piece. Tiny segments are padded up to it (§5.3).
pub const MIN_PIECE_SIZE: usize = 4096;
/// Largest number of pieces GF(2⁸) Reed–Solomon allows.
pub const MAX_PIECES: u16 = 256;

/// An erasure code: `n` pieces, any `k` of which rebuild the segment.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Code {
    pub k: u16,
    pub n: u16,
}

impl Code {
    /// 10 of 30 (D3).
    pub const DEFAULT: Code = Code { k: 10, n: 30 };

    pub fn new(k: u16, n: u16) -> Result<Code> {
        let c = Code { k, n };
        c.check()?;
        Ok(c)
    }

    /// `1 <= k < n <= 256`.
    pub fn check(&self) -> Result<()> {
        if self.k == 0 || self.n <= self.k || self.n > MAX_PIECES {
            return invalid(format!("bad code {}-of-{}", self.k, self.n));
        }
        Ok(())
    }

    /// Size of each piece for a segment of `segment_len` bytes.
    pub fn piece_size(&self, segment_len: u64) -> u64 {
        segment_len
            .div_ceil(self.k as u64)
            .max(MIN_PIECE_SIZE as u64)
    }

    fn rs(&self) -> Result<ReedSolomon> {
        self.check()?;
        ReedSolomon::new(self.k as usize, (self.n - self.k) as usize)
            .map_err(|_| Error::Invalid("bad erasure parameters".into()))
    }
}

impl Default for Code {
    fn default() -> Self {
        Code::DEFAULT
    }
}

/// Everything needed to check pieces and rebuild a segment. Taken from a verified manifest, or
/// from the current state after recuts.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Layout {
    pub code: Code,
    /// Length of the sealed segment in bytes.
    pub size: u64,
    pub piece_size: u64,
    /// sha256 of the whole sealed segment, as the member signed it.
    pub segment_hash: H32,
    /// Merkle root of each piece over 4 KB blocks, by index.
    pub roots: Vec<H32>,
}

impl Layout {
    /// Internal consistency: a valid code, one root per piece, the piece size the code implies.
    pub fn check(&self) -> Result<()> {
        self.code.check()?;
        if self.roots.len() != self.code.n as usize {
            return invalid("one piece root per piece is required");
        }
        if self.piece_size != self.code.piece_size(self.size) {
            return invalid("piece size does not match segment size and code");
        }
        Ok(())
    }

    /// True when `bytes` is exactly piece `index`: right length and right Merkle root.
    pub fn check_piece(&self, index: u16, bytes: &[u8]) -> bool {
        match self.roots.get(index as usize) {
            Some(root) => {
                bytes.len() as u64 == self.piece_size && merkle::piece_root(bytes) == *root
            }
            None => false,
        }
    }
}

/// A cut segment: its layout and the pieces by index.
#[derive(Clone, Debug)]
pub struct Cut {
    pub layout: Layout,
    pub pieces: Vec<Vec<u8>>,
}

/// The bytes that fill the data pieces past the end of the segment: a keystream from the
/// segment hash. Zero padding would make the data pieces of a small segment identical and
/// all-zero, so a node could answer audits for them while storing nothing. Nodes see only the
/// blind id, a one-way hash of the segment id, so they cannot compute this.
fn padding(segment_hash: &H32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut ctr: u64 = 0;
    while out.len() < len {
        out.extend_from_slice(
            &crate::hash::dhash(
                "haystash-piece-pad:v1",
                &[&segment_hash.0, &ctr.to_be_bytes()],
            )
            .0,
        );
        ctr += 1;
    }
    out.truncate(len);
    out
}

/// Cut a sealed segment into `code.n` pieces.
pub fn cut(sealed: &[u8], code: Code) -> Result<Cut> {
    let rs = code.rs()?;
    let size = sealed.len() as u64;
    let ps = code.piece_size(size) as usize;
    let segment_hash = sha256(sealed);
    let mut data = Vec::with_capacity(ps * code.k as usize);
    data.extend_from_slice(sealed);
    data.extend_from_slice(&padding(&segment_hash, ps * code.k as usize - sealed.len()));
    let mut pieces: Vec<Vec<u8>> = (0..code.n as usize)
        .map(|i| {
            if i < code.k as usize {
                data[i * ps..(i + 1) * ps].to_vec()
            } else {
                vec![0; ps]
            }
        })
        .collect();
    rs.encode(&mut pieces)
        .map_err(|_| Error::Invalid("erasure encoding failed".into()))?;
    let roots = pieces.iter().map(|p| merkle::piece_root(p)).collect();
    Ok(Cut {
        layout: Layout {
            code,
            size,
            piece_size: ps as u64,
            segment_hash,
            roots,
        },
        pieces,
    })
}

/// The result of a rebuild: the segment, the indices used, and the indices refused because
/// they were out of range, duplicated, the wrong length or did not match their root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rebuilt {
    pub segment: Vec<u8>,
    pub used: Vec<u16>,
    pub rejected: Vec<u16>,
}

/// Rebuild a segment from any `k` good pieces. Every piece is checked against its root first
/// and bad ones are excluded; the result must match the signed segment hash.
pub fn rebuild(layout: &Layout, pieces: &[(u16, &[u8])]) -> Result<Rebuilt> {
    layout.check()?;
    let (k, n) = (layout.code.k as usize, layout.code.n as usize);
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; n];
    let (mut used, mut rejected) = (Vec::new(), Vec::new());
    for &(i, bytes) in pieces {
        let ok = (i as usize) < n && slots[i as usize].is_none() && layout.check_piece(i, bytes);
        if !ok {
            rejected.push(i);
            continue;
        }
        if used.len() < k {
            slots[i as usize] = Some(bytes.to_vec());
            used.push(i);
        }
    }
    if used.len() < k {
        return Err(Error::NotEnoughPieces {
            have: used.len(),
            need: k,
        });
    }
    layout
        .code
        .rs()?
        .reconstruct_data(&mut slots)
        .map_err(|_| Error::Invalid("could not rebuild segment".into()))?;
    let mut segment: Vec<u8> = Vec::with_capacity(k * layout.piece_size as usize);
    for s in slots.into_iter().take(k) {
        segment.extend_from_slice(&s.expect("data pieces are filled by reconstruct"));
    }
    segment.truncate(layout.size as usize);
    if sha256(&segment) != layout.segment_hash {
        return Err(Error::Check(
            "rebuilt segment does not match its signed hash",
        ));
    }
    used.sort_unstable();
    Ok(Rebuilt {
        segment,
        used,
        rejected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_round_trips() {
        let data: Vec<u8> = (0..50_001u32).map(|i| (i * 7) as u8).collect();
        let a = cut(&data, Code::DEFAULT).unwrap();
        let b = cut(&data, Code::DEFAULT).unwrap();
        assert_eq!(a.pieces, b.pieces);
        assert_eq!(a.layout, b.layout);
        let some: Vec<(u16, &[u8])> = (20..30u16)
            .map(|i| (i, a.pieces[i as usize].as_slice()))
            .collect();
        assert_eq!(rebuild(&a.layout, &some).unwrap().segment, data);
    }

    #[test]
    fn small_segments_have_distinct_nonzero_pieces() {
        let c = cut(b"tiny", Code::DEFAULT).unwrap();
        let mut roots = c.layout.roots.clone();
        roots.sort();
        roots.dedup();
        assert_eq!(roots.len(), 30, "every index is a different piece");
        assert!(c.pieces.iter().all(|p| p.iter().any(|&b| b != 0)));
    }

    #[test]
    fn bad_codes_are_refused() {
        assert!(Code::new(0, 5).is_err());
        assert!(Code::new(5, 5).is_err());
        assert!(Code::new(10, 257).is_err());
        assert!(Code::new(16, 48).is_ok());
    }
}
