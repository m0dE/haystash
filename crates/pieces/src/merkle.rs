//! Merkle trees with RFC 6962 hashing (leaf prefix 0x00, node prefix 0x01), carried over from
//! fea2412 `merkle.rs`. Used for piece roots over 4 KB blocks and for the per-epoch node list.

use crate::hash::H32;
use haystash_core::crypto::sha256;

/// Size of one block of a piece. Audits ask for blocks; piece roots are over blocks.
pub const BLOCK_SIZE: usize = 4096;

pub fn leaf_hash(data: &[u8]) -> H32 {
    let mut v = Vec::with_capacity(data.len() + 1);
    v.push(0);
    v.extend_from_slice(data);
    H32(sha256(&v))
}

fn node_hash(l: &H32, r: &H32) -> H32 {
    let mut v = [0u8; 65];
    v[0] = 1;
    v[1..33].copy_from_slice(&l.0);
    v[33..].copy_from_slice(&r.0);
    H32(sha256(&v))
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over leaf hashes. The empty tree hashes to `sha256("")`.
pub fn root(leaves: &[H32]) -> H32 {
    match leaves.len() {
        0 => H32(sha256(&[])),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `m` in a tree of `leaves`.
pub fn inclusion_proof(m: usize, leaves: &[H32]) -> Vec<H32> {
    let n = leaves.len();
    if n <= 1 {
        return vec![];
    }
    let k = split(n);
    if m < k {
        let mut p = inclusion_proof(m, &leaves[..k]);
        p.push(root(&leaves[k..]));
        p
    } else {
        let mut p = inclusion_proof(m - k, &leaves[k..]);
        p.push(root(&leaves[..k]));
        p
    }
}

/// Check that `leaf` sits at `index` in a tree of `size` leaves with root `expected_root`.
pub fn verify_inclusion(
    leaf: &H32,
    index: u64,
    size: u64,
    proof: &[H32],
    expected_root: &H32,
) -> bool {
    if index >= size {
        return false;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &r == expected_root
}

/// Number of 4 KB blocks in a piece of `piece_size` bytes (the last block may be short).
pub fn block_count(piece_size: usize) -> usize {
    piece_size.div_ceil(BLOCK_SIZE).max(1)
}

/// The bytes of block `i` of `piece`.
pub fn block(piece: &[u8], i: usize) -> &[u8] {
    let start = (i * BLOCK_SIZE).min(piece.len());
    let end = ((i + 1) * BLOCK_SIZE).min(piece.len());
    &piece[start..end]
}

/// Leaf hashes of every block of a piece.
pub fn block_leaves(piece: &[u8]) -> Vec<H32> {
    (0..block_count(piece.len()))
        .map(|i| leaf_hash(block(piece, i)))
        .collect()
}

/// The Merkle root of a piece over its 4 KB blocks.
pub fn piece_root(piece: &[u8]) -> H32 {
    root(&block_leaves(piece))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusion_proofs_verify_for_every_leaf_and_size() {
        for n in 1..40 {
            let l: Vec<H32> = (0..n)
                .map(|i| leaf_hash(format!("entry {i}").as_bytes()))
                .collect();
            let r = root(&l);
            for m in 0..n {
                let p = inclusion_proof(m, &l);
                assert!(verify_inclusion(&l[m], m as u64, n as u64, &p, &r));
                assert!(!verify_inclusion(
                    &leaf_hash(b"evil"),
                    m as u64,
                    n as u64,
                    &p,
                    &r
                ));
                if n > 1 {
                    assert!(!verify_inclusion(
                        &l[m],
                        ((m + 1) % n) as u64,
                        n as u64,
                        &p,
                        &r
                    ));
                }
            }
        }
    }

    #[test]
    fn blocks_cover_the_piece() {
        let piece: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        assert_eq!(block_count(piece.len()), 3);
        let joined: Vec<u8> = (0..3).flat_map(|i| block(&piece, i).to_vec()).collect();
        assert_eq!(joined, piece);
        assert_ne!(piece_root(&piece), piece_root(&piece[..9_999]));
    }
}
