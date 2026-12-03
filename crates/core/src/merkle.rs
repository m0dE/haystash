//! Merkle trees (RFC 6962/9162 hashing and proofs). Used by the key-transparency log and by
//! batched node receipts.

use crate::crypto::sha256;

pub type Hash = [u8; 32];

pub fn leaf_hash(data: &[u8]) -> Hash {
    let mut v = Vec::with_capacity(data.len() + 1);
    v.push(0);
    v.extend_from_slice(data);
    sha256(&v)
}

fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut v = [0u8; 65];
    v[0] = 1;
    v[1..33].copy_from_slice(l);
    v[33..].copy_from_slice(r);
    sha256(&v)
}

fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

/// Merkle tree hash over leaf hashes.
pub fn root(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => sha256(&[]),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&root(&leaves[..k]), &root(&leaves[k..]))
        }
    }
}

/// Audit path for leaf `m` in a tree of `leaves`.
pub fn inclusion_proof(m: usize, leaves: &[Hash]) -> Vec<Hash> {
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

pub fn verify_inclusion(
    leaf: &Hash,
    index: u64,
    size: u64,
    proof: &[Hash],
    expected_root: &Hash,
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

/// Proof that the first `m` leaves form a prefix of `leaves` (RFC 6962 §2.1.2).
pub fn consistency_proof(m: usize, leaves: &[Hash]) -> Vec<Hash> {
    fn sub(m: usize, d: &[Hash], b: bool) -> Vec<Hash> {
        let n = d.len();
        if m == n {
            return if b { vec![] } else { vec![root(d)] };
        }
        let k = split(n);
        if m <= k {
            let mut p = sub(m, &d[..k], b);
            p.push(root(&d[k..]));
            p
        } else {
            let mut p = sub(m - k, &d[k..], false);
            p.push(root(&d[..k]));
            p
        }
    }
    if m == 0 || m > leaves.len() {
        return vec![];
    }
    sub(m, leaves, true)
}

pub fn verify_consistency(m: u64, n: u64, root1: &Hash, root2: &Hash, proof: &[Hash]) -> bool {
    if m > n {
        return false;
    }
    if m == n {
        return proof.is_empty() && root1 == root2;
    }
    if m == 0 {
        return proof.is_empty();
    }
    let mut proof: Vec<Hash> = proof.to_vec();
    if m.is_power_of_two() {
        proof.insert(0, *root1);
    }
    if proof.is_empty() {
        return false;
    }
    let (mut fn_, mut sn) = (m - 1, n - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    let (mut fr, mut sr) = (proof[0], proof[0]);
    for c in &proof[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fn_ & 1 == 0 {
                while fn_ & 1 == 0 && fn_ != 0 {
                    fn_ >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    sn == 0 && &fr == root1 && &sr == root2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n)
            .map(|i| leaf_hash(format!("entry {i}").as_bytes()))
            .collect()
    }

    #[test]
    fn inclusion_proofs_verify_for_every_leaf_and_size() {
        for n in 1..40 {
            let l = leaves(n);
            let r = root(&l);
            for m in 0..n {
                let p = inclusion_proof(m, &l);
                assert!(
                    verify_inclusion(&l[m], m as u64, n as u64, &p, &r),
                    "n={n} m={m}"
                );
                assert!(!verify_inclusion(
                    &leaf_hash(b"evil"),
                    m as u64,
                    n as u64,
                    &p,
                    &r
                ));
                if n > 1 {
                    assert!(
                        !verify_inclusion(&l[m], ((m + 1) % n) as u64, n as u64, &p, &r)
                            || l[m] == l[(m + 1) % n]
                    );
                }
            }
        }
    }

    #[test]
    fn consistency_proofs_verify_and_detect_rewrites() {
        for n in 1..34 {
            let l = leaves(n);
            for m in 1..=n {
                let p = consistency_proof(m, &l);
                assert!(
                    verify_consistency(m as u64, n as u64, &root(&l[..m]), &root(&l), &p),
                    "m={m} n={n}"
                );
                // A log that rewrote history (changed an old entry) can't prove consistency.
                if m < n {
                    let mut forked = l.clone();
                    forked[0] = leaf_hash(b"swapped key");
                    let fp = consistency_proof(m, &forked);
                    assert!(
                        !verify_consistency(
                            m as u64,
                            n as u64,
                            &root(&l[..m]),
                            &root(&forked),
                            &fp
                        ),
                        "fork m={m} n={n}"
                    );
                }
            }
        }
    }
}
