//! Rendezvous (highest-random-weight) placement: which nodes store a stream.
//!
//! Anyone can recompute it from the stream id and the node registry, so operators can't
//! pick which data they hold. Placement is mixed with a registry `epoch_seed`; in Phase 3
//! that seed comes from an on-chain randomness beacon fixed *after* nodes register, which
//! stops operators from grinding node keys to land on a chosen stream.

use crate::crypto::sha256;

pub fn place(stream: &str, node_ids: &[String], replicas: usize, epoch_seed: &str) -> Vec<usize> {
    let mut scored: Vec<(usize, [u8; 32])> = node_ids
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let mut t = crate::encoding::Transcript::new("haystash-placement:v2");
            t.str(epoch_seed).str(stream).str(n);
            (i, sha256(&t.into_bytes()))
        })
        .collect();
    scored.sort_by_key(|s| std::cmp::Reverse(s.1));
    scored
        .into_iter()
        .take(replicas.min(node_ids.len()))
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_balanced_and_stable() {
        let nodes: Vec<String> = (0..5).map(|i| format!("node{i}")).collect();
        let mut load = [0usize; 5];
        for s in 0..5000 {
            let p = place(&format!("s{s}"), &nodes, 3, "epoch-1");
            assert_eq!(p.len(), 3);
            assert_eq!(p, place(&format!("s{s}"), &nodes, 3, "epoch-1"));
            for i in p {
                load[i] += 1;
            }
        }
        for l in load {
            assert!((2700..3300).contains(&l), "unbalanced: {load:?}");
        }
        // Removing one node only moves the streams that were on it.
        let fewer: Vec<String> = nodes[..4].to_vec();
        let mut moved = 0;
        for s in 0..2000 {
            let a: Vec<&String> = place(&format!("s{s}"), &nodes, 3, "e")
                .into_iter()
                .map(|i| &nodes[i])
                .collect();
            let b: Vec<&String> = place(&format!("s{s}"), &fewer, 3, "e")
                .into_iter()
                .map(|i| &fewer[i])
                .collect();
            if !a.contains(&&nodes[4]) {
                assert_eq!(a, b);
            } else {
                moved += 1;
            }
        }
        assert!(moved > 0);
    }
}
