//! Storage audits (design 01 §7.1, §9.2).
//!
//! Each epoch, the beacon picks about 4 pieces per node and 8 blocks in each. The node returns
//! those 4 KB blocks with Merkle paths to the piece root, in an answer it signs. Any verifier
//! holding the root (from the manifest) checks it.
//!
//! Anti-cheat points from the design, and how this module meets them:
//! - The challenge is derived from `beacon_E`, published after the epoch opens, together with
//!   the node id, the blind id and the index. A node cannot know which blocks will be asked
//!   before the beacon, so it must keep all of them.
//! - The answer names the challenge by its id (which covers the beacon and the epoch). An
//!   answer from an earlier epoch, or another node's answer, is not an answer to this challenge.
//! - Every index is a different coded piece, so a node cannot fetch "its" piece from another
//!   holder; it would have to rebuild from `k` pieces, which costs `k`× the piece in traffic
//!   per audit (economic, not cryptographic). Anchors must also answer within 30 seconds.
//! - A wrong answer is signed by the node, so it is provable evidence. Silence is not provable:
//!   a "no answer" report is only the checker's signed word, counted toward "lost".
//! - The challenge names the piece root and size it is about, and its id covers them. A node
//!   answers only a challenge whose root and size are the ones it was ordered to store
//!   ([`Challenge::is_for`]). So a node-signed answer is evidence only against the root the node
//!   itself agreed to hold: a coordinator that once stored other bytes under a blind id cannot
//!   later turn the node's honest answer into a "wrong answer" against the manifest's root.

use crate::error::{Error, Result};
use crate::hash::{dhash, Bytes, H32};
use crate::manifest::PieceDescriptor;
use crate::merkle;
use crate::registry::NodeKind;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_AUDIT_ANSWER: &str = "audit-answer";
pub const KIND_AUDIT_FAULT: &str = "audit-fault";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct AuditParams {
    /// Blocks asked per challenged piece.
    pub blocks_per_challenge: u16,
    /// Pieces challenged per node per epoch.
    pub pieces_per_node: u16,
    /// How long an anchor has to answer.
    pub anchor_deadline_ms: u64,
}

impl Default for AuditParams {
    fn default() -> Self {
        AuditParams {
            blocks_per_challenge: 8,
            pieces_per_node: 4,
            anchor_deadline_ms: 30_000,
        }
    }
}

/// One challenge to one node about one piece.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Challenge {
    pub epoch: u64,
    pub beacon: H32,
    pub node: String,
    pub blind_id: H32,
    pub index: u16,
    /// The piece root the challenge is about (from the verifier's manifest or recut).
    pub root: H32,
    pub piece_size: u64,
    /// Block indices asked, distinct, in the order derived.
    pub blocks: Vec<u32>,
}

impl Challenge {
    /// Node side: whether this challenge is about the piece the node was ordered to hold. A
    /// node answers only such challenges; any other is refused (not evidence).
    pub fn is_for(&self, held: &PieceDescriptor) -> bool {
        self.blind_id == held.blind_id
            && self.index == held.index
            && self.root == held.root
            && self.piece_size == held.piece_size
    }

    /// Derive the challenge from the epoch beacon, the piece and the node.
    pub fn derive(
        beacon: &H32,
        epoch: u64,
        node: &str,
        piece: &PieceDescriptor,
        samples: u16,
    ) -> Challenge {
        let count = merkle::block_count(piece.piece_size as usize) as u64;
        let want = (samples as u64).min(count) as usize;
        let mut blocks: Vec<u32> = Vec::with_capacity(want);
        let mut ctr: u64 = 0;
        while blocks.len() < want {
            let h = dhash(
                "haystash-audit-block:v1",
                &[
                    &beacon.0,
                    &epoch.to_be_bytes(),
                    node.as_bytes(),
                    &piece.blind_id.0,
                    &piece.index.to_be_bytes(),
                    &ctr.to_be_bytes(),
                ],
            );
            ctr += 1;
            let b = (u64::from_be_bytes(h.0[..8].try_into().unwrap()) % count) as u32;
            if !blocks.contains(&b) {
                blocks.push(b);
            }
        }
        Challenge {
            epoch,
            beacon: *beacon,
            node: node.into(),
            blind_id: piece.blind_id,
            index: piece.index,
            root: piece.root,
            piece_size: piece.piece_size,
            blocks,
        }
    }

    /// The id an answer must name.
    pub fn id(&self) -> H32 {
        let blocks: Vec<u8> = self.blocks.iter().flat_map(|b| b.to_be_bytes()).collect();
        dhash(
            "haystash-audit-challenge:v2",
            &[
                &self.epoch.to_be_bytes(),
                &self.beacon.0,
                self.node.as_bytes(),
                &self.blind_id.0,
                &self.index.to_be_bytes(),
                &self.root.0,
                &self.piece_size.to_be_bytes(),
                &blocks,
            ],
        )
    }
}

/// Which of a node's pieces the beacon picks for audit this epoch.
pub fn pick_audits(
    beacon: &H32,
    epoch: u64,
    node: &str,
    held: &[PieceDescriptor],
    count: u16,
) -> Vec<PieceDescriptor> {
    let mut v: Vec<(H32, PieceDescriptor)> = held
        .iter()
        .map(|p| {
            (
                dhash(
                    "haystash-audit-pick:v1",
                    &[
                        &beacon.0,
                        &epoch.to_be_bytes(),
                        node.as_bytes(),
                        &p.blind_id.0,
                        &p.index.to_be_bytes(),
                    ],
                ),
                *p,
            )
        })
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.0));
    v.into_iter().take(count as usize).map(|x| x.1).collect()
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct BlockProof {
    pub block: u32,
    pub bytes: Bytes,
    pub path: Vec<H32>,
}

/// The node's signed answer.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    /// `Challenge::id()` of the challenge answered.
    pub challenge: H32,
    pub node: String,
    pub blind_id: H32,
    pub index: u16,
    pub blocks: Vec<BlockProof>,
}

/// Node side: answer a challenge from the piece bytes it holds, and sign it.
pub fn answer(node: &SigningKey, ch: &Challenge, piece: &[u8]) -> Claim {
    let leaves = merkle::block_leaves(piece);
    let blocks = ch
        .blocks
        .iter()
        .map(|&b| BlockProof {
            block: b,
            bytes: Bytes(merkle::block(piece, b as usize).to_vec()),
            path: if (b as usize) < leaves.len() {
                merkle::inclusion_proof(b as usize, &leaves)
            } else {
                vec![]
            },
        })
        .collect();
    Claim::sign(
        node,
        KIND_AUDIT_ANSWER,
        &Answer {
            challenge: ch.id(),
            node: ch.node.clone(),
            blind_id: ch.blind_id,
            index: ch.index,
            blocks,
        },
    )
}

/// The outcome of checking a node-signed answer to the right challenge.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Pass,
    /// The node signed a wrong answer: provable evidence.
    Fail(&'static str),
}

/// Check an answer. `Err` means it is not a node-signed answer to this challenge (bad
/// signature, another node, a replay of another challenge): treat it as no answer, it is not
/// evidence. `Ok(Fail)` means the node signed an answer to this challenge that is wrong.
pub fn verify_answer(
    answer: &Claim,
    node: &VerifyKey,
    ch: &Challenge,
    piece: &PieceDescriptor,
) -> Result<Verdict> {
    let a: Answer = answer.open(KIND_AUDIT_ANSWER, node)?;
    if a.challenge != ch.id() || a.node != ch.node || ch.node != node.id() {
        return Err(Error::Check("not an answer to this challenge"));
    }
    if ch.root != piece.root || ch.piece_size != piece.piece_size {
        // The node answered about another root than the verifier's: it never claimed to hold
        // this one, so its answer proves nothing against it.
        return Err(Error::Check("challenge is about another piece root"));
    }
    if a.blind_id != piece.blind_id || a.index != piece.index || ch.blind_id != piece.blind_id {
        return Ok(Verdict::Fail("answer names another piece"));
    }
    if a.blocks.len() != ch.blocks.len() {
        return Ok(Verdict::Fail("wrong number of blocks"));
    }
    let ps = piece.piece_size as usize;
    let count = merkle::block_count(ps);
    for (bp, &want) in a.blocks.iter().zip(&ch.blocks) {
        if bp.block != want {
            return Ok(Verdict::Fail("blocks out of order"));
        }
        let expected_len = ps
            .saturating_sub(want as usize * merkle::BLOCK_SIZE)
            .min(merkle::BLOCK_SIZE);
        if bp.bytes.0.len() != expected_len {
            return Ok(Verdict::Fail("block has the wrong length"));
        }
        if !merkle::verify_inclusion(
            &merkle::leaf_hash(&bp.bytes.0),
            want as u64,
            count as u64,
            &bp.path,
            &piece.root,
        ) {
            return Ok(Verdict::Fail("block does not match the piece root"));
        }
    }
    Ok(Verdict::Pass)
}

/// Whether an answer arrived in time: anchors within the deadline; light nodes any time within
/// the epoch (the caller checks the epoch).
pub fn answered_in_time(kind: NodeKind, issued_ms: u64, received_ms: u64, p: &AuditParams) -> bool {
    match kind {
        NodeKind::Light => true,
        _ => received_ms.saturating_sub(issued_ms) <= p.anchor_deadline_ms,
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum FaultKind {
    /// The node's signed, wrong answer.
    WrongAnswer { answer: Claim },
    /// No valid answer in time. Only the checker's word.
    NoAnswer,
}

/// Fault evidence, signed by the checker (coordinator or peer).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct FaultReport {
    pub challenge: Challenge,
    pub piece: PieceDescriptor,
    pub fault: FaultKind,
    pub at_ms: u64,
}

impl FaultReport {
    pub fn sign(&self, checker: &SigningKey) -> Claim {
        Claim::sign(checker, KIND_AUDIT_FAULT, self)
    }
}

/// A checked fault.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fault {
    pub node: String,
    pub checker: String,
    pub piece: PieceDescriptor,
    pub epoch: u64,
    /// True for a node-signed wrong answer (slashable); false for a "no answer" report.
    pub provable: bool,
}

/// Check fault evidence. `piece` and `beacon` come from the verifier's own trusted sources (the
/// manifest and the epoch beacon), so a checker cannot invent a piece or a challenge.
pub fn check_fault(
    evidence: &Claim,
    checker: &VerifyKey,
    node: &VerifyKey,
    piece: &PieceDescriptor,
    beacon: &H32,
    params: &AuditParams,
) -> Result<Fault> {
    let r: FaultReport = evidence.open(KIND_AUDIT_FAULT, checker)?;
    if r.piece != *piece {
        return Err(Error::Check("evidence is about another piece"));
    }
    let expected = Challenge::derive(
        beacon,
        r.challenge.epoch,
        &node.id(),
        piece,
        params.blocks_per_challenge,
    );
    if r.challenge != expected {
        return Err(Error::Check("challenge was not derived from the beacon"));
    }
    let provable = match &r.fault {
        FaultKind::NoAnswer => false,
        FaultKind::WrongAnswer { answer } => match verify_answer(answer, node, &expected, piece)? {
            Verdict::Fail(_) => true,
            Verdict::Pass => return Err(Error::Check("the answer in the evidence is correct")),
        },
    };
    Ok(Fault {
        node: node.id(),
        checker: checker.id(),
        piece: *piece,
        epoch: r.challenge.epoch,
        provable,
    })
}
