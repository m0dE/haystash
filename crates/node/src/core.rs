//! The node's logic, shared by both modes. An anchor calls it from its HTTP handlers; a light
//! node calls [`NodeCore::handle`] with the work its poll returned. Everything the coordinator
//! asks for arrives as a coordinator-signed claim and is checked here.

use crate::clock::SharedClock;
use crate::store::{Caps, PieceStore, StoreError};
use crate::wire::*;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_core::Claim;
use haystash_pieces::audit::{self, Challenge};
use haystash_pieces::deletion;
use haystash_pieces::registry::{NodeKind, NodeRecord, Vouch, DEFAULT_RELEASE_SLOTS};
use haystash_pieces::{Bytes, H32};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The part of a member's `gc` claim a node reads: the segment ids it collects.
#[derive(serde::Deserialize)]
struct GcSegments {
    #[serde(default)]
    segments: Vec<H32>,
}

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error("refused: {0}")]
    Refused(String),
    /// The request is not signed by the coordinator for this node, is stale, or was replayed.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("not held here")]
    NotFound,
    #[error("over the daily traffic cap")]
    OverCap,
    #[error("node is not answering")]
    Dark,
    #[error("no coordinator key yet")]
    NoCoordinator,
    #[error("{0}")]
    Store(#[from] StoreError),
    #[error("{0}")]
    Other(String),
}

/// Who the node is and what it offers.
#[derive(Clone, Debug)]
pub struct NodeSettings {
    pub data_dir: PathBuf,
    pub kind: NodeKind,
    /// Operator (anchor) or vouching platform (light).
    pub group: String,
    /// Internet provider group.
    pub isp: String,
    /// Customer site (light nodes only).
    pub site: Option<String>,
    pub region: String,
    pub version: String,
    pub caps: Caps,
    /// Fixed identity seed (tests). Otherwise `<data>/node.key` is read or created.
    pub key_seed: Option<[u8; 32]>,
}

impl NodeSettings {
    pub fn light(data_dir: &Path, platform: &str, site: &str, region: &str) -> NodeSettings {
        NodeSettings {
            data_dir: data_dir.into(),
            kind: NodeKind::Light,
            group: platform.into(),
            isp: "isp-unknown".into(),
            site: Some(site.into()),
            region: region.into(),
            version: VERSION.into(),
            caps: Caps::LIGHT,
            key_seed: None,
        }
    }
    pub fn anchor(data_dir: &Path, operator: &str, region: &str) -> NodeSettings {
        NodeSettings {
            data_dir: data_dir.into(),
            kind: NodeKind::Anchor,
            group: operator.into(),
            isp: "isp-unknown".into(),
            site: None,
            region: region.into(),
            version: VERSION.into(),
            caps: Caps::ANCHOR,
            key_seed: None,
        }
    }
}

/// Read `<dir>/node.key` (base64url seed) or create it.
pub fn load_or_create_identity(path: &Path) -> std::io::Result<SigningKey> {
    if let Ok(s) = std::fs::read_to_string(path) {
        let seed = unb64_fixed::<32>(s.trim())
            .map_err(|_| std::io::Error::other("identity file is not a base64url seed"))?;
        return Ok(SigningKey::from_seed(&seed));
    }
    let key = SigningKey::generate();
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, b64(&key.seed()))?;
    Ok(key)
}

pub struct NodeCore {
    key: SigningKey,
    id: String,
    record: NodeRecord,
    record_claim: Claim,
    coordinator: RwLock<Option<VerifyKey>>,
    store: PieceStore,
    clock: SharedClock,
    dark: AtomicBool,
    ready_versions: Mutex<Vec<String>>,
    rollout: Mutex<Option<Rollout>>,
    data_dir: PathBuf,
}

impl NodeCore {
    pub fn open(s: &NodeSettings, clock: SharedClock) -> Result<NodeCore, NodeError> {
        std::fs::create_dir_all(&s.data_dir).map_err(StoreError::from)?;
        let id_path = s.data_dir.join("node.key");
        let key = match s.key_seed {
            Some(seed) => {
                std::fs::write(&id_path, b64(&seed)).map_err(StoreError::from)?;
                SigningKey::from_seed(&seed)
            }
            None => load_or_create_identity(&id_path).map_err(StoreError::from)?,
        };
        let (operator, platform) = match s.kind {
            NodeKind::Light => (None, Some(s.group.clone())),
            _ => (Some(s.group.clone()), None),
        };
        let record = NodeRecord::new(
            &key,
            s.kind,
            operator,
            platform,
            s.isp.clone(),
            if s.kind == NodeKind::Light {
                s.site.clone()
            } else {
                None
            },
            s.region.clone(),
            s.caps.disk_bytes,
            s.version.clone(),
            DEFAULT_RELEASE_SLOTS,
        );
        let record_claim = record.sign(&key);
        let store = PieceStore::open(&s.data_dir, s.caps, clock.clone())?;
        Ok(NodeCore {
            id: record.node.clone(),
            key,
            record,
            record_claim,
            coordinator: RwLock::new(None),
            store,
            clock,
            dark: AtomicBool::new(false),
            ready_versions: Mutex::new(vec![s.version.clone()]),
            rollout: Mutex::new(None),
            data_dir: s.data_dir.clone(),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn key(&self) -> &SigningKey {
        &self.key
    }
    pub fn record(&self) -> &NodeRecord {
        &self.record
    }
    /// The node's self-signed record.
    pub fn record_claim(&self) -> &Claim {
        &self.record_claim
    }
    /// The vouch body a platform or operator signs for this node.
    pub fn vouch_body(&self) -> Vouch {
        Vouch::for_record(&self.record).expect("record has a group")
    }
    pub fn store(&self) -> &PieceStore {
        &self.store
    }
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    pub fn set_coordinator_key(&self, key: VerifyKey) {
        *self.coordinator.write().unwrap() = Some(key);
    }
    pub fn coordinator_key(&self) -> Option<VerifyKey> {
        self.coordinator.read().unwrap().clone()
    }

    /// Test hook and operator switch: a dark node answers nothing.
    pub fn set_dark(&self, dark: bool) {
        self.dark.store(dark, Ordering::SeqCst);
    }
    pub fn is_dark(&self) -> bool {
        self.dark.load(Ordering::SeqCst)
    }

    /// Versions this node signals it is ready to run.
    pub fn set_ready_versions(&self, v: Vec<String>) {
        *self.ready_versions.lock().unwrap() = v;
    }
    /// The last rollout the coordinator published.
    pub fn rollout(&self) -> Option<Rollout> {
        self.rollout.lock().unwrap().clone()
    }
    /// Whether this node's release slot may move to the published version now.
    pub fn may_upgrade(&self) -> bool {
        self.rollout()
            .is_some_and(|r| r.version != self.record.version && r.allows(self.record.release_slot))
    }

    pub fn status(&self) -> NodeStatusReport {
        let caps = self.store.caps();
        NodeStatusReport {
            node: self.id.clone(),
            kind: self.record.kind,
            version: self.record.version.clone(),
            ready_versions: self.ready_versions.lock().unwrap().clone(),
            release_slot: self.record.release_slot,
            pieces: self.store.count(),
            used_bytes: self.store.used_bytes(),
            disk_cap: caps.disk_bytes,
            traffic_today: self.store.traffic_today(),
            traffic_cap: caps.daily_traffic_bytes,
            full: self.store.is_full(),
            traffic_exhausted: self.store.traffic_exhausted(),
        }
    }

    fn open_order<T: serde::de::DeserializeOwned>(
        &self,
        claim: &Claim,
        kind: &str,
    ) -> Result<T, NodeError> {
        let vk = self.coordinator_key().ok_or(NodeError::NoCoordinator)?;
        claim
            .open(kind, &vk)
            .map_err(|e| NodeError::Refused(format!("order not signed by the coordinator: {e}")))
    }

    /// Hold a piece if the order is the coordinator's, for this node, and the bytes match the
    /// piece root it names.
    pub fn store_piece(&self, sp: &StorePiece) -> Result<StoreReply, NodeError> {
        if self.is_dark() {
            return Err(NodeError::Dark);
        }
        let order: StoreOrder = self.open_order(&sp.order, KIND_STORE_ORDER)?;
        let outcome = if order.node != self.id {
            StoreOutcome::Refused {
                reason: "order is for another node".into(),
            }
        } else {
            self.store
                .put(&order.piece, &sp.bytes.0, order.placed_epoch)?
        };
        if let StoreOutcome::Refused { reason } = &outcome {
            tracing::warn!(node = %self.id, index = order.piece.index, "refused a piece: {reason}");
        }
        Ok(StoreReply {
            blind_id: order.piece.blind_id,
            index: order.piece.index,
            outcome,
        })
    }

    /// Answer an audit from the bytes on disk. A piece that is indexed but gone or damaged is
    /// answered from what is there (nothing, or the damaged bytes): that signed answer is wrong
    /// and is evidence. A piece never stored here is refused (not evidence).
    pub fn answer_audit(&self, order: &Claim) -> Result<Claim, NodeError> {
        if self.is_dark() {
            return Err(NodeError::Dark);
        }
        let ch: Challenge = self.open_order(order, KIND_AUDIT_ORDER)?;
        if ch.node != self.id {
            return Err(NodeError::Refused("challenge is for another node".into()));
        }
        let Some(held) = self.store.descriptor(&ch.blind_id, ch.index) else {
            return Err(NodeError::NotFound);
        };
        // Answer only about the root this node was ordered to hold: an answer is evidence, and
        // it must never be evidence against a root the node did not agree to.
        if !ch.is_for(&held) {
            return Err(NodeError::Refused(
                "challenge is about another piece root than the one held".into(),
            ));
        }
        let bytes = self.store.read(&ch.blind_id, ch.index)?.unwrap_or_default();
        Ok(audit::answer(&self.key, &ch, &bytes))
    }

    /// Hand out a piece (counts against the traffic cap).
    pub fn serve_piece(&self, blind: &H32, index: u16) -> Result<Vec<u8>, NodeError> {
        if self.is_dark() {
            return Err(NodeError::Dark);
        }
        match self.store.serve(blind, index) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(NodeError::NotFound),
            Err(StoreError::OverTraffic) => Err(NodeError::OverCap),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete on a coordinator order that carries a member-signed request; return a receipt.
    pub fn delete(&self, order: &Claim) -> Result<Claim, NodeError> {
        if self.is_dark() {
            return Err(NodeError::Dark);
        }
        let o: DeleteOrder = self.open_order(order, KIND_DELETE_ORDER)?;
        if o.node != self.id {
            return Err(NodeError::Refused("order is for another node".into()));
        }
        let member = VerifyKey::from_bytes(&o.member_key.0)
            .map_err(|_| NodeError::Refused("bad member key".into()))?;
        // The node cannot know who the space's members are; it checks that the request is a
        // genuine member-shaped delete or gc claim signed by the key the order names.
        let kind = o.request.kind.as_str();
        if kind != "delete" && kind != "gc" {
            return Err(NodeError::Refused("not a delete or gc request".into()));
        }
        let body: GcSegments = o
            .request
            .open(kind, &member)
            .map_err(|_| NodeError::Refused("delete request is not signed by the member".into()))?;
        // A `gc` claim names its segments: delete only pieces of those, so one member's gc
        // cannot be reused to delete other segments. (A whole-space `delete` names only the
        // space, which the node cannot map to blind ids; see SECURITY-REVIEW.md.)
        if kind == "gc" {
            let named: std::collections::BTreeSet<H32> = body
                .segments
                .iter()
                .map(haystash_pieces::blind_id)
                .collect();
            if o.blind_ids.iter().any(|b| !named.contains(b)) {
                return Err(NodeError::Refused(
                    "the gc request does not name these segments".into(),
                ));
            }
        }
        let gone = self.store.remove(&o.blind_ids)?;
        Ok(deletion::sign_receipt(
            &self.key,
            &o.request,
            gone,
            self.clock.now_ms(),
        ))
    }

    /// Light mode: do everything a poll reply asks.
    pub fn handle(&self, work: Work) -> WorkResults {
        let mut r = WorkResults::default();
        if let Some(ro) = work.rollout {
            *self.rollout.lock().unwrap() = Some(ro);
        }
        for sp in &work.stores {
            match self.store_piece(sp) {
                Ok(rep) => r.stored.push(rep),
                Err(e) => {
                    // Report a refusal against the order's piece if it can be read at all.
                    if let Ok(o) = self.open_order::<StoreOrder>(&sp.order, KIND_STORE_ORDER) {
                        r.stored.push(StoreReply {
                            blind_id: o.piece.blind_id,
                            index: o.piece.index,
                            outcome: StoreOutcome::Refused {
                                reason: e.to_string(),
                            },
                        });
                    }
                }
            }
        }
        for a in &work.audits {
            let Ok(ch) = self.open_order::<Challenge>(a, KIND_AUDIT_ORDER) else {
                continue;
            };
            match self.answer_audit(a) {
                Ok(ans) => r.answers.push(AnswerResult {
                    challenge: ch.id(),
                    answer: Some(ans),
                    error: None,
                }),
                Err(e) => r.answers.push(AnswerResult {
                    challenge: ch.id(),
                    answer: None,
                    error: Some(e.to_string()),
                }),
            }
        }
        for f in &work.fetches {
            let bytes = self.serve_piece(&f.blind_id, f.index).ok().map(Bytes);
            r.pieces.push(FetchResult {
                blind_id: f.blind_id,
                index: f.index,
                bytes,
            });
        }
        for d in &work.deletes {
            match self.delete(d) {
                Ok(rec) => r.receipts.push(rec),
                Err(e) => tracing::warn!(node = %self.id, "delete refused: {e}"),
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use haystash_pieces::audit::{verify_answer, Verdict};
    use haystash_pieces::coding::{cut, Code};
    use haystash_pieces::manifest::blind_id;
    use haystash_pieces::PieceDescriptor;

    fn setup(caps: Caps) -> (tempfile::TempDir, NodeCore, SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = NodeSettings::light(dir.path(), "plat", "site-1", "eu");
        s.caps = caps;
        let n = NodeCore::open(&s, ManualClock::new(0)).unwrap();
        let coord = SigningKey::generate();
        n.set_coordinator_key(VerifyKey::from_bytes(coord.public()).unwrap());
        (dir, n, coord)
    }

    fn order(coord: &SigningKey, node: &str, d: PieceDescriptor, bytes: Vec<u8>) -> StorePiece {
        StorePiece {
            order: Claim::sign(
                coord,
                KIND_STORE_ORDER,
                &StoreOrder {
                    node: node.into(),
                    piece: d,
                    placed_epoch: 1,
                    recut: None,
                },
            ),
            bytes: Bytes(bytes),
        }
    }

    fn segment_data() -> Vec<u8> {
        (0..30_000u32).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn segment_id() -> H32 {
        haystash_pieces::hash::sha256(&segment_data())
    }

    fn segment() -> (Vec<PieceDescriptor>, Vec<Vec<u8>>) {
        let data = segment_data();
        let c = cut(&data, Code::DEFAULT).unwrap();
        let b = blind_id(&c.layout.segment_hash);
        let d = (0..30u16)
            .map(|i| PieceDescriptor {
                blind_id: b,
                index: i,
                root: c.layout.roots[i as usize],
                piece_size: c.layout.piece_size,
            })
            .collect();
        (d, c.pieces)
    }

    #[test]
    fn checks_orders_roots_and_answers_audits() {
        let (_d, n, coord) = setup(Caps::LIGHT);
        let (descs, pieces) = segment();
        // Wrong bytes for the root: refused.
        let bad = order(&coord, n.id(), descs[0], pieces[1].clone());
        assert!(matches!(
            n.store_piece(&bad).unwrap().outcome,
            StoreOutcome::Refused { .. }
        ));
        // Not signed by the coordinator: refused.
        let forged = order(&SigningKey::generate(), n.id(), descs[0], pieces[0].clone());
        assert!(n.store_piece(&forged).is_err());
        // Another node's order: refused.
        let other = order(&coord, "someone", descs[0], pieces[0].clone());
        assert!(matches!(
            n.store_piece(&other).unwrap().outcome,
            StoreOutcome::Refused { .. }
        ));
        let good = order(&coord, n.id(), descs[0], pieces[0].clone());
        assert_eq!(n.store_piece(&good).unwrap().outcome, StoreOutcome::Stored);

        let ch = Challenge::derive(&H32([3; 32]), 1, n.id(), &descs[0], 8);
        let ao = Claim::sign(&coord, KIND_AUDIT_ORDER, &ch);
        let nk = VerifyKey::from_bytes(n.key().public()).unwrap();
        // Attack: a challenge about another root than the one the node was ordered to hold
        // (the coordinator's word against the node's) is refused, so no evidence exists.
        let other_root = PieceDescriptor {
            root: descs[1].root,
            ..descs[0]
        };
        let wrong = Challenge::derive(&H32([3; 32]), 1, n.id(), &other_root, 8);
        assert!(matches!(
            n.answer_audit(&Claim::sign(&coord, KIND_AUDIT_ORDER, &wrong)),
            Err(NodeError::Refused(_))
        ));
        let ans = n.answer_audit(&ao).unwrap();
        assert_eq!(
            verify_answer(&ans, &nk, &ch, &descs[0]).unwrap(),
            Verdict::Pass
        );
        // A lost piece is answered from nothing: a provably wrong answer.
        n.store().lose(&descs[0].blind_id, 0);
        let ans = n.answer_audit(&ao).unwrap();
        assert!(matches!(
            verify_answer(&ans, &nk, &ch, &descs[0]).unwrap(),
            Verdict::Fail(_)
        ));
        // Dark: no answer at all.
        n.set_dark(true);
        assert!(matches!(n.answer_audit(&ao), Err(NodeError::Dark)));
    }

    #[test]
    fn deletes_only_with_a_member_signed_request() {
        let (_d, n, coord) = setup(Caps::LIGHT);
        let (descs, pieces) = segment();
        n.store_piece(&order(&coord, n.id(), descs[2], pieces[2].clone()))
            .unwrap();
        let member = SigningKey::generate();
        // Attack: a member's genuine gc for some other segment, reused to delete this one.
        let elsewhere = Claim::sign(
            &member,
            "gc",
            &serde_json::json!({"segments": [H32([9; 32]).to_b64()]}),
        );
        let reuse = Claim::sign(
            &coord,
            KIND_DELETE_ORDER,
            &DeleteOrder {
                node: n.id().into(),
                request: elsewhere,
                member_key: Bytes(member.public().to_vec()),
                blind_ids: vec![descs[2].blind_id],
            },
        );
        assert!(n.delete(&reuse).is_err());
        assert_eq!(n.store().count(), 1);
        let req = Claim::sign(
            &member,
            "gc",
            &serde_json::json!({"segments": [segment_id().to_b64()]}),
        );
        let mk = |request: Claim, key: &SigningKey| {
            Claim::sign(
                &coord,
                KIND_DELETE_ORDER,
                &DeleteOrder {
                    node: n.id().into(),
                    request,
                    member_key: Bytes(key.public().to_vec()),
                    blind_ids: vec![descs[2].blind_id],
                },
            )
        };
        // Request signed by someone other than the named member: refused, piece kept.
        assert!(n.delete(&mk(req.clone(), &SigningKey::generate())).is_err());
        assert_eq!(n.store().count(), 1);
        let receipt = n.delete(&mk(req.clone(), &member)).unwrap();
        let nk = VerifyKey::from_bytes(n.key().public()).unwrap();
        let r = deletion::open_receipt(&receipt, &nk, &req).unwrap();
        assert_eq!(r.blind_ids, vec![descs[2].blind_id]);
        assert_eq!(n.store().count(), 0);
    }
}
