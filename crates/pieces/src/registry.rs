//! Node records, vouches, cells and the per-epoch node list (design 01 §5.4, §5.6, §5.7).
//!
//! A node signs its own record with its node key. A platform (for a light node) or an operator
//! (for an anchor or relay) vouches for it with a separate claim. Which voucher keys speak for
//! which group is the caller's knowledge (the platform and operator registry); this module
//! checks that the record and vouch agree and are signed by the keys given.
//!
//! The node list of a cell for an epoch is a sorted list of compact entries with a Merkle root.
//! The coordinator signs only the head `{cell, region, epoch, count, root}`, so anyone holding
//! the entries can check them, and one entry can be proven with an inclusion proof.

use crate::error::{invalid, Error, Result};
use crate::hash::{dhash, Bytes, H32};
use crate::merkle;
use haystash_core::crypto::{key_id, SigningKey, VerifyKey};
use haystash_core::encoding::Transcript;
use haystash_core::Claim;
use serde::{Deserialize, Serialize};

pub const KIND_NODE_RECORD: &str = "node-record";
pub const KIND_NODE_VOUCH: &str = "node-vouch";
pub const KIND_NODE_LIST: &str = "node-list";

/// Software releases go out in 15 equal slots (D3).
pub const DEFAULT_RELEASE_SLOTS: u16 = 15;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum NodeKind {
    Light,
    Anchor,
    Relay,
}

impl NodeKind {
    fn label(self) -> &'static str {
        match self {
            NodeKind::Light => "light",
            NodeKind::Anchor => "anchor",
            NodeKind::Relay => "relay",
        }
    }
}

/// Status of a node in one epoch's list. Only `Active` nodes take new pieces. `Full` is how a
/// node out of room is published, so that placement stays a function of the list.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum NodeStatus {
    Active,
    Full,
    Draining,
    Lost,
}

impl NodeStatus {
    fn label(self) -> &'static str {
        match self {
            NodeStatus::Active => "active",
            NodeStatus::Full => "full",
            NodeStatus::Draining => "draining",
            NodeStatus::Lost => "lost",
        }
    }
}

/// The release slot of a node: `hash(node id) mod slots`. Computed, not chosen.
pub fn release_slot(node: &str, slots: u16) -> u16 {
    let h = dhash("haystash-release-slot:v1", &[node.as_bytes()]);
    (u64::from_be_bytes(h.0[..8].try_into().unwrap()) % slots.max(1) as u64) as u16
}

/// What a node signs about itself.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct NodeRecord {
    /// `key_id` of `sign_key`.
    pub node: String,
    /// The node's full hybrid signing public key.
    pub sign_key: Bytes,
    pub kind: NodeKind,
    /// Operator group (required for anchors and relays).
    pub operator: Option<String>,
    /// Vouching platform group (required for light nodes).
    pub platform: Option<String>,
    /// Internet provider group (ASN).
    pub isp: String,
    /// Customer site (hash of the customer's id); light nodes only.
    pub site: Option<String>,
    pub region: String,
    pub release_slot: u16,
    /// Bytes offered.
    pub capacity: u64,
    pub version: String,
}

impl NodeRecord {
    /// A record for `key`, with the release slot computed.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key: &SigningKey,
        kind: NodeKind,
        operator: Option<String>,
        platform: Option<String>,
        isp: impl Into<String>,
        site: Option<String>,
        region: impl Into<String>,
        capacity: u64,
        version: impl Into<String>,
        slots: u16,
    ) -> NodeRecord {
        let node = key_id(key.public());
        NodeRecord {
            release_slot: release_slot(&node, slots),
            node,
            sign_key: Bytes(key.public().to_vec()),
            kind,
            operator,
            platform,
            isp: isp.into(),
            site,
            region: region.into(),
            capacity,
            version: version.into(),
        }
    }

    /// The "who vouches" group of the spread rule: the platform for a light node, the operator
    /// otherwise. Platform and operator ids share one namespace, so a platform that also runs
    /// anchors under the same id is one group.
    pub fn group(&self) -> Option<&str> {
        match self.kind {
            NodeKind::Light => self.platform.as_deref(),
            _ => self.operator.as_deref(),
        }
    }

    pub fn sign(&self, key: &SigningKey) -> Claim {
        Claim::sign(key, KIND_NODE_RECORD, self)
    }
}

/// What a platform or operator signs for a node.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Vouch {
    pub node: String,
    pub kind: NodeKind,
    /// The platform or operator group vouching.
    pub group: String,
    pub site: Option<String>,
    pub region: String,
}

impl Vouch {
    pub fn for_record(r: &NodeRecord) -> Result<Vouch> {
        let Some(group) = r.group() else {
            return invalid("record has no vouching group");
        };
        Ok(Vouch {
            node: r.node.clone(),
            kind: r.kind,
            group: group.into(),
            site: r.site.clone(),
            region: r.region.clone(),
        })
    }
    pub fn sign(&self, voucher: &SigningKey) -> Claim {
        Claim::sign(voucher, KIND_NODE_VOUCH, self)
    }
}

/// Verify a node's own record and its vouch, and that they agree. `voucher` must be a key the
/// caller already trusts for the record's group.
pub fn verify_node(
    record: &Claim,
    vouch: &Claim,
    voucher: &VerifyKey,
    slots: u16,
) -> Result<NodeRecord> {
    if record.body.len() > 64 * 1024 {
        return invalid("node record too large");
    }
    // The record carries its own key: parse it unverified only to get the key, then verify.
    let unverified: NodeRecord =
        serde_json::from_slice(&haystash_core::encoding::unb64(&record.body).map_err(Error::from)?)
            .map_err(|_| Error::Invalid("bad node record".into()))?;
    let key = VerifyKey::from_bytes(&unverified.sign_key.0)?;
    let r: NodeRecord = record.open(KIND_NODE_RECORD, &key)?;
    if r.node != key.id() {
        return Err(Error::Check("node id is not the id of its key"));
    }
    if r.release_slot != release_slot(&r.node, slots) {
        return Err(Error::Check("release slot is not the computed one"));
    }
    match r.kind {
        NodeKind::Light if r.platform.is_none() => return invalid("light node needs a platform"),
        NodeKind::Anchor | NodeKind::Relay if r.operator.is_none() || r.site.is_some() => {
            return invalid("anchors and relays need an operator and have no site")
        }
        _ => {}
    }
    let v: Vouch = vouch.open(KIND_NODE_VOUCH, voucher)?;
    if v != Vouch::for_record(&r)? {
        return Err(Error::Check("vouch does not match the node record"));
    }
    Ok(r)
}

/// One entry of a cell's node list (about 150 bytes; full keys are fetched on demand).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Hash)]
pub struct ListEntry {
    pub node: String,
    pub kind: NodeKind,
    /// "Who vouches" group: platform or operator.
    pub group: String,
    pub isp: String,
    pub site: Option<String>,
    pub region: String,
    pub release_slot: u16,
    pub capacity: u64,
    pub version: String,
    pub status: NodeStatus,
    pub since_epoch: u64,
}

impl ListEntry {
    pub fn from_record(r: &NodeRecord, status: NodeStatus, since_epoch: u64) -> Result<ListEntry> {
        let Some(group) = r.group() else {
            return invalid("record has no vouching group");
        };
        Ok(ListEntry {
            node: r.node.clone(),
            kind: r.kind,
            group: group.into(),
            isp: r.isp.clone(),
            site: r.site.clone(),
            region: r.region.clone(),
            release_slot: r.release_slot,
            capacity: r.capacity,
            version: r.version.clone(),
            status,
            since_epoch,
        })
    }

    /// The leaf hash in the list's Merkle tree, over an explicit field encoding.
    pub fn leaf(&self) -> H32 {
        let mut t = Transcript::new("haystash-node-entry:v1");
        t.str(&self.node)
            .str(self.kind.label())
            .str(&self.group)
            .str(&self.isp);
        match &self.site {
            Some(s) => t.str("site").str(s),
            None => t.str("no-site"),
        };
        t.str(&self.region)
            .field(&self.release_slot.to_be_bytes())
            .field(&self.capacity.to_be_bytes())
            .str(&self.version)
            .str(self.status.label())
            .field(&self.since_epoch.to_be_bytes());
        merkle::leaf_hash(&t.into_bytes())
    }
}

/// A cell's node list for one epoch, sorted by node id, no duplicates.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct NodeList {
    pub cell: String,
    pub region: String,
    pub epoch: u64,
    pub entries: Vec<ListEntry>,
}

/// The signed head of a node list.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct NodeListHead {
    pub cell: String,
    pub region: String,
    pub epoch: u64,
    pub count: u64,
    pub root: H32,
}

/// Inclusion proof of one entry in a node list.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct EntryProof {
    pub index: u64,
    pub path: Vec<H32>,
}

impl NodeList {
    /// Sorts entries by node id; refuses duplicates.
    pub fn new(
        cell: impl Into<String>,
        region: impl Into<String>,
        epoch: u64,
        mut entries: Vec<ListEntry>,
    ) -> Result<NodeList> {
        entries.sort_by(|a, b| a.node.cmp(&b.node));
        let l = NodeList {
            cell: cell.into(),
            region: region.into(),
            epoch,
            entries,
        };
        l.check()?;
        Ok(l)
    }

    /// Sorted, unique node ids.
    pub fn check(&self) -> Result<()> {
        if self.entries.windows(2).any(|w| w[0].node >= w[1].node) {
            return invalid("node list must be sorted with unique node ids");
        }
        Ok(())
    }

    pub fn get(&self, node: &str) -> Option<&ListEntry> {
        self.entries
            .binary_search_by(|e| e.node.as_str().cmp(node))
            .ok()
            .map(|i| &self.entries[i])
    }

    fn leaves(&self) -> Vec<H32> {
        self.entries.iter().map(ListEntry::leaf).collect()
    }

    pub fn root(&self) -> H32 {
        merkle::root(&self.leaves())
    }

    pub fn head(&self) -> NodeListHead {
        NodeListHead {
            cell: self.cell.clone(),
            region: self.region.clone(),
            epoch: self.epoch,
            count: self.entries.len() as u64,
            root: self.root(),
        }
    }

    /// The coordinator signs the head.
    pub fn sign_head(&self, coordinator: &SigningKey) -> Claim {
        Claim::sign(coordinator, KIND_NODE_LIST, &self.head())
    }

    /// Check this list against a signed head.
    pub fn verify(&self, head: &Claim, coordinator: &VerifyKey) -> Result<NodeListHead> {
        let h: NodeListHead = head.open(KIND_NODE_LIST, coordinator)?;
        self.check()?;
        if h != self.head() {
            return Err(Error::Check("node list does not match its signed head"));
        }
        Ok(h)
    }

    pub fn proof(&self, node: &str) -> Option<EntryProof> {
        let i = self
            .entries
            .binary_search_by(|e| e.node.as_str().cmp(node))
            .ok()?;
        Some(EntryProof {
            index: i as u64,
            path: merkle::inclusion_proof(i, &self.leaves()),
        })
    }

    /// Entries in `region` only (data residency, §7.5).
    pub fn in_region(&self, region: &str) -> NodeList {
        NodeList {
            cell: self.cell.clone(),
            region: self.region.clone(),
            epoch: self.epoch,
            entries: self
                .entries
                .iter()
                .filter(|e| e.region == region)
                .cloned()
                .collect(),
        }
    }
}

/// Check one entry against a signed head's root without the rest of the list.
pub fn verify_entry(entry: &ListEntry, proof: &EntryProof, head: &NodeListHead) -> bool {
    merkle::verify_inclusion(
        &entry.leaf(),
        proof.index,
        head.count,
        &proof.path,
        &head.root,
    )
}

fn rendezvous<'a>(domain: &str, key: &str, candidates: &'a [String], count: usize) -> Vec<&'a str> {
    let mut scored: Vec<(H32, &str)> = candidates
        .iter()
        .map(|c| (dhash(domain, &[key.as_bytes(), c.as_bytes()]), c.as_str()))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
    scored.dedup_by(|a, b| a.1 == b.1);
    scored.into_iter().take(count).map(|s| s.1).collect()
}

/// The cell a node belongs to: rendezvous of its id over the region's cell list (§5.4).
pub fn cell_of<'a>(node: &str, cells: &'a [String]) -> Option<&'a str> {
    rendezvous("haystash-cell:v1", node, cells, 1)
        .first()
        .copied()
}

/// A space's home cells: the top `count` (2 by design) by rendezvous of `(space, cell)`.
pub fn home_cells<'a>(space: &str, cells: &'a [String], count: usize) -> Vec<&'a str> {
    rendezvous("haystash-home-cell:v1", space, cells, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn light(platform: &str) -> (SigningKey, NodeRecord) {
        let k = SigningKey::generate();
        let r = NodeRecord::new(
            &k,
            NodeKind::Light,
            None,
            Some(platform.into()),
            "AS1",
            Some("hotel-1".into()),
            "eu",
            500 << 20,
            "1.0.0",
            DEFAULT_RELEASE_SLOTS,
        );
        (k, r)
    }

    #[test]
    fn record_and_vouch_verify_and_bind() {
        let platform = SigningKey::generate();
        let pvk = VerifyKey::from_bytes(platform.public()).unwrap();
        let (k, r) = light("pms-a");
        let rc = r.sign(&k);
        let vc = Vouch::for_record(&r).unwrap().sign(&platform);
        assert_eq!(verify_node(&rc, &vc, &pvk, 15).unwrap(), r);

        // A vouch for another site does not cover this record.
        let mut v = Vouch::for_record(&r).unwrap();
        v.site = Some("hotel-2".into());
        assert!(verify_node(&rc, &v.sign(&platform), &pvk, 15).is_err());
        // A chosen release slot is refused.
        let mut bad = r.clone();
        bad.release_slot = (r.release_slot + 1) % 15;
        assert!(verify_node(&bad.sign(&k), &vc, &pvk, 15).is_err());
        // A record signed by another key than the one it names is refused.
        assert!(verify_node(&r.sign(&SigningKey::generate()), &vc, &pvk, 15).is_err());
    }

    #[test]
    fn list_head_and_proofs() {
        let coord = SigningKey::generate();
        let cvk = VerifyKey::from_bytes(coord.public()).unwrap();
        let entries: Vec<ListEntry> = (0..20)
            .map(|i| ListEntry {
                node: format!("n{i:02}"),
                kind: NodeKind::Light,
                group: "p".into(),
                isp: "AS1".into(),
                site: Some(format!("s{i}")),
                region: "eu".into(),
                release_slot: release_slot(&format!("n{i:02}"), 15),
                capacity: 1,
                version: "1".into(),
                status: NodeStatus::Active,
                since_epoch: 1,
            })
            .rev()
            .collect();
        let list = NodeList::new("c1", "eu", 5, entries).unwrap();
        let head_claim = list.sign_head(&coord);
        let head = list.verify(&head_claim, &cvk).unwrap();
        for e in &list.entries {
            let p = list.proof(&e.node).unwrap();
            assert!(verify_entry(e, &p, &head));
            let mut forged = e.clone();
            forged.group = "other".into();
            assert!(!verify_entry(&forged, &p, &head));
        }
        let mut changed = list.clone();
        changed.entries[3].status = NodeStatus::Lost;
        assert!(changed.verify(&head_claim, &cvk).is_err());
        let mut dup = list.entries.clone();
        dup.push(dup[0].clone());
        assert!(NodeList::new("c1", "eu", 5, dup).is_err());
    }

    #[test]
    fn cells_are_rendezvous() {
        let cells: Vec<String> = (0..5).map(|i| format!("cell{i}")).collect();
        let homes = home_cells("space-1", &cells, 2);
        assert_eq!(homes.len(), 2);
        assert_ne!(homes[0], homes[1]);
        assert_eq!(homes, home_cells("space-1", &cells, 2));
        assert!(cell_of("node", &cells).is_some());
    }
}
