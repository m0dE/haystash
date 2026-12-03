//! Talking to the node registry: quorum writes with receipts verified against pinned node
//! keys (M6), reads from every node in the stream's placement set, erasure-coded archives,
//! and storage audits that yield verifiable evidence (M8).

use crate::transport::{Http, Response};
use crate::Error;
use futures::future::join_all;
use futures::stream::{FuturesUnordered, StreamExt};
use haystash_core::audit::{check_evidence, Fault, ReceiptProof};
use haystash_core::crypto::VerifyKey;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{Claim, HybridClock, Replica, StreamKeys};
use serde::Deserialize;
use serde_json::{json, Value};

/// One registry entry: where a node is and the key it must sign with.
#[derive(Clone)]
pub struct Node {
    pub url: String,
    pub key: VerifyKey,
}

#[derive(Clone)]
pub struct Network {
    pub nodes: Vec<Node>,
    pub replicas: usize,
    pub epoch_seed: String,
    http: Http,
}

#[derive(Debug, Default, Clone)]
pub struct PushOutcome {
    pub sent: usize,
    pub durable: usize,
    pub still_pending: usize,
    pub nodes_ok: usize,
    /// Every verified receipt this push collected, with the index of the node that signed it.
    /// Keep some to audit the node later (M8).
    pub receipts: Vec<(usize, ReceiptProof)>,
}

#[derive(Debug, Default, Clone)]
pub struct PullOutcome {
    pub applied: usize,
    pub nodes_ok: usize,
    pub rejected: u64,
    pub archives_rebuilt: usize,
}

/// Built once per audit; boxing the evidence variant would only add noise.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum Audit {
    Held,
    Fault {
        fault: Fault,
        receipt: ReceiptProof,
        statement: Claim,
    },
    Unreachable,
}

#[derive(Deserialize)]
struct PullResp {
    ops: Vec<Claim>,
    cursor: i64,
    #[serde(default)]
    more: bool,
}

const AUTH: &str = "x-haystash-auth";

impl Network {
    /// `registry`: `{ "nodes": [{ "url", "key" }], "replicas", "epoch_seed" }`.
    pub fn from_registry(registry: &Value, http: Http) -> Result<Self, Error> {
        let nodes = registry["nodes"]
            .as_array()
            .ok_or_else(|| Error::Protocol("registry has no nodes".into()))?
            .iter()
            .map(|n| {
                Ok(Node {
                    url: n["url"]
                        .as_str()
                        .unwrap_or("")
                        .trim_end_matches('/')
                        .to_string(),
                    key: VerifyKey::from_bytes(&unb64(n["key"].as_str().unwrap_or(""))?)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let replicas = registry["replicas"]
            .as_u64()
            .map(|r| r as usize)
            .unwrap_or(nodes.len())
            .clamp(1, nodes.len().max(1));
        Ok(Network {
            nodes,
            replicas,
            epoch_seed: registry["epoch_seed"].as_str().unwrap_or("").into(),
            http,
        })
    }

    pub fn http(&self) -> &Http {
        &self.http
    }

    pub fn ids(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.key.id()).collect()
    }

    /// The nodes that hold a stream (M6). Pure function of the stream id and the registry.
    pub fn targets(&self, stream: &str) -> Vec<usize> {
        haystash_core::placement::place(stream, &self.ids(), self.replicas, &self.epoch_seed)
    }

    pub fn quorum(&self) -> usize {
        self.replicas / 2 + 1
    }

    async fn get(&self, url: String, auth: Option<String>) -> Option<Response> {
        let headers = auth
            .map(|a| vec![(AUTH.to_string(), a)])
            .unwrap_or_default();
        self.http.request("GET", &url, headers, None).await.ok()
    }

    /// Push the outbox; an op leaves it once a quorum of its nodes returned receipts that
    /// verify under their pinned keys.
    pub async fn push(&self, r: &mut Replica) -> PushOutcome {
        let pending = r.pending();
        let mut out = PushOutcome {
            sent: pending.len(),
            ..Default::default()
        };
        if pending.is_empty() {
            return out;
        }
        let sid = r.id().to_string();
        let targets = self.targets(&sid);
        let quorum = targets.len() / 2 + 1;
        let mut ok = vec![false; self.nodes.len()];
        // Durable = a quorum of the stream's nodes returned verified receipts. Return the
        // moment that happens: the slowest node never sets write latency, and it receives the
        // op anyway through its peers (set-union gossip).
        for chunk in pending.chunks(300) {
            let body =
                serde_json::to_vec(&json!({ "key": r.keys.public_b64(), "ops": chunk })).unwrap();
            let ids: std::collections::HashSet<String> = chunk.iter().map(|c| c.id()).collect();
            let mut inflight: FuturesUnordered<_> = targets
                .iter()
                .map(|&i| {
                    let f = self.http.request(
                        "POST",
                        &format!("{}/v1/streams/{sid}/ops", self.nodes[i].url),
                        vec![],
                        Some(body.clone()),
                    );
                    async move { (i, f.await.ok().filter(|r| r.ok())) }
                })
                .collect();
            while let Some((i, res)) = inflight.next().await {
                let Some(res) = res else { continue };
                ok[i] = true;
                let receipts: Vec<ReceiptProof> =
                    serde_json::from_value(res.json()["receipts"].clone()).unwrap_or_default();
                for rc in receipts {
                    // Verify-then-use: the node's signature over its batch root, then our leaf.
                    if rc.stream != sid || rc.verify(&self.nodes[i].key).is_err() {
                        continue;
                    }
                    for op in rc.ops.iter().filter(|o| ids.contains(*o)) {
                        r.ack(op, &self.nodes[i].key.id(), quorum);
                    }
                    out.receipts.push((i, rc));
                }
                if ids.iter().all(|id| !r.is_pending(id)) {
                    break;
                }
            }
        }
        out.still_pending = r.pending_count();
        out.durable = out.sent - out.still_pending;
        out.nodes_ok = ok.iter().filter(|x| **x).count();
        out
    }

    /// Pull from every node of the stream's set, apply (Rule R), rebuild archives.
    pub async fn pull(&self, r: &mut Replica) -> PullOutcome {
        let sid = r.id().to_string();
        let before = r.rejected;
        let mut out = PullOutcome::default();
        let mut ok = vec![false; self.nodes.len()];
        let mut active = self.targets(&sid);
        while !active.is_empty() {
            let auth = r.keys.read_auth("read", self.http.now());
            let results = join_all(active.iter().map(|&i| {
                let since = r.cursors.get(&self.nodes[i].url).copied().unwrap_or(0);
                let f = self.get(
                    format!(
                        "{}/v1/streams/{sid}/ops?since={since}&limit=2000",
                        self.nodes[i].url
                    ),
                    Some(auth.clone()),
                );
                async move {
                    (
                        i,
                        f.await
                            .filter(|r| r.ok())
                            .and_then(|r| serde_json::from_slice::<PullResp>(&r.body).ok()),
                    )
                }
            }))
            .await;
            let mut next = vec![];
            for (i, res) in results {
                let Some(res) = res else { continue };
                ok[i] = true;
                for op in res.ops {
                    if let Ok(haystash_core::Ingest::Applied) = r.ingest(op) {
                        out.applied += 1;
                    }
                }
                r.cursors
                    .insert(self.nodes[i].url.clone(), res.cursor as u64);
                if res.more {
                    next.push(i);
                }
            }
            active = next;
        }
        for a in r.pending_archives() {
            let auth = r.keys.read_auth("read", self.http.now());
            let all = join_all(self.nodes.iter().map(|n| {
                self.get(
                    format!("{}/v1/streams/{sid}/shards/{}", n.url, a.archive),
                    Some(auth.clone()),
                )
            }))
            .await;
            let shards: Vec<Claim> = all
                .into_iter()
                .flatten()
                .flat_map(|r| {
                    serde_json::from_value::<Vec<Claim>>(r.json()["shards"].clone())
                        .unwrap_or_default()
                })
                .collect();
            if r.apply_shards(&a.archive, &shards).is_ok() {
                out.archives_rebuilt += 1;
            }
        }
        out.nodes_ok = ok.iter().filter(|x| **x).count();
        out.rejected = r.rejected - before;
        out
    }

    pub async fn sync(&self, r: &mut Replica) -> (PushOutcome, PullOutcome) {
        let p = self.push(r).await;
        (p, self.pull(r).await)
    }

    /// Erasure-coded compaction: k+m shards on k+m different nodes, then a tiny pointer op.
    pub async fn archive(
        &self,
        r: &mut Replica,
        clock: &mut HybridClock,
        author: Option<&haystash_core::Author<'_>>,
    ) -> Result<(u8, u8), Error> {
        let (k, m) = match self.nodes.len() {
            0..=2 => {
                return Err(Error::Protocol(
                    "erasure coding needs at least 3 nodes".into(),
                ))
            }
            3 => (2, 1),
            4 => (2, 2),
            _ => (3, 2),
        };
        let (aref, shards) = r.build_archive(k, m)?;
        let order = haystash_core::placement::place(
            &aref.archive,
            &self.ids(),
            (k + m) as usize,
            &self.epoch_seed,
        );
        let key = r.keys.public_b64();
        let sid = r.id().to_string();
        let stored = join_all(shards.into_iter().zip(order).map(|(s, i)| {
            let body = serde_json::to_vec(&json!({ "key": key, "shards": [s] })).unwrap();
            let f = self.http.request(
                "POST",
                &format!("{}/v1/streams/{sid}/shards", self.nodes[i].url),
                vec![],
                Some(body),
            );
            async move { f.await.map(|r| r.ok()).unwrap_or(false) }
        }))
        .await;
        if stored.iter().any(|x| !x) {
            return Err(Error::Protocol(
                "not every shard was stored; not compacting".into(),
            ));
        }
        r.archive_pointer(clock, author, &aref)?;
        self.push(r).await;
        Ok((k, m))
    }

    /// Storage audit: ask node `i` (which issued `receipt`) for a signed statement about `op`.
    pub async fn audit(
        &self,
        keys: &StreamKeys,
        i: usize,
        receipt: &ReceiptProof,
        op: &str,
    ) -> Audit {
        let url = format!("{}/v1/streams/{}/has/{op}", self.nodes[i].url, keys.id);
        let Some(res) = self
            .get(url, Some(keys.read_auth("read", self.http.now())))
            .await
            .filter(|r| r.ok())
        else {
            return Audit::Unreachable;
        };
        let Ok(statement) = serde_json::from_slice::<Claim>(&res.body) else {
            return Audit::Unreachable;
        };
        match check_evidence(receipt, &statement, &self.nodes[i].key, keys.verify_key()) {
            Ok(Some(fault)) => Audit::Fault {
                fault,
                receipt: receipt.clone(),
                statement,
            },
            Ok(None) => Audit::Held,
            Err(_) => Audit::Unreachable,
        }
    }

    /// Per-node head of a stream (nodes outside its placement set report `skipped`).
    pub async fn heads(&self, keys: &StreamKeys) -> Vec<Option<Value>> {
        let targets = self.targets(&keys.id);
        let auth = keys.read_auth("read", self.http.now());
        join_all(self.nodes.iter().enumerate().map(|(i, n)| {
            let f = self.get(
                format!("{}/v1/streams/{}/head", n.url, keys.id),
                Some(auth.clone()),
            );
            let wanted = targets.contains(&i);
            async move {
                if !wanted {
                    return Some(json!({ "skipped": true }));
                }
                f.await.filter(|r| r.ok()).map(|r| r.json()["head"].clone())
            }
        }))
        .await
    }

    pub async fn witness(&self, i: usize, log: &str) -> Option<Value> {
        self.get(format!("{}/v1/witness/{log}", self.nodes[i].url), None)
            .await
            .filter(|r| r.ok())
            .map(|r| r.json())
    }

    pub async fn sleep(&self, ms: u64) {
        self.http.sleep(ms).await
    }
}

/// Wait until every node in a stream's set reports the same head.
pub async fn wait_converged(net: &Network, keys: &StreamKeys, timeout_ms: u64) -> bool {
    let deadline = net.http.now() + timeout_ms;
    loop {
        let heads = net.heads(keys).await;
        let digests: std::collections::BTreeSet<String> = heads
            .iter()
            .flatten()
            .filter(|h| h.get("skipped").is_none())
            .filter_map(|h| h["digest"].as_str().map(String::from))
            .collect();
        if heads.iter().all(|h| h.is_some()) && digests.len() == 1 {
            return true;
        }
        if net.http.now() > deadline {
            return false;
        }
        net.sleep(100).await;
    }
}

pub fn b64_key(k: &VerifyKey) -> String {
    b64(k.public())
}
