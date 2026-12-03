//! A local network of nodes with a fixed registry (ids derived up front), which can be
//! crashed and restarted node by node.

use haystash_core::crypto;
use haystash_core::encoding::b64;
use haystash_node::{Limits, NodeConfig, NodeHandle};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

/// Placement epoch seed for the devnet (Phase 3: an on-chain randomness beacon).
pub const EPOCH_SEED: &str = "devnet-epoch-1";

pub struct Devnet {
    pub configs: Vec<NodeConfig>,
    pub handles: Vec<Option<NodeHandle>>,
    pub keys: Vec<Vec<u8>>,
    pub replicas: usize,
}

impl Devnet {
    pub fn new(
        data_dir: &Path,
        ports: &[u16],
        master: &[u8; 32],
        replicas: usize,
        limits: Limits,
    ) -> std::io::Result<Self> {
        let addrs = ports
            .iter()
            .map(|&p| std::net::TcpListener::bind(("127.0.0.1", p)).and_then(|l| l.local_addr()))
            .collect::<std::io::Result<Vec<_>>>()?;
        let urls: Vec<String> = addrs.iter().map(|a| format!("http://{a}")).collect();
        let seeds: Vec<[u8; 32]> = (0..ports.len())
            .map(|i| crypto::hkdf32(master, &format!("devnet/node-{i}")))
            .collect();
        let keys: Vec<Vec<u8>> = seeds
            .iter()
            .map(|s| haystash_node::node_key(s).public().to_vec())
            .collect();
        let registry: Vec<String> = keys.iter().map(|k| crypto::key_id(k)).collect();
        let token = b64(&crypto::hkdf32(master, "devnet/cluster-token")[..18]);
        let configs = addrs
            .iter()
            .enumerate()
            .map(|(i, a)| NodeConfig {
                seed: Some(seeds[i]),
                peers: urls.iter().filter(|u| **u != urls[i]).cloned().collect(),
                cluster_token: Some(token.clone()),
                registry: registry.clone(),
                replicas,
                epoch_seed: EPOCH_SEED.into(),
                gossip_interval: Duration::from_millis(200),
                limits: limits.clone(),
                ..NodeConfig::new(
                    &format!("node-{}", i + 1),
                    data_dir.join(format!("node-{}", i + 1)),
                    *a,
                )
            })
            .collect();
        Ok(Devnet {
            handles: (0..ports.len()).map(|_| None).collect(),
            configs,
            keys,
            replicas,
        })
    }

    pub fn urls(&self) -> Vec<String> {
        self.configs
            .iter()
            .map(|c| format!("http://{}", c.listen))
            .collect()
    }

    /// The registry clients use: node URLs (as given) and the keys they must sign with.
    pub fn registry(&self, urls: &[String]) -> Value {
        json!({ "nodes": urls.iter().zip(&self.keys).map(|(u, k)| json!({ "url": u, "key": b64(k) })).collect::<Vec<_>>(), "replicas": self.replicas, "epoch_seed": EPOCH_SEED })
    }

    pub async fn start(&mut self, i: usize) -> std::io::Result<()> {
        if self.handles[i].is_some() {
            return Ok(());
        }
        for attempt in 0..40 {
            match haystash_node::start(self.configs[i].clone()).await {
                Ok(h) => {
                    self.handles[i] = Some(h);
                    return Ok(());
                }
                Err(e) if attempt < 39 && e.kind() == std::io::ErrorKind::AddrInUse => {
                    tokio::time::sleep(Duration::from_millis(50)).await
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub async fn start_all(&mut self) -> std::io::Result<()> {
        for i in 0..self.configs.len() {
            self.start(i).await?;
        }
        Ok(())
    }

    /// Crash a node (abrupt: in-flight requests fail, connections drop).
    pub fn stop(&mut self, i: usize) {
        if let Some(mut h) = self.handles[i].take() {
            h.stop();
        }
    }

    pub fn online(&self, i: usize) -> bool {
        self.handles[i].is_some()
    }
}
