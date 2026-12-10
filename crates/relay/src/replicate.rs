//! Copying to peer relays (push). Each relay keeps, per space and per peer, a cursor into its
//! own arrival log, and sends what follows it as a signed [`ReplicateBody`]. The peer checks
//! every object again on arrival; copies are idempotent, so a resend changes nothing. The
//! cursor moves only after the peer answered, so a lost request is sent again next round.

use crate::error::{RResult, RelayError};
use crate::relay::{lock, Peer, Relay};
use crate::wire::{Outcome, RelayInfo, ReplicateIn, ReplicateOut};
use haystash_core::crypto::{key_id, VerifyKey};
use std::time::Duration;

impl Relay {
    /// Learn (once) a peer's public key from its `/v1/relay`, pinned by the configured id.
    pub(crate) async fn peer_key(&self, peer: &Peer) -> RResult<VerifyKey> {
        if let Some(k) = lock(&self.0.peer_keys).get(&peer.id) {
            return Ok(k.clone());
        }
        let info: RelayInfo = self
            .0
            .http
            .get(format!("{}/v1/relay", peer.url))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(RelayError::internal)?
            .json()
            .await
            .map_err(RelayError::internal)?;
        if key_id(&info.public) != peer.id {
            return Err(RelayError::unauthenticated(
                "peer relay's key does not match the configured id",
            ));
        }
        let k = VerifyKey::from_bytes(&info.public)?;
        lock(&self.0.peer_keys).insert(peer.id.clone(), k.clone());
        Ok(k)
    }

    /// Make sure the key of a configured peer with this id is known (before taking its copy).
    pub(crate) async fn learn_peer(&self, id: &str) {
        let peer = self.0.cfg.peers.iter().find(|p| p.id == id).cloned();
        if let Some(p) = peer {
            if let Err(e) = self.peer_key(&p).await {
                tracing::warn!("peer {}: {}", p.url, e);
            }
        }
    }

    /// One round: send every peer what it has not had yet. Returns the number of copies sent.
    pub async fn replicate_once(&self) -> RResult<usize> {
        let mut sent = 0;
        let peers = self.0.cfg.peers.clone();
        if peers.is_empty() {
            return Ok(0);
        }
        let r = self.clone();
        let spaces = tokio::task::spawn_blocking(move || r.spaces())
            .await
            .map_err(RelayError::internal)??;
        for peer in &peers {
            if let Err(e) = self.peer_key(peer).await {
                tracing::warn!("peer {}: {}", peer.url, e);
                continue;
            }
            for space in &spaces {
                // At most 50 copies per space and round, so one big space cannot starve others.
                for _ in 0..50 {
                    let (r, s, p) = (self.clone(), space.clone(), peer.id.clone());
                    let built = tokio::task::spawn_blocking(move || r.build_replica(&s, &p))
                        .await
                        .map_err(RelayError::internal)?;
                    let Some((input, last)) = (match built {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!("build copy of {space}: {e}");
                            break;
                        }
                    }) else {
                        break;
                    };
                    match self.send(peer, &input).await {
                        Ok(out) => {
                            for x in out.results.iter().filter(|x| x.outcome == Outcome::Refused) {
                                tracing::warn!(
                                    "peer {} refused {} {}: {:?}",
                                    peer.url,
                                    x.what,
                                    x.id,
                                    x.refusal
                                );
                            }
                            let (r, s, p) = (self.clone(), space.clone(), peer.id.clone());
                            tokio::task::spawn_blocking(move || r.set_peer_cursor(&s, &p, last))
                                .await
                                .map_err(RelayError::internal)??;
                            sent += 1;
                        }
                        Err(e) => {
                            tracing::warn!("copy of {space} to {}: {e}", peer.url);
                            break;
                        }
                    }
                }
            }
        }
        Ok(sent)
    }

    async fn send(&self, peer: &Peer, input: &ReplicateIn) -> RResult<ReplicateOut> {
        let resp = self
            .0
            .http
            .post(format!("{}/v1/replicate", peer.url))
            .json(input)
            .send()
            .await
            .map_err(RelayError::internal)?;
        if !resp.status().is_success() {
            return Err(RelayError::internal(format!(
                "peer answered {}",
                resp.status()
            )));
        }
        resp.json().await.map_err(RelayError::internal)
    }

    /// Background work: copy to peers when something arrives (or every `replicate_every`), and
    /// sweep (inbox expiry, hot-tier drops) about once a minute.
    pub fn spawn_background(&self) -> tokio::task::JoinHandle<()> {
        let r = self.clone();
        tokio::spawn(async move {
            let every = r.0.cfg.replicate_every;
            let mut last_sweep = tokio::time::Instant::now();
            loop {
                let _ = tokio::time::timeout(every, r.0.wake.notified()).await;
                if let Err(e) = r.replicate_once().await {
                    tracing::warn!("replication: {e}");
                }
                if last_sweep.elapsed() >= Duration::from_secs(60) {
                    last_sweep = tokio::time::Instant::now();
                    let r2 = r.clone();
                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || r2.sweep()).await {
                        tracing::warn!("sweep: {e}");
                    }
                }
            }
        })
    }
}
