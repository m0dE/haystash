//! Light mode: no listening socket at all. The node polls its coordinator outbound, does the
//! work it is given with the same [`NodeCore`] an anchor uses, and posts the results with its
//! next poll.

use crate::core::NodeCore;
use crate::uplink::{LinkError, Uplink};
use crate::wire::{PollRequest, RegisterReply, RegisterRequest, WorkResults};
use haystash_core::crypto::VerifyKey;
use haystash_core::Claim;
use std::sync::Arc;
use std::time::Duration;

/// Learn the coordinator's key (trust on first use, or check against `pinned`), then register.
pub async fn connect(
    core: &NodeCore,
    uplink: &Uplink,
    vouch: Claim,
    url: Option<String>,
    pinned: Option<&str>,
) -> Result<RegisterReply, LinkError> {
    let info = uplink.info().await?;
    let vk = VerifyKey::from_bytes(&info.public_key.0).map_err(|_| LinkError::Status {
        status: 0,
        message: "coordinator sent a bad key".into(),
    })?;
    if vk.id() != info.coordinator || pinned.is_some_and(|p| p != vk.id()) {
        return Err(LinkError::Status {
            status: 0,
            message: "coordinator key does not match".into(),
        });
    }
    uplink.set_coordinator(vk.id());
    core.set_coordinator_key(vk);
    uplink
        .register(
            core.key(),
            &RegisterRequest {
                record: core.record_claim().clone(),
                vouch,
                url,
            },
            core.now_ms(),
        )
        .await
}

pub struct LightNode {
    core: Arc<NodeCore>,
    uplink: Uplink,
    pending: tokio::sync::Mutex<WorkResults>,
}

impl LightNode {
    pub fn new(core: Arc<NodeCore>, uplink: Uplink) -> LightNode {
        LightNode {
            core,
            uplink,
            pending: tokio::sync::Mutex::new(WorkResults::default()),
        }
    }

    pub fn core(&self) -> &Arc<NodeCore> {
        &self.core
    }

    /// Poll until the coordinator has nothing more, posting results as it goes. Returns the
    /// number of polls that carried work. A dark node does nothing.
    pub async fn poll_once(&self) -> Result<usize, LinkError> {
        let mut pending = self.pending.lock().await;
        let mut rounds = 0;
        for _ in 0..64 {
            if self.core.is_dark() {
                break;
            }
            let req = PollRequest {
                status: self.core.status(),
                results: std::mem::take(&mut *pending),
            };
            let work = match self
                .uplink
                .poll(self.core.key(), &req, self.core.now_ms())
                .await
            {
                Ok(w) => w,
                Err(e) => {
                    *pending = req.results;
                    return Err(e);
                }
            };
            let empty = work.is_empty();
            let core = self.core.clone();
            *pending = tokio::task::spawn_blocking(move || core.handle(work))
                .await
                .unwrap_or_default();
            if empty {
                break;
            }
            rounds += 1;
        }
        Ok(rounds)
    }

    /// Returns once no poll is in flight. After the node has gone dark, nothing more from it
    /// reaches the coordinator once this returns.
    pub async fn idle(&self) {
        let _ = self.pending.lock().await;
    }

    /// Poll forever at `interval`.
    pub async fn run(self: Arc<Self>, interval: Duration) {
        loop {
            if let Err(e) = self.poll_once().await {
                tracing::debug!(node = %self.core.id(), "poll failed: {e}");
            }
            tokio::time::sleep(interval).await;
        }
    }
}
