//! Test harness for this crate and later ones (devnet): N devices of one space against an
//! in-process relay (or two peered relays), a gate, a recovery escrow and a [`MemCold`] cold
//! tier, sharing one manual clock, each device in its own temporary directory.
//!
//! ```ignore
//! let net = TestNet::start().await;
//! let a = net.create("a").await;              // first device: creates the space
//! let b = net.join("b", &a).await;            // approved by `a`, full history synced
//! a.put("rooms", "101", fields)?; a.sync().await?; b.sync().await?;
//! ```

use crate::clock::{Clock, ManualClock};
use crate::cold::{ColdStore, MemCold};
use crate::gate::{GateService, Mode, RECOVERY_DELAY_MS};
use crate::node::{DeviceNode, Joining, NodeConfig};
use haystash_relay::test_util::{start_pair_with, TestRelay};
use haystash_space::inbox::Quota;
use haystash_space::{DeliveryId, Sender};
use std::path::PathBuf;
use std::sync::Arc;

pub use haystash_relay::test_util::{all_files, copy_dir, DAY, MINUTE, T0};

/// The enrolment token every test gate and escrow requires ([`TestNet::config`] passes it).
pub const TEST_ENROLL_TOKEN: &str = "test-enroll-token";

/// A gate (or escrow) served on a random local port. Enrolment needs [`TEST_ENROLL_TOKEN`].
pub struct TestGate {
    pub service: GateService,
    pub url: String,
    task: tokio::task::JoinHandle<()>,
}

impl TestGate {
    pub async fn start(mode: Mode, clock: Arc<dyn Clock>) -> TestGate {
        let service = GateService::new(mode, clock, None)
            .expect("gate")
            .with_tokens(Some(TEST_ENROLL_TOKEN.into()), None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let app = service.clone().router();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        TestGate { service, url, task }
    }
}

impl Drop for TestGate {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Relays, gate, escrow, cold tier and a clock for one test.
pub struct TestNet {
    pub relays: Vec<TestRelay>,
    pub gate: TestGate,
    pub escrow: TestGate,
    pub cold: Arc<MemCold>,
    pub clock: ManualClock,
    pub tmp: tempfile::TempDir,
}

impl TestNet {
    /// One relay.
    pub async fn start() -> TestNet {
        let relay = TestRelay::start().await;
        Self::with_relays(vec![relay]).await
    }

    /// Two peered relays copying to each other in the background (the first takes member
    /// writes).
    pub async fn start_pair() -> TestNet {
        let (r1, r2) = start_pair_with(true).await;
        Self::with_relays(vec![r1, r2]).await
    }

    async fn with_relays(relays: Vec<TestRelay>) -> TestNet {
        let clock = relays[0].clock.clone();
        let c: Arc<dyn Clock> = Arc::new(clock.clone());
        TestNet {
            gate: TestGate::start(Mode::Gate, c.clone()).await,
            escrow: TestGate::start(
                Mode::Escrow {
                    delay_ms: RECOVERY_DELAY_MS,
                },
                c,
            )
            .await,
            cold: Arc::new(MemCold::new()),
            relays,
            clock,
            tmp: tempfile::tempdir().expect("temp dir"),
        }
    }

    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::new(self.clock.clone())
    }

    pub fn cold(&self) -> Option<Arc<dyn ColdStore>> {
        Some(self.cold.clone())
    }

    /// A device configuration for this net: small segments are left to the test; the long-poll
    /// is short so background loops stop quickly.
    pub fn config(&self) -> NodeConfig {
        NodeConfig {
            relays: self.relays.iter().map(|r| r.url.clone()).collect(),
            gate: self.gate.url.clone(),
            escrow: Some(self.escrow.url.clone()),
            enroll_token: Some(TEST_ENROLL_TOKEN.into()),
            escrow_enroll_token: Some(TEST_ENROLL_TOKEN.into()),
            long_poll_ms: 1_000,
            ..NodeConfig::default()
        }
    }

    /// The data directory of device `name`.
    pub fn dir(&self, name: &str) -> PathBuf {
        self.tmp.path().join(name)
    }

    /// The first device: creates the space.
    pub async fn create(&self, name: &str) -> DeviceNode {
        DeviceNode::create(&self.dir(name), self.config(), self.clock(), self.cold())
            .await
            .expect("create space")
    }

    /// A new device joins, approved by `approver` with the code it shows.
    pub async fn join(&self, name: &str, approver: &DeviceNode) -> DeviceNode {
        let j = Joining::start(
            &self.dir(name),
            self.config(),
            approver.space(),
            self.clock(),
        )
        .await
        .expect("join start");
        approver
            .approve(&j.request(), &j.approval_code())
            .await
            .expect("approve");
        j.finish(self.cold()).await.expect("join finish")
    }

    /// Restart a device from its directory (unlocks through the gate again).
    pub async fn reopen(&self, name: &str) -> crate::Result<DeviceNode> {
        DeviceNode::open(&self.dir(name), self.clock(), self.cold()).await
    }

    /// A space with `n` devices, all synced.
    pub async fn space(&self, n: usize) -> Vec<DeviceNode> {
        let mut out = vec![self.create("d0").await];
        for i in 1..n.max(1) {
            let d = self.join(&format!("d{i}"), &out[0]).await;
            out.push(d);
        }
        for d in &out {
            d.sync().await.expect("sync");
        }
        out
    }

    /// A sender listed by `member` for `kinds`.
    pub async fn sender(&self, member: &DeviceNode, kinds: &[&str]) -> Sender {
        let s = Sender::generate();
        let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
        member
            .add_sender(s.public(), &kinds, Quota::default())
            .await
            .expect("add sender");
        s
    }

    /// `sender` delivers one item to the space through relay `relay`. The box key comes from
    /// the member line the sender checks itself (`RelayClient::view` + `Sender::deliver_in`),
    /// never from the relay's unchecked `/box` answer.
    pub async fn deliver(
        &self,
        relay: usize,
        space: &haystash_space::SpaceId,
        sender: &Sender,
        kind: &str,
        payload: &[u8],
    ) {
        let r = &self.relays[relay];
        let view = r.client().view(space).await.expect("member line");
        assert_eq!(view.space, *space, "the line is this space's");
        let claim = sender
            .deliver_in(&view, DeliveryId::random(), kind, payload, r.now())
            .expect("deliver");
        let s = r
            .client()
            .login(space, sender, r.now())
            .await
            .expect("sender login");
        s.deliver(&claim).await.expect("delivery accepted");
    }
}
