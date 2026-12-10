//! In-process test networks.
//!
//! - [`start_coordinator`]: a coordinator on a random local port, a temporary data directory and
//!   a [`ManualClock`] at [`TEST_GENESIS_MS`].
//! - [`TestNet`]: a coordinator with anchors (several operators) and light nodes (several
//!   platforms), each light node on its own customer site, spread over several internet
//!   providers and balanced over the 15 release slots. Later crates reuse it.
//!
//! Time moves only when a test says so: [`TestNet::next_epoch`] advances the clock one epoch
//! and runs the coordinator's tick with light-node polls in between.

use crate::api::serve;
use crate::client::{prepare_submit, CoordinatorClient, FetchOptions};
use crate::config::{CoordinatorConfig, TierBands, DAY_MS};
use crate::coordinator::Coordinator;
use crate::types::*;
use haystash_core::crypto::{key_id, SigningKey};
use haystash_core::Claim;
use haystash_ledger::market::Band;
use haystash_ledger::Usd;
use haystash_node::clock::{ManualClock, SharedClock};
use haystash_node::test_util::{start_anchor, start_light, NodeOpts, TestNode};
use haystash_node::Caps;
use haystash_pieces::hash::sha256;
use haystash_pieces::manifest::{ManifestInput, SegmentKind};
use haystash_pieces::registry::{release_slot, DEFAULT_RELEASE_SLOTS};
use haystash_pieces::{Bytes, H32};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// 2027-01-15 00:00 UTC, a day boundary.
pub const TEST_GENESIS_MS: u64 = 1_800_000_000_000 - 1_800_000_000_000 % DAY_MS;

impl CoordinatorConfig {
    /// Settings for tests: one-day epochs, anchors lost after a day without contact (design),
    /// light nodes after two days (design: 7), a 5 s anchor deadline, and tier prices high
    /// enough that test-sized segments earn more than rounding dust.
    pub fn for_tests() -> CoordinatorConfig {
        let band = |f: i64, c: i64| Band {
            floor: Usd::dollars(f),
            ceiling: Usd::dollars(c),
        };
        CoordinatorConfig {
            epoch_ms: DAY_MS,
            genesis_ms: Some(TEST_GENESIS_MS),
            light_loss_ms: 2 * DAY_MS,
            anchor_loss_ms: DAY_MS,
            anchor_timeout_ms: 5_000,
            bands: TierBands {
                hot: band(10, 100),
                cold: band(10, 100),
                relay: band(10, 100),
                repair: band(10, 100),
                anchor_ask: Usd::dollars(10),
            },
            ..CoordinatorConfig::default()
        }
    }
}

pub struct TestCoordinator {
    pub coordinator: Coordinator,
    pub url: String,
    pub addr: SocketAddr,
    pub clock: Arc<ManualClock>,
    pub admin: SigningKey,
    pub dir: PathBuf,
    cfg: CoordinatorConfig,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    _tmp: tempfile::TempDir,
}

async fn spawn_server(
    c: Coordinator,
    listener: tokio::net::TcpListener,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let (tx, rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = serve(c, listener, async {
            let _ = rx.await;
        })
        .await;
    });
    (tx, task)
}

/// Start a coordinator in-process. `cfg.genesis_ms` defaults to [`TEST_GENESIS_MS`] and the
/// clock starts there; an admin key is made and configured.
pub async fn start_coordinator(mut cfg: CoordinatorConfig) -> anyhow::Result<TestCoordinator> {
    let tmp = tempfile::tempdir()?;
    let genesis = *cfg.genesis_ms.get_or_insert(TEST_GENESIS_MS);
    let clock = ManualClock::new(genesis);
    let admin = SigningKey::generate();
    cfg.admin_key = Some(admin.public().to_vec());
    let shared: SharedClock = clock.clone();
    let coordinator = Coordinator::open(tmp.path(), cfg.clone(), shared)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (stop, task) = spawn_server(coordinator.clone(), listener).await;
    Ok(TestCoordinator {
        coordinator,
        url: format!("http://{addr}"),
        addr,
        clock,
        admin,
        dir: tmp.path().into(),
        cfg,
        stop: Some(stop),
        task: Some(task),
        _tmp: tmp,
    })
}

impl TestCoordinator {
    /// Stop the server, drop every in-memory state, and open the coordinator again from its
    /// data directory on the same address.
    pub async fn restart(&mut self) -> anyhow::Result<()> {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), t).await;
        }
        let shared: SharedClock = self.clock.clone();
        self.coordinator = Coordinator::open(&self.dir, self.cfg.clone(), shared)?;
        let mut listener = None;
        for _ in 0..50 {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let listener = listener.ok_or_else(|| anyhow::anyhow!("could not rebind"))?;
        let (stop, task) = spawn_server(self.coordinator.clone(), listener).await;
        self.stop = Some(stop);
        self.task = Some(task);
        Ok(())
    }
}

impl Drop for TestCoordinator {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// A platform or operator: id and vouching key.
pub struct TestGroup {
    pub id: String,
    pub key: SigningKey,
}

/// A space as a platform's app would set it up: a member key and the platform's grant.
pub struct TestSpace {
    pub space: String,
    pub platform: String,
    pub billing_id: String,
    pub site: Option<String>,
    pub member: SigningKey,
    pub grant: Claim,
}

#[derive(Clone)]
pub struct TestNetConfig {
    pub operators: usize,
    pub anchors_per_operator: usize,
    pub platforms: usize,
    pub lights_per_platform: usize,
    /// Internet providers, assigned round-robin.
    pub isps: usize,
    pub light_caps: Option<Caps>,
    /// Background polling of light nodes (`None`: only [`TestNet::pump`]).
    pub poll_interval: Option<Duration>,
    pub coordinator: CoordinatorConfig,
}

impl Default for TestNetConfig {
    /// 4 operators × 4 anchors and 4 platforms × 8 light nodes over 8 providers: 48 nodes,
    /// enough for the full spread rule (5+ groups and providers, 10+ release slots).
    fn default() -> Self {
        TestNetConfig {
            operators: 4,
            anchors_per_operator: 4,
            platforms: 4,
            lights_per_platform: 8,
            isps: 8,
            light_caps: None,
            poll_interval: None,
            coordinator: CoordinatorConfig::for_tests(),
        }
    }
}

pub struct TestNet {
    pub coord: TestCoordinator,
    pub client: CoordinatorClient,
    pub operators: Vec<TestGroup>,
    pub platforms: Vec<TestGroup>,
    pub anchors: Vec<TestNode>,
    pub lights: Vec<TestNode>,
    pub clock: Arc<ManualClock>,
    pub cfg: TestNetConfig,
}

/// A key seed whose node id falls in release slot `want`, so test networks cover the slots
/// evenly (release slots are computed from the node id, never chosen).
pub fn seed_for_slot(tag: &str, want: u16) -> [u8; 32] {
    for attempt in 0u32.. {
        let seed = sha256(format!("testnet/{tag}/{attempt}").as_bytes()).0;
        let k = SigningKey::from_seed(&seed);
        if release_slot(&key_id(k.public()), DEFAULT_RELEASE_SLOTS) == want {
            return seed;
        }
    }
    unreachable!()
}

impl TestNet {
    /// Start the network, register every node, and move to the next epoch so that every node
    /// is in the node list.
    pub async fn start(cfg: TestNetConfig) -> anyhow::Result<TestNet> {
        let coord = start_coordinator(cfg.coordinator.clone()).await?;
        let client = CoordinatorClient::new(&coord.url).with_clock(coord.clock.clone());
        let clock = coord.clock.clone();
        let shared: SharedClock = clock.clone();
        let mk = |prefix: &str, n: usize| -> Vec<TestGroup> {
            (0..n)
                .map(|i| TestGroup {
                    id: format!("{prefix}-{i}"),
                    key: SigningKey::from_seed(
                        &sha256(format!("testnet/group/{prefix}/{i}").as_bytes()).0,
                    ),
                })
                .collect()
        };
        let operators = mk("op", cfg.operators);
        let platforms = mk("plat", cfg.platforms);
        for (g, kind) in operators
            .iter()
            .map(|g| (g, GroupKind::Operator))
            .chain(platforms.iter().map(|g| (g, GroupKind::Platform)))
        {
            coord.coordinator.add_group(&AddGroup {
                id: g.id.clone(),
                kind,
                key: Bytes(g.key.public().to_vec()),
            })?;
        }
        let region = coord.coordinator.config().region.clone();
        let mut n = 0usize;
        let mut next_opts = |group: &str, site: Option<String>| {
            let slot = (n % DEFAULT_RELEASE_SLOTS as usize) as u16;
            let mut o = NodeOpts::new(group);
            o.key_seed = Some(seed_for_slot(&format!("{group}/{n}"), slot));
            o.isp = format!("isp-{}", n % cfg.isps.max(1));
            o.site = site;
            o.region = region.clone();
            o.clock = shared.clone();
            o.poll_interval = cfg.poll_interval;
            o.caps = cfg.light_caps;
            n += 1;
            o
        };
        let mut anchors = Vec::new();
        for op in &operators {
            for _ in 0..cfg.anchors_per_operator {
                let mut o = next_opts(&op.id, None);
                o.caps = None;
                anchors.push(start_anchor(&coord.url, &op.key, o).await?);
            }
        }
        let mut lights = Vec::new();
        for (pi, p) in platforms.iter().enumerate() {
            for j in 0..cfg.lights_per_platform {
                let o = next_opts(&p.id, Some(format!("site-{pi}-{j}")));
                lights.push(start_light(&coord.url, &p.key, o).await?);
            }
        }
        let net = TestNet {
            coord,
            client,
            operators,
            platforms,
            anchors,
            lights,
            clock,
            cfg,
        };
        net.next_epoch().await;
        Ok(net)
    }

    pub fn coordinator(&self) -> &Coordinator {
        &self.coord.coordinator
    }
    pub fn url(&self) -> &str {
        &self.coord.url
    }
    pub fn nodes(&self) -> impl Iterator<Item = &TestNode> {
        self.anchors.iter().chain(self.lights.iter())
    }
    pub fn node(&self, id: &str) -> Option<&TestNode> {
        self.nodes().find(|n| n.id() == id)
    }

    /// Every light node polls now until it has no more work.
    pub async fn pump(&self) {
        futures::future::join_all(self.lights.iter().map(|l| l.poll_once())).await;
    }

    pub async fn tick(&self) -> TickReport {
        self.coordinator().tick().await.expect("tick")
    }

    /// Tick and pump twice, so work that needs a light node's answer (audits, repair sources,
    /// deliveries) completes.
    pub async fn settle(&self) -> TickReport {
        let mut r = self.tick().await;
        self.pump().await;
        let r2 = self.tick().await;
        self.pump().await;
        merge(&mut r, r2);
        r
    }

    /// Move the clock one epoch and [`settle`](Self::settle).
    pub async fn next_epoch(&self) -> TickReport {
        self.clock.advance(self.coordinator().config().epoch_ms);
        self.settle().await
    }

    /// Set up a space on platform `p`: a member key and the platform's billing grant.
    pub fn space(&self, p: usize, name: &str) -> TestSpace {
        let plat = &self.platforms[p];
        let member = SigningKey::from_seed(&sha256(format!("member/{name}").as_bytes()).0);
        let site = Some(format!("customer-{name}"));
        let grant = CoordinatorClient::grant_for(
            &plat.key,
            &plat.id,
            &format!("bill-{name}"),
            name,
            &member,
            site.clone(),
        );
        TestSpace {
            space: name.into(),
            platform: plat.id.clone(),
            billing_id: format!("bill-{name}"),
            site,
            member,
            grant,
        }
    }

    /// Submit sealed bytes for a space at the current epoch, then let light nodes pull.
    pub async fn store(
        &self,
        sp: &TestSpace,
        sealed: &[u8],
        residency: Residency,
    ) -> Result<SubmitReply, crate::client::ClientError> {
        let req = prepare_submit(
            &sp.member,
            sp.grant.clone(),
            sealed,
            ManifestInput {
                space: sp.space.clone(),
                kind: SegmentKind::Changes,
                key_epoch: 0,
                change_hashes: vec![],
                sidecar: vec![],
                placed_epoch: self.coordinator().published_epoch(),
            },
            residency,
        )?;
        let r = self.client.submit_segment(&sp.member, &req).await?;
        self.pump().await;
        Ok(r)
    }

    /// Restore a segment as the space's member, pumping light nodes while it waits for relayed
    /// pieces.
    pub async fn fetch(
        &self,
        sp: &TestSpace,
        blind: &H32,
        exclude: Vec<String>,
    ) -> Result<Vec<u8>, crate::client::ClientError> {
        let opts = FetchOptions {
            exclude,
            timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let fut = self.client.fetch_segment(&sp.member, blind, &opts);
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => return r,
                _ = tokio::time::sleep(Duration::from_millis(20)) => self.pump().await,
            }
        }
    }

    /// Restart the coordinator from its data directory (same address). The test client is
    /// replaced, since its pooled connections were closed.
    pub async fn restart_coordinator(&mut self) -> anyhow::Result<()> {
        self.coord.restart().await?;
        self.client = CoordinatorClient::new(&self.coord.url).with_clock(self.clock.clone());
        Ok(())
    }
}

fn merge(a: &mut TickReport, b: TickReport) {
    a.epoch = b.epoch;
    a.started.extend(b.started);
    a.audits_issued += b.audits_issued;
    a.audits_passed += b.audits_passed;
    a.audits_failed += b.audits_failed;
    a.audit_timeouts += b.audit_timeouts;
    a.lost_nodes.extend(b.lost_nodes);
    a.repaired.extend(b.repaired);
    a.repair_waiting.extend(b.repair_waiting);
    a.unrecoverable.extend(b.unrecoverable);
    a.settled.extend(b.settled);
    a.errors.extend(b.errors);
}
