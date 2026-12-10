//! # haystash-devnet: the whole network in one process
//!
//! [`Devnet::start`] brings up, on random local ports with every service's data in one
//! temporary directory and **one manual clock** shared by everything that reads time:
//!
//! - a coordinator with anchors from several operators and light nodes from several platforms
//!   (the coordinator crate's `TestNet`; light nodes poll in the background);
//! - two peered relays (the first takes member writes, the second copies);
//! - the platform's gate and a recovery escrow (`GateService`, SQLite files);
//! - the platform's [`GrantDesk`] (billing grants and the segment list for the cold tier),
//!   standing in for platform 0's backend;
//! - devices ([`Dev`]) whose cold tier is the coordinator ([`CoordinatorCold`]).
//!
//! Helpers create a space, join devices, add a sender, deliver, advance epochs, kill and revive
//! relays and storage nodes, and wipe a device. The clock is the coordinator's
//! `haystash_node::clock::ManualClock`; relays, the gate and devices read it through
//! [`DevClock`].

pub mod launcher;

use haystash_coordinator::test_util::{TestNet, TestNetConfig};
use haystash_coordinator::types::TickReport;
use haystash_core::crypto::{self, SigningKey};
use haystash_device::gate::{GateService, Mode, RECOVERY_DELAY_MS};
use haystash_device::{CoordinatorCold, DeviceNode, GrantDesk, Joining, NodeConfig};
use haystash_node::clock::ManualClock;
use haystash_relay::wire::DeliveryOut;
use haystash_relay::{Config, Peer, Relay};
use haystash_space::inbox::Quota;
use haystash_space::{DeliveryId, Sender, SpaceId};
use std::net::SocketAddr;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

pub use haystash_coordinator::test_util::TEST_GENESIS_MS;

/// The enrolment token of the devnet's gate and escrow (gates take no enrolment without one).
pub const ENROLL_TOKEN: &str = haystash_device::test_util::TEST_ENROLL_TOKEN;

/// The coordinator's manual clock, read by relays, the gate and devices.
#[derive(Clone)]
pub struct DevClock(pub Arc<ManualClock>);

impl haystash_relay::clock::Clock for DevClock {
    fn now_ms(&self) -> u64 {
        haystash_node::clock::Clock::now_ms(&*self.0)
    }
}

/// A relay this harness runs (and can stop and start again on the same port and data).
pub struct DevRelay {
    pub relay: Relay,
    pub url: String,
    pub addr: SocketAddr,
    pub dir: PathBuf,
    key_seed: [u8; 32],
    peers: Vec<Peer>,
    member_writes: bool,
    clock: DevClock,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<JoinHandle<()>>,
    background: Option<JoinHandle<()>>,
}

impl DevRelay {
    pub fn id_of(seed: &[u8; 32]) -> String {
        crypto::key_id(SigningKey::from_seed(seed).public())
    }

    fn make(&self) -> anyhow::Result<Relay> {
        let mut cfg = Config::new(&self.dir, SigningKey::from_seed(&self.key_seed));
        cfg.peers = self.peers.clone();
        cfg.member_writes = self.member_writes;
        cfg.replicate_every = Duration::from_millis(100);
        Ok(Relay::new(cfg, Arc::new(self.clock.clone()))?)
    }

    fn serve(&mut self, listener: tokio::net::TcpListener) {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let r = self.relay.clone();
        self.server = Some(tokio::spawn(async move {
            let _ = haystash_relay::server::serve(r, listener, async {
                let _ = rx.await;
            })
            .await;
        }));
        self.background = Some(self.relay.spawn_background());
        self.stop = Some(tx);
    }

    pub fn is_up(&self) -> bool {
        self.server.is_some()
    }

    /// Stop serving (the data stays). Requests to it are refused until [`DevRelay::revive`].
    pub async fn kill(&mut self) {
        if let Some(b) = self.background.take() {
            b.abort();
        }
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(s) = self.server.take() {
            s.abort();
            let _ = tokio::time::timeout(Duration::from_secs(5), s).await;
        }
    }

    /// Start again on the same address, data and key.
    pub async fn revive(&mut self) -> anyhow::Result<()> {
        if self.is_up() {
            return Ok(());
        }
        let mut last = None;
        for _ in 0..100 {
            match tokio::net::TcpListener::bind(self.addr).await {
                Ok(l) => {
                    self.relay = self.make()?;
                    self.serve(l);
                    return Ok(());
                }
                Err(e) => {
                    last = Some(e);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        Err(anyhow::anyhow!(
            "could not bind {} again: {last:?}",
            self.addr
        ))
    }
}

impl Drop for DevRelay {
    fn drop(&mut self) {
        if let Some(b) = self.background.take() {
            b.abort();
        }
        if let Some(s) = self.server.take() {
            s.abort();
        }
    }
}

/// Start two peered relays sharing `clock`, data under `dir/relay-1` and `dir/relay-2`.
pub async fn start_relay_pair(dir: &Path, clock: DevClock) -> anyhow::Result<Vec<DevRelay>> {
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (a1, a2) = (l1.local_addr()?, l2.local_addr()?);
    let (s1, s2) = (crypto::random::<32>(), crypto::random::<32>());
    let mut out = vec![];
    for (i, (l, addr, seed, peer_addr, peer_seed)) in [(l1, a1, s1, a2, s2), (l2, a2, s2, a1, s1)]
        .into_iter()
        .enumerate()
    {
        let d = dir.join(format!("relay-{}", i + 1));
        std::fs::create_dir_all(&d)?;
        let mut cfg = Config::new(&d, SigningKey::from_seed(&seed));
        let peers = vec![Peer {
            url: format!("http://{peer_addr}"),
            id: DevRelay::id_of(&peer_seed),
        }];
        cfg.peers = peers.clone();
        cfg.member_writes = i == 0;
        cfg.replicate_every = Duration::from_millis(100);
        let relay = Relay::new(cfg, Arc::new(clock.clone()))?;
        let mut r = DevRelay {
            relay,
            url: format!("http://{addr}"),
            addr,
            dir: d,
            key_seed: seed,
            peers,
            member_writes: i == 0,
            clock: clock.clone(),
            stop: None,
            server: None,
            background: None,
        };
        r.serve(l);
        out.push(r);
    }
    Ok(out)
}

/// A service on a random local port.
pub struct Served<T> {
    pub service: T,
    pub url: String,
    task: JoinHandle<()>,
}

impl<T> Drop for Served<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Serve an axum router on 127.0.0.1 (port 0 = random). Returns the URL and the task.
pub async fn serve_router(
    router: axum::Router,
    port: u16,
) -> anyhow::Result<(String, JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let url = format!("http://{}", listener.local_addr()?);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok((url, task))
}

/// One member device of the devnet, with its coordinator-backed cold tier.
pub struct Dev {
    pub name: String,
    pub node: DeviceNode,
    pub cold: Arc<CoordinatorCold>,
}

impl Deref for Dev {
    type Target = DeviceNode;
    fn deref(&self) -> &DeviceNode {
        &self.node
    }
}

#[derive(Clone)]
pub struct DevnetConfig {
    pub net: TestNetConfig,
    /// How often light nodes poll the coordinator (real time).
    pub light_poll: Duration,
}

impl Default for DevnetConfig {
    /// 4 operators × 4 anchors, 4 platforms × 8 light nodes over 8 providers (48 storage
    /// nodes: the full spread rule can be met), light nodes polling every 100 ms.
    fn default() -> Self {
        DevnetConfig {
            net: TestNetConfig::default(),
            light_poll: Duration::from_millis(100),
        }
    }
}

pub struct Devnet {
    /// Coordinator, anchors, light nodes, operators and platforms.
    pub net: TestNet,
    pub clock: DevClock,
    pub relays: Vec<DevRelay>,
    pub gate: Served<GateService>,
    pub escrow: Served<GateService>,
    /// Platform 0's grant desk (the platform backend's cold-tier half).
    pub desk: Served<GrantDesk>,
    pub tmp: tempfile::TempDir,
}

impl Devnet {
    pub async fn start() -> anyhow::Result<Devnet> {
        Self::start_with(DevnetConfig::default()).await
    }

    pub async fn start_with(cfg: DevnetConfig) -> anyhow::Result<Devnet> {
        haystash_core::tls::install_provider();
        let mut ncfg = cfg.net.clone();
        ncfg.poll_interval = Some(cfg.light_poll);
        let net = TestNet::start(ncfg).await?;
        let clock = DevClock(net.clock.clone());
        let tmp = tempfile::tempdir()?;
        let relays = start_relay_pair(tmp.path(), clock.clone()).await?;
        let dyn_clock: Arc<dyn haystash_relay::clock::Clock> = Arc::new(clock.clone());
        std::fs::create_dir_all(tmp.path().join("platform"))?;
        std::fs::create_dir_all(tmp.path().join("escrow"))?;
        let gate_svc = GateService::new(
            Mode::Gate,
            dyn_clock.clone(),
            Some(&tmp.path().join("platform/gate.sqlite")),
        )?
        .with_tokens(Some(ENROLL_TOKEN.into()), None);
        let (url, task) = serve_router(gate_svc.clone().router(), 0).await?;
        let gate = Served {
            service: gate_svc,
            url,
            task,
        };
        let esc_svc = GateService::new(
            Mode::Escrow {
                delay_ms: RECOVERY_DELAY_MS,
            },
            dyn_clock.clone(),
            Some(&tmp.path().join("escrow/escrow.sqlite")),
        )?
        .with_tokens(Some(ENROLL_TOKEN.into()), None);
        let (url, task) = serve_router(esc_svc.clone().router(), 0).await?;
        let escrow = Served {
            service: esc_svc,
            url,
            task,
        };
        let p0 = &net.platforms[0];
        let desk_svc = GrantDesk::new(
            &p0.id,
            p0.key.clone(),
            relays.iter().map(|r| r.url.clone()).collect(),
            net.url(),
            dyn_clock,
            Some(&tmp.path().join("platform/cold-index.sqlite")),
        )?;
        let (url, task) = serve_router(desk_svc.clone().router(), 0).await?;
        let desk = Served {
            service: desk_svc,
            url,
            task,
        };
        Ok(Devnet {
            net,
            clock,
            relays,
            gate,
            escrow,
            desk,
            tmp,
        })
    }

    // ---- time and the coordinator -------------------------------------------------------------

    pub fn now(&self) -> u64 {
        haystash_node::clock::Clock::now_ms(&*self.clock.0)
    }

    /// Move the shared clock without ticking.
    pub fn advance(&self, ms: u64) {
        self.clock.0.advance(ms);
    }

    /// The device-side clock handle.
    pub fn device_clock(&self) -> Arc<dyn haystash_relay::clock::Clock> {
        Arc::new(self.clock.clone())
    }

    /// One epoch on: clock + epoch length, then the coordinator's tick with light-node polls
    /// (audits close and open, settlement, losses, repair).
    pub async fn advance_epoch(&self) -> TickReport {
        self.net.next_epoch().await
    }

    /// Tick and poll without moving the clock (repairs, deliveries to light nodes).
    pub async fn settle(&self) -> TickReport {
        self.net.settle().await
    }

    pub fn coordinator_url(&self) -> &str {
        self.net.url()
    }

    pub fn relay_urls(&self) -> Vec<String> {
        self.relays.iter().map(|r| r.url.clone()).collect()
    }

    // ---- failures -----------------------------------------------------------------------------

    pub async fn kill_relay(&mut self, i: usize) {
        self.relays[i].kill().await;
    }

    pub async fn revive_relay(&mut self, i: usize) -> anyhow::Result<()> {
        self.relays[i].revive().await
    }

    /// A storage node stops answering (anchors refuse, light nodes stop polling). Returns once
    /// the node is silent: a poll already on its way has landed.
    pub async fn kill_node(&self, id: &str) -> bool {
        match self.net.node(id) {
            Some(n) => {
                n.go_dark_and_wait().await;
                true
            }
            None => false,
        }
    }

    pub fn revive_node(&self, id: &str) -> bool {
        match self.net.node(id) {
            Some(n) => {
                n.wake();
                true
            }
            None => false,
        }
    }

    // ---- devices ------------------------------------------------------------------------------

    /// A device configuration on this network: both relays, the gate, the escrow, the
    /// coordinator, and platform 0's desk; a short long-poll so background loops stop quickly.
    pub fn config(&self) -> NodeConfig {
        NodeConfig {
            relays: self.relay_urls(),
            gate: self.gate.url.clone(),
            escrow: Some(self.escrow.url.clone()),
            enroll_token: Some(ENROLL_TOKEN.into()),
            escrow_enroll_token: Some(ENROLL_TOKEN.into()),
            coordinator: Some(self.coordinator_url().to_string()),
            platform: Some(self.desk.url.clone()),
            long_poll_ms: 1_000,
            ..NodeConfig::default()
        }
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        self.tmp.path().join("devices").join(name)
    }

    /// A cold tier for one device (attach it once the device exists).
    pub fn new_cold(&self) -> Arc<CoordinatorCold> {
        let mut c = CoordinatorCold::new(
            self.coordinator_url(),
            Some(&self.desk.url),
            self.device_clock(),
        );
        c.fetch_timeout = Duration::from_secs(20);
        Arc::new(c)
    }

    fn dyn_cold(c: &Arc<CoordinatorCold>) -> Option<Arc<dyn haystash_device::ColdStore>> {
        let d: Arc<dyn haystash_device::ColdStore> = c.clone();
        Some(d)
    }

    /// The first device of a new space.
    pub async fn create(&self, name: &str) -> anyhow::Result<Dev> {
        let cold = self.new_cold();
        let dir = self.dir(name);
        std::fs::create_dir_all(&dir)?;
        let node = DeviceNode::create(
            &dir,
            self.config(),
            self.device_clock(),
            Self::dyn_cold(&cold),
        )
        .await?;
        cold.attach(&node)?;
        Ok(Dev {
            name: name.into(),
            node,
            cold,
        })
    }

    /// A new device joins, approved by `approver` with the code it shows; full history synced.
    pub async fn join(&self, name: &str, approver: &DeviceNode) -> anyhow::Result<Dev> {
        let dir = self.dir(name);
        std::fs::create_dir_all(&dir)?;
        let j = Joining::start(&dir, self.config(), approver.space(), self.device_clock()).await?;
        approver.approve(&j.request(), &j.approval_code()).await?;
        let cold = self.new_cold();
        cold.attach_joining(&j)?;
        let node = j.finish(Self::dyn_cold(&cold)).await?;
        cold.attach(&node)?;
        Ok(Dev {
            name: name.into(),
            node,
            cold,
        })
    }

    /// Start a device again from its directory (unlocks through the gate).
    pub async fn reopen(&self, name: &str) -> haystash_device::Result<Dev> {
        self.reopen_with_clock(name, self.device_clock()).await
    }

    /// As [`Devnet::reopen`] with another clock (a device whose clock is wrong).
    pub async fn reopen_with_clock(
        &self,
        name: &str,
        clock: Arc<dyn haystash_relay::clock::Clock>,
    ) -> haystash_device::Result<Dev> {
        let cold = self.new_cold();
        let node = DeviceNode::open(&self.dir(name), clock, Self::dyn_cold(&cold)).await?;
        cold.attach(&node)?;
        Ok(Dev {
            name: name.into(),
            node,
            cold,
        })
    }

    /// A space with `n` devices, all synced.
    pub async fn space(&self, n: usize) -> anyhow::Result<Vec<Dev>> {
        let mut out = vec![self.create("d0").await?];
        for i in 1..n.max(1) {
            let d = self.join(&format!("d{i}"), &out[0]).await?;
            out.push(d);
        }
        for d in &out {
            d.sync().await?;
        }
        Ok(out)
    }

    /// Delete a device's directory (a lost or wiped PC). Stop its background loop first.
    pub fn wipe(&self, dev: Dev) -> anyhow::Result<()> {
        dev.node.shutdown();
        let dir = self.dir(&dev.name);
        drop(dev);
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// A sender listed by `member` for `kinds`.
    pub async fn sender(&self, member: &DeviceNode, kinds: &[&str]) -> anyhow::Result<Sender> {
        let s = Sender::generate();
        let kinds: Vec<String> = kinds.iter().map(|k| k.to_string()).collect();
        member
            .add_sender(s.public(), &kinds, Quota::default())
            .await?;
        Ok(s)
    }

    /// `sender` delivers one item through relay `relay`, as a booking fetcher does.
    pub async fn deliver(
        &self,
        relay: usize,
        space: &SpaceId,
        sender: &Sender,
        kind: &str,
        payload: &[u8],
    ) -> anyhow::Result<DeliveryOut> {
        deliver_via(
            &self.relays[relay].url,
            space,
            sender,
            kind,
            payload,
            self.now(),
        )
        .await
    }

    /// Every directory a network party or the platform wrote to: relays, coordinator, storage
    /// nodes, gate, escrow, the desk's index. Not the devices.
    pub fn service_dirs(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self.relays.iter().map(|r| r.dir.clone()).collect();
        out.push(self.net.coord.dir.clone());
        out.extend(self.net.nodes().map(|n| n.data_dir().to_path_buf()));
        out.push(self.tmp.path().join("platform"));
        out.push(self.tmp.path().join("escrow"));
        out
    }
}

/// Seal `payload` to the space's current box key and post it to the inbox at `relay_url`, as
/// a listed sender. Returns the relay's answer (with its signed receipt).
pub async fn deliver_via(
    relay_url: &str,
    space: &SpaceId,
    sender: &Sender,
    kind: &str,
    payload: &[u8],
    now: u64,
) -> anyhow::Result<DeliveryOut> {
    let c = haystash_relay::RelayClient::new(relay_url);
    // The box key comes from the member line the client verifies, never from `/box` alone.
    let view = c.view(space).await?;
    let claim = sender.deliver_in(&view, DeliveryId::random(), kind, payload, now)?;
    let s = c.login(space, sender, now).await?;
    Ok(s.deliver(&claim).await?)
}

/// Every file under `dir`, recursively.
pub fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(all_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// Where `marker` appears in the files under `dirs`: raw, base64 (standard and url-safe, at
/// each of the three alignments) and hex (both cases).
pub fn find_marker(dirs: &[PathBuf], marker: &str) -> Vec<(PathBuf, &'static str)> {
    let needles = marker_forms(marker);
    let mut hits = vec![];
    for d in dirs {
        for f in all_files(d) {
            let Ok(bytes) = std::fs::read(&f) else {
                continue;
            };
            for (form, n) in &needles {
                if contains(&bytes, n) {
                    hits.push((f.clone(), *form));
                }
            }
        }
    }
    hits
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// The byte strings that would betray `marker`.
pub fn marker_forms(marker: &str) -> Vec<(&'static str, Vec<u8>)> {
    let m = marker.as_bytes();
    let mut out = vec![("raw", m.to_vec())];
    let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
    out.push(("hex", hex.clone().into_bytes()));
    out.push(("hex", hex.to_uppercase().into_bytes()));
    // A base64 encoding of a longer text containing the marker contains, for one of three
    // alignments, the encoding of the marker with its partial edge characters dropped.
    for pad in 0..3usize {
        let mut padded = vec![0u8; pad];
        padded.extend_from_slice(m);
        for (name, url) in [("base64", false), ("base64url", true)] {
            let enc = b64_any(&padded, url);
            // Drop the characters touched by the padding bytes and the last partial group.
            let start = (pad * 8).div_ceil(6);
            let end = (padded.len() * 8) / 6;
            if end > start + 4 {
                out.push((name, enc.as_bytes()[start..end].to_vec()));
            }
        }
    }
    out
}

fn b64_any(bytes: &[u8], url: bool) -> String {
    let alphabet: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_forms_find_the_marker_inside_longer_base64() {
        let marker = "GUEST-MARKER-7f3a9";
        let forms = marker_forms(marker);
        for prefix in ["", "a", "ab", "abc", "{\"name\":\""] {
            let text = format!("{prefix}{marker} and more");
            for url in [false, true] {
                let enc = b64_any(text.as_bytes(), url);
                assert!(
                    forms.iter().any(|(_, n)| contains(enc.as_bytes(), n)),
                    "{prefix:?} {url}"
                );
            }
            let hex: String = text.bytes().map(|b| format!("{b:02x}")).collect();
            assert!(forms.iter().any(|(_, n)| contains(hex.as_bytes(), n)));
        }
        assert!(!forms
            .iter()
            .any(|(_, n)| contains(b"nothing to see here at all", n)));
    }
}
