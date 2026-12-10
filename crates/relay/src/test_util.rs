//! Test harness for this crate and later ones: a relay in-process on a random local port, with a
//! temporary data directory and a [`ManualClock`]; two peered relays; a space with N member
//! devices and a listed sender, published to a relay.

use crate::client::{RelayClient, SpaceSession};
use crate::clock::ManualClock;
use crate::relay::{Config, Peer, Relay};
use haystash_core::crypto::{self, SigningKey};
use haystash_core::Claim;
use haystash_space::change::{change_aad, ChangeBody, CHANGE_V, KIND_CHANGE};
use haystash_space::hlc::Hlc;
use haystash_space::ids::{ChangeId, SpaceId};
use haystash_space::inbox::Quota;
use haystash_space::member::{Device, DeviceKeys};
use haystash_space::{Genesis, MemberView, Sender};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// A fixed start time (2027), so tests never depend on the real clock.
pub const T0: u64 = 1_800_000_000_000;
pub const MINUTE: u64 = 60_000;
pub const DAY: u64 = 86_400_000;

/// How a test relay is set up.
pub struct Options {
    /// Reuse a data directory (restart); a fresh temporary one if `None`.
    pub dir: Option<PathBuf>,
    pub clock: Option<ManualClock>,
    pub key_seed: Option<[u8; 32]>,
    pub peers: Vec<Peer>,
    pub member_writes: bool,
    /// Run the background replicator (every 100 ms). Tests may also call `replicate_once`.
    pub background: bool,
    pub listener: Option<tokio::net::TcpListener>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            dir: None,
            clock: None,
            key_seed: None,
            peers: vec![],
            member_writes: true,
            background: false,
            listener: None,
        }
    }
}

/// A running relay.
pub struct TestRelay {
    pub relay: Relay,
    pub url: String,
    pub clock: ManualClock,
    /// The relay key's seed (to restart with the same key).
    pub key_seed: [u8; 32],
    /// The operator key the relay accepts for metering.
    pub operator: SigningKey,
    pub dir: PathBuf,
    _tmp: Option<Arc<tempfile::TempDir>>,
    peers: Vec<Peer>,
    member_writes: bool,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: Option<tokio::task::JoinHandle<()>>,
    background: Option<tokio::task::JoinHandle<()>>,
}

const OPERATOR_SEED: [u8; 32] = [7; 32];

impl TestRelay {
    /// A fresh relay at [`T0`].
    pub async fn start() -> TestRelay {
        Self::start_with(Options::default()).await
    }

    pub async fn start_with(o: Options) -> TestRelay {
        let (dir, tmp) = match o.dir {
            Some(d) => (d, None),
            None => {
                let t = tempfile::tempdir().expect("temp dir");
                (t.path().to_path_buf(), Some(Arc::new(t)))
            }
        };
        let clock = o.clock.unwrap_or_else(|| ManualClock::new(T0));
        let key_seed = o.key_seed.unwrap_or_else(crypto::random);
        let operator = SigningKey::from_seed(&OPERATOR_SEED);
        let mut cfg = Config::new(&dir, SigningKey::from_seed(&key_seed));
        cfg.operators = vec![operator.public().to_vec()];
        cfg.peers = o.peers.clone();
        cfg.member_writes = o.member_writes;
        cfg.replicate_every = Duration::from_millis(100);
        let relay = Relay::new(cfg, Arc::new(clock.clone())).expect("relay starts");
        let listener = match o.listener {
            Some(l) => l,
            None => tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind"),
        };
        let url = format!("http://{}", listener.local_addr().expect("addr"));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let r = relay.clone();
        let server = tokio::spawn(async move {
            let _ = crate::server::serve(r, listener, async {
                let _ = rx.await;
            })
            .await;
        });
        let background = o.background.then(|| relay.spawn_background());
        TestRelay {
            relay,
            url,
            clock,
            key_seed,
            operator,
            dir,
            _tmp: tmp,
            peers: o.peers,
            member_writes: o.member_writes,
            stop: Some(tx),
            server: Some(server),
            background,
        }
    }

    pub fn client(&self) -> RelayClient {
        RelayClient::new(&self.url)
    }

    pub fn now(&self) -> u64 {
        self.clock.now()
    }

    /// Stop serving (the data directory stays).
    pub async fn stop(&mut self) {
        if let Some(b) = self.background.take() {
            b.abort();
        }
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(s) = self.server.take() {
            let _ = tokio::time::timeout(Duration::from_secs(5), s).await;
        }
    }

    /// Stop, then start again on the same directory, key and clock (a new port).
    pub async fn restart(mut self) -> TestRelay {
        self.stop().await;
        let tmp = self._tmp.take();
        let mut r = TestRelay::start_with(Options {
            dir: Some(self.dir.clone()),
            clock: Some(self.clock.clone()),
            key_seed: Some(self.key_seed),
            peers: self.peers.clone(),
            member_writes: self.member_writes,
            ..Default::default()
        })
        .await;
        r._tmp = tmp;
        r
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        if let Some(b) = self.background.take() {
            b.abort();
        }
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

/// Two relays that copy to each other, sharing one manual clock. The first holds the member
/// line; the second only copies member entries. Neither runs the background replicator: call
/// `relay.replicate_once().await` (or pass `background` yourself with [`start_pair_with`]).
pub async fn start_pair() -> (TestRelay, TestRelay) {
    start_pair_with(false).await
}

pub async fn start_pair_with(background: bool) -> (TestRelay, TestRelay) {
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (u1, u2) = (
        format!("http://{}", l1.local_addr().unwrap()),
        format!("http://{}", l2.local_addr().unwrap()),
    );
    let (s1, s2) = (crypto::random::<32>(), crypto::random::<32>());
    let id = |s: &[u8; 32]| crypto::key_id(SigningKey::from_seed(s).public());
    let clock = ManualClock::new(T0);
    let r1 = TestRelay::start_with(Options {
        clock: Some(clock.clone()),
        key_seed: Some(s1),
        peers: vec![Peer {
            url: u2.clone(),
            id: id(&s2),
        }],
        background,
        listener: Some(l1),
        ..Default::default()
    })
    .await;
    let r2 = TestRelay::start_with(Options {
        clock: Some(clock),
        key_seed: Some(s2),
        peers: vec![Peer {
            url: u1,
            id: id(&s1),
        }],
        member_writes: false,
        background,
        listener: Some(l2),
        ..Default::default()
    })
    .await;
    (r1, r2)
}

/// A space published to a relay: devices `[0]` (the creator) .. `[n-1]`, and one sender listed
/// for delivery kind `"booking"`.
pub struct TestSpace {
    pub genesis: Genesis,
    pub entries: Vec<Claim>,
    pub devices: Vec<Device>,
    pub sender: Sender,
    pub quota: Quota,
}

impl TestSpace {
    pub fn space(&self) -> SpaceId {
        self.devices[0].space().clone()
    }
    pub fn view(&self) -> MemberView {
        haystash_space::resolve(&self.genesis, &self.entries).expect("view")
    }
    /// Log device `i` in.
    pub async fn login(&self, relay: &TestRelay, i: usize) -> SpaceSession {
        relay
            .client()
            .login(&self.space(), &self.devices[i], relay.now())
            .await
            .expect("device login")
    }
    pub async fn login_sender(&self, relay: &TestRelay) -> SpaceSession {
        relay
            .client()
            .login(&self.space(), &self.sender, relay.now())
            .await
            .expect("sender login")
    }
    /// Sign a member entry with device `i` on the current view, push it, and take it locally.
    pub async fn publish_entry(
        &mut self,
        relay: &TestRelay,
        i: usize,
        make: impl FnOnce(&mut Device, &MemberView, u64) -> Claim,
    ) -> MemberView {
        let view = self.view();
        let e = make(&mut self.devices[i], &view, relay.now());
        let s = self.login(relay, i).await;
        s.push_members(std::slice::from_ref(&e))
            .await
            .expect("entry accepted");
        self.entries.push(e);
        let v = self.view();
        for d in &mut self.devices {
            let _ = d.absorb(&v);
        }
        v
    }
}

impl TestSpace {
    /// Sign several member entries at once with device `i` (a `[revoke, rekey]` pair), push them
    /// together, and take them locally.
    pub async fn publish_entries<const N: usize>(
        &mut self,
        relay: &TestRelay,
        i: usize,
        make: impl FnOnce(&mut Device, &MemberView, u64) -> [Claim; N],
    ) -> MemberView {
        let view = self.view();
        let es = make(&mut self.devices[i], &view, relay.now());
        let s = self.login(relay, i).await;
        s.push_members(&es).await.expect("entries accepted");
        self.entries.extend(es);
        let v = self.view();
        for d in &mut self.devices {
            let _ = d.absorb(&v);
        }
        v
    }
}

/// Create a space with `n` devices (at least 1) and a sender, publish genesis and every member
/// entry to `relay` (one at a time, on the member line), at the relay's clock.
pub async fn make_space(relay: &TestRelay, n: usize, quota: Quota) -> TestSpace {
    let now = relay.now();
    let (a, genesis) =
        Device::create_space(DeviceKeys::generate(), "eu", "0.1.0", now).expect("space");
    let c = relay.client();
    c.publish_genesis(&genesis).await.expect("genesis");
    let mut ts = TestSpace {
        genesis,
        entries: vec![],
        devices: vec![a],
        sender: Sender::generate(),
        quota: quota.clone(),
    };
    for _ in 1..n.max(1) {
        let keys = DeviceKeys::generate();
        let (sp, bp) = (keys.sign.public().to_vec(), keys.boxk.public().to_vec());
        let v = ts
            .publish_entry(relay, 0, |d, v, now| {
                d.add_device(v, &sp, &bp, now).expect("add")
            })
            .await;
        ts.devices.push(Device::join(keys, &v).expect("join"));
    }
    let sp = ts.sender.public().to_vec();
    ts.publish_entry(relay, 0, |d, v, now| {
        d.add_sender(v, &sp, &["booking"], quota, now)
            .expect("sender")
    })
    .await;
    ts
}

/// A change envelope signed by `keys` with any seq / prev / clock and a random ciphertext (a
/// relay cannot tell; for refusal tests).
pub fn forge_change(
    keys: &DeviceKeys,
    view: &MemberView,
    seq: u64,
    prev: Option<ChangeId>,
    hlc: Hlc,
) -> Claim {
    let device = keys.id();
    let _ = change_aad(&view.space, &device, seq, hlc, view.epoch);
    let body = ChangeBody {
        v: CHANGE_V,
        space: view.space.clone(),
        device,
        seq,
        prev,
        hlc,
        epoch: view.epoch,
        member_head: view.head(),
        iv: crypto::random::<12>().to_vec(),
        ct: crypto::random::<64>().to_vec(),
    };
    Claim::sign(&keys.sign, KIND_CHANGE, &body)
}

/// Copy a directory tree (to keep an old copy of a relay's data, for rollback tests).
pub fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let target = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &target)?;
        } else {
            std::fs::copy(e.path(), target)?;
        }
    }
    Ok(())
}

/// Every file under `dir` (for scanning a relay's data for plaintext).
pub fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(all_files(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
