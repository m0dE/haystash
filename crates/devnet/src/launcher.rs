//! The same set of services as [`crate::Devnet`], as real listening services on fixed ports of
//! 127.0.0.1 with the machine's clock: two peered relays, a coordinator with anchors (several
//! operators) and light nodes (several platforms), a gate and a recovery escrow. For
//! `scripts/net-dev.sh` and for trying the network by hand.
//!
//! Ports (from `base`, default 7700): relays `base+1`, `base+2`; coordinator `base+10`; gate
//! `base+11`; escrow `base+12`; anchors from `base+20`. Platform keys are written to
//! `<data>/plat-<i>.key` (base64url seed) so a platform backend (the demo PMS) can sign grants
//! and vouch as that platform; `<data>/net.json` lists every URL.

use haystash_coordinator::types::{AddGroup, GroupKind};
use haystash_coordinator::{api, Coordinator, CoordinatorConfig};
use haystash_core::crypto::{self, SigningKey};
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_device::gate::{GateService, Mode, RECOVERY_DELAY_MS};
use haystash_node::uplink::Uplink;
use haystash_node::{Caps, NodeCore, NodeSettings, SharedClock, SystemClock};
use haystash_pieces::registry::NodeKind;
use haystash_pieces::Bytes;
use haystash_relay::{Config, Peer, Relay};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

#[derive(Clone, Debug)]
pub struct LaunchConfig {
    pub data: PathBuf,
    pub base_port: u16,
    pub epoch_secs: u64,
    pub operators: usize,
    pub anchors_per_operator: usize,
    pub platforms: usize,
    pub lights_per_platform: usize,
}

impl Default for LaunchConfig {
    fn default() -> Self {
        LaunchConfig {
            data: PathBuf::from(".net-dev/devnet"),
            base_port: 7700,
            epoch_secs: 60,
            operators: 4,
            anchors_per_operator: 3,
            platforms: 4,
            lights_per_platform: 5,
        }
    }
}

/// What is running.
pub struct Launched {
    pub relays: Vec<String>,
    pub coordinator: String,
    pub gate: String,
    pub escrow: String,
    pub anchors: Vec<String>,
    pub lights: usize,
    pub platforms: Vec<String>,
    tasks: Vec<JoinHandle<()>>,
}

impl Launched {
    pub fn describe(&self) -> String {
        let mut s = String::from("haystash devnet (prototype, local only, not audited)\n");
        for (i, r) in self.relays.iter().enumerate() {
            s += &format!(
                "  relay {}        {r}{}\n",
                i + 1,
                if i == 0 { "  (member relay)" } else { "" }
            );
        }
        s += &format!("  coordinator    {}\n", self.coordinator);
        s += &format!("  gate           {}\n", self.gate);
        s += &format!("  escrow         {}\n", self.escrow);
        s += &format!(
            "  storage nodes  {} anchors ({} .. {}), {} light nodes (no ports)\n",
            self.anchors.len(),
            self.anchors.first().map(String::as_str).unwrap_or("-"),
            self.anchors.last().map(String::as_str).unwrap_or("-"),
            self.lights
        );
        s += &format!("  platforms      {}\n", self.platforms.join(", "));
        s
    }

    pub fn stop(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

/// A 32-byte seed kept in `path` (base64url), made on first use.
pub fn seed_file(path: &Path) -> anyhow::Result<[u8; 32]> {
    if let Ok(s) = std::fs::read_to_string(path) {
        return Ok(unb64_fixed(s.trim())?);
    }
    let s = crypto::random::<32>();
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(path, b64(&s))?;
    Ok(s)
}

/// The gate's and the escrow's enrolment token, kept in `path` (`<data>/enroll.token`) so a
/// platform backend and devices can be given it.
pub fn enroll_token(path: &Path) -> anyhow::Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        if !t.trim().is_empty() {
            return Ok(t.trim().to_string());
        }
    }
    let t = b64(&crypto::random::<24>());
    std::fs::write(path, &t)?;
    Ok(t)
}

async fn bind(port: u16) -> anyhow::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|e| anyhow::anyhow!("127.0.0.1:{port}: {e}"))
}

pub async fn launch(cfg: &LaunchConfig) -> anyhow::Result<Launched> {
    haystash_core::tls::install_provider();
    std::fs::create_dir_all(&cfg.data)?;
    let url = |p: u16| format!("http://127.0.0.1:{p}");
    let mut tasks = vec![];

    // Relays.
    let ports = [cfg.base_port + 1, cfg.base_port + 2];
    let seeds = [
        seed_file(&cfg.data.join("relay-1/relay.key"))?,
        seed_file(&cfg.data.join("relay-2/relay.key"))?,
    ];
    for i in 0..2 {
        let j = 1 - i;
        let mut rc = Config::new(
            cfg.data.join(format!("relay-{}", i + 1)),
            SigningKey::from_seed(&seeds[i]),
        );
        rc.peers = vec![Peer {
            url: url(ports[j]),
            id: crypto::key_id(SigningKey::from_seed(&seeds[j]).public()),
        }];
        rc.member_writes = i == 0;
        rc.replicate_every = Duration::from_millis(500);
        let relay = Relay::new(rc, Arc::new(haystash_relay::SystemClock))?;
        let l = bind(ports[i]).await?;
        tasks.push(relay.spawn_background());
        tasks.push(tokio::spawn(async move {
            let _ = haystash_relay::server::serve(relay, l, std::future::pending()).await;
        }));
    }

    // Coordinator: epoch 0 ends three seconds from now, so the nodes registered below are in
    // the node list of epoch 1 almost at once.
    let cdir = cfg.data.join("coordinator");
    let fresh = !cdir.exists();
    std::fs::create_dir_all(&cdir)?;
    let clock: SharedClock = Arc::new(SystemClock);
    let epoch_ms = cfg.epoch_secs.max(5) * 1000;
    let mut ccfg = CoordinatorConfig {
        epoch_ms,
        ..CoordinatorConfig::default()
    };
    if fresh {
        ccfg.genesis_ms = Some(clock.now_ms() + 3_000 - epoch_ms);
    }
    let coord = Coordinator::open(&cdir, ccfg, clock.clone())?;
    let cport = cfg.base_port + 10;
    let l = bind(cport).await?;
    let c2 = coord.clone();
    tasks.push(tokio::spawn(async move {
        let _ = api::serve(c2, l, std::future::pending()).await;
    }));
    let ticker = coord.clone();
    tasks.push(tokio::spawn(async move {
        loop {
            if let Err(e) = ticker.tick().await {
                tracing::warn!("tick: {e}");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }));
    let curl = url(cport);

    // Groups.
    let mut groups = vec![];
    for (prefix, n, kind) in [
        ("op", cfg.operators, GroupKind::Operator),
        ("plat", cfg.platforms, GroupKind::Platform),
    ] {
        for i in 0..n {
            let id = format!("{prefix}-{i}");
            let key = SigningKey::from_seed(&seed_file(&cfg.data.join(format!("{id}.key")))?);
            let _ = coord.add_group(&AddGroup {
                id: id.clone(),
                kind,
                key: Bytes(key.public().to_vec()),
            });
            groups.push((id, key, kind));
        }
    }

    // Storage nodes.
    let mut anchors = vec![];
    let mut lights = 0;
    let mut n = 0usize;
    let mut aport = cfg.base_port + 20;
    for (gid, gkey, kind) in &groups {
        let count = match kind {
            GroupKind::Operator => cfg.anchors_per_operator,
            GroupKind::Platform => cfg.lights_per_platform,
        };
        for j in 0..count {
            let is_anchor = *kind == GroupKind::Operator;
            let dir = cfg
                .data
                .join(if is_anchor { "anchors" } else { "lights" })
                .join(format!("{gid}-{j}"));
            std::fs::create_dir_all(&dir)?;
            let settings = NodeSettings {
                data_dir: dir,
                kind: if is_anchor {
                    NodeKind::Anchor
                } else {
                    NodeKind::Light
                },
                group: gid.clone(),
                isp: format!("isp-{}", n % 8),
                site: (!is_anchor).then(|| format!("site-{gid}-{j}")),
                region: "eu".into(),
                version: haystash_node::core::VERSION.into(),
                caps: if is_anchor { Caps::ANCHOR } else { Caps::LIGHT },
                key_seed: None,
            };
            n += 1;
            let core = Arc::new(NodeCore::open(&settings, clock.clone())?);
            let uplink = Uplink::new(&curl);
            let vouch = core.vouch_body().sign(gkey);
            if is_anchor {
                let l = bind(aport).await?;
                let aurl = url(aport);
                aport += 1;
                let c = core.clone();
                tasks.push(tokio::spawn(async move {
                    let _ = haystash_node::anchor::serve(c, l).await;
                }));
                haystash_node::light::connect(&core, &uplink, vouch, Some(aurl.clone()), None)
                    .await
                    .map_err(|e| anyhow::anyhow!("anchor registration: {e}"))?;
                anchors.push(aurl);
            } else {
                haystash_node::light::connect(&core, &uplink, vouch, None, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("light registration: {e}"))?;
                let ln = Arc::new(haystash_node::light::LightNode::new(core, uplink));
                tasks.push(tokio::spawn(ln.run(Duration::from_secs(1))));
                lights += 1;
            }
        }
    }

    // Gate and escrow.
    let rclock: Arc<dyn haystash_relay::clock::Clock> = Arc::new(haystash_relay::SystemClock);
    let enroll = enroll_token(&cfg.data.join("enroll.token"))?;
    let gate = GateService::new(
        Mode::Gate,
        rclock.clone(),
        Some(&cfg.data.join("gate.sqlite")),
    )?
    .with_tokens(Some(enroll.clone()), None);
    let escrow = GateService::new(
        Mode::Escrow {
            delay_ms: RECOVERY_DELAY_MS,
        },
        rclock,
        Some(&cfg.data.join("escrow.sqlite")),
    )?
    .with_tokens(Some(enroll.clone()), None);
    let (gport, eport) = (cfg.base_port + 11, cfg.base_port + 12);
    for (svc, port) in [(gate, gport), (escrow, eport)] {
        let l = bind(port).await?;
        tasks.push(tokio::spawn(async move {
            let _ = axum::serve(l, svc.router()).await;
        }));
    }

    // Wait until the node list holds the nodes (the first epoch after registration).
    let client = haystash_coordinator::client::CoordinatorClient::new(&curl);
    let deadline = std::time::Instant::now() + Duration::from_millis(epoch_ms + 10_000);
    loop {
        if let Ok(i) = client.info().await {
            if let Ok(l) = client.epoch_list(i.epoch).await {
                if l.list.entries.len() >= anchors.len() + lights {
                    break;
                }
            }
        }
        if std::time::Instant::now() > deadline {
            tracing::warn!("node list not complete yet; continuing");
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let launched = Launched {
        relays: ports.iter().map(|p| url(*p)).collect(),
        coordinator: curl,
        gate: url(gport),
        escrow: url(eport),
        anchors,
        lights,
        platforms: groups
            .iter()
            .filter(|g| g.2 == GroupKind::Platform)
            .map(|g| g.0.clone())
            .collect(),
        tasks,
    };
    std::fs::write(
        cfg.data.join("net.json"),
        serde_json::to_vec_pretty(&json!({
            "relays": launched.relays,
            "coordinator": launched.coordinator,
            "gate": launched.gate,
            "escrow": launched.escrow,
            "enroll_token_file": cfg.data.join("enroll.token"),
            "anchors": launched.anchors,
            "platforms": launched.platforms,
            "platform_keys": launched.platforms.iter().map(|p| cfg.data.join(format!("{p}.key"))).collect::<Vec<_>>(),
        }))?,
    )?;
    Ok(launched)
}
