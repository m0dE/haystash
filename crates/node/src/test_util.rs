//! Start nodes in-process for tests: an anchor on a random local port with a temporary data
//! directory, or a light node as a task polling a coordinator URL. [`TestNode`] can make a node
//! go dark, die, lose or corrupt a piece.

use crate::clock::{system, SharedClock};
use crate::core::{NodeCore, NodeSettings, VERSION};
use crate::light::{connect, LightNode};
use crate::store::Caps;
use crate::uplink::Uplink;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_pieces::registry::NodeKind;
use haystash_pieces::H32;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

/// Options for a test node.
#[derive(Clone)]
pub struct NodeOpts {
    /// Operator (anchor) or platform (light).
    pub group: String,
    pub isp: String,
    /// Light nodes: the customer site.
    pub site: Option<String>,
    pub region: String,
    pub caps: Option<Caps>,
    pub key_seed: Option<[u8; 32]>,
    pub version: String,
    pub clock: SharedClock,
    /// Light nodes: poll in the background at this interval (`None`: only on `poll_once`).
    pub poll_interval: Option<Duration>,
}

impl NodeOpts {
    pub fn new(group: &str) -> NodeOpts {
        NodeOpts {
            group: group.into(),
            isp: "isp-0".into(),
            site: None,
            region: "eu".into(),
            caps: None,
            key_seed: None,
            version: VERSION.into(),
            clock: system(),
            poll_interval: None,
        }
    }
}

pub struct TestNode {
    pub core: Arc<NodeCore>,
    /// Anchors only.
    pub url: Option<String>,
    pub light: Option<Arc<LightNode>>,
    task: Mutex<Option<JoinHandle<()>>>,
    _dir: tempfile::TempDir,
}

fn settings(dir: &Path, kind: NodeKind, o: &NodeOpts) -> NodeSettings {
    NodeSettings {
        data_dir: dir.into(),
        kind,
        group: o.group.clone(),
        isp: o.isp.clone(),
        site: if kind == NodeKind::Light {
            o.site.clone()
        } else {
            None
        },
        region: o.region.clone(),
        version: o.version.clone(),
        caps: o.caps.unwrap_or(if kind == NodeKind::Light {
            Caps::LIGHT
        } else {
            Caps::ANCHOR
        }),
        key_seed: o.key_seed,
    }
}

/// Sign the vouch for `core` with the platform or operator key.
pub fn vouch(core: &NodeCore, voucher: &SigningKey) -> Claim {
    core.vouch_body().sign(voucher)
}

/// Start an anchor on 127.0.0.1 with no coordinator (orders must be signed by `coordinator`).
pub async fn start_anchor_standalone(
    coordinator: VerifyKey,
    opts: NodeOpts,
) -> anyhow::Result<TestNode> {
    let dir = tempfile::tempdir()?;
    let core = Arc::new(NodeCore::open(
        &settings(dir.path(), NodeKind::Anchor, &opts),
        opts.clock.clone(),
    )?);
    core.set_coordinator_key(coordinator);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let c = core.clone();
    let task = tokio::spawn(async move {
        let _ = crate::anchor::serve(c, listener).await;
    });
    Ok(TestNode {
        core,
        url: Some(url),
        light: None,
        task: Mutex::new(Some(task)),
        _dir: dir,
    })
}

/// Start an anchor and register it with the coordinator at `coordinator_url`, vouched by the
/// operator key `voucher`.
pub async fn start_anchor(
    coordinator_url: &str,
    voucher: &SigningKey,
    opts: NodeOpts,
) -> anyhow::Result<TestNode> {
    let placeholder = VerifyKey::from_bytes(voucher.public())?;
    let node = start_anchor_standalone(placeholder, opts).await?;
    let uplink = Uplink::new(coordinator_url);
    connect(
        &node.core,
        &uplink,
        vouch(&node.core, voucher),
        node.url.clone(),
        None,
    )
    .await?;
    Ok(node)
}

/// Start a light node that registers with `coordinator_url` (vouched by the platform key
/// `voucher`) and then polls it. It never opens a listening socket.
pub async fn start_light(
    coordinator_url: &str,
    voucher: &SigningKey,
    opts: NodeOpts,
) -> anyhow::Result<TestNode> {
    let dir = tempfile::tempdir()?;
    let core = Arc::new(NodeCore::open(
        &settings(dir.path(), NodeKind::Light, &opts),
        opts.clock.clone(),
    )?);
    let uplink = Uplink::new(coordinator_url);
    connect(&core, &uplink, vouch(&core, voucher), None, None).await?;
    let light = Arc::new(LightNode::new(core.clone(), uplink));
    let task = opts
        .poll_interval
        .map(|iv| tokio::spawn(light.clone().run(iv)));
    Ok(TestNode {
        core,
        url: None,
        light: Some(light),
        task: Mutex::new(task),
        _dir: dir,
    })
}

impl TestNode {
    pub fn id(&self) -> &str {
        self.core.id()
    }
    pub fn kind(&self) -> NodeKind {
        self.core.record().kind
    }
    pub fn data_dir(&self) -> &Path {
        self.core.data_dir()
    }
    /// Stop answering anything (anchors return 503; light nodes stop polling).
    pub fn go_dark(&self) {
        self.core.set_dark(true);
    }
    /// [`go_dark`](Self::go_dark), then wait for a poll already on its way to finish. Without
    /// the wait, a light node's background poll can still land after the test has moved the
    /// clock, and the coordinator then rightly counts the node as seen an epoch later.
    pub async fn go_dark_and_wait(&self) {
        self.core.set_dark(true);
        if let Some(l) = &self.light {
            l.idle().await;
        }
    }
    pub fn wake(&self) {
        self.core.set_dark(false);
    }
    /// Gone for good: dark, and its server or poll task stopped.
    pub fn kill(&self) {
        self.core.set_dark(true);
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
    pub fn lose_piece(&self, blind: &H32, index: u16) -> bool {
        self.core.store().lose(blind, index)
    }
    pub fn corrupt_piece(&self, blind: &H32, index: u16) -> bool {
        self.core.store().corrupt(blind, index)
    }
    pub fn holds(&self, blind: &H32, index: u16) -> bool {
        self.core.store().descriptor(blind, index).is_some()
            && self
                .core
                .store()
                .read(blind, index)
                .ok()
                .flatten()
                .is_some()
    }
    /// Light nodes: poll now until there is no more work. Anchors: no-op.
    pub async fn poll_once(&self) -> usize {
        match &self.light {
            Some(l) => l.poll_once().await.unwrap_or(0),
            None => 0,
        }
    }
}

impl Drop for TestNode {
    fn drop(&mut self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }
}
