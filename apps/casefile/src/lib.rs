//! # Casefile — a demo SaaS on Haystash
//!
//! A case-management app for small professional firms (law, therapy, accounting).
//! The platform backend here only knows *who* (accounts, devices, workspace membership);
//! everything *what* (cases, notes, client details) is encrypted on users' devices and
//! stored on Haystash nodes as ciphertext.
//!
//! It runs either against a local devnet it starts itself (one command, everything on one
//! machine), or against a hosted network of independent nodes given by their registry. In the
//! hosted case the platform has no access to the nodes at all: it is one more client.

pub mod api;
pub mod devnet;
pub mod prober;
pub mod seed;

use haystash_core::crypto::{self, BoxKey};
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_gate::{Gate, GateConfig};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    /// Ports for the local nodes (0 = pick free ports).
    pub node_ports: Vec<u16>,
    pub admin_token: Option<String>,
    /// Seed demo users/workspace on first start and expose dev endpoints (breach sim, node control).
    pub demo: bool,
    /// Repository root: static files are served from apps/site, apps/todo, apps/casefile/web and packages/haystash-js.
    pub web_dir: PathBuf,
    /// Copies kept of each stream (rendezvous placement across the nodes).
    pub replicas: usize,
    /// Node limits (rate limits, quotas). `None` = sensible devnet defaults.
    pub node_limits: Option<haystash_node::Limits>,
    /// Per-IP request rate for the gate (0 = off).
    pub gate_rate: f64,
    /// Use an existing network (its registry: `{nodes: [{url, key}], replicas, epoch_seed}`)
    /// instead of starting a local devnet. `node_ports` and `node_limits` are then unused.
    pub hosted: Option<serde_json::Value>,
    /// Seconds between storage-audit rounds (demo mode).
    pub probe_every: u64,
    /// Behind a reverse proxy: rate-limit by `x-forwarded-for`, not the proxy's address.
    pub trust_forwarded: bool,
}

impl Config {
    pub fn new(
        data_dir: impl Into<PathBuf>,
        listen: SocketAddr,
        node_ports: Vec<u16>,
        web_dir: impl Into<PathBuf>,
    ) -> Self {
        Config {
            data_dir: data_dir.into(),
            listen,
            node_ports,
            admin_token: None,
            demo: true,
            web_dir: web_dir.into(),
            replicas: 3,
            node_limits: None,
            gate_rate: 50.0,
            hosted: None,
            probe_every: 3,
            trust_forwarded: false,
        }
    }
}

pub struct AppState {
    pub gate: Arc<Gate>,
    pub db: Mutex<rusqlite::Connection>,
    /// The local devnet, when this process runs one. `None` on a hosted network.
    pub devnet: Option<tokio::sync::Mutex<devnet::Devnet>>,
    pub node_urls: Vec<String>,
    pub net: haystash_sdk::Network,
    pub registry: serde_json::Value,
    pub prober: Arc<prober::Prober>,
    pub replicas: usize,
    pub support: BoxKey,
    pub data_dir: PathBuf,
    pub admin_token: String,
    pub demo: bool,
    pub http: reqwest::Client,
}

pub struct Running {
    pub base_url: String,
    pub admin_token: String,
    pub node_urls: Vec<String>,
    pub state: Arc<AppState>,
    server: tokio::task::JoinHandle<()>,
}

impl Running {
    fn local(&self) -> &tokio::sync::Mutex<devnet::Devnet> {
        self.state
            .devnet
            .as_ref()
            .expect("node control needs the local devnet")
    }
    pub async fn stop_node(&self, i: usize) {
        self.local().lock().await.stop(i);
    }
    pub async fn start_node(&self, i: usize) -> std::io::Result<()> {
        self.local().lock().await.start(i).await
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.server.abort();
    }
}

fn load_or_create_secret(path: &Path) -> std::io::Result<[u8; 32]> {
    if let Ok(s) = std::fs::read_to_string(path) {
        if let Ok(k) = unb64_fixed::<32>(s.trim()) {
            return Ok(k);
        }
    }
    let k = crypto::random::<32>();
    std::fs::write(path, b64(&k))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(k)
}

pub async fn start(cfg: Config) -> std::io::Result<Running> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let master = load_or_create_secret(&cfg.data_dir.join("gate.master.key"))?;
    let support = BoxKey::from_seed(&load_or_create_secret(&cfg.data_dir.join("support.key"))?);
    let admin_token = match &cfg.admin_token {
        Some(t) => t.clone(),
        None => b64(&load_or_create_secret(&cfg.data_dir.join("admin.token"))?[..18]),
    };
    let (devnet, registry) = match &cfg.hosted {
        Some(registry) => (None, registry.clone()),
        None => {
            let limits = cfg.node_limits.clone().unwrap_or(haystash_node::Limits {
                rate_per_sec: 2000.0,
                burst: 4000.0,
                trust_forwarded: true,
                ..Default::default()
            });
            let mut net = devnet::Devnet::new(
                &cfg.data_dir,
                &cfg.node_ports,
                &master,
                cfg.replicas.min(cfg.node_ports.len()),
                limits,
            )?;
            net.start_all().await?;
            let registry = net.registry(&net.urls());
            (Some(tokio::sync::Mutex::new(net)), registry)
        }
    };
    let node_urls: Vec<String> = registry["nodes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            n["url"]
                .as_str()
                .map(|u| u.trim_end_matches('/').to_string())
        })
        .collect();
    let gate = Gate::open(GateConfig {
        db_path: cfg.data_dir.join("gate.db"),
        master_key: master,
        admin_token: admin_token.clone(),
        services: vec![("support".into(), support.public().to_vec())],
        witnesses: node_urls.clone(),
        rate_per_sec: cfg.gate_rate,
        trust_forwarded: cfg.trust_forwarded,
        max_deletes_ceiling: 20,
    })
    .map_err(std::io::Error::other)?;
    gate.sync_witnesses().await;
    let client_net = haystash_sdk::Network::from_registry(
        &registry,
        haystash_sdk::transport::native::Native::new(std::time::Duration::from_secs(10)),
    )
    .map_err(std::io::Error::other)?;
    let prober = Arc::new(prober::Prober::new(client_net.clone()));

    let db =
        rusqlite::Connection::open(cfg.data_dir.join("app.db")).map_err(std::io::Error::other)?;
    haystash_node::store::schema_guard(&db, 3, "Casefile").map_err(std::io::Error::other)?;
    api::migrate(&db).map_err(std::io::Error::other)?;
    let fresh: bool = db
        .query_row("SELECT COUNT(*) FROM workspaces", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(std::io::Error::other)?
        == 0;

    let replicas = registry["replicas"]
        .as_u64()
        .map_or(cfg.replicas, |r| r as usize)
        .min(node_urls.len());
    let state = Arc::new(AppState {
        gate,
        db: Mutex::new(db),
        devnet,
        node_urls: node_urls.clone(),
        net: client_net,
        registry,
        prober: prober.clone(),
        replicas,
        support,
        data_dir: cfg.data_dir.clone(),
        admin_token: admin_token.clone(),
        demo: cfg.demo,
        http: haystash_gate::tls::http_client_builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap(),
    });

    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    let addr = listener.local_addr()?;
    let app = api::router(state.clone(), &cfg.web_dir);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let base_url = format!("http://{addr}");
    let running = Running {
        base_url: base_url.clone(),
        admin_token,
        node_urls,
        state: state.clone(),
        server,
    };

    if cfg.demo && fresh {
        if let Err(e) = seed::seed(&running).await {
            tracing::error!("seeding demo data failed: {e}");
        }
    }
    if cfg.demo {
        prober
            .clone()
            .spawn(std::time::Duration::from_secs(cfg.probe_every));
    }
    Ok(running)
}
