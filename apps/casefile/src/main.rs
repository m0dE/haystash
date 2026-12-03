//! `casefile [--port 7300] [--web <repo root>] [--data ./.haystash] [--no-demo]
//!           [--node-ports 7311,7312,7313]                 (start a local devnet), or
//!           [--network network.json] [--listen 127.0.0.1] (use a hosted network)
//!           [--trust-forwarded]  (behind a reverse proxy that sets x-forwarded-for)`
//!
//! `network.json` is the network's public registry: `{"nodes": [{"url", "key"}], "replicas",
//! "epoch_seed"}` (see `deploy/digitalocean`).

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = arg(&args, "--port")
        .or_else(|| std::env::var("PORT").ok())
        .and_then(|p| p.parse().ok())
        .unwrap_or(7300);
    let node_ports: Vec<u16> = arg(&args, "--node-ports")
        .unwrap_or_else(|| "7311,7312,7313,7314,7315".into())
        .split(',')
        .filter_map(|p| p.trim().parse().ok())
        .collect();
    // The repository root: the server hosts the site, docs, todo example, SDK and this app.
    let web_dir = arg(&args, "--web")
        .map(Into::into)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let mut cfg = casefile::Config::new(
        arg(&args, "--data").unwrap_or_else(|| ".data".into()),
        format!("0.0.0.0:{port}").parse().unwrap(),
        node_ports,
        web_dir,
    );
    cfg.admin_token = std::env::var("CASEFILE_ADMIN_TOKEN").ok();
    cfg.demo = !args.iter().any(|a| a == "--no-demo");
    cfg.replicas = arg(&args, "--replicas")
        .and_then(|r| r.parse().ok())
        .unwrap_or(3);
    if let Some(path) = arg(&args, "--network") {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            eprintln!("Can't read the network registry {path}: {e}");
            std::process::exit(1)
        });
        cfg.hosted = Some(serde_json::from_str(&text).unwrap_or_else(|e| {
            eprintln!("{path} isn't a valid registry: {e}");
            std::process::exit(1)
        }));
        cfg.probe_every = 60; // real nodes: a light, steady audit load
    }
    cfg.trust_forwarded = args.iter().any(|a| a == "--trust-forwarded");
    if let Some(host) = arg(&args, "--listen") {
        cfg.listen = format!("{host}:{port}").parse().unwrap_or_else(|_| {
            eprintln!("--listen takes an IP address");
            std::process::exit(1)
        });
    }
    let run = casefile::start(cfg).await.unwrap_or_else(|e| {
        eprintln!("Casefile could not start: {e}");
        std::process::exit(1)
    });
    tracing::info!(
        "Casefile is running at {} (nodes: {})",
        run.base_url.replace("0.0.0.0", "localhost"),
        run.node_urls.join(", ")
    );
    tracing::info!("Site: http://localhost:{port}/   Todo: http://localhost:{port}/todo/   Casefile: http://localhost:{port}/casefile/   Console: http://localhost:{port}/casefile/admin");
    tokio::signal::ctrl_c().await.ok();
}
