//! `haystash-node --name n1 --data ./node1 --listen 0.0.0.0:7401 --peers http://a:7402,http://b:7403 --cluster-token secret`

use std::time::Duration;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
        .or_else(|| {
            std::env::var(format!(
                "HAYSTASH_{}",
                name.trim_start_matches("--")
                    .to_uppercase()
                    .replace('-', "_")
            ))
            .ok()
        })
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("haystash-node --name <name> --data <dir> --listen <addr:port> [--peers <url,url>] [--cluster-token <secret>]\n          [--registry <id,id,...> --replicas 3 --epoch-seed <seed>] [--tls-cert <pem> --tls-key <pem>]\n          [--rate <req/s per IP>] [--rate-exempt <ip,ip>] [--max-stream-mb 512] [--trust-forwarded]\nEvery flag can also be set as an env var: HAYSTASH_<FLAG>, e.g. HAYSTASH_PEERS, HAYSTASH_CLUSTER_TOKEN.");
        return;
    }
    let listen = arg(&args, "--listen")
        .unwrap_or_else(|| "127.0.0.1:7401".into())
        .parse()
        .expect("--listen must be host:port");
    let mut cfg = haystash_node::NodeConfig::new(
        &arg(&args, "--name").unwrap_or_else(|| "node".into()),
        arg(&args, "--data").unwrap_or_else(|| "./haystash-node".into()),
        listen,
    );
    let list = |v: Option<String>| {
        v.map(|p| {
            p.split(',')
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
    };
    cfg.peers = list(arg(&args, "--peers"));
    cfg.registry = list(arg(&args, "--registry"));
    cfg.cluster_token = arg(&args, "--cluster-token");
    cfg.gossip_interval = Duration::from_millis(500);
    cfg.replicas = arg(&args, "--replicas")
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX);
    cfg.epoch_seed = arg(&args, "--epoch-seed").unwrap_or_default();
    if let (Some(c), Some(k)) = (arg(&args, "--tls-cert"), arg(&args, "--tls-key")) {
        cfg.tls = Some((c.into(), k.into()));
    }
    if let Some(r) = arg(&args, "--rate").and_then(|v| v.parse().ok()) {
        cfg.limits.rate_per_sec = r;
        cfg.limits.burst = r * 3.0;
    }
    if let Some(q) = arg(&args, "--max-stream-mb").and_then(|v| v.parse::<i64>().ok()) {
        cfg.limits.max_stream_bytes = q << 20;
    }
    cfg.limits.trust_forwarded = args.iter().any(|a| a == "--trust-forwarded");
    cfg.limits.exempt = list(arg(&args, "--rate-exempt"))
        .iter()
        .map(|ip| {
            ip.parse()
                .expect("--rate-exempt takes comma-separated IP addresses")
        })
        .collect();
    let h = haystash_node::start(cfg).await.unwrap_or_else(|e| {
        eprintln!("haystash-node could not start: {e}");
        std::process::exit(1)
    });
    tracing::info!("haystash-node listening on {} (id {})", h.addr, h.id);
    tokio::signal::ctrl_c().await.ok();
}
