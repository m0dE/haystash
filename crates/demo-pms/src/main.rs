//! `haystash-demo-pms`: the hotel example (prototype, local only).
//!
//! ```text
//! haystash-demo-pms platform --data DIR [--listen 127.0.0.1:7750] --relay URL [--relay URL ...]
//!     --coordinator URL [--escrow URL] --platform-id ID --platform-key-file FILE
//!     [--admin-token T]
//! haystash-demo-pms frontdesk --data DIR [--listen 127.0.0.1:7761]
//!     [--platform http://127.0.0.1:7750] [--property harbour-view]
//!     [--join-from URL [--manual-approval]] [--device-port P]
//! ```

use haystash_core::crypto::SigningKey;
use haystash_demo_pms::util::read_seed;
use haystash_demo_pms::{Frontdesk, FrontdeskConfig, Platform, PlatformConfig, SAMPLE_PROPERTY};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "usage:
  haystash-demo-pms platform --data DIR [--listen 127.0.0.1:7750] --relay URL [--relay URL ...]
      --coordinator URL [--escrow URL] --platform-id ID --platform-key-file FILE [--admin-token T]
  haystash-demo-pms frontdesk --data DIR [--listen 127.0.0.1:7761] [--platform URL]
      [--property harbour-view] [--join-from URL [--manual-approval]] [--device-port P]";

fn die(msg: &str) -> ! {
    eprintln!("haystash-demo-pms: {msg}\n{USAGE}");
    std::process::exit(2);
}

/// `--flag value` pairs (repeatable) and bare switches.
fn parse(args: &[String], switches: &[&str]) -> Vec<(String, String)> {
    let mut out = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !a.starts_with("--") {
            die(&format!("unexpected argument {a}"));
        }
        if switches.contains(&a.as_str()) {
            out.push((a.clone(), String::new()));
            i += 1;
        } else {
            let v = args
                .get(i + 1)
                .unwrap_or_else(|| die(&format!("{a} needs a value")));
            out.push((a.clone(), v.clone()));
            i += 2;
        }
    }
    out
}

fn one(flags: &[(String, String)], name: &str) -> Option<String> {
    flags
        .iter()
        .rev()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

fn addr(s: &str) -> SocketAddr {
    let a: SocketAddr = s
        .parse()
        .unwrap_or_else(|_| die(&format!("{s} is not an address like 127.0.0.1:7750")));
    if !a.ip().is_loopback() {
        die("the demo binds to 127.0.0.1 only");
    }
    a
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,haystash_device=warn,haystash_relay=warn".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        die("no command")
    };
    let clock: Arc<dyn haystash_relay::clock::Clock> = Arc::new(haystash_relay::SystemClock);
    match cmd.as_str() {
        "platform" => {
            let f = parse(&args[1..], &[]);
            let data = PathBuf::from(one(&f, "--data").unwrap_or_else(|| die("--data is needed")));
            let relays: Vec<String> = f
                .iter()
                .filter(|(k, _)| k == "--relay")
                .map(|(_, v)| v.clone())
                .collect();
            if relays.is_empty() {
                die("at least one --relay is needed");
            }
            let key_file = one(&f, "--platform-key-file")
                .unwrap_or_else(|| die("--platform-key-file is needed"));
            let seed =
                read_seed(std::path::Path::new(&key_file)).unwrap_or_else(|e| die(&e.to_string()));
            let cfg = PlatformConfig {
                data,
                relays,
                coordinator: one(&f, "--coordinator")
                    .unwrap_or_else(|| die("--coordinator is needed")),
                escrow: one(&f, "--escrow"),
                platform_id: one(&f, "--platform-id")
                    .unwrap_or_else(|| die("--platform-id is needed")),
                platform_key: SigningKey::from_seed(&seed),
                admin_token: one(&f, "--admin-token"),
                enroll_token: one(&f, "--enroll-token"),
                escrow_enroll_token: one(&f, "--escrow-enroll-token"),
                clock,
            };
            let listen = addr(&one(&f, "--listen").unwrap_or_else(|| "127.0.0.1:7750".into()));
            match Platform::serve(cfg, listen).await {
                Ok((_p, url, task)) => {
                    println!("platform ready at {url} (sample property {SAMPLE_PROPERTY})");
                    tokio::select! {
                        _ = task => {}
                        _ = tokio::signal::ctrl_c() => {}
                    }
                }
                Err(e) => {
                    eprintln!("haystash-demo-pms platform: {e}");
                    std::process::exit(1);
                }
            }
        }
        "frontdesk" => {
            let f = parse(&args[1..], &["--manual-approval"]);
            let data = PathBuf::from(one(&f, "--data").unwrap_or_else(|| die("--data is needed")));
            let platform = one(&f, "--platform").unwrap_or_else(|| "http://127.0.0.1:7750".into());
            let property = one(&f, "--property").unwrap_or_else(|| SAMPLE_PROPERTY.into());
            let mut cfg = FrontdeskConfig::new(&data, &platform, &property, clock);
            cfg.listen = addr(&one(&f, "--listen").unwrap_or_else(|| "127.0.0.1:7761".into()));
            cfg.join_from = one(&f, "--join-from");
            cfg.manual_approval = one(&f, "--manual-approval").is_some();
            cfg.device_port = one(&f, "--device-port")
                .map(|p| {
                    p.parse()
                        .unwrap_or_else(|_| die("--device-port is a number"))
                })
                .unwrap_or(0);
            cfg.long_poll_ms = 25_000;
            match Frontdesk::launch(cfg).await {
                Ok(fd) => {
                    println!("front desk page at {} (starting the device)", fd.url());
                    let ready = fd.wait_ready(std::time::Duration::from_secs(600));
                    tokio::select! {
                        r = ready => match r {
                            Ok(()) => println!(
                                "front desk ready at {}; device API at {}",
                                fd.url(),
                                fd.device_api().unwrap_or_default()
                            ),
                            Err(e) => {
                                eprintln!("haystash-demo-pms frontdesk: {e}");
                                fd.stop();
                                std::process::exit(1);
                            }
                        },
                        _ = tokio::signal::ctrl_c() => { fd.stop(); return; }
                    }
                    let _ = tokio::signal::ctrl_c().await;
                    fd.stop();
                }
                Err(e) => {
                    eprintln!("haystash-demo-pms frontdesk: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => die(&format!("unknown command {cmd}")),
    }
}
