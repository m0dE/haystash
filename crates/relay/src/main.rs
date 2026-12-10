//! `haystash-relay`: run a relay.
//!
//! Flags (each also from an environment variable):
//! - `--data-dir PATH` (`HAYSTASH_RELAY_DATA`, default `./relay-data`)
//! - `--listen ADDR` (`HAYSTASH_RELAY_LISTEN`, default `127.0.0.1:7410`)
//! - `--key-file PATH` (`HAYSTASH_RELAY_KEY`, default `<data-dir>/relay.key`): the relay's 32-byte
//!   signing seed, base64url; created if missing.
//! - `--peer URL=KEYID` (repeatable; `HAYSTASH_RELAY_PEERS`, comma-separated): peer relays to
//!   copy to and accept copies from, pinned by their key id.
//! - `--operator-key PATH` (repeatable; `HAYSTASH_RELAY_OPERATOR_KEYS`, comma-separated): a file
//!   holding an operator's signing public key (base64url), allowed to read the meter.
//! - `--copy-only` (`HAYSTASH_RELAY_COPY_ONLY=1`): take member entries only from peers.
//!
//! Plain HTTP: put a post-quantum TLS terminator in front of it (design 01 §4.1).

use haystash_core::crypto::{self, SigningKey};
use haystash_core::encoding::{b64, unb64, unb64_fixed};
use haystash_relay::{Config, Peer, Relay, SystemClock};
use std::path::PathBuf;
use std::sync::Arc;

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("haystash-relay: {msg}");
    std::process::exit(2)
}

fn env_list(name: &str) -> Vec<String> {
    std::env::var(name)
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let mut data: PathBuf = std::env::var("HAYSTASH_RELAY_DATA")
        .unwrap_or_else(|_| "relay-data".into())
        .into();
    let mut listen =
        std::env::var("HAYSTASH_RELAY_LISTEN").unwrap_or_else(|_| "127.0.0.1:7410".into());
    let mut key_file: Option<PathBuf> = std::env::var("HAYSTASH_RELAY_KEY").ok().map(Into::into);
    let mut peers = env_list("HAYSTASH_RELAY_PEERS");
    let mut operators = env_list("HAYSTASH_RELAY_OPERATOR_KEYS");
    let mut copy_only = std::env::var("HAYSTASH_RELAY_COPY_ONLY").is_ok_and(|v| v == "1");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || {
            args.next()
                .unwrap_or_else(|| fail(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--data-dir" => data = val().into(),
            "--listen" => listen = val(),
            "--key-file" => key_file = Some(val().into()),
            "--peer" => peers.push(val()),
            "--operator-key" => operators.push(val()),
            "--copy-only" => copy_only = true,
            "-h" | "--help" => {
                println!(
                    "haystash-relay [--data-dir PATH] [--listen ADDR] [--key-file PATH] \
                     [--peer URL=KEYID]... [--operator-key PATH]... [--copy-only]"
                );
                return;
            }
            other => fail(format!("unknown flag {other}")),
        }
    }
    std::fs::create_dir_all(&data).unwrap_or_else(|e| fail(e));
    let key_file = key_file.unwrap_or_else(|| data.join("relay.key"));
    let seed: [u8; 32] = match std::fs::read_to_string(&key_file) {
        Ok(s) => unb64_fixed(s.trim()).unwrap_or_else(|e| fail(format!("key file: {e}"))),
        Err(_) => {
            let s = crypto::random::<32>();
            std::fs::write(&key_file, b64(&s)).unwrap_or_else(|e| fail(e));
            s
        }
    };
    let mut cfg = Config::new(&data, SigningKey::from_seed(&seed));
    cfg.member_writes = !copy_only;
    for p in peers {
        let (url, id) = p
            .split_once('=')
            .unwrap_or_else(|| fail(format!("peer {p}: expected URL=KEYID")));
        cfg.peers.push(Peer {
            url: url.trim_end_matches('/').into(),
            id: id.into(),
        });
    }
    for f in operators {
        let s = std::fs::read_to_string(&f).unwrap_or_else(|e| fail(format!("{f}: {e}")));
        cfg.operators
            .push(unb64(s.trim()).unwrap_or_else(|e| fail(format!("{f}: {e}"))));
    }
    let relay = Relay::new(cfg, Arc::new(SystemClock)).unwrap_or_else(|e| fail(e));
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| fail(format!("listen {listen}: {e}")));
    tracing::info!("relay {} listening on {}", relay.id(), listen);
    relay.spawn_background();
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(e) = haystash_relay::server::serve(relay, listener, shutdown).await {
        fail(e)
    }
}
