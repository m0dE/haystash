//! `haystash-coordinator`: run the coordinator with a timer driving `tick()`.
//!
//! Flags (or env `HAYSTASH_COORD_<NAME>`): `--data-dir DIR` `--listen ADDR` `--epoch-secs N`
//! `--region ID` `--id ID` `--admin-key FILE` (the admin's public key, base64url)
//! `--tick-secs N`.

use anyhow::Context;
use haystash_coordinator::{api, Coordinator, CoordinatorConfig, SystemClock};
use haystash_core::encoding::unb64;
use std::sync::Arc;
use std::time::Duration;

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    let flag = format!("--{name}");
    args.iter()
        .position(|a| a == &flag)
        .and_then(|i| args.get(i + 1).cloned())
        .or_else(|| {
            std::env::var(format!(
                "HAYSTASH_COORD_{}",
                name.to_uppercase().replace('-', "_")
            ))
            .ok()
        })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let dir = arg("data-dir").context("--data-dir is required")?;
    let mut cfg = CoordinatorConfig::default();
    if let Some(s) = arg("epoch-secs") {
        cfg.epoch_ms = s.parse::<u64>()? * 1000;
    }
    if let Some(r) = arg("region") {
        cfg.region = r;
    }
    if let Some(id) = arg("id") {
        cfg.coordinator_id = id;
    }
    if let Some(f) = arg("admin-key") {
        cfg.admin_key = Some(unb64(std::fs::read_to_string(f)?.trim())?);
    }
    let c = Coordinator::open(std::path::Path::new(&dir), cfg, Arc::new(SystemClock))?;
    let listen = arg("listen").unwrap_or_else(|| "127.0.0.1:7800".into());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    tracing::info!(%listen, key = %c.key_id(), "coordinator up");
    let every = Duration::from_secs(
        arg("tick-secs")
            .map(|s| s.parse())
            .transpose()?
            .unwrap_or(30),
    );
    let ticker = c.clone();
    tokio::spawn(async move {
        loop {
            match ticker.tick().await {
                Ok(r) if !r.started.is_empty() || !r.repaired.is_empty() => {
                    tracing::info!(?r, "tick")
                }
                Ok(_) => {}
                Err(e) => tracing::warn!("tick failed: {e}"),
            }
            tokio::time::sleep(every).await;
        }
    });
    api::serve(c, listener, std::future::pending()).await?;
    Ok(())
}
