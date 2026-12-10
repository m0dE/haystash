//! `haystash-node`: run an anchor (listens) or a light node (polls outbound only).
//!
//! Flags (or env `HAYSTASH_NODE_<NAME>`, upper case, dashes as underscores):
//! `--mode anchor|light` `--data-dir DIR` `--coordinator URL` `--listen ADDR` (anchor)
//! `--public-url URL` (anchor) `--group ID` (operator or platform) `--vouch FILE` (claim JSON)
//! `--identity FILE` `--isp ID` `--site ID` (light) `--region ID` `--disk-cap BYTES`
//! `--traffic-cap BYTES` `--poll-secs N`.

use anyhow::{anyhow, Context};
use haystash_core::encoding::b64;
use haystash_node::core::{load_or_create_identity, NodeCore, NodeSettings};
use haystash_node::light::{connect, LightNode};
use haystash_node::uplink::Uplink;
use haystash_node::{clock, Caps};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn flags() -> HashMap<String, String> {
    let mut m = HashMap::new();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        if let Some(k) = args[i].strip_prefix("--") {
            if let Some((k, v)) = k.split_once('=') {
                m.insert(k.to_string(), v.to_string());
            } else if i + 1 < args.len() {
                m.insert(k.to_string(), args[i + 1].clone());
                i += 1;
            }
        }
        i += 1;
    }
    m
}

fn get(f: &HashMap<String, String>, name: &str) -> Option<String> {
    f.get(name).cloned().or_else(|| {
        std::env::var(format!(
            "HAYSTASH_NODE_{}",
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
    let f = flags();
    let mode = get(&f, "mode").unwrap_or_else(|| "light".into());
    let data_dir = PathBuf::from(get(&f, "data-dir").context("--data-dir is required")?);
    let coordinator = get(&f, "coordinator").context("--coordinator is required")?;
    let group = get(&f, "group").context("--group is required")?;
    let region = get(&f, "region").unwrap_or_else(|| "eu".into());
    let num = |n: &str| get(&f, n).map(|v| v.parse::<u64>()).transpose();
    let mut s = if mode == "anchor" {
        NodeSettings::anchor(&data_dir, &group, &region)
    } else {
        let site = get(&f, "site").context("--site is required for a light node")?;
        NodeSettings::light(&data_dir, &group, &site, &region)
    };
    if let Some(isp) = get(&f, "isp") {
        s.isp = isp;
    }
    let base = if mode == "anchor" {
        Caps::ANCHOR
    } else {
        Caps::LIGHT
    };
    s.caps = Caps {
        disk_bytes: num("disk-cap")?.unwrap_or(base.disk_bytes),
        daily_traffic_bytes: num("traffic-cap")?.unwrap_or(base.daily_traffic_bytes),
    };
    if let Some(id) = get(&f, "identity") {
        s.key_seed = Some(load_or_create_identity(&PathBuf::from(id))?.seed());
    }
    let core = Arc::new(NodeCore::open(&s, clock::system())?);
    let vouch_path =
        get(&f, "vouch").context("--vouch FILE (the signed vouch claim) is required")?;
    let vouch = match std::fs::read_to_string(&vouch_path) {
        Ok(v) => serde_json::from_str(&v)?,
        Err(_) => {
            // Print what the platform or operator must sign, then stop.
            println!("{}", serde_json::to_string_pretty(&core.vouch_body())?);
            return Err(anyhow!(
                "no vouch at {vouch_path}: have the body above signed as a node-vouch claim"
            ));
        }
    };
    let uplink = Uplink::new(coordinator);
    let poll = Duration::from_secs(num("poll-secs")?.unwrap_or(30));
    let pub_key = b64(&core.key().public()[..32]);
    if mode == "anchor" {
        let listen = get(&f, "listen").unwrap_or_else(|| "127.0.0.1:7801".into());
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        let url = get(&f, "public-url").unwrap_or_else(|| format!("http://{listen}"));
        let c = core.clone();
        let server = tokio::spawn(async move { haystash_node::anchor::serve(c, listener).await });
        let reg = connect(&core, &uplink, vouch, Some(url.clone()), None).await?;
        tracing::info!(node = %reg.node, %url, ed25519 = %pub_key, "anchor registered, active from epoch {}", reg.active_from_epoch);
        // Anchors poll only to signal status and version.
        tokio::spawn(Arc::new(LightNode::new(core, uplink)).run(poll));
        server.await??;
    } else {
        let reg = connect(&core, &uplink, vouch, None, None).await?;
        tracing::info!(node = %reg.node, "light node registered, active from epoch {}", reg.active_from_epoch);
        Arc::new(LightNode::new(core, uplink)).run(poll).await;
    }
    Ok(())
}
