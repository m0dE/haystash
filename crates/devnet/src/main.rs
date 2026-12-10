//! `haystash-devnet`: start the local network as real services on fixed ports (127.0.0.1) with
//! the machine's clock, print what is running, stop on Ctrl-C.
//!
//! ```text
//! haystash-devnet [--data DIR] [--base-port P] [--epoch-secs N]
//! ```

use haystash_devnet::launcher::{launch, LaunchConfig};
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut cfg = LaunchConfig::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_default();
        match a.as_str() {
            "--data" => cfg.data = PathBuf::from(val()),
            "--base-port" => cfg.base_port = val().parse().unwrap_or(7700),
            "--epoch-secs" => cfg.epoch_secs = val().parse().unwrap_or(60),
            _ => {
                println!("usage: haystash-devnet [--data DIR] [--base-port P] [--epoch-secs N]");
                return;
            }
        }
    }
    match launch(&cfg).await {
        Ok(l) => {
            println!("{}", l.describe());
            println!("ready (Ctrl-C stops everything)");
            let _ = tokio::signal::ctrl_c().await;
            l.stop();
            println!("stopped");
        }
        Err(e) => {
            eprintln!("haystash-devnet: {e}");
            std::process::exit(1);
        }
    }
}
