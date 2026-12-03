//! `haystash-db`: configuration from flags and the environment (`docs/db/SPEC.md` §1).

use haystash_db::{start, Config};
use std::io::IsTerminal;

#[tokio::main]
async fn main() {
    // Colour only on a terminal, and never with NO_COLOR set (https://no-color.org).
    let colour = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt()
        .with_ansi(colour)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    if let Err(e) = run().await {
        eprintln!("haystash-db: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let cfg = Config::from_env()?;
    let token_file = cfg.data_dir.join("admin.token");
    let running = start(cfg).await?;
    tracing::info!("haystash-db listening on {}", running.base_url);
    // Shown once, on the terminal, when created; never logged.
    if running.new_admin_token {
        println!(
            "Admin token: {}\n  (stored in {}; read it there later)",
            running.admin_token,
            token_file.display()
        );
    }
    if let Some(key) = &running.service_key {
        println!(
            "Service key: {key}\n  (shown only this once: only its hash is kept; copy it now, or \
             rotate it later in the console)"
        );
    }
    tokio::select! {
        _ = shutdown_signal() => tracing::info!("shutting down"),
        _ = running.stopped() => {}
    }
    let lost = running.lock_lost();
    running.stop().await;
    if lost {
        anyhow::bail!(
            "another haystash-db server took this database's server lock; this one stopped \
             (one database serves one server only)"
        );
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
}
