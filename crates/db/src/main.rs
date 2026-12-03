//! `haystash-db`: configuration from flags and the environment (`docs/db/SPEC.md` §1).

use haystash_db::{start, Config};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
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
    let running = start(cfg).await?;
    tracing::info!("haystash-db listening on {}", running.base_url);
    // Shown once, on the terminal, when created; never logged.
    if running.new_admin_token {
        println!(
            "Admin token (shown once; also in the data directory): {}",
            running.admin_token
        );
    }
    if let Some(key) = &running.service_key {
        println!("Service key (shown once; only its hash is kept): {key}");
    }
    shutdown_signal().await;
    tracing::info!("shutting down");
    running.stop().await;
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
