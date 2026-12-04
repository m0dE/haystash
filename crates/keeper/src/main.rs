//! `haystash-keeper`: settings from the environment (`docs/db/SPEC.md` §13).

use haystash_keeper::{load_or_create_master, router, KeeperConfig, Settings};
use std::io::IsTerminal;
use std::net::SocketAddr;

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
        eprintln!("haystash-keeper: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let s = Settings::from_env()?;
    // Moved straight into the config, which wipes it when dropped.
    let app = router(KeeperConfig {
        master: load_or_create_master(&s.master_key_file)?,
        issuers: s.issuers,
        origins: s.origins,
        trust_proxy: s.trust_proxy,
    });
    let listener = tokio::net::TcpListener::bind((s.bind, s.port))
        .await
        .map_err(|e| format!("cannot listen on {}:{}: {e}", s.bind, s.port))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    tracing::info!("haystash-keeper listening on http://{addr}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| e.to_string())?;
    tracing::info!("stopped");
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
