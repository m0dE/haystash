//! A store on a random local port, for tests and for the example's own tests.

use crate::backend::Backend;
use crate::store::{system_clock, Clock, Config, Store};
use haystash_core::crypto::SigningKey;
use std::sync::Arc;

pub struct Running {
    /// `http://127.0.0.1:{port}`
    pub url: String,
    pub store: Arc<Store>,
    task: tokio::task::JoinHandle<()>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Running {
    /// Stop serving and close every connection: the store is unreachable when this returns.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = (&mut self.task).await;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A store over `backend` with a fresh key, default limits and the system clock.
pub async fn start(backend: Backend) -> Running {
    start_with(
        backend,
        SigningKey::generate(),
        Config::default(),
        system_clock(),
    )
    .await
}

pub async fn start_with(backend: Backend, key: SigningKey, cfg: Config, clock: Clock) -> Running {
    start_at("127.0.0.1:0", backend, key, cfg, clock).await
}

/// At a given address: a store that comes back where it was (`addr` as in a `Running::url`,
/// without the scheme).
pub async fn start_at(
    addr: &str,
    backend: Backend,
    key: SigningKey,
    cfg: Config,
    clock: Clock,
) -> Running {
    let store = Store::new(backend, key, cfg, clock);
    let mut tries = 0;
    let listener = loop {
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => break l,
            Err(e) if tries == 50 => panic!("cannot listen on {addr}: {e}"),
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
        }
        tries += 1;
    };
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serving = store.clone();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = crate::http::serve(serving, listener, async {
            let _ = stopped.await;
        })
        .await;
    });
    Running {
        url,
        store,
        task,
        stop: Some(stop),
    }
}
