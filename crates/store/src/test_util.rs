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
    let store = Store::new(backend, key, cfg, clock);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let url = format!("http://{}", listener.local_addr().unwrap());
    let serving = store.clone();
    let task = tokio::spawn(async move {
        let _ = crate::http::serve(serving, listener).await;
    });
    Running { url, store, task }
}
