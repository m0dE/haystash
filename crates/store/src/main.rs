//! `haystash-store`: serve sealed logs from a folder or a bucket.
//!
//! ```text
//! haystash-store --data DIR [--listen 127.0.0.1:7800] [--key-file PATH] [--create-token T]...
//! haystash-store --s3-endpoint URL --s3-bucket NAME [--s3-region auto] ...
//! ```
//!
//! - `--data DIR` (`HAYSTASH_STORE_DATA`): keep the logs in this folder.
//! - `--s3-endpoint`, `--s3-bucket`, `--s3-region` (`HAYSTASH_STORE_S3_ENDPOINT`, `_BUCKET`,
//!   `_REGION`): keep them in a bucket. The credentials come from `AWS_ACCESS_KEY_ID` and
//!   `AWS_SECRET_ACCESS_KEY`.
//! - `--key-file PATH` (`HAYSTASH_STORE_KEY`, default `store.key`): the seed of the key the
//!   store signs receipts with. Created on first run, readable by the owner only.
//! - `--create-token T` (repeatable; `HAYSTASH_STORE_CREATE_TOKENS`, comma-separated): if any
//!   is given, creating a log needs one of them.
//!
//! The store speaks plain HTTP: put it behind a TLS-terminating proxy.

use haystash_core::crypto::SigningKey;
use haystash_core::encoding::{b64, unb64_fixed};
use haystash_store::{system_clock, Backend, Config, Store};
use std::sync::Arc;

fn fail(msg: &str) -> ! {
    eprintln!("haystash-store: {msg}");
    std::process::exit(2);
}

fn key_from(path: &str) -> SigningKey {
    if let Ok(text) = std::fs::read_to_string(path) {
        let seed =
            unb64_fixed::<32>(text.trim()).unwrap_or_else(|_| fail("the key file is not a seed"));
        return SigningKey::from_seed(&seed);
    }
    let key = SigningKey::generate();
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    use std::io::Write;
    let written = open
        .open(path)
        .and_then(|mut f| f.write_all(b64(&key.seed()).as_bytes()));
    if written.is_err() {
        fail("cannot write the key file");
    }
    key
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let mut listen = "127.0.0.1:7800".to_string();
    let mut data = env("HAYSTASH_STORE_DATA");
    let mut key_file = env("HAYSTASH_STORE_KEY").unwrap_or_else(|| "store.key".into());
    let mut endpoint = env("HAYSTASH_STORE_S3_ENDPOINT");
    let mut bucket = env("HAYSTASH_STORE_S3_BUCKET");
    let mut region = env("HAYSTASH_STORE_S3_REGION").unwrap_or_else(|| "auto".into());
    let mut cfg = Config::default();
    if let Some(tokens) = env("HAYSTASH_STORE_CREATE_TOKENS") {
        cfg.create_tokens = tokens.split(',').map(|t| t.trim().to_string()).collect();
    }
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .unwrap_or_else(|| fail(&format!("{arg} needs a value")))
        };
        match arg.as_str() {
            "--listen" => listen = value(),
            "--data" => data = Some(value()),
            "--key-file" => key_file = value(),
            "--s3-endpoint" => endpoint = Some(value()),
            "--s3-bucket" => bucket = Some(value()),
            "--s3-region" => region = value(),
            "--create-token" => cfg.create_tokens.push(value()),
            _ => fail(&format!(
                "unknown argument {arg} (see the top of src/main.rs)"
            )),
        }
    }
    let clock = system_clock();
    let backend = match (data, endpoint, bucket) {
        (Some(dir), None, None) => Backend::folder(dir),
        (None, Some(endpoint), Some(bucket)) => {
            let access =
                env("AWS_ACCESS_KEY_ID").unwrap_or_else(|| fail("AWS_ACCESS_KEY_ID is not set"));
            let secret = env("AWS_SECRET_ACCESS_KEY")
                .unwrap_or_else(|| fail("AWS_SECRET_ACCESS_KEY is not set"));
            let s3 = haystash_store::s3::S3::new(
                &endpoint,
                &bucket,
                &region,
                &access,
                &secret,
                clock.clone(),
            )
            .unwrap_or_else(|e| fail(&e));
            Backend::S3(Arc::new(s3))
        }
        _ => fail("give either --data DIR, or --s3-endpoint URL and --s3-bucket NAME"),
    };
    let store = Store::new(backend, key_from(&key_file), cfg, clock);
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| fail(&format!("cannot listen on {listen}: {e}")));
    tracing::info!("haystash-store {} listening on {listen}", store.id());
    if let Err(e) = haystash_store::http::serve(store, listener, std::future::pending()).await {
        fail(&e.to_string());
    }
}
