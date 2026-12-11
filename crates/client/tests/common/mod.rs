#![allow(dead_code)]
//! A small app on top of a device: it keeps every change and delivery it was handed, in
//! order, and the position of the last one. That is all an app has to do to be correct.

use haystash_client::{Device, Error, Item, Joining, Kind, MemVault, RootKey};
use haystash_core::crypto::SigningKey;
use haystash_store::backend::Memory;
use haystash_store::test_util::{start_at, Running};
use haystash_store::{system_clock, Backend, Config};

pub struct App {
    pub dev: Device,
    pub vault: MemVault,
    /// The app's own state: what it applied, in order. An app keeps this and `at` together.
    pub seen: Vec<String>,
    pub at: u64,
    /// Ids of the deliveries applied, to tell a delivery shown twice.
    pub tickets: Vec<u64>,
}

pub fn line(item: &Item) -> Option<String> {
    match &item.kind {
        Kind::Change { bytes, .. } => Some(format!("c:{}", String::from_utf8_lossy(bytes))),
        Kind::Delivery { from, bytes } => {
            Some(format!("d:{from}:{}", String::from_utf8_lossy(bytes)))
        }
        Kind::Unreadable => Some("unreadable".into()),
        _ => None,
    }
}

impl App {
    pub fn of(dev: Device, vault: MemVault) -> App {
        App {
            dev,
            vault,
            seen: Vec::new(),
            at: 0,
            tickets: Vec::new(),
        }
    }

    pub async fn create(url: &str) -> (App, RootKey) {
        let vault = MemVault::default();
        let (dev, root) = Device::create(url, Box::new(vault.clone()), None)
            .await
            .unwrap();
        (App::of(dev, vault), root)
    }

    /// A new device, approved by `self`.
    pub async fn admit(&mut self, admin: bool) -> App {
        let (joining, request, code) = Joining::start();
        let welcome = self.dev.approve(&request, &code, admin).await.unwrap();
        let vault = MemVault::default();
        let dev = joining.finish(&welcome, Box::new(vault.clone())).unwrap();
        App::of(dev, vault)
    }

    pub fn apply(&mut self, items: Vec<Item>) {
        for item in items {
            if item.position <= self.at {
                continue; // handed out before a restart, and already applied
            }
            match &item.kind {
                Kind::Snapshot { bytes } => self.seen = serde_json::from_slice(bytes).unwrap(),
                Kind::Change { mine, .. } => {
                    self.tickets.extend(mine);
                    self.seen.extend(line(&item));
                }
                _ => self.seen.extend(line(&item)),
            }
            self.at = item.position;
        }
        self.dev.ack().unwrap();
    }

    pub async fn sync(&mut self) -> Result<(), Error> {
        let items = self.dev.sync().await?;
        self.apply(items);
        Ok(())
    }

    pub fn write(&mut self, text: &str) -> u64 {
        self.dev.write(text.as_bytes()).unwrap()
    }

    /// The process stops and starts again: the device is opened from its vault. The app's
    /// state survives (an app saves it).
    pub fn reopen(&mut self) {
        self.dev = Device::open(Box::new(self.vault.clone())).unwrap().unwrap();
    }

    pub async fn snapshot(&mut self) -> Result<(), Error> {
        let bytes = serde_json::to_vec(&self.seen).unwrap();
        self.dev.snapshot(&bytes).await
    }

    /// Point the device at another address, as a store that lies about where it is would.
    pub fn repoint(&mut self, url: &str) {
        let mut slot = self.vault.0.lock().unwrap();
        let mut saved: serde_json::Value = serde_json::from_slice(slot.as_ref().unwrap()).unwrap();
        saved["url"] = url.into();
        *slot = Some(serde_json::to_vec(&saved).unwrap());
        drop(slot);
        self.reopen();
    }
}

/// A store over `mem` signing with `key`, at `addr` (`127.0.0.1:0` for any port).
pub async fn store_at(addr: &str, mem: &Memory, key: &SigningKey) -> Running {
    start_at(
        addr,
        Backend::Memory(mem.clone()),
        key.clone(),
        Config::default(),
        system_clock(),
    )
    .await
}

pub async fn store(mem: &Memory, key: &SigningKey) -> Running {
    store_at("127.0.0.1:0", mem, key).await
}

pub fn addr(running: &Running) -> String {
    running.url.trim_start_matches("http://").to_string()
}

pub fn texts(app: &App) -> Vec<&str> {
    app.seen.iter().map(|s| s.as_str()).collect()
}
