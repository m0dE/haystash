#![allow(dead_code)]
use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_log::entry::{Op, Record};
use haystash_log::keys::{self, Identity, KeyRing};
use haystash_log::state::LogState;
use haystash_log::{ChainRef, H32};
use haystash_store::{system_clock, Backend, Config, Store};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// One log's root and first device, and the entries they write.
pub struct World {
    pub root: Identity,
    pub dev: Identity,
    pub ring: KeyRing,
    pub log: H32,
    pub genesis: Claim,
    /// How many changes the device has made.
    pub made: AtomicU64,
}

impl World {
    pub fn new() -> World {
        let (root, dev) = (Identity::generate(), Identity::generate());
        let (genesis, log, ring) = keys::new_log(&root, &dev).unwrap();
        World {
            root,
            dev,
            ring,
            log,
            genesis,
            made: AtomicU64::new(0),
        }
    }
    pub async fn created(store: &Store) -> World {
        let w = World::new();
        store.create(w.genesis.clone(), None).await.unwrap();
        w
    }
    pub async fn seen(&self, store: &Store) -> ChainRef {
        let s = store.status(&self.log).await.unwrap();
        ChainRef {
            position: s.position,
            head: s.head,
        }
    }
    /// The device's next change.
    pub fn data_at(&self, seen: ChainRef, text: &[u8]) -> Claim {
        let n = self.made.fetch_add(1, Ordering::SeqCst) + 1;
        keys::data(&self.dev.signing, &self.ring, &self.log, 0, seen, n, text).unwrap()
    }
    pub async fn data(&self, store: &Store, text: &[u8]) -> Claim {
        self.data_at(self.seen(store).await, text)
    }
    /// A control entry by the first device. `prev` is the latest control entry's id.
    pub async fn control(&self, store: &Store, prev: H32, ops: Vec<Op>) -> Claim {
        keys::control(
            &self.dev.signing,
            &self.log,
            &prev,
            Some(self.seen(store).await),
            ops,
        )
    }
    pub fn sender_op(key: &SigningKey, per_day: u32) -> Op {
        Op::AddSender {
            sign_pub: key.public().to_vec(),
            label: "bookings".into(),
            per_day,
        }
    }
}

pub fn store(backend: Backend) -> Arc<Store> {
    Store::new(
        backend,
        SigningKey::generate(),
        Config::default(),
        system_clock(),
    )
}

/// Read the whole log and check it as a device would, from the first record.
pub async fn verified(store: &Store, log: &H32) -> (LogState, Vec<Record>) {
    let mut all = Vec::new();
    loop {
        let (records, status) = store.read(log, all.len() as u64, 500, 0).await.unwrap();
        all.extend(records);
        if all.len() as u64 >= status.position {
            break;
        }
    }
    let mut state = LogState::genesis(*log, &all[0]).unwrap();
    for rec in &all[1..] {
        state.accept(rec).unwrap();
    }
    (state, all)
}
