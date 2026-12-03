//! Vault mode: a local-first app with no platform and no accounts. One 160-bit code derives
//! every stream key (`core::custody::vault_stream`); the storage nodes hold only ciphertext.
//! The simplest way to use Haystash: open the same code on another device and it syncs.

use crate::net::{Network, PullOutcome, PushOutcome};
use crate::Error;
use haystash_core::custody::{self, RecoveryCode};
use haystash_core::{DocChange, HybridClock, Replica};
use std::collections::BTreeMap;

pub struct Vault {
    code: RecoveryCode,
    pub net: Network,
    clock: HybridClock,
    streams: BTreeMap<String, Replica>,
}

impl Vault {
    pub fn create(net: Network) -> Vault {
        Vault {
            code: RecoveryCode::generate(),
            net,
            clock: HybridClock::random(),
            streams: BTreeMap::new(),
        }
    }
    pub fn open(net: Network, code: &str) -> Result<Vault, Error> {
        Ok(Vault {
            code: RecoveryCode::parse(code)?,
            net,
            clock: HybridClock::random(),
            streams: BTreeMap::new(),
        })
    }
    /// Show this to the user once; typing it on another device opens the same data.
    pub fn code(&self) -> String {
        self.code.display()
    }
    pub fn stream(&mut self, name: &str) -> &mut Replica {
        self.streams
            .entry(name.to_string())
            .or_insert_with(|| Replica::new(custody::vault_stream(&self.code, name)))
    }
    pub fn write(&mut self, name: &str, changes: Vec<DocChange>) -> Result<(), Error> {
        self.stream(name);
        let r = self.streams.get_mut(name).unwrap();
        r.change(&mut self.clock, None, changes)?;
        Ok(())
    }
    /// Local persistence: the stream's encrypted ops, unsent outbox and cursors (ciphertext only).
    pub fn export(&mut self, name: &str) -> String {
        serde_json::to_string(&self.stream(name).export()).unwrap()
    }
    pub fn import(&mut self, name: &str, state: &str) -> Result<(), Error> {
        let keys = custody::vault_stream(&self.code, name);
        let r = Replica::import(
            keys,
            serde_json::from_str(state).map_err(|e| Error::Protocol(e.to_string()))?,
        )?;
        r.observe_into(&mut self.clock);
        self.streams.insert(name.to_string(), r);
        Ok(())
    }
    pub async fn sync(&mut self, name: &str) -> (PushOutcome, PullOutcome) {
        self.stream(name);
        let r = self.streams.get_mut(name).unwrap();
        let out = self.net.sync(r).await;
        r.observe_into(&mut self.clock);
        out
    }
}
