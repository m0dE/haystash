//! A log in memory, for tests: the part of the store that matters to the rules.
#![allow(dead_code)]

use haystash_core::crypto::Secret;
use haystash_core::Claim;
use haystash_log::entry::*;
use haystash_log::keys::{self, Identity, KeyRing};
use haystash_log::state::*;
use haystash_log::{ChainRef, H32};

pub struct Dev {
    pub id: Identity,
    pub ring: KeyRing,
}

pub struct Chain {
    pub log: H32,
    pub records: Vec<Record>,
    pub state: LogState,
}

impl Chain {
    /// A new log: the chain, the root and the first device.
    pub fn new() -> (Chain, Identity, Dev) {
        let root = Identity::generate();
        let device = Identity::generate();
        let (genesis, log, ring) = keys::new_log(&root, &device).unwrap();
        let rec = Record {
            position: 1,
            at_ms: 1,
            control_before: 0,
            head: chain(&log, &H32::ZERO, 1, &log),
            entry: genesis,
        };
        let state = LogState::genesis(log, &rec).unwrap();
        let c = Chain {
            log,
            records: vec![rec],
            state,
        };
        (c, root, Dev { id: device, ring })
    }

    pub fn next(&self, entry: Claim) -> Record {
        let position = self.state.position() + 1;
        let id = entry_id(&entry).unwrap();
        Record {
            position,
            at_ms: position,
            control_before: self.state.control().last().unwrap().0,
            head: chain(&self.log, &self.state.chain_ref().head, position, &id),
            entry,
        }
    }

    /// What an honest store does: refuse what does not count, else append.
    pub fn append(&mut self, entry: Claim) -> Result<Accepted, Reason> {
        self.state.check(&entry)?;
        Ok(self.force(entry))
    }

    /// What a careless store does: append whatever it is given.
    pub fn force(&mut self, entry: Claim) -> Accepted {
        let rec = self.next(entry);
        let a = self.state.accept(&rec).expect("the chain continues");
        self.records.push(rec);
        a
    }

    pub fn seen(&self) -> ChainRef {
        self.state.chain_ref()
    }

    pub fn control_records(&self) -> Vec<Record> {
        let at: Vec<u64> = self.state.control().iter().map(|c| c.0).collect();
        self.records
            .iter()
            .filter(|r| at.contains(&r.position))
            .cloned()
            .collect()
    }

    /// A fresh reader that takes every record from the first.
    pub fn replay(&self) -> (LogState, Vec<Accepted>) {
        let mut s = LogState::genesis(self.log, &self.records[0]).unwrap();
        let out = self.records[1..]
            .iter()
            .map(|r| s.accept(r).unwrap())
            .collect();
        (s, out)
    }
}

impl Dev {
    pub fn new() -> Dev {
        Dev {
            id: Identity::generate(),
            ring: KeyRing::new(),
        }
    }
    pub fn key_id(&self) -> String {
        self.id.id()
    }
    pub fn data(&self, c: &Chain, plaintext: &[u8]) -> Claim {
        self.data_in(c, c.state.epoch(), plaintext)
    }
    /// This device's next change.
    pub fn data_in(&self, c: &Chain, epoch: u32, plaintext: &[u8]) -> Claim {
        let n = c.state.count(&self.key_id()) + 1;
        keys::data(
            &self.id.signing,
            &self.ring,
            &c.log,
            epoch,
            c.seen(),
            n,
            plaintext,
        )
        .unwrap()
    }
    pub fn control(&self, c: &Chain, ops: Vec<Op>) -> Claim {
        keys::control(
            &self.id.signing,
            &c.log,
            &c.state.control_tip(),
            Some(c.seen()),
            ops,
        )
    }
    /// The op that adds `new`, with every secret this device holds sealed to it.
    pub fn add_op(&self, c: &Chain, new: &Identity, admin: bool) -> Op {
        Op::AddDevice {
            sign_pub: new.signing.public().to_vec(),
            box_pub: new.boxk.public().to_vec(),
            admin,
            secrets: self
                .ring
                .seal_all_to(&c.log, &new.id(), new.boxk.public())
                .unwrap(),
        }
    }
    /// Take what a counted control entry sealed to this device.
    pub fn absorb(&mut self, c: &Chain, a: &Accepted) {
        let What::Control(ops) = &a.what else { return };
        for op in ops {
            match op {
                Op::AddDevice {
                    sign_pub, secrets, ..
                } if haystash_core::crypto::key_id(sign_pub) == self.key_id() => {
                    self.ring
                        .absorb_added(&c.log, &self.id, secrets, &c.state.epoch_pubs())
                        .unwrap();
                }
                Op::Epoch(e) => self.ring.absorb_epoch(&c.log, &self.id, e).unwrap(),
                _ => {}
            }
        }
    }
}

/// The ops that remove `key` and start the next epoch for everyone left.
pub fn remove_ops(c: &Chain, key: &str) -> (Vec<Op>, Secret) {
    let left: Vec<_> = c
        .state
        .recipients()
        .into_iter()
        .filter(|r| r.0 != key)
        .collect();
    let (epoch, secret) = keys::start_epoch(&c.log, c.state.epoch() + 1, &left).unwrap();
    (
        vec![Op::Remove { key: key.into() }, Op::Epoch(epoch)],
        secret,
    )
}

pub fn sender_op(key: &haystash_core::crypto::SigningKey) -> Op {
    Op::AddSender {
        sign_pub: key.public().to_vec(),
        label: "bookings".into(),
        per_day: 1000,
    }
}

pub fn deliver(c: &Chain, key: &haystash_core::crypto::SigningKey, epoch: u32, pt: &[u8]) -> Claim {
    keys::delivery(key, &c.log, epoch, c.state.box_pub(epoch).unwrap(), pt).unwrap()
}
