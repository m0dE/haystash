//! What the app hears: record changes, inbox items, membership changes and warnings, as a
//! numbered log (for the local API's long-poll) and a broadcast channel (for in-process apps).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{broadcast, watch};

/// Events kept for long-polling clients.
const KEEP: usize = 10_000;

/// A warning for the app to show. `kind`: `relay-down`, `relay-behind`, `relay-rollback`,
/// `member-fork` ("this relay showed a different member list"), `chain-fork`, `unreadable`,
/// `delivery`, `recovery-announced`, `rekey-pending`, `recovery-kit-dropped`, `restore` (a
/// segment or snapshot was refused, or a gap was found, on restore), `snapshot-rollback`,
/// `gate-unreachable`, `frozen`, `push-refused`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    pub detail: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Event {
    /// A record's visible fields changed (`fields: null` when it is deleted).
    Record {
        col: String,
        id: String,
        fields: Option<Map<String, Value>>,
    },
    /// A new inbox item: a sender's delivery, opened and recorded as a record in `_inbox`.
    Inbox {
        /// `sender/delivery id`; also the record id in `_inbox`.
        key: String,
        kind: String,
        sender: String,
        sent_ms: u64,
        payload: Value,
    },
    /// The member list changed.
    Members {
        epoch: u32,
        active: usize,
    },
    Warning(Warning),
}

pub struct Events {
    log: Mutex<(u64, VecDeque<(u64, Event)>)>,
    tx: broadcast::Sender<(u64, Event)>,
    seq: watch::Sender<u64>,
}

impl Default for Events {
    fn default() -> Self {
        Self::new()
    }
}

impl Events {
    pub fn new() -> Self {
        Self::starting_at(0)
    }

    /// A log whose first event is numbered `last + 1`. A device starts above every number it
    /// handed out before a restart, so an app's `after` cursor never skips new events.
    pub fn starting_at(last: u64) -> Self {
        Events {
            log: Mutex::new((last, VecDeque::new())),
            tx: broadcast::channel(1024).0,
            seq: watch::channel(last).0,
        }
    }

    pub fn emit(&self, e: Event) {
        let mut log = self.log.lock().unwrap();
        log.0 += 1;
        let n = log.0;
        log.1.push_back((n, e.clone()));
        while log.1.len() > KEEP {
            log.1.pop_front();
        }
        drop(log);
        let _ = self.tx.send((n, e));
        self.seq.send_replace(n);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<(u64, Event)> {
        self.tx.subscribe()
    }

    pub fn last(&self) -> u64 {
        self.log.lock().unwrap().0
    }

    /// Events after `after` (at most `limit`).
    pub fn after(&self, after: u64, limit: usize) -> Vec<(u64, Event)> {
        self.log
            .lock()
            .unwrap()
            .1
            .iter()
            .filter(|(n, _)| *n > after)
            .take(limit)
            .cloned()
            .collect()
    }

    /// Wait up to `timeout` for an event after `after`.
    pub async fn wait_after(
        &self,
        after: u64,
        limit: usize,
        timeout: Duration,
    ) -> Vec<(u64, Event)> {
        let mut rx = self.seq.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let got = self.after(after, limit);
            if !got.is_empty() {
                return got;
            }
            if tokio::time::timeout_at(deadline, rx.changed())
                .await
                .is_err()
            {
                return vec![];
            }
        }
    }
}
