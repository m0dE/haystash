//! The platform's storage prober: writes its own probe data, keeps the node receipts, and
//! later audits random receipts (M8). A receipt followed by a signed denial is verifiable
//! evidence; silence only lowers reputation (it isn't provable).

use haystash_core::{DocChange, HybridClock, Replica, StreamKeys};
use haystash_sdk::{Audit, Network};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default, Clone, Serialize)]
pub struct Score {
    pub audits: u64,
    pub held: u64,
    pub unreachable: u64,
    pub faults: u64,
}

impl Score {
    /// 0..100: proven faults disqualify; unanswered audits cost proportionally.
    pub fn reputation(&self) -> f64 {
        if self.faults > 0 {
            0.0
        } else {
            (100.0 * (1.0 - self.unreachable as f64 / self.audits.max(1) as f64)).round()
        }
    }
}

pub struct Prober {
    net: Network,
    keys: Vec<StreamKeys>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    scores: BTreeMap<String, Score>,
    sent: Vec<(usize, usize, String, haystash_core::audit::ReceiptProof)>,
    evidence: Vec<Value>,
    rounds: u64,
}

impl Prober {
    pub fn new(net: Network) -> Self {
        Prober {
            net,
            keys: (0..8).map(|_| StreamKeys::generate()).collect(),
            state: Mutex::new(State::default()),
        }
    }

    pub fn spawn(self: Arc<Self>, every: Duration) {
        tokio::spawn(async move {
            let mut reps: Vec<Replica> =
                self.keys.iter().map(|k| Replica::new(k.clone())).collect();
            let mut clock = HybridClock::random();
            loop {
                self.round(&mut reps, &mut clock).await;
                tokio::time::sleep(every).await;
            }
        });
    }

    async fn round(&self, reps: &mut [Replica], clock: &mut HybridClock) {
        let round = {
            let mut st = self.state.lock().unwrap();
            st.rounds += 1;
            st.rounds
        };
        for (s, rep) in reps.iter_mut().enumerate() {
            let Ok(op) = rep.change(
                clock,
                None,
                // A fixed set of documents, compacted regularly: probing costs nodes a bounded
                // amount of storage no matter how long it runs.
                vec![DocChange::set(
                    "probe",
                    &format!("p{}", round % 32),
                    [("t".to_string(), json!(round))],
                )],
            ) else {
                continue;
            };
            if round % 50 == 0 {
                let _ = rep.snapshot(clock, None);
            }
            let pushed = self.net.push(rep).await;
            let mut st = self.state.lock().unwrap();
            for (node, rc) in pushed.receipts {
                st.sent.push((s, node, op.id(), rc));
            }
            let n = st.sent.len();
            if n > 4000 {
                st.sent.drain(..n - 2000);
            }
        }
        let picks: Vec<_> = {
            let st = self.state.lock().unwrap();
            if st.sent.is_empty() {
                return;
            }
            (0..8)
                .map(|j| st.sent[((round as usize) * 7919 + j * 104_729) % st.sent.len()].clone())
                .collect()
        };
        for (s, node, op, rc) in picks {
            let res = self.net.audit(&self.keys[s], node, &rc, &op).await;
            let mut st = self.state.lock().unwrap();
            let id = self.net.nodes[node].key.id();
            let sc = st.scores.entry(id.clone()).or_default();
            sc.audits += 1;
            match res {
                Audit::Held => sc.held += 1,
                Audit::Unreachable => sc.unreachable += 1,
                Audit::Fault {
                    fault,
                    receipt,
                    statement,
                } => {
                    sc.faults += 1;
                    if !st.evidence.iter().any(|e| {
                        e["fault"]["op"] == json!(fault.op)
                            && e["fault"]["node"] == json!(fault.node)
                    }) {
                        st.evidence.push(json!({ "fault": fault, "receipt": receipt, "statement": statement, "stream_key": self.keys[s].public_b64() }));
                    }
                }
            }
        }
    }

    pub fn report(&self) -> Value {
        let st = self.state.lock().unwrap();
        let nodes: BTreeMap<&String, Value> = st
            .scores
            .iter()
            .map(|(k, v)| (k, json!({ "score": v, "reputation": v.reputation() })))
            .collect();
        json!({ "rounds": st.rounds, "nodes": nodes, "evidence": st.evidence })
    }

    /// For the demo: every probe op a given node acknowledged.
    pub fn acknowledged_by(&self, node: usize) -> Vec<(String, String)> {
        self.state
            .lock()
            .unwrap()
            .sent
            .iter()
            .filter(|x| x.1 == node)
            .map(|(s, _, op, _)| (self.keys[*s].id.clone(), op.clone()))
            .collect()
    }
}
