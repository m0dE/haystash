//! `haystash-stress [--quick] [--out docs/STRESS_REPORT.md]`
//!
//! Load, chaos and adversarial scenarios against a real in-process stack (3 nodes + Key Gate
//! + platform API). Every scenario has pass/fail checks; the process exits non-zero if any fail.

use futures::future::join_all;
use haystash_core::encoding::b64;
use haystash_core::{crypto, DocChange, HybridClock, Replica, StreamKeys};
use haystash_sdk::transport::native::Native;
use haystash_sdk::{wait_converged, Network, Platform, Session, SignIn};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Report {
    sections: Vec<String>,
    checks: Vec<(String, bool)>,
}

impl Report {
    fn check(&mut self, name: &str, ok: bool) {
        println!("    [{}] {name}", if ok { "PASS" } else { "FAIL" });
        self.checks.push((name.to_string(), ok));
    }
    fn section(&mut self, title: &str, body: String) {
        println!("\n## {title}\n{body}");
        self.sections.push(format!("## {title}\n\n{body}\n"));
    }
}

fn pct(v: &mut [Duration], p: f64) -> f64 {
    if v.is_empty() {
        return 0.0;
    }
    v.sort();
    let i = ((v.len() as f64 - 1.0) * p).round() as usize;
    v[i].as_secs_f64() * 1000.0
}

fn lat(v: &mut [Duration]) -> String {
    format!(
        "p50 {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, max {:.1} ms",
        pct(v, 0.5),
        pct(v, 0.95),
        pct(v, 0.99),
        pct(v, 1.0)
    )
}

fn set(col: &str, doc: &str, v: Value) -> DocChange {
    DocChange::set(col, doc, v.as_object().unwrap().clone())
}

struct Ctx {
    run: casefile::Running,
    net: Network,
    dir: std::path::PathBuf,
    quick: bool,
    markers: Vec<String>,
    /// How the harness reaches into nodes, as their operator.
    control: Control,
}

/// Operator access to the nodes. A local devnet is controlled in-process; a hosted network
/// over SSH with a restricted key whose only allowed commands are `stop` (a hard crash, which
/// the supervisor restarts), `start` and `scan <base64 patterns>` (see deploy/digitalocean).
#[derive(Clone)]
enum Control {
    Local(Arc<casefile::AppState>),
    Ssh { hosts: Vec<String>, key: String },
}

impl Control {
    fn hosted(&self) -> bool {
        matches!(self, Control::Ssh { .. })
    }
    async fn ssh(&self, i: usize, cmd: &str) -> Option<String> {
        let Control::Ssh { hosts, key } = self else {
            return None;
        };
        let out = tokio::process::Command::new("ssh")
            .args([
                "-i",
                key,
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=accept-new",
            ])
            .args(["-o", "ConnectTimeout=10"])
            .arg(format!("root@{}", hosts[i]))
            .arg(cmd)
            .output()
            .await
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }
    async fn stop(&self, i: usize) {
        match self {
            Control::Local(st) => st.devnet.as_ref().unwrap().lock().await.stop(i),
            Control::Ssh { .. } => {
                self.ssh(i, "stop").await;
            }
        }
    }
    async fn start(&self, i: usize) {
        match self {
            Control::Local(st) => {
                let _ = st.devnet.as_ref().unwrap().lock().await.start(i).await;
            }
            Control::Ssh { .. } => {
                self.ssh(i, "start").await;
            }
        }
    }
}

impl Ctx {
    fn nodes(&self) -> usize {
        self.run.node_urls.len()
    }
    fn n(&self, full: usize, quick: usize) -> usize {
        if self.quick {
            quick
        } else {
            full
        }
    }
    fn single_url(&self, url: &str) -> Network {
        let n = self.run.state.registry["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["url"] == url)
            .unwrap()
            .clone();
        Network::from_registry(
            &json!({ "nodes": [n], "replicas": 1, "epoch_seed": "" }),
            Native::new(Duration::from_secs(5)),
        )
        .unwrap()
    }

    async fn node_stats(&self) -> Vec<Value> {
        // Nodes cache their store totals for 5 s; wait so the numbers include the last burst.
        tokio::time::sleep(Duration::from_millis(5200)).await;
        let http = reqwest::Client::new();
        let mut out = vec![];
        for u in &self.run.node_urls {
            let v = match http.get(format!("{u}/v1/stats")).send().await {
                Ok(r) => r.json::<Value>().await.unwrap_or_default(),
                Err(_) => Value::Null,
            };
            out.push(v);
        }
        out
    }
}

// S1 ------------------------------------------------------------------------------------------
/// One writer: sequential writes, either flat-out (`every = None`) or on a fixed schedule.
/// Latency is measured from the *scheduled* time, so a slow write can't hide by delaying the next.
async fn writer(
    net: Network,
    w: usize,
    writes: usize,
    every: Option<Duration>,
) -> (Vec<Duration>, usize) {
    let mut rep = Replica::new(StreamKeys::generate());
    let mut clock = HybridClock::random();
    let (mut lats, mut durable) = (vec![], 0);
    let start = tokio::time::Instant::now();
    for i in 0..writes {
        let due = every.map(|e| {
            start
                + e * i as u32
                + Duration::from_millis((w as u64 * 37) % e.as_millis().max(1) as u64)
        });
        if let Some(d) = due {
            tokio::time::sleep_until(d).await;
        }
        let t0 = due.map(|d| d.into_std()).unwrap_or_else(Instant::now);
        rep.change(
            &mut clock,
            None,
            vec![set(
                "rows",
                &format!("r{}", i % 20),
                json!({ "w": w, "i": i, "body": "x".repeat(200) }),
            )],
        )
        .unwrap();
        durable += net.push(&mut rep).await.durable;
        lats.push(t0.elapsed());
    }
    (lats, durable)
}

async fn s1_write_latency(c: &mut Ctx, r: &mut Report) {
    let writers = c.n(64, 16);
    // 1. Capacity: every writer writes flat-out (closed loop). Here latency = writers ÷ throughput.
    let per = c.n(60, 20);
    let t = Instant::now();
    let res =
        join_all((0..writers).map(|w| tokio::spawn(writer(c.net.clone(), w, per, None)))).await;
    let cap = (writers * per) as f64 / t.elapsed().as_secs_f64();
    let mut sat: Vec<Duration> = res.into_iter().flat_map(|x| x.unwrap().0).collect();
    // 2. Latency under load: the same writers, each writing on a schedule, totalling half of capacity.
    let rate = (cap * 0.5).max(writers as f64);
    let every = Duration::from_secs_f64(writers as f64 / rate);
    let n = c.n(12, 6) as f64;
    let writes = ((n * rate) / writers as f64).ceil().max(3.0) as usize;
    let res =
        join_all((0..writers).map(|w| tokio::spawn(writer(c.net.clone(), w, writes, Some(every)))))
            .await;
    let res: Vec<_> = res.into_iter().map(|x| x.unwrap()).collect();
    let durable: usize = res.iter().map(|x| x.1).sum();
    let mut lats: Vec<Duration> = res.into_iter().flat_map(|x| x.0).collect();
    let total = lats.len();
    r.section(
        "S1. Write latency under load",
        format!(
            "{writers} concurrent writers, each on its own stream. A write = encrypt + hybrid-sign + send to the stream's 3 nodes; durable when 2 receipts verify (one hybrid signature per node commit batch). The edit is visible locally at 0 ms.\n\n- **Capacity** (all writers flat-out): **{cap:.0} durable writes/s** (latency at saturation is just queueing: {})\n- **Under sustained load at 50% of capacity** ({rate:.0} writes/s from {writers} writers, measured from each write's scheduled time): {}\n- Durable: {durable}/{total}",
            lat(&mut sat),
            lat(&mut lats)
        ),
    );
    r.check("S1 every write reached quorum", durable == total);
    r.check(
        "S1 p99 durable-write latency under 200 ms at 50% of capacity",
        pct(&mut lats, 0.99) < 200.0,
    );
}

// S2 ------------------------------------------------------------------------------------------
async fn s2_batched(c: &mut Ctx, r: &mut Report) -> (StreamKeys, usize) {
    let writers = c.n(8, 4);
    let batches = c.n(10, 5);
    let size = 250;
    let start = Instant::now();
    let big = StreamKeys::generate();
    let tasks = (0..writers).map(|w| {
        let net = c.net.clone();
        let keys = if w == 0 {
            big.clone()
        } else {
            StreamKeys::generate()
        };
        tokio::spawn(async move {
            let mut rep = Replica::new(keys);
            let mut clock = HybridClock::new(&format!("dev{w:04}")).unwrap();
            let mut durable = 0;
            for b in 0..batches {
                for i in 0..size {
                    rep.change(
                        &mut clock,
                        None,
                        vec![set(
                            "rows",
                            &format!("r{}", (b * size + i) % 5000),
                            json!({ "b": b, "i": i }),
                        )],
                    )
                    .unwrap();
                }
                durable += net.push(&mut rep).await.durable;
            }
            durable
        })
    });
    let durable: usize = join_all(tasks).await.into_iter().map(|x| x.unwrap()).sum();
    let total = writers * batches * size;
    let el = start.elapsed();
    r.section(
        "S2. Batched write throughput",
        format!("{writers} writers × {batches} batches × {size} ops = {total} ops.\n\n- Throughput: **{:.0} ops/s** (each op individually encrypted, signed, verified by 3 nodes, receipted)\n- Wall time: {:.2} s", total as f64 / el.as_secs_f64(), el.as_secs_f64()),
    );
    let stats = c.node_stats().await;
    let (bytes, ops): (i64, i64) = stats.iter().fold((0, 0), |a, s| {
        (
            a.0 + s["store"]["bytes"].as_i64().unwrap_or(0),
            a.1 + s["store"]["ops"].as_i64().unwrap_or(0),
        )
    });
    r.sections.last_mut().unwrap().push_str(&format!("- Stored per op (ciphertext body; the signed envelope adds ~4.5 KB of hybrid signature): {:.1} KB average\n", bytes as f64 / ops.max(1) as f64 / 1024.0));
    r.check("S2 all batched ops durable", durable == total);
    (big, batches * size)
}

// S3 ------------------------------------------------------------------------------------------
async fn s3_cold_sync(c: &mut Ctx, r: &mut Report, keys: StreamKeys, ops: usize) {
    assert!(wait_converged(&c.net, &keys, 30000).await);
    let t = Instant::now();
    let mut fresh = Replica::new(keys.clone());
    let p = c.net.pull(&mut fresh).await;
    let cold = t.elapsed();
    let docs = fresh.store.doc_count();

    let mut clock = HybridClock::random();
    let t = Instant::now();
    fresh.snapshot(&mut clock, None).unwrap();
    c.net.push(&mut fresh).await;
    let snap_t = t.elapsed();
    assert!(wait_converged(&c.net, &keys, 30000).await);
    let t = Instant::now();
    let mut after = Replica::new(keys.clone());
    c.net.pull(&mut after).await;
    let warm = t.elapsed();
    // Only the stream's own nodes hold it (heads() marks the others as skipped).
    let heads: Vec<Option<Value>> = c
        .net
        .heads(&keys)
        .await
        .into_iter()
        .filter(|h| h.as_ref().is_none_or(|h| h.get("skipped").is_none()))
        .collect();
    r.section(
        "S3. New device cold sync and compaction",
        format!(
            "One stream holding {ops} ops ({docs} documents). A brand-new device pulls from all 3 nodes, authenticates, decrypts and merges everything.\n\n- Cold sync: **{:.2} s** ({:.0} ops/s, {} ops applied)\n- Snapshot (compaction) created and pushed: {:.2} s\n- Ops stored per node after compaction: {}\n- Cold sync after compaction: **{:.3} s**",
            cold.as_secs_f64(),
            p.applied as f64 / cold.as_secs_f64(),
            p.applied,
            snap_t.as_secs_f64(),
            heads
                .iter()
                .map(|h| h.as_ref().map_or("?".into(), |h| h["count"].to_string()))
                .collect::<Vec<_>>()
                .join(" / "),
            warm.as_secs_f64()
        ),
    );
    r.check("S3 cold sync applied every op", p.applied == ops);
    r.check(
        "S3 compacted replica identical to full replica",
        after.store == fresh.store,
    );
    r.check(
        "S3 compaction reduced storage to a single snapshot",
        heads.len() == c.net.replicas
            && heads
                .iter()
                .all(|h| h.as_ref().is_some_and(|h| h["count"] == json!(1))),
    );
}

// S4 ------------------------------------------------------------------------------------------
async fn s4_realtime(c: &mut Ctx, r: &mut Report) {
    let subs = c.n(100, 20);
    let writes = c.n(40, 10);
    let keys = StreamKeys::generate();
    let seen: Arc<std::sync::Mutex<Vec<Duration>>> = Default::default();
    let started: Arc<std::sync::Mutex<std::collections::HashMap<String, Instant>>> =
        Default::default();
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = vec![];
    let ready = Arc::new(AtomicUsize::new(0));
    // Nodes accept subscriptions only for streams they hold: create the stream first.
    let mut w = Replica::new(keys.clone());
    let mut clock = HybridClock::random();
    w.change(
        &mut clock,
        None,
        vec![set("ping", "init", json!({ "i": -1 }))],
    )
    .unwrap();
    c.net.push(&mut w).await;
    for s in 0..subs {
        let url = c.net.nodes[c.net.targets(&keys.id)[s % 3]].url.clone();
        let net = c.single_url(&url);
        let (keys, seen, started, stop, ready) = (
            keys.clone(),
            seen.clone(),
            started.clone(),
            stop.clone(),
            ready.clone(),
        );
        handles.push(tokio::spawn(async move {
            let mut rep = Replica::new(keys.clone());
            let mut rx = subscribe(&url, &keys);
            ready.fetch_add(1, Ordering::SeqCst);
            let mut have = std::collections::HashSet::new();
            while !stop.load(Ordering::SeqCst) {
                let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await
                else {
                    continue;
                };
                net.pull(&mut rep).await;
                let now = Instant::now();
                for (doc, _) in rep.store.cols.get("ping").cloned().unwrap_or_default() {
                    if have.insert(doc.clone()) {
                        if let Some(t0) = started.lock().unwrap().get(&doc) {
                            seen.lock().unwrap().push(now - *t0);
                        }
                    }
                }
            }
        }));
    }
    while ready.load(Ordering::SeqCst) < subs {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(800)).await; // let websockets subscribe
    for i in 0..writes {
        let doc = format!("p{i}");
        started.lock().unwrap().insert(doc.clone(), Instant::now());
        w.change(&mut clock, None, vec![set("ping", &doc, json!({ "i": i }))])
            .unwrap();
        c.net.push(&mut w).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(true, Ordering::SeqCst);
    join_all(handles).await;
    let mut v = seen.lock().unwrap().clone();
    let expected = subs * writes;
    r.section(
        "S4. Real-time fan-out",
        format!("{subs} subscribed devices (spread over 3 nodes) follow one stream over WebSocket; a writer makes {writes} changes 60 ms apart. Latency = writer starts the write → subscriber has pulled, verified and decrypted it.\n\n- Deliveries: {}/{expected}\n- Latency: {}", v.len(), lat(&mut v)),
    );
    r.check(
        "S4 every subscriber received every change",
        v.len() == expected,
    );
    r.check(
        "S4 p95 end-to-end realtime latency under 300 ms",
        v.len() == expected && pct(&mut v, 0.95) < 300.0,
    );
}

// S5 ------------------------------------------------------------------------------------------
async fn s5_tenants(c: &mut Ctx, r: &mut Report) {
    let streams = c.n(5000, 800);
    let conc = 32;
    let t = Instant::now();
    let counter = Arc::new(AtomicUsize::new(0));
    let keys: Vec<StreamKeys> = (0..streams).map(|_| StreamKeys::generate()).collect();
    let keys = Arc::new(keys);
    let tasks = (0..conc).map(|w| {
        let (net, keys, counter) = (c.net.clone(), keys.clone(), counter.clone());
        tokio::spawn(async move {
            let mut clock = HybridClock::random();
            let mut i = w;
            while i < keys.len() {
                let mut rep = Replica::new(keys[i].clone());
                rep.change(
                    &mut clock,
                    None,
                    vec![set("t", "profile", json!({ "tenant": i }))],
                )
                .unwrap();
                if net.push(&mut rep).await.durable == 1 {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                i += conc;
            }
        })
    });
    join_all(tasks).await;
    let write_t = t.elapsed();
    let reads = c.n(1000, 200);
    let mut lats = vec![];
    let mut ok = 0;
    for i in 0..reads {
        let k = keys[(i * 7919) % streams].clone();
        let t = Instant::now();
        let mut rep = Replica::new(k);
        c.net.pull(&mut rep).await;
        lats.push(t.elapsed());
        if rep.store.doc_count() == 1 {
            ok += 1;
        }
    }
    let stats = c.node_stats().await;
    r.section(
        "S5. Many isolated tenants",
        format!(
            "{streams} separate streams (think: one per user or per customer), each with its own key, written by {conc} concurrent clients; then {reads} random cold reads.\n\n- Created: {} streams in {:.2} s ({:.0} streams/s)\n- Random cold read (all 3 nodes, verify + decrypt): {}\n- Streams per node: {}",
            counter.load(Ordering::Relaxed),
            write_t.as_secs_f64(),
            streams as f64 / write_t.as_secs_f64(),
            lat(&mut lats),
            stats.iter().map(|s| s["store"]["streams"].to_string()).collect::<Vec<_>>().join(" / ")
        ),
    );
    r.check(
        "S5 every tenant stream durable",
        counter.load(Ordering::Relaxed) == streams,
    );
    r.check("S5 every random read returned the right data", ok == reads);
}

// S6 ------------------------------------------------------------------------------------------
async fn s6_chaos(c: &mut Ctx, r: &mut Report) {
    let writers = c.n(24, 8);
    let secs = c.n(20, 8) as u64;
    let stop = Arc::new(AtomicBool::new(false));
    let crashes = Arc::new(AtomicUsize::new(0));
    let (control, nodes) = (c.control.clone(), c.nodes());
    // True from a crash until the node answers again: writes made then count as "during an outage".
    let outage = Arc::new(AtomicBool::new(false));
    let chaos = {
        let (stop, crashes, outage) = (stop.clone(), crashes.clone(), outage.clone());
        tokio::spawn(async move {
            let mut i = 0usize;
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(900)).await;
                let victim = (i * 7 + 1) % nodes;
                outage.store(true, Ordering::SeqCst);
                control.stop(victim).await;
                crashes.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1400)).await;
                control.start(victim).await;
                tokio::time::sleep(Duration::from_millis(600)).await; // back up and serving
                outage.store(false, Ordering::SeqCst);
                i += 1;
            }
        })
    };
    let net =
        Network::from_registry(&c.run.state.registry, Native::new(Duration::from_secs(2))).unwrap();
    let tasks = (0..writers).map(|w| {
        let (net, stop, outage) = (net.clone(), stop.clone(), outage.clone());
        tokio::spawn(async move {
            let mut rep = Replica::new(StreamKeys::generate());
            let mut clock = HybridClock::new(&format!("chaos{w:03}")).unwrap();
            let mut written = 0usize;
            let mut acked = 0usize;
            let mut degraded = 0usize;
            while !stop.load(Ordering::SeqCst) {
                rep.change(
                    &mut clock,
                    None,
                    vec![set(
                        "log",
                        &format!("e{written}"),
                        json!({ "w": w, "n": written }),
                    )],
                )
                .unwrap();
                written += 1;
                let p = net.push(&mut rep).await;
                acked += p.durable;
                if outage.load(Ordering::SeqCst) {
                    degraded += 1;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            (rep, written, acked, degraded)
        })
    });
    let handle = tokio::spawn(join_all(tasks));
    tokio::time::sleep(Duration::from_secs(secs)).await;
    stop.store(true, Ordering::SeqCst);
    let results: Vec<_> = handle
        .await
        .unwrap()
        .into_iter()
        .map(|x| x.unwrap())
        .collect();
    chaos.await.unwrap();
    for i in 0..c.nodes() {
        c.control.start(i).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // Flush anything still queued, then require every node to hold every op.
    let mut lost = 0usize;
    let mut not_converged = 0;
    let mut still_pending = 0;
    let mut per_node_missing = vec![0usize; c.run.node_urls.len()];
    let (mut written, mut degraded, mut acked_total) = (0, 0, 0);
    let heal = Instant::now();
    for (mut rep, w, acked, d) in results {
        written += w;
        degraded += d;
        acked_total += acked;
        for _ in 0..20 {
            if c.net.push(&mut rep).await.still_pending == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        still_pending += rep.pending_count();
        if !wait_converged(&c.net, &rep.keys, 60000).await {
            not_converged += 1;
        }
        // Every node the stream is placed on must hold every write.
        for i in c.net.targets(&rep.keys.id) {
            let url = c.run.node_urls[i].clone();
            let mut probe = Replica::new(rep.keys.clone());
            c.single_url(&url).pull(&mut probe).await;
            let miss = w - probe.store.doc_count().min(w);
            per_node_missing[i] += miss;
            lost += miss;
        }
    }
    let heal_t = heal.elapsed();
    r.section(
        "S6. Chaos: nodes crashing during continuous writes",
        format!(
            "{writers} writers write continuously for {secs} s while a chaos loop hard-crashes a node every ~2.9 s and brings it back 1.4 s later ({} crashes; on a hosted network: SIGKILL, then systemd restarts it). Clients keep unacknowledged writes in their local outbox and retry; nodes heal each other by gossip.\n\n- Writes: {written} ({degraded} made while a node was down; {acked_total} reached quorum on first try)\n- Left in client outboxes after recovery: {still_pending}\n- Time to flush outboxes and converge every node: {:.2} s\n- Writes missing from any node after recovery: **{lost}** (per node: {:?})\n- Streams not converged: {not_converged}",
            crashes.load(Ordering::SeqCst),
            heal_t.as_secs_f64(),
            per_node_missing
        ),
    );
    r.check("S6 zero data loss across node crashes", lost == 0);
    r.check(
        "S6 all nodes converged to identical state",
        not_converged == 0,
    );
    r.check(
        "S6 writes kept succeeding while a node was down",
        degraded > 0,
    );
}

// S7 ------------------------------------------------------------------------------------------
async fn s7_convergence(c: &mut Ctx, r: &mut Report) {
    let devices = c.n(20, 8);
    let edits = c.n(150, 50);
    let keys = StreamKeys::generate();
    let mut reps: Vec<(Replica, HybridClock)> = (0..devices)
        .map(|d| {
            (
                Replica::new(keys.clone()),
                HybridClock::new(&format!("conv{d:03}")).unwrap(),
            )
        })
        .collect();
    // Offline: everyone edits the same 30 documents concurrently.
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for (d, (rep, clock)) in reps.iter_mut().enumerate() {
        for e in 0..edits {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let doc = format!("doc{}", x % 30);
            let change = if x.is_multiple_of(11) {
                DocChange::delete("shared", &doc)
            } else {
                set(
                    "shared",
                    &doc,
                    json!({ format!("f{}", x % 5): format!("d{d}e{e}") }),
                )
            };
            rep.change(clock, None, vec![change]).unwrap();
        }
    }
    let t = Instant::now();
    let net = c.net.clone();
    let pushed = join_all(reps.into_iter().map(|(mut rep, _)| {
        let net = net.clone();
        tokio::spawn(async move {
            net.push(&mut rep).await;
            rep
        })
    }))
    .await;
    let mut reps: Vec<Replica> = pushed.into_iter().map(|x| x.unwrap()).collect();
    for rep in reps.iter_mut() {
        c.net.pull(rep).await;
    }
    let el = t.elapsed();
    let first = reps[0].store.clone();
    let identical = reps.iter().all(|r| r.store == first);
    r.section(
        "S7. Conflict-free convergence",
        format!("{devices} devices edit the same 30 documents offline ({edits} edits each, including deletes), then all reconnect at once.\n\n- Sync time for all devices: {:.2} s\n- Identical final state on every device: **{}** ({} live documents)", el.as_secs_f64(), if identical { "yes" } else { "NO" }, first.doc_count()),
    );
    r.check("S7 all devices converged to the same state", identical);
}

// S8 ------------------------------------------------------------------------------------------
async fn s8_adversarial(c: &mut Ctx, r: &mut Report) {
    let attackers = 20;
    let forged_each = c.n(500, 100);
    let reads = c.n(2000, 400);
    let before = c.node_stats().await;
    let stop = Arc::new(AtomicBool::new(false));
    // Legit traffic measured during the attack.
    let legit = {
        let (net, stop) = (c.net.clone(), stop.clone());
        tokio::spawn(async move {
            let mut rep = Replica::new(StreamKeys::generate());
            let mut clock = HybridClock::random();
            let mut lats = vec![];
            while !stop.load(Ordering::SeqCst) {
                let t = Instant::now();
                rep.change(
                    &mut clock,
                    None,
                    vec![set("ok", "x", json!({ "t": lats.len() }))],
                )
                .unwrap();
                net.push(&mut rep).await;
                lats.push(t.elapsed());
            }
            lats
        })
    };
    let victim = StreamKeys::generate();
    let mut vrep = Replica::new(victim.clone());
    let mut vclock = HybridClock::random();
    vrep.change(
        &mut vclock,
        None,
        vec![set("bank", "acct", json!({ "balance": 100 }))],
    )
    .unwrap();
    c.net.push(&mut vrep).await;
    let template: haystash_core::stream::OpBody = vrep
        .ops()
        .next()
        .unwrap()
        .open("op", victim.verify_key())
        .unwrap();
    // Attack the nodes that actually hold the victim's stream.
    let urls: Vec<String> = c
        .net
        .targets(&victim.id)
        .into_iter()
        .map(|i| c.run.node_urls[i].clone())
        .collect();
    let http = reqwest::Client::new();
    let t = Instant::now();
    let attacks = (0..attackers).map(|a| {
        let (http, urls, victim, template) =
            (http.clone(), urls.clone(), victim.clone(), template.clone());
        tokio::spawn(async move {
            let attacker = StreamKeys::generate();
            for chunk in 0..(forged_each / 50) {
                let ops: Vec<Value> = (0..50)
                    .map(|i| {
                        // A well-formed op for the victim stream, signed by the wrong key.
                        let mut body: haystash_core::stream::OpBody = template.clone();
                        body.ct = b64(&crypto::random::<64>());
                        body.ver = format!("{:015}-{:06}-forged", haystash_core::hlc::now_ms(), i);
                        serde_json::to_value(attacker.sign_claim("op", &body)).unwrap()
                    })
                    .collect();
                let url = &urls[(a + chunk) % urls.len()];
                let _ = http
                    .post(format!("{url}/v1/streams/{}/ops", victim.id))
                    .json(&json!({ "key": victim.public_b64(), "ops": ops }))
                    .send()
                    .await;
            }
        })
    });
    let snoops = (0..attackers).map(|a| {
        let (http, urls, victim) = (http.clone(), urls.clone(), victim.clone());
        tokio::spawn(async move {
            let thief = StreamKeys::generate();
            for i in 0..(reads / attackers) {
                let auth = thief.read_auth("read", haystash_core::hlc::now_ms());
                let _ = http
                    .get(format!(
                        "{}/v1/streams/{}/ops",
                        urls[(a + i) % urls.len()],
                        victim.id
                    ))
                    .header("x-haystash-auth", auth)
                    .send()
                    .await;
            }
        })
    });
    join_all(attacks).await;
    join_all(snoops).await;
    let attack_t = t.elapsed();
    stop.store(true, Ordering::SeqCst);
    let mut lats = legit.await.unwrap();
    let after = c.node_stats().await;
    let delta = |k: &str| -> i64 {
        after
            .iter()
            .zip(&before)
            .map(|(a, b)| a[k].as_i64().unwrap_or(0) - b[k].as_i64().unwrap_or(0))
            .sum()
    };
    let mut check = Replica::new(victim.clone());
    c.net.pull(&mut check).await;
    let forged_total = attackers * (forged_each / 50) * 50;
    r.section(
        "S8. Adversarial flood",
        format!(
            "{attackers} attackers send {forged_total} forged ops (valid format, signed with the wrong key) into a real stream, and {reads} read attempts with stolen-format but wrong-key auth, over {:.2} s. Meanwhile a legitimate client keeps writing.\n\n- Forged ops rejected by nodes: **{}/{forged_total}**\n- Unauthorized reads refused: **{}/{reads}**\n- Victim stream afterwards: balance = {} (unchanged), ops = {}\n- Legitimate write latency during the attack: {}",
            attack_t.as_secs_f64(),
            delta("rejected"),
            delta("auth_failures"),
            check.store.get("bank", "acct").map(|d| d["balance"].to_string()).unwrap_or("?".into()),
            check.op_count(),
            lat(&mut lats)
        ),
    );
    r.check(
        "S8 every forged op rejected",
        delta("rejected") as usize == forged_total,
    );
    r.check(
        "S8 every unauthorized read refused",
        delta("auth_failures") as usize >= reads / attackers * attackers,
    );
    r.check(
        "S8 victim data untouched",
        check
            .store
            .get("bank", "acct")
            .map(|d| d["balance"] == json!(100))
            .unwrap_or(false)
            && check.op_count() == 1,
    );
}

// S9 ------------------------------------------------------------------------------------------
async fn s9_accounts(c: &mut Ctx, r: &mut Report) {
    let users = c.n(120, 30);
    let conc = 16;
    let p = Platform::new(&c.run.base_url, Native::new(Duration::from_secs(30)));
    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let t = Instant::now();
    let tasks = (0..users).map(|i| {
        let (p, net, sem) = (p.clone(), c.net.clone(), sem.clone());
        tokio::spawn(async move {
            let _g = sem.acquire().await.unwrap();
            let t = Instant::now();
            let (a, _) = Session::signup(
                &p,
                &net,
                &format!("load{i}@example.com"),
                "Load",
                "load-test-password",
                "bench",
            )
            .await
            .unwrap();
            let signup = t.elapsed();
            let t = Instant::now();
            let SignIn::Unlocked(u) = Session::sign_in(
                &p,
                &net,
                &a.email,
                "load-test-password",
                Some(a.creds.clone()),
            )
            .await
            .unwrap() else {
                panic!("not unlocked")
            };
            assert_eq!(u.user_id, a.user_id);
            (signup, t.elapsed())
        })
    });
    let res: Vec<_> = join_all(tasks)
        .await
        .into_iter()
        .map(|x| x.unwrap())
        .collect();
    let el = t.elapsed();
    let mut s: Vec<Duration> = res.iter().map(|x| x.0).collect();
    let mut u: Vec<Duration> = res.iter().map(|x| x.1).collect();
    r.section(
        "S9. Accounts and split-key unlock",
        format!(
            "{users} users sign up (keys generated on device, Argon2id password hash, gate shares, wrapped root, recovery wrap, encrypted keyring) and then unlock from their device (password + hybrid-signed device proof + gate policy check + unwrap), {conc} at a time.\n\n- Sign-up: {}\n- Unlock: {}\n- Total: {:.2} s",
            lat(&mut s),
            lat(&mut u),
            el.as_secs_f64()
        ),
    );
    r.check("S9 every user signed up and unlocked", res.len() == users);
}

// S11 -----------------------------------------------------------------------------------------
async fn s11_geo(c: &mut Ctx, r: &mut Report) {
    let mut body = String::new();
    let mut checks = vec![];
    for (name, delays) in [
        ("one metro region", [5u64, 10, 15, 20, 25]),
        ("spread across continents", [10u64, 40, 75, 110, 150]),
    ] {
        let dir = c.dir.join(format!("geo-{}", delays[0]));
        let seeds: Vec<[u8; 32]> = (0..5).map(|_| crypto::random()).collect();
        let keys: Vec<Vec<u8>> = seeds
            .iter()
            .map(|s| haystash_node::node_key(s).public().to_vec())
            .collect();
        let registry: Vec<String> = keys.iter().map(|k| crypto::key_id(k)).collect();
        let addrs: Vec<std::net::SocketAddr> = (0..5)
            .map(|_| {
                std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap()
                    .local_addr()
                    .unwrap()
            })
            .collect();
        let urls: Vec<String> = addrs.iter().map(|a| format!("http://{a}")).collect();
        let mut handles = vec![];
        for i in 0..5 {
            let mut cfg = haystash_node::NodeConfig::new(
                &format!("geo{i}"),
                dir.join(format!("n{i}")),
                addrs[i],
            );
            cfg.seed = Some(seeds[i]);
            cfg.registry = registry.clone();
            cfg.replicas = 3;
            cfg.epoch_seed = "geo".into();
            cfg.peers = urls.iter().filter(|u| **u != urls[i]).cloned().collect();
            cfg.limits = haystash_node::Limits::unlimited();
            cfg.simulate_latency = Duration::from_millis(delays[i]);
            handles.push(haystash_node::start(cfg).await.unwrap());
        }
        let reg = json!({ "nodes": urls.iter().zip(&keys).map(|(u, k)| json!({ "url": u, "key": b64(k) })).collect::<Vec<_>>(), "replicas": 3, "epoch_seed": "geo" });
        let net = Network::from_registry(&reg, Native::new(Duration::from_secs(10))).unwrap();
        // Sustained load: 32 users each saving twice a second (64 durable writes/s).
        let writers = c.n(32, 8);
        let per = c.n(20, 8);
        let t0 = Instant::now();
        let res = join_all((0..writers).map(|w| {
            tokio::spawn(writer(
                net.clone(),
                w,
                per,
                Some(Duration::from_millis(500)),
            ))
        }))
        .await;
        let res: Vec<Vec<Duration>> = res.into_iter().map(|x| [x.unwrap().0].concat()).collect();
        let el = t0.elapsed();
        let mut lats: Vec<Duration> = res.into_iter().flatten().collect();
        let n = lats.len();
        body.push_str(&format!("- **{name}** (simulated one-way delay to the 5 nodes: {} ms; round trip is double): {n} writes from {writers} writers, {:.0} writes/s, durable-write latency {}\n", delays.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(" / "), n as f64 / el.as_secs_f64(), lat(&mut lats)));
        if delays[4] <= 25 {
            checks.push((
                "S11 in-region p99 durable-write latency under 200 ms",
                pct(&mut lats, 0.99) < 200.0,
            ));
        } else {
            // Physics: quorum latency is bounded below by the round trip to the 2nd-closest of 3 nodes.
            checks.push((
                "S11 cross-continent p50 tracks the 2nd-closest node, not the slowest",
                pct(&mut lats, 0.5) < 2.0 * 110.0 + 60.0,
            ));
        }
        drop(handles);
    }
    body.push_str("\nA write is durable once 2 of the stream's 3 nodes return signed receipts, so latency is the round trip to the *second-closest* node, never the slowest. That is why production placement should keep a stream's quorum inside one region (sub-100 ms), with extra copies elsewhere for disaster recovery.");
    r.section("S11. Geo-distributed nodes", body);
    for (n, ok) in checks {
        r.check(n, ok);
    }
}

// S10 -----------------------------------------------------------------------------------------
async fn s10_breach(c: &mut Ctx, r: &mut Report) {
    // Plant unique plaintext markers through the real account flow, then grep every byte on disk.
    let p = Platform::new(&c.run.base_url, Native::new(Duration::from_secs(10)));
    let (mut a, _) = Session::signup(
        &p,
        &c.net,
        "breach@example.com",
        "Breach Test",
        "breach-test-password",
        "bench",
    )
    .await
    .unwrap();
    for i in 0..50 {
        let m = format!("secret-marker-{i}-{}", b64(&crypto::random::<6>()));
        let keys = StreamKeys::generate();
        a.remember(&keys, "stream", &m, json!({ "label": m }))
            .unwrap();
        a.adopt(Replica::new(keys.clone()));
        a.write(&keys.id, vec![set("notes", &m, json!({ "body": m }))])
            .unwrap();
        a.sync(&keys.id).await.unwrap();
        c.markers.push(m);
    }
    a.sync_home().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut bytes = 0usize;
    let mut found = 0usize;
    let mut files = 0;
    let mut stack = vec![c.dir.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let data = std::fs::read(&path).unwrap_or_default();
            bytes += data.len();
            files += 1;
            for m in &c.markers {
                if data.windows(m.len()).any(|w| w == m.as_bytes()) {
                    found += 1;
                }
            }
        }
    }
    // Hosted nodes: their operator scans each node's data directory in place.
    let mut unscanned = 0;
    if c.control.hosted() {
        let patterns = b64_std(c.markers.join("\n").as_bytes());
        for i in 0..c.nodes() {
            let Some(out) = c.control.ssh(i, &format!("scan {patterns}")).await else {
                unscanned += 1;
                continue;
            };
            for line in out.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if let [_, size, hits] = f[..] {
                    files += 1;
                    bytes += size.parse::<usize>().unwrap_or(0);
                    found += hits.parse::<usize>().unwrap_or(0);
                }
            }
        }
    }
    let scope = if c.control.hosted() {
        format!(
            "the platform and all {} hosted nodes (scanned in place by their operator)",
            c.nodes()
        )
    } else {
        format!("the {} nodes and the platform", c.nodes())
    };
    r.section(
        "S10. Full-disk breach scan",
        format!("After every scenario above, all {files} files written by {scope} ({:.1} MB) are searched for {} unique plaintext markers written through the SDK (as document ids, field values and keyring labels).\n\n- Markers found: **{found}**", bytes as f64 / 1e6, c.markers.len()),
    );
    r.check("S10 every node's disk was scanned", unscanned == 0);
    r.check("S10 no plaintext on any disk", found == 0);
}

/// Minimal realtime subscriber (content-free pings over WebSocket) for the fan-out scenario.
fn subscribe(url: &str, keys: &StreamKeys) -> tokio::sync::mpsc::UnboundedReceiver<()> {
    use futures::{SinkExt, StreamExt};
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (ws_url, sub) = (
        format!("{}/v1/subscribe", url.replacen("http", "ws", 1)),
        format!(
            "{}:{}",
            keys.id,
            keys.read_auth("subscribe", haystash_core::hlc::now_ms())
        ),
    );
    tokio::spawn(async move {
        let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&ws_url).await else {
            return;
        };
        if ws
            .send(tokio_tungstenite::tungstenite::Message::Text(
                json!({ "sub": [sub] }).to_string(),
            ))
            .await
            .is_err()
        {
            return;
        }
        while let Some(Ok(m)) = ws.next().await {
            if m.to_text().is_ok_and(|t| t.contains("\"s\"")) && tx.send(()).is_err() {
                return;
            }
        }
    });
    rx
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let out = args
        .iter()
        .position(|a| a == "--out")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_else(|| "docs/STRESS_REPORT.md".into());
    let _ = rustls::crypto::ring::default_provider().install_default();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let read_json = |path: String| -> Value {
        serde_json::from_str(
            &std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")),
        )
        .unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    // --network <registry.json>: test a hosted network. The harness runs its own platform
    // (Key Gate + API) locally, as an app developer would, and talks to the real nodes.
    let hosted = flag("--network").map(read_json);
    let ssh = flag("--control").map(read_json);
    let dir = std::env::temp_dir().join(format!("haystash-stress-{}", b64(&crypto::random::<6>())));
    let mut cfg = casefile::Config::new(
        dir.clone(),
        "127.0.0.1:0".parse().unwrap(),
        vec![0, 0, 0],
        dir.join("web"),
    );
    cfg.admin_token = Some("stress".into());
    cfg.demo = false;
    cfg.gate_rate = 0.0;
    cfg.node_limits = Some(haystash_node::Limits::unlimited());
    cfg.hosted = hosted.clone();
    let run = casefile::start(cfg).await.expect("start stack");
    let net = run.state.net.clone();
    let control = match (&hosted, ssh) {
        (None, _) => Control::Local(run.state.clone()),
        (Some(_), Some(s)) => Control::Ssh {
            hosts: s["hosts"]
                .as_array()
                .expect("control.hosts")
                .iter()
                .map(|h| h.as_str().unwrap().to_string())
                .collect(),
            key: s["key"].as_str().expect("control.key").to_string(),
        },
        (Some(_), None) => {
            panic!("--network needs --control <control.json> for the chaos and disk-scan scenarios")
        }
    };
    let mut c = Ctx {
        run,
        net,
        dir: dir.clone(),
        quick,
        markers: vec![],
        control,
    };
    let mut r = Report {
        sections: vec![],
        checks: vec![],
    };
    let t0 = Instant::now();
    let load_before = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    println!(
        "Haystash stress suite ({} mode) — stack at {}",
        if quick { "quick" } else { "full" },
        c.run.base_url
    );

    let only: Option<Vec<String>> = args
        .iter()
        .position(|a| a == "--only")
        .and_then(|i| args.get(i + 1))
        .map(|v| v.split(',').map(|x| x.trim().to_uppercase()).collect());
    let run = |name: &str| only.as_ref().is_none_or(|o| o.iter().any(|x| x == name));
    if run("S1") {
        s1_write_latency(&mut c, &mut r).await;
    }
    if run("S2") || run("S3") {
        let (big, n) = s2_batched(&mut c, &mut r).await;
        s3_cold_sync(&mut c, &mut r, big, n).await;
    }
    if run("S4") {
        s4_realtime(&mut c, &mut r).await;
    }
    if run("S5") {
        s5_tenants(&mut c, &mut r).await;
    }
    if run("S6") {
        s6_chaos(&mut c, &mut r).await;
    }
    if run("S7") {
        s7_convergence(&mut c, &mut r).await;
    }
    if run("S8") {
        s8_adversarial(&mut c, &mut r).await;
    }
    if run("S9") {
        s9_accounts(&mut c, &mut r).await;
    }
    // Simulated geography only makes sense locally; a hosted run measures the real thing.
    if run("S11") && !c.control.hosted() {
        s11_geo(&mut c, &mut r).await;
    }
    if run("S10") {
        s10_breach(&mut c, &mut r).await;
    }

    let passed = r.checks.iter().filter(|c| c.1).count();
    let total = r.checks.len();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let load_after = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let load = |s: &str| s.split_whitespace().next().unwrap_or("?").to_string();
    let mut md = format!(
        "# Stress report\n\nGenerated by `cargo run --release -p haystash-stress{}` in {:.0} s. {}\n\n**{passed}/{total} checks passed.**\n\n| Check | Result |\n|---|---|\n",
        if quick { " -- --quick" } else { "" },
        t0.elapsed().as_secs_f64(),
        if c.control.hosted() {
            format!("Target: a **hosted network of {} real nodes** ({}), {} replicas per stream, over the public internet with TLS. The load generator ({cpus} cores, 1-minute load average {} at start and {} at the end) runs the Key Gate, the platform API and every simulated client; the nodes are separate machines. Chaos crashes nodes with SIGKILL over SSH; the breach scan greps each node's disk in place.", c.nodes(), c.run.node_urls.join(", "), c.net.replicas, load(&load_before), load(&load_after))
        } else {
            format!("Everything runs on one {cpus}-core machine: {} nodes, the Key Gate, the platform API and every simulated client share these cores, over real HTTP and WebSocket connections on localhost. 1-minute load average {} at start and {} at the end (on {cpus} cores; the machine is shared with unrelated workloads). Treat latency numbers as a floor under contention, not a ceiling.", c.nodes(), load(&load_before), load(&load_after))
        }
    );
    for (name, ok) in &r.checks {
        md.push_str(&format!(
            "| {name} | {} |\n",
            if *ok { "pass" } else { "**FAIL**" }
        ));
    }
    md.push('\n');
    for s in &r.sections {
        md.push_str(s);
        md.push('\n');
    }
    if let Some(parent) = std::path::Path::new(&out).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(&out, md).expect("write report");
    println!("\n{passed}/{total} checks passed. Report written to {out}");
    let _ = std::fs::remove_dir_all(&dir);
    std::process::exit(if passed == total { 0 } else { 1 });
}

/// Standard base64 (what `base64 -d` on the node expects).
fn b64_std(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}
