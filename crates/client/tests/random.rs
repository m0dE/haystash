//! Devices, senders and admins doing things in a random order, with restarts, two copies of
//! the store, and copies going down and coming back. Whatever the order:
//!
//! - no device ever reports a dishonest store (there is none),
//! - every device still on the list ends with the same items in the same order,
//! - every change of such a device, and every delivery, is there exactly once,
//! - nothing a removed device wrote is there twice.
//!
//! `HAYSTASH_SEEDS=500 cargo test -p haystash-client --test random` runs more schedules. A
//! failure prints its seed.

mod common;
use common::*;
use haystash_client::{Device, Error, Joining, MemVault, RootKey, Sender, SigningKey};
use haystash_core::Claim;
use haystash_store::backend::Memory;
use haystash_store::test_util::Running;
use std::collections::BTreeMap;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

struct Member {
    app: App,
    admin: bool,
    wrote: Vec<String>,
}

struct World {
    seed: u64,
    rng: Rng,
    mem: Memory,
    key: SigningKey,
    addrs: [String; 2],
    copies: [Option<Running>; 2],
    root: RootKey,
    members: Vec<Member>,
    /// What devices that were later removed had written: allowed to be missing, never twice.
    orphaned: Vec<String>,
    senders: Vec<(Sender, String)>,
    /// Sealed deliveries not yet known to be in the log, with their text.
    undelivered: Vec<(usize, Claim, String)>,
    delivered: Vec<String>,
    count: usize,
}

impl World {
    /// `None` for "the store could not be reached"; anything else unexpected fails the test.
    fn ok<T>(&self, what: &str, r: Result<T, Error>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(Error::Offline(_)) => None,
            Err(e) => panic!("seed {}: {what}: {e}", self.seed),
        }
    }

    fn url(&mut self) -> String {
        format!("http://{}", self.addrs[self.rng.below(2)])
    }

    fn retire(&mut self, i: usize) {
        let gone = self.members.remove(i);
        self.orphaned.extend(gone.wrote);
    }

    /// Sync member `i` the way an app does. `Some(true)` if it read to the end and applied
    /// everything, `Some(false)` if the store could not be reached, `None` if the device
    /// turned out to be removed (it is retired).
    async fn sync(&mut self, i: usize) -> Option<bool> {
        match self.members[i].app.dev.sync().await {
            Ok(items) => {
                self.members[i].app.apply(items);
                Some(true)
            }
            Err(Error::Offline(_)) => Some(false),
            Err(Error::Removed) => {
                self.retire(i);
                None
            }
            Err(e) => panic!("seed {}: sync: {e}", self.seed),
        }
    }

    async fn step(&mut self) {
        let n = self.members.len();
        let i = self.rng.below(n);
        self.count += 1;
        match self.rng.below(100) {
            0..=34 => {
                let text = format!("w{}", self.count);
                self.members[i].app.write(&text);
                self.members[i].wrote.push(text);
            }
            35..=59 => {
                self.sync(i).await;
            }
            60..=64 => {
                // Read, then stop before applying anything.
                let _ = self.members[i].app.dev.sync().await;
                self.members[i].app.reopen();
            }
            65..=67 => self.members[i].app.reopen(),
            68..=69 => {
                // From now on it talks to one of the two copies of the store, maybe the other.
                let url = self.url();
                self.members[i].app.repoint(&url);
            }
            70..=79 => self.deliver().await,
            80..=82 if n < 5 => self.admit(i).await,
            83..=84 if n > 2 => self.remove(i).await,
            85..=87 => {
                // Only right after everything read has been applied.
                if self.sync(i).await == Some(true) {
                    match self.members[i].app.snapshot().await {
                        Ok(()) | Err(Error::Offline(_)) | Err(Error::Refused { .. }) => {}
                        Err(Error::Removed) => self.retire(i),
                        Err(e) => panic!("seed {}: snapshot: {e}", self.seed),
                    }
                }
            }
            88..=91 => {
                let c = self.rng.below(2);
                match self.copies[c].take() {
                    Some(running) => running.stop().await,
                    None => {
                        self.copies[c] = Some(store_at(&self.addrs[c], &self.mem, &self.key).await)
                    }
                }
            }
            92 if n < 5 => {
                let vault = MemVault::default();
                let url = self.url();
                let recovered = self.root.recover(&url, Box::new(vault.clone())).await;
                if let Some(dev) = self.ok("recover", recovered) {
                    self.members.push(Member {
                        app: App::of(dev, vault),
                        admin: true,
                        wrote: Vec::new(),
                    });
                }
            }
            93..=94 if self.senders.len() < 3 && self.members[i].admin => {
                let key = SigningKey::generate();
                let label = format!("s{}", self.count);
                let added = self.members[i]
                    .app
                    .dev
                    .add_sender(key.public(), &label, 1_000_000)
                    .await;
                match added {
                    Ok(()) => {
                        let url = self.url();
                        let log = self.root.log();
                        self.senders.push((Sender::new(&url, log, key), label));
                    }
                    Err(Error::Offline(_)) => {}
                    Err(Error::Removed) => self.retire(i),
                    Err(e) => panic!("seed {}: add sender: {e}", self.seed),
                }
            }
            _ => {
                self.sync(i).await;
            }
        }
    }

    async fn deliver(&mut self) {
        if self.senders.is_empty() {
            return;
        }
        let s = self.rng.below(self.senders.len());
        let text = format!("d:{}:n{}", self.senders[s].1, self.count);
        let payload = format!("n{}", self.count);
        let sealed = self.senders[s].0.seal(payload.as_bytes()).await;
        // Sealing works offline once the sender has seen the key; before that it cannot.
        let Some(sealed) = self.ok("seal", sealed) else {
            return;
        };
        self.undelivered.push((s, sealed, text));
        // Half the time, post now; otherwise hold the sealed delivery for later.
        if self.rng.below(2) == 0 {
            self.post_all().await;
        }
    }

    /// Post what is sealed and waiting. Returns why the last one that could not be posted
    /// could not.
    async fn post_all(&mut self) -> Option<String> {
        let (mut left, mut why) = (Vec::new(), None);
        for (s, sealed, text) in std::mem::take(&mut self.undelivered) {
            let posted = self.senders[s].0.post(&sealed).await;
            if let Err(e) = &posted {
                why = Some(e.to_string());
            }
            match self.ok("post", posted) {
                Some(_) => self.delivered.push(text),
                None => left.push((s, sealed, text)),
            }
        }
        self.undelivered = left;
        why
    }

    async fn admit(&mut self, i: usize) {
        if !self.members[i].admin {
            return;
        }
        let (joining, request, code) = Joining::start();
        let admin = self.rng.below(2) == 0;
        match self.members[i]
            .app
            .dev
            .approve(&request, &code, admin)
            .await
        {
            Ok(welcome) => {
                let vault = MemVault::default();
                let dev = joining.finish(&welcome, Box::new(vault.clone())).unwrap();
                self.members.push(Member {
                    app: App::of(dev, vault),
                    admin,
                    wrote: Vec::new(),
                });
            }
            Err(Error::Offline(_)) => {}
            Err(Error::Removed) => self.retire(i),
            Err(e) => panic!("seed {}: approve: {e}", self.seed),
        }
    }

    async fn remove(&mut self, i: usize) {
        if !self.members[i].admin {
            return;
        }
        let mut j = self.rng.below(self.members.len());
        if j == i {
            j = (j + 1) % self.members.len();
        }
        let target = self.members[j].app.dev.id().to_string();
        match self.members[i].app.dev.remove(&target).await {
            // The removed device finds out when it next asks; until then it carries on.
            Ok(()) | Err(Error::Offline(_)) => {}
            Err(Error::Removed) => self.retire(i),
            Err(e) => panic!("seed {}: remove: {e}", self.seed),
        }
    }
}

async fn schedule(seed: u64, steps: usize) {
    let (mem, key) = (Memory::default(), SigningKey::generate());
    let first = store(&mem, &key).await;
    let second = store(&mem, &key).await;
    let addrs = [addr(&first), addr(&second)];
    let (app, root) = App::create(&first.url).await;
    let mut w = World {
        seed,
        rng: Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
        mem,
        key,
        addrs,
        copies: [Some(first), Some(second)],
        root,
        members: vec![Member {
            app,
            admin: true,
            wrote: Vec::new(),
        }],
        orphaned: Vec::new(),
        senders: Vec::new(),
        undelivered: Vec::new(),
        delivered: Vec::new(),
        count: 0,
    };
    for _ in 0..steps {
        w.step().await;
    }

    // Everything comes back up; everyone syncs until nothing moves.
    for c in 0..2 {
        if w.copies[c].is_none() {
            w.copies[c] = Some(store_at(&w.addrs[c], &w.mem, &w.key).await);
        }
    }
    // A sender that is told the store cannot be reached asks again: its first try after a
    // copy came back may still go down a connection to the copy that stopped.
    let mut why = None;
    for _ in 0..3 {
        why = w.post_all().await;
        if w.undelivered.is_empty() {
            break;
        }
    }
    assert!(w.undelivered.is_empty(), "seed {seed}: post: {why:?}");
    for _ in 0..3 {
        let mut i = 0;
        while i < w.members.len() {
            if w.sync(i).await.is_some() {
                i += 1;
            }
        }
    }

    let end = w.copies[0]
        .as_ref()
        .unwrap()
        .store
        .status(&w.root.log())
        .await;
    let end = end.unwrap().position;
    let reference = w.members[0].app.seen.clone();
    for m in &w.members {
        assert_eq!(m.app.dev.position(), end, "seed {seed}: a device is behind");
        assert!(
            m.app.dev.unsent().is_empty(),
            "seed {seed}: a change was left"
        );
        assert_eq!(m.app.seen, reference, "seed {seed}: two devices disagree");
    }
    let mut times: BTreeMap<&str, usize> = BTreeMap::new();
    for line in &reference {
        *times.entry(line.as_str()).or_default() += 1;
    }
    for m in &w.members {
        for text in &m.wrote {
            let line = format!("c:{text}");
            assert_eq!(times.get(line.as_str()), Some(&1), "seed {seed}: {line}");
        }
    }
    for line in &w.delivered {
        assert_eq!(times.get(line.as_str()), Some(&1), "seed {seed}: {line}");
    }
    for text in &w.orphaned {
        let line = format!("c:{text}");
        assert!(
            times.get(line.as_str()).is_none_or(|n| *n == 1),
            "seed {seed}: {line}"
        );
    }
    assert!(
        !reference.contains(&"unreadable".to_string()),
        "seed {seed}"
    );
    let _ = Device::open(Box::new(MemVault::default()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_schedule_ends_with_every_device_agreeing() {
    let seeds: u64 = std::env::var("HAYSTASH_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(25);
    let from: u64 = std::env::var("HAYSTASH_SEED_FROM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    for seed in from..from + seeds {
        schedule(seed, 150).await;
    }
}
