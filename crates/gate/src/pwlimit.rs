//! The one limit on password checks (`docs/db/SPEC.md` §7 item 15).
//!
//! Every password check the gate makes (sign-in, claim, the dummy check for an unknown email, a
//! sign-up restart) runs under a [`Check`]: at most `slots` at a time (one per CPU core), with
//! at most `queue` more waiting (eight per core). A request that finds the queue full is refused
//! at once, before anything about its email is looked at, so the refusal is the same for every
//! email. Because a check never shares its core with more checks than there are cores, its
//! duration does not grow with load, and the failure floor (counted from the moment the check
//! starts) hides it; time spent waiting is the same for every kind of email.
//!
//! One client address (keyed like every other per-address limit: IPv6 by its /64) holds at most
//! [`PLACES_PER_ADDRESS`] places, running or waiting, so one address cannot fill the queue and
//! keep everyone else from signing in. Many addresses still can; that needs proof of work or an
//! upstream filter.
//!
//! The limiter also records the longest time a check spent hashing (the work wrapped in
//! [`hashing`], not waiting for a place or for the database), so the gate can tell when hashing
//! comes near the failure floor (SPEC §7 item 15).

use crate::ratelimit::client_key;
use std::cell::Cell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Waiting places per running place.
pub const QUEUE_PER_SLOT: usize = 8;

/// Places (running or waiting) one client address may hold at once.
pub const PLACES_PER_ADDRESS: usize = 2;

struct Inner {
    slots: usize,
    capacity: usize,
    /// Admitted: running or waiting.
    admitted: AtomicUsize,
    /// Places held per client key; an address holding none has no entry, so at most
    /// `capacity` entries exist.
    by_address: Mutex<HashMap<IpAddr, usize>>,
    running: AtomicUsize,
    peak: AtomicUsize,
    /// The longest hashing time of one check so far, in microseconds.
    longest_us: AtomicU64,
    sem: Arc<Semaphore>,
}

/// See the module documentation. Cheap to clone; clones share the limit.
#[derive(Clone)]
pub struct PasswordLimiter(Arc<Inner>);

impl PasswordLimiter {
    /// `slots` checks at a time (at least 1), `QUEUE_PER_SLOT` waiting per slot.
    pub fn new(slots: usize) -> PasswordLimiter {
        let slots = slots.max(1);
        PasswordLimiter(Arc::new(Inner {
            slots,
            capacity: slots * (1 + QUEUE_PER_SLOT),
            admitted: AtomicUsize::new(0),
            by_address: Mutex::new(HashMap::new()),
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            longest_us: AtomicU64::new(0),
            sem: Arc::new(Semaphore::new(slots)),
        }))
    }

    /// One slot per CPU core.
    pub fn per_core() -> PasswordLimiter {
        PasswordLimiter::new(std::thread::available_parallelism().map_or(1, |n| n.get()))
    }

    /// A place in the queue for a request from `client`, or `None` when the queue is full or
    /// that address already holds [`PLACES_PER_ADDRESS`] places (answer `429` either way).
    pub fn admit(&self, client: IpAddr) -> Option<Ticket> {
        let key = client_key(client);
        let mut held = self.0.by_address.lock().unwrap();
        let mine = held.get(&key).copied().unwrap_or(0);
        if mine >= PLACES_PER_ADDRESS {
            return None;
        }
        self.0
            .admitted
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.0.capacity).then_some(n + 1)
            })
            .ok()?;
        held.insert(key, mine + 1);
        Some(Ticket {
            inner: self.0.clone(),
            key,
        })
    }

    /// The longest time one check has spent hashing so far (the sum of its [`hashing`] calls).
    pub fn longest_hashing(&self) -> Duration {
        Duration::from_micros(self.0.longest_us.load(Ordering::Acquire))
    }

    /// Checks allowed to run at once.
    pub fn slots(&self) -> usize {
        self.0.slots
    }

    /// Running plus waiting places.
    pub fn capacity(&self) -> usize {
        self.0.capacity
    }

    /// Checks running now.
    pub fn running(&self) -> usize {
        self.0.running.load(Ordering::Acquire)
    }

    /// The most checks that ever ran at once.
    pub fn peak(&self) -> usize {
        self.0.peak.load(Ordering::Acquire)
    }
}

/// A place in the queue. Dropping it (on completion or cancellation) gives the place back.
pub struct Ticket {
    inner: Arc<Inner>,
    key: IpAddr,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut held = self.inner.by_address.lock().unwrap();
        match held.get_mut(&self.key) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                held.remove(&self.key);
            }
        }
        self.inner.admitted.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Ticket {
    /// Wait for a running slot, in arrival order.
    pub async fn start(self) -> Check {
        let permit = self
            .inner
            .sem
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        let now = self.inner.running.fetch_add(1, Ordering::AcqRel) + 1;
        self.inner.peak.fetch_max(now, Ordering::AcqRel);
        Check {
            _permit: permit,
            ticket: self,
        }
    }
}

/// A running slot. Dropping it frees the slot and the place.
pub struct Check {
    _permit: OwnedSemaphorePermit,
    ticket: Ticket,
}

impl Drop for Check {
    fn drop(&mut self) {
        self.ticket.inner.running.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Check {
    /// Run `work` off the async runtime and hold the slot until it ends, even if the request
    /// that started it is dropped (a client that hangs up cannot free its slot early). The time
    /// `work` spends inside [`hashing`] counts toward [`PasswordLimiter::longest_hashing`];
    /// anything else it waits for (the database) does not. `None` if `work` panicked.
    pub async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        tokio::task::spawn_blocking(move || {
            let (out, took) = measured(work);
            self.finish(took);
            out
        })
        .await
        .ok()
    }

    /// Run the async `work` to its end in a task of its own that holds the slot, even if the
    /// request that started it is dropped (as [`Check::run`] does). `work` does its hashing
    /// through the [`Hashing`] it is given, on the blocking pool; the time spent inside
    /// [`hashing`] there counts toward [`PasswordLimiter::longest_hashing`], and waits for the
    /// database in between do not. `None` if `work` panicked.
    pub async fn run_async<T, F>(self, work: impl FnOnce(Hashing) -> F) -> Option<T>
    where
        T: Send + 'static,
        F: std::future::Future<Output = T> + Send + 'static,
    {
        let hashed = Hashing(Arc::new(AtomicU64::new(0)));
        let fut = work(hashed.clone());
        tokio::spawn(async move {
            let out = fut.await;
            self.finish(hashed.0.load(Ordering::Acquire));
            out
        })
        .await
        .ok()
    }

    /// End the check, which spent `took_us` microseconds hashing: record it toward
    /// [`PasswordLimiter::longest_hashing`] and free the slot and the place.
    fn finish(self, took_us: u64) {
        self.ticket
            .inner
            .longest_us
            .fetch_max(took_us, Ordering::AcqRel);
    }
}

/// Run `work` on this thread and measure the time it spent inside [`hashing`], in
/// microseconds.
fn measured<T>(work: impl FnOnce() -> T) -> (T, u64) {
    HASHED.with(|h| h.set(Duration::ZERO));
    let out = work();
    let took = HASHED.with(Cell::get);
    (out, took.as_micros().try_into().unwrap_or(u64::MAX))
}

/// The hashing of one check run by [`Check::run_async`]: its blocking work, and the time it
/// spent hashing so far.
#[derive(Clone)]
pub struct Hashing(Arc<AtomicU64>);

impl Hashing {
    /// Run `work` on the blocking pool; its time inside [`hashing`] counts toward this check.
    /// A panic in `work` is raised again here.
    pub async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let total = self.0.clone();
        let done = tokio::task::spawn_blocking(move || {
            let (out, took) = measured(work);
            total.fetch_add(took, Ordering::AcqRel);
            out
        })
        .await;
        match done {
            Ok(out) => out,
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => panic!("a password check was cancelled"),
        }
    }
}

thread_local! {
    /// Time spent in [`hashing`] by the check running on this thread.
    static HASHED: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

/// Run `hash` (a password hash or verification) and count its time toward the check running on
/// this thread, if any. Only this time is measured against the failure floor (SPEC §7 item 15).
pub fn hashing<T>(hash: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let out = hash();
    let took = started.elapsed();
    HASHED.with(|h| h.set(h.get().saturating_add(took)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(i: u32) -> IpAddr {
        IpAddr::from(i.to_be_bytes())
    }

    #[tokio::test]
    async fn the_queue_holds_eight_per_slot_and_refuses_beyond() {
        let lim = PasswordLimiter::new(2);
        assert_eq!(lim.capacity(), 18);
        let tickets: Vec<Ticket> = (0..18).map(|i| lim.admit(v4(i)).expect("room")).collect();
        assert!(lim.admit(v4(100)).is_none(), "full");
        drop(tickets);
        assert!(lim.admit(v4(100)).is_some(), "places come back");
    }

    #[tokio::test]
    async fn one_address_holds_at_most_two_places() {
        let lim = PasswordLimiter::new(4);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let same_64: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let first = lim.admit(a).expect("room");
        let second = lim.admit(same_64).expect("room");
        assert!(lim.admit(a).is_none(), "a third place for the /64");
        assert!(lim.admit("2001:db8:1:3::1".parse().unwrap()).is_some());
        // Given back on completion and on cancellation alike: a waiting ticket that is dropped.
        drop(first);
        let third = lim.admit(a).expect("a place came back");
        let check = third.start().await;
        drop(second);
        assert!(lim.admit(a).is_some());
        drop(check);
        assert!(lim.0.by_address.lock().unwrap().is_empty(), "no entry left");
    }

    /// Only the hashing is measured: other waits in the same check are not (review N1).
    #[tokio::test]
    async fn only_hashing_time_is_recorded() {
        let lim = PasswordLimiter::new(1);
        let check = lim.admit(v4(1)).unwrap().start().await;
        check
            .run(|| {
                std::thread::sleep(Duration::from_millis(200)); // a database wait
                hashing(|| std::thread::sleep(Duration::from_millis(20)));
                hashing(|| std::thread::sleep(Duration::from_millis(20)));
            })
            .await
            .unwrap();
        let longest = lim.longest_hashing();
        assert!(longest >= Duration::from_millis(40), "{longest:?}");
        assert!(longest < Duration::from_millis(200), "{longest:?}");
        // Hashing outside a check does not leak into the next one.
        hashing(|| std::thread::sleep(Duration::from_millis(300)));
        let check = lim.admit(v4(1)).unwrap().start().await;
        check.run(|| ()).await.unwrap();
        assert!(lim.longest_hashing() < Duration::from_millis(200));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_more_than_slots_run_at_once() {
        let lim = PasswordLimiter::new(2);
        let tasks: Vec<_> = (0..12)
            .map(|i| {
                let ticket = lim.admit(v4(i)).expect("room");
                tokio::spawn(async move {
                    ticket
                        .start()
                        .await
                        .run(|| std::thread::sleep(std::time::Duration::from_millis(20)))
                        .await
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(lim.peak(), 2);
        assert_eq!(lim.running(), 0);
        let held: Vec<Ticket> = (0..18).filter_map(|i| lim.admit(v4(i))).collect();
        assert_eq!(held.len(), 18, "every place was given back");
    }
}
