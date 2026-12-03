//! The one limit on password checks (`docs/db/SPEC.md` §7 item 15).
//!
//! Every password check the gate makes (sign-in, claim, the dummy check for an unknown email, a
//! sign-up restart) runs under a [`Check`]: at most `slots` at a time (one per CPU core), with
//! at most `queue` more waiting (eight per core). A request that finds the queue full is refused
//! at once, before anything about its email is looked at, so the refusal is the same for every
//! email. Because a check never shares its core with more checks than there are cores, its
//! duration does not grow with load, and the failure floor (counted from the moment the check
//! starts) hides it; time spent waiting is the same for every kind of email.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Waiting places per running place.
pub const QUEUE_PER_SLOT: usize = 8;

struct Inner {
    slots: usize,
    capacity: usize,
    /// Admitted: running or waiting.
    admitted: AtomicUsize,
    running: AtomicUsize,
    peak: AtomicUsize,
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
            running: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            sem: Arc::new(Semaphore::new(slots)),
        }))
    }

    /// One slot per CPU core.
    pub fn per_core() -> PasswordLimiter {
        PasswordLimiter::new(std::thread::available_parallelism().map_or(1, |n| n.get()))
    }

    /// A place in the queue, or `None` when it is full (answer `429`).
    pub fn admit(&self) -> Option<Ticket> {
        self.0
            .admitted
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < self.0.capacity).then_some(n + 1)
            })
            .ok()
            .map(|_| Ticket(self.0.clone()))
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

/// A place in the queue. Dropping it gives the place back.
pub struct Ticket(Arc<Inner>);

impl Drop for Ticket {
    fn drop(&mut self) {
        self.0.admitted.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Ticket {
    /// Wait for a running slot, in arrival order.
    pub async fn start(self) -> Check {
        let permit = self
            .0
            .sem
            .clone()
            .acquire_owned()
            .await
            .expect("the semaphore is never closed");
        let now = self.0.running.fetch_add(1, Ordering::AcqRel) + 1;
        self.0.peak.fetch_max(now, Ordering::AcqRel);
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
        self.ticket.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Check {
    /// Run `work` off the async runtime and hold the slot until it ends, even if the request
    /// that started it is dropped (a client that hangs up cannot free its slot early). `None`
    /// if `work` panicked.
    pub async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Option<T> {
        tokio::task::spawn_blocking(move || {
            let _slot = self;
            work()
        })
        .await
        .ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_queue_holds_eight_per_slot_and_refuses_beyond() {
        let lim = PasswordLimiter::new(2);
        assert_eq!(lim.capacity(), 18);
        let tickets: Vec<Ticket> = (0..18).map(|_| lim.admit().expect("room")).collect();
        assert!(lim.admit().is_none(), "full");
        drop(tickets);
        assert!(lim.admit().is_some(), "places come back");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn no_more_than_slots_run_at_once() {
        let lim = PasswordLimiter::new(2);
        let tasks: Vec<_> = (0..12)
            .map(|_| {
                let ticket = lim.admit().expect("room");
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
        let held: Vec<Ticket> = (0..18).filter_map(|_| lim.admit()).collect();
        assert_eq!(held.len(), 18, "every place was given back");
    }
}
