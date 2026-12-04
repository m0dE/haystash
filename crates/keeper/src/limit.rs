//! Per-address limit (§13): 30 requests a minute (a bucket of 30, refilled at one every two
//! seconds). The same scheme as `haystash_gate::ratelimit`, kept here so the Keeper does not
//! depend on the Key Gate: IPv6 counted per /64, IPv4-mapped IPv6 as IPv4; two tables that
//! rotate once a bucket would have refilled, or early when full, so memory stays bounded and
//! each request costs O(1).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const BURST: f64 = 30.0;
const PER_SEC: f64 = 30.0 / 60.0;
const CAPACITY: usize = 50_000;
const ROTATE_EVERY: Duration = Duration::from_secs(60);

pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    seen: Instant,
}

struct Tables {
    current: HashMap<IpAddr, Bucket>,
    previous: HashMap<IpAddr, Bucket>,
    rotated: Instant,
}

pub struct Limiter {
    tables: Mutex<Tables>,
}

impl Default for Limiter {
    fn default() -> Self {
        Limiter {
            tables: Mutex::new(Tables {
                current: HashMap::new(),
                previous: HashMap::new(),
                rotated: Instant::now(),
            }),
        }
    }
}

impl Limiter {
    /// Take one request for `ip`; `false` means answer 429.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let key = client_key(ip);
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if now.saturating_duration_since(t.rotated) >= ROTATE_EVERY {
            t.previous = std::mem::take(&mut t.current);
            t.rotated = now;
        }
        if !t.current.contains_key(&key) {
            let bucket = t.previous.remove(&key).unwrap_or(Bucket {
                tokens: BURST,
                seen: now,
            });
            if t.current.len() >= CAPACITY {
                t.previous = std::mem::take(&mut t.current);
                t.rotated = now;
            }
            t.current.insert(key, bucket);
        }
        let b = t.current.get_mut(&key).expect("just inserted");
        let idle = now.saturating_duration_since(b.seen).as_secs_f64();
        b.tokens = (b.tokens + idle * PER_SEC).min(BURST);
        b.seen = b.seen.max(now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}
