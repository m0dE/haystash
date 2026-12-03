//! Per-client token buckets, shared by the Key Gate and the Haystash DB data API.
//!
//! - The client address is the TCP peer, or, behind a trusted reverse proxy, the **last**
//!   `x-forwarded-for` entry: the one the proxy appended. Earlier entries are whatever the
//!   client sent and are ignored. The header is read as raw bytes, so nothing a client puts in
//!   front of the proxy's entry (non-ASCII, junk) changes which entry is read. Entries may be
//!   `ip`, `ip:port`, `[ipv6]` or `[ipv6]:port`. If the last entry does not parse, that one
//!   request is counted against the peer address (the proxy's own bucket).
//! - IPv6 clients are counted per /64 (one host usually holds a whole /64); IPv4-mapped IPv6
//!   addresses count as their IPv4 address.
//! - Buckets live in two tables, current and previous. A client found in the previous table
//!   moves to the current one with its bucket as it was. The tables rotate (previous dropped,
//!   current becomes previous) every `burst / rate` seconds, at least once a second, so a
//!   client dropped by a timed rotation has been idle long enough for its bucket to be full
//!   anyway. When the current table reaches its capacity it rotates early: a new client is
//!   always served, and at most twice the capacity is held. A client evicted by an early
//!   rotation comes back with a full bucket. Each request costs O(1); nothing is scanned.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default largest number of clients in each of the two tables.
pub const DEFAULT_CAPACITY: usize = 50_000;

/// The address requests are counted under: IPv6 by its /64, IPv4-mapped IPv6 as IPv4.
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

/// One `x-forwarded-for` entry: `ip`, `ip:port`, `[ipv6]` or `[ipv6]:port`.
pub fn parse_forwarded_entry(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sa) = entry.parse::<SocketAddr>() {
        return Some(sa.ip());
    }
    entry
        .strip_prefix('[')?
        .strip_suffix(']')?
        .parse::<Ipv6Addr>()
        .ok()
        .map(IpAddr::V6)
}

/// The last entry of the last `x-forwarded-for` header, from its raw bytes.
fn last_forwarded(headers: &HeaderMap) -> Option<IpAddr> {
    let raw = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()?
        .as_bytes();
    let entry = raw.rsplit(|b| *b == b',').next()?;
    parse_forwarded_entry(std::str::from_utf8(entry).ok()?)
}

/// The client's address: the last `x-forwarded-for` entry when `trust_proxy` (the one the
/// trusted proxy added), else, or if that entry does not parse, the peer address. `0.0.0.0` if
/// neither is known.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> IpAddr {
    trust_proxy
        .then(|| last_forwarded(headers))
        .flatten()
        .or(peer.map(|p| p.ip()))
        .unwrap_or(IpAddr::from([0, 0, 0, 0]))
}

/// The client address of an axum request (peer from `ConnectInfo`; serve with
/// `into_make_service_with_connect_info::<SocketAddr>()`).
pub fn request_ip(req: &axum::extract::Request, trust_proxy: bool) -> IpAddr {
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    client_ip(req.headers(), peer, trust_proxy)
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

impl Tables {
    fn rotate(&mut self, now: Instant) {
        self.previous = std::mem::take(&mut self.current);
        self.rotated = now;
    }
}

/// Token buckets: `rate_per_sec` refill, `burst` capacity, per client key.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    capacity: usize,
    rotate_every: Duration,
    tables: Mutex<Tables>,
}

impl RateLimiter {
    /// `rate_per_sec` must be above 0 and `capacity` at least 1.
    pub fn new(rate_per_sec: f64, burst: f64, capacity: usize) -> RateLimiter {
        assert!(
            rate_per_sec > 0.0 && capacity > 0,
            "a rate limit needs a rate and room"
        );
        RateLimiter {
            rate_per_sec,
            burst,
            capacity,
            rotate_every: Duration::from_secs_f64((burst / rate_per_sec).max(1.0)),
            tables: Mutex::new(Tables {
                current: HashMap::new(),
                previous: HashMap::new(),
                rotated: Instant::now(),
            }),
        }
    }

    /// Take one token for `ip` (keyed by `client_key`). `false` means refuse with 429.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let mut t = self.tables.lock().unwrap();
        // Read under the lock, so the times the buckets see never go backwards.
        let now = Instant::now();
        self.take(&mut t, client_key(ip), now)
    }

    #[cfg(test)]
    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let mut t = self.tables.lock().unwrap();
        self.take(&mut t, client_key(ip), now)
    }

    fn take(&self, t: &mut Tables, key: IpAddr, now: Instant) -> bool {
        if now.saturating_duration_since(t.rotated) >= self.rotate_every {
            t.rotate(now);
        }
        if !t.current.contains_key(&key) {
            let bucket = t.previous.remove(&key).unwrap_or(Bucket {
                tokens: self.burst,
                seen: now,
            });
            if t.current.len() >= self.capacity {
                t.rotate(now);
            }
            t.current.insert(key, bucket);
        }
        let b = t.current.get_mut(&key).expect("just inserted");
        let idle = now.saturating_duration_since(b.seen).as_secs_f64();
        b.tokens = (b.tokens + idle * self.rate_per_sec).min(self.burst);
        b.seen = b.seen.max(now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Clients currently tracked, in both tables (at most twice the capacity).
    pub fn len(&self) -> usize {
        let t = self.tables.lock().unwrap();
        t.current.len() + t.previous.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    fn v4(i: u32) -> IpAddr {
        IpAddr::from(i.to_be_bytes())
    }

    #[test]
    fn the_proxy_added_entry_counts_not_the_clients() {
        let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let ip = |h: &HeaderMap, trust| client_ip(h, Some(peer), trust).to_string();
        assert_eq!(ip(&headers(&["1.1.1.1, 2.2.2.2"]), true), "2.2.2.2");
        assert_eq!(ip(&headers(&["1.1.1.1", "3.3.3.3"]), true), "3.3.3.3");
        assert_eq!(ip(&headers(&["1.1.1.1, 2.2.2.2"]), false), "10.0.0.1");
        assert_eq!(ip(&headers(&["junk"]), true), "10.0.0.1");
        assert_eq!(ip(&headers(&[]), true), "10.0.0.1");
    }

    #[test]
    fn forwarded_entries_with_ports_and_brackets_parse() {
        let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let ip = |v: &str| client_ip(&headers(&[v]), Some(peer), true).to_string();
        assert_eq!(ip("x, 192.0.2.4:8080"), "192.0.2.4");
        assert_eq!(ip("x, [2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(ip("x, [2001:db8::2]"), "2001:db8::2");
        assert_eq!(ip("x,2001:db8::3"), "2001:db8::3");
        assert_eq!(ip("1.1.1.1, 2.2.2.2:99999"), "10.0.0.1");
    }

    #[test]
    fn junk_before_the_proxys_entry_cannot_move_a_client_into_the_proxys_bucket() {
        let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        for raw in [
            &b"\xff\xfe, 203.0.113.9"[..],
            b"not-an-ip, 203.0.113.9",
            b"[::1, 203.0.113.9",
            b"caf\xc3\xa9, 203.0.113.9",
        ] {
            let mut h = HeaderMap::new();
            h.append("x-forwarded-for", HeaderValue::from_bytes(raw).unwrap());
            assert_eq!(
                client_ip(&h, Some(peer), true).to_string(),
                "203.0.113.9",
                "{}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn a_forged_first_entry_changes_nothing() {
        let lim = RateLimiter::new(1.0, 3.0, 100);
        let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let t = Instant::now();
        let mut allowed = 0;
        for i in 0..10 {
            let h = headers(&[&format!("192.0.2.{i}, 198.51.100.7")]);
            allowed += lim.allow_at(client_ip(&h, Some(peer), true), t) as usize;
        }
        assert_eq!(
            allowed, 3,
            "every request counted against the proxy-added address"
        );
    }

    #[test]
    fn ipv6_counts_per_64() {
        let lim = RateLimiter::new(1.0, 2.0, 100);
        let t = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(lim.allow_at(a, t) && lim.allow_at(b, t));
        assert!(!lim.allow_at(a, t), "one /64 shares one bucket");
        assert!(lim.allow_at(other, t), "another /64 has its own");
        assert_eq!(
            client_key("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn a_full_table_still_serves_new_clients_within_twice_its_capacity() {
        let lim = RateLimiter::new(10.0, 20.0, 50);
        let t = Instant::now();
        for i in 0..1000u32 {
            assert!(lim.allow_at(v4(i), t), "new address {i} refused");
            assert!(lim.len() <= 100, "{} tracked", lim.len());
        }
    }

    #[test]
    fn a_busy_client_stays_limited_across_rotations() {
        let lim = RateLimiter::new(1.0, 3.0, 10);
        let t = Instant::now();
        let x = v4(u32::MAX);
        let spent = (0..5).filter(|_| lim.allow_at(x, t)).count();
        assert_eq!(spent, 3);
        // Others fill the table again and again; x keeps sending between them.
        for round in 0..20u32 {
            for i in 0..7 {
                assert!(lim.allow_at(v4(round * 100 + i), t));
            }
            assert!(!lim.allow_at(x, t), "rotation {round} refilled x's bucket");
        }
        // Timed rotations neither refill a client that keeps sending.
        let mut allowed = 0;
        for step in 1..=28 {
            let at = t + Duration::from_millis(250 * step);
            allowed += lim.allow_at(x, at) as usize;
        }
        assert!(allowed <= 8, "{allowed} allowed in 7 s at 1/s");
    }
}
