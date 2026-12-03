//! Per-client token buckets, shared by the Key Gate and the Haystash DB data API.
//!
//! - The client address is the TCP peer, or, behind a trusted reverse proxy, the **last**
//!   `x-forwarded-for` entry: the one the proxy appended. Earlier entries are whatever the
//!   client sent and are ignored.
//! - IPv6 clients are counted per /64 (one host usually holds a whole /64); IPv4-mapped IPv6
//!   addresses count as their IPv4 address.
//! - The table holds at most `capacity` clients. Buckets idle long enough to have refilled are
//!   swept at most once a second. When the table is still full, a client not already in it is
//!   refused (429) until a sweep frees room; clients already in it are unaffected. Nothing is
//!   ever scanned per request.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default largest number of clients tracked at once.
pub const DEFAULT_CAPACITY: usize = 50_000;
const SWEEP_EVERY: Duration = Duration::from_secs(1);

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

/// The client's address: the last `x-forwarded-for` entry when `trust_proxy` (the one the
/// trusted proxy added), else the peer address. `0.0.0.0` if neither is known.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> IpAddr {
    let forwarded = trust_proxy
        .then(|| {
            headers
                .get_all("x-forwarded-for")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|v| v.split(','))
                .last()
                .and_then(|last| last.trim().parse::<IpAddr>().ok())
        })
        .flatten();
    forwarded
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

struct Table {
    buckets: HashMap<IpAddr, (f64, Instant)>,
    last_sweep: Instant,
}

/// Token buckets: `rate_per_sec` refill, `burst` capacity, per client key.
pub struct RateLimiter {
    rate_per_sec: f64,
    burst: f64,
    capacity: usize,
    table: Mutex<Table>,
}

impl RateLimiter {
    pub fn new(rate_per_sec: f64, burst: f64, capacity: usize) -> RateLimiter {
        RateLimiter {
            rate_per_sec,
            burst,
            capacity,
            table: Mutex::new(Table {
                buckets: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    /// Take one token for `ip` (keyed by `client_key`). `false` means refuse with 429.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let key = client_key(ip);
        let mut t = self.table.lock().unwrap();
        if now.duration_since(t.last_sweep) >= SWEEP_EVERY {
            t.last_sweep = now;
            // A bucket idle this long has refilled: dropping it changes nothing.
            let full_after = Duration::from_secs_f64(self.burst / self.rate_per_sec);
            t.buckets
                .retain(|_, (_, seen)| now.duration_since(*seen) < full_after);
        }
        if !t.buckets.contains_key(&key) && t.buckets.len() >= self.capacity {
            return false;
        }
        let b = t.buckets.entry(key).or_insert((self.burst, now));
        b.0 = (b.0 + now.duration_since(b.1).as_secs_f64() * self.rate_per_sec).min(self.burst);
        b.1 = now;
        if b.0 >= 1.0 {
            b.0 -= 1.0;
            true
        } else {
            false
        }
    }

    /// Clients currently tracked.
    pub fn len(&self) -> usize {
        self.table.lock().unwrap().buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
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
    fn the_table_never_exceeds_its_capacity() {
        let lim = RateLimiter::new(10.0, 20.0, 50);
        let t = Instant::now();
        for i in 0..200u32 {
            let ip = IpAddr::from(i.to_be_bytes());
            let ok = lim.allow_at(ip, t);
            assert_eq!(ok, i < 50, "address {i}");
            assert!(lim.len() <= 50);
        }
        // Known clients keep being served while the table is full.
        assert!(lim.allow_at(IpAddr::from(3u32.to_be_bytes()), t));
        // After the buckets have refilled, a sweep frees room for new clients.
        let later = t + Duration::from_secs(3);
        assert!(lim.allow_at(IpAddr::from(1000u32.to_be_bytes()), later));
        assert_eq!(lim.len(), 1);
    }
}
