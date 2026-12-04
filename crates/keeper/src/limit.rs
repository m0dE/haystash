//! Per-address limit (§13): 30 requests a minute (a bucket of 30, refilled at one every two
//! seconds). The same scheme as `haystash_gate::ratelimit`, kept here so the Keeper does not
//! depend on the Key Gate: IPv6 counted per /64, IPv4-mapped IPv6 as IPv4; two tables that
//! rotate once a bucket would have refilled, or early when full, so memory stays bounded and
//! each request costs O(1).
//!
//! The address is the TCP peer, or with `KEEPER_TRUST_PROXY=1` the **last** `x-forwarded-for`
//! entry, the one the trusted proxy appended, read the way the database server reads it for
//! `HAYSTASH_TRUST_PROXY`: earlier entries are whatever the client sent and are ignored; the
//! header is read as raw bytes; entries may be `ip`, `ip:port`, `[ipv6]` or `[ipv6]:port`; if
//! the last entry does not parse, the request counts against the peer address.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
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

/// One `x-forwarded-for` entry: `ip`, `ip:port`, `[ipv6]` or `[ipv6]:port`.
fn parse_forwarded_entry(entry: &str) -> Option<IpAddr> {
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

/// The address a request counts under: the proxy-added `x-forwarded-for` entry when
/// `trust_proxy`, else (or if it does not parse) the peer; `0.0.0.0` if neither is known.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> IpAddr {
    trust_proxy
        .then(|| last_forwarded(headers))
        .flatten()
        .or(peer.map(|p| p.ip()))
        .unwrap_or(IpAddr::from([0, 0, 0, 0]))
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(xff: &[&[u8]]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", HeaderValue::from_bytes(v).unwrap());
        }
        h
    }

    #[test]
    fn only_the_proxy_added_entry_counts_and_only_when_trusted() {
        let peer: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let ip = |h: &[&[u8]], trust| client_ip(&headers(h), Some(peer), trust).to_string();
        assert_eq!(ip(&[b"1.1.1.1, 2.2.2.2"], true), "2.2.2.2");
        assert_eq!(ip(&[b"1.1.1.1", b"3.3.3.3"], true), "3.3.3.3");
        assert_eq!(ip(&[b"1.1.1.1, 2.2.2.2"], false), "10.0.0.1");
        assert_eq!(ip(&[b"x, 192.0.2.4:8080"], true), "192.0.2.4");
        assert_eq!(ip(&[b"x, [2001:db8::1]:443"], true), "2001:db8::1");
        assert_eq!(ip(&[b"x, [2001:db8::2]"], true), "2001:db8::2");
        assert_eq!(ip(&[b"\xff\xfe, 203.0.113.9"], true), "203.0.113.9");
        assert_eq!(ip(&[b"1.1.1.1, junk"], true), "10.0.0.1");
        assert_eq!(ip(&[], true), "10.0.0.1");
        assert_eq!(client_ip(&headers(&[]), None, true).to_string(), "0.0.0.0");
    }
}
