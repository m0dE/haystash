//! Hybrid logical clock. Versions are fixed-width strings
//! `<15-digit wall ms>-<6-digit counter>-<device tag>` so byte order == causal/total order.

use crate::encoding::b64;
use crate::error::{invalid, Result};

#[derive(Clone, Debug)]
pub struct HybridClock {
    pub device: String,
    ms: u64,
    counter: u32,
}

pub fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_now()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

#[cfg(target_arch = "wasm32")]
fn js_now() -> u64 {
    // Avoids a js-sys dependency in core: the wasm crate installs the time source.
    TIME_SOURCE.with(|t| t.get().map(|f| f()).unwrap_or(0))
}

#[cfg(target_arch = "wasm32")]
thread_local! {
    pub static TIME_SOURCE: std::cell::OnceCell<fn() -> u64> = const { std::cell::OnceCell::new() };
}

pub fn valid_version(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 27
        && b.len() <= 39
        && b[..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'-'
        && b[16..22].iter().all(u8::is_ascii_digit)
        && b[22] == b'-'
        && b[23..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
}

impl HybridClock {
    pub fn new(device: &str) -> Result<Self> {
        if device.len() < 4
            || device.len() > 16
            || !device
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return invalid("device tag must be 4-16 url-safe chars");
        }
        Ok(HybridClock {
            device: device.to_string(),
            ms: 0,
            counter: 0,
        })
    }

    pub fn random() -> Self {
        Self::new(&b64(&crate::crypto::random::<6>())).unwrap()
    }

    pub fn observe(&mut self, version: &str) {
        if !valid_version(version) {
            return;
        }
        let ms: u64 = version[..15].parse().unwrap_or(0);
        let c: u32 = version[16..22].parse().unwrap_or(0);
        // Never let a remote clock drag us more than 1h into the future.
        if ms > now_ms() + 3_600_000 {
            return;
        }
        if ms > self.ms || (ms == self.ms && c > self.counter) {
            self.ms = ms;
            self.counter = c;
        }
    }

    /// Like `tick`, but the tie-break tag is derived from (device, stream), so a node can't
    /// link one device's writes across different streams by their version strings.
    pub fn tick_for(&mut self, stream: &str) -> String {
        let v = self.tick();
        let mut t = crate::encoding::Transcript::new("haystash-version-tag:v2");
        t.str(&self.device).str(stream);
        let tag = b64(&crate::crypto::sha256(&t.into_bytes())[..6]);
        format!("{}{}", &v[..23], tag)
    }

    pub fn tick(&mut self) -> String {
        let wall = now_ms();
        if wall > self.ms {
            self.ms = wall;
            self.counter = 0;
        } else {
            self.counter += 1;
            if self.counter > 999_999 {
                self.ms += 1;
                self.counter = 0;
            }
        }
        format!("{:015}-{:06}-{}", self.ms, self.counter, self.device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monotonic_and_valid() {
        let mut c = HybridClock::new("dev1").unwrap();
        let mut last = String::new();
        for _ in 0..10_000 {
            let v = c.tick();
            assert!(valid_version(&v), "{v}");
            assert!(v > last);
            last = v;
        }
    }
    #[test]
    fn observe_moves_forward() {
        let mut a = HybridClock::new("aaaa").unwrap();
        let mut b = HybridClock::new("bbbb").unwrap();
        let va = a.tick();
        for _ in 0..50 {
            a.tick();
        }
        let va2 = a.tick();
        b.observe(&va2);
        assert!(b.tick() > va2);
        assert!(va2 > va);
    }
}
