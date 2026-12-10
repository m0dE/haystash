//! Small helpers: calendar dates as day numbers, seed and token files, random references,
//! percent-encoding of a path segment.

use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64_fixed};
use std::path::Path;

const DAY_MS: u64 = 86_400_000;

/// Days since 1970-01-01 of a proleptic Gregorian date.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The date of a day number.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// `YYYY-MM-DD` to a day number (`None` if it is not a real date).
pub fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.trim().split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let d: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || !(1..=12).contains(&m) || !(1000..=9999).contains(&y) || d == 0 {
        return None;
    }
    let n = days_from_civil(y, m, d);
    (civil_from_days(n) == (y, m, d)).then_some(n)
}

pub fn fmt_date(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Today's day number by a clock reading in ms.
pub fn day_of_ms(ms: u64) -> i64 {
    (ms / DAY_MS) as i64
}

/// Write a file only its owner can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(bytes)
}

/// A 32-byte seed kept base64url in `path`, made on first use.
pub fn seed_file(path: &Path) -> anyhow::Result<[u8; 32]> {
    if let Ok(s) = std::fs::read_to_string(path) {
        return Ok(unb64_fixed(s.trim())?);
    }
    let s = crypto::random::<32>();
    write_private(path, b64(&s).as_bytes())?;
    Ok(s)
}

/// A seed read from an existing file.
pub fn read_seed(path: &Path) -> anyhow::Result<[u8; 32]> {
    let s = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
    Ok(unb64_fixed(s.trim())?)
}

/// A short random reference such as `BK-3F9A1C02`.
pub fn new_ref(prefix: &str) -> String {
    let r = crypto::random::<4>();
    let hex: String = r.iter().map(|b| format!("{b:02X}")).collect();
    format!("{prefix}-{hex}")
}

/// Percent-encode one path segment (everything but unreserved characters).
pub fn seg(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Prices are kept in cents; shown with two decimals.
pub fn fmt_price(cents: i64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for s in [
            "1970-01-01",
            "2000-02-29",
            "2026-12-10",
            "2030-03-14",
            "2100-12-31",
        ] {
            assert_eq!(fmt_date(parse_date(s).unwrap()), s);
        }
        assert_eq!(parse_date("1970-01-02"), Some(1));
        for bad in [
            "2026-02-29",
            "2026-13-01",
            "2026-00-10",
            "x",
            "2026-1-1-1",
            "",
        ] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn segments_are_encoded() {
        assert_eq!(seg("ab/c d"), "ab%2Fc%20d");
    }
}
