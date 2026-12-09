//! Encodings: base64url for the wire, a deterministic length-prefixed binary
//! encoding for everything that gets signed (no JSON canonicalization pitfalls),
//! and Crockford base32 for human-typed recovery codes.

use crate::error::{invalid, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .or_else(|_| invalid("bad base64url"))
}

pub fn unb64_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    let v = unb64(s)?;
    v.try_into()
        .or_else(|_| invalid(format!("expected {N} bytes")))
}

/// Deterministic signing transcript: a domain tag followed by length-prefixed fields.
pub struct Transcript(Vec<u8>);

impl Transcript {
    pub fn new(domain: &str) -> Self {
        let mut t = Transcript(Vec::with_capacity(256));
        t.field(domain.as_bytes());
        t
    }
    pub fn field(&mut self, bytes: &[u8]) -> &mut Self {
        self.0
            .extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        self.0.extend_from_slice(bytes);
        self
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.field(s.as_bytes())
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Crockford base32, no padding (the last character carries the leftover bits).
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(CROCKFORD[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Read Crockford base32 as a person typed it: dashes, spaces and case ignored; O, I and L read
/// as 0, 1 and 1. Leftover bits at the end are dropped.
pub fn unbase32(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let Some(v) = CROCKFORD.iter().position(|&x| x as char == c) else {
            return invalid("bad character in code");
        };
        buf = (buf << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base32_roundtrip() {
        for n in 0..40 {
            let v: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(unbase32(&base32(&v)).unwrap()[..n], v[..]);
        }
        assert_eq!(unbase32("o1il").unwrap(), unbase32("0111").unwrap());
    }
    #[test]
    fn transcript_is_unambiguous() {
        let mut a = Transcript::new("d");
        a.str("ab").str("c");
        let mut b = Transcript::new("d");
        b.str("a").str("bc");
        assert_ne!(a.into_bytes(), b.into_bytes());
    }
}
