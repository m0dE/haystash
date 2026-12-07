//! Local records of offline tables (`docs/db/SPEC.md` §8, "Offline tables"): every record a
//! device keeps of an offline table (a row as the server sent it, an outbox entry, a cursor) is
//! sealed under a **device storage key**, a random 32-byte key per project and user on this
//! device. It is not derived from the user's root key, so the local copy opens without the Key
//! Gate; locked values inside a record stay cells, protected by their column keys as on the
//! server.
//!
//! A record is `version (1) ‖ iv (12) ‖ AES-256-GCM(pad(json))`, with the additional data
//! `Transcript("haystash-local-rec:v1").str(project).str(user).str(store).str(key)`, so a
//! record opens only under the project, user, store and key it was sealed for: records cannot
//! be swapped between rows, tables, stores or users. The plaintext is padded like a cell
//! ([`crypto::pad`]), so a record's size shows only a bucket.

use crate::crypto;
use crate::encoding::Transcript;
use crate::error::{Error, Result};

/// The first byte of every record: the format.
const VERSION: u8 = 1;
/// Version, iv, and the AEAD tag of an empty plaintext: no record is shorter.
const MIN_LEN: usize = 1 + 12 + 16;

/// Where a record lives. `store` is `"row:<table>"`, `"outbox"` or `"meta"`; `key` is the
/// record's key in that store (a row's primary key, an outbox position, a meta name).
#[derive(Clone, Copy, Debug)]
pub struct LocalCtx<'a> {
    pub project: &'a str,
    pub user: &'a str,
    pub store: &'a str,
    pub key: &'a str,
}

impl LocalCtx<'_> {
    fn aad(&self) -> Vec<u8> {
        let mut t = Transcript::new("haystash-local-rec:v1");
        t.str(self.project)
            .str(self.user)
            .str(self.store)
            .str(self.key);
        t.into_bytes()
    }
}

/// A fresh device storage key.
pub fn storage_key() -> [u8; 32] {
    crypto::random()
}

/// Seal `json` (a record's bytes) under the device storage key for `ctx`.
pub fn local_seal(storage_key: &[u8; 32], ctx: &LocalCtx, json: &[u8]) -> Vec<u8> {
    let (iv, ct) = crypto::seal(storage_key, &crypto::pad(json), &ctx.aad());
    let mut out = Vec::with_capacity(1 + iv.len() + ct.len());
    out.push(VERSION);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    out
}

/// Open a record sealed by [`local_seal`] for the same `ctx`. Refused when the key, any part of
/// the context, or any byte differs.
pub fn local_open(storage_key: &[u8; 32], ctx: &LocalCtx, sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < MIN_LEN || sealed[0] != VERSION {
        return Err(Error::Crypto("not a local record"));
    }
    let iv: [u8; 12] = sealed[1..13].try_into().expect("12 bytes");
    let padded = crypto::open(storage_key, &iv, &sealed[13..], &ctx.aad())?;
    Ok(crypto::unpad(&padded)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: LocalCtx<'static> = LocalCtx {
        project: "p_TESTPROJECT0000",
        user: "u1",
        store: "row:notes",
        key: "6f1c8a2e-0000-4000-8000-000000000001",
    };

    #[test]
    fn a_record_round_trips() {
        let k = storage_key();
        let json = br#"{"id":"x","title":"Monday","body":"hs1.k.1.AAAA"}"#;
        let sealed = local_seal(&k, &CTX, json);
        assert_eq!(local_open(&k, &CTX, &sealed).unwrap(), json);
        // Fresh randomness each time: two seals of one record differ.
        assert_ne!(local_seal(&k, &CTX, json), sealed);
        // The empty record too.
        assert_eq!(
            local_open(&k, &CTX, &local_seal(&k, &CTX, b"")).unwrap(),
            b""
        );
    }

    #[test]
    fn the_plaintext_is_not_in_the_record() {
        let k = storage_key();
        let sealed = local_seal(&k, &CTX, b"an ordinary column value");
        assert!(!sealed.windows(b"ordinary".len()).any(|w| w == b"ordinary"));
    }

    #[test]
    fn another_key_is_refused() {
        let sealed = local_seal(&storage_key(), &CTX, b"{}");
        assert!(local_open(&storage_key(), &CTX, &sealed).is_err());
    }

    #[test]
    fn another_context_is_refused() {
        let k = storage_key();
        let sealed = local_seal(&k, &CTX, b"{\"a\":1}");
        let others = [
            LocalCtx {
                project: "p_OTHER",
                ..CTX
            },
            LocalCtx { user: "u2", ..CTX },
            LocalCtx {
                store: "row:other",
                ..CTX
            },
            LocalCtx {
                store: "outbox",
                ..CTX
            },
            LocalCtx {
                key: "6f1c8a2e-0000-4000-8000-000000000002",
                ..CTX
            },
        ];
        for other in others {
            assert!(local_open(&k, &other, &sealed).is_err(), "{other:?}");
        }
        // Fields are length-prefixed: moving a character between two of them is another context.
        let a = LocalCtx {
            project: "p",
            user: "ab",
            ..CTX
        };
        let b = LocalCtx {
            project: "pa",
            user: "b",
            ..CTX
        };
        assert!(local_open(&k, &b, &local_seal(&k, &a, b"{}")).is_err());
    }

    #[test]
    fn a_changed_byte_or_a_short_record_is_refused() {
        let k = storage_key();
        let sealed = local_seal(&k, &CTX, b"{}");
        for i in [0, 1, 13, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(local_open(&k, &CTX, &bad).is_err(), "byte {i}");
        }
        assert!(local_open(&k, &CTX, &sealed[..MIN_LEN - 1]).is_err());
        assert!(local_open(&k, &CTX, &[]).is_err());
    }

    #[test]
    fn sizes_show_only_a_bucket() {
        let k = storage_key();
        let len = |n: usize| local_seal(&k, &CTX, &vec![b'x'; n]).len();
        // 1 + 12 + 16 bytes of framing around each bucket of padded plaintext.
        assert_eq!(len(0), 1 + 12 + 16 + 256);
        assert_eq!(len(1), len(252));
        assert_eq!(len(253), 1 + 12 + 16 + 1024);
        assert_eq!(len(253), len(1020));
        assert_eq!(len(1021), 1 + 12 + 16 + 2048);
        assert_eq!(len(5000), 1 + 12 + 16 + 8192);
        assert_eq!(len(70_000), 1 + 12 + 16 + 131_072);
    }
}
