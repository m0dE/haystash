//! What keeps SQL access to the project's database from changing what the Key Gate decides
//! (`docs/db/SECURITY.md`, "Database administrator"). Everything here is keyed by keys derived
//! from the master key, which never enters Postgres:
//!
//! - Tokens (sessions, tickets) are stored as `HMAC(token key, SHA-256(token))`, so a row
//!   written for a token of the writer's choosing matches nothing. (The SHA-256 inside lets the
//!   move from `gate.db`, which stored `SHA-256(token)`, key the stored hashes.)
//! - Rows that grant power carry `mac`, an HMAC over the table, the row's key and the fields
//!   that grant it: checked whenever the gate acts on the row; a row that fails is refused and
//!   logged, never acted on.
//! - Access-log entries carry `mac`, an HMAC over the entry's public chain hash (which commits to
//!   the entry and to every entry before it): a log rewritten and hashed again in SQL fails.
//! - Password hashes are sealed (AES-GCM under the master key, bound to the table and row id).
//! - Invite codes are stored as keyed hashes.
//!
//! What this does not stop: deleting rows (a session, an account's newest log entries, the
//! failed-attempt counters), and putting back a row exactly as it was earlier (a backup's copy
//! of a device, say, with its old status). The manifest has its own guard against being rolled
//! back (`anchor`).

use crate::store::{DbError, DbErrorKind, DbResult};
use crate::Gate;
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};

/// The keys derived from the master key for the checks above.
pub(crate) struct Keys {
    token: [u8; 32],
    row: [u8; 32],
    event: [u8; 32],
    invite: [u8; 32],
}

impl Keys {
    pub(crate) fn derive(master: &[u8; 32]) -> Keys {
        Keys {
            token: crypto::hkdf32(master, "gate-token-hash"),
            row: crypto::hkdf32(master, "gate-row-mac"),
            event: crypto::hkdf32(master, "gate-event-mac"),
            invite: crypto::hkdf32(master, "gate-invite-hash"),
        }
    }
}

/// One field of a row, as a MAC covers it: text, bytes, a number, or nothing.
pub(crate) enum F<'a> {
    S(&'a str),
    B(&'a [u8]),
    I(i64),
    None,
}

impl<'a> From<&'a str> for F<'a> {
    fn from(s: &'a str) -> Self {
        F::S(s)
    }
}

impl<'a> From<&'a String> for F<'a> {
    fn from(s: &'a String) -> Self {
        F::S(s)
    }
}

impl<'a> From<Option<&'a str>> for F<'a> {
    fn from(s: Option<&'a str>) -> Self {
        s.map_or(F::None, F::S)
    }
}

/// The prefix of a sealed password hash.
const SEALED_PW: &str = "sealed:";

impl Gate {
    /// How a token (session, ticket) is stored.
    pub(crate) fn token_hash(&self, token: &str) -> Vec<u8> {
        self.keyed_token_hash(&crypto::sha256(token.as_bytes()))
    }

    /// The stored hash of a token whose SHA-256 is `sha` (the move from `gate.db`).
    pub(crate) fn keyed_token_hash(&self, sha: &[u8]) -> Vec<u8> {
        crypto::hmac(&self.keys.token, sha).to_vec()
    }

    /// How an invite code is stored.
    pub(crate) fn invite_hash(&self, code: &str) -> String {
        b64(&crypto::hmac(&self.keys.invite, code.trim().as_bytes()))
    }

    /// The MAC of a row of `table` with `fields` (the row's key first).
    pub(crate) fn row_mac(&self, table: &str, fields: &[F]) -> Vec<u8> {
        let mut data = Vec::with_capacity(64);
        let mut put = |b: &[u8]| {
            data.extend_from_slice(&(b.len() as u32).to_be_bytes());
            data.extend_from_slice(b);
        };
        put(b"haystash-gate-row:v1");
        put(table.as_bytes());
        for f in fields {
            match f {
                F::S(s) => {
                    put(b"s");
                    put(s.as_bytes())
                }
                F::B(b) => {
                    put(b"b");
                    put(b)
                }
                F::I(n) => {
                    put(b"i");
                    put(&n.to_be_bytes())
                }
                F::None => put(b"-"),
            }
        }
        crypto::hmac(&self.keys.row, &data).to_vec()
    }

    /// Check a row's stored `mac` against `fields`. A row that fails was changed outside the
    /// gate: logged (the table and `shown`, never a value), and refused.
    pub(crate) fn check_row(
        &self,
        table: &str,
        shown: &str,
        fields: &[F],
        mac: Option<&[u8]>,
    ) -> DbResult<()> {
        let want = self.row_mac(table, fields);
        if mac.is_some_and(|m| crypto::ct_eq(m, &want)) {
            return Ok(());
        }
        Err(integrity_failure(table, shown))
    }

    /// The MAC of an access-log entry with chain hash `hash`.
    pub(crate) fn event_mac(&self, user: &str, hash: &str) -> Vec<u8> {
        let mut data = Vec::new();
        for part in [user.as_bytes(), hash.as_bytes()] {
            data.extend_from_slice(&(part.len() as u32).to_be_bytes());
            data.extend_from_slice(part);
        }
        crypto::hmac(&self.keys.event, &data).to_vec()
    }

    /// Check an access-log entry's MAC.
    pub(crate) fn check_event(
        &self,
        user: &str,
        seq: i64,
        hash: &str,
        mac: Option<&[u8]>,
    ) -> DbResult<()> {
        let want = self.event_mac(user, hash);
        if mac.is_some_and(|m| crypto::ct_eq(m, &want)) {
            return Ok(());
        }
        Err(integrity_failure("events", &format!("{user} #{seq}")))
    }

    /// A password hash as stored in `table` (`users` or `imports`) for `id`: sealed, unless it
    /// is `''` (no password) or `'!'` (deleted).
    pub(crate) fn seal_pw(&self, table: &str, id: &str, pw: &str) -> String {
        if pw.is_empty() || pw == "!" {
            return pw.to_string();
        }
        let sealed = self.seal(pw.as_bytes(), &pw_context(table, id));
        format!("{SEALED_PW}{}", b64(&sealed))
    }

    /// The password hash stored in `table` for `id`, opened. A value that is not sealed, or does
    /// not open for this row, is refused as an integrity failure.
    pub(crate) fn open_pw(&self, table: &str, id: &str, stored: &str) -> DbResult<String> {
        if stored.is_empty() || stored == "!" {
            return Ok(stored.to_string());
        }
        let opened = stored
            .strip_prefix(SEALED_PW)
            .and_then(|b| unb64(b).ok())
            .and_then(|blob| self.open_sealed(&blob, &pw_context(table, id)))
            .and_then(|pt| String::from_utf8(pt).ok());
        opened.ok_or_else(|| integrity_failure(table, id))
    }

    /// `plaintext` sealed under the master key (AES-GCM, bound to `context`): the IV, then the
    /// ciphertext.
    pub(crate) fn seal(&self, plaintext: &[u8], context: &str) -> Vec<u8> {
        let (iv, ct) = crypto::seal(&self.master, plaintext, context.as_bytes());
        [iv.to_vec(), ct].concat()
    }

    /// What [`Gate::seal`] sealed under `context`; `None` if it does not open.
    pub(crate) fn open_sealed(&self, blob: &[u8], context: &str) -> Option<Vec<u8>> {
        let (iv, ct) = blob.split_first_chunk::<12>()?;
        crypto::open(&self.master, iv, ct, context.as_bytes()).ok()
    }
}

fn pw_context(table: &str, id: &str) -> String {
    format!("gate-pw|{table}|{id}")
}

/// A row that failed its check: logged once here, then answered 500.
pub(crate) fn integrity_failure(table: &str, shown: &str) -> DbError {
    tracing::error!(
        "Key Gate integrity: a row of {table} ({shown}) was changed outside the gate; it is refused. \
         Someone with SQL access to the database changed it, or it was restored from elsewhere."
    );
    DbError::new(
        DbErrorKind::Integrity,
        format!("integrity check failed ({table})"),
    )
}
