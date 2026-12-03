//! Imported users, the claim flow's helpers, and the per-email lockout (`docs/db/SPEC.md` §7).
//!
//! An imported user is an id, an email and a password hash brought over from another system.
//! They have no keys until they claim the account by signing up with that same password. Until
//! then, without the password, an imported email looks like an unknown email at `/login` and like
//! an existing account at `/signup` (L7), and guesses are counted by the same lockout as sign-in.

use crate::{not_found, ApiError, ApiResult, Gate, G};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use haystash_core::encoding::unb64;
use haystash_core::{crypto, hlc::now_ms};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::str::FromStr;
use std::sync::OnceLock;

/// One user to import (`Gate::import_users`).
#[derive(Clone, Debug)]
pub struct ImportUser {
    pub id: String,
    pub email: String,
    pub name: Option<String>,
    /// bcrypt (`$2a$`, `$2b$`, `$2y$`) or Argon2 PHC string.
    pub password_hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    /// (email, reason) for every row not imported.
    pub skipped: Vec<(String, String)>,
}

/// What the gate knows about an id, for the server deciding what to do with a user's cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountState {
    Active,
    Suspended,
    /// Signed up but not completed: no usable keys yet.
    Pending,
    /// Imported and not yet claimed (including a claim that was started but not completed).
    Imported,
    Deleted,
    Unknown,
}

/// How long an email stays locked once it reaches `lock_after_failed_logins`.
const LOCK_MS: u64 = 10 * 60_000;

/// An attempts row whose lock has expired is forgotten this long after its last update.
const ATTEMPT_TTL_MS: u64 = 24 * 3_600_000;

/// The costliest imported hashes accepted (§7.2): verifying one must not take noticeably longer
/// than the failure floor, or response time would show which emails are imported.
const MAX_BCRYPT_COST: u32 = 12;
const MAX_ARGON2_KIB: u32 = 64 * 1024;
const MAX_ARGON2_PASSES: u32 = 4;

/// An import row, as the claim flow needs it.
pub(crate) struct Import {
    pub id: String,
    /// `!` once the import is deleted: verifies against nothing.
    pub pw: String,
    pub name: Option<String>,
    pub deleted: bool,
}

fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

enum HashKind {
    Bcrypt,
    Argon2,
}

fn hash_kind(hash: &str) -> Option<HashKind> {
    if ["$2a$", "$2b$", "$2y$"].iter().any(|p| hash.starts_with(p)) {
        return bcrypt::HashParts::from_str(hash)
            .ok()
            .map(|_| HashKind::Bcrypt);
    }
    let h = PasswordHash::new(hash).ok()?;
    let complete = h.salt.is_some() && h.hash.is_some() && argon2::Params::try_from(&h).is_ok();
    (complete && ["argon2id", "argon2i", "argon2d"].contains(&h.algorithm.as_str()))
        .then_some(HashKind::Argon2)
}

/// Is a recognised hash cheap enough to verify on every sign-in attempt?
fn within_cost(hash: &str) -> bool {
    match hash_kind(hash) {
        Some(HashKind::Bcrypt) => {
            bcrypt::HashParts::from_str(hash).is_ok_and(|h| h.get_cost() <= MAX_BCRYPT_COST)
        }
        Some(HashKind::Argon2) => PasswordHash::new(hash)
            .ok()
            .and_then(|h| argon2::Params::try_from(&h).ok())
            .is_some_and(|p| p.m_cost() <= MAX_ARGON2_KIB && p.t_cost() <= MAX_ARGON2_PASSES),
        None => false,
    }
}

/// A hash of a random password, verified against when there is nothing to check, so that an
/// unknown email costs the same work as a known one (§7.2).
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        Argon2::default()
            .hash_password(
                &crypto::random::<32>(),
                &SaltString::encode_b64(&crypto::random::<16>()).unwrap(),
            )
            .unwrap()
            .to_string()
    })
}

fn verify_blocking(hash: Option<&str>, password: &str) -> bool {
    match hash.and_then(|h| Some((h, hash_kind(h)?))) {
        Some((h, HashKind::Bcrypt)) => bcrypt::verify(password, h).unwrap_or(false),
        Some((h, HashKind::Argon2)) => PasswordHash::new(h)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false),
        None => {
            let dummy = PasswordHash::new(dummy_hash()).expect("dummy hash parses");
            let _ = Argon2::default().verify_password(password.as_bytes(), &dummy);
            false
        }
    }
}

/// Exactly one hash verification, off the async runtime. `None` (no account, or a hash that is
/// not a password hash) verifies against the dummy hash and is always false.
pub(crate) async fn check_password(hash: Option<String>, password: String) -> bool {
    tokio::task::spawn_blocking(move || verify_blocking(hash.as_deref(), &password))
        .await
        .unwrap_or(false)
}

pub(crate) fn too_many_attempts() -> ApiError {
    ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed sign-ins; try again in a few minutes".into(),
    )
}

pub(crate) fn import_for(db: &Connection, email: &str) -> rusqlite::Result<Option<Import>> {
    db.query_row(
        "SELECT id, pw, name, deleted IS NOT NULL FROM imports WHERE email=?1",
        params![email],
        |r| {
            Ok(Import {
                id: r.get(0)?,
                pw: r.get(1)?,
                name: r.get(2)?,
                deleted: r.get(3)?,
            })
        },
    )
    .optional()
}

/// Make way for a claim of import `id`: the import must still be there, and an unfinished
/// account left by an earlier attempt at the same claim is discarded. False if the id or email
/// now belongs to some other account.
pub(crate) fn begin_claim(db: &Connection, id: &str, email: &str) -> rusqlite::Result<bool> {
    if import_for(db, email)?.is_none_or(|i| i.id != id || i.deleted) {
        return Ok(false);
    }
    let holders: Vec<(String, String)> = db
        .prepare("SELECT id, status FROM users WHERE id=?1 OR email=?2")?
        .query_map(params![id, email], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (holder, status) in &holders {
        if holder != id || status != "pending" {
            return Ok(false);
        }
    }
    if !holders.is_empty() {
        discard_unfinished(db, id)?;
    }
    Ok(true)
}

/// Remove the unfinished (pending) account a claim of import `id` left, if any.
fn discard_unfinished(db: &Connection, id: &str) -> rusqlite::Result<()> {
    let pending = db
        .query_row(
            "SELECT 1 FROM users WHERE id=?1 AND status='pending'",
            params![id],
            |_| Ok(()),
        )
        .optional()?;
    if pending.is_some() {
        for sql in [
            "DELETE FROM sessions WHERE user_id=?1",
            "DELETE FROM devices WHERE user_id=?1",
            "DELETE FROM pending WHERE user_id=?1",
            "DELETE FROM grants WHERE user_id=?1",
            "DELETE FROM users WHERE id=?1 AND status='pending'",
        ] {
            db.execute(sql, params![id])?;
        }
    }
    Ok(())
}

impl Gate {
    /// Add users from another system (§7.1). Re-running with the same rows imports nothing.
    pub fn import_users(&self, rows: Vec<ImportUser>) -> ImportReport {
        let mut report = ImportReport::default();
        let mut db = self.db.lock().unwrap();
        let tx = match db.transaction() {
            Ok(tx) => tx,
            Err(e) => {
                report.skipped = rows
                    .into_iter()
                    .map(|r| (r.email, format!("database: {e}")))
                    .collect();
                return report;
            }
        };
        let now = now_ms() as i64;
        let mut imported = vec![];
        for row in rows {
            let email = row.email.trim().to_lowercase();
            match self.import_one(&tx, &row, &email, now) {
                Ok(None) => imported.push(email),
                Ok(Some(why)) => report.skipped.push((email, why.to_string())),
                Err(e) => report.skipped.push((email, format!("database: {e}"))),
            }
        }
        match tx.commit() {
            Ok(()) => report.imported = imported.len(),
            Err(e) => report
                .skipped
                .extend(imported.into_iter().map(|m| (m, format!("database: {e}")))),
        }
        report
    }

    /// Insert one row, or say why not.
    fn import_one(
        &self,
        db: &Connection,
        row: &ImportUser,
        email: &str,
        now: i64,
    ) -> rusqlite::Result<Option<&'static str>> {
        if !valid_id(&row.id) {
            return Ok(Some("invalid id"));
        }
        if !crate::valid_email(email) {
            return Ok(Some("invalid email"));
        }
        if hash_kind(&row.password_hash).is_none() {
            return Ok(Some("unrecognised password hash"));
        }
        if !within_cost(&row.password_hash) {
            return Ok(Some(
                "password hash too costly to verify (bcrypt cost above 12, or Argon2 above 64 MiB or 4 passes)",
            ));
        }
        let exists = |sql: &str, v: &str| -> rusqlite::Result<bool> {
            Ok(db
                .query_row(sql, params![v], |_| Ok(()))
                .optional()?
                .is_some())
        };
        if exists("SELECT 1 FROM users WHERE id=?1", &row.id)? {
            return Ok(Some("id belongs to an existing user"));
        }
        if exists("SELECT 1 FROM users WHERE email=?1", email)? {
            return Ok(Some("email belongs to an existing user"));
        }
        if exists("SELECT 1 FROM imports WHERE id=?1", &row.id)? {
            return Ok(Some("id already imported"));
        }
        if exists("SELECT 1 FROM imports WHERE email=?1", email)? {
            return Ok(Some("email already imported"));
        }
        let name = row.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
        if name.is_some_and(|n| n.len() > 80) {
            return Ok(Some("name longer than 80 bytes"));
        }
        db.execute(
            "INSERT INTO imports(id, email, name, pw, created) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![row.id, email, name, row.password_hash, now],
        )?;
        Ok(None)
    }

    /// The sealing key of an account that has keys: active or suspended, not deleted, and not a
    /// claim still in progress (its keys may yet be replaced).
    pub fn box_public(&self, user: &str) -> Option<Vec<u8>> {
        let db = self.db.lock().unwrap();
        let b: String = db
            .query_row(
                "SELECT box_pub FROM users WHERE id=?1 AND status IN ('active','suspended')
                   AND NOT EXISTS (SELECT 1 FROM imports WHERE id=?1)",
                params![user],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()?;
        unb64(&b).ok()
    }

    pub fn account_state(&self, id: &str) -> AccountState {
        let db = self.db.lock().unwrap();
        let status: Option<String> = db
            .query_row("SELECT status FROM users WHERE id=?1", params![id], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten();
        if status.as_deref() == Some("deleted") {
            return AccountState::Deleted;
        }
        let import: Option<bool> = db
            .query_row(
                "SELECT deleted IS NOT NULL FROM imports WHERE id=?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        match import {
            Some(true) => return AccountState::Deleted,
            Some(false) => return AccountState::Imported,
            None => {}
        }
        match status.as_deref() {
            Some("active") => AccountState::Active,
            Some("suspended") => AccountState::Suspended,
            Some("pending") => AccountState::Pending,
            _ => AccountState::Unknown,
        }
    }

    // ---- failed attempts, counted per email whether or not it exists (§7.2) ---------------

    fn email_key(&self, email: &str) -> Vec<u8> {
        crypto::hmac(
            &crypto::hkdf32(&self.master, "gate-attempts"),
            email.as_bytes(),
        )
        .to_vec()
    }

    pub(crate) fn locked_out(&self, db: &Connection, email: &str) -> rusqlite::Result<bool> {
        let until: Option<i64> = db
            .query_row(
                "SELECT locked_until FROM attempts WHERE email_hash=?1",
                params![self.email_key(email)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(until.is_some_and(|u| u as u64 > now_ms()))
    }

    /// Count a failed attempt; lock the email once the policy's limit is reached. `user` is the
    /// account the email belongs to, if any, whose access log records it as `kind`.
    pub(crate) fn attempt_failed(
        &self,
        db: &Connection,
        email: &str,
        user: Option<&str>,
        kind: &str,
    ) -> rusqlite::Result<()> {
        let key = self.email_key(email);
        let now = now_ms() as i64;
        // Opportunistic prune: forget expired locks and stale counts.
        db.execute(
            "DELETE FROM attempts WHERE locked_until<?1 AND updated<?2",
            params![now, now - ATTEMPT_TTL_MS as i64],
        )?;
        let fails: i64 = db.query_row(
            "INSERT INTO attempts(email_hash, fails, locked_until, updated) VALUES(?1, 1, 0, ?2)
             ON CONFLICT(email_hash) DO UPDATE SET fails = fails + 1, updated = ?2 RETURNING fails",
            params![key, now],
            |r| r.get(0),
        )?;
        if fails >= self.policy_in(db).lock_after_failed_logins {
            db.execute(
                "UPDATE attempts SET locked_until=?2, fails=0 WHERE email_hash=?1",
                params![key, (now_ms() + LOCK_MS) as i64],
            )?;
            if let Some(user) = user {
                Gate::log_in(
                    db,
                    user,
                    "login_locked",
                    "high",
                    json!({ "failed_attempts": fails }),
                )?;
            }
        } else if let Some(user) = user {
            Gate::log_in(db, user, kind, "low", json!({}))?;
        }
        Ok(())
    }

    pub(crate) fn attempt_cleared(&self, db: &Connection, email: &str) -> rusqlite::Result<()> {
        db.execute(
            "DELETE FROM attempts WHERE email_hash=?1",
            params![self.email_key(email)],
        )?;
        Ok(())
    }
}

/// `GET /admin/imports`: how many imported users have not claimed their account yet, and the
/// first 200 of them (never their password hashes).
pub(crate) async fn admin_imports(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db.lock().unwrap();
    let count: i64 = db.query_row(
        "SELECT COUNT(*) FROM imports WHERE deleted IS NULL",
        [],
        |r| r.get(0),
    )?;
    let rows = db
        .prepare("SELECT id, email, name, created FROM imports WHERE deleted IS NULL ORDER BY created, id LIMIT 200")?
        .query_map([], |r| {
            Ok(
                json!({ "id": r.get::<_, String>(0)?, "email": r.get::<_, String>(1)?,
                       "name": r.get::<_, Option<String>>(2)?, "created": r.get::<_, i64>(3)? }),
            )
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Json(json!({ "count": count, "imports": rows })))
}

/// `DELETE /admin/imports/:id`: delete an import that was never claimed (SPEC §7.9). The stored
/// hash is wiped and the row kept as a tombstone, so the id reports `Deleted` and neither the id
/// nor the email can be claimed or imported again. An unfinished claim goes with it. Counts
/// toward the deletion guard.
pub(crate) async fn admin_delete_import(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let mut db = g.db.lock().unwrap();
    let live = db
        .query_row(
            "SELECT 1 FROM imports WHERE id=?1 AND deleted IS NULL",
            params![id],
            |_| Ok(()),
        )
        .optional()?;
    if live.is_none() {
        return Err(not_found("no such import"));
    }
    g.deletion_allowed(&db, &id)?;
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE imports SET pw='!', deleted=?2 WHERE id=?1",
        params![id, now_ms() as i64],
    )?;
    discard_unfinished(&tx, &id)?;
    Gate::log_in(
        &tx,
        &id,
        "account_deleted",
        "high",
        json!({ "by": "platform", "imported": true }),
    )?;
    tx.commit()?;
    Ok(Json(json!({ "ok": true })))
}
