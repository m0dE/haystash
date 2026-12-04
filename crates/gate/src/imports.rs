//! Imported users, the claim flow's helpers, and the per-email lockout (`docs/db/SPEC.md` §7).
//!
//! An imported user is an id, an email and a password hash brought over from another system.
//! They have no keys until they claim the account by signing up with that same password. Until
//! then, without the password, an imported email looks like an unknown email at `/login` and like
//! an existing account at `/signup` (L7), and guesses are counted by the same lockout as sign-in.

use crate::{not_found, pwlimit, ApiError, ApiResult, Gate, G};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{crypto, hlc::now_ms};
use crate::store::{DbError, DbResult, GenericClient};
use deadpool_postgres::Object;
use serde_json::{json, Value};
use std::str::FromStr;
use std::sync::Arc;

/// One user to import (`Gate::import_users`).
#[derive(Clone, Debug, Default)]
pub struct ImportUser {
    pub id: String,
    /// Required with a password hash (it is the sign-in name); optional for an `external` row,
    /// which without one is stored as `id:<id>` (SPEC §7 item 17).
    pub email: Option<String>,
    pub name: Option<String>,
    /// bcrypt (`$2a$`, `$2b$`, `$2y$`) or Argon2 PHC string. A row without one is imported only
    /// when `external`.
    pub password_hash: Option<String>,
    /// The user signs in through the app's own sign-in (tickets, SPEC §7 item 17), so the row
    /// needs no password hash.
    pub external: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub imported: usize,
    /// (email, reason) for every row not imported; the id for a row given without an email.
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

/// One attempt at an email, counted before its password is checked (`Gate::attempt_begin`).
#[derive(Default)]
pub(crate) struct Attempt {
    fails: i64,
    counted: bool,
    /// This attempt reached the limit and locked the email.
    locked: bool,
}

/// An import row, as the claim flow needs it.
pub(crate) struct Import {
    pub id: String,
    /// `!` once the import is deleted: verifies against nothing.
    pub pw: String,
    pub name: Option<String>,
    pub deleted: bool,
}

pub(crate) fn valid_id(id: &str) -> bool {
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

/// Rough time to verify `hash` here, in microseconds, so that costs compare across algorithms.
/// Measured on the development machine: bcrypt about 65 µs × 2^cost (cost 12: 267 ms), Argon2
/// about 0.9 µs per KiB per pass (19 MiB × 2: 35 ms; 64 MiB × 4: 222 ms).
fn cost_of(hash: &str) -> Option<u64> {
    match hash_kind(hash)? {
        HashKind::Bcrypt => bcrypt::HashParts::from_str(hash)
            .ok()
            .map(|h| 65u64 << h.get_cost()),
        HashKind::Argon2 => PasswordHash::new(hash)
            .ok()
            .and_then(|h| argon2::Params::try_from(&h).ok())
            .map(|p| u64::from(p.m_cost()) * u64::from(p.t_cost()) * 9 / 10),
    }
}

/// The part of a hash that fixes its algorithm and cost: `$2b$12$`, or an Argon2 PHC string
/// without its salt and hash.
fn params_prefix(hash: &str) -> Option<String> {
    match hash_kind(hash)? {
        HashKind::Bcrypt => hash.get(..7).map(str::to_string),
        HashKind::Argon2 => hash.rsplitn(3, '$').nth(2).map(|head| format!("{head}$")),
    }
}

/// The cost of the gate's own password hashes (Argon2 with its default parameters).
fn own_cost() -> u64 {
    let p = argon2::Params::default();
    u64::from(p.m_cost()) * u64::from(p.t_cost()) * 9 / 10
}

/// What a password is checked against when there is nothing to check (§7 items 2 and 15): a
/// hash of a random password with the algorithm and cost of the costliest imported hash on
/// record, or of the gate's own Argon2 when there is none.
pub(crate) struct Dummy {
    hash: String,
    cost: u64,
    /// `params_prefix` of the imported hash it copies; empty for the default.
    prefix: String,
}

impl Dummy {
    /// A dummy like `like` (same algorithm and cost), or the default one.
    pub(crate) fn like(like: Option<&str>) -> Dummy {
        let password = b64(&crypto::random::<24>());
        let salt =
            SaltString::encode_b64(&crypto::random::<16>()).expect("16 bytes is a valid salt");
        let made = like.and_then(|h| {
            let hash = match hash_kind(h)? {
                HashKind::Bcrypt => {
                    let cost = bcrypt::HashParts::from_str(h).ok()?.get_cost();
                    bcrypt::hash_with_result(&password, cost)
                        .ok()?
                        .format_for_version(bcrypt::Version::TwoB)
                }
                HashKind::Argon2 => {
                    let parsed = PasswordHash::new(h).ok()?;
                    let algorithm = argon2::Algorithm::try_from(parsed.algorithm).ok()?;
                    let version = argon2::Version::try_from(parsed.version.unwrap_or(0x13)).ok()?;
                    let params = argon2::Params::try_from(&parsed).ok()?;
                    Argon2::new(algorithm, version, params)
                        .hash_password(password.as_bytes(), &salt)
                        .ok()?
                        .to_string()
                }
            };
            Some(Dummy {
                cost: cost_of(h)?,
                prefix: params_prefix(h)?,
                hash,
            })
        });
        made.unwrap_or_else(|| Dummy {
            hash: Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .expect("the default parameters hash")
                .to_string(),
            cost: own_cost(),
            prefix: String::new(),
        })
    }
}

/// One verification, measured as hashing (`pwlimit::hashing`).
fn verify_with(hash: &str, kind: HashKind, password: &str) -> bool {
    pwlimit::hashing(|| match kind {
        HashKind::Bcrypt => bcrypt::verify(password, hash).unwrap_or(false),
        HashKind::Argon2 => PasswordHash::new(hash)
            .map(|h| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false),
    })
}

impl Gate {
    fn dummy(&self) -> Arc<Dummy> {
        self.dummy.lock().unwrap().clone()
    }

    fn check_dummy(&self, password: &str) {
        let d = self.dummy();
        if let Some(kind) = hash_kind(&d.hash) {
            let _ = verify_with(&d.hash, kind, password);
        }
    }

    /// Exactly one password check, to be run under a password-check slot (`pwlimit`), on the
    /// blocking pool, never under the database hold. `None`, or a stored value that is not a
    /// password hash (a deleted account's), is checked against the dummy and is false. `own`
    /// says `hash` is the gate's own Argon2 hash of an ordinary account: a refused check of it
    /// is followed by the dummy check when the dummy costs more (see
    /// [`Gate::match_dummy_cost`]).
    pub(crate) fn check_password(&self, hash: Option<&str>, own: bool, password: &str) -> bool {
        pwlimit::hashing(|| self.test_delay());
        let Some((hash, kind)) = hash.and_then(|h| Some((h, hash_kind(h)?))) else {
            self.check_dummy(password);
            return false;
        };
        let ok = verify_with(hash, kind, password);
        if !ok && own {
            self.match_dummy_cost(password);
        }
        ok
    }

    /// After a check of an ordinary account's own hash that is answered as a failure: when an
    /// imported hash costs more than the gate's own, also check the dummy, so the failure costs
    /// at least what an unknown or imported email's does (§7 item 15). It then costs one
    /// default Argon2 check more, about 35 ms, which the failure floor hides.
    pub(crate) fn match_dummy_cost(&self, password: &str) {
        if self.dummy().cost > own_cost() {
            self.check_dummy(password);
        }
    }

    /// Rebuild the dummy from the imports on record (at start, and when the last import of the
    /// dummy's kind goes): the costlier of the gate's own Argon2 dummy and the costliest import.
    /// Rebuilds are serialised, from reading the imports to storing the result, so a slower
    /// rebuild that read an older set cannot overwrite a newer one. Building hashes, on the
    /// blocking pool.
    pub(crate) async fn refresh_dummy(&self) {
        let one_at_a_time = self.dummy_refresh.lock().await;
        self.refresh_dummy_locked(&one_at_a_time).await;
    }

    /// [`Gate::refresh_dummy`] for a caller that already holds `dummy_refresh`.
    async fn refresh_dummy_locked(&self, _one_at_a_time: &tokio::sync::MutexGuard<'_, ()>) {
        let hashes: Vec<String> = {
            let rows = match self.db().await {
                Ok(db) => db
                    .query("SELECT id, pw FROM imports WHERE deleted IS NULL", &[])
                    .await
                    .map_err(DbError::from),
                Err(e) => Err(e),
            };
            match rows {
                Ok(rows) => rows
                    .iter()
                    .filter_map(|r| self.open_pw("imports", r.get(0), r.get(1)).ok())
                    .collect(),
                Err(e) => {
                    tracing::warn!("password dummy not refreshed: {e}");
                    return;
                }
            }
        };
        let costliest = costliest(hashes.iter().map(String::as_str)).map(str::to_string);
        let prefix = costliest
            .as_deref()
            .and_then(params_prefix)
            .unwrap_or_default();
        if prefix != self.dummy().prefix {
            let built = build_dummy(costliest).await;
            *self.dummy.lock().unwrap() = built;
        }
    }

    /// Imports with these hashes were added: make the dummy like the costliest of them if that
    /// costs more than the current dummy. Only the new rows are looked at. Serialised with
    /// `refresh_dummy`.
    pub(crate) async fn dummy_after_import(&self, added: &[String]) {
        let _one_at_a_time = self.dummy_refresh.lock().await;
        let Some(costliest) = costliest(added.iter().map(String::as_str)) else {
            return;
        };
        if cost_of(costliest).is_some_and(|c| c > self.dummy().cost) {
            let built = build_dummy(Some(costliest.to_string())).await;
            *self.dummy.lock().unwrap() = built;
        }
    }

    /// An import with `hash` was claimed or deleted: rebuild the dummy if it copied that kind of
    /// hash and no other import of that kind is left. The whole decision is serialised with the
    /// other rebuilds (review N4), so a removal that comes while an import's own step is still
    /// building its dummy sees that dummy.
    pub(crate) async fn dummy_after_removal(&self, hash: &str) {
        let Some(prefix) = params_prefix(hash) else {
            return;
        };
        let one_at_a_time = self.dummy_refresh.lock().await;
        if prefix != self.dummy().prefix {
            return;
        }
        // The hashes are sealed, so each is opened to see its kind.
        let others = match self.db().await {
            Ok(db) => db
                .query("SELECT id, pw FROM imports WHERE deleted IS NULL", &[])
                .await
                .map_err(DbError::from)
                .map(|rows| {
                    rows.iter().any(|r| {
                        self.open_pw("imports", r.get(0), r.get(1))
                            .is_ok_and(|pw| pw.starts_with(&prefix))
                    })
                }),
            Err(e) => Err(e),
        };
        if !matches!(others, Ok(true)) {
            self.refresh_dummy_locked(&one_at_a_time).await;
        }
    }
}

/// [`Dummy::like`] on the blocking pool (it hashes).
async fn build_dummy(like: Option<String>) -> Arc<Dummy> {
    let built = tokio::task::spawn_blocking(move || Arc::new(Dummy::like(like.as_deref()))).await;
    built.unwrap_or_else(|_| Arc::new(Dummy::like(None)))
}

/// The costliest of `hashes`, if it costs more than the gate's own Argon2 hash (review M1: the
/// dummy is never cheaper than that).
fn costliest<'a>(hashes: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    hashes
        .filter_map(|h| Some((cost_of(h)?, h)))
        .filter(|(cost, _)| *cost > own_cost())
        .max_by_key(|(cost, _)| *cost)
        .map(|(_, h)| h)
}

/// What `report.skipped` names a row by: its email as given, or its id when it has none.
fn shown(row: &ImportUser) -> String {
    match &row.email {
        Some(e) => e.trim().to_lowercase(),
        None => row.id.clone(),
    }
}

/// The `email` of an account that has none: `id:<id>`, which is not a valid email, so nobody
/// can sign up with it (SPEC §7 item 17).
pub(crate) fn no_email(id: &str) -> String {
    format!("id:{id}")
}

/// [`Gate::account_state`] under the caller's hold of the database.
pub(crate) async fn account_state_in(
    g: &Gate,
    db: &impl GenericClient,
    id: &str,
) -> DbResult<AccountState> {
    let status: Option<String> = g.user_in(db, id).await?.map(|u| u.status);
    if status.as_deref() == Some("deleted") {
        return Ok(AccountState::Deleted);
    }
    let import: Option<bool> = db
        .query_opt(
            "SELECT deleted IS NOT NULL FROM imports WHERE id=$1",
            &[&id],
        )
        .await?
        .map(|r| r.get(0));
    match import {
        Some(true) => return Ok(AccountState::Deleted),
        Some(false) => return Ok(AccountState::Imported),
        None => {}
    }
    Ok(match status.as_deref() {
        Some("active") => AccountState::Active,
        Some("suspended") => AccountState::Suspended,
        Some("pending") => AccountState::Pending,
        _ => AccountState::Unknown,
    })
}

pub(crate) fn too_many_attempts() -> ApiError {
    ApiError(
        StatusCode::TOO_MANY_REQUESTS,
        "too many failed sign-ins; try again in a few minutes".into(),
    )
}

/// The import of `email`, its password hash opened.
pub(crate) async fn import_for(
    g: &Gate,
    db: &impl GenericClient,
    email: &str,
) -> DbResult<Option<Import>> {
    let Some(r) = db
        .query_opt(
            "SELECT id, pw, name, deleted IS NOT NULL FROM imports WHERE email=$1",
            &[&email],
        )
        .await?
    else {
        return Ok(None);
    };
    let id: String = r.get(0);
    Ok(Some(Import {
        pw: g.open_pw("imports", &id, r.get(1))?,
        id,
        name: r.get(2),
        deleted: r.get(3),
    }))
}

/// Make way for a claim of import `id`: the import must still be there, and an unfinished
/// account left by an earlier attempt at the same claim is discarded. False if the id or email
/// now belongs to some other account.
pub(crate) async fn begin_claim(
    g: &Gate,
    db: &impl GenericClient,
    id: &str,
    email: &str,
) -> DbResult<bool> {
    if import_for(g, db, email)
        .await?
        .is_none_or(|i| i.id != id || i.deleted)
    {
        return Ok(false);
    }
    let holders: Vec<(String, String)> = db
        .query(
            "SELECT id, status FROM users WHERE id=$1 OR email=$2",
            &[&id, &email],
        )
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    for (holder, status) in &holders {
        if holder != id || status != "pending" {
            return Ok(false);
        }
    }
    if !holders.is_empty() {
        discard_unfinished(db, id).await?;
    }
    Ok(true)
}

/// Remove the unfinished (pending) account a claim of import `id` left, if any.
async fn discard_unfinished(db: &impl GenericClient, id: &str) -> DbResult<()> {
    let pending = db
        .query_opt(
            "SELECT 1 FROM users WHERE id=$1 AND status='pending'",
            &[&id],
        )
        .await?;
    if pending.is_some() {
        for sql in [
            "DELETE FROM sessions WHERE user_id=$1",
            "DELETE FROM devices WHERE user_id=$1",
            "DELETE FROM pending WHERE user_id=$1",
            "DELETE FROM grants WHERE user_id=$1",
            "DELETE FROM users WHERE id=$1 AND status='pending'",
        ] {
            db.execute(sql, &[&id]).await?;
        }
    }
    Ok(())
}

impl Gate {
    /// Add users from another system (§7.1). Re-running with the same rows imports nothing.
    pub async fn import_users(&self, rows: Vec<ImportUser>) -> ImportReport {
        let mut report = ImportReport::default();
        let failed = |rows: &[ImportUser], e: &DbError| -> Vec<(String, String)> {
            rows.iter()
                .map(|r| (shown(r), format!("database: {e}")))
                .collect()
        };
        let mut db = match self.db().await {
            Ok(db) => db,
            Err(e) => {
                report.skipped = failed(&rows, &e);
                return report;
            }
        };
        let mut tx = match db.transaction().await {
            Ok(tx) => tx,
            Err(e) => {
                report.skipped = failed(&rows, &e.into());
                return report;
            }
        };
        let now = now_ms() as i64;
        let mut imported = vec![];
        let mut hashes = vec![];
        for row in rows {
            let shown = shown(&row);
            // Each row in a savepoint, so a row that fails leaves the others as they were (a
            // failed statement would otherwise end the whole transaction).
            let one = match tx.transaction().await {
                Ok(sp) => match self.import_one(&sp, &row, now).await {
                    Ok(None) => sp.commit().await.map(|()| None).map_err(DbError::from),
                    other => other,
                },
                Err(e) => Err(e.into()),
            };
            match one {
                Ok(None) => {
                    imported.push(shown);
                    hashes.extend(row.password_hash);
                }
                Ok(Some(why)) => report.skipped.push((shown, why.to_string())),
                Err(e) => report.skipped.push((shown, format!("database: {e}"))),
            }
        }
        match tx.commit().await {
            Ok(()) => report.imported = imported.len(),
            Err(e) => {
                let e = DbError::from(e);
                report
                    .skipped
                    .extend(imported.into_iter().map(|m| (m, format!("database: {e}"))))
            }
        }
        drop(db);
        if report.imported > 0 {
            // The dummy follows the costliest imported hash (§7 item 15).
            self.in_background(move |g| async move { g.dummy_after_import(&hashes).await });
        }
        report
    }

    /// Insert one row, or say why not.
    async fn import_one(
        &self,
        db: &impl GenericClient,
        row: &ImportUser,
        now: i64,
    ) -> DbResult<Option<&'static str>> {
        if !valid_id(&row.id) {
            return Ok(Some("invalid id"));
        }
        let email = match (&row.email, &row.password_hash) {
            (Some(e), _) => e.trim().to_lowercase(),
            // No password and no email: the reserved form, which is not a valid email (§7.17).
            (None, None) if row.external => no_email(&row.id),
            (None, Some(_)) => return Ok(Some("invalid email")),
            (None, None) => return Ok(Some("no password hash (and the row is not external)")),
        };
        let email = email.as_str();
        if row.email.is_some() && !crate::valid_email(email) {
            return Ok(Some("invalid email"));
        }
        // Postgres cannot store NUL in text.
        let nul = |s: &Option<String>| s.as_deref().is_some_and(|s| s.contains('\0'));
        if nul(&row.email) || nul(&row.name) || nul(&row.password_hash) {
            return Ok(Some("contains a NUL character"));
        }
        // No password is stored as `''`, which no check ever verifies (§7.17).
        let pw = match &row.password_hash {
            Some(hash) if hash_kind(hash).is_none() => {
                return Ok(Some("unrecognised password hash"))
            }
            Some(hash) if !within_cost(hash) => {
                return Ok(Some(
                    "password hash too costly to verify (bcrypt cost above 12, or Argon2 above 64 MiB or 4 passes)",
                ))
            }
            Some(hash) => hash.as_str(),
            None if row.external => "",
            None => return Ok(Some("no password hash (and the row is not external)")),
        };
        let found = db
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1), EXISTS(SELECT 1 FROM users WHERE email=$2),
                        EXISTS(SELECT 1 FROM imports WHERE id=$1), EXISTS(SELECT 1 FROM imports WHERE email=$2)",
                &[&row.id, &email],
            )
            .await?;
        if found.get::<_, bool>(0) {
            return Ok(Some("id belongs to an existing user"));
        }
        if found.get::<_, bool>(1) {
            return Ok(Some("email belongs to an existing user"));
        }
        if found.get::<_, bool>(2) {
            return Ok(Some("id already imported"));
        }
        if found.get::<_, bool>(3) {
            return Ok(Some("email already imported"));
        }
        let name = row.name.as_deref().map(str::trim).filter(|n| !n.is_empty());
        if name.is_some_and(|n| n.len() > 80) {
            return Ok(Some("name longer than 80 bytes"));
        }
        db.execute(
            "INSERT INTO imports(id, email, name, pw, created) VALUES($1, $2, $3, $4, $5)",
            &[&row.id, &email, &name, &self.seal_pw("imports", &row.id, pw), &now],
        )
        .await?;
        Ok(None)
    }

    /// The sealing key of an account that has keys: active or suspended, not deleted, and not a
    /// claim still in progress (its keys may yet be replaced).
    pub async fn box_public(&self, user: &str) -> Option<Vec<u8>> {
        let db = self.db().await.ok()?;
        let r = db
            .query_opt(
                &format!(
                    "SELECT {} FROM users u WHERE u.id=$1 AND u.status IN ('active','suspended')
                       AND NOT EXISTS (SELECT 1 FROM imports WHERE id=$1)",
                    crate::USER_COLS
                ),
                &[&user],
            )
            .await
            .ok()
            .flatten()?;
        // A row changed outside the gate is never sealed to (`integrity`, logged there).
        let u = self.user_from(&r, 0).ok()?;
        unb64(&u.box_pub).ok()
    }

    pub async fn account_state(&self, id: &str) -> AccountState {
        match self.db().await {
            Ok(db) => account_state_in(self, &*db, id)
                .await
                .unwrap_or(AccountState::Unknown),
            Err(_) => AccountState::Unknown,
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

    /// The lockout check and the count of this attempt, as one transaction under the caller's
    /// hold of the database and before the password is checked, so guesses sent in parallel
    /// cannot all pass the check before any is counted. `None` when the email is locked
    /// (answer 429). With `count` false only the check is made. A check that then succeeds
    /// clears the count (`attempt_cleared`).
    pub(crate) async fn attempt_begin(
        &self,
        db: &mut Object,
        email: &str,
        count: bool,
    ) -> DbResult<Option<Attempt>> {
        let key = self.email_key(email);
        let now = now_ms() as i64;
        let tx = db.transaction().await?;
        let until: Option<i64> = tx
            .query_opt(
                "SELECT locked_until FROM attempts WHERE email_hash=$1",
                &[&key],
            )
            .await?
            .map(|r| r.get(0));
        if until.is_some_and(|u| u > now) {
            return Ok(None);
        }
        if !count {
            return Ok(Some(Attempt::default()));
        }
        // Opportunistic prune: forget expired locks and stale counts.
        tx.execute(
            "DELETE FROM attempts WHERE locked_until<$1 AND updated<$2",
            &[&now, &(now - ATTEMPT_TTL_MS as i64)],
        )
        .await?;
        let fails: i64 = tx
            .query_one(
                "INSERT INTO attempts(email_hash, fails, locked_until, updated) VALUES($1, 1, 0, $2)
                 ON CONFLICT(email_hash) DO UPDATE SET fails = attempts.fails + 1, updated = $2 RETURNING fails",
                &[&key, &now],
            )
            .await?
            .get(0);
        let locked = fails >= self.policy_in(&tx).await?.lock_after_failed_logins;
        if locked {
            tx.execute(
                "UPDATE attempts SET locked_until=$2, fails=0 WHERE email_hash=$1",
                &[&key, &(now + LOCK_MS as i64)],
            )
            .await?;
        }
        tx.commit().await?;
        Ok(Some(Attempt {
            fails,
            counted: true,
            locked,
        }))
    }

    /// Record a counted attempt that failed in the access log of `user`, the account the email
    /// belongs to, if any: as `kind`, or as `login_locked` if it locked the email.
    pub(crate) async fn attempt_failed(
        &self,
        db: &impl GenericClient,
        attempt: &Attempt,
        user: Option<&str>,
        kind: &str,
    ) -> DbResult<()> {
        match user {
            Some(user) if attempt.locked => {
                self.log_in(
                    db,
                    user,
                    "login_locked",
                    "high",
                    json!({ "failed_attempts": attempt.fails }),
                )
                .await
            }
            Some(user) if attempt.counted => {
                self.log_in(db, user, kind, "low", json!({})).await
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn attempt_cleared(&self, db: &impl GenericClient, email: &str) -> DbResult<()> {
        db.execute(
            "DELETE FROM attempts WHERE email_hash=$1",
            &[&self.email_key(email)],
        )
        .await?;
        Ok(())
    }
}

/// `GET /admin/imports`: how many imported users have not claimed their account yet, and the
/// first 200 of them (never their password hashes).
pub(crate) async fn admin_imports(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let count: i64 = db
        .query_one("SELECT COUNT(*) FROM imports WHERE deleted IS NULL", &[])
        .await?
        .get(0);
    let rows: Vec<Value> = db
        .query("SELECT id, email, name, created FROM imports WHERE deleted IS NULL ORDER BY created, id LIMIT 200", &[])
        .await?
        .iter()
        .map(|r| {
            json!({ "id": r.get::<_, String>(0), "email": r.get::<_, String>(1),
                    "name": r.get::<_, Option<String>>(2), "created": r.get::<_, i64>(3) })
        })
        .collect();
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
    let mut db = g.db().await?;
    let Some(stored) = db
        .query_opt(
            "SELECT pw FROM imports WHERE id=$1 AND deleted IS NULL",
            &[&id],
        )
        .await?
        .map(|r| r.get::<_, String>(0))
    else {
        return Err(not_found("no such import"));
    };
    // Only to step the dummy afterwards; a hash that does not open steps nothing.
    let hash = g.open_pw("imports", &id, &stored).unwrap_or_default();
    g.deletion_allowed(&*db, &id).await?;
    let tx = db.transaction().await?;
    tx.execute(
        // An import without a password frees its display email (SPEC §7 item 17).
        "UPDATE imports SET pw='!', deleted=$2, email=CASE WHEN pw='' THEN 'id:' || id ELSE email END WHERE id=$1",
        &[&id, &(now_ms() as i64)],
    )
    .await?;
    discard_unfinished(&tx, &id).await?;
    g.log_in(
        &tx,
        &id,
        "account_deleted",
        "high",
        json!({ "by": "platform", "imported": true }),
    )
    .await?;
    tx.commit().await?;
    drop(db);
    g.in_background(move |g| async move { g.dummy_after_removal(&hash).await });
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argon2_like(algorithm: argon2::Algorithm, m: u32, t: u32) -> String {
        Argon2::new(
            algorithm,
            argon2::Version::V0x13,
            argon2::Params::new(m, t, 1, None).unwrap(),
        )
        .hash_password(b"pw", &SaltString::encode_b64(&[1; 16]).unwrap())
        .unwrap()
        .to_string()
    }

    #[test]
    fn the_dummy_copies_algorithm_and_cost() {
        let bcrypt5 = bcrypt::hash_with_result("pw", 5)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoY);
        let d = Dummy::like(Some(&bcrypt5));
        assert_eq!(cost_of(&d.hash), cost_of(&bcrypt5));
        assert!(d.hash.starts_with("$2b$05$"));
        assert_eq!(d.prefix, "$2y$05$");

        let argon = argon2_like(argon2::Algorithm::Argon2i, 4096, 3);
        let d = Dummy::like(Some(&argon));
        assert_eq!(params_prefix(&d.hash), params_prefix(&argon));
        assert_eq!(d.prefix, "$argon2i$v=19$m=4096,t=3,p=1$");
        assert_ne!(d.hash, argon, "a new salt and password");

        let d = Dummy::like(None);
        assert_eq!((d.cost, d.prefix.as_str()), (own_cost(), ""));
        assert_eq!(cost_of(&d.hash), Some(own_cost()));
    }

    /// Insert import rows directly and step the dummy as `import_users` does, without its
    /// background step (which would race the assertions).
    async fn import(g: &Gate, rows: &[(&str, &str)]) {
        let db = g.db().await.unwrap();
        for (id, hash) in rows {
            db.execute(
                "INSERT INTO imports(id, email, name, pw, created) VALUES($1, $2, NULL, $3, 0)",
                &[id, &format!("{id}@x.com"), &g.seal_pw("imports", id, hash)],
            )
            .await
            .unwrap();
        }
        drop(db);
        let hashes: Vec<String> = rows.iter().map(|(_, h)| h.to_string()).collect();
        g.dummy_after_import(&hashes).await;
    }

    /// The dummy follows the costliest import on record: it changes when a costlier one is
    /// imported and when the last import of its kind is claimed or deleted.
    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn the_dummy_follows_the_costliest_import() {
        let (g, _db) = crate::test_util::test_gate(crate::GateOptions::default()).await;
        // The start-up rebuild has run.
        let _ = g.dummy_ready.subscribe().wait_for(|r| *r).await;
        assert_eq!(g.dummy().prefix, "", "no imports: the default");
        // Cheaper than the gate's own Argon2 (review M1): the dummy stays the default.
        let cheap = bcrypt::hash_with_result("pw", 4)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        import(&g, &[("cheap", &cheap)]).await;
        assert_eq!(
            g.dummy().prefix,
            "",
            "cheap imports never make the dummy cheaper"
        );
        // Costlier than the gate's own (35 ms): bcrypt 10 (66 ms), then Argon2 32 MiB × 3 (88 ms).
        let mid = bcrypt::hash_with_result("pw", 10)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        let costly = argon2_like(argon2::Algorithm::Argon2id, 32 * 1024, 3);
        import(&g, &[("a", &mid), ("b", &mid)]).await;
        assert_eq!(g.dummy().prefix, "$2b$10$");
        import(&g, &[("c", &costly)]).await;
        assert_eq!(g.dummy().prefix, params_prefix(&costly).unwrap());

        let remove = |id: &'static str, hash: String| {
            let g = g.clone();
            async move {
                g.db()
                    .await
                    .unwrap()
                    .execute("DELETE FROM imports WHERE id=$1", &[&id])
                    .await
                    .unwrap();
                g.dummy_after_removal(&hash).await;
            }
        };
        remove("c", costly.clone()).await;
        assert_eq!(g.dummy().prefix, "$2b$10$", "the costliest left");
        remove("a", mid.clone()).await;
        assert_eq!(g.dummy().prefix, "$2b$10$", "one of its kind is left");
        remove("b", mid.clone()).await;
        assert_eq!(g.dummy().prefix, "", "only a cheaper one left: the default");
    }

    /// Review N4: an import deleted while its own dummy step is still building waits for that
    /// step and then steps the dummy back, instead of leaving the costlier dummy behind.
    #[cfg(feature = "test-util")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_during_an_imports_dummy_build_is_not_lost() {
        let (g, _db) = crate::test_util::test_gate(crate::GateOptions::default()).await;
        let _ = g.dummy_ready.subscribe().wait_for(|r| *r).await;
        // bcrypt 12 takes about 270 ms to build; the import row is already gone.
        let costly = bcrypt::hash_with_result("pw", 12)
            .unwrap()
            .format_for_version(bcrypt::Version::TwoB);
        let building = {
            let (g, costly) = (g.clone(), costly.clone());
            tokio::spawn(async move { g.dummy_after_import(std::slice::from_ref(&costly)).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        g.dummy_after_removal(&costly).await;
        building.await.unwrap();
        assert_eq!(g.dummy().prefix, "", "no import left: the default");
    }
}
