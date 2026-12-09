//! Imported users and the claim flow's helpers (`docs/db/SPEC.md` §7), and what the gate tells a
//! host about an id ([`AccountState`]).
//!
//! An imported user is an id, an email and a password hash brought over from another system.
//! They have no keys until they claim the account by signing up with that same password. Until
//! then, without the password, an imported email looks like an unknown email at `/login` and like
//! an existing account at `/signup` (L7), and guesses are counted by the same lockout as sign-in
//! (`lockout`).

use crate::error::{not_found, ApiResult};
use crate::http::G;
use crate::passwords::{hash_kind, within_cost};
use crate::rows::USER_COLS;
use crate::signup::{discard_unfinished, valid_email};
use crate::store::{DbError, DbResult, GenericClient};
use crate::Gate;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::encoding::unb64;
use haystash_core::hlc::now_ms;
use serde_json::{json, Value};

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
        if row.email.is_some() && !valid_email(email) {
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
            &[
                &row.id,
                &email,
                &name,
                &self.seal_pw("imports", &row.id, pw),
                &now,
            ],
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
                    "SELECT {USER_COLS} FROM users u WHERE u.id=$1 AND u.status IN ('active','suspended')
                       AND NOT EXISTS (SELECT 1 FROM imports WHERE id=$1)"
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
