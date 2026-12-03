//! The manifest store (`docs/db/SPEC.md` §3, §7.6). The gate is the only thing that signs a
//! manifest, and it only ever signs the result of `core::locked::advance` or
//! `core::locked::skip` applied to the manifest it stored last, so no version is reused and no
//! column is ever lost (L9).

use crate::Gate;
use haystash_core::claim::Claim;
use haystash_core::crypto::VerifyKey;
use haystash_core::hlc::now_ms;
use haystash_core::locked::{advance, skip, ManifestBody, ManifestColumn, KIND_MANIFEST};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::json;

/// The access-log stream for manifest events. Not a valid user or import id.
const MANIFEST_LOG: &str = "gate:manifest";

/// The latest stored claim, as stored.
fn latest(db: &Connection) -> rusqlite::Result<Option<String>> {
    db.query_row(
        "SELECT claim FROM manifest ORDER BY version DESC LIMIT 1",
        [],
        |r| r.get(0),
    )
    .optional()
}

impl Gate {
    /// The current signed manifest, if a column was ever locked.
    pub fn manifest(&self) -> Option<Claim> {
        let text = latest(&self.db.lock().unwrap()).ok().flatten()?;
        serde_json::from_str(&text).ok()
    }

    /// Apply `changes` to the stored manifest with `advance`, sign the result and store it. The
    /// database lock is held throughout, so two calls can never both build on the same version.
    pub fn manifest_advance(
        &self,
        project: &str,
        changes: &[ManifestColumn],
    ) -> Result<Claim, String> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(|e| format!("database: {e}"))?;
        let prev = self.stored_manifest(&tx)?;
        let next = advance(prev.as_ref(), project, changes, now_ms()).map_err(|e| e.to_string())?;
        let claim = self.store_manifest(&tx, &next)?;
        tx.commit().map_err(|e| format!("database: {e}"))?;
        Ok(claim)
    }

    /// After restoring a backup (SPEC §3): sign the stored list, unchanged, at its version plus
    /// `by` (1 to 1,000,000) with `skip`, store it and log a high-risk event, in one
    /// transaction. Devices that saw a later version than the backup's accept the result.
    pub fn manifest_skip(&self, project: &str, by: u64) -> Result<Claim, String> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction().map_err(|e| format!("database: {e}"))?;
        let prev = self
            .stored_manifest(&tx)?
            .ok_or("there is no manifest to skip from")?;
        if prev.project != project {
            return Err("the manifest's project never changes".into());
        }
        let next = ManifestBody {
            at: now_ms(),
            ..skip(&prev, by).map_err(|e| e.to_string())?
        };
        let claim = self.store_manifest(&tx, &next)?;
        Gate::log_in(
            &tx,
            MANIFEST_LOG,
            "manifest_skipped",
            "high",
            json!({ "project": project, "from": prev.version, "to": next.version }),
        )
        .map_err(|e| format!("database: {e}"))?;
        tx.commit().map_err(|e| format!("database: {e}"))?;
        Ok(claim)
    }

    /// The stored manifest, verified then parsed, even our own: a stored manifest that does not
    /// verify stops everything here.
    fn stored_manifest(&self, tx: &Transaction) -> Result<Option<ManifestBody>, String> {
        let Some(text) = latest(tx).map_err(|e| format!("database: {e}"))? else {
            return Ok(None);
        };
        let key = VerifyKey::from_bytes(self.sign.public()).map_err(|e| e.to_string())?;
        let body = serde_json::from_str::<Claim>(&text)
            .ok()
            .and_then(|c| c.open(KIND_MANIFEST, &key).ok())
            .ok_or("the stored manifest does not verify")?;
        Ok(Some(body))
    }

    fn store_manifest(&self, tx: &Transaction, next: &ManifestBody) -> Result<Claim, String> {
        let claim = Claim::sign(&self.sign, KIND_MANIFEST, next);
        tx.execute(
            "INSERT INTO manifest(version, claim, created) VALUES(?1, ?2, ?3)",
            params![
                next.version as i64,
                serde_json::to_string(&claim).expect("claims serialize"),
                now_ms() as i64
            ],
        )
        .map_err(|e| format!("database: {e}"))?;
        Ok(claim)
    }
}
