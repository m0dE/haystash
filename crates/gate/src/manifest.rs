//! The manifest store (`docs/db/SPEC.md` §3, §7.6). The gate is the only thing that signs a
//! manifest, and it only ever signs the result of `core::locked::advance` applied to the
//! manifest it stored last, so no version is reused and no column is ever lost (L9).

use crate::Gate;
use haystash_core::claim::Claim;
use haystash_core::crypto::VerifyKey;
use haystash_core::hlc::now_ms;
use haystash_core::locked::{advance, ManifestBody, ManifestColumn, KIND_MANIFEST};
use rusqlite::{params, Connection, OptionalExtension};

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
        let prev: Option<ManifestBody> = match latest(&tx).map_err(|e| format!("database: {e}"))? {
            // Verify, then parse, even our own: a stored manifest that doesn't verify stops here.
            Some(text) => {
                let key = VerifyKey::from_bytes(self.sign.public()).map_err(|e| e.to_string())?;
                let body = serde_json::from_str::<Claim>(&text)
                    .ok()
                    .and_then(|c| c.open(KIND_MANIFEST, &key).ok())
                    .ok_or("the stored manifest does not verify")?;
                Some(body)
            }
            None => None,
        };
        let next = advance(prev.as_ref(), project, changes, now_ms()).map_err(|e| e.to_string())?;
        let claim = Claim::sign(&self.sign, KIND_MANIFEST, &next);
        tx.execute(
            "INSERT INTO manifest(version, claim, created) VALUES(?1, ?2, ?3)",
            params![
                next.version as i64,
                serde_json::to_string(&claim).expect("claims serialize"),
                now_ms() as i64
            ],
        )
        .map_err(|e| format!("database: {e}"))?;
        tx.commit().map_err(|e| format!("database: {e}"))?;
        Ok(claim)
    }
}
