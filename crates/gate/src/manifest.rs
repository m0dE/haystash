//! The manifest store (`docs/db/SPEC.md` §3, §7.6). The gate is the only thing that signs a
//! manifest, and it only ever signs the result of `core::locked::advance` or
//! `core::locked::skip` applied to the manifest it stored last, so no version is reused and no
//! column is ever lost (L9).

use crate::store::{DbError, GenericClient};
use crate::Gate;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, VerifyKey};
use haystash_core::encoding::b64;
use haystash_core::hlc::now_ms;
use haystash_core::locked::{advance, skip, ManifestBody, ManifestColumn, KIND_MANIFEST};
use serde_json::json;

/// The access-log stream for manifest events. Not a valid user or import id.
const MANIFEST_LOG: &str = "gate:manifest";

fn db_err(e: impl Into<DbError>) -> String {
    format!("database: {}", e.into())
}

/// The latest stored version and claim, as stored.
async fn latest(db: &impl GenericClient) -> Result<Option<(u64, String)>, DbError> {
    Ok(db
        .query_opt(
            "SELECT version, claim FROM manifest ORDER BY version DESC LIMIT 1",
            &[],
        )
        .await?
        .map(|r| (r.get::<_, i64>(0) as u64, r.get(1))))
}

/// What the anchor keeps of a stored claim: the SHA-256 of its text, base64url.
fn claim_hash(text: &str) -> String {
    b64(&crypto::sha256(text.as_bytes()))
}

impl Gate {
    /// Refuse a stored manifest that is behind the anchor (`anchor`): an older version than the
    /// newest the gate signed, none at all after one was signed, or another claim at the same
    /// version. A stored manifest ahead of the anchor (the anchor was not written after the last
    /// version, a crash in between) is fine; `catch_up` then moves the anchor on.
    async fn behind_anchor(
        &self,
        stored: Option<&(u64, String)>,
        catch_up: bool,
    ) -> Result<(), String> {
        let anchor = self
            .anchor
            .load()
            .await
            .map_err(|e| format!("the manifest anchor cannot be read: {e:#}"))?;
        let refused = |msg: String| {
            tracing::error!("Key Gate integrity: {msg}");
            Err(msg)
        };
        match (anchor, stored) {
            (None, None) => Ok(()),
            (Some((v, _)), None) => refused(format!(
                "the manifest anchor holds version {v} but the Key Gate's database holds no manifest: its rows were deleted or restored from an older backup without the anchor"
            )),
            (Some((v, h)), Some((sv, text))) if *sv < v || (*sv == v && claim_hash(text) != h) => refused(format!(
                "the Key Gate's database holds manifest version {sv}, behind the version {v} the manifest anchor holds: its rows were rolled back outside the gate (or the database was restored without the anchor that belongs to it)"
            )),
            (Some((v, _)), Some((sv, _))) if *sv == v => Ok(()),
            (_, Some((sv, text))) => {
                if catch_up {
                    self.anchor
                        .store(*sv, &claim_hash(text))
                        .await
                        .map_err(|e| format!("the manifest anchor cannot be written: {e:#}"))?;
                }
                Ok(())
            }
        }
    }

    /// The body of `text` if it is a manifest claim this gate signed, with the claim.
    fn open_manifest(&self, text: &str) -> Result<(Claim, ManifestBody), String> {
        let key = VerifyKey::from_bytes(self.sign.public()).map_err(|e| e.to_string())?;
        let claim: Claim =
            serde_json::from_str(text).map_err(|_| "the stored manifest is not a claim")?;
        let body = claim
            .open(KIND_MANIFEST, &key)
            .map_err(|_| "the stored manifest does not verify")?;
        Ok((claim, body))
    }

    /// Whether `text` is a manifest claim this gate signed (the migration's master-key check).
    pub(crate) fn signed_manifest(&self, text: &str) -> bool {
        self.open_manifest(text).is_ok()
    }

    /// At start: the stored manifest is not behind the anchor (moving the anchor up to it when
    /// the anchor lags).
    pub(crate) async fn check_manifest_anchor(&self) -> anyhow::Result<()> {
        let db = self.db().await?;
        let stored = latest(&*db).await?;
        self.behind_anchor(stored.as_ref(), true)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))
    }

    /// The current signed manifest, if a column was ever locked; an error when it cannot be
    /// read, does not verify, or is behind the manifest anchor (rolled back outside the gate).
    pub async fn latest_manifest(&self) -> anyhow::Result<Option<Claim>> {
        let db = self.db().await?;
        let stored = latest(&*db).await?;
        self.behind_anchor(stored.as_ref(), false)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let Some((_, text)) = stored else {
            return Ok(None);
        };
        let (claim, _) = self
            .open_manifest(&text)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(Some(claim))
    }

    /// [`Gate::latest_manifest`], with every failure logged and answered `None`. A server
    /// deciding which columns are locked must use `latest_manifest`, which tells "none" from
    /// "cannot tell".
    pub async fn manifest(&self) -> Option<Claim> {
        match self.latest_manifest().await {
            Ok(m) => m,
            Err(e) => {
                tracing::error!("the Key Gate's manifest cannot be served: {e:#}");
                None
            }
        }
    }

    /// Apply `changes` to the stored manifest with `advance`, sign the result and store it. The
    /// database is held throughout, so two calls can never both build on the same version.
    pub async fn manifest_advance(
        &self,
        project: &str,
        changes: &[ManifestColumn],
    ) -> Result<Claim, String> {
        let mut db = self.db().await.map_err(db_err)?;
        let tx = db.transaction().await.map_err(db_err)?;
        let prev = self.stored_manifest(&tx).await?;
        let next = advance(prev.as_ref(), project, changes, now_ms()).map_err(|e| e.to_string())?;
        let claim = self.store_manifest(&tx, &next).await?;
        tx.commit().await.map_err(db_err)?;
        self.anchor_to(&claim, next.version).await?;
        drop(db);
        Ok(claim)
    }

    /// After restoring a backup (SPEC §3): sign the stored list, unchanged, at its version plus
    /// `by` (1 to 1,000,000) with `skip`, store it and log a high-risk event, in one
    /// transaction. Devices that saw a later version than the backup's accept the result.
    pub async fn manifest_skip(&self, project: &str, by: u64) -> Result<Claim, String> {
        let mut db = self.db().await.map_err(db_err)?;
        let tx = db.transaction().await.map_err(db_err)?;
        let prev = self
            .stored_manifest(&tx)
            .await?
            .ok_or("there is no manifest to skip from")?;
        if prev.project != project {
            return Err("the manifest's project never changes".into());
        }
        let next = ManifestBody {
            at: now_ms(),
            ..skip(&prev, by).map_err(|e| e.to_string())?
        };
        let claim = self.store_manifest(&tx, &next).await?;
        self.log_in(
            &tx,
            MANIFEST_LOG,
            "manifest_skipped",
            "high",
            json!({ "project": project, "from": prev.version, "to": next.version }),
        )
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        self.anchor_to(&claim, next.version).await?;
        drop(db);
        Ok(claim)
    }

    /// The stored manifest, verified then parsed, even our own: a stored manifest that does not
    /// verify stops everything here.
    async fn stored_manifest(
        &self,
        tx: &impl GenericClient,
    ) -> Result<Option<ManifestBody>, String> {
        let stored = latest(tx).await.map_err(db_err)?;
        self.behind_anchor(stored.as_ref(), false).await?;
        let Some((_, text)) = stored else {
            return Ok(None);
        };
        // Even a stored text that is not a claim answers as one that does not verify.
        let (_, body) = self
            .open_manifest(&text)
            .map_err(|_| "the stored manifest does not verify")?;
        Ok(Some(body))
    }

    /// Move the anchor to `claim` (as stored), under the caller's hold of the database, before
    /// the caller is answered. If this fails the version is stored but not anchored; the next
    /// start anchors it.
    async fn anchor_to(&self, claim: &Claim, version: u64) -> Result<(), String> {
        let text = serde_json::to_string(claim).expect("claims serialize");
        self.anchor
            .store(version, &claim_hash(&text))
            .await
            .map_err(|e| format!("the manifest anchor cannot be written: {e:#}"))
    }

    /// Sign `next` and store it as the newest version, in the caller's transaction.
    async fn store_manifest(
        &self,
        tx: &impl GenericClient,
        next: &ManifestBody,
    ) -> Result<Claim, String> {
        let claim = Claim::sign(&self.sign, KIND_MANIFEST, next);
        tx.execute(
            "INSERT INTO manifest(version, claim, created) VALUES($1, $2, $3)",
            &[
                &(next.version as i64),
                &serde_json::to_string(&claim).expect("claims serialize"),
                &(now_ms() as i64),
            ],
        )
        .await
        .map_err(db_err)?;
        Ok(claim)
    }
}
