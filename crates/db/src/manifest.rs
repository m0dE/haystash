//! The manifest of locked columns (`docs/db/SPEC.md` §3). The Key Gate owns and signs it; the
//! server keeps a verified copy in memory, changes it only through `advance_manifest`, and at
//! startup reconciles it with the `hs_lock_` constraints in Postgres.
//!
//! **The schema-change lock.** Every change to the schema or the manifest (create a table,
//! change its access, each lock step, reconciliation) runs while holding a [`SchemaGuard`] from
//! [`schema_guard`], so a reconciliation never sees a schema change half done. Admin handlers
//! take it once at the top, keep it until they have answered, and call only the `_locked`
//! functions (`reconcile_locked`, `create_table_locked`, `set_access_locked`) meanwhile.

use crate::catalog::{self, LockState, Table};
use crate::error::ApiError;
use crate::AppState;
use anyhow::{anyhow, bail, Context};
use haystash_core::claim::Claim;
use haystash_core::crypto::VerifyKey;
use haystash_core::encoding::unb64;
use haystash_core::locked::{ManifestBody, ManifestColumn, KIND_MANIFEST};
use haystash_gate::Gate;

/// The current signed manifest and its verified body; both `None` before the first lock.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub claim: Option<Claim>,
    pub body: Option<ManifestBody>,
}

impl Manifest {
    /// 0 before the first lock.
    pub fn version(&self) -> u64 {
        self.body.as_ref().map_or(0, |b| b.version)
    }
}

fn open(gate: &Gate, claim: &Claim) -> Result<ManifestBody, String> {
    let key = unb64(&gate.public_key())
        .and_then(|k| VerifyKey::from_bytes(&k))
        .map_err(|e| format!("gate key: {e}"))?;
    claim
        .open(KIND_MANIFEST, &key)
        .map_err(|e| format!("the gate's manifest does not verify: {e}"))
}

/// The gate's current manifest, verified. Fails if it belongs to another project.
pub(crate) async fn load(gate: &Gate, project: &str) -> anyhow::Result<Manifest> {
    // "None" only when the gate is sure there is none: an error (unreadable, or rolled back
    // behind the manifest anchor) stops the start rather than treating locked columns as open.
    let Some(claim) = gate
        .latest_manifest()
        .await
        .context("cannot read the Key Gate's manifest")?
    else {
        return Ok(Manifest::default());
    };
    let body = open(gate, &claim).map_err(|e| anyhow!(e))?;
    if body.project != project {
        bail!(
            "the Key Gate's manifest is for project {} but this database is project {project}; \
             HAYSTASH_DATA_DIR and DATABASE_URL belong to different installations",
            body.project
        );
    }
    Ok(Manifest {
        claim: Some(claim),
        body: Some(body),
    })
}

/// The entry manifest `m` has for `table.column`, if any.
pub(crate) fn listed<'m>(
    m: Option<&'m ManifestBody>,
    table: &str,
    column: &str,
) -> Option<&'m ManifestColumn> {
    m?.columns
        .iter()
        .find(|e| e.table == table && e.column == column)
}

impl AppState {
    /// A copy of the current manifest.
    pub fn manifest(&self) -> Manifest {
        self.manifest.read().unwrap().clone()
    }

    pub fn manifest_body(&self) -> Option<ManifestBody> {
        self.manifest.read().unwrap().body.clone()
    }

    pub fn manifest_version(&self) -> u64 {
        self.manifest.read().unwrap().version()
    }
}

/// Ask the Key Gate to advance the manifest with `changes` and refresh the in-memory copy.
/// Changes that leave a listed column in the state it already has are skipped, and with nothing
/// left nothing is sent. Returns the manifest version now current.
pub async fn advance_manifest(st: &AppState, changes: &[ManifestColumn]) -> Result<u64, ApiError> {
    let current = st.manifest();
    let real: Vec<ManifestColumn> = changes
        .iter()
        .filter(|ch| {
            !current.body.as_ref().is_some_and(|b| {
                b.columns
                    .iter()
                    .any(|c| c.table == ch.table && c.column == ch.column && c.state == ch.state)
            })
        })
        .cloned()
        .collect();
    if real.is_empty() {
        return Ok(current.version());
    }
    let claim = st
        .gate
        .manifest_advance(&st.project, &real)
        .await
        .map_err(|e| ApiError::conflict("manifest_refused", e))?;
    adopt(st, claim)
}

/// Verify a claim the Key Gate just signed and make it the in-memory copy, unless a newer one
/// is there already. Returns the claim's version.
fn adopt(st: &AppState, claim: Claim) -> Result<u64, ApiError> {
    let body = open(&st.gate, &claim).map_err(ApiError::internal)?;
    let version = body.version;
    let mut cached = st.manifest.write().unwrap();
    if version > cached.version() {
        *cached = Manifest {
            claim: Some(claim),
            body: Some(body),
        };
    }
    Ok(version)
}

/// The steps `skip` accepts (§3, `core::locked::skip`).
pub const SKIP_RANGE: std::ops::RangeInclusive<u64> = 1..=1_000_000;

/// `400 invalid_skip`: a step outside [`SKIP_RANGE`], or none.
pub(crate) fn invalid_skip() -> ApiError {
    ApiError::bad(
        "invalid_skip",
        "by must be a whole number from 1 to 1000000",
    )
}

/// After restoring a backup (§3): ask the Key Gate to sign the same list, unchanged, at the
/// current version plus `by`, and refresh the in-memory copy, for a caller holding the
/// schema-change lock. Returns the new version. `400 invalid_skip` outside 1 to 1,000,000,
/// `409 no_manifest` before the first lock.
pub async fn skip_manifest(
    st: &AppState,
    _held: &SchemaGuard<'_>,
    by: u64,
) -> Result<u64, ApiError> {
    if !SKIP_RANGE.contains(&by) {
        return Err(invalid_skip());
    }
    let from = st.manifest_version();
    if from == 0 {
        return Err(ApiError::conflict(
            "no_manifest",
            "nothing has been locked yet, so there is no manifest to skip",
        ));
    }
    let claim = st
        .gate
        .manifest_skip(&st.project, by)
        .await
        .map_err(|e| ApiError::conflict("manifest_refused", e))?;
    let version = adopt(st, claim)?;
    tracing::warn!(
        "the manifest was skipped from version {from} to {version} (after restoring a backup); \
         the list of locked columns is unchanged"
    );
    Ok(version)
}

/// Proof that the schema-change lock is held; only [`schema_guard`] makes one. Drop it to
/// release the lock.
pub struct SchemaGuard<'a>(#[allow(dead_code)] tokio::sync::MutexGuard<'a, ()>);

/// How long [`schema_guard`] waits for a schema change in progress.
pub const SCHEMA_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Take the schema-change lock, waiting at most `SCHEMA_WAIT` for a schema change in progress
/// (`409 busy` after that).
///
/// The lock lives in this process only. Two servers must never run against one database: the
/// lock would not keep their schema changes and reconciliations apart.
pub async fn schema_guard(st: &AppState) -> Result<SchemaGuard<'_>, ApiError> {
    match tokio::time::timeout(SCHEMA_WAIT, st.schema_lock.lock()).await {
        Ok(guard) => Ok(SchemaGuard(guard)),
        Err(_) => Err(ApiError::conflict(
            "busy",
            "another schema change is in progress; try again shortly",
        )),
    }
}

/// A reconcile finding that must stop the server rather than guess.
fn mismatch(message: String) -> ApiError {
    tracing::error!("{message}");
    ApiError::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "manifest_mismatch",
        message,
    )
}

/// Reconcile the manifest with the `hs_lock_` constraints in Postgres (§3, §5), taking the
/// schema-change lock. Run at startup and before every schema change; see [`reconcile_locked`].
pub async fn reconcile(st: &AppState) -> Result<(), ApiError> {
    let guard = schema_guard(st).await?;
    reconcile_locked(st, &guard).await
}

/// Reconcile while the caller holds the schema-change lock:
///
/// - tables the server does not manage, and whose columns the manifest does not list, are left
///   alone (a warning for each `hs_lock_` constraint on them);
/// - a constraint with no manifest entry is advanced into the manifest (`locking` or `locked`
///   as the constraint says, with the type recorded in its comment): a lock interrupted
///   between its two steps is completed;
/// - a `locking` entry whose constraint is now the locked check is advanced to `locked`;
/// - a `locking`/`locked` entry whose table or column no longer exists becomes `dropped` (an
///   absent column holds no data), with a warning;
/// - a column that exists but whose constraint is missing, weaker than the manifest says, or
///   not one of the two exact forms is an error naming the column (`manifest_mismatch`). A
///   locked column is never silently treated as open;
/// - a column `dropped` in the manifest that still carries an `hs_lock_` constraint is an error:
///   a dropped name is retired for good, so the column has to be dropped.
///
/// The manifest is read before the catalog: anything the manifest lists was created before it,
/// so a column missing from the later catalog read really is gone.
pub async fn reconcile_locked(st: &AppState, _held: &SchemaGuard<'_>) -> Result<(), ApiError> {
    let current = st.manifest();
    let tables = catalog::tables_bounded(&st.admin_pool).await?;
    let m = current.body.as_ref();
    let mut changes = constraint_changes(m, &tables)?;
    changes.extend(vanished_columns(m, &tables)?);
    if !changes.is_empty() {
        for ch in &changes {
            tracing::warn!(
                "reconciling the manifest: {}.{} is now {}",
                ch.table,
                ch.column,
                ch.state
            );
        }
        advance_manifest(st, &changes).await?;
    }
    Ok(())
}

/// `m`'s entry in state `state`, from the start (`since: 0`).
fn moved_to(m: &ManifestColumn, state: &str) -> ManifestColumn {
    ManifestColumn {
        state: state.into(),
        since: 0,
        ..m.clone()
    }
}

/// [`reconcile_locked`], from the constraints' side: the changes the `hs_lock_` constraints of
/// the managed tables call for, or the mismatch that stops the server.
fn constraint_changes(
    m: Option<&ManifestBody>,
    tables: &[Table],
) -> Result<Vec<ManifestColumn>, ApiError> {
    let mut changes = Vec::new();
    for t in tables {
        // L4: only tables the server manages (a row in `haystash.tables`), or holding a column
        // the manifest already lists. A constraint made by hand on any other table is logged
        // and left alone: Postgres cannot add entries to the signed manifest.
        let listed_here = m.is_some_and(|b| b.columns.iter().any(|e| e.table == t.name));
        if !t.registered && !listed_here {
            for c in t.columns.iter().filter(|c| c.constraint.is_some()) {
                tracing::warn!(
                    "column {}.{} has an hs_lock_ constraint, but the server does not manage table \
                     {:?}: it is not added to the manifest. Lock columns through the admin API",
                    t.name,
                    c.name,
                    t.name
                );
            }
            continue;
        }
        for c in &t.columns {
            let Some(state) = c.constraint else { continue };
            let name = format!("{}.{}", t.name, c.name);
            if c.constraint_malformed {
                return Err(mismatch(format!(
                    "column {name} has an hs_lock_ constraint that is not one the server makes; \
                     restore it with the server's definition"
                )));
            }
            match listed(m, &t.name, &c.name) {
                None => changes.push(ManifestColumn {
                    table: t.name.clone(),
                    column: c.name.clone(),
                    logical_type: c.constraint_type.clone().unwrap_or_else(|| "text".into()),
                    state: state.as_str().into(),
                    since: 0,
                }),
                Some(e) if e.state == "locking" && state == LockState::Locked => {
                    changes.push(moved_to(e, "locked"))
                }
                Some(e) if e.state == state.as_str() => {}
                Some(e) if e.state == "dropped" => {
                    return Err(mismatch(format!(
                        "column {name} is dropped in the manifest but still has its hs_lock_ \
                         constraint; a dropped column name is retired and cannot be locked \
                         again. Drop the column (ALTER TABLE public.{} DROP COLUMN {}), first copying \
                         its values into a new locked column if they are still needed",
                        catalog::quote_ident(&t.name),
                        catalog::quote_ident(&c.name)
                    )))
                }
                Some(e) => {
                    return Err(mismatch(format!(
                        "column {name} is {} in the manifest but its hs_lock_ constraint says {}; \
                         restore the constraint the manifest describes",
                        e.state,
                        state.as_str()
                    )))
                }
            }
        }
    }
    Ok(changes)
}

/// [`reconcile_locked`], from the manifest's side: `locking`/`locked` entries whose column is
/// gone become `dropped`; one whose column has no constraint is a mismatch.
fn vanished_columns(
    m: Option<&ManifestBody>,
    tables: &[Table],
) -> Result<Vec<ManifestColumn>, ApiError> {
    let mut changes = Vec::new();
    for e in m.iter().flat_map(|b| &b.columns) {
        if e.state == "dropped" {
            continue;
        }
        let column = tables
            .iter()
            .find(|t| t.name == e.table)
            .and_then(|t| t.column(&e.column));
        match column {
            None => {
                tracing::warn!(
                    "column {}.{} is {} in the manifest but no longer exists; marking it dropped",
                    e.table,
                    e.column,
                    e.state
                );
                changes.push(moved_to(e, "dropped"));
            }
            Some(c) if c.constraint.is_none() => {
                return Err(mismatch(format!(
                    "column {}.{} is {} in the manifest but has no hs_lock_{} constraint in \
                     Postgres; the server will not treat a locked column as open. Restore the \
                     constraint (or the column from a backup)",
                    e.table, e.column, e.state, e.column
                )))
            }
            Some(_) => {}
        }
    }
    Ok(changes)
}
