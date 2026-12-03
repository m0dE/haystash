//! The manifest of locked columns (`docs/db/SPEC.md` §3). The Key Gate owns and signs it; the
//! server keeps a verified copy in memory, changes it only through `advance_manifest`, and at
//! startup reconciles it with the `hs_lock_` constraints in Postgres.

use crate::catalog::{self, LockState};
use crate::error::ApiError;
use crate::AppState;
use anyhow::{anyhow, bail};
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
pub(crate) fn load(gate: &Gate, project: &str) -> anyhow::Result<Manifest> {
    let Some(claim) = gate.manifest() else {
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
        .map_err(|e| ApiError::conflict("manifest_refused", e))?;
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

/// A reconcile finding that must stop the server rather than guess.
fn mismatch(message: String) -> ApiError {
    tracing::error!("{message}");
    ApiError::new(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "manifest_mismatch",
        message,
    )
}

/// Reconcile the manifest with the `hs_lock_` constraints in Postgres (§3, §5). Run at startup,
/// and callable at any time (the admin API uses it after an interrupted lock):
///
/// - a constraint with no manifest entry is advanced into the manifest (`locking` or `locked`
///   as the constraint says, with the type recorded in its comment): a lock interrupted
///   between its two steps is completed;
/// - a `locking` entry whose constraint is now the locked check is advanced to `locked`;
/// - a `locking`/`locked` entry whose table or column no longer exists becomes `dropped` (an
///   absent column holds no data), with a warning;
/// - a column that exists but whose constraint is missing, weaker than the manifest says, or
///   not one of the two exact forms is an error naming the column (`manifest_mismatch`). A
///   locked column is never silently treated as open.
pub async fn reconcile(st: &AppState) -> Result<(), ApiError> {
    let client = crate::pg::conn(&st.pool).await?;
    let tables = catalog::tables(&**client, None).await?;
    let current = st.manifest();
    let listed = |t: &str, c: &str| {
        current.body.as_ref().and_then(|b| {
            b.columns
                .iter()
                .find(|m| m.table == t && m.column == c)
                .cloned()
        })
    };
    let change = |m: &ManifestColumn, state: &str| ManifestColumn {
        state: state.into(),
        since: 0,
        ..m.clone()
    };
    let mut changes = Vec::new();
    for t in &tables {
        for c in &t.columns {
            let Some(state) = c.constraint else { continue };
            let name = format!("{}.{}", t.name, c.name);
            if c.constraint_malformed {
                return Err(mismatch(format!(
                    "column {name} has an hs_lock_ constraint that is not one the server makes; \
                     restore it with the server's definition"
                )));
            }
            let entry = listed(&t.name, &c.name);
            match (entry.as_ref().map(|m| m.state.as_str()), state) {
                (None, _) => changes.push(ManifestColumn {
                    table: t.name.clone(),
                    column: c.name.clone(),
                    logical_type: c.constraint_type.clone().unwrap_or_else(|| "text".into()),
                    state: state.as_str().into(),
                    since: 0,
                }),
                (Some("locking"), LockState::Locked) => {
                    changes.push(change(entry.as_ref().unwrap(), "locked"))
                }
                (Some("locking"), LockState::Locking) | (Some("locked"), LockState::Locked) => {}
                (Some(m), s) => {
                    return Err(mismatch(format!(
                        "column {name} is {m} in the manifest but its hs_lock_ constraint says {}; \
                         restore the constraint the manifest describes",
                        s.as_str()
                    )))
                }
            }
        }
    }
    for m in current.body.iter().flat_map(|b| &b.columns) {
        if m.state == "dropped" {
            continue;
        }
        let column = tables
            .iter()
            .find(|t| t.name == m.table)
            .and_then(|t| t.column(&m.column));
        match column {
            None => {
                tracing::warn!(
                    "column {}.{} is {} in the manifest but no longer exists; marking it dropped",
                    m.table,
                    m.column,
                    m.state
                );
                changes.push(change(m, "dropped"));
            }
            Some(c) if c.constraint.is_none() => {
                return Err(mismatch(format!(
                    "column {}.{} is {} in the manifest but has no hs_lock_{} constraint in \
                     Postgres; the server will not treat a locked column as open. Restore the \
                     constraint (or the column from a backup)",
                    m.table, m.column, m.state, m.column
                )))
            }
            Some(_) => {}
        }
    }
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
