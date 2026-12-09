//! Tables and access modes (`docs/db/SPEC.md` §4.3, §6.3): creating tables, setting their access
//! mode and repairing their lock constraints, for the admin API and the tests. Their policies
//! and lock constraints are in [`policies`], the index on `owner` in [`owner_index`].

mod owner_index;
mod policies;

pub use owner_index::owner_index_name;
pub(crate) use owner_index::{owner_indexes, OwnerIndex};
pub use policies::{put_lock_constraint, rebuild_policies, widen_lock_constraint};
pub(crate) use policies::{rebuild_all, rebuild_policies_without};

use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table, LOGICAL_TYPES};
use crate::error::ApiError;
use crate::manifest::{advance_manifest, reconcile_locked, schema_guard, SchemaGuard};
use crate::pg;
use crate::AppState;
use axum::http::StatusCode;
use haystash_core::locked::ManifestColumn;
use tokio_postgres::Transaction;

/// One column of a new table (`POST /admin/tables`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnSpec {
    pub name: String,
    /// One of the ten logical types (§6.3).
    pub ty: String,
    pub nullable: bool,
    /// Created locked: SQL type `text`, always nullable, with its `hs_lock_` constraint (§5).
    pub locked: bool,
    /// Only for `bare` tables.
    pub primary_key: bool,
}

/// The `hs.uid` of the request, or `NULL` when it is unset or empty, so that an unset uid
/// matches no row.
const UID: &str = "nullif(current_setting('hs.uid', true), '')";

/// The columns `create_table` adds unless `bare` (§6.3).
const STANDARD_COLUMNS: [&str; 3] = ["id", "owner", "created_at"];

/// Longest name of a new table or column: `hs_lock_<column>` must fit Postgres's 63 bytes.
const MAX_NAME: usize = 55;

/// A name the server will give a new table or column: a letter or `_`, then letters, digits
/// or `_`, at most 55 bytes. Existing tables may have any name; they are always quoted.
pub fn check_new_name(name: &str) -> Result<(), ApiError> {
    if catalog::reserved(name) {
        return Err(ApiError::bad(
            "invalid_name",
            format!("{name:?} is reserved: names starting with _hs_ belong to the server"),
        ));
    }
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ApiError::bad(
            "invalid_name",
            format!("{name:?} is not a valid name: use letters, digits and _, starting with a letter or _, at most {MAX_NAME} characters"),
        ))
    }
}

/// `400 invalid_type` unless `ty` is one of the ten logical types (§6.3).
pub(crate) fn check_logical_type(ty: &str) -> Result<(), ApiError> {
    if LOGICAL_TYPES.contains(&ty) {
        Ok(())
    } else {
        Err(ApiError::bad(
            "invalid_type",
            format!("type {ty:?} is not one of: {}", LOGICAL_TYPES.join(", ")),
        ))
    }
}

/// `400 access_public_read`: a table with a locked column cannot be `public_read` (§4.3).
pub(crate) fn public_read_locked() -> ApiError {
    ApiError::bad(
        "access_public_read",
        "a table with a locked column must be private or owner",
    )
}

fn owner_required() -> ApiError {
    ApiError::bad(
        "owner_column_required",
        "owner and public_read tables need a column \"owner\" of type text, not null",
    )
}

/// Record `table`'s access mode in `haystash.tables`, registering it if it is not yet: the
/// server manages its policies from now on.
async fn register(tx: &Transaction<'_>, table: &str, access: Access) -> Result<(), ApiError> {
    tx.execute(
        "INSERT INTO haystash.tables(name, access) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET access = excluded.access",
        &[&table, &access.as_str()],
    )
    .await?;
    Ok(())
}

/// Create a table in `public` (§6.3 `POST /admin/tables`). Unless `bare`, adds
/// `id uuid primary key default gen_random_uuid()`, `owner text not null` and
/// `created_at timestamptz not null default now()`. Columns created `locked` go straight to
/// `locked` in the manifest (§5). Takes the schema-change lock; see [`create_table_locked`].
pub async fn create_table(
    st: &AppState,
    name: &str,
    access: Access,
    columns: &[ColumnSpec],
    bare: bool,
) -> Result<(), ApiError> {
    check_new_name(name)?;
    validate_columns(access, columns, bare)?;
    let guard = schema_guard(st).await?;
    create_table_locked(st, &guard, name, access, columns, bare).await
}

/// [`create_table`] for a caller that already holds the schema-change lock.
pub async fn create_table_locked(
    st: &AppState,
    guard: &SchemaGuard<'_>,
    name: &str,
    access: Access,
    columns: &[ColumnSpec],
    bare: bool,
) -> Result<(), ApiError> {
    check_new_name(name)?;
    validate_columns(access, columns, bare)?;
    complete_pending(st, guard).await;
    if st
        .manifest_body()
        .is_some_and(|m| m.columns.iter().any(|c| c.table == name))
    {
        return Err(ApiError::conflict(
            "name_retired",
            format!("the table name {name:?} held locked columns and cannot be used again"),
        ));
    }
    let defs = column_defs(access, columns, bare);

    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if catalog::table(&*tx, name, None).await?.is_some() {
        return Err(ApiError::conflict(
            "table_exists",
            format!("a table named {name:?} already exists"),
        ));
    }
    tx.batch_execute(&format!(
        "CREATE TABLE public.{} ({})",
        quote_ident(name),
        defs.join(", ")
    ))
    .await?;
    if access != Access::Private {
        owner_index::create_with_table(&tx, name).await?;
    }
    for c in columns.iter().filter(|c| c.locked) {
        put_lock_constraint(&tx, name, &c.name, &c.ty, LockState::Locked).await?;
    }
    register(&tx, name, access).await?;
    rebuild_policies(&tx, &st.roles, st.manifest_body().as_ref(), name).await?;
    tx.commit().await?;
    drop(conn);

    let locked: Vec<ManifestColumn> = columns
        .iter()
        .filter(|c| c.locked)
        .map(|c| ManifestColumn {
            table: name.into(),
            column: c.name.clone(),
            logical_type: c.ty.clone(),
            state: LockState::Locked.as_str().into(),
            since: 0,
        })
        .collect();
    // The table is committed; if the gate cannot advance now, the constraint keeps the column
    // locked meanwhile, and the next admin change or restart reconciles it into the manifest (§5).
    advance_manifest(st, &locked).await.map_err(|e| {
        tracing::warn!(
            "table {name:?} created, manifest not yet advanced: {}",
            e.message
        );
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "manifest_pending",
            "the table was created and its locked columns are enforced, but the manifest could \
             not be updated yet; the server adds them to the manifest automatically at the next \
             admin change or restart",
        )
    })?;
    Ok(())
}

/// The column and key definitions of a new table: the standard columns unless `bare`, then
/// `columns` (a locked one as nullable `text`), then a primary key over the `primary_key` ones.
fn column_defs(access: Access, columns: &[ColumnSpec], bare: bool) -> Vec<String> {
    let mut defs = Vec::new();
    if !bare {
        defs.push("\"id\" uuid PRIMARY KEY DEFAULT gen_random_uuid()".to_string());
        defs.push(format!("\"owner\" text NOT NULL DEFAULT {UID}"));
        defs.push("\"created_at\" timestamptz NOT NULL DEFAULT now()".to_string());
    }
    for c in columns {
        let ty = if c.locked { "text" } else { c.ty.as_str() };
        let mut def = format!("{} {ty}", quote_ident(&c.name));
        if c.name == "owner" && bare && access != Access::Private {
            def.push_str(&format!(" NOT NULL DEFAULT {UID}"));
        } else if !c.nullable && !c.locked {
            def.push_str(" NOT NULL");
        }
        defs.push(def);
    }
    let pk: Vec<String> = columns
        .iter()
        .filter(|c| c.primary_key)
        .map(|c| quote_ident(&c.name))
        .collect();
    if !pk.is_empty() {
        defs.push(format!("PRIMARY KEY ({})", pk.join(", ")));
    }
    defs
}

/// The checks on a `create_table` request that need neither Postgres nor the manifest.
fn validate_columns(access: Access, columns: &[ColumnSpec], bare: bool) -> Result<(), ApiError> {
    let mut seen = std::collections::BTreeSet::new();
    for c in columns {
        check_new_name(&c.name)?;
        check_logical_type(&c.ty)?;
        if !seen.insert(c.name.as_str()) {
            return Err(ApiError::bad(
                "duplicate_column",
                format!("column {:?} is listed twice", c.name),
            ));
        }
        if !bare && STANDARD_COLUMNS.contains(&c.name.as_str()) {
            return Err(ApiError::bad(
                "duplicate_column",
                format!(
                    "column {:?} is added by the server; use bare to define it yourself",
                    c.name
                ),
            ));
        }
        if c.primary_key && !bare {
            return Err(ApiError::bad(
                "invalid_primary_key",
                "only a bare table takes primary_key columns",
            ));
        }
        if c.locked {
            if c.primary_key || c.name == "owner" {
                return Err(ApiError::bad(
                    "invalid_lock",
                    format!(
                        "column {:?} cannot be locked: it is the primary key or the owner column",
                        c.name
                    ),
                ));
            }
            if access == Access::PublicRead {
                return Err(public_read_locked());
            }
        }
    }
    let owner_spec = columns.iter().find(|c| c.name == "owner");
    if bare && access != Access::Private && !owner_spec.is_some_and(|c| c.ty == "text") {
        return Err(owner_required());
    }
    Ok(())
}

/// Before a schema change: complete anything an earlier change left pending (a lock constraint
/// the manifest does not list yet). A failure is logged and does not stop the change.
pub(crate) async fn complete_pending(st: &AppState, guard: &SchemaGuard<'_>) {
    if let Err(e) = reconcile_locked(st, guard).await {
        tracing::warn!(
            "reconciling the manifest before a schema change: {}",
            e.message
        );
    }
}

/// §4.4: a schema change on a table whose lock constraint is missing or altered is refused with
/// `409 manifest_mismatch` until the constraint is back (`POST …/policies/repair`). `t` is read
/// with the manifest applied.
pub(crate) fn require_lock_constraints(t: &Table) -> Result<(), ApiError> {
    let broken: Vec<&str> = t.broken_constraints().map(|c| c.name.as_str()).collect();
    if broken.is_empty() {
        return Ok(());
    }
    Err(ApiError::conflict(
        "manifest_mismatch",
        format!(
            "the lock constraint of {} in table {:?} is missing or not the server's; schema \
             changes on this table are refused until it is back. POST /admin/tables/{}/policies/repair \
             puts it back once every value in the column is a cell or null",
            broken
                .iter()
                .map(|c| format!("column {c:?}"))
                .collect::<Vec<_>>()
                .join(", "),
            t.name,
            t.name
        ),
    ))
}

/// What [`repair_locked`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Repair {
    /// The lock constraints and the access rules are the server's again.
    Done,
    /// Nothing was changed: these locked columns hold values that are neither a cell nor null,
    /// `(column, how many)`.
    NotCells(Vec<(String, u64)>),
}

/// `POST /admin/tables/{t}/policies/repair` (§4.4, §6.3), for a caller holding the
/// schema-change lock: put back each missing or altered lock constraint (every `hs_lock_`
/// constraint on the column is replaced by the server's, for the state the manifest says), but
/// only when every value in the column is a cell or null; then install the table's access rules
/// again for its recorded mode, as setting the mode again does. A table the server does not
/// manage and that has no locked column is left as it is.
pub async fn repair_locked(
    st: &AppState,
    guard: &SchemaGuard<'_>,
    table: &str,
) -> Result<Repair, ApiError> {
    complete_pending(st, guard).await;
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, _) = catalog::locked_table(st, &tx, table, "ACCESS EXCLUSIVE").await?;
    let not_cells = values_not_cells(&tx, &t).await?;
    if !not_cells.is_empty() {
        return Ok(Repair::NotCells(not_cells));
    }
    for c in t.broken_constraints() {
        put_back_lock_constraint(&tx, &t, c).await?;
    }
    tx.commit().await?;
    drop(conn);
    if t.managed() || t.locked_columns().next().is_some() {
        set_access_locked(st, guard, table, t.access).await?;
    }
    Ok(Repair::Done)
}

/// For each locked column of `t` whose constraint is broken: how many of its values are neither
/// a cell nor null, when there are any.
async fn values_not_cells(tx: &Transaction<'_>, t: &Table) -> Result<Vec<(String, u64)>, ApiError> {
    let mut not_cells = Vec::new();
    for c in t.broken_constraints() {
        let regex = catalog::check_regex(c.lock.unwrap_or(LockState::Locked), t.offline);
        let q = quote_ident(&c.name);
        let n: i64 = tx
            .query_one(
                &format!(
                    "SELECT count(*)::int8 FROM {} WHERE {q} IS NOT NULL AND NOT ({q} ~ $1)",
                    t.sql_name()
                ),
                &[&regex],
            )
            .await?
            .get(0);
        if n > 0 {
            not_cells.push((c.name.clone(), n as u64));
        }
    }
    Ok(not_cells)
}

/// Replace every `hs_lock_` constraint on column `c` of `t` by the server's, for the state the
/// manifest gives it.
async fn put_back_lock_constraint(
    tx: &Transaction<'_>,
    t: &Table,
    c: &catalog::Column,
) -> Result<(), ApiError> {
    let names = tx
        .query(
            "SELECT k.conname::text FROM pg_constraint k
             JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1]
             WHERE k.conrelid = to_regclass($1) AND k.contype = 'c'
               AND starts_with(k.conname::text, 'hs_lock_') AND a.attname = $2",
            &[&t.sql_name(), &c.name],
        )
        .await?;
    for k in names {
        let k: String = k.get(0);
        tx.batch_execute(&format!(
            "ALTER TABLE {} DROP CONSTRAINT {}",
            t.sql_name(),
            quote_ident(&k)
        ))
        .await?;
    }
    let state = c.lock.unwrap_or(LockState::Locked);
    let logical = c.logical_type.as_deref().unwrap_or("text");
    put_lock_constraint(tx, &t.name, &c.name, logical, state).await?;
    tracing::warn!(
        "{}.{}: lock constraint put back ({})",
        t.name,
        c.name,
        state.as_str()
    );
    Ok(())
}

/// Set a table's access mode (§4.3): its policies and grants are dropped and recreated in one
/// transaction holding `ACCESS EXCLUSIVE` on the table, so it cannot interleave with a lock.
/// Waits at most 5 s for the table (`409 busy`). Takes the schema-change lock; see
/// [`set_access_locked`].
pub async fn set_access(st: &AppState, table: &str, access: Access) -> Result<(), ApiError> {
    let guard = schema_guard(st).await?;
    set_access_locked(st, &guard, table, access).await
}

/// [`set_access`] for a caller that already holds the schema-change lock.
pub async fn set_access_locked(
    st: &AppState,
    guard: &SchemaGuard<'_>,
    table: &str,
    access: Access,
) -> Result<(), ApiError> {
    complete_pending(st, guard).await;
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let t = catalog::table(&*tx, table, None)
        .await?
        .ok_or_else(|| catalog::no_table(table))?;
    tx.batch_execute(&format!(
        "LOCK TABLE {} IN ACCESS EXCLUSIVE MODE",
        t.sql_name()
    ))
    .await?;
    // Read again under the lock, with the manifest as it is now.
    let manifest = st.manifest_body();
    let t = catalog::table(&*tx, table, manifest.as_ref())
        .await?
        .ok_or_else(|| catalog::no_table(table))?;
    check_access_change(&t, access)?;
    register(&tx, table, access).await?;
    if access != Access::Private {
        tx.batch_execute(&format!(
            "ALTER TABLE {} ALTER COLUMN \"owner\" SET DEFAULT {UID}",
            t.sql_name()
        ))
        .await?;
    }
    rebuild_policies(&tx, &st.roles, manifest.as_ref(), table).await?;
    tx.commit().await?;
    // The policies are the server's again: warn afresh if they are ever altered.
    st.policy_warned.lock().unwrap().remove(table);
    if access != Access::Private {
        owner_index::build_now(st, &conn, table).await;
    }
    Ok(())
}

/// Whether table `t` (read under its lock, with the manifest applied) may be given `access`.
fn check_access_change(t: &Table, access: Access) -> Result<(), ApiError> {
    require_lock_constraints(t)?;
    if t.offline && access != Access::Owner {
        return Err(ApiError::conflict(
            "offline_on",
            format!(
                "table {:?} is offline; turn offline off before changing its access",
                t.name
            ),
        ));
    }
    if access == Access::PublicRead && t.locked_columns().next().is_some() {
        return Err(public_read_locked());
    }
    let owner = t.column("owner");
    if access != Access::Private
        && !owner.is_some_and(|c| c.pg_type == "text" && !c.nullable && c.lock.is_none())
    {
        return Err(owner_required());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_names_are_plain_identifiers() {
        for ok in ["notes", "_x", "Notes2", &"a".repeat(55)] {
            assert!(check_new_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "2x", "a b", "a\"b", "a;b", "é", &"a".repeat(56)] {
            assert!(check_new_name(bad).is_err(), "{bad}");
        }
    }
}
