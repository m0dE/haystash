//! Tables, access modes, policies and lock constraints (`docs/db/SPEC.md` §4.3, §4.4). Used by
//! the tests now and by the admin API.

use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table, LOGICAL_TYPES};
use crate::error::ApiError;
use crate::manifest::{advance_manifest, reconcile_locked, schema_guard, SchemaGuard};
use crate::pg::{self, ApiRoles};
use crate::AppState;
use axum::http::StatusCode;
use haystash_core::locked::{ManifestBody, ManifestColumn};
use std::sync::Arc;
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

fn check_logical_type(ty: &str) -> Result<(), ApiError> {
    if LOGICAL_TYPES.contains(&ty) {
        Ok(())
    } else {
        Err(ApiError::bad(
            "invalid_type",
            format!("type {ty:?} is not one of: {}", LOGICAL_TYPES.join(", ")),
        ))
    }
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
        // The table is new and empty: built at once, inside its transaction, unless another
        // relation already has the name (said in the log; the table then has no such index).
        let index = owner_index_name(name);
        let taken = tx
            .query_one(
                "SELECT to_regclass(format('public.%I', $1::text)) IS NOT NULL",
                &[&index],
            )
            .await?
            .get(0);
        if taken {
            name_taken(name, &index);
        } else {
            tx.batch_execute(&format!(
                "CREATE INDEX {} ON public.{} (\"owner\")",
                quote_ident(&index),
                quote_ident(name)
            ))
            .await?;
        }
    }
    for c in columns.iter().filter(|c| c.locked) {
        put_lock_constraint(&tx, name, &c.name, &c.ty, LockState::Locked).await?;
    }
    tx.execute(
        "INSERT INTO haystash.tables(name, access) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET access = excluded.access",
        &[&name, &access.as_str()],
    )
    .await?;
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
    let missing = || ApiError::not_found(format!("no table named {table:?}"));
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, table, "ACCESS EXCLUSIVE").await? {
        return Err(missing());
    }
    let manifest = st.manifest_body();
    let t = catalog::table(&*tx, table, manifest.as_ref())
        .await?
        .ok_or_else(missing)?;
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
    if !not_cells.is_empty() {
        return Ok(Repair::NotCells(not_cells));
    }
    let broken: Vec<_> = t.broken_constraints().cloned().collect();
    for c in &broken {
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
        let logical = c.logical_type.clone().unwrap_or_else(|| "text".into());
        put_lock_constraint(&tx, table, &c.name, &logical, state).await?;
        tracing::warn!(
            "{table}.{}: lock constraint put back ({})",
            c.name,
            state.as_str()
        );
    }
    tx.commit().await?;
    drop(conn);
    if t.managed() || t.locked_columns().next().is_some() {
        set_access_locked(st, guard, table, t.access).await?;
    }
    Ok(Repair::Done)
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
                return Err(ApiError::bad(
                    "access_public_read",
                    "a table with a locked column must be private or owner",
                ));
            }
        }
    }
    let owner_spec = columns.iter().find(|c| c.name == "owner");
    if bare && access != Access::Private && !owner_spec.is_some_and(|c| c.ty == "text") {
        return Err(owner_required());
    }
    Ok(())
}

fn owner_required() -> ApiError {
    ApiError::bad(
        "owner_column_required",
        "owner and public_read tables need a column \"owner\" of type text, not null",
    )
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
    let missing = || ApiError::not_found(format!("no table named {table:?}"));
    let t = catalog::table(&*tx, table, None)
        .await?
        .ok_or_else(missing)?;
    tx.batch_execute(&format!(
        "LOCK TABLE {} IN ACCESS EXCLUSIVE MODE",
        t.sql_name()
    ))
    .await?;
    // Read again under the lock, with the manifest as it is now.
    let manifest = st.manifest_body();
    let t = catalog::table(&*tx, table, manifest.as_ref())
        .await?
        .ok_or_else(missing)?;
    require_lock_constraints(&t)?;
    if t.offline && access != Access::Owner {
        return Err(ApiError::conflict(
            "offline_on",
            format!("table {table:?} is offline; turn offline off before changing its access"),
        ));
    }
    if access == Access::PublicRead && t.locked_columns().next().is_some() {
        return Err(ApiError::bad(
            "access_public_read",
            "a table with a locked column must be private or owner",
        ));
    }
    let owner = t.column("owner");
    if access != Access::Private
        && !owner.is_some_and(|c| c.pg_type == "text" && !c.nullable && c.lock.is_none())
    {
        return Err(owner_required());
    }
    tx.execute(
        "INSERT INTO haystash.tables(name, access) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET access = excluded.access",
        &[&table, &access.as_str()],
    )
    .await?;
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
        // Built now, as the admin asked; bounded, and left to the background builder if the
        // table or an old transaction keeps it waiting (§6).
        let built = async {
            conn.batch_execute(SESSION_LOCK_TIMEOUT).await?;
            let built = build_owner_index(&conn, table).await;
            conn.batch_execute("RESET lock_timeout").await?;
            built
        };
        match built.await {
            Ok(OwnerIndex::NameTaken(index)) => name_taken(table, &index),
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    "table {table:?}: its index on owner was not built now ({}); it is retried \
                     in the background",
                    e.message
                );
                st.owner_index_wanted.notify_one();
            }
        }
    }
    Ok(())
}

/// The sequences (`oid`) that the column defaults and identity columns of table `$1`
/// (`public."name"`) draw from.
const TABLE_SEQUENCES: &str = "SELECT s.oid FROM pg_class s
    JOIN pg_depend d ON d.refclassid = 'pg_class'::regclass AND d.refobjid = s.oid
    JOIN pg_attrdef ad ON d.classid = 'pg_attrdef'::regclass AND d.objid = ad.oid
    WHERE s.relkind = 'S' AND ad.adrelid = to_regclass($1)
    UNION
    SELECT s.oid FROM pg_class s
    JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid AND d.deptype = 'i'
    WHERE s.relkind = 'S' AND d.refobjid = to_regclass($1)";

/// Take back the API roles' grants on every sequence in `public` that no `owner` or
/// `public_read` table needs (a column default or identity column drawing from it): left by an
/// access change to `private`, a dropped default, or a grant by hand.
async fn revoke_unneeded_sequences(tx: &Transaction<'_>, roles: &ApiRoles) -> Result<(), ApiError> {
    let needed = TABLE_SEQUENCES.replace(
        "to_regclass($1)",
        "ANY (SELECT to_regclass(format('public.%I', h.name)) FROM haystash.tables h
              WHERE h.access <> 'private')",
    );
    let stale = tx
        .query(
            &format!(
                "SELECT DISTINCT s.oid::regclass::text FROM pg_class s
                 JOIN pg_namespace n ON n.oid = s.relnamespace, aclexplode(s.relacl) a
                 WHERE n.nspname = 'public' AND s.relkind = 'S'
                   AND a.grantee IN (to_regrole($1), to_regrole($2))
                   AND s.oid NOT IN ({needed})"
            ),
            &[&roles.user, &roles.anon],
        )
        .await?;
    let mut sql = String::new();
    for s in stale {
        let s: String = s.get(0);
        sql.push_str(&format!(
            "REVOKE ALL ON SEQUENCE {s} FROM {}, {};\n",
            roles.user, roles.anon
        ));
    }
    if !sql.is_empty() {
        tx.batch_execute(&sql).await?;
    }
    Ok(())
}

/// The name of table `table`'s index on `owner`: `hs_owner_<table>`, or, when that exceeds
/// Postgres's 63 bytes, as much of it as fits followed by `_` and a hash of the table name, so
/// two long names with a common start do not collide.
pub fn owner_index_name(table: &str) -> String {
    let full = format!("hs_owner_{table}");
    if full.len() <= 63 {
        return full;
    }
    // FNV-1a: a short, stable tag, not a secret.
    let hash = table.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let tag = format!("_{hash:08x}");
    let mut cut = 63 - tag.len();
    while !full.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{tag}", &full[..cut])
}

/// Whether a valid, non-partial index of `$1` (`public."name"`) has `owner` as its first column.
const OWNER_INDEXED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
    WHERE i.indrelid = to_regclass($1) AND a.attname = 'owner' AND i.indisvalid
      AND i.indpred IS NULL)";

/// For a session that builds owner indexes: every lock wait, including `CREATE INDEX
/// CONCURRENTLY`'s waits for older transactions, gives up after 5 s.
const SESSION_LOCK_TIMEOUT: &str = "SET lock_timeout = '5s'";
/// How long the background builder waits before trying again an index that failed.
const OWNER_INDEX_RETRY: std::time::Duration = std::time::Duration::from_secs(10);

/// What [`build_owner_index`] found or did.
pub(crate) enum OwnerIndex {
    /// An index already leads with `owner`.
    Present,
    Built,
    /// Another relation already has the index's name (given): nothing was built.
    NameTaken(String),
}

/// In the log: the table gets no index on `owner` from the server, because the name is taken.
fn name_taken(table: &str, index: &str) {
    tracing::warn!(
        "table {table:?}: a relation named {index:?} that is not the server's index on owner \
         already exists, so the server does not index owner on this table (§6). Rename that \
         relation, or create an index whose first column is owner yourself"
    );
}

/// Give an `owner` or `public_read` table its index on `owner` (§6), unless an index already
/// leads with `owner`. Built `CONCURRENTLY`, so outside any transaction and without blocking the
/// table's readers and writers; an invalid index left by an earlier failed build is dropped
/// first. The caller bounds its waits with [`SESSION_LOCK_TIMEOUT`].
pub(crate) async fn build_owner_index(
    client: &tokio_postgres::Client,
    table: &str,
) -> Result<OwnerIndex, ApiError> {
    let sql_name = format!("public.{}", quote_ident(table));
    let indexed: bool = client
        .query_one(OWNER_INDEXED_SQL, &[&sql_name])
        .await?
        .get(0);
    if indexed {
        return Ok(OwnerIndex::Present);
    }
    let name = owner_index_name(table);
    let index = format!("public.{}", quote_ident(&name));
    // What already has the name: an invalid index of this table (an earlier failed build) is
    // ours to replace; anything else is not ours.
    let existing: Option<bool> = client
        .query_opt(
            "SELECT coalesce(i.indrelid = to_regclass($1) AND NOT i.indisvalid, false)
             FROM pg_class c LEFT JOIN pg_index i ON i.indexrelid = c.oid
             WHERE c.oid = to_regclass($2)",
            &[&sql_name, &index],
        )
        .await?
        .map(|r| r.get(0));
    match existing {
        None => {}
        Some(true) => {
            client
                .batch_execute(&format!("DROP INDEX CONCURRENTLY IF EXISTS {index}"))
                .await?
        }
        Some(false) => return Ok(OwnerIndex::NameTaken(name)),
    }
    tracing::info!("table {table:?}: building its index on owner ({name})");
    client
        .batch_execute(&format!(
            "CREATE INDEX CONCURRENTLY {} ON {sql_name} (\"owner\")",
            quote_ident(&name)
        ))
        .await?;
    tracing::info!("table {table:?}: index on owner built");
    Ok(OwnerIndex::Built)
}

/// The `owner` and `public_read` tables (with an `owner` column) that no valid index leads with
/// `owner` on.
const OWNER_INDEX_MISSING: &str = "SELECT h.name FROM haystash.tables h
    WHERE h.access <> 'private'
      AND EXISTS (SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = to_regclass(format('public.%I', h.name))
                    AND a.attname = 'owner' AND NOT a.attisdropped)
      AND NOT EXISTS (SELECT 1 FROM pg_index i
                      JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                      WHERE i.indrelid = to_regclass(format('public.%I', h.name))
                        AND a.attname = 'owner' AND i.indisvalid AND i.indpred IS NULL)
    ORDER BY h.name";

/// The background builder of owner indexes (§6), started once the server listens: every
/// `owner` or `public_read` table without one gets it, one table at a time, on a connection of
/// its own (not one of the admin API's four). A build that waits more than 5 s for a lock or an
/// old transaction gives up and is tried again 10 s later; startup and schema changes never
/// wait for it. Woken by [`AppState::owner_index_wanted`]; on `stop`, a build in progress is
/// cancelled (its invalid index is replaced next time).
pub(crate) async fn owner_indexes(st: Arc<AppState>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut warned = std::collections::HashSet::new();
    loop {
        let retry = match owner_index_pass(&st, &mut stop, &mut warned).await {
            Ok(Pass::Stopped) => return,
            Ok(Pass::Done) => false,
            Ok(Pass::Retry) => true,
            Err(e) => {
                tracing::warn!("cannot check the tables' indexes on owner: {e:#}");
                true
            }
        };
        let later = async {
            if retry {
                tokio::time::sleep(OWNER_INDEX_RETRY).await
            } else {
                std::future::pending().await
            }
        };
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = st.owner_index_wanted.notified() => {}
            () = later => {}
        }
    }
}

/// Resolves once `stop` is true.
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

enum Pass {
    Done,
    Retry,
    Stopped,
}

async fn owner_index_pass(
    st: &AppState,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    warned: &mut std::collections::HashSet<String>,
) -> anyhow::Result<Pass> {
    let (client, connection) = pg::connect_alone(&st.cfg.database_url, "haystash-db index").await?;
    let missing: Vec<String> = client
        .query(OWNER_INDEX_MISSING, &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let sync_missing: Vec<String> = client
        .query(crate::sync::SYNC_INDEX_MISSING, &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    client.batch_execute(SESSION_LOCK_TIMEOUT).await?;
    let mut pass = Pass::Done;
    let jobs = missing
        .into_iter()
        .map(|t| (t, false))
        .chain(sync_missing.into_iter().map(|t| (t, true)));
    for (table, sync) in jobs {
        if *stop.borrow() {
            pass = Pass::Stopped;
            break;
        }
        let token = client.cancel_token();
        let build = async {
            if sync {
                crate::sync::build_sync_index(&client, &table).await
            } else {
                build_owner_index(&client, &table).await
            }
        };
        tokio::pin!(build);
        let built = tokio::select! {
            built = &mut build => built,
            () = stopped(stop) => {
                // Not left running in Postgres after the server stops.
                if let Err(e) = pg::cancel(&st.cfg.database_url, &token).await {
                    tracing::warn!("cannot cancel the build of an index on owner: {e:#}");
                }
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), build).await;
                pass = Pass::Stopped;
                break;
            }
        };
        match built {
            Ok(OwnerIndex::NameTaken(index)) => {
                if warned.insert(table.clone()) {
                    name_taken(&table, &index);
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    "table {table:?}: cannot build its index on owner yet ({}); trying again in \
                     {} s",
                    e.message,
                    OWNER_INDEX_RETRY.as_secs()
                );
                pass = Pass::Retry;
            }
        }
    }
    drop(client);
    let _ = connection.await;
    Ok(pass)
}

/// Dollar-quoting tag for the server's own constants in SQL, so their meaning never depends
/// on `standard_conforming_strings`.
const TAG: &str = "$hs_q$";

/// `$hs_q$text$hs_q$`. Only for constants the server itself defines.
fn dollar(text: &str) -> String {
    assert!(!text.contains(TAG), "a constant contains the quoting tag");
    format!("{TAG}{text}{TAG}")
}

/// `<column> IS NULL OR <column> ~ CHECK_LOCKED` for every locked column, `AND`ed; the regex
/// also accepts Offline cells on an offline table (§6.4).
fn locked_checks(columns: &[String], offline: bool) -> String {
    let regex = catalog::check_regex(LockState::Locked, offline);
    columns
        .iter()
        .map(|c| {
            let c = quote_ident(c);
            format!(" AND ({c} IS NULL OR {c} ~ {})", dollar(regex))
        })
        .collect()
}

/// Drop the server's policies (`hs_*`) and grants on `table` and recreate them from its access
/// mode and its locked columns: those `manifest` lists as well as those carrying an `hs_lock_`
/// constraint, so a constraint dropped by hand does not take the column out of the policies
/// (§4.3, §4.4). Row-level security is always enabled.
/// For `hs_user` the owner rule is installed twice: as the permissive policy that grants
/// access and as a restrictive one, so a permissive policy added by hand cannot widen access
/// to other users' rows. Call it inside the transaction that changed the table; the table must
/// be one the server manages (registered in `haystash.tables`, or with a lock constraint).
/// `roles` are this project's API roles (`AppState::roles`).
pub async fn rebuild_policies(
    tx: &Transaction<'_>,
    roles: &ApiRoles,
    manifest: Option<&ManifestBody>,
    table: &str,
) -> Result<(), ApiError> {
    rebuild_policies_without(tx, roles, manifest, table, None).await
}

/// [`rebuild_policies`], leaving column `without` out of the policies: for a locked column about
/// to be dropped, which Postgres will not drop while a policy names it.
pub(crate) async fn rebuild_policies_without(
    tx: &Transaction<'_>,
    roles: &ApiRoles,
    manifest: Option<&ManifestBody>,
    table: &str,
    without: Option<&str>,
) -> Result<(), ApiError> {
    let t = catalog::table(tx, table, manifest)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("no table named {table:?}")))?;
    if !t.managed() {
        return Err(ApiError::internal(format!(
            "rebuild_policies called on table {table:?}, which the server does not manage"
        )));
    }
    let name = t.sql_name();
    let policies = tx
        .query(
            "SELECT policyname::text FROM pg_policies
             WHERE schemaname = 'public' AND tablename = $1
               AND starts_with(policyname::text, 'hs_')",
            &[&table],
        )
        .await?;
    let (user, anon) = (&roles.user, &roles.anon);
    let mut sql = String::new();
    for p in policies {
        let p: String = p.get(0);
        sql.push_str(&format!("DROP POLICY {} ON {name};\n", quote_ident(&p)));
    }
    sql.push_str(&format!(
        "REVOKE ALL ON {name} FROM PUBLIC, {user}, {anon};\n\
         ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;\n"
    ));
    let locked: Vec<String> = t
        .locked_columns()
        .filter(|c| Some(c.name.as_str()) != without)
        .map(|c| c.name.clone())
        .collect();
    let mine = format!("\"owner\" = {UID}");
    let check = format!("{mine}{}", locked_checks(&locked, t.offline));
    match t.access {
        Access::Private => {}
        Access::Owner => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            sql.push_str(&format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO {user};\n\
                 CREATE POLICY hs_owner ON {name} FOR ALL TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_owner_only ON {name} AS RESTRICTIVE FOR ALL TO {user} USING ({mine}) WITH CHECK ({check});\n"
            ));
        }
        Access::PublicRead => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            sql.push_str(&format!(
                "GRANT SELECT ON {name} TO {user}, {anon};\n\
                 GRANT INSERT, UPDATE, DELETE ON {name} TO {user};\n\
                 CREATE POLICY hs_read ON {name} FOR SELECT TO {user}, {anon} USING (true);\n\
                 CREATE POLICY hs_insert ON {name} FOR INSERT TO {user} WITH CHECK ({check});\n\
                 CREATE POLICY hs_update ON {name} FOR UPDATE TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_delete ON {name} FOR DELETE TO {user} USING ({mine});\n\
                 CREATE POLICY hs_insert_only ON {name} AS RESTRICTIVE FOR INSERT TO {user} WITH CHECK ({check});\n\
                 CREATE POLICY hs_update_only ON {name} AS RESTRICTIVE FOR UPDATE TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_delete_only ON {name} AS RESTRICTIVE FOR DELETE TO {user} USING ({mine});\n"
            ));
        }
    }
    if t.access != Access::Private {
        // Sequences the table's column defaults and identity columns draw from, so a user's
        // insert can use them.
        let seqs = tx
            .query(
                &format!("SELECT s.oid::regclass::text FROM ({TABLE_SEQUENCES}) s"),
                &[&name],
            )
            .await?;
        for s in seqs {
            let s: String = s.get(0);
            sql.push_str(&format!("GRANT USAGE ON SEQUENCE {s} TO {user};\n"));
        }
    }
    tx.batch_execute(&sql).await?;
    revoke_unneeded_sequences(tx, roles).await?;
    // What the restrictive policies look like now, so a later hand edit is noticed (§4.3).
    tx.execute(catalog::RECORD_POLICIES_SQL, &[&table, &name])
        .await?;
    Ok(())
}

/// Give `column` its `hs_lock_<column>` constraint for `state` (§4.4), replacing any it has,
/// and record `logical_type` (the column's type before locking) as the constraint's comment, so
/// startup can complete an interrupted lock (§5). The column's statistics target becomes 0, so
/// Postgres keeps no sample of its values. The column must already be `text`. Adding the
/// constraint checks every existing row. Call `rebuild_policies` afterwards in the same
/// transaction.
///
/// The caller holds the schema-change lock ([`schema_guard`]) and has run
/// `pg::LOCK_TIMEOUT` in `tx`, so a busy table fails with `409 busy` after 5 s instead of
/// queueing every other request on the table behind the `ALTER TABLE`.
pub async fn put_lock_constraint(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    logical_type: &str,
    state: LockState,
) -> Result<(), ApiError> {
    lock_constraint(tx, table, column, logical_type, state, false).await
}

/// [`put_lock_constraint`] for turning offline on (§6.4.1): the wider form is added `NOT VALID`,
/// so the table's rows are not all checked while `ACCESS EXCLUSIVE` is held. Only for widening a
/// constraint that is in place and the server's ([`require_lock_constraints`]): every row that
/// passed the narrower check passes the wider one. Postgres checks new writes at once; the
/// caller validates it afterwards ([`crate::sync::validate_lock_constraints`]).
pub async fn widen_lock_constraint(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    logical_type: &str,
    state: LockState,
) -> Result<(), ApiError> {
    lock_constraint(tx, table, column, logical_type, state, true).await
}

async fn lock_constraint(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    logical_type: &str,
    state: LockState,
    not_valid: bool,
) -> Result<(), ApiError> {
    check_logical_type(logical_type)?;
    let constraint = format!("hs_lock_{column}");
    if constraint.len() > 63 {
        return Err(ApiError::bad(
            "name_too_long",
            format!("column {column:?} has too long a name to be locked"),
        ));
    }
    let (t, c, k) = (
        format!("public.{}", quote_ident(table)),
        quote_ident(column),
        quote_ident(&constraint),
    );
    // The wider form on an offline table (§6.4.1).
    let offline: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM haystash_sync.state WHERE tbl = $1)",
            &[&table],
        )
        .await?
        .get(0);
    let regex = catalog::check_regex(state, offline);
    // Statistics target 0: Postgres keeps no sample values of a locked column (§5, M2).
    tx.batch_execute(&format!(
        "ALTER TABLE {t} DROP CONSTRAINT IF EXISTS {k};\n\
         ALTER TABLE {t} ADD CONSTRAINT {k} CHECK ({c} IS NULL OR {c} ~ {}){}, \
           ALTER COLUMN {c} SET STATISTICS 0;\n\
         COMMENT ON CONSTRAINT {k} ON {t} IS {};",
        dollar(regex),
        if not_valid { " NOT VALID" } else { "" },
        dollar(logical_type)
    ))
    .await?;
    Ok(())
}

/// At startup, make sure every table the server manages has row-level security and the
/// server's policies (§4.3). No other table is touched. A table locked by someone else for more
/// than 5 s stops startup with its name rather than hanging.
pub(crate) async fn rebuild_all(st: &AppState) -> anyhow::Result<()> {
    let managed: Vec<String> = catalog::tables_bounded(&st.admin_pool)
        .await
        .map_err(|e| anyhow::anyhow!("cannot read the tables of schema public: {}", e.message))?
        .into_iter()
        .filter(|t| t.managed())
        .map(|t| t.name)
        .collect();
    let mut conn = st.admin_pool.get().await?;
    // Missing indexes on `owner` are built in the background once the server listens (§6).
    for name in managed {
        let tx = conn.transaction().await?;
        tx.batch_execute(pg::LOCK_TIMEOUT).await?;
        match rebuild_policies(&tx, &st.roles, st.manifest_body().as_ref(), &name).await {
            Ok(()) => tx.commit().await?,
            Err(e) if e.code == "busy" => anyhow::bail!(
                "table {name:?} stayed locked by another session for 5 s; the server could not \
                 check its row-level security policies. Retry when it is free"
            ),
            // Left as it was (the transaction rolls back).
            Err(e) => tracing::error!("table {name:?}: cannot rebuild its policies: {}", e.message),
        }
    }
    // Also when no table is managed: grants on sequences no table needs are taken back.
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    revoke_unneeded_sequences(&tx, &st.roles)
        .await
        .map_err(|e| anyhow::anyhow!("cannot check the API roles' sequences: {}", e.message))?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_index_names_fit_postgres() {
        assert_eq!(owner_index_name("notes"), "hs_owner_notes");
        let fits = "a".repeat(54);
        assert_eq!(owner_index_name(&fits), format!("hs_owner_{fits}"));
        let (a, b) = (
            format!("{}x", "a".repeat(62)),
            format!("{}y", "a".repeat(62)),
        );
        for long in [&a, &b, &"é".repeat(31)] {
            let name = owner_index_name(long);
            assert!(name.len() <= 63 && name.starts_with("hs_owner_"), "{name}");
        }
        assert_ne!(owner_index_name(&a), owner_index_name(&b));
    }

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
