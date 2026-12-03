//! Tables, access modes, policies and lock constraints (`docs/db/SPEC.md` §4.3, §4.4). Used by
//! the tests now and by the admin API.

use crate::access::Access;
use crate::catalog::{self, quote_ident, quote_literal, LockState, LOGICAL_TYPES};
use crate::error::ApiError;
use crate::manifest::advance_manifest;
use crate::AppState;
use haystash_core::locked::{ManifestColumn, CHECK_LOCKED, CHECK_LOCKING};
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
/// `locked` in the manifest (§5).
pub async fn create_table(
    st: &AppState,
    name: &str,
    access: Access,
    columns: &[ColumnSpec],
    bare: bool,
) -> Result<(), ApiError> {
    check_new_name(name)?;
    if st
        .manifest_body()
        .is_some_and(|m| m.columns.iter().any(|c| c.table == name))
    {
        return Err(ApiError::conflict(
            "name_retired",
            format!("the table name {name:?} held locked columns and cannot be used again"),
        ));
    }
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

    let mut conn = st.pool.get().await?;
    let tx = conn.transaction().await?;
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
    for c in columns.iter().filter(|c| c.locked) {
        put_lock_constraint(&tx, name, &c.name, &c.ty, LockState::Locked).await?;
    }
    tx.execute(
        "INSERT INTO haystash.tables(name, access) VALUES ($1, $2)
         ON CONFLICT (name) DO UPDATE SET access = excluded.access",
        &[&name, &access.as_str()],
    )
    .await?;
    rebuild_policies(&tx, name).await?;
    tx.commit().await?;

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
    advance_manifest(st, &locked).await?;
    Ok(())
}

fn owner_required() -> ApiError {
    ApiError::bad(
        "owner_column_required",
        "owner and public_read tables need a column \"owner\" of type text, not null",
    )
}

/// Set a table's access mode (§4.3): its policies and grants are dropped and recreated in one
/// transaction.
pub async fn set_access(st: &AppState, table: &str, access: Access) -> Result<(), ApiError> {
    let manifest = st.manifest_body();
    let mut conn = st.pool.get().await?;
    let tx = conn.transaction().await?;
    let t = catalog::table(&*tx, table, manifest.as_ref())
        .await?
        .ok_or_else(|| ApiError::not_found(format!("no table named {table:?}")))?;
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
    rebuild_policies(&tx, table).await?;
    tx.commit().await?;
    Ok(())
}

/// `<column> IS NULL OR <column> ~ CHECK_LOCKED` for every locked column, `AND`ed.
fn locked_checks(columns: &[String]) -> String {
    columns
        .iter()
        .map(|c| {
            let c = quote_ident(c);
            format!(
                " AND ({c} IS NULL OR {c} ~ {})",
                quote_literal(CHECK_LOCKED)
            )
        })
        .collect()
}

/// Drop the server's policies (`hs_*`) and grants on `table` and recreate them from its access
/// mode and its `hs_lock_` constraints (§4.3, §4.4). Row-level security is always enabled.
/// Call it inside the transaction that changed the table.
pub async fn rebuild_policies(tx: &Transaction<'_>, table: &str) -> Result<(), ApiError> {
    let t = catalog::table(tx, table, None)
        .await?
        .ok_or_else(|| ApiError::not_found(format!("no table named {table:?}")))?;
    let name = t.sql_name();
    let policies = tx
        .query(
            "SELECT policyname::text FROM pg_policies
             WHERE schemaname = 'public' AND tablename = $1 AND policyname LIKE 'hs\\_%'",
            &[&table],
        )
        .await?;
    let mut sql = String::new();
    for p in policies {
        let p: String = p.get(0);
        sql.push_str(&format!("DROP POLICY {} ON {name};\n", quote_ident(&p)));
    }
    sql.push_str(&format!(
        "REVOKE ALL ON {name} FROM PUBLIC, hs_user, hs_anon;\n\
         ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;\n"
    ));
    let locked: Vec<String> = t
        .columns
        .iter()
        .filter(|c| c.constraint.is_some())
        .map(|c| c.name.clone())
        .collect();
    let mine = format!("\"owner\" = {UID}");
    let check = format!("{mine}{}", locked_checks(&locked));
    match t.access {
        Access::Private => {}
        Access::Owner => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            sql.push_str(&format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO hs_user;\n\
                 CREATE POLICY hs_owner ON {name} FOR ALL TO hs_user USING ({mine}) WITH CHECK ({check});\n"
            ));
        }
        Access::PublicRead => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            sql.push_str(&format!(
                "GRANT SELECT ON {name} TO hs_user, hs_anon;\n\
                 GRANT INSERT, UPDATE, DELETE ON {name} TO hs_user;\n\
                 CREATE POLICY hs_read ON {name} FOR SELECT TO hs_user, hs_anon USING (true);\n\
                 CREATE POLICY hs_insert ON {name} FOR INSERT TO hs_user WITH CHECK ({check});\n\
                 CREATE POLICY hs_update ON {name} FOR UPDATE TO hs_user USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_delete ON {name} FOR DELETE TO hs_user USING ({mine});\n"
            ));
        }
    }
    if t.access != Access::Private {
        // Sequences behind serial and identity columns, so a user's insert can draw from them.
        let seqs = tx
            .query(
                "SELECT s.oid::regclass::text FROM pg_class s
                 JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid
                 WHERE s.relkind = 'S' AND d.refobjid = to_regclass($1) AND d.deptype IN ('a', 'i')",
                &[&name],
            )
            .await?;
        for s in seqs {
            let s: String = s.get(0);
            sql.push_str(&format!("GRANT USAGE ON SEQUENCE {s} TO hs_user;\n"));
        }
    }
    tx.batch_execute(&sql).await?;
    Ok(())
}

/// Give `column` its `hs_lock_<column>` constraint for `state` (§4.4), replacing any it has,
/// and record `logical_type` (the column's type before locking) as the constraint's comment, so
/// startup can complete an interrupted lock (§5). The column must already be `text`. Adding the
/// constraint checks every existing row. Call `rebuild_policies` afterwards in the same
/// transaction.
pub async fn put_lock_constraint(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    logical_type: &str,
    state: LockState,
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
    let regex = match state {
        LockState::Locking => CHECK_LOCKING,
        LockState::Locked => CHECK_LOCKED,
    };
    tx.batch_execute(&format!(
        "ALTER TABLE {t} DROP CONSTRAINT IF EXISTS {k};\n\
         ALTER TABLE {t} ADD CONSTRAINT {k} CHECK ({c} IS NULL OR {c} ~ {});\n\
         COMMENT ON CONSTRAINT {k} ON {t} IS {};",
        quote_literal(regex),
        quote_literal(logical_type)
    ))
    .await?;
    Ok(())
}

/// Make sure every table in `public` has row-level security and the server's policies (§4.3),
/// whoever created it.
pub(crate) async fn rebuild_all(st: &AppState) -> anyhow::Result<()> {
    let mut conn = st.pool.get().await?;
    let names: Vec<String> = catalog::tables(&**conn, None)
        .await?
        .into_iter()
        .map(|t| t.name)
        .collect();
    for name in names {
        let tx = conn.transaction().await?;
        match rebuild_policies(&tx, &name).await {
            Ok(()) => tx.commit().await?,
            // Left as it was (the transaction rolls back); the table stays unreachable through
            // `/v1` for users only if its mode says so.
            Err(e) => tracing::error!("table {name:?}: cannot rebuild its policies: {}", e.message),
        }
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
