//! Row-level security policies, grants and lock constraints of the tables the server manages
//! (`docs/db/SPEC.md` §4.3, §4.4).

use super::{check_logical_type, owner_required, UID};
use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::error::ApiError;
use crate::pg::{self, ApiRoles};
use crate::AppState;
use haystash_core::locked::ManifestBody;
use tokio_postgres::Transaction;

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
        .ok_or_else(|| catalog::no_table(table))?;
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
    sql.push_str(&access_rules(&t, roles, &locked)?);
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

/// The grants and policies of `t`'s access mode for the API roles (none for `private`); a
/// user's writes must keep every column of `locked` a cell or null.
fn access_rules(t: &Table, roles: &ApiRoles, locked: &[String]) -> Result<String, ApiError> {
    let (name, user, anon) = (t.sql_name(), &roles.user, &roles.anon);
    let mine = format!("\"owner\" = {UID}");
    let check = format!("{mine}{}", locked_checks(locked, t.offline));
    Ok(match t.access {
        Access::Private => String::new(),
        Access::Owner => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {name} TO {user};\n\
                 CREATE POLICY hs_owner ON {name} FOR ALL TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_owner_only ON {name} AS RESTRICTIVE FOR ALL TO {user} USING ({mine}) WITH CHECK ({check});\n"
            )
        }
        Access::PublicRead => {
            if !t.has_owner() {
                return Err(owner_required());
            }
            format!(
                "GRANT SELECT ON {name} TO {user}, {anon};\n\
                 GRANT INSERT, UPDATE, DELETE ON {name} TO {user};\n\
                 CREATE POLICY hs_read ON {name} FOR SELECT TO {user}, {anon} USING (true);\n\
                 CREATE POLICY hs_insert ON {name} FOR INSERT TO {user} WITH CHECK ({check});\n\
                 CREATE POLICY hs_update ON {name} FOR UPDATE TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_delete ON {name} FOR DELETE TO {user} USING ({mine});\n\
                 CREATE POLICY hs_insert_only ON {name} AS RESTRICTIVE FOR INSERT TO {user} WITH CHECK ({check});\n\
                 CREATE POLICY hs_update_only ON {name} AS RESTRICTIVE FOR UPDATE TO {user} USING ({mine}) WITH CHECK ({check});\n\
                 CREATE POLICY hs_delete_only ON {name} AS RESTRICTIVE FOR DELETE TO {user} USING ({mine});\n"
            )
        }
    })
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
/// caller validates it afterwards ([`crate::sync::offline::validate_lock_constraints`]).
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
