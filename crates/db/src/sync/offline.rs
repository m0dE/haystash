//! Turning a table offline and back (§6.4.1): its triggers, hidden column, lock constraints and
//! sync index.

use super::{forget, XID_COLUMN};
use crate::access::Access;
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::error::ApiError;
use crate::manifest::{schema_guard, SchemaGuard};
use crate::pg;
use crate::schema::{
    complete_pending, put_lock_constraint, rebuild_policies, require_lock_constraints,
    widen_lock_constraint, OwnerIndex,
};
use crate::AppState;
use tokio_postgres::Transaction;

/// What [`set_offline`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Offline {
    Done,
    /// Not turned off: `count` rows still hold an Offline cell, in `columns`; `pk` is the
    /// table's key column (for the message saying how to clear them).
    CellsRemain {
        count: u64,
        columns: Vec<String>,
        pk: String,
    },
}

/// `PATCH /admin/tables/{t}` `{"offline": …}` (§6.4.1). Takes the schema-change lock.
pub async fn set_offline(st: &AppState, table: &str, on: bool) -> Result<Offline, ApiError> {
    let guard = schema_guard(st).await?;
    set_offline_locked(st, &guard, table, on).await
}

/// [`set_offline`] for a caller holding the schema-change lock.
pub async fn set_offline_locked(
    st: &AppState,
    guard: &SchemaGuard<'_>,
    table: &str,
    on: bool,
) -> Result<Offline, ApiError> {
    complete_pending(st, guard).await;
    let missing = || ApiError::not_found(format!("no table named {table:?}"));
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, table, "ACCESS EXCLUSIVE").await? {
        return Err(missing());
    }
    if on {
        refuse_partitions(&tx, table).await?;
    }
    let manifest = st.manifest_body();
    let t = catalog::table(&*tx, table, manifest.as_ref())
        .await?
        .ok_or_else(missing)?;
    require_lock_constraints(&t)?;
    if on {
        enable(&tx, &t).await?;
    } else {
        if !t.offline {
            return Ok(Offline::Done);
        }
        let (count, columns) = offline_cells(&tx, &t).await?;
        if count > 0 {
            return Ok(Offline::CellsRemain {
                count,
                columns,
                pk: t.single_pk().unwrap_or("id").to_string(),
            });
        }
        disable(&tx, &t).await?;
    }
    retarget_lock_constraints(&tx, &t, on).await?;
    rebuild_policies(&tx, &st.roles, manifest.as_ref(), table).await?;
    tx.commit().await?;
    st.policy_warned.lock().unwrap().remove(table);
    if on {
        build_now(st, &conn, table).await;
    }
    tracing::info!("table {table:?}: offline {}", if on { "on" } else { "off" });
    Ok(Offline::Done)
}

/// The lock constraints of `t`'s locked columns, for offline on (also allowing Offline cells)
/// or off.
async fn retarget_lock_constraints(
    tx: &Transaction<'_>,
    t: &Table,
    on: bool,
) -> Result<(), ApiError> {
    for c in t.locked_columns() {
        let logical = c.logical_type.clone().unwrap_or_else(|| "text".into());
        let state = c.lock.unwrap_or(LockState::Locked);
        if on {
            // Wider than the constraint in place (checked by the caller): no row can fail it,
            // so it is not checked against every row under ACCESS EXCLUSIVE; validated later
            // ([`build_now`]).
            widen_lock_constraint(tx, &t.name, &c.name, &logical, state).await?;
        } else {
            // Narrower: checked against every row, so no Offline cell can stay.
            put_lock_constraint(tx, &t.name, &c.name, &logical, state).await?;
        }
    }
    Ok(())
}

/// After offline was turned on: validate table `table`'s lock constraints and build its sync
/// index now, waiting at most 5 s for locks; else the background builder does (§6.4.1).
async fn build_now(st: &AppState, conn: &tokio_postgres::Client, table: &str) {
    let built = async {
        conn.batch_execute("SET lock_timeout = '5s'").await?;
        let built = build_sync_index(conn, table).await;
        conn.batch_execute("RESET lock_timeout").await?;
        built
    };
    if let Err(e) = built.await {
        tracing::warn!(
            "table {table:?}: its lock constraints were not validated or its sync index not \
             built now ({}); it is retried in the background",
            e.message
        );
        st.owner_index_wanted.notify_one();
    }
}

/// A partitioned table, or a partition, cannot be offline: `CREATE INDEX CONCURRENTLY` fails on
/// a partitioned table, and a partition is not a table of its own to the API. The caller holds a
/// lock on `table`.
async fn refuse_partitions(tx: &Transaction<'_>, table: &str) -> Result<(), ApiError> {
    let parted: Option<bool> = tx
        .query_opt(
            "SELECT c.relkind = 'p' OR c.relispartition FROM pg_class c
             WHERE c.oid = to_regclass($1)",
            &[&format!("public.{}", quote_ident(table))],
        )
        .await?
        .map(|r| r.get(0));
    if parted == Some(true) {
        return Err(ApiError::bad(
            "offline_partitioned",
            format!(
                "table {table:?} is partitioned or a partition; a partitioned table cannot be \
                 offline"
            ),
        ));
    }
    Ok(())
}

/// A string literal for SQL (trigger arguments), whatever `standard_conforming_strings` says.
fn literal(s: &str) -> String {
    format!("E'{}'", s.replace('\\', "\\\\").replace('\'', "''"))
}

/// The checks and the transaction's part of turning offline on (§6.4.1).
async fn enable(tx: &Transaction<'_>, t: &Table) -> Result<(), ApiError> {
    if t.access != Access::Owner || !t.has_owner() {
        return Err(ApiError::bad(
            "offline_needs_owner",
            "only a table with owner access can be offline",
        ));
    }
    let pk = match (t.single_pk(), t.pk.as_slice()) {
        (Some(pk), [_]) if t.column(pk).is_some_and(|c| c.pg_type == "uuid") => pk.to_string(),
        _ => {
            return Err(ApiError::bad(
                "offline_needs_pk",
                "an offline table needs a primary key of one uuid column that is not locked",
            ))
        }
    };
    if t.name == "stream" {
        return Err(ApiError::bad(
            "offline_reserved_name",
            "a table named stream cannot be offline: /v1/changes/stream is the ping stream",
        ));
    }
    let ours = t.offline && t.xid_column && t.hidden == [XID_COLUMN];
    if !t.hidden.is_empty() && !ours {
        return Err(ApiError::conflict(
            "offline_reserved_columns",
            format!(
                "table {:?} has columns starting with _hs_ ({}); names starting with _hs_ are \
                 reserved for the server. Rename them first",
                t.name,
                t.hidden.join(", ")
            ),
        ));
    }
    let (name, pkq) = (t.sql_name(), quote_ident(&pk));
    let arg = literal(&pk);
    let mut sql = String::new();
    if !t.xid_column {
        // A constant default: no table rewrite. The trigger sets the real value.
        sql.push_str(&format!(
            "ALTER TABLE {name} ADD COLUMN {XID_COLUMN} xid8 NOT NULL DEFAULT '0';\n"
        ));
    }
    for trigger in catalog::SYNC_TRIGGERS {
        sql.push_str(&format!("DROP TRIGGER IF EXISTS {trigger} ON {name};\n"));
    }
    sql.push_str(&format!(
        "CREATE TRIGGER hs_sync_stamp BEFORE INSERT OR UPDATE ON {name}
           FOR EACH ROW EXECUTE FUNCTION haystash_sync.stamp();
         CREATE TRIGGER hs_sync_deleted AFTER DELETE ON {name}
           FOR EACH ROW EXECUTE FUNCTION haystash_sync.tombstone({arg});
         CREATE TRIGGER hs_sync_moved AFTER UPDATE ON {name} FOR EACH ROW
           WHEN (OLD.\"owner\" IS DISTINCT FROM NEW.\"owner\" OR OLD.{pkq} IS DISTINCT FROM NEW.{pkq})
           EXECUTE FUNCTION haystash_sync.tombstone({arg});
         CREATE TRIGGER hs_sync_truncate BEFORE TRUNCATE ON {name}
           FOR EACH STATEMENT EXECUTE FUNCTION haystash_sync.truncated();\n"
    ));
    tx.batch_execute(&sql).await?;
    tx.execute(
        "INSERT INTO haystash_sync.state (tbl, generation, sid)
         VALUES ($1, nextval('haystash_sync.generation'),
                 (SELECT system_identifier::text FROM pg_control_system()))
         ON CONFLICT (tbl) DO UPDATE SET generation = excluded.generation",
        &[&t.name],
    )
    .await?;
    Ok(())
}

/// Rows of `t` holding an Offline cell in any locked column, and the columns that hold one.
async fn offline_cells(tx: &Transaction<'_>, t: &Table) -> Result<(u64, Vec<String>), ApiError> {
    let locked: Vec<&str> = t.locked_columns().map(|c| c.name.as_str()).collect();
    if locked.is_empty() {
        return Ok((0, Vec::new()));
    }
    let test = |c: &str| format!("left({}, 6) = 'hs1.o.'", quote_ident(c));
    let mut select = vec!["count(*)::int8".to_string()];
    select.extend(
        locked
            .iter()
            .map(|c| format!("coalesce(bool_or({}), false)", test(c))),
    );
    let any: Vec<String> = locked.iter().map(|c| test(c)).collect();
    let row = tx
        .query_one(
            &format!(
                "SELECT {} FROM {} WHERE {}",
                select.join(", "),
                t.sql_name(),
                any.join(" OR ")
            ),
            &[],
        )
        .await?;
    let n: i64 = row.get(0);
    let columns = locked
        .iter()
        .enumerate()
        .filter(|(i, _)| row.get::<_, bool>(i + 1))
        .map(|(_, c)| c.to_string())
        .collect();
    Ok((n as u64, columns))
}

/// The transaction's part of turning offline off (§6.4.1).
async fn disable(tx: &Transaction<'_>, t: &Table) -> Result<(), ApiError> {
    let name = t.sql_name();
    let mut sql = String::new();
    for trigger in catalog::SYNC_TRIGGERS {
        sql.push_str(&format!("DROP TRIGGER IF EXISTS {trigger} ON {name};\n"));
    }
    if t.xid_column {
        // Its index goes with it.
        sql.push_str(&format!("ALTER TABLE {name} DROP COLUMN {XID_COLUMN};\n"));
    }
    tx.batch_execute(&sql).await?;
    forget(tx, &t.name).await
}

/// The name of table `table`'s sync index: `hs_sync_<table>`, shortened with a hash when too
/// long (as [`crate::schema::owner_index_name`]).
pub fn sync_index_name(table: &str) -> String {
    let owner = crate::schema::owner_index_name(table);
    format!("hs_sync_{}", &owner["hs_owner_".len()..])
}

/// Offline tables whose sync index is missing or not valid, or with a lock constraint not yet
/// validated.
pub(crate) const SYNC_INDEX_MISSING: &str = "SELECT s.tbl FROM haystash_sync.state s
    WHERE to_regclass(format('public.%I', s.tbl)) IS NOT NULL
      AND (EXISTS (SELECT 1 FROM pg_constraint k
          WHERE k.conrelid = to_regclass(format('public.%I', s.tbl)) AND k.contype = 'c'
            AND NOT k.convalidated AND starts_with(k.conname::text, 'hs_lock_'))
       OR NOT EXISTS (SELECT 1 FROM pg_index i
        JOIN pg_attribute a1 ON a1.attrelid = i.indrelid AND a1.attnum = i.indkey[0]
        JOIN pg_attribute a2 ON a2.attrelid = i.indrelid AND a2.attnum = i.indkey[1]
        WHERE i.indrelid = to_regclass(format('public.%I', s.tbl)) AND i.indisvalid
          AND i.indpred IS NULL AND a1.attname = 'owner' AND a2.attname = '_hs_xid'))
    ORDER BY s.tbl";

/// Validate the `NOT VALID` lock constraints of offline table `table` (§6.4.1): a scan under
/// `SHARE UPDATE EXCLUSIVE`, which lets reads and writes go on. The caller bounds its waits with
/// a session lock timeout.
pub(crate) async fn validate_lock_constraints(
    client: &tokio_postgres::Client,
    table: &str,
) -> Result<(), ApiError> {
    let sql_name = format!("public.{}", quote_ident(table));
    let pending: Vec<String> = client
        .query(
            "SELECT k.conname::text FROM pg_constraint k
             WHERE k.conrelid = to_regclass($1) AND k.contype = 'c' AND NOT k.convalidated
               AND starts_with(k.conname::text, 'hs_lock_')
             ORDER BY 1",
            &[&sql_name],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    for k in pending {
        client
            .batch_execute(&format!(
                "ALTER TABLE {sql_name} VALIDATE CONSTRAINT {}",
                quote_ident(&k)
            ))
            .await?;
    }
    Ok(())
}

/// Build table `table`'s index on `(owner, _hs_xid, <pk>)` `CONCURRENTLY` (§6.4.1), unless a
/// valid one is there; an invalid one left by a failed build is dropped first. The caller bounds
/// its waits with a session lock timeout.
pub(crate) async fn build_sync_index(
    client: &tokio_postgres::Client,
    table: &str,
) -> Result<OwnerIndex, ApiError> {
    validate_lock_constraints(client, table).await?;
    let sql_name = format!("public.{}", quote_ident(table));
    let pk: Option<String> = client
        .query_opt(
            "SELECT a.attname::text FROM pg_index i
             JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
             WHERE i.indrelid = to_regclass($1) AND i.indisprimary AND i.indnatts = 1",
            &[&sql_name],
        )
        .await?
        .map(|r| r.get(0));
    let Some(pk) = pk else {
        return Err(ApiError::conflict(
            "busy",
            "the table has no single-column key",
        ));
    };
    let present: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_index i
               JOIN pg_attribute a1 ON a1.attrelid = i.indrelid AND a1.attnum = i.indkey[0]
               JOIN pg_attribute a2 ON a2.attrelid = i.indrelid AND a2.attnum = i.indkey[1]
               WHERE i.indrelid = to_regclass($1) AND i.indisvalid AND i.indpred IS NULL
                 AND a1.attname = 'owner' AND a2.attname = '_hs_xid')",
            &[&sql_name],
        )
        .await?
        .get(0);
    if present {
        return Ok(OwnerIndex::Present);
    }
    let name = sync_index_name(table);
    let index = format!("public.{}", quote_ident(&name));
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
        Some(false) => {
            tracing::warn!(
                "table {table:?}: a relation named {name:?} already exists, so the server cannot \
                 build the table's sync index and the table is not reported offline. Rename it"
            );
            return Ok(OwnerIndex::NameTaken(name));
        }
    }
    client
        .batch_execute(&format!(
            "CREATE INDEX CONCURRENTLY {} ON {sql_name} (\"owner\", {XID_COLUMN}, {})",
            quote_ident(&name),
            quote_ident(&pk)
        ))
        .await?;
    tracing::info!("table {table:?}: sync index built");
    Ok(OwnerIndex::Built)
}
