//! Offline tables (`docs/db/SPEC.md` §6.4): turning a table offline and back, the change feed
//! (`GET /v1/changes/{table}`), its sealed cursor, operation ids for outbox writes, and the
//! hourly maintenance of tombstones and recorded operations. The ping stream is in
//! [`crate::stream`].
//!
//! Row-level security stays the only access rule: the feed runs as `hs_user` with `hs.uid` set,
//! like `GET /v1/rows`, over the table and `haystash_sync.tombstones`.

use crate::access::Access;
use crate::auth::{caller, Caller};
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::data::{self, RequestConn};
use crate::error::ApiError;
use crate::manifest::{schema_guard, SchemaGuard};
use crate::pg::{self, act_as, ApiRoles};
use crate::schema::{
    complete_pending, put_lock_constraint, rebuild_policies, require_lock_constraints,
    widen_lock_constraint,
};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64, Transcript};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::IsolationLevel;

/// The hidden column that records the transaction that last wrote a row (§6.4.1).
pub const XID_COLUMN: &str = "_hs_xid";
/// Items per page of `/v1/changes`: default and most (§6.4.3).
pub const DEFAULT_PAGE: i64 = 500;
pub const MAX_PAGE: i64 = 1000;
/// About how many bytes of rows one page carries (§6.4.3).
pub const PAGE_BYTES: usize = 4 << 20;
/// Recorded operations are kept this long (§6.4.4).
pub const APPLIED_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);
/// Rows fetched from Postgres at a time while a page is filled.
const FETCH: i32 = 50;

/// Offline tables' share of the server state.
pub struct SyncState {
    /// Seals cursors (§6.4.3); derived from the server's own secret.
    cursor_key: [u8; 32],
    /// Open ping streams (§6.4.5).
    pub hub: crate::stream::Hub,
    /// Tests of a restore: the `system_identifier` the server sees instead of the real one.
    #[cfg(feature = "test-hooks")]
    pub fake_system_identifier: std::sync::Mutex<Option<String>>,
}

impl SyncState {
    pub(crate) fn new(master_key: &[u8; 32]) -> SyncState {
        SyncState {
            cursor_key: crypto::hkdf32(master_key, "haystash-db/sync-cursor/v1"),
            hub: crate::stream::Hub::default(),
            #[cfg(feature = "test-hooks")]
            fake_system_identifier: std::sync::Mutex::new(None),
        }
    }
}

// ---- Schema `haystash_sync` ------------------------------------------------------------------

/// Schema `haystash_sync`, its tables, trigger functions, grants and policies (§6.4.2). Run at
/// every start, after the API roles exist; idempotent.
pub(crate) async fn bootstrap(
    client: &mut deadpool_postgres::Object,
    roles: &ApiRoles,
) -> anyhow::Result<()> {
    let tx = client.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (user, anon) = (&roles.user, &roles.anon);
    let uid = "nullif(current_setting('hs.uid', true), '')";
    tx.batch_execute(&format!(
        r#"
CREATE SCHEMA IF NOT EXISTS haystash_sync;
REVOKE ALL ON SCHEMA haystash_sync FROM PUBLIC;
CREATE SEQUENCE IF NOT EXISTS haystash_sync.generation;
CREATE TABLE IF NOT EXISTS haystash_sync.state(
  tbl text PRIMARY KEY,
  generation bigint NOT NULL,
  watermark xid8 NOT NULL DEFAULT '0');
-- The cluster the generation and watermark belong to (a restore elsewhere resets them).
ALTER TABLE haystash_sync.state ADD COLUMN IF NOT EXISTS sid text;
CREATE TABLE IF NOT EXISTS haystash_sync.tombstones(
  tbl text NOT NULL,
  owner text NOT NULL,
  pk text COLLATE "C" NOT NULL,
  xid xid8 NOT NULL,
  deleted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tbl, owner, pk));
CREATE INDEX IF NOT EXISTS tombstones_feed ON haystash_sync.tombstones (tbl, owner, xid, pk);
CREATE INDEX IF NOT EXISTS tombstones_age ON haystash_sync.tombstones (deleted_at);
CREATE TABLE IF NOT EXISTS haystash_sync.applied(
  owner text NOT NULL,
  op text NOT NULL,
  fingerprint text NOT NULL,
  status int2 NOT NULL,
  body text NOT NULL,
  at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (owner, op));
CREATE INDEX IF NOT EXISTS applied_age ON haystash_sync.applied (at);
REVOKE ALL ON ALL TABLES IN SCHEMA haystash_sync FROM PUBLIC, {user}, {anon};
REVOKE ALL ON ALL SEQUENCES IN SCHEMA haystash_sync FROM PUBLIC, {user}, {anon};
REVOKE ALL ON SCHEMA haystash_sync FROM {anon};
ALTER TABLE haystash_sync.tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE haystash_sync.applied ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION haystash_sync.stamp() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  NEW._hs_xid := pg_current_xact_id();
  RETURN NEW;
END $f$;

CREATE OR REPLACE FUNCTION haystash_sync.tombstone() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
DECLARE
  old_row jsonb := to_jsonb(OLD);
BEGIN
  IF old_row ->> 'owner' IS NULL OR old_row ->> TG_ARGV[0] IS NULL THEN
    RETURN NULL;
  END IF;
  INSERT INTO haystash_sync.tombstones AS d (tbl, owner, pk, xid)
  VALUES (TG_TABLE_NAME, old_row ->> 'owner', old_row ->> TG_ARGV[0], pg_current_xact_id())
  ON CONFLICT (tbl, owner, pk) DO UPDATE SET xid = excluded.xid, deleted_at = now();
  RETURN NULL;
END $f$;

CREATE OR REPLACE FUNCTION haystash_sync.truncated() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $f$
BEGIN
  UPDATE haystash_sync.state SET generation = nextval('haystash_sync.generation')
    WHERE tbl = TG_TABLE_NAME;
  DELETE FROM haystash_sync.tombstones WHERE tbl = TG_TABLE_NAME;
  RETURN NULL;
END $f$;

REVOKE ALL ON FUNCTION haystash_sync.stamp(), haystash_sync.tombstone(),
  haystash_sync.truncated() FROM PUBLIC;

GRANT USAGE ON SCHEMA haystash_sync TO {user};
GRANT SELECT ON haystash_sync.tombstones TO {user};
GRANT SELECT, INSERT ON haystash_sync.applied TO {user};
DROP POLICY IF EXISTS hs_owner ON haystash_sync.tombstones;
DROP POLICY IF EXISTS hs_owner_only ON haystash_sync.tombstones;
DROP POLICY IF EXISTS hs_owner ON haystash_sync.applied;
DROP POLICY IF EXISTS hs_owner_only ON haystash_sync.applied;
CREATE POLICY hs_owner ON haystash_sync.tombstones FOR SELECT TO {user}
  USING (owner = {uid});
CREATE POLICY hs_owner_only ON haystash_sync.tombstones AS RESTRICTIVE FOR ALL TO {user}
  USING (owner = {uid}) WITH CHECK (owner = {uid});
CREATE POLICY hs_owner ON haystash_sync.applied FOR ALL TO {user}
  USING (owner = {uid}) WITH CHECK (owner = {uid});
CREATE POLICY hs_owner_only ON haystash_sync.applied AS RESTRICTIVE FOR ALL TO {user}
  USING (owner = {uid}) WITH CHECK (owner = {uid});
"#
    ))
    .await
    .map_err(|e| {
        anyhow::Error::new(e).context("cannot set up schema haystash_sync (offline tables)")
    })?;
    tx.commit().await?;
    Ok(())
}

/// Give table `table` (in `tx`) a new generation, so every cursor on it answers `410` (§6.4.1).
/// Nothing for a table that is not offline.
pub(crate) async fn bump(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
) -> Result<(), ApiError> {
    tx.execute(
        "UPDATE haystash_sync.state SET generation = nextval('haystash_sync.generation')
         WHERE tbl = $1",
        &[&table],
    )
    .await?;
    Ok(())
}

/// Forget table `table`'s offline state and tombstones (it is being dropped).
pub(crate) async fn forget(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
) -> Result<(), ApiError> {
    tx.execute(
        "DELETE FROM haystash_sync.tombstones WHERE tbl = $1",
        &[&table],
    )
    .await?;
    tx.execute("DELETE FROM haystash_sync.state WHERE tbl = $1", &[&table])
        .await?;
    Ok(())
}

// ---- Turning offline on and off ----------------------------------------------------------------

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
    for c in t.locked_columns() {
        let logical = c.logical_type.clone().unwrap_or_else(|| "text".into());
        let state = c.lock.unwrap_or(LockState::Locked);
        if on {
            // Wider than the constraint in place (checked above): no row can fail it, so it is
            // not checked against every row under ACCESS EXCLUSIVE; validated below.
            widen_lock_constraint(&tx, table, &c.name, &logical, state).await?;
        } else {
            // Narrower: checked against every row, so no Offline cell can stay.
            put_lock_constraint(&tx, table, &c.name, &logical, state).await?;
        }
    }
    rebuild_policies(&tx, &st.roles, manifest.as_ref(), table).await?;
    tx.commit().await?;
    st.policy_warned.lock().unwrap().remove(table);
    if on {
        // Validated and built now, bounded; else by the background builder (§6.4.1).
        let built = async {
            conn.batch_execute("SET lock_timeout = '5s'").await?;
            let built = build_sync_index(&conn, table).await;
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
    tracing::info!("table {table:?}: offline {}", if on { "on" } else { "off" });
    Ok(Offline::Done)
}

/// A partitioned table, or a partition, cannot be offline: `CREATE INDEX CONCURRENTLY` fails on
/// a partitioned table, and a partition is not a table of its own to the API. The caller holds a
/// lock on `table`.
async fn refuse_partitions(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
) -> Result<(), ApiError> {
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
async fn enable(tx: &tokio_postgres::Transaction<'_>, t: &Table) -> Result<(), ApiError> {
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
async fn offline_cells(
    tx: &tokio_postgres::Transaction<'_>,
    t: &Table,
) -> Result<(u64, Vec<String>), ApiError> {
    let locked: Vec<&str> = t.locked_columns().map(|c| c.name.as_str()).collect();
    if locked.is_empty() {
        return Ok((0, Vec::new()));
    }
    let test = |c: &str| format!("left({}, 6) = 'hs1.o.'", quote_ident(c));
    let mut select = vec!["count(*)::int8".to_string()];
    select.extend(locked.iter().map(|c| format!("coalesce(bool_or({}), false)", test(c))));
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
async fn disable(tx: &tokio_postgres::Transaction<'_>, t: &Table) -> Result<(), ApiError> {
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
) -> Result<crate::schema::OwnerIndex, ApiError> {
    use crate::schema::OwnerIndex;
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

// ---- The cursor ------------------------------------------------------------------------------

const ROWS: u8 = 0;
const TOMBSTONES: u8 = 1;
const IDLE: u8 = 2;

/// Where a device is in a table's change feed (§6.4.3). Sealed before it leaves the server.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Cursor {
    /// The cluster's `system_identifier`.
    sid: String,
    /// Its timeline.
    tl: i32,
    /// The table's generation.
    g: i64,
    /// Phase: rows, tombstones, or idle (the range `[lo, hi)` is done).
    ph: u8,
    lo: u64,
    hi: u64,
    /// Position inside the phase: the last `(xid, pk)` sent.
    px: Option<u64>,
    pk: Option<String>,
    /// A full sync: rows only, from 0.
    full: bool,
}

fn cursor_aad(project: &str, user: &str, table: &str) -> Vec<u8> {
    let mut t = Transcript::new("haystash-sync-cursor:v1");
    t.str(project).str(user).str(table);
    t.into_bytes()
}

fn seal_cursor(st: &AppState, user: &str, table: &str, c: &Cursor) -> String {
    let plain = serde_json::to_vec(c).expect("a cursor serializes");
    let (iv, ct) = crypto::seal(
        &st.sync.cursor_key,
        &plain,
        &cursor_aad(&st.project, user, table),
    );
    b64(&[&iv[..], &ct].concat())
}

fn open_cursor(st: &AppState, user: &str, table: &str, text: &str) -> Option<Cursor> {
    let raw = unb64(text).ok()?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let iv: [u8; 12] = raw[..12].try_into().ok()?;
    let plain = crypto::open(
        &st.sync.cursor_key,
        &iv,
        &raw[12..],
        &cursor_aad(&st.project, user, table),
    )
    .ok()?;
    serde_json::from_slice(&plain).ok()
}

fn resync() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "resync_required",
        "this cursor can no longer be continued; sync again from the start (no since)",
    )
}

// ---- GET /v1/changes/{table} -------------------------------------------------------------------

pub(crate) async fn changes(
    State(st): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    changes_inner(&st, &name, &headers, &params)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

/// The user a request for offline data comes from (§6.4.3, §6.4.5).
pub(crate) fn session_user(who: &Caller) -> Result<&str, ApiError> {
    match who {
        Caller::User(uid) => Ok(uid),
        Caller::Anon => Err(ApiError::unauthorized("sign in to sync")),
        Caller::Service => Err(ApiError::forbidden(
            "session_required",
            "only a signed-in user syncs offline tables",
        )),
    }
}

async fn changes_inner(
    st: &AppState,
    name: &str,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let uid = session_user(&who)?.to_string();
    let (mut since, mut limit) = (None, DEFAULT_PAGE);
    for (k, v) in params {
        match k.as_str() {
            "since" => since = Some(v.clone()),
            "limit" => {
                limit = v
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        ApiError::bad("invalid_query", "limit must be a whole number above 0")
                    })?
                    .min(MAX_PAGE)
            }
            _ => {
                return Err(ApiError::bad(
                    "invalid_query",
                    "the change feed takes since and limit only",
                ))
            }
        }
    }
    let mut guard = RequestConn::get(st).await?;
    let page = match reset_if_restored(st, guard.conn(), name).await {
        Ok(()) => page_in(st, guard.conn(), &who, &uid, name, since.as_deref(), limit).await,
        Err(e) => Err(e),
    };
    drop(guard.done());
    let page = page?;
    Ok((
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        page,
    )
        .into_response())
}

/// The `system_identifier` of the cluster as the server sees it (a test can fake a restore).
fn fake_sid(st: &AppState) -> Option<String> {
    #[cfg(feature = "test-hooks")]
    if let Some(fake) = st.sync.fake_system_identifier.lock().unwrap().clone() {
        return Some(fake);
    }
    let _ = st;
    None
}

/// The current timeline: from the name of the WAL file being written, which changes at
/// promotion (`pg_control_checkpoint()` only after the next checkpoint); on a standby, from the
/// last checkpoint.
const TIMELINE_SQL: &str = "CASE WHEN pg_is_in_recovery()
      THEN (SELECT timeline_id FROM pg_control_checkpoint())
      ELSE ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::int END";

/// Table `name`'s generation and watermark belong to this cluster (§6.4.3). `haystash_sync.state`
/// is ordinary data: a dump restored into another cluster brings back a watermark from that
/// cluster's transaction counter, possibly above every cursor this one will ever make (endless
/// `410`s). So when the stored `system_identifier` is not this cluster's, or the watermark is
/// above the current `pg_snapshot_xmax` (impossible here), the table gets a new generation, a
/// watermark of 0 and no tombstones (every device syncs it in full again). A state written before
/// `sid` existed just records it.
async fn reset_if_restored(
    st: &AppState,
    conn: &deadpool_postgres::Object,
    name: &str,
) -> Result<(), ApiError> {
    let fake = fake_sid(st);
    let reset = conn
        .query(
            "WITH cur AS (
               SELECT coalesce($2::text, (SELECT system_identifier::text FROM pg_control_system()))
                        AS sid,
                      pg_snapshot_xmax(pg_current_snapshot()) AS xmax),
             old AS (
               SELECT s.tbl, (s.sid IS NOT NULL OR s.watermark > cur.xmax) AS reset
               FROM haystash_sync.state s, cur
               WHERE s.tbl = $1 AND (s.sid IS DISTINCT FROM cur.sid OR s.watermark > cur.xmax)
               FOR UPDATE OF s),
             fixed AS (
               UPDATE haystash_sync.state s SET
                 sid = cur.sid,
                 generation = CASE WHEN old.reset THEN nextval('haystash_sync.generation')
                                   ELSE s.generation END,
                 watermark = CASE WHEN old.reset THEN '0'::xid8 ELSE s.watermark END
               FROM cur, old WHERE s.tbl = old.tbl
               RETURNING old.reset),
             gone AS (
               DELETE FROM haystash_sync.tombstones d
               WHERE d.tbl = $1 AND EXISTS (SELECT 1 FROM fixed WHERE fixed.reset))
             SELECT reset FROM fixed",
            &[&name, &fake],
        )
        .await?;
    if reset.iter().any(|r| r.get::<_, bool>(0)) {
        tracing::warn!(
            "table {name:?}: its offline state came from another cluster (a restore) or is ahead              of this one's transactions; new generation, every device syncs it in full again"
        );
    }
    Ok(())
}

/// One page, in one `REPEATABLE READ` transaction (§6.4.3).
async fn page_in(
    st: &AppState,
    conn: &mut deadpool_postgres::Object,
    who: &Caller,
    uid: &str,
    name: &str,
    since: Option<&str>,
    limit: i64,
) -> Result<String, ApiError> {
    let tx = conn
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let t = data::reachable(st, &tx, who, name, false).await?;
    let missing = || ApiError::not_found(format!("no offline table named {name:?}"));
    if !t.offline_ready() || t.access != Access::Owner {
        return Err(missing());
    }
    let pk = t.single_pk().ok_or_else(missing)?.to_string();
    let now = tx
        .query_one(
            &format!(
                "SELECT s.system_identifier::text, {TIMELINE_SQL},
                    pg_snapshot_xmin(pg_current_snapshot())::text,
                    pg_snapshot_xmax(pg_current_snapshot())::text,
                    st.generation, st.watermark::text
             FROM pg_control_system() s
             LEFT JOIN haystash_sync.state st ON st.tbl = $1"
            ),
            &[&name],
        )
        .await?;
    let sid: String = fake_sid(st).unwrap_or_else(|| now.get(0));
    let tl: i32 = now.get(1);
    let xid = |i: usize| -> Result<u64, ApiError> {
        now.get::<_, Option<String>>(i)
            .unwrap_or_else(|| "0".into())
            .parse()
            .map_err(ApiError::internal)
    };
    let (h, xmax, watermark) = (xid(2)?, xid(3)?, xid(5)?);
    let generation: i64 = now.get::<_, Option<i64>>(4).ok_or_else(missing)?;
    let mut c = match since {
        None => Cursor {
            sid,
            tl,
            g: generation,
            ph: ROWS,
            lo: 0,
            hi: h,
            px: None,
            pk: None,
            full: true,
        },
        Some(text) => {
            let c = open_cursor(st, uid, name, text).ok_or_else(resync)?;
            if c.sid != sid || c.tl != tl || c.g != generation || c.hi > xmax {
                return Err(resync());
            }
            let c = if c.ph == IDLE {
                if h < c.hi {
                    return Err(resync());
                }
                Cursor {
                    ph: ROWS,
                    lo: c.hi,
                    hi: h,
                    px: None,
                    pk: None,
                    full: false,
                    ..c
                }
            } else {
                c
            };
            if !c.full && c.lo < watermark {
                return Err(resync());
            }
            c
        }
    };
    act_as(&tx, &st.roles, who, st.cfg.statement_timeout).await?;
    let (mut rows, mut deleted) = (Vec::new(), Vec::<String>::new());
    let (mut items, mut bytes) = (0i64, 0usize);
    let full_page = |items: i64, bytes: usize| items >= limit || bytes >= PAGE_BYTES;
    while c.ph != IDLE && !full_page(items, bytes) {
        let want = limit - items;
        let mut sql = crate::query::Sql::default();
        let lo = sql.bind(crate::query::Param::Text(c.lo.to_string()));
        let hi = sql.bind(crate::query::Param::Text(c.hi.to_string()));
        let n = sql.bind(crate::query::Param::Int(want + 1));
        let pkq = quote_ident(&pk);
        if c.ph == ROWS {
            let after = match (c.px, &c.pk) {
                (Some(px), Some(key)) => {
                    let px = sql.bind(crate::query::Param::Text(px.to_string()));
                    let key = sql.bind(crate::query::Param::Text(key.clone()));
                    format!(
                        "t.{XID_COLUMN} >= {lo}::text::xid8 AND \
                         (t.{XID_COLUMN}, t.{pkq}) > ({px}::text::xid8, {key}::text::uuid)"
                    )
                }
                _ => format!("t.{XID_COLUMN} >= {lo}::text::xid8"),
            };
            let r = t.row_alias();
            // A full sync takes every row there is now, also those written after `h` (the
            // range after it brings them again, and whatever changed meanwhile).
            let below = if c.full {
                format!("{hi}::text::xid8 IS NOT NULL")
            } else {
                format!("t.{XID_COLUMN} < {hi}::text::xid8")
            };
            sql.text = format!(
                "SELECT t.{XID_COLUMN}::text, t.{pkq}::text,
                        (SELECT to_json({r})::text FROM (SELECT {star}) AS {r})
                 FROM {table} AS t
                 WHERE t.\"owner\" = nullif(current_setting('hs.uid', true), '')
                   AND {below} AND {after}
                 ORDER BY t.{XID_COLUMN}, t.{pkq} LIMIT {n}::int8",
                star = t.star("t"),
                table = t.sql_name(),
            );
        } else {
            let tbl = sql.bind(crate::query::Param::Text(name.to_string()));
            let after = match (c.px, &c.pk) {
                (Some(px), Some(key)) => {
                    let px = sql.bind(crate::query::Param::Text(px.to_string()));
                    let key = sql.bind(crate::query::Param::Text(key.clone()));
                    format!(
                        "d.xid >= {lo}::text::xid8 AND (d.xid, d.pk) > ({px}::text::xid8, {key}::text)"
                    )
                }
                _ => format!("d.xid >= {lo}::text::xid8"),
            };
            // A key that exists again as this user's row is not deleted. The owner test is
            // explicit, not left to row-level security: a key moved to another owner is deleted
            // for this one.
            sql.text = format!(
                "SELECT d.xid::text, d.pk, NULL::text FROM haystash_sync.tombstones d
                 WHERE d.tbl = {tbl} AND d.owner = nullif(current_setting('hs.uid', true), '')
                   AND d.xid < {hi}::text::xid8 AND {after}
                   AND NOT EXISTS (SELECT 1 FROM {table} AS t WHERE t.{pkq} = d.pk::uuid
                     AND t.\"owner\" = d.owner)
                 ORDER BY d.xid, d.pk LIMIT {n}::int8",
                table = t.sql_name(),
            );
        }
        let portal = tx.bind(&sql.text, &sql.refs()).await?;
        let mut fetched = 0i64;
        let mut stopped = false;
        'fetch: loop {
            let batch = tx.query_portal(&portal, FETCH).await?;
            if batch.is_empty() {
                break;
            }
            for row in batch {
                if fetched == want || full_page(items, bytes) {
                    stopped = true;
                    break 'fetch;
                }
                fetched += 1;
                let x: String = row.get(0);
                let key: String = row.get(1);
                if c.ph == ROWS {
                    let text: String = row.get(2);
                    bytes += text.len() + 1;
                    rows.push(text);
                } else {
                    bytes += key.len() + 3;
                    deleted.push(key.clone());
                }
                items += 1;
                c.px = Some(x.parse().map_err(ApiError::internal)?);
                c.pk = Some(key);
            }
        }
        if !stopped && fetched <= want {
            // The phase is done.
            c.ph = if c.ph == ROWS && !c.full {
                TOMBSTONES
            } else {
                IDLE
            };
            c.px = None;
            c.pk = None;
        }
    }
    tx.commit().await?;
    let more = c.ph != IDLE;
    let cursor = seal_cursor(st, uid, name, &c);
    Ok(format!(
        "{{\"rows\":[{}],\"deleted\":{},\"cursor\":{},\"more\":{more},\"full\":{}}}",
        rows.join(","),
        serde_json::to_string(&deleted).map_err(ApiError::internal)?,
        serde_json::to_string(&cursor).map_err(ApiError::internal)?,
        c.full
    ))
}

// ---- Operation ids (§6.4.4) ------------------------------------------------------------------

/// The `x-haystash-op` header.
pub const OP_HEADER: &str = "x-haystash-op";
/// Set on an answer replayed from `haystash_sync.applied`.
pub const REPLAYED_HEADER: &str = "x-haystash-replayed";

/// An outbox operation: its id and the fingerprint of its request.
#[derive(Clone, Debug)]
pub(crate) struct Op {
    pub id: String,
    pub fingerprint: String,
}

/// The operation id of a request, if any: 1 to 64 of `A-Z a-z 0-9 _ -`, from a session caller
/// only (`400 invalid_op` otherwise).
pub(crate) fn op_id(headers: &HeaderMap, who: &Caller) -> Result<Option<String>, ApiError> {
    let Some(v) = headers.get(OP_HEADER) else {
        return Ok(None);
    };
    let bad = |m: &str| ApiError::bad("invalid_op", m.to_string());
    let id = v.to_str().map_err(|_| bad("x-haystash-op is not text"))?;
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return Err(bad(
            "x-haystash-op must be 1 to 64 characters from A-Z, a-z, 0-9, _ and -",
        ));
    }
    if !matches!(who, Caller::User(_)) {
        return Err(bad("only a signed-in user's writes carry x-haystash-op"));
    }
    Ok(Some(id.to_string()))
}

/// The fingerprint of a write: method, table, query parameters and body.
pub(crate) fn fingerprint(
    method: &str,
    table: &str,
    params: &[(String, String)],
    body: &str,
) -> String {
    let mut t = Transcript::new("haystash-op:v1");
    t.str(method).str(table);
    for (k, v) in params {
        t.str(k).str(v);
    }
    t.str(body);
    haystash_core::locked::cell_digest(&b64(&t.into_bytes()))
}

/// The recorded outcome of `op` for the user `hs.uid` names, inside a transaction acting as
/// that user (§6.4.4). Concurrent requests with one id take turns (an advisory lock until the
/// transaction ends). `409 op_reused` when the id was used for another request.
pub(crate) async fn recorded(
    tx: &tokio_postgres::Transaction<'_>,
    uid: &str,
    op: &Op,
) -> Result<Option<(StatusCode, String)>, ApiError> {
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 7243))",
        &[&format!("hs-op/{uid}/{}", op.id)],
    )
    .await?;
    let row = tx
        .query_opt(
            "SELECT fingerprint, status, body FROM haystash_sync.applied WHERE owner = $1 AND op = $2",
            &[&uid, &op.id],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let fp: String = row.get(0);
    if fp != op.fingerprint {
        return Err(ApiError::conflict(
            "op_reused",
            "this operation id was already used for a different request",
        ));
    }
    let status: i16 = row.get(1);
    Ok(Some((
        StatusCode::from_u16(status as u16).map_err(ApiError::internal)?,
        row.get(2),
    )))
}

/// Record the outcome of `op` in the same transaction as its write: its status, and for an
/// error its body. The rows of a success are not kept (no copy of row data outlives the row in
/// `haystash_sync.applied`); a replay answers `{"rows": []}` with the original status.
pub(crate) async fn record(
    tx: &tokio_postgres::Transaction<'_>,
    uid: &str,
    op: &Op,
    status: StatusCode,
    body: &str,
) -> Result<(), ApiError> {
    let body = if status.is_success() {
        "{\"rows\":[]}"
    } else {
        body
    };
    tx.execute(
        "INSERT INTO haystash_sync.applied (owner, op, fingerprint, status, body)
         VALUES ($1, $2, $3, $4, $5)",
        &[
            &uid,
            &op.id,
            &op.fingerprint,
            &(status.as_u16() as i16),
            &body,
        ],
    )
    .await?;
    Ok(())
}

/// A replayed answer.
pub(crate) fn replay(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::HeaderName::from_static(REPLAYED_HEADER), "1"),
        ],
        body,
    )
        .into_response()
}

/// `404 row_gone` (§6.4.4).
pub(crate) fn row_gone() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "row_gone",
        "no row matched: it was deleted or never existed",
    )
}

// ---- Maintenance -----------------------------------------------------------------------------

/// What one maintenance pass removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Maintained {
    pub tombstones_expired: u64,
    pub tombstones_of_deleted_accounts: u64,
    pub applied_removed: u64,
}

/// One maintenance pass (§6.4.3): tombstones older than the retention (raising each table's
/// watermark above the newest xid removed), recorded operations older than 30 days, tombstones
/// and recorded operations of deleted accounts, and tombstones of tables no longer offline.
pub async fn maintain(st: &AppState) -> Result<Maintained, ApiError> {
    let mut out = Maintained::default();
    let retention = st.cfg.tombstone_retention;
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let secs = retention.as_secs_f64();
    let expired = tx
        .query(
            "WITH gone AS (
               DELETE FROM haystash_sync.tombstones
               WHERE deleted_at < now() - make_interval(secs => $1)
               RETURNING tbl, xid)
             SELECT tbl, max(xid)::text, count(*)::int8 FROM gone GROUP BY tbl",
            &[&secs],
        )
        .await?;
    for row in &expired {
        let (tbl, max, n): (String, String, i64) = (row.get(0), row.get(1), row.get(2));
        tx.execute(
            "UPDATE haystash_sync.state
             SET watermark = greatest(watermark, ($2::text::numeric + 1)::text::xid8)
             WHERE tbl = $1",
            &[&tbl, &max],
        )
        .await?;
        out.tombstones_expired += n as u64;
    }
    let orphans = tx
        .execute(
            "DELETE FROM haystash_sync.tombstones d
             WHERE NOT EXISTS (SELECT 1 FROM haystash_sync.state s WHERE s.tbl = d.tbl)",
            &[],
        )
        .await?;
    out.tombstones_expired += orphans;
    let applied_secs = APPLIED_RETENTION.as_secs_f64();
    out.applied_removed += tx
        .execute(
            "DELETE FROM haystash_sync.applied WHERE at < now() - make_interval(secs => $1)",
            &[&applied_secs],
        )
        .await?;
    tx.commit().await?;
    // Deleted accounts: their tombstones and recorded operations go.
    let owners: Vec<String> = conn
        .query(
            "SELECT owner FROM haystash_sync.tombstones
             UNION SELECT owner FROM haystash_sync.applied",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut deleted = Vec::new();
    for o in owners {
        if st.gate.account_state(&o).await == haystash_gate::AccountState::Deleted {
            deleted.push(o);
        }
    }
    if !deleted.is_empty() {
        out.tombstones_of_deleted_accounts = conn
            .execute(
                "DELETE FROM haystash_sync.tombstones WHERE owner = ANY ($1)",
                &[&deleted],
            )
            .await?;
        out.applied_removed += conn
            .execute(
                "DELETE FROM haystash_sync.applied WHERE owner = ANY ($1)",
                &[&deleted],
            )
            .await?;
    }
    Ok(out)
}

/// How often the maintenance pass runs.
const MAINTENANCE_EVERY: Duration = Duration::from_secs(3600);

/// The maintenance task: a pass at start and every hour, until `stop`.
pub(crate) async fn maintenance(st: Arc<AppState>, mut stop: tokio::sync::watch::Receiver<bool>) {
    loop {
        if let Err(e) = maintain(&st).await {
            tracing::warn!("offline tables: maintenance pass failed: {}", e.message);
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            () = tokio::time::sleep(MAINTENANCE_EVERY) => {}
        }
    }
}

/// `sync_lag` of `GET /admin/overview` (§6.4.2).
pub(crate) async fn lag(
    tx: &tokio_postgres::Transaction<'_>,
) -> Result<serde_json::Value, ApiError> {
    let row = tx
        .query_one(
            "SELECT (pg_snapshot_xmax(s)::text::numeric - pg_snapshot_xmin(s)::text::numeric)::int8,
                    (SELECT extract(epoch FROM now() - min(a.xact_start))::float8
                     FROM pg_stat_activity a
                     WHERE a.xact_start IS NOT NULL AND a.pid <> pg_backend_pid()
                       AND (a.backend_xid IS NOT NULL OR a.backend_xmin IS NOT NULL))
             FROM pg_current_snapshot() s",
            &[],
        )
        .await?;
    let (xids, secs): (i64, Option<f64>) = (row.get(0), row.get(1));
    Ok(serde_json::json!({ "xids": xids, "oldest_transaction_seconds": secs }))
}
