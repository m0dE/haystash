//! Schema `haystash_sync` (§6.4.2), and the per-table state kept in it.

use crate::error::ApiError;
use crate::pg::{self, ApiRoles};
use tokio_postgres::Transaction;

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
pub(crate) async fn bump(tx: &Transaction<'_>, table: &str) -> Result<(), ApiError> {
    tx.execute(
        "UPDATE haystash_sync.state SET generation = nextval('haystash_sync.generation')
         WHERE tbl = $1",
        &[&table],
    )
    .await?;
    Ok(())
}

/// Forget table `table`'s offline state and tombstones (it is being dropped).
pub(crate) async fn forget(tx: &Transaction<'_>, table: &str) -> Result<(), ApiError> {
    tx.execute(
        "DELETE FROM haystash_sync.tombstones WHERE tbl = $1",
        &[&table],
    )
    .await?;
    tx.execute("DELETE FROM haystash_sync.state WHERE tbl = $1", &[&table])
        .await?;
    Ok(())
}
