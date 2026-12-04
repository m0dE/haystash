//! The Key Gate's storage: a schema (`hs_gate` by default) in the project's own Postgres
//! database, owned by the server's role, with no access for anyone else (`docs/db/SPEC.md` §6).
//!
//! Everything secret in it is sealed under the gate master key, which is never stored here: a
//! copy of the database alone opens nothing.
//!
//! Every read and write of the gate goes through [`Gate::db`], which hands out one connection
//! at a time, in turn. That keeps the guarantees the gate was written with (one writer: the
//! access-log hash chains, the key-transparency log's indexes, a session decided on and acted
//! on under one hold); the server's lock on the database (§4.1) keeps a second server away.

use crate::Gate;
use anyhow::{bail, Context};
use deadpool_postgres::{Object, Pool, PoolError};
use std::ops::{Deref, DerefMut};

pub use deadpool_postgres::GenericClient;

/// The schema version this build reads and writes (`meta.schema_version`).
pub const SCHEMA_VERSION: i64 = 1;

/// The schema the gate uses unless told otherwise.
pub const DEFAULT_SCHEMA: &str = "hs_gate";

/// A database error, as the gate reports it: the Postgres error code and message, never the
/// detail (which can quote values from a row).
#[derive(Debug)]
pub struct DbError(pub String);

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DbError {}

impl From<tokio_postgres::Error> for DbError {
    fn from(e: tokio_postgres::Error) -> Self {
        DbError(describe(&e))
    }
}

impl From<PoolError> for DbError {
    fn from(e: PoolError) -> Self {
        DbError(match e {
            PoolError::Backend(e) => describe(&e),
            PoolError::Timeout(_) => "no database connection free in time".into(),
            other => format!("no database connection: {other}"),
        })
    }
}

/// A Postgres error without its detail.
pub(crate) fn describe(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!("{} ({})", db.message(), db.code().code()),
        None => e.to_string(),
    }
}

pub type DbResult<T> = Result<T, DbError>;

/// The gate's hold of the database: one connection, its turn, and the schema on its path.
pub(crate) struct Db<'a> {
    _turn: tokio::sync::MutexGuard<'a, ()>,
    conn: Object,
}

impl Deref for Db<'_> {
    type Target = Object;
    fn deref(&self) -> &Object {
        &self.conn
    }
}

impl DerefMut for Db<'_> {
    fn deref_mut(&mut self) -> &mut Object {
        &mut self.conn
    }
}

impl Gate {
    /// The database, in turn (see the module documentation). The connection's `search_path` is
    /// the gate's schema alone for as long as it is held.
    pub(crate) async fn db(&self) -> DbResult<Db<'_>> {
        let turn = self.turn.lock().await;
        let conn = self.pool.get().await?;
        conn.batch_execute(&self.search_path).await?;
        Ok(Db { _turn: turn, conn })
    }
}

/// `SET search_path` for `schema`, once it is known to be a plain lower-case name.
pub(crate) fn search_path(schema: &str) -> anyhow::Result<String> {
    let ok = !schema.is_empty()
        && schema.len() <= 63
        && schema
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && schema
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        bail!("Key Gate configuration: schema must be a lower-case name of letters, digits and _");
    }
    Ok(format!("SET search_path TO {schema}"))
}

/// Every table of the gate. Integers that were SQLite `INTEGER` are `bigint` (milliseconds,
/// counts), blobs are `bytea`, and the two `AUTOINCREMENT` sequences are identities.
const TABLES: &str = "
CREATE TABLE meta(k text PRIMARY KEY, v text NOT NULL);
CREATE TABLE users(id text PRIMARY KEY, email text UNIQUE NOT NULL, name text NOT NULL, pw text NOT NULL, status text NOT NULL,
  created bigint NOT NULL, sign_pub text NOT NULL, box_pub text NOT NULL, entry text NOT NULL, recovery_wrap text, recovery_secret bytea,
  last_seen bigint, failed_logins bigint NOT NULL DEFAULT 0, locked_until bigint NOT NULL DEFAULT 0);
CREATE TABLE devices(id text PRIMARY KEY, user_id text NOT NULL, name text NOT NULL, sign_pub text NOT NULL, wrap text, secret bytea,
  status text NOT NULL, created bigint NOT NULL, last_unlock bigint, unlocks bigint NOT NULL DEFAULT 0);
CREATE INDEX devices_user ON devices(user_id);
CREATE TABLE sessions(hash bytea PRIMARY KEY, user_id text NOT NULL, created bigint NOT NULL, expires bigint NOT NULL, device_id text);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_device ON sessions(device_id);
CREATE TABLE pending(id text PRIMARY KEY, user_id text NOT NULL, name text NOT NULL, sign_pub text NOT NULL, box_pub text NOT NULL,
  code text NOT NULL, sealed text, status text NOT NULL, created bigint NOT NULL);
CREATE TABLE mailbox(seq bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, to_user text NOT NULL, from_user text NOT NULL, kind text NOT NULL,
  blob text NOT NULL, created bigint NOT NULL);
CREATE INDEX mailbox_to ON mailbox(to_user, seq);
CREATE TABLE grants(id text PRIMARY KEY, user_id text NOT NULL, grantee text NOT NULL, label text NOT NULL, stream text NOT NULL, sealed text NOT NULL,
  expires bigint NOT NULL, revoked bigint, created bigint NOT NULL, uses bigint NOT NULL DEFAULT 0);
CREATE TABLE events(seq bigint GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, risk text NOT NULL,
  detail text NOT NULL, at bigint NOT NULL, hash text NOT NULL);
CREATE INDEX events_user ON events(user_id, seq);
CREATE TABLE invites(code text PRIMARY KEY, email text NOT NULL, name text NOT NULL, created bigint NOT NULL, used bigint);
CREATE TABLE policy(k text PRIMARY KEY, v text NOT NULL);
CREATE TABLE kt(idx bigint PRIMARY KEY, user_id text NOT NULL, entry bytea NOT NULL, at bigint NOT NULL);
CREATE TABLE imports(id text PRIMARY KEY, email text UNIQUE NOT NULL, name text, pw text NOT NULL, created bigint NOT NULL, deleted bigint);
CREATE TABLE attempts(email_hash bytea PRIMARY KEY, fails bigint NOT NULL DEFAULT 0, locked_until bigint NOT NULL DEFAULT 0,
  updated bigint NOT NULL DEFAULT 0);
CREATE TABLE manifest(version bigint PRIMARY KEY, claim text NOT NULL, created bigint NOT NULL);
CREATE TABLE tickets(hash bytea PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, expires bigint NOT NULL, created bigint NOT NULL,
  n bigint GENERATED BY DEFAULT AS IDENTITY UNIQUE);
CREATE INDEX tickets_user ON tickets(user_id, kind);
CREATE TABLE wraps(id text PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, ref text NOT NULL, name text NOT NULL,
  wrap text NOT NULL, secret bytea NOT NULL, created bigint NOT NULL, last_used bigint, UNIQUE(user_id, kind, ref));
";

/// The gate's data tables, in the order the migration from `gate.db` copies them.
pub const DATA_TABLES: [&str; 15] = [
    "users", "devices", "sessions", "pending", "mailbox", "grants", "events", "invites", "policy",
    "kt", "imports", "attempts", "manifest", "tickets", "wraps",
];

/// Make the schema and its tables if they are not there, or check that the ones there are this
/// build's (the version in `meta`), in one transaction. Nobody but the owner may use the
/// schema: `PUBLIC` loses every right on it and its tables, so the API roles cannot read it.
pub(crate) async fn prepare(pool: &Pool, schema: &str) -> anyhow::Result<()> {
    let mut conn = pool.get().await.map_err(DbError::from)?;
    let tx = conn.transaction().await.map_err(DbError::from)?;
    // Two starts at once (tests) wait for each other here.
    tx.batch_execute("SELECT pg_advisory_xact_lock(7071, 1)")
        .await
        .map_err(DbError::from)?;
    tx.batch_execute(&format!(
        "CREATE SCHEMA IF NOT EXISTS {schema}; {}",
        search_path(schema)?
    ))
    .await
    .map_err(DbError::from)?;
    let tables: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM pg_tables WHERE schemaname=$1",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .get(0);
    let has_meta: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_tables WHERE schemaname=$1 AND tablename='meta')",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .get(0);
    if !has_meta {
        if tables > 0 {
            bail!("the Key Gate schema {schema} holds tables this build did not make; it will not use it");
        }
        tx.batch_execute(TABLES).await.map_err(DbError::from)?;
        tx.execute(
            "INSERT INTO meta(k, v) VALUES('schema_version', $1)",
            &[&SCHEMA_VERSION.to_string()],
        )
        .await
        .map_err(DbError::from)?;
    } else {
        let found: Option<String> = tx
            .query_opt("SELECT v FROM meta WHERE k='schema_version'", &[])
            .await
            .map_err(DbError::from)?
            .map(|r| r.get(0));
        if found.as_deref() != Some(SCHEMA_VERSION.to_string().as_str()) {
            bail!(
                "the Key Gate schema {schema} is version {}, this build needs version {SCHEMA_VERSION}",
                found.as_deref().unwrap_or("(none)")
            );
        }
    }
    tx.batch_execute(&format!(
        "REVOKE ALL ON SCHEMA {schema} FROM PUBLIC;
         REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM PUBLIC;
         REVOKE ALL ON ALL SEQUENCES IN SCHEMA {schema} FROM PUBLIC;"
    ))
    .await
    .map_err(DbError::from)?;
    tx.commit().await.map_err(DbError::from)?;
    // The pool's next user resets the connection; nothing else to undo here.
    Ok(())
}

/// The rows of `table`, for counts in tests and the migration.
pub(crate) async fn count(db: &impl GenericClient, table: &str) -> DbResult<i64> {
    Ok(db
        .query_one(&format!("SELECT COUNT(*) FROM {table}"), &[])
        .await?
        .get(0))
}

/// Read `meta.k`.
pub(crate) async fn meta(db: &impl GenericClient, k: &str) -> DbResult<Option<String>> {
    Ok(db
        .query_opt("SELECT v FROM meta WHERE k=$1", &[&k])
        .await?
        .map(|r| r.get(0)))
}

/// A pool on `database_url` for the gate alone (no TLS: for tests and local tools; a server
/// builds its pool with its own TLS settings).
pub fn plain_pool(database_url: &str, size: usize) -> anyhow::Result<Pool> {
    let cfg: tokio_postgres::Config = database_url
        .parse()
        .ok()
        .context("not a valid Postgres connection string")?;
    let mgr = deadpool_postgres::Manager::from_config(
        cfg,
        tokio_postgres::NoTls,
        deadpool_postgres::ManagerConfig {
            recycling_method: deadpool_postgres::RecyclingMethod::Clean,
        },
    );
    Pool::builder(mgr)
        .max_size(size)
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .wait_timeout(Some(std::time::Duration::from_secs(10)))
        .create_timeout(Some(std::time::Duration::from_secs(10)))
        .build()
        .context("cannot build the Key Gate's connection pool")
}
