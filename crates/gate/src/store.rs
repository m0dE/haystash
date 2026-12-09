//! The Key Gate's storage: a schema (`hs_gate` by default) in the project's own Postgres
//! database, owned by the server's role, with no access for anyone else (`docs/db/SPEC.md` §6).
//!
//! Everything secret in it is sealed under the gate master key, which is never stored here: a
//! copy of the database alone opens nothing.
//!
//! Every read and write of the gate goes through [`Gate::db`], which hands out one connection
//! at a time, in turn. That keeps the guarantees the gate was written with (one writer: the
//! access-log hash chains, a session decided on and acted on under one hold); the server's lock
//! on the database (§4.1) keeps a second server away.

use crate::Gate;
use anyhow::{bail, Context};
use deadpool_postgres::{Object, Pool, PoolError};
use std::ops::{Deref, DerefMut};

pub use deadpool_postgres::GenericClient;

/// The schema version this build reads and writes (`meta.schema_version`).
pub const SCHEMA_VERSION: i64 = 2;

/// The schema the gate uses unless told otherwise.
pub const DEFAULT_SCHEMA: &str = "hs_gate";

/// A database error, as the gate reports it: the Postgres error code and message, never the
/// detail (which can quote values from a row).
#[derive(Debug)]
pub struct DbError {
    pub(crate) kind: DbErrorKind,
    message: String,
}

/// What kind of failure a [`DbError`] is, which decides how it is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbErrorKind {
    /// Anything else the database refused: answered 500.
    Database,
    /// The database did not answer in time, or could not be reached: answered
    /// `503 gate_unavailable`.
    Unavailable,
    /// A row failed its integrity check (changed outside the gate): answered 500, and logged.
    Integrity,
}

impl DbError {
    pub(crate) fn new(kind: DbErrorKind, message: impl Into<String>) -> DbError {
        DbError {
            kind,
            message: message.into(),
        }
    }

    pub fn kind(&self) -> DbErrorKind {
        self.kind
    }
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DbError {}

impl From<tokio_postgres::Error> for DbError {
    fn from(e: tokio_postgres::Error) -> Self {
        let unavailable = match e.as_db_error() {
            // query_canceled (statement_timeout), too_many_connections, admin_shutdown,
            // crash_shutdown, cannot_connect_now.
            Some(db) => matches!(
                db.code().code(),
                "57014" | "53300" | "57P01" | "57P02" | "57P03"
            ),
            // No answer from the server at all: a closed or broken connection.
            None => {
                e.is_closed()
                    || std::error::Error::source(&e).is_some_and(|s| s.is::<std::io::Error>())
            }
        };
        let kind = match unavailable {
            true => DbErrorKind::Unavailable,
            false => DbErrorKind::Database,
        };
        DbError::new(kind, describe(&e))
    }
}

impl From<PoolError> for DbError {
    fn from(e: PoolError) -> Self {
        match e {
            PoolError::Backend(e) => e.into(),
            PoolError::Timeout(_) => DbError::new(
                DbErrorKind::Unavailable,
                "no database connection free in time",
            ),
            other => DbError::new(
                DbErrorKind::Unavailable,
                format!("no database connection: {other}"),
            ),
        }
    }
}

/// A Postgres error without its detail.
pub(crate) fn describe(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(db) => format!("{} ({})", db.message(), db.code().code()),
        None => e.to_string(),
    }
}

/// How long a request waits for its turn at the database and for a connection, unless set
/// otherwise ([`Gate::set_database_wait_ms`]).
pub const DATABASE_WAIT_MS: u64 = 10_000;

/// The longest one statement of the gate may run (`statement_timeout`).
const STATEMENT_TIMEOUT: &str = "15s";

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
    /// the gate's schema alone for as long as it is held. Waiting for the turn and for a
    /// connection is bounded: past the limit the answer is `503 gate_unavailable`.
    pub(crate) async fn db(&self) -> DbResult<Db<'_>> {
        let wait = std::time::Duration::from_millis(
            self.db_wait_ms.load(std::sync::atomic::Ordering::Relaxed),
        );
        let busy = || DbError::new(DbErrorKind::Unavailable, "the Key Gate's database is busy");
        let deadline = tokio::time::Instant::now() + wait;
        let turn = tokio::time::timeout_at(deadline, self.turn.lock())
            .await
            .map_err(|_| busy())?;
        let conn = tokio::time::timeout_at(deadline, self.pool.get())
            .await
            .map_err(|_| busy())??;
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
    if ["public", "haystash", "information_schema"].contains(&schema) || schema.starts_with("pg_") {
        bail!("Key Gate configuration: schema {schema} is reserved; the gate needs a schema of its own (hs_gate)");
    }
    Ok(format!(
        "SET search_path TO {schema}; SET statement_timeout = '{STATEMENT_TIMEOUT}'"
    ))
}

/// Every table of the gate. Integers that were SQLite `INTEGER` are `bigint` (milliseconds,
/// counts), blobs are `bytea`, and the two `AUTOINCREMENT` sequences are identities.
///
/// Protected against SQL access to the database (`integrity`): `mac` is an HMAC, under a key
/// derived from the master key, over the fields of the row that grant power (users, devices,
/// sessions, tickets, policy, wraps) or over an access-log entry's chain hash (events);
/// `sessions.hash` and `tickets.hash` are keyed hashes of the tokens; `users.pw` and
/// `imports.pw` are sealed under the master key (`''` and `'!'` stay as they are: no password,
/// deleted); `invites.code` is a keyed hash of the code.
///
/// `mailbox`, `grants` and `kt` belonged to the removed network product. Nothing writes them
/// any more; they stay so that schema version 2 is unchanged and the move from `gate.db` still
/// copies every table an old file has.
const TABLES: &str = "
CREATE TABLE meta(k text PRIMARY KEY, v text NOT NULL);
CREATE TABLE users(id text PRIMARY KEY, email text UNIQUE NOT NULL, name text NOT NULL, pw text NOT NULL, status text NOT NULL,
  created bigint NOT NULL, sign_pub text NOT NULL, box_pub text NOT NULL, entry text NOT NULL, recovery_wrap text, recovery_secret bytea,
  last_seen bigint, failed_logins bigint NOT NULL DEFAULT 0, locked_until bigint NOT NULL DEFAULT 0, mac bytea);
CREATE TABLE devices(id text PRIMARY KEY, user_id text NOT NULL, name text NOT NULL, sign_pub text NOT NULL, wrap text, secret bytea,
  status text NOT NULL, created bigint NOT NULL, last_unlock bigint, unlocks bigint NOT NULL DEFAULT 0, mac bytea);
CREATE INDEX devices_user ON devices(user_id);
CREATE TABLE sessions(hash bytea PRIMARY KEY, user_id text NOT NULL, created bigint NOT NULL, expires bigint NOT NULL, device_id text, mac bytea);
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
  detail text NOT NULL, at bigint NOT NULL, hash text NOT NULL, mac bytea);
CREATE INDEX events_user ON events(user_id, seq);
CREATE TABLE invites(code text PRIMARY KEY, email text NOT NULL, name text NOT NULL, created bigint NOT NULL, used bigint);
CREATE TABLE policy(k text PRIMARY KEY, v text NOT NULL, mac bytea);
CREATE TABLE kt(idx bigint PRIMARY KEY, user_id text NOT NULL, entry bytea NOT NULL, at bigint NOT NULL);
CREATE TABLE imports(id text PRIMARY KEY, email text UNIQUE NOT NULL, name text, pw text NOT NULL, created bigint NOT NULL, deleted bigint);
CREATE TABLE attempts(email_hash bytea PRIMARY KEY, fails bigint NOT NULL DEFAULT 0, locked_until bigint NOT NULL DEFAULT 0,
  updated bigint NOT NULL DEFAULT 0);
CREATE TABLE manifest(version bigint PRIMARY KEY, claim text NOT NULL, created bigint NOT NULL);
CREATE TABLE tickets(hash bytea PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, expires bigint NOT NULL, created bigint NOT NULL,
  n bigint GENERATED BY DEFAULT AS IDENTITY UNIQUE, mac bytea);
CREATE INDEX tickets_user ON tickets(user_id, kind);
CREATE TABLE wraps(id text PRIMARY KEY, user_id text NOT NULL, kind text NOT NULL, ref text NOT NULL, name text NOT NULL,
  wrap text NOT NULL, secret bytea NOT NULL, created bigint NOT NULL, last_used bigint, mac bytea, UNIQUE(user_id, kind, ref));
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
    check_rights(&tx, schema).await?;
    tx.commit().await.map_err(DbError::from)?;
    // The pool's next user resets the connection; nothing else to undo here.
    Ok(())
}

/// The schema and everything in it belong to the gate's own role, and no other role holds any
/// right on them, now or by default for what is made later: the API roles (and anyone else with
/// SQL access short of the owner or a superuser) can neither read nor change the gate's rows.
async fn check_rights(tx: &impl GenericClient, schema: &str) -> anyhow::Result<()> {
    let owner: bool = tx
        .query_one(
            "SELECT nspowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
               FROM pg_namespace WHERE nspname = $1",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .get(0);
    if !owner {
        bail!("the Key Gate schema {schema} is owned by another role; the server's own role must own it");
    }
    let foreign: Vec<String> = tx
        .query(
            "SELECT c.relname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE n.nspname = $1 AND c.relowner <> (SELECT oid FROM pg_roles WHERE rolname = current_user)",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if !foreign.is_empty() {
        bail!(
            "the Key Gate schema {schema} holds objects another role owns ({}); the server's own role must own them",
            foreign.join(", ")
        );
    }
    // Every grantee of every right on the schema, its tables and sequences, and its functions,
    // other than the owner.
    let granted: Vec<(String, String)> = tx
        .query(
            "WITH me AS (SELECT oid FROM pg_roles WHERE rolname = current_user),
             acls AS (
               SELECT nspname::text AS what, (aclexplode(nspacl)).grantee FROM pg_namespace WHERE nspname = $1
               UNION ALL
               SELECT c.relname::text, (aclexplode(c.relacl)).grantee FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1
               UNION ALL
               SELECT p.proname::text, (aclexplode(p.proacl)).grantee FROM pg_proc p
                 JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1)
             SELECT what, CASE WHEN grantee = 0 THEN 'PUBLIC' ELSE grantee::regrole::text END
               FROM acls WHERE grantee <> (SELECT oid FROM me)",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    if let Some((what, who)) = granted.first() {
        bail!(
            "role {who} holds rights on {what} in the Key Gate schema {schema}; nobody but the \
             server's own role may (REVOKE them)"
        );
    }
    let defaults: Vec<String> = tx
        .query(
            "SELECT DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END
               FROM pg_default_acl d JOIN pg_namespace n ON n.oid = d.defaclnamespace,
                    aclexplode(d.defaclacl) a
               WHERE n.nspname = $1 AND a.grantee <> (SELECT oid FROM pg_roles WHERE rolname = current_user)",
            &[&schema],
        )
        .await
        .map_err(DbError::from)?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if !defaults.is_empty() {
        bail!(
            "default privileges in the Key Gate schema {schema} grant rights to {}; nobody but \
             the server's own role may have any (ALTER DEFAULT PRIVILEGES ... REVOKE)",
            defaults.join(", ")
        );
    }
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
