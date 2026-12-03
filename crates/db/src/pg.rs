//! Postgres: the pool, the startup bootstrap (`docs/db/SPEC.md` §4.1, §4.2) and the per-request
//! transaction setup.

use crate::auth::Caller;
use crate::error::ApiError;
use anyhow::{bail, Context};
use axum::http::StatusCode;
use deadpool_postgres::{
    Manager, ManagerConfig, Object, Pool, PoolError, RecyclingMethod, Runtime,
};
use haystash_core::crypto;
use haystash_core::encoding::base32;
use std::time::Duration;
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::{NoTls, Transaction};

const POOL_SIZE: usize = 16;
/// How long a request waits for a connection before `503 busy` (§6).
pub const POOL_WAIT: Duration = Duration::from_secs(5);
/// How long schema changes wait for a table lock before giving up (`409 busy`, or a startup
/// error naming the table).
pub const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '5s'";
/// How long the reset of a returned connection may take before the connection is thrown away
/// and another one used, so a connection still draining an abandoned query holds up no one.
const RECYCLE_TIMEOUT: Duration = Duration::from_secs(2);

/// A pool whose connections are reset (`RESET ALL`, `SET SESSION AUTHORIZATION DEFAULT`, …)
/// every time they are handed out, so no role or `hs.uid` ever outlives its transaction. A
/// reset that takes longer than `RECYCLE_TIMEOUT` discards the connection.
pub fn pool(database_url: &str) -> anyhow::Result<Pool> {
    let (mode, rest) = crate::tls::split(database_url)?;
    // The parser's own message can quote part of the string, password included: not shown.
    let mut cfg: tokio_postgres::Config = rest.parse().map_err(|_| {
        anyhow::anyhow!(
            "DATABASE_URL is not a valid Postgres connection string (its text is not shown, as it may hold a password)"
        )
    })?;
    let manager = ManagerConfig {
        recycling_method: RecyclingMethod::Clean,
    };
    let mgr = match mode {
        crate::tls::Mode::Plain => Manager::from_config(cfg, NoTls, manager),
        crate::tls::Mode::Verified { root_file } => {
            let (tls, source) = crate::tls::MakeRustls::new(root_file.as_deref())?;
            tracing::info!(
                "Postgres connections use TLS; certificates are checked against {source}"
            );
            cfg.ssl_mode(SslMode::Require);
            Manager::from_config(cfg, tls, manager)
        }
    };
    Pool::builder(mgr)
        .max_size(POOL_SIZE)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(POOL_WAIT))
        .create_timeout(Some(Duration::from_secs(10)))
        .recycle_timeout(Some(RECYCLE_TIMEOUT))
        .build()
        .context("cannot build the connection pool")
}

/// Where `database_url` points, as `host:port` (several joined with `,`), never more: for
/// messages while waiting for Postgres.
pub fn target(database_url: &str) -> String {
    use tokio_postgres::config::Host;
    let Ok(cfg) = crate::tls::split(database_url)
        .ok()
        .map(|(_, rest)| rest)
        .unwrap_or_default()
        .parse::<tokio_postgres::Config>()
    else {
        return "the database".into();
    };
    let ports = cfg.get_ports();
    let hosts: Vec<String> = cfg
        .get_hosts()
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let port = ports.get(i).or(ports.first()).copied().unwrap_or(5432);
            match h {
                Host::Tcp(h) => format!("{h}:{port}"),
                #[cfg(unix)]
                Host::Unix(p) => format!("{}:{port}", p.display()),
            }
        })
        .collect();
    if hosts.is_empty() {
        format!("localhost:{}", ports.first().copied().unwrap_or(5432))
    } else {
        hosts.join(",")
    }
}

/// Whether a failed first connection is worth retrying: Postgres not reachable yet (refused,
/// reset, timed out, name not resolvable yet), or still starting up. A refused login, a missing
/// database, or a TLS failure (an untrusted certificate, a server without TLS) is not.
fn retryable(e: &PoolError) -> bool {
    match e {
        PoolError::Backend(e) => {
            if let Some(db) = e.as_db_error() {
                return *db.code() == SqlState::CANNOT_CONNECT_NOW;
            }
            let mut source = std::error::Error::source(e);
            while let Some(s) = source {
                if let Some(io) = s.downcast_ref::<std::io::Error>() {
                    return io.kind() != std::io::ErrorKind::InvalidData;
                }
                source = s.source();
            }
            false
        }
        PoolError::Timeout(_) => true,
        _ => false,
    }
}

/// The first connection at startup (§1): retried for up to `wait` while Postgres is not
/// accepting connections, saying so every few seconds; then an error naming only `target`
/// (host and port).
pub async fn first_connection(pool: &Pool, target: &str, wait: Duration) -> anyhow::Result<Object> {
    let start = std::time::Instant::now();
    let mut next_note = start;
    loop {
        match pool.get().await {
            Ok(c) => return Ok(c),
            Err(e) if retryable(&e) && start.elapsed() < wait => {
                if std::time::Instant::now() >= next_note {
                    tracing::info!(
                        "waiting for Postgres at {target} to accept connections ({}s of {}s)",
                        start.elapsed().as_secs(),
                        wait.as_secs()
                    );
                    next_note = std::time::Instant::now() + Duration::from_secs(5);
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(e) if retryable(&e) => {
                bail!(
                    "Postgres at {target} did not accept connections within {}s; check that it is \
                     running and that DATABASE_URL points at it",
                    wait.as_secs()
                )
            }
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("cannot connect to Postgres at {target}")))
            }
        }
    }
}

/// A connection for one request: `503 busy` when none frees up within `POOL_WAIT`.
pub async fn conn(pool: &Pool) -> Result<Object, ApiError> {
    pool.get().await.map_err(|e| match e {
        PoolError::Timeout(_) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "the database is busy; try again shortly",
        ),
        e => ApiError::from(e),
    })
}

/// Run `sql` and ignore "already exists" races with another server starting on the same
/// cluster (roles are cluster-wide).
fn idempotent(sql: &str) -> String {
    format!(
        "DO $hs$ BEGIN {sql}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $hs$"
    )
}

/// The membership the server's role needs to `SET ROLE` to `role`. Postgres 16 split
/// membership into ADMIN, INHERIT and SET options; before 16, membership is enough.
fn membership_sql(server_version_num: i32, role: &str) -> String {
    if server_version_num >= 160_000 {
        format!(
            "IF NOT pg_has_role(current_user, '{role}', 'SET') THEN GRANT {role} TO CURRENT_USER WITH SET TRUE; END IF"
        )
    } else {
        format!(
            "IF NOT pg_has_role(current_user, '{role}', 'MEMBER') THEN GRANT {role} TO CURRENT_USER; END IF"
        )
    }
}

/// Create roles, schema `haystash` and its tables if missing; return the project id, creating it
/// on first start. Works for a non-superuser role that owns the database and has CREATEROLE.
pub async fn bootstrap(pool: &Pool, target: &str, wait: Duration) -> anyhow::Result<String> {
    let mut client = first_connection(pool, target, wait).await?;
    let version: i32 = client
        .query_one("SELECT current_setting('server_version_num')::int", &[])
        .await?
        .get(0);
    if version < 150_000 {
        bail!(
            "Postgres 15 or later is required, and DATABASE_URL points at Postgres {}; \
             upgrade the server or point DATABASE_URL at a newer one",
            version / 10_000
        );
    }
    for role in ["hs_user", "hs_anon"] {
        client
            .batch_execute(&idempotent(&format!(
                "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN CREATE ROLE {role} NOLOGIN; END IF"
            )))
            .await
            .with_context(|| format!("cannot create role {role}: the database role needs CREATEROLE"))?;
        client
            .batch_execute(&idempotent(&membership_sql(version, role)))
            .await
            .with_context(|| format!("cannot grant role {role} to the server's role"))?;
    }
    // Prove the server can act as both roles before it serves anyone.
    for role in ["hs_user", "hs_anon"] {
        let tx = client.transaction().await?;
        tx.batch_execute(&format!("SET LOCAL ROLE {role}"))
            .await
            .with_context(|| {
                format!("the server's database role cannot SET ROLE {role}; grant it with: GRANT {role} TO <role>{}",
                    if version >= 160_000 { " WITH SET TRUE" } else { "" })
            })?;
        tx.rollback().await?;
    }
    let tx = client.transaction().await?;
    // Every statement below waits at most 5 s for a lock (a session holding schema `haystash`
    // or one of its tables), then startup stops and says so.
    tx.batch_execute(LOCK_TIMEOUT).await?;
    tx.batch_execute(
        "CREATE SCHEMA IF NOT EXISTS haystash;
         REVOKE ALL ON SCHEMA haystash FROM PUBLIC, hs_user, hs_anon;
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;
         GRANT USAGE ON SCHEMA public TO hs_user, hs_anon;
         CREATE TABLE IF NOT EXISTS haystash.meta(key text PRIMARY KEY, value jsonb NOT NULL);
         CREATE TABLE IF NOT EXISTS haystash.tables(name text PRIMARY KEY,
           access text NOT NULL CHECK (access IN ('private', 'owner', 'public_read')));
         -- Added in a later version. Only altered when missing: ALTER TABLE takes ACCESS
         -- EXCLUSIVE, which would queue every request behind it at each start.
         DO $hs$ BEGIN
           IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'haystash.tables'::regclass
                          AND attname = 'policies' AND NOT attisdropped) THEN
             ALTER TABLE haystash.tables ADD COLUMN policies jsonb;
           END IF;
         END $hs$;
         REVOKE ALL ON ALL TABLES IN SCHEMA haystash FROM PUBLIC, hs_user, hs_anon;
         INSERT INTO haystash.meta VALUES ('schema_version', '1') ON CONFLICT DO NOTHING;",
    )
    .await
    .map_err(|e| {
        if e.code() == Some(&tokio_postgres::error::SqlState::LOCK_NOT_AVAILABLE) {
            anyhow::anyhow!(
                "schema haystash or one of its tables stayed locked by another session for 5 s; \
                 the server could not start. Find the session holding it (pg_locks) and retry"
            )
        } else {
            anyhow::Error::new(e)
                .context("cannot create schema haystash: the database role must own the database")
        }
    })?;
    let fresh = format!("p_{}", base32(&crypto::random::<10>()));
    tx.execute(
        "INSERT INTO haystash.meta VALUES ('project_id', to_jsonb($1::text)) ON CONFLICT DO NOTHING",
        &[&fresh],
    )
    .await?;
    let project: String = tx
        .query_one(
            "SELECT value #>> '{}' FROM haystash.meta WHERE key = 'project_id'",
            &[],
        )
        .await?
        .get(0);
    tx.commit().await?;
    Ok(project)
}

/// Set up a request's transaction for its caller (§4.1). Nothing is interpolated: the role names
/// are constants and the user id is a bound parameter. Every setting is transaction-local.
/// Statement timeouts: 10 s for a user, 3 s for anonymous, 60 s for the service key.
pub async fn act_as(tx: &Transaction<'_>, caller: &Caller) -> Result<(), ApiError> {
    match caller {
        Caller::User(uid) => {
            tx.batch_execute("SET LOCAL ROLE hs_user; SET LOCAL statement_timeout = '10s'")
                .await?;
            tx.execute("SELECT set_config('hs.uid', $1, true)", &[uid])
                .await?;
        }
        Caller::Anon => {
            tx.batch_execute("SET LOCAL ROLE hs_anon; SET LOCAL statement_timeout = '3s'")
                .await?;
        }
        Caller::Service => {
            tx.batch_execute("SET LOCAL statement_timeout = '60s'")
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{membership_sql, pool};

    #[test]
    fn an_unparsable_database_url_is_not_echoed() {
        for url in [
            "postgres://u:s3cret@h:notaport/db",
            "host=h password=s3cret port=notaport",
            "postgres://u:s3cret@h/db?sslmode=bogus-s3cret",
        ] {
            let e = format!("{:#}", pool(url).map(|_| ()).expect_err("refused"));
            assert!(!e.contains("s3cret") && !e.contains("notaport"), "{e}");
            assert!(e.starts_with("DATABASE_URL "), "{e}");
        }
    }

    #[test]
    fn postgres_16_grants_with_set() {
        assert!(membership_sql(160_000, "hs_user").contains("WITH SET TRUE"));
        assert!(membership_sql(160_000, "hs_user").contains("'SET'"));
        assert!(!membership_sql(150_008, "hs_user").contains("WITH SET"));
        assert!(membership_sql(150_008, "hs_user").contains("'MEMBER'"));
    }
}
