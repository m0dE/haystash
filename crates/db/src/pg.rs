//! Postgres: the pool, the startup bootstrap (`docs/db/SPEC.md` §4.1, §4.2) and the per-request
//! transaction setup.

use crate::auth::Caller;
use crate::error::ApiError;
use anyhow::Context;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use haystash_core::crypto;
use haystash_core::encoding::base32;
use tokio_postgres::{NoTls, Transaction};

const POOL_SIZE: usize = 16;

/// A pool whose connections are reset (`RESET ALL`, `SET SESSION AUTHORIZATION DEFAULT`, …)
/// every time they are handed out, so no role or `hs.uid` ever outlives its transaction.
pub fn pool(database_url: &str) -> anyhow::Result<Pool> {
    let cfg: tokio_postgres::Config = database_url
        .parse()
        .context("DATABASE_URL is not a Postgres connection string")?;
    let mgr = Manager::from_config(
        cfg,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Clean,
        },
    );
    Pool::builder(mgr)
        .max_size(POOL_SIZE)
        .build()
        .context("cannot build the connection pool")
}

/// Run `sql` and ignore "already exists" races with another server starting on the same
/// cluster (roles are cluster-wide).
fn idempotent(sql: &str) -> String {
    format!(
        "DO $hs$ BEGIN {sql}; EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL; END $hs$"
    )
}

/// Create roles, schema `haystash` and its tables if missing; return the project id, creating it
/// on first start.
pub async fn bootstrap(pool: &Pool) -> anyhow::Result<String> {
    let mut client = pool
        .get()
        .await
        .context("cannot connect to Postgres (DATABASE_URL)")?;
    for role in ["hs_user", "hs_anon"] {
        client
            .batch_execute(&idempotent(&format!(
                "IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN CREATE ROLE {role} NOLOGIN; END IF"
            )))
            .await
            .with_context(|| format!("cannot create role {role}: the database role needs CREATEROLE"))?;
        client
            .batch_execute(&idempotent(&format!(
                "IF NOT pg_has_role(current_user, '{role}', 'MEMBER') THEN GRANT {role} TO CURRENT_USER; END IF"
            )))
            .await
            .with_context(|| format!("cannot grant role {role} to the server's role"))?;
    }
    let tx = client.transaction().await?;
    tx.batch_execute(
        "CREATE SCHEMA IF NOT EXISTS haystash;
         REVOKE ALL ON SCHEMA haystash FROM PUBLIC, hs_user, hs_anon;
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;
         GRANT USAGE ON SCHEMA public TO hs_user, hs_anon;
         CREATE TABLE IF NOT EXISTS haystash.meta(key text PRIMARY KEY, value jsonb NOT NULL);
         CREATE TABLE IF NOT EXISTS haystash.tables(name text PRIMARY KEY,
           access text NOT NULL CHECK (access IN ('private', 'owner', 'public_read')));
         REVOKE ALL ON ALL TABLES IN SCHEMA haystash FROM PUBLIC, hs_user, hs_anon;
         INSERT INTO haystash.meta VALUES ('schema_version', '1') ON CONFLICT DO NOTHING;",
    )
    .await
    .context("cannot create schema haystash: the database role must own the database")?;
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
/// are constants and the user id is a bound parameter. Both settings are transaction-local.
pub async fn act_as(tx: &Transaction<'_>, caller: &Caller) -> Result<(), ApiError> {
    match caller {
        Caller::User(uid) => {
            tx.batch_execute("SET LOCAL ROLE hs_user; SET LOCAL statement_timeout = '10s'")
                .await?;
            tx.execute("SELECT set_config('hs.uid', $1, true)", &[uid])
                .await?;
        }
        Caller::Anon => {
            tx.batch_execute("SET LOCAL ROLE hs_anon; SET LOCAL statement_timeout = '10s'")
                .await?;
        }
        Caller::Service => {}
    }
    Ok(())
}
