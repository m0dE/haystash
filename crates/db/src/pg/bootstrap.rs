//! The startup bootstrap (`docs/db/SPEC.md` §4.1, §4.2): schema `haystash`, the project id,
//! this project's API roles and their privileges.

use super::{first_connection, LOCK_TIMEOUT};
use anyhow::{bail, Context};
use deadpool_postgres::{Object, Pool};
use haystash_core::crypto;
use haystash_core::encoding::base32;
use std::time::Duration;
use tokio_postgres::error::SqlState;
use tokio_postgres::Transaction;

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

/// This project's two API roles (§4.1): `hs_user_<id>` and `hs_anon_<id>`, where `<id>` is the
/// project id's 16 characters in lower case. Roles belong to the whole cluster, so the names
/// carry the project id: two projects on one cluster never share one. Made once at startup and
/// kept in the app state; every statement that names a role takes it from here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRoles {
    /// The role a signed-in user's request runs as.
    pub user: String,
    /// The role an anonymous request runs as.
    pub anon: String,
}

/// The API roles of databases bootstrapped before the names carried the project id.
const SHARED_ROLES: [&str; 2] = ["hs_user", "hs_anon"];

impl ApiRoles {
    /// The roles of project `project` (`p_` and 16 base32 characters). Anything else is refused,
    /// so a role name is always a plain lower-case identifier.
    pub fn for_project(project: &str) -> anyhow::Result<ApiRoles> {
        let id = project
            .strip_prefix("p_")
            .filter(|id| id.len() == 16 && id.chars().all(|c| c.is_ascii_alphanumeric()))
            .with_context(|| {
                format!(
                    "haystash.meta holds a project id {project:?} that is not p_ and 16 letters \
                     or digits; restore it from a backup"
                )
            })?
            .to_ascii_lowercase();
        Ok(ApiRoles {
            user: format!("hs_user_{id}"),
            anon: format!("hs_anon_{id}"),
        })
    }

    /// Both roles, user first.
    pub fn both(&self) -> [&str; 2] {
        [&self.user, &self.anon]
    }
}

/// Create schema `haystash` and its tables if missing, then this project's API roles (§4.1),
/// and return the project id, creating it on first start. Works for a non-superuser role that
/// owns the database and has CREATEROLE. Also: `CONNECT` and `TEMPORARY` on the database are
/// taken from `PUBLIC`; a role other than the server's own that is a member of an API role stops
/// startup; a database bootstrapped with the earlier shared roles (`hs_user`, `hs_anon`) has
/// their grants revoked here (their policies are rebuilt with the rest at startup).
pub async fn bootstrap(
    pool: &Pool,
    target: &str,
    wait: Duration,
) -> anyhow::Result<(String, ApiRoles)> {
    let mut client = first_connection(pool, target, wait).await?;
    let version = server_version(&client).await?;
    let project = metadata(&mut client).await?;
    let roles = ApiRoles::for_project(&project)?;
    create_roles(&client, &roles, version).await?;
    refuse_other_members(&client, &roles).await?;
    prove_roles(&mut client, &roles, version).await?;
    let tx = client.transaction().await?;
    tx.batch_execute(LOCK_TIMEOUT).await?;
    set_privileges(&tx, &roles).await?;
    forget_shared_roles(&tx).await?;
    tx.commit().await?;
    // Offline tables (§6.4.2).
    crate::sync::bootstrap(&mut client, &roles).await?;
    Ok((project, roles))
}

/// `server_version_num`, which must be Postgres 15 or later.
async fn server_version(client: &Object) -> anyhow::Result<i32> {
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
    Ok(version)
}

/// Make each API role if missing, and grant it to the server's role.
async fn create_roles(client: &Object, roles: &ApiRoles, version: i32) -> anyhow::Result<()> {
    for role in roles.both() {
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
    Ok(())
}

/// Prove the server can act as both roles before it serves anyone.
async fn prove_roles(client: &mut Object, roles: &ApiRoles, version: i32) -> anyhow::Result<()> {
    for role in roles.both() {
        let tx = client.transaction().await?;
        tx.batch_execute(&format!("SET LOCAL ROLE {role}"))
            .await
            .with_context(|| {
                format!("the server's database role cannot SET ROLE {role}; grant it with: GRANT {role} TO <role>{}",
                    if version >= 160_000 { " WITH SET TRUE" } else { "" })
            })?;
        tx.rollback().await?;
    }
    Ok(())
}

/// Take `CONNECT` and `TEMPORARY` on the database from `PUBLIC` (and check that it worked), keep
/// the API roles out of schema `haystash`, and let them use schema `public`.
async fn set_privileges(tx: &Transaction<'_>, roles: &ApiRoles) -> anyhow::Result<()> {
    let (user, anon) = (&roles.user, &roles.anon);
    tx.batch_execute(&format!(
        "DO $hs$ BEGIN
           EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
         END $hs$;
         REVOKE ALL ON SCHEMA haystash FROM {user}, {anon};
         REVOKE ALL ON ALL TABLES IN SCHEMA haystash FROM {user}, {anon};
         GRANT USAGE ON SCHEMA public TO {user}, {anon};"
    ))
    .await
    .map_err(|e| startup_sql_error(e, "cannot set up the API roles' privileges"))?;
    let open: bool = tx
        .query_one(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')",
            &[],
        )
        .await?
        .get(0);
    if open {
        bail!(
            "every role on the cluster may still connect to this database (CONNECT for PUBLIC), \
             and the server could not revoke it: the server's database role must own the database"
        );
    }
    Ok(())
}

/// Schema `haystash`, its tables and the project id (created on first start).
async fn metadata(client: &mut Object) -> anyhow::Result<String> {
    let tx = client.transaction().await?;
    // Every statement below waits at most 5 s for a lock (a session holding schema `haystash`
    // or one of its tables), then startup stops and says so.
    tx.batch_execute(LOCK_TIMEOUT).await?;
    tx.batch_execute(
        "CREATE SCHEMA IF NOT EXISTS haystash;
         REVOKE ALL ON SCHEMA haystash FROM PUBLIC;
         REVOKE CREATE ON SCHEMA public FROM PUBLIC;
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
         REVOKE ALL ON ALL TABLES IN SCHEMA haystash FROM PUBLIC;
         INSERT INTO haystash.meta VALUES ('schema_version', '1') ON CONFLICT DO NOTHING;",
    )
    .await
    .map_err(|e| {
        startup_sql_error(
            e,
            "cannot create schema haystash: the database role must own the database",
        )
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

/// A startup statement's failure: a lock held too long says so; anything else gets `context`.
fn startup_sql_error(e: tokio_postgres::Error, context: &'static str) -> anyhow::Error {
    if e.code() == Some(&SqlState::LOCK_NOT_AVAILABLE) {
        anyhow::anyhow!(
            "schema haystash or one of its tables stayed locked by another session for 5 s; \
             the server could not start. Find the session holding it (pg_locks) and retry"
        )
    } else {
        anyhow::Error::new(e).context(context)
    }
}

/// §4.1: no role but the server's own may be a member of an API role, or it could act as any
/// user. Startup stops and names the role.
async fn refuse_other_members(client: &Object, roles: &ApiRoles) -> anyhow::Result<()> {
    let others = client
        .query(
            "SELECT m.member::regrole::text, m.roleid::regrole::text FROM pg_auth_members m
             WHERE m.roleid IN (to_regrole($1), to_regrole($2))
               AND m.member <> (SELECT oid FROM pg_roles WHERE rolname = current_user)
             ORDER BY 1, 2",
            &[&roles.user, &roles.anon],
        )
        .await?;
    if let Some(row) = others.first() {
        let (member, role): (String, String) = (row.get(0), row.get(1));
        bail!(
            "role {member} is a member of {role}, so it can act as any user of this project; \
             only the server's own role may be. Remove it (REVOKE {role} FROM {member}) and \
             start again"
        );
    }
    refuse_unsafe_roles(client, roles).await
}

/// §4.1: an API role is only what the server made it: `NOLOGIN`, not a superuser, without
/// `BYPASSRLS`, and a member of no role (membership in a table's owner would bypass row-level
/// security). A role found otherwise (made or changed by hand) stops startup, named.
async fn refuse_unsafe_roles(client: &Object, roles: &ApiRoles) -> anyhow::Result<()> {
    let rows = client
        .query(
            "SELECT r.rolname::text, r.rolcanlogin, r.rolsuper, r.rolbypassrls,
                    (SELECT m.roleid::regrole::text FROM pg_auth_members m
                     WHERE m.member = r.oid ORDER BY 1 LIMIT 1)
             FROM pg_roles r WHERE r.rolname IN ($1, $2) ORDER BY 1",
            &[&roles.user, &roles.anon],
        )
        .await?;
    for row in rows {
        let role: String = row.get(0);
        let (login, superuser, bypass): (bool, bool, bool) = (row.get(1), row.get(2), row.get(3));
        if let Some(granted) = row.get::<_, Option<String>>(4) {
            bail!(
                "role {role} is a member of role {granted}, so a request running as {role} \
                 has {granted}'s privileges (a table owner's would bypass row-level security). \
                 Remove it (REVOKE {granted} FROM {role}) and start again"
            );
        }
        let mut wrong = Vec::new();
        if login {
            wrong.push(("can log in", "NOLOGIN"));
        }
        if superuser {
            wrong.push(("is a superuser", "NOSUPERUSER"));
        }
        if bypass {
            wrong.push(("bypasses row-level security", "NOBYPASSRLS"));
        }
        if !wrong.is_empty() {
            let what: Vec<&str> = wrong.iter().map(|w| w.0).collect();
            let fix: Vec<&str> = wrong.iter().map(|w| w.1).collect();
            bail!(
                "role {role} {}; an API role must not. Fix it (ALTER ROLE {role} {}) and start \
                 again",
                what.join(" and "),
                fix.join(" ")
            );
        }
    }
    Ok(())
}

/// §4.1: a database bootstrapped with the earlier shared roles `hs_user` and `hs_anon` loses
/// their grants here (schemas `public` and `haystash`, their tables and sequences). The roles
/// themselves stay: another database on the cluster may still use them. Their policies are
/// replaced when startup rebuilds every managed table's policies.
async fn forget_shared_roles(tx: &Transaction<'_>) -> anyhow::Result<()> {
    let granted: Vec<String> = tx
        .query(
            "SELECT r.rolname::text FROM pg_roles r
             WHERE r.rolname = ANY($1) AND (
               EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a
                       WHERE n.nspname IN ('public', 'haystash') AND a.grantee = r.oid)
               OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace,
                          aclexplode(c.relacl) a
                          WHERE n.nspname IN ('public', 'haystash') AND a.grantee = r.oid))
             ORDER BY 1",
            &[&SHARED_ROLES.as_slice()],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if granted.is_empty() {
        return Ok(());
    }
    // Only the two constant names can be here.
    let old = granted.join(", ");
    tracing::info!("moving this database from the shared roles {old} to its own API roles");
    tx.batch_execute(&format!(
        "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {old};
         REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {old};
         REVOKE ALL ON ALL TABLES IN SCHEMA haystash FROM {old};
         REVOKE ALL ON SCHEMA public FROM {old};
         REVOKE ALL ON SCHEMA haystash FROM {old};"
    ))
    .await
    .map_err(|e| startup_sql_error(e, "cannot revoke the shared roles' grants"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{membership_sql, ApiRoles};

    #[test]
    fn api_roles_carry_the_project_id() {
        let r = ApiRoles::for_project("p_ABCDEFGH23456712").unwrap();
        assert_eq!(r.user, "hs_user_abcdefgh23456712");
        assert_eq!(r.anon, "hs_anon_abcdefgh23456712");
        for bad in [
            "p_short",
            "x_ABCDEFGH23456712",
            "p_ABCDEFGH2345671;",
            "p_ABCDEFGH234567123",
        ] {
            let e = ApiRoles::for_project(bad).unwrap_err().to_string();
            assert!(!e.contains("  "), "one space between words: {e}");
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
