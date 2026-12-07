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

/// Connections for `/v1` (§6).
const POOL_SIZE: usize = 16;
/// Connections of the admin API and the sealer, so a busy data API cannot stall them (§6).
const ADMIN_POOL_SIZE: usize = 4;
/// How long a request waits for a connection before `503 busy` (§6).
pub const POOL_WAIT: Duration = Duration::from_secs(5);
/// How long schema changes wait for a table lock before giving up (`409 busy`, or a startup
/// error naming the table).
pub const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '5s'";
/// How long the reset of a returned connection may take before the connection is thrown away
/// and another one used, so a connection still draining an abandoned query holds up no one.
const RECYCLE_TIMEOUT: Duration = Duration::from_secs(2);

/// The `/v1` pool (16 connections). Its connections are reset (`RESET ALL`, `SET SESSION
/// AUTHORIZATION DEFAULT`, …) every time they are handed out, so no role or `hs.uid` ever
/// outlives its transaction. A reset that takes longer than `RECYCLE_TIMEOUT` discards the
/// connection.
pub fn pool(database_url: &str) -> anyhow::Result<Pool> {
    build_pool(database_url, POOL_SIZE, true)
}

/// The pool of the admin API and the sealer (4 connections), apart from `/v1`'s (§6). Take its
/// connections with [`admin_conn`].
pub fn admin_pool(database_url: &str) -> anyhow::Result<Pool> {
    build_pool(database_url, ADMIN_POOL_SIZE, false)
}

/// The Key Gate's pool (2 connections): it uses one at a time (`haystash_gate::store`).
pub fn gate_pool(database_url: &str) -> anyhow::Result<Pool> {
    build_pool(database_url, 2, false)
}

/// A pool of `size` connections on `database_url`, over TLS when its `sslmode` asks (§1): for a
/// hosted compartment (few connections each, so one program can serve many projects) and the
/// hosted service's control database.
pub fn sized_pool(database_url: &str, size: usize) -> anyhow::Result<Pool> {
    build_pool(database_url, size, false)
}

/// A connection for the admin API, the sealer, locking and schema changes, from their own pool:
/// `503 busy` when none frees up within `POOL_WAIT`.
pub async fn admin_conn(st: &crate::AppState) -> Result<Object, ApiError> {
    conn(&st.admin_pool).await
}

/// A pool of `size` connections; `announce` logs how TLS certificates are checked.
/// The TLS mode and the parsed connection settings of `database_url`.
fn parsed(database_url: &str) -> anyhow::Result<(crate::tls::Mode, tokio_postgres::Config)> {
    let (mode, rest) = crate::tls::split(database_url)?;
    // The parser's own message can quote part of the string, password included: not shown.
    let cfg = rest.parse().map_err(|_| {
        anyhow::anyhow!(
            "DATABASE_URL is not a valid Postgres connection string (its text is not shown, as it may hold a password)"
        )
    })?;
    Ok((mode, cfg))
}

/// Every server connection ends a transaction left idle for this long, so a stuck transaction
/// of the server's own cannot hold back the offline tables' change feed (§6.4.2). Set with `SET`
/// once connected (and again after each reset), not as a startup option, which PgBouncer refuses.
pub const IDLE_IN_TRANSACTION: &str = "SET idle_in_transaction_session_timeout = 60000";

/// The reset of a pooled connection: deadpool's `Clean` (`RESET ALL` and the rest), then the
/// server's own session settings again.
fn reset_sql() -> String {
    let clean = RecyclingMethod::Clean
        .query()
        .expect("Clean has a query")
        .trim_end()
        .trim_end_matches(';');
    format!("{clean}; {IDLE_IN_TRANSACTION};")
}

fn build_pool(database_url: &str, size: usize, announce: bool) -> anyhow::Result<Pool> {
    let (mode, mut cfg) = parsed(database_url)?;
    let manager = ManagerConfig {
        recycling_method: RecyclingMethod::Custom(reset_sql()),
    };
    let mgr = match mode {
        crate::tls::Mode::Plain => Manager::from_config(cfg, NoTls, manager),
        crate::tls::Mode::Verified { root_file } => {
            let (tls, source) = crate::tls::MakeRustls::new(root_file.as_deref())?;
            if announce {
                tracing::info!(
                    "Postgres connections use TLS; certificates are checked against {source}"
                );
            }
            cfg.ssl_mode(SslMode::Require);
            Manager::from_config(cfg, tls, manager)
        }
    };
    Pool::builder(mgr)
        .max_size(size)
        .runtime(Runtime::Tokio1)
        .wait_timeout(Some(POOL_WAIT))
        .create_timeout(Some(Duration::from_secs(10)))
        .recycle_timeout(Some(RECYCLE_TIMEOUT))
        .post_create(deadpool_postgres::Hook::async_fn(|client, _| {
            Box::pin(async move {
                client
                    .batch_execute(IDLE_IN_TRANSACTION)
                    .await
                    .map_err(deadpool_postgres::HookError::Backend)
            })
        }))
        .build()
        .context("cannot build the connection pool")
}

/// Ask Postgres to cancel the query behind `token`, over the same TLS as the connections
/// (§1): a server that requires TLS ignores a cancel request sent in the clear.
pub async fn cancel(database_url: &str, token: &tokio_postgres::CancelToken) -> anyhow::Result<()> {
    match parsed(database_url)?.0 {
        crate::tls::Mode::Plain => token.cancel_query(NoTls).await?,
        crate::tls::Mode::Verified { root_file } => {
            let (tls, _) = crate::tls::MakeRustls::new(root_file.as_deref())?;
            token.cancel_query(tls).await?
        }
    }
    Ok(())
}

/// Whether `ip` is on this machine or a private network: loopback, private and shared
/// (100.64/10) IPv4 ranges, link-local, IPv6 unique-local.
fn on_local_network(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| on_local_network(IpAddr::V4(v4)))
        }
    }
}

/// The first host (`host:port`, never more of the string) that `database_url` reaches without
/// TLS beyond this machine and its private network, if any; `None` with TLS, for a Unix
/// socket, or for names that resolve only to local or private addresses. Names that do not
/// resolve are left to the connection to report.
async fn plain_and_remote(database_url: &str) -> Option<String> {
    use tokio_postgres::config::Host;
    let (mode, cfg) = parsed(database_url).ok()?;
    if mode != crate::tls::Mode::Plain {
        return None;
    }
    let ports = cfg.get_ports();
    for (i, host) in cfg.get_hosts().iter().enumerate() {
        let Host::Tcp(name) = host else { continue };
        let port = ports.get(i).or(ports.first()).copied().unwrap_or(5432);
        let addrs: Vec<std::net::IpAddr> = match name.parse() {
            Ok(ip) => vec![ip],
            Err(_) => tokio::net::lookup_host((name.as_str(), port))
                .await
                .map(|a| a.map(|a| a.ip()).collect())
                .unwrap_or_default(),
        };
        if addrs.into_iter().any(|ip| !on_local_network(ip)) {
            return Some(format!("{name}:{port}"));
        }
    }
    None
}

/// At startup (§1): say so when the connection to Postgres is not encrypted and leaves this
/// machine and its private network.
pub async fn warn_if_plain_and_remote(database_url: &str) {
    if let Some(host) = plain_and_remote(database_url).await {
        tracing::warn!(
            "the connection to Postgres at {host} is not encrypted, and that address is not on \
             this machine or a private network: anyone on the way can read and change the data. \
             Add sslmode=verify-full (or require) to DATABASE_URL"
        );
    }
}

/// The advisory lock that allows one server per database (§4.1). Advisory locks belong to one
/// database, so a fixed key is this project's.
pub const SERVER_LOCK_KEY: i64 = 0x6873_6462_5f6f_6e65;
/// The `application_name` of the connection holding it, so operators can tell it apart.
const SERVER_LOCK_APP: &str = "haystash-db lock";
/// How often the lock's connection is checked, and how long a check may take.
const SERVER_LOCK_CHECK: Duration = Duration::from_secs(10);
/// How long to wait between attempts to take the lock again after its connection dropped.
const SERVER_LOCK_RETRY: Duration = Duration::from_millis(500);

fn already_running() -> anyhow::Error {
    anyhow::anyhow!(
        "another haystash-db server is already running on this database (it holds the server \
         lock); one database serves one server only. Stop the other server first"
    )
}

/// A connection of its own, outside the pools (whose resets would release an advisory lock, and
/// whose connections are too few to hold one for long), named `application_name` for operators.
pub(crate) async fn connect_alone(
    database_url: &str,
    application_name: &str,
) -> anyhow::Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>)> {
    let (mode, mut cfg) = parsed(database_url)?;
    cfg.application_name(application_name);
    cfg.connect_timeout(Duration::from_secs(10));
    let (client, task) = match mode {
        crate::tls::Mode::Plain => {
            let (client, conn) = cfg.connect(NoTls).await?;
            (client, tokio::spawn(async move { drop(conn.await) }))
        }
        crate::tls::Mode::Verified { root_file } => {
            let (tls, _) = crate::tls::MakeRustls::new(root_file.as_deref())?;
            cfg.ssl_mode(SslMode::Require);
            let (client, conn) = cfg.connect(tls).await?;
            (client, tokio::spawn(async move { drop(conn.await) }))
        }
    };
    Ok((client, task))
}

/// One server per database (§4.1): an advisory lock held on a connection of its own for the
/// life of the process.
pub struct ServerLock {
    database_url: String,
    client: tokio_postgres::Client,
    /// Ends when the connection does.
    connection: tokio::task::JoinHandle<()>,
}

/// How holding the lock ended.
#[derive(Debug, PartialEq, Eq)]
pub enum LockEnd {
    /// The server stopped and released it.
    Released,
    /// The connection dropped and another session took the lock meanwhile.
    Lost,
}

impl ServerLock {
    /// Take the lock, or fail at once when another server holds it.
    pub async fn acquire(database_url: &str) -> anyhow::Result<ServerLock> {
        let (client, connection) = connect_alone(database_url, SERVER_LOCK_APP)
            .await
            .context("cannot open the connection that holds the server lock")?;
        if !Self::try_lock(&client).await? {
            bail!(already_running());
        }
        Ok(ServerLock {
            database_url: database_url.to_string(),
            client,
            connection,
        })
    }

    async fn try_lock(client: &tokio_postgres::Client) -> anyhow::Result<bool> {
        Ok(client
            .query_one("SELECT pg_try_advisory_lock($1)", &[&SERVER_LOCK_KEY])
            .await
            .context("cannot take the server lock")?
            .get(0))
    }

    /// Release the lock now (rather than when the connection closes, which Postgres notices a
    /// little later), so a server started right after this one finds it free.
    pub async fn release(self) {
        let _ = self
            .client
            .execute("SELECT pg_advisory_unlock($1)", &[&SERVER_LOCK_KEY])
            .await;
    }

    /// Hold the lock until `release` turns true (then release it). The server sends that only
    /// once it has stopped serving and its work in flight and the sealer have ended, so the next
    /// server never overlaps with this one. If the lock's connection drops, open another and take
    /// the lock again; when another session holds it by then, return [`LockEnd::Lost`]: this
    /// server must stop serving.
    pub async fn hold(mut self, mut release: tokio::sync::watch::Receiver<bool>) -> LockEnd {
        enum Event {
            Stop,
            Dropped,
            Check,
        }
        loop {
            let event = tokio::select! {
                _ = release.wait_for(|s| *s) => Event::Stop,
                _ = &mut self.connection => Event::Dropped,
                _ = tokio::time::sleep(SERVER_LOCK_CHECK) => Event::Check,
            };
            match event {
                Event::Stop => {
                    self.release().await;
                    return LockEnd::Released;
                }
                Event::Dropped => {
                    tracing::warn!(
                        "the connection holding the server lock dropped; taking the lock again"
                    );
                    match self.retake(&mut release).await {
                        Some(end) => return end,
                        None => tracing::info!("server lock taken again"),
                    }
                }
                Event::Check => {
                    let check = self.client.simple_query("SELECT 1");
                    if !matches!(
                        tokio::time::timeout(SERVER_LOCK_CHECK, check).await,
                        Ok(Ok(_))
                    ) {
                        // Ends the connection task; the next turn takes the lock again.
                        self.connection.abort();
                    }
                }
            }
        }
    }

    /// After the connection dropped: `None` once the lock is held again on a new connection,
    /// `Some(end)` when the server is done (`release`) or another session holds the lock.
    async fn retake(
        &mut self,
        release: &mut tokio::sync::watch::Receiver<bool>,
    ) -> Option<LockEnd> {
        let mut failures = 0u32;
        loop {
            tokio::select! {
                _ = release.wait_for(|s| *s) => return Some(LockEnd::Released),
                _ = tokio::time::sleep(SERVER_LOCK_RETRY) => {}
            }
            let attempt = async {
                let (client, connection) =
                    connect_alone(&self.database_url, SERVER_LOCK_APP).await?;
                let held = Self::try_lock(&client).await?;
                anyhow::Ok((held, client, connection))
            };
            match attempt.await {
                Ok((true, client, connection)) => {
                    self.client = client;
                    self.connection = connection;
                    return None;
                }
                Ok((false, ..)) => {
                    tracing::error!(
                        "another haystash-db server took this database's server lock while its \
                         connection was down; this server stops serving"
                    );
                    return Some(LockEnd::Lost);
                }
                Err(e) => {
                    failures += 1;
                    if failures % 20 == 1 {
                        tracing::warn!("cannot take the server lock again yet: {e:#}");
                    }
                }
            }
        }
    }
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
    let project = metadata(&mut client).await?;
    let roles = ApiRoles::for_project(&project)?;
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
    refuse_other_members(&client, &roles).await?;
    // Prove the server can act as both roles before it serves anyone.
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
    let tx = client.transaction().await?;
    tx.batch_execute(LOCK_TIMEOUT).await?;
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
    forget_shared_roles(&tx).await?;
    tx.commit().await?;
    // Offline tables (§6.4.2).
    crate::sync::bootstrap(&mut client, &roles).await?;
    Ok((project, roles))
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

/// Set up a request's transaction for its caller (§4.1). The role names are this project's
/// (plain identifiers, checked when made) and the user id is a bound parameter. Every setting
/// is transaction-local. Statement timeouts: 10 s for a user, 3 s for anonymous, 60 s for the
/// service key; never more than `cap` (a hosted project's limit) when given.
pub async fn act_as(
    tx: &Transaction<'_>,
    roles: &ApiRoles,
    caller: &Caller,
    cap: Option<Duration>,
) -> Result<(), ApiError> {
    let timeout = |default_ms: u128| {
        let ms = cap.map_or(default_ms, |c| c.as_millis().clamp(1, default_ms));
        format!("SET LOCAL statement_timeout = '{ms}ms'")
    };
    match caller {
        Caller::User(uid) => {
            tx.batch_execute(&format!(
                "SET LOCAL ROLE {}; {}",
                roles.user,
                timeout(10_000)
            ))
            .await?;
            tx.execute("SELECT set_config('hs.uid', $1, true)", &[uid])
                .await?;
        }
        Caller::Anon => {
            tx.batch_execute(&format!(
                "SET LOCAL ROLE {}; {}",
                roles.anon,
                timeout(3_000)
            ))
            .await?;
        }
        Caller::Service => {
            tx.batch_execute(&timeout(60_000)).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{membership_sql, pool, ApiRoles};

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

    #[tokio::test]
    async fn plain_connections_beyond_the_local_network_are_named() {
        for local in [
            "postgres://u:p@127.0.0.1/db",
            "postgres://u:p@[::1]:5432/db",
            "postgres://u:p@localhost/db",
            "postgres://u:p@10.1.2.3/db",
            "postgres://u:p@172.20.0.5/db?sslmode=prefer",
            "postgres://u:p@192.168.1.9/db",
            "postgres://u:p@[fd12::1]/db",
            "host=/var/run/postgresql dbname=db",
            "postgres://u:p@203.0.113.7/db?sslmode=require",
            "postgres://u:p@db.example.com/db?sslmode=verify-full",
        ] {
            assert_eq!(super::plain_and_remote(local).await, None, "{local}");
        }
        for remote in [
            "postgres://u:s3cret@203.0.113.7/db",
            "postgres://u:s3cret@203.0.113.7:6543/db?sslmode=disable",
            "postgres://u:s3cret@[2001:db8::1]/db",
            "host=10.0.0.1,198.51.100.2 user=u password=s3cret",
        ] {
            let host = super::plain_and_remote(remote).await.expect(remote);
            assert!(!host.contains("s3cret"), "{host}");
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
