//! Postgres: the pools, the per-request transaction setup, the startup bootstrap
//! (`docs/db/SPEC.md` §4.1, §4.2, in [`bootstrap`](mod@bootstrap)) and the server lock
//! ([`ServerLock`]).

mod bootstrap;
mod remote;
mod server_lock;

pub use bootstrap::{bootstrap, ApiRoles};
pub use remote::warn_if_plain_and_remote;
pub use server_lock::{LockEnd, ServerLock, SERVER_LOCK_KEY};

use crate::auth::Caller;
use crate::error::ApiError;
use crate::tls;
use anyhow::{bail, Context};
use axum::http::StatusCode;
use deadpool_postgres::{
    Manager, ManagerConfig, Object, Pool, PoolError, RecyclingMethod, Runtime,
};
use std::time::Duration;
use tokio_postgres::config::SslMode;
use tokio_postgres::error::SqlState;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::{NoTls, Socket, Transaction};

/// Connections for `/v1` (§6).
const POOL_SIZE: usize = 16;
/// Connections of the admin API and the sealer, so a busy data API cannot stall them (§6).
const ADMIN_POOL_SIZE: usize = 4;
/// Connections of the Key Gate: it uses one at a time (`haystash_gate::store`).
const GATE_POOL_SIZE: usize = 2;
/// How long a request waits for a connection before `503 busy` (§6).
const POOL_WAIT: Duration = Duration::from_secs(5);
/// How long a new pooled connection may take to open.
const CREATE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long schema changes wait for a table lock before giving up (`409 busy`, or a startup
/// error naming the table).
pub const LOCK_TIMEOUT: &str = "SET LOCAL lock_timeout = '5s'";
/// How long the reset of a returned connection may take before the connection is thrown away
/// and another one used, so a connection still draining an abandoned query holds up no one.
const RECYCLE_TIMEOUT: Duration = Duration::from_secs(2);
/// Every server connection ends a transaction left idle for this long, so a stuck transaction
/// of the server's own cannot hold back the offline tables' change feed (§6.4.2). Set with `SET`
/// once connected (and again after each reset), not as a startup option, which PgBouncer refuses.
const IDLE_IN_TRANSACTION: &str = "SET idle_in_transaction_session_timeout = 60000";
/// The port of a connection string that names none.
const DEFAULT_PORT: u16 = 5432;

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

/// The Key Gate's pool (2 connections).
pub fn gate_pool(database_url: &str) -> anyhow::Result<Pool> {
    build_pool(database_url, GATE_POOL_SIZE, false)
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

/// The TLS mode and the parsed connection settings of `database_url`.
fn parsed(database_url: &str) -> anyhow::Result<(tls::Mode, tokio_postgres::Config)> {
    let (mode, rest) = tls::split(database_url)?;
    // The parser's own message can quote part of the string, password included: not shown.
    let cfg = rest.parse().map_err(|_| {
        anyhow::anyhow!(
            "DATABASE_URL is not a valid Postgres connection string (its text is not shown, as it may hold a password)"
        )
    })?;
    Ok((mode, cfg))
}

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

/// A pool of `size` connections; `announce` logs how TLS certificates are checked.
fn build_pool(database_url: &str, size: usize, announce: bool) -> anyhow::Result<Pool> {
    let (mode, mut cfg) = parsed(database_url)?;
    let manager = ManagerConfig {
        recycling_method: RecyclingMethod::Custom(reset_sql()),
    };
    let mgr = match mode {
        tls::Mode::Plain => Manager::from_config(cfg, NoTls, manager),
        tls::Mode::Verified { root_file } => {
            let (tls, source) = tls::MakeRustls::new(root_file.as_deref())?;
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
        .create_timeout(Some(CREATE_TIMEOUT))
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
        tls::Mode::Plain => token.cancel_query(NoTls).await?,
        tls::Mode::Verified { root_file } => {
            let (tls, _) = tls::MakeRustls::new(root_file.as_deref())?;
            token.cancel_query(tls).await?
        }
    }
    Ok(())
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
    match mode {
        tls::Mode::Plain => connect_with(&cfg, NoTls).await,
        tls::Mode::Verified { root_file } => {
            let (tls, _) = tls::MakeRustls::new(root_file.as_deref())?;
            cfg.ssl_mode(SslMode::Require);
            connect_with(&cfg, tls).await
        }
    }
}

/// Connect with `tls`; the connection runs in a task of its own, which ends when it does.
async fn connect_with<T>(
    cfg: &tokio_postgres::Config,
    tls: T,
) -> anyhow::Result<(tokio_postgres::Client, tokio::task::JoinHandle<()>)>
where
    T: MakeTlsConnect<Socket>,
    T::Stream: Send + 'static,
{
    let (client, conn) = cfg.connect(tls).await?;
    Ok((client, tokio::spawn(async move { drop(conn.await) })))
}

/// `host:port` of each host of `cfg` (`DEFAULT_PORT` when it names none; one port for every
/// host when it names one).
fn host_ports(
    cfg: &tokio_postgres::Config,
) -> impl Iterator<Item = (&tokio_postgres::config::Host, u16)> {
    let ports = cfg.get_ports();
    cfg.get_hosts().iter().enumerate().map(move |(i, h)| {
        let port = ports
            .get(i)
            .or(ports.first())
            .copied()
            .unwrap_or(DEFAULT_PORT);
        (h, port)
    })
}

/// Where `database_url` points, as `host:port` (several joined with `,`), never more: for
/// messages while waiting for Postgres.
pub fn target(database_url: &str) -> String {
    use tokio_postgres::config::Host;
    let Ok(cfg) = tls::split(database_url)
        .ok()
        .map(|(_, rest)| rest)
        .unwrap_or_default()
        .parse::<tokio_postgres::Config>()
    else {
        return "the database".into();
    };
    let hosts: Vec<String> = host_ports(&cfg)
        .map(|(h, port)| match h {
            Host::Tcp(h) => format!("{h}:{port}"),
            #[cfg(unix)]
            Host::Unix(p) => format!("{}:{port}", p.display()),
        })
        .collect();
    if hosts.is_empty() {
        format!(
            "localhost:{}",
            cfg.get_ports().first().copied().unwrap_or(DEFAULT_PORT)
        )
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
    let (role, default_ms): (Option<&str>, u128) = match caller {
        Caller::User(_) => (Some(&roles.user), 10_000),
        Caller::Anon => (Some(&roles.anon), 3_000),
        Caller::Service => (None, 60_000),
    };
    let ms = cap.map_or(default_ms, |c| c.as_millis().clamp(1, default_ms));
    let timeout = format!("SET LOCAL statement_timeout = '{ms}ms'");
    let settings = match role {
        Some(role) => format!("SET LOCAL ROLE {role}; {timeout}"),
        None => timeout,
    };
    tx.batch_execute(&settings).await?;
    if let Caller::User(uid) = caller {
        tx.execute("SELECT set_config('hs.uid', $1, true)", &[uid])
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::pool;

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
    fn the_target_names_hosts_and_ports_only() {
        use super::target;
        assert_eq!(target("postgres://u:s3cret@h:6543/db"), "h:6543");
        assert_eq!(target("postgres://u:s3cret@h/db"), "h:5432");
        assert_eq!(target("host=a,b port=7 password=s3cret"), "a:7,b:7");
        assert_eq!(target("postgres://u:s3cret@h:notaport/db"), "the database");
    }
}
