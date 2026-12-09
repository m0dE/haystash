//! One server per database (§4.1): an advisory lock held on a connection of its own.

use super::connect_alone;
use anyhow::{bail, Context};
use std::time::Duration;
use tokio::sync::watch;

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
    pub async fn hold(mut self, mut release: watch::Receiver<bool>) -> LockEnd {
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
    async fn retake(&mut self, release: &mut watch::Receiver<bool>) -> Option<LockEnd> {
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
