//! The index on `owner` of every `owner` and `public_read` table (`docs/db/SPEC.md` §6): built
//! inline when a table gets such a mode, otherwise by a background builder.

use crate::catalog::quote_ident;
use crate::error::ApiError;
use crate::{pg, AppState};
use std::sync::Arc;
use tokio_postgres::Transaction;

/// The name of table `table`'s index on `owner`: `hs_owner_<table>`, or, when that exceeds
/// Postgres's 63 bytes, as much of it as fits followed by `_` and a hash of the table name, so
/// two long names with a common start do not collide.
pub fn owner_index_name(table: &str) -> String {
    let full = format!("hs_owner_{table}");
    if full.len() <= 63 {
        return full;
    }
    // FNV-1a: a short, stable tag, not a secret.
    let hash = table.bytes().fold(0x811c_9dc5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let tag = format!("_{hash:08x}");
    let mut cut = 63 - tag.len();
    while !full.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{tag}", &full[..cut])
}

/// Whether a valid, non-partial index of `$1` (`public."name"`) has `owner` as its first column.
const OWNER_INDEXED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_index i
    JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
    WHERE i.indrelid = to_regclass($1) AND a.attname = 'owner' AND i.indisvalid
      AND i.indpred IS NULL)";

/// For a session that builds owner indexes: every lock wait, including `CREATE INDEX
/// CONCURRENTLY`'s waits for older transactions, gives up after 5 s.
const SESSION_LOCK_TIMEOUT: &str = "SET lock_timeout = '5s'";
/// How long the background builder waits before trying again an index that failed.
const OWNER_INDEX_RETRY: std::time::Duration = std::time::Duration::from_secs(10);

/// What [`build_owner_index`] found or did.
pub(crate) enum OwnerIndex {
    /// An index already leads with `owner`.
    Present,
    Built,
    /// Another relation already has the index's name (given): nothing was built.
    NameTaken(String),
}

/// In the log: the table gets no index on `owner` from the server, because the name is taken.
fn name_taken(table: &str, index: &str) {
    tracing::warn!(
        "table {table:?}: a relation named {index:?} that is not the server's index on owner \
         already exists, so the server does not index owner on this table (§6). Rename that \
         relation, or create an index whose first column is owner yourself"
    );
}

/// Give an `owner` or `public_read` table its index on `owner` (§6), unless an index already
/// leads with `owner`. Built `CONCURRENTLY`, so outside any transaction and without blocking the
/// table's readers and writers; an invalid index left by an earlier failed build is dropped
/// first. The caller bounds its waits with [`SESSION_LOCK_TIMEOUT`].
async fn build_owner_index(
    client: &tokio_postgres::Client,
    table: &str,
) -> Result<OwnerIndex, ApiError> {
    let sql_name = format!("public.{}", quote_ident(table));
    let indexed: bool = client
        .query_one(OWNER_INDEXED_SQL, &[&sql_name])
        .await?
        .get(0);
    if indexed {
        return Ok(OwnerIndex::Present);
    }
    let name = owner_index_name(table);
    let index = format!("public.{}", quote_ident(&name));
    // What already has the name: an invalid index of this table (an earlier failed build) is
    // ours to replace; anything else is not ours.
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
        Some(false) => return Ok(OwnerIndex::NameTaken(name)),
    }
    tracing::info!("table {table:?}: building its index on owner ({name})");
    client
        .batch_execute(&format!(
            "CREATE INDEX CONCURRENTLY {} ON {sql_name} (\"owner\")",
            quote_ident(&name)
        ))
        .await?;
    tracing::info!("table {table:?}: index on owner built");
    Ok(OwnerIndex::Built)
}

/// The index on `owner` of table `table`, just created (new and empty) in `tx`: built at once,
/// inside its transaction, unless another relation already has the name (said in the log; the
/// table then has no such index).
pub(super) async fn create_with_table(tx: &Transaction<'_>, table: &str) -> Result<(), ApiError> {
    let index = owner_index_name(table);
    let taken = tx
        .query_one(
            "SELECT to_regclass(format('public.%I', $1::text)) IS NOT NULL",
            &[&index],
        )
        .await?
        .get(0);
    if taken {
        name_taken(table, &index);
        return Ok(());
    }
    tx.batch_execute(&format!(
        "CREATE INDEX {} ON public.{} (\"owner\")",
        quote_ident(&index),
        quote_ident(table)
    ))
    .await?;
    Ok(())
}

/// The index on `owner` of a table whose access mode the admin just changed to `owner` or
/// `public_read`, built now on `client` (outside any transaction), as the admin asked; bounded,
/// and left to the background builder if the table or an old transaction keeps it waiting
/// (§6).
pub(super) async fn build_now(st: &AppState, client: &tokio_postgres::Client, table: &str) {
    let built = async {
        client.batch_execute(SESSION_LOCK_TIMEOUT).await?;
        let built = build_owner_index(client, table).await;
        client.batch_execute("RESET lock_timeout").await?;
        built
    };
    match built.await {
        Ok(OwnerIndex::NameTaken(index)) => name_taken(table, &index),
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                "table {table:?}: its index on owner was not built now ({}); it is retried \
                 in the background",
                e.message
            );
            st.owner_index_wanted.notify_one();
        }
    }
}

/// The `owner` and `public_read` tables (with an `owner` column) that no valid index leads with
/// `owner` on.
const OWNER_INDEX_MISSING: &str = "SELECT h.name FROM haystash.tables h
    WHERE h.access <> 'private'
      AND EXISTS (SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = to_regclass(format('public.%I', h.name))
                    AND a.attname = 'owner' AND NOT a.attisdropped)
      AND NOT EXISTS (SELECT 1 FROM pg_index i
                      JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
                      WHERE i.indrelid = to_regclass(format('public.%I', h.name))
                        AND a.attname = 'owner' AND i.indisvalid AND i.indpred IS NULL)
    ORDER BY h.name";

/// The background builder of owner indexes (§6), started once the server listens: every
/// `owner` or `public_read` table without one gets it, one table at a time, on a connection of
/// its own (not one of the admin API's four). A build that waits more than 5 s for a lock or an
/// old transaction gives up and is tried again 10 s later; startup and schema changes never
/// wait for it. Woken by [`AppState::owner_index_wanted`]; on `stop`, a build in progress is
/// cancelled (its invalid index is replaced next time).
pub(crate) async fn owner_indexes(st: Arc<AppState>, mut stop: tokio::sync::watch::Receiver<bool>) {
    let mut warned = std::collections::HashSet::new();
    loop {
        let retry = match owner_index_pass(&st, &mut stop, &mut warned).await {
            Ok(Pass::Stopped) => return,
            Ok(Pass::Done) => false,
            Ok(Pass::Retry) => true,
            Err(e) => {
                tracing::warn!("cannot check the tables' indexes on owner: {e:#}");
                true
            }
        };
        let later = async {
            if retry {
                tokio::time::sleep(OWNER_INDEX_RETRY).await
            } else {
                std::future::pending().await
            }
        };
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = st.owner_index_wanted.notified() => {}
            () = later => {}
        }
    }
}

/// Resolves once `stop` is true.
async fn stopped(stop: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = stop.wait_for(|s| *s).await;
}

enum Pass {
    Done,
    Retry,
    Stopped,
}

async fn owner_index_pass(
    st: &AppState,
    stop: &mut tokio::sync::watch::Receiver<bool>,
    warned: &mut std::collections::HashSet<String>,
) -> anyhow::Result<Pass> {
    let (client, connection) = pg::connect_alone(&st.cfg.database_url, "haystash-db index").await?;
    let missing: Vec<String> = client
        .query(OWNER_INDEX_MISSING, &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let sync_missing: Vec<String> = client
        .query(crate::sync::SYNC_INDEX_MISSING, &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    client.batch_execute(SESSION_LOCK_TIMEOUT).await?;
    let mut pass = Pass::Done;
    let jobs = missing
        .into_iter()
        .map(|t| (t, false))
        .chain(sync_missing.into_iter().map(|t| (t, true)));
    for (table, sync) in jobs {
        if *stop.borrow() {
            pass = Pass::Stopped;
            break;
        }
        let token = client.cancel_token();
        let build = async {
            if sync {
                crate::sync::build_sync_index(&client, &table).await
            } else {
                build_owner_index(&client, &table).await
            }
        };
        tokio::pin!(build);
        let built = tokio::select! {
            built = &mut build => built,
            () = stopped(stop) => {
                // Not left running in Postgres after the server stops.
                if let Err(e) = pg::cancel(&st.cfg.database_url, &token).await {
                    tracing::warn!("cannot cancel the build of an index on owner: {e:#}");
                }
                let _ = tokio::time::timeout(std::time::Duration::from_secs(10), build).await;
                pass = Pass::Stopped;
                break;
            }
        };
        match built {
            Ok(OwnerIndex::NameTaken(index)) => {
                if warned.insert(table.clone()) {
                    name_taken(&table, &index);
                }
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    "table {table:?}: cannot build its index on owner yet ({}); trying again in \
                     {} s",
                    e.message,
                    OWNER_INDEX_RETRY.as_secs()
                );
                pass = Pass::Retry;
            }
        }
    }
    drop(client);
    let _ = connection.await;
    Ok(pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_index_names_fit_postgres() {
        assert_eq!(owner_index_name("notes"), "hs_owner_notes");
        let fits = "a".repeat(54);
        assert_eq!(owner_index_name(&fits), format!("hs_owner_{fits}"));
        let (a, b) = (
            format!("{}x", "a".repeat(62)),
            format!("{}y", "a".repeat(62)),
        );
        for long in [&a, &b, &"é".repeat(31)] {
            let name = owner_index_name(long);
            assert!(name.len() <= 63 && name.starts_with("hs_owner_"), "{name}");
        }
        assert_ne!(owner_index_name(&a), owner_index_name(&b));
    }
}
