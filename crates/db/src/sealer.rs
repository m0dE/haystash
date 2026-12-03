//! The sealer (`docs/db/SPEC.md` §5): replaces each Waiting cell of a `locking` column with a
//! Sealed cell for its owner (or `NULL` for a deleted owner), then finishes the lock.
//!
//! - It runs right after a lock starts, every `Config::sealer_interval` (60 s) while any column
//!   is `locking`, and for a user at the start of that user's first `/v1` request after a lock
//!   started ([`on_v1_request`]).
//! - It works in transactions of at most 500 rows. Every replacement is conditional on the row's
//!   primary key, its owner and the cell it read (compared by SHA-256, so the plaintext is not
//!   sent back to Postgres), so a newer value written meanwhile is never overwritten.
//! - Plaintext is held only for one batch and is never logged or returned.
//! - One pass per column at a time: a per-column mutex. The `/v1` hook only tries it and skips
//!   a column a pass is already working on.
//! - It stops between batches when the server shuts down.

use crate::auth::{caller, Caller};
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::error::ApiError;
use crate::lock::{finish_locked, owner_fate, OwnerFate};
use crate::manifest::{reconcile, schema_guard};
use crate::pg;
use crate::AppState;
use axum::http::HeaderMap;
use haystash_core::crypto;
use haystash_core::locked::{seal_for, CellCtx, ManifestColumn};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Rows per sealer transaction (§5).
pub const BATCH: i64 = 500;
/// How long the `/v1` hook may spend on one user before the request goes on.
const USER_HOOK_WAIT: Duration = Duration::from_secs(5);
/// Sessions remembered as already served; beyond this the memory is cleared (sealing a user
/// again finds nothing to do).
const SERVED_CAP: usize = 100_000;

/// Held by the one pass working on a column.
type ColumnLock = Arc<tokio::sync::Mutex<()>>;

/// The sealer's shared state, in `AppState`.
pub struct Sealer {
    pub(crate) interval: Duration,
    wake: Notify,
    stop: Notify,
    stopping: AtomicBool,
    /// Set when a manifest advance failed; the next tick reconciles.
    reconcile: AtomicBool,
    columns: Mutex<HashMap<(String, String), ColumnLock>>,
    /// SHA-256 of the sessions whose user was sealed since the last lock started.
    served: Mutex<HashSet<[u8; 32]>>,
}

/// What one pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sealed {
    /// Waiting cells replaced by Sealed cells.
    pub sealed: u64,
    /// Waiting cells of deleted owners set to `NULL`.
    pub removed: u64,
}

impl Sealed {
    fn add(&mut self, o: Sealed) {
        self.sealed += o.sealed;
        self.removed += o.removed;
    }
}

impl Sealer {
    pub fn new(interval: Duration) -> Sealer {
        Sealer {
            interval,
            wake: Notify::new(),
            stop: Notify::new(),
            stopping: AtomicBool::new(false),
            reconcile: AtomicBool::new(false),
            columns: Mutex::new(HashMap::new()),
            served: Mutex::new(HashSet::new()),
        }
    }

    /// A lock started: run a pass now, and seal every user again at their next request.
    pub fn lock_started(&self) {
        self.served.lock().unwrap().clear();
        self.wake.notify_one();
    }

    /// A manifest advance failed: reconcile on the next tick, which is now.
    pub fn need_reconcile(&self) {
        self.reconcile.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// Stop the background loop after its current batch.
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.stop.notify_one();
    }

    fn stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn column_lock(&self, table: &str, column: &str) -> ColumnLock {
        self.columns
            .lock()
            .unwrap()
            .entry((table.to_string(), column.to_string()))
            .or_default()
            .clone()
    }
}

/// The manifest's `locking` columns.
fn locking(st: &AppState) -> Vec<ManifestColumn> {
    st.manifest
        .read()
        .unwrap()
        .body
        .as_ref()
        .map(|b| {
            b.columns
                .iter()
                .filter(|c| c.state == "locking")
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// The background loop, until shutdown: a pass now, then one every interval or when woken.
pub(crate) async fn run(st: Arc<AppState>) {
    loop {
        if st.sealer.stopping() {
            break;
        }
        if let Err(e) = pass(&st).await {
            tracing::warn!("sealer: {}", e.message);
        }
        tokio::select! {
            _ = tokio::time::sleep(st.sealer.interval) => {}
            _ = st.sealer.wake.notified() => {}
            _ = st.sealer.stop.notified() => {}
        }
    }
}

/// One pass over every `locking` column; columns with no Waiting cells left are finished.
pub async fn pass(st: &AppState) -> Result<Sealed, ApiError> {
    if st.sealer.reconcile.swap(false, Ordering::SeqCst) {
        if let Err(e) = reconcile(st).await {
            // Again on the next tick, not at once.
            st.sealer.reconcile.store(true, Ordering::SeqCst);
            tracing::warn!("sealer: reconciling the manifest: {}", e.message);
        }
    }
    let mut total = Sealed::default();
    for c in locking(st) {
        if st.sealer.stopping() {
            break;
        }
        match seal_column(st, &c).await {
            Ok(done) => total.add(done),
            Err(e) => tracing::warn!("sealer: {}.{}: {}", c.table, c.column, e.message),
        }
    }
    Ok(total)
}

/// Seal one `locking` column, then finish the lock if no Waiting cell is left. Waits for a pass
/// already running on the column.
async fn seal_column(st: &AppState, c: &ManifestColumn) -> Result<Sealed, ApiError> {
    let lock = st.sealer.column_lock(&c.table, &c.column);
    let _held = lock.lock().await;
    let done = seal_rows(st, c, None).await?;
    if !st.sealer.stopping() {
        try_finish(st, c).await?;
    }
    Ok(done)
}

/// Finish the lock if no Waiting cell is left; a busy schema lock leaves it for the next tick.
async fn try_finish(st: &AppState, c: &ManifestColumn) -> Result<(), ApiError> {
    let guard = match schema_guard(st).await {
        Ok(g) => g,
        Err(e) if e.code == "busy" => return Ok(()),
        Err(e) => return Err(e),
    };
    match finish_locked(st, &guard, &c.table, &c.column, false).await {
        Ok(_) => Ok(()),
        Err(e) if e.code == "busy" => Ok(()),
        Err(e) => Err(e),
    }
}

/// The table behind a `locking` manifest column, if it is still there and still `locking`.
async fn locking_table(st: &AppState, c: &ManifestColumn) -> Result<Option<Table>, ApiError> {
    let mut conn = pg::conn(&st.pool).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, &c.table, "ACCESS SHARE").await? {
        return Ok(None);
    }
    let t = catalog::table(&*tx, &c.table, None).await?;
    tx.commit().await?;
    Ok(t.filter(|t| {
        t.single_pk().is_some()
            && t.column("owner").is_some_and(|o| o.pg_type == "text")
            && t.column(&c.column)
                .is_some_and(|col| col.constraint == Some(LockState::Locking))
    }))
}

/// One row read by the sealer: its primary key (as JSON), owner, and Waiting cell.
struct Waiting {
    pk: Value,
    owner: String,
    cell: String,
}

/// Walk the column's Waiting cells in primary-key order, 500 at a time, and replace each whose
/// owner has keys (Sealed) or was deleted (`NULL`).
async fn seal_rows(
    st: &AppState,
    c: &ManifestColumn,
    owner: Option<&str>,
) -> Result<Sealed, ApiError> {
    let Some(t) = locking_table(st, c).await? else {
        return Ok(Sealed::default());
    };
    let pk = t.single_pk().unwrap_or_default().to_string();
    let mut fates: HashMap<String, OwnerFate> = HashMap::new();
    let mut after: Option<Value> = None;
    let mut done = Sealed::default();
    loop {
        if st.sealer.stopping() {
            break;
        }
        let batch = read_waiting(st, &t, &pk, &c.column, owner, after.as_ref()).await?;
        let full = batch.len() as i64 == BATCH;
        let Some(last) = batch.last() else { break };
        after = Some(last.pk.clone());
        let (mut seals, mut removals) = (Vec::new(), Vec::new());
        let mut unreadable = 0;
        for w in &batch {
            let fate = fates
                .entry(w.owner.clone())
                .or_insert_with(|| owner_fate(&st.gate, &w.owner));
            let replacement = |new: Value| {
                json!({
                    "k": { &pk: w.pk },
                    "o": w.owner,
                    "h": hex(&crypto::sha256(w.cell.as_bytes())),
                    "n": new,
                })
            };
            match fate {
                OwnerFate::Seal(key) => {
                    let ctx = CellCtx {
                        project: &st.project,
                        table: &c.table,
                        column: &c.column,
                        owner: &w.owner,
                    };
                    let sealed = serde_json::from_str::<Value>(&w.cell[4..])
                        .ok()
                        .filter(|v| !v.is_null())
                        .and_then(|v| seal_for(key, &ctx, &v).ok());
                    match sealed {
                        Some(s) => seals.push(replacement(Value::String(s))),
                        None => unreadable += 1,
                    }
                }
                OwnerFate::Remove => removals.push(replacement(Value::Null)),
                OwnerFate::Wait | OwnerFate::Unknown => {}
            }
        }
        drop(batch);
        if unreadable > 0 {
            tracing::warn!(
                "sealer: {}.{}: {unreadable} Waiting cells do not hold a JSON value and were left; purge them",
                c.table,
                c.column
            );
        }
        if !seals.is_empty() {
            done.sealed += apply(st, &t, &pk, &c.column, seals).await?;
        }
        if !removals.is_empty() {
            done.removed += apply(st, &t, &pk, &c.column, removals).await?;
        }
        if !full {
            break;
        }
    }
    Ok(done)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Up to `BATCH` Waiting cells of column `column` after primary key `after`, in key order.
async fn read_waiting(
    st: &AppState,
    t: &Table,
    pk: &str,
    column: &str,
    owner: Option<&str>,
    after: Option<&Value>,
) -> Result<Vec<Waiting>, ApiError> {
    let (table, qpk, qc) = (t.sql_name(), quote_ident(pk), quote_ident(column));
    let mut conn = pg::conn(&st.pool).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '60s'",
        pg::LOCK_TIMEOUT
    ))
    .await?;
    let after = after.map(|v| json!({ pk: v }));
    let rows = tx
        .query(
            &format!(
                "SELECT to_jsonb(x.{qpk}), x.\"owner\", x.{qc} FROM {table} AS x
                 WHERE left(x.{qc}, 4) = 'hs0.' AND x.\"owner\" IS NOT NULL
                   AND ($1::text IS NULL OR x.\"owner\" = $1)
                   AND ($2::jsonb IS NULL OR x.{qpk} > (jsonb_populate_record(NULL::{table}, $2::jsonb)).{qpk})
                 ORDER BY x.{qpk} LIMIT {BATCH}"
            ),
            &[&owner, &after],
        )
        .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| Waiting {
            pk: r.get(0),
            owner: r.get(1),
            cell: r.get(2),
        })
        .collect())
}

/// Apply replacements `[{k: {pk: value}, o: owner, h: sha256 hex of the old cell, n: new cell
/// or null}]` in one transaction. A row is changed only if its key, owner and cell are still
/// the ones read. Returns the number of rows changed.
async fn apply(
    st: &AppState,
    t: &Table,
    pk: &str,
    column: &str,
    replacements: Vec<Value>,
) -> Result<u64, ApiError> {
    let (table, qpk, qc) = (t.sql_name(), quote_ident(pk), quote_ident(column));
    let mut conn = pg::conn(&st.pool).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '60s'",
        pg::LOCK_TIMEOUT
    ))
    .await?;
    let n = tx
        .execute(
            &format!(
                "UPDATE {table} AS x SET {qc} = u.n
                 FROM (SELECT (jsonb_populate_record(NULL::{table}, e->'k')).{qpk} AS k,
                              e->>'o' AS o, e->>'h' AS h, e->>'n' AS n
                       FROM jsonb_array_elements($1::jsonb) AS e) AS u
                 WHERE x.{qpk} = u.k AND x.\"owner\" = u.o AND left(x.{qc}, 4) = 'hs0.'
                   AND encode(sha256(convert_to(x.{qc}, 'UTF8')), 'hex') = u.h"
            ),
            &[&Value::Array(replacements)],
        )
        .await?;
    tx.commit().await?;
    Ok(n)
}

/// For tests of the conditional replacement: replace the Waiting cell `old` of row `pk` (owned
/// by `owner`) with `new` (a cell, or `None` for `NULL`) the way the sealer does. Returns the
/// number of rows changed: 0 when the row no longer holds `old`.
pub async fn replace_waiting(
    st: &AppState,
    table: &str,
    column: &str,
    pk: Value,
    owner: &str,
    old: &str,
    new: Option<&str>,
) -> Result<u64, ApiError> {
    let c = ManifestColumn {
        table: table.into(),
        column: column.into(),
        logical_type: String::new(),
        state: "locking".into(),
        since: 0,
    };
    let t = locking_table(st, &c)
        .await?
        .ok_or_else(|| ApiError::not_found("no such locking column"))?;
    let key = t.single_pk().unwrap_or_default().to_string();
    let r = json!({ "k": { &key: pk }, "o": owner, "h": hex(&crypto::sha256(old.as_bytes())), "n": new });
    apply(st, &t, &key, column, vec![r]).await
}

/// The `/v1` hook (§5): at the start of a signed-in user's first request after a lock started,
/// seal that user's Waiting cells. Costs one manifest read when nothing is `locking`, and a
/// hash lookup per request after the first. Never fails the request.
pub(crate) async fn on_v1_request(st: &AppState, headers: &HeaderMap) {
    let columns = locking(st);
    if columns.is_empty() {
        return;
    }
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return;
    };
    let id = crypto::sha256(token.as_bytes());
    if st.sealer.served.lock().unwrap().contains(&id) {
        return;
    }
    let Ok(Caller::User(uid)) = caller(st, headers) else {
        return;
    };
    {
        let mut served = st.sealer.served.lock().unwrap();
        if served.len() >= SERVED_CAP {
            served.clear();
        }
        served.insert(id);
    }
    let work = async {
        for c in &columns {
            let lock = st.sealer.column_lock(&c.table, &c.column);
            // A pass already on this column covers the user.
            let Ok(_held) = lock.try_lock() else { continue };
            match seal_rows(st, c, Some(&uid)).await {
                // The column may now be ready to finish: let the background pass look.
                Ok(done) if done.sealed + done.removed > 0 => st.sealer.wake.notify_one(),
                Ok(_) => {}
                Err(e) => tracing::warn!("sealer: {}.{}: {}", c.table, c.column, e.message),
            }
        }
    };
    if tokio::time::timeout(USER_HOOK_WAIT, work).await.is_err() {
        tracing::warn!(
            "sealer: sealing a user's cells took longer than 5 s; the next pass continues"
        );
    }
}
