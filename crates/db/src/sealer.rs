//! The sealer (`docs/db/SPEC.md` §5): replaces each Waiting cell of a `locking` column with a
//! Sealed cell for its owner (or `NULL` for a deleted owner), then finishes the lock.
//!
//! - It runs right after a lock starts, and every `Config::sealer_interval` (60 s) while any
//!   column is `locking`.
//! - It walks the Waiting cells in primary-key order, at most 500 rows per transaction, each
//!   statement under a time limit. Every replacement is conditional on the row's primary key,
//!   its owner and the cell it read. The cell is compared by a salted SHA-256 (a fresh random
//!   salt per batch), so neither the plaintext nor a plain hash of it is sent back to Postgres.
//!   A newer value written meanwhile is therefore never overwritten.
//! - Plaintext is held only for one batch and is never logged or returned.
//! - Only a pass that left no Waiting cell, and then found none with an ordinary read, takes
//!   `ACCESS EXCLUSIVE` to finish the lock. While some owners never sign in, the table is never
//!   locked against users.
//! - Each pass remembers, per column, the owners whose cells it left because they had no keys
//!   yet. A user's `/v1` request ([`on_v1_request`]) seals that user's cells only if the user is
//!   in one of those sets and has keys now. Anyone else costs one in-memory lookup.
//! - One pass per column at a time, through a per-column mutex. The `/v1` hook only tries the
//!   mutex, and skips a column a pass is already working on.
//! - It stops between batches when the server shuts down.
//! - Purge ([`purge`]) runs a full pass on the column first, then sets the cells that are left
//!   to `NULL`.

use crate::auth::{caller, Caller};
use crate::catalog::{self, quote_ident, LockState, Table};
use crate::error::ApiError;
use crate::lock::{finish_locked, owner_fate, Finish, OwnerFate};
use crate::manifest::{reconcile, schema_guard};
use crate::pg;
use crate::schema::complete_pending;
use crate::AppState;
use axum::http::{HeaderMap, StatusCode};
use haystash_core::crypto;
use haystash_core::locked::{seal_for, CellCtx, ManifestColumn};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// Rows per sealer transaction (§5).
pub const BATCH: i64 = 500;
/// How long the `/v1` hook may spend on one user before the request goes on.
const USER_HOOK_WAIT: Duration = Duration::from_secs(5);
/// Time limit for each statement of a background pass or a purge.
const PASS_STATEMENT_TIMEOUT: &str = "60s";
/// Time limit for each statement the `/v1` hook runs. It is below `USER_HOOK_WAIT`, so a hook
/// that gives up leaves no query running on in Postgres.
const HOOK_STATEMENT_TIMEOUT: &str = "4s";
/// Times a purge seals again because an owner got keys while it ran.
const PURGE_ATTEMPTS: usize = 3;

/// Held by the one pass working on a column.
type ColumnLock = Arc<tokio::sync::Mutex<()>>;
type ColumnKey = (String, String);

/// The sealer's shared state, in `AppState`.
pub struct Sealer {
    pub(crate) interval: Duration,
    wake: Notify,
    stop: Notify,
    stopping: AtomicBool,
    /// Set when a manifest advance failed; the next tick reconciles.
    reconcile: AtomicBool,
    columns: Mutex<HashMap<ColumnKey, ColumnLock>>,
    /// Per `locking` column, the owners whose cells the last pass left because they had no
    /// keys yet (imported and not claimed, or a sign-up not finished).
    waiting: Mutex<HashMap<ColumnKey, HashSet<String>>>,
    /// Accounts already logged as active without a key, so the log says it once.
    anomalies: Mutex<HashSet<String>>,
    /// Table scans the `/v1` hook has run, for tests.
    pub hook_scans: AtomicU64,
    /// Times the sealer tried to finish a lock, which takes `ACCESS EXCLUSIVE` on the table, for
    /// tests.
    pub finish_attempts: AtomicU64,
    /// Where a purge has looked its owners up and not yet removed anything, for tests of a claim
    /// completing in between.
    #[cfg(feature = "test-hooks")]
    pub purge_pause: Pause,
}

/// A pause point for tests of races (feature `test-hooks`): once armed, the next code to reach
/// it signals `reached` and waits for `resume`.
#[cfg(feature = "test-hooks")]
#[derive(Default)]
pub struct Pause {
    armed: AtomicBool,
    pub reached: Notify,
    pub resume: Notify,
}

#[cfg(feature = "test-hooks")]
impl Pause {
    pub fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    pub(crate) async fn point(&self) {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.reached.notify_one();
            self.resume.notified().await;
        }
    }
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

/// One walk over a column's Waiting cells.
#[derive(Default)]
struct Walk {
    done: Sealed,
    /// Waiting cells the walk saw and did not replace.
    left: u64,
    /// Owners of those cells who have no keys yet.
    waiting_owners: HashSet<String>,
    /// The walk reached the end of the column (it was not stopped by a shutdown).
    complete: bool,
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
            waiting: Mutex::new(HashMap::new()),
            anomalies: Mutex::new(HashSet::new()),
            hook_scans: AtomicU64::new(0),
            finish_attempts: AtomicU64::new(0),
            #[cfg(feature = "test-hooks")]
            purge_pause: Pause::default(),
        }
    }

    /// A lock started: run a pass now.
    pub fn lock_started(&self) {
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

    /// Whether the last pass left any owner waiting for keys on any column.
    pub fn anyone_waiting(&self) -> bool {
        self.waiting.lock().unwrap().values().any(|s| !s.is_empty())
    }

    /// The owners the last pass on `table.column` left waiting for keys.
    pub fn waiting_owners(&self, table: &str, column: &str) -> HashSet<String> {
        self.waiting
            .lock()
            .unwrap()
            .get(&(table.to_string(), column.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    /// Log, once per account, an account that is active but has no key: the Key Gate should never
    /// hold one, and its cells are left (ids only).
    pub(crate) fn anomaly(&self, owner: &str) {
        if self.anomalies.lock().unwrap().insert(owner.to_string()) {
            tracing::warn!(
                "Key Gate anomaly: account {owner:?} is active but has no box public key; its \
                 Waiting cells are left and a purge will not remove them"
            );
        }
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

/// One pass over every `locking` column; a column found with no Waiting cell is finished.
pub async fn pass(st: &AppState) -> Result<Sealed, ApiError> {
    if st.sealer.reconcile.swap(false, Ordering::SeqCst) {
        if let Err(e) = reconcile(st).await {
            // Again on the next tick, not at once.
            st.sealer.reconcile.store(true, Ordering::SeqCst);
            tracing::warn!("sealer: reconciling the manifest: {}", e.message);
        }
    }
    let columns = locking(st);
    // Columns no longer `locking` keep no waiting set.
    st.sealer
        .waiting
        .lock()
        .unwrap()
        .retain(|(t, c), _| columns.iter().any(|m| m.table == *t && m.column == *c));
    let mut total = Sealed::default();
    for c in columns {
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
    let Some(t) = locking_table(st, &c.table, &c.column).await? else {
        return Ok(Sealed::default());
    };
    let walk = walk(st, &t, &c.column, None, PASS_STATEMENT_TIMEOUT).await?;
    remember(st, c, &walk);
    // Finishing takes ACCESS EXCLUSIVE: only when this walk left nothing, and an ordinary read
    // finds nothing either.
    if walk.complete
        && walk.left == 0
        && !st.sealer.stopping()
        && !any_waiting(st, &t, &c.column, PASS_STATEMENT_TIMEOUT).await?
    {
        st.sealer.finish_attempts.fetch_add(1, Ordering::SeqCst);
        try_finish(st, &c.table, &c.column).await?;
    }
    Ok(walk.done)
}

/// Keep the owners a complete walk left waiting, for the `/v1` hook.
fn remember(st: &AppState, c: &ManifestColumn, walk: &Walk) {
    let key = (c.table.clone(), c.column.clone());
    let mut waiting = st.sealer.waiting.lock().unwrap();
    if walk.complete {
        waiting.insert(key, walk.waiting_owners.clone());
    } else {
        waiting
            .entry(key)
            .or_default()
            .extend(walk.waiting_owners.iter().cloned());
    }
}

/// Whether the column holds any Waiting cell, by an ordinary read (no lock beyond `ACCESS SHARE`).
async fn any_waiting(
    st: &AppState,
    t: &Table,
    column: &str,
    timeout: &str,
) -> Result<bool, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '{timeout}'",
        pg::LOCK_TIMEOUT
    ))
    .await?;
    let qc = quote_ident(column);
    let found: bool = tx
        .query_one(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {} WHERE left({qc}, 4) = 'hs0.')",
                t.sql_name()
            ),
            &[],
        )
        .await?
        .get(0);
    tx.commit().await?;
    Ok(found)
}

/// Finish the lock if no Waiting cell is left; a busy schema lock leaves it for the next tick.
async fn try_finish(st: &AppState, table: &str, column: &str) -> Result<(), ApiError> {
    let guard = match schema_guard(st).await {
        Ok(g) => g,
        Err(e) if e.code == "busy" => return Ok(()),
        Err(e) => return Err(e),
    };
    match finish_locked(st, &guard, table, column, false).await {
        Ok(_) => Ok(()),
        Err(e) if e.code == "busy" => Ok(()),
        Err(e) => Err(e),
    }
}

/// The table holding `table.column`, if it is still there and the column is still `locking`.
async fn locking_table(
    st: &AppState,
    table: &str,
    column: &str,
) -> Result<Option<Table>, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, table, "ACCESS SHARE").await? {
        return Ok(None);
    }
    let t = catalog::table(&*tx, table, None).await?;
    tx.commit().await?;
    Ok(t.filter(|t| {
        t.single_pk().is_some()
            && t.column("owner").is_some_and(|o| o.pg_type == "text")
            && t.column(column)
                .is_some_and(|col| col.constraint == Some(LockState::Locking))
    }))
}

/// One row read by the sealer: its primary key (as JSON), owner, and Waiting cell.
struct Waiting {
    pk: Value,
    owner: String,
    cell: String,
}

/// The fate of each owner, looked up in the Key Gate off the async worker threads.
pub(crate) async fn fates(
    st: &AppState,
    owners: Vec<String>,
) -> Result<HashMap<String, OwnerFate>, ApiError> {
    if owners.is_empty() {
        return Ok(HashMap::new());
    }
    let gate = st.gate.clone();
    tokio::task::spawn_blocking(move || {
        owners
            .into_iter()
            .map(|o| {
                let f = owner_fate(&gate, &o);
                (o, f)
            })
            .collect()
    })
    .await
    .map_err(ApiError::internal)
}

/// Walk the column's Waiting cells (of one `owner`, or all) in primary-key order, `BATCH` at a
/// time, and replace each whose owner has keys (Sealed) or was deleted (`NULL`).
async fn walk(
    st: &AppState,
    t: &Table,
    column: &str,
    owner: Option<&str>,
    timeout: &str,
) -> Result<Walk, ApiError> {
    let pk = t.single_pk().unwrap_or_default().to_string();
    let mut fate_of: HashMap<String, OwnerFate> = HashMap::new();
    let mut after: Option<Value> = None;
    let mut out = Walk::default();
    loop {
        if st.sealer.stopping() {
            return Ok(out);
        }
        let batch = read_waiting(st, t, &pk, column, owner, after.as_ref(), timeout).await?;
        let full = batch.len() as i64 == BATCH;
        let Some(last) = batch.last() else { break };
        after = Some(last.pk.clone());
        let new: Vec<String> = batch
            .iter()
            .map(|w| w.owner.clone())
            .filter(|o| !fate_of.contains_key(o))
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        fate_of.extend(fates(st, new).await?);
        let salt = crypto::random::<16>();
        let hash = |cell: &str| {
            let mut salted = salt.to_vec();
            salted.extend_from_slice(cell.as_bytes());
            hex(&crypto::sha256(&salted))
        };
        let (mut seals, mut removals) = (Vec::new(), Vec::new());
        let mut unreadable = 0;
        for w in &batch {
            let replacement = |new: Value| json!({ "k": { &pk: w.pk }, "o": w.owner, "h": hash(&w.cell), "n": new });
            match &fate_of[&w.owner] {
                OwnerFate::Seal(key) => {
                    let ctx = CellCtx {
                        project: &st.project,
                        table: &t.name,
                        column,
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
                OwnerFate::Wait => {
                    out.left += 1;
                    out.waiting_owners.insert(w.owner.clone());
                }
                OwnerFate::NoKeys => {
                    out.left += 1;
                    st.sealer.anomaly(&w.owner);
                }
                OwnerFate::Unknown => out.left += 1,
            }
        }
        drop(batch);
        if unreadable > 0 {
            out.left += unreadable;
            tracing::warn!(
                "sealer: {}.{column}: {unreadable} Waiting cells do not hold a JSON value and were left; purge them",
                t.name,
            );
        }
        let wanted = (seals.len() + removals.len()) as u64;
        let mut changed = 0;
        if !seals.is_empty() {
            let n = apply(st, t, &pk, column, &salt, seals, timeout).await?;
            out.done.sealed += n;
            changed += n;
        }
        if !removals.is_empty() {
            let n = apply(st, t, &pk, column, &salt, removals, timeout).await?;
            out.done.removed += n;
            changed += n;
        }
        // A replacement whose condition no longer held: the row changed meanwhile, and may hold
        // a newer Waiting cell.
        out.left += wanted - changed;
        if !full {
            break;
        }
    }
    out.complete = true;
    Ok(out)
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
    timeout: &str,
) -> Result<Vec<Waiting>, ApiError> {
    let (table, qpk, qc) = (t.sql_name(), quote_ident(pk), quote_ident(column));
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '{timeout}'",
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

/// Apply replacements `[{k: {pk: value}, o: owner, h: hex sha256(salt || old cell), n: new
/// cell or null}]` in one transaction. A row is changed only if its key, owner and cell are
/// still the ones read. Returns the number of rows changed.
async fn apply(
    st: &AppState,
    t: &Table,
    pk: &str,
    column: &str,
    salt: &[u8],
    replacements: Vec<Value>,
    timeout: &str,
) -> Result<u64, ApiError> {
    let (table, qpk, qc) = (t.sql_name(), quote_ident(pk), quote_ident(column));
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '{timeout}'",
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
                   AND encode(sha256($2::bytea || convert_to(x.{qc}, 'UTF8')), 'hex') = u.h"
            ),
            &[&Value::Array(replacements), &salt],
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
    let t = locking_table(st, table, column)
        .await?
        .ok_or_else(|| ApiError::not_found("no such locking column"))?;
    let key = t.single_pk().unwrap_or_default().to_string();
    let salt = crypto::random::<16>();
    let mut salted = salt.to_vec();
    salted.extend_from_slice(old.as_bytes());
    let r = json!({ "k": { &key: pk }, "o": owner, "h": hex(&crypto::sha256(&salted)), "n": new });
    apply(st, &t, &key, column, &salt, vec![r], PASS_STATEMENT_TIMEOUT).await
}

/// The `/v1` hook (§5): a signed-in user whom the last pass left waiting for keys, and who has
/// keys now (an imported user who just claimed, a sign-up just finished), has their Waiting
/// cells sealed before the request runs. For everyone else it costs one in-memory lookup. It
/// never fails the request, and gives up after 5 s (its statements stop at 4 s).
pub(crate) async fn on_v1_request(st: &Arc<AppState>, headers: &HeaderMap) {
    if !st.sealer.anyone_waiting() || !headers.contains_key("authorization") {
        return;
    }
    let work = async {
        let (st2, h) = (st.clone(), headers.clone());
        let Ok(Ok(Caller::User(uid))) = tokio::task::spawn_blocking(move || caller(&st2, &h)).await
        else {
            return;
        };
        let columns: Vec<ColumnKey> = st
            .sealer
            .waiting
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, owners)| owners.contains(&uid))
            .map(|(k, _)| k.clone())
            .collect();
        if columns.is_empty() {
            return;
        }
        match fates(st, vec![uid.clone()])
            .await
            .ok()
            .and_then(|mut f| f.remove(&uid))
        {
            Some(OwnerFate::Seal(_)) => {}
            Some(OwnerFate::NoKeys) => return st.sealer.anomaly(&uid),
            _ => return,
        }
        for (table, column) in columns {
            let lock = st.sealer.column_lock(&table, &column);
            // A pass already on this column covers the user.
            let Ok(_held) = lock.try_lock() else { continue };
            st.sealer.hook_scans.fetch_add(1, Ordering::SeqCst);
            let result = async {
                let Some(t) = locking_table(st, &table, &column).await? else {
                    return Ok(());
                };
                let w = walk(st, &t, &column, Some(&uid), HOOK_STATEMENT_TIMEOUT).await?;
                let nobody_left = {
                    let mut waiting = st.sealer.waiting.lock().unwrap();
                    let set = waiting.entry((table.clone(), column.clone())).or_default();
                    set.remove(&uid);
                    set.is_empty()
                };
                if w.done.sealed + w.done.removed == 0 {
                    return Ok(());
                }
                // This user's cells were the last ones: finish the lock now, so this very
                // response carries the new manifest version (§3.2) and the user's next write
                // (a settle) is not refused as stale. Otherwise the background pass looks.
                if nobody_left
                    && w.left == 0
                    && !any_waiting(st, &t, &column, HOOK_STATEMENT_TIMEOUT).await?
                {
                    st.sealer.finish_attempts.fetch_add(1, Ordering::SeqCst);
                    try_finish(st, &table, &column).await
                } else {
                    st.sealer.wake.notify_one();
                    Ok(())
                }
            }
            .await;
            match result {
                Ok(()) => {}
                Err(e) => tracing::warn!("sealer: {table}.{column}: {}", e.message),
            }
        }
    };
    if tokio::time::timeout(USER_HOOK_WAIT, work).await.is_err() {
        tracing::warn!(
            "sealer: sealing a user's cells took longer than 5 s; the next pass continues"
        );
    }
}

/// What a purge would do (§6.3, `{"dry_run": true}`): Waiting cells it would seal first, those
/// it would then remove, and those of active accounts without a key, which make it answer
/// `409 purge_incomplete`.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PurgePlan {
    pub to_seal: u64,
    pub to_remove: u64,
    pub kept_for_active_users: u64,
}

/// `POST …/purge` with `{"dry_run": true}`: the Waiting cells of the `locking` column by their
/// owners' accounts in the Key Gate, as the purge would treat them. Reads only.
pub async fn purge_plan(st: &AppState, table: &str, column: &str) -> Result<PurgePlan, ApiError> {
    let Some(t) = locking_table(st, table, column).await? else {
        return Err(not_locking(table, column));
    };
    let rows = {
        let mut conn = pg::admin_conn(st).await?;
        let tx = conn.transaction().await?;
        tx.batch_execute(&format!(
            "SET TRANSACTION READ ONLY; {}; SET LOCAL statement_timeout = '{PASS_STATEMENT_TIMEOUT}'",
            pg::LOCK_TIMEOUT
        ))
        .await?;
        let qc = quote_ident(column);
        let rows = tx
            .query(
                &format!(
                    "SELECT \"owner\", count(*)::int8 FROM {} WHERE left({qc}, 4) = 'hs0.'
                     GROUP BY \"owner\"",
                    t.sql_name()
                ),
                &[],
            )
            .await?;
        tx.commit().await?;
        rows
    };
    let counts: Vec<(Option<String>, i64)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    let fate_of = fates(st, counts.iter().filter_map(|(o, _)| o.clone()).collect()).await?;
    let mut plan = PurgePlan::default();
    for (owner, n) in counts {
        let n = n as u64;
        match owner.as_ref().and_then(|o| fate_of.get(o)) {
            Some(OwnerFate::Seal(_)) => plan.to_seal += n,
            Some(OwnerFate::NoKeys) => plan.kept_for_active_users += n,
            _ => plan.to_remove += n,
        }
    }
    Ok(plan)
}

fn not_locking(table: &str, column: &str) -> ApiError {
    ApiError::conflict(
        "not_locking",
        format!("{table}.{column} is not a column being locked"),
    )
}

/// What a purge did.
pub struct Purged {
    pub sealed: u64,
    pub purged: u64,
    pub version: u64,
}

/// `POST /admin/tables/{t}/columns/{c}/purge` (§5): under the column's mutex, a full sealer pass
/// on the column, so every value whose owner has keys is sealed; then, under `ACCESS
/// EXCLUSIVE`, the Waiting cells that are left (owners who never signed in, or deleted) are set
/// to `NULL` and the lock is finished. An active account without a key is never purged: its
/// cells are left and the purge answers `409 purge_incomplete`.
pub async fn purge(st: &AppState, table: &str, column: &str) -> Result<Purged, ApiError> {
    let not_locking = || not_locking(table, column);
    let lock = st.sealer.column_lock(table, column);
    let _held = lock.lock().await;
    let mut done = Sealed::default();
    for _ in 0..PURGE_ATTEMPTS {
        let Some(t) = locking_table(st, table, column).await? else {
            return Err(not_locking());
        };
        let w = walk(st, &t, column, None, PASS_STATEMENT_TIMEOUT).await?;
        if !w.complete {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "shutting_down",
                "the server is shutting down; purge again after it restarts",
            ));
        }
        done.add(w.done);
        let guard = schema_guard(st).await?;
        complete_pending(st, &guard).await;
        match finish_locked(st, &guard, table, column, true).await? {
            Finish::Locked { purged, version } => {
                return Ok(Purged {
                    sealed: done.sealed,
                    purged: purged + done.removed,
                    version,
                })
            }
            Finish::NotLocking => return Err(not_locking()),
            // An owner got keys after the walk: seal again.
            Finish::Waiting => continue,
            Finish::OwnersWithoutKeys { rows, owners } => {
                for o in &owners {
                    st.sealer.anomaly(o);
                }
                return Err(ApiError::conflict(
                    "purge_incomplete",
                    format!(
                        "{rows} Waiting cells belong to {} accounts that are active but have no \
                         key, which should not happen; they were left, and nothing was purged \
                         ({} values were sealed). The account ids are in the server log",
                        owners.len(),
                        done.sealed
                    ),
                ));
            }
        }
    }
    Err(ApiError::conflict(
        "busy",
        "owners kept signing in during the purge; try again",
    ))
}
