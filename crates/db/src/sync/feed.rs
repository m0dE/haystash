//! `GET /v1/changes/{table}` (§6.4.3): one page of a user's changed rows and deleted keys, and
//! the sealed cursor that continues it.

use super::{DEFAULT_PAGE, MAX_PAGE, PAGE_BYTES, XID_COLUMN};
use crate::access::Access;
use crate::auth::{caller, Caller};
use crate::catalog::{quote_ident, Table};
use crate::data::{self, json_text, RequestConn};
use crate::error::{respond, ApiError};
use crate::pg::act_as;
use crate::query::{Param, Sql};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64, Transcript};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio_postgres::{IsolationLevel, Transaction};

/// Rows fetched from Postgres at a time while a page is filled.
const FETCH: i32 = 50;

const ROWS: u8 = 0;
const TOMBSTONES: u8 = 1;
const IDLE: u8 = 2;

/// Where a device is in a table's change feed (§6.4.3). Sealed before it leaves the server.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Cursor {
    /// The cluster's `system_identifier`.
    sid: String,
    /// Its timeline.
    tl: i32,
    /// The table's generation.
    g: i64,
    /// Phase: rows, tombstones, or idle (the range `[lo, hi)` is done).
    ph: u8,
    lo: u64,
    hi: u64,
    /// Position inside the phase: the last `(xid, pk)` sent.
    px: Option<u64>,
    pk: Option<String>,
    /// A full sync: rows only, from 0.
    full: bool,
}

fn cursor_aad(project: &str, user: &str, table: &str) -> Vec<u8> {
    let mut t = Transcript::new("haystash-sync-cursor:v1");
    t.str(project).str(user).str(table);
    t.into_bytes()
}

fn seal_cursor(st: &AppState, user: &str, table: &str, c: &Cursor) -> String {
    let plain = serde_json::to_vec(c).expect("a cursor serializes");
    let (iv, ct) = crypto::seal(
        &st.sync.cursor_key,
        &plain,
        &cursor_aad(&st.project, user, table),
    );
    b64(&[&iv[..], &ct].concat())
}

fn open_cursor(st: &AppState, user: &str, table: &str, text: &str) -> Option<Cursor> {
    let raw = unb64(text).ok()?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let iv: [u8; 12] = raw[..12].try_into().ok()?;
    let plain = crypto::open(
        &st.sync.cursor_key,
        &iv,
        &raw[12..],
        &cursor_aad(&st.project, user, table),
    )
    .ok()?;
    serde_json::from_slice(&plain).ok()
}

fn resync() -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "resync_required",
        "this cursor can no longer be continued; sync again from the start (no since)",
    )
}

// ---- GET /v1/changes/{table} -------------------------------------------------------------------

pub(crate) async fn changes(
    State(st): State<Arc<AppState>>,
    Path(name): Path<String>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    respond(changes_inner(&st, &name, &headers, &params).await)
}

/// The user a request for offline data comes from (§6.4.3, §6.4.5).
pub(crate) fn session_user(who: &Caller) -> Result<&str, ApiError> {
    match who {
        Caller::User(uid) => Ok(uid),
        Caller::Anon => Err(ApiError::unauthorized("sign in to sync")),
        Caller::Service => Err(ApiError::forbidden(
            "session_required",
            "only a signed-in user syncs offline tables",
        )),
    }
}

/// Offline table `name` as `who` reaches it to sync (§6.4.3, §6.4.5): a table that is not
/// offline, or not of owner access, is `404` as if it did not exist.
pub(crate) async fn reachable_offline(
    st: &AppState,
    tx: &Transaction<'_>,
    who: &Caller,
    name: &str,
) -> Result<Table, ApiError> {
    let t = data::reachable(st, tx, who, name, false).await?;
    if !t.offline_ready() || t.access != Access::Owner {
        return Err(no_offline_table(name));
    }
    Ok(t)
}

fn no_offline_table(name: &str) -> ApiError {
    ApiError::not_found(format!("no offline table named {name:?}"))
}

/// `since` and `limit` of the query string; nothing else is taken.
fn feed_params(params: &[(String, String)]) -> Result<(Option<&str>, i64), ApiError> {
    let (mut since, mut limit) = (None, DEFAULT_PAGE);
    for (k, v) in params {
        match k.as_str() {
            "since" => since = Some(v.as_str()),
            "limit" => {
                limit = v
                    .parse::<i64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        ApiError::bad("invalid_query", "limit must be a whole number above 0")
                    })?
                    .min(MAX_PAGE)
            }
            _ => {
                return Err(ApiError::bad(
                    "invalid_query",
                    "the change feed takes since and limit only",
                ))
            }
        }
    }
    Ok((since, limit))
}

async fn changes_inner(
    st: &AppState,
    name: &str,
    headers: &HeaderMap,
    params: &[(String, String)],
) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let uid = session_user(&who)?.to_string();
    let (since, limit) = feed_params(params)?;
    let page = RequestConn::with(st, async |conn| {
        reset_if_restored(st, conn, name).await?;
        page_in(st, conn, &who, &uid, name, since, limit).await
    })
    .await?;
    Ok(json_text(StatusCode::OK, page))
}

/// The `system_identifier` of the cluster as the server sees it (a test can fake a restore).
fn fake_sid(st: &AppState) -> Option<String> {
    #[cfg(feature = "test-hooks")]
    if let Some(fake) = st.sync.fake_system_identifier.lock().unwrap().clone() {
        return Some(fake);
    }
    let _ = st;
    None
}

/// The current timeline: from the name of the WAL file being written, which changes at
/// promotion (`pg_control_checkpoint()` only after the next checkpoint); on a standby, from the
/// last checkpoint.
const TIMELINE_SQL: &str = "CASE WHEN pg_is_in_recovery()
      THEN (SELECT timeline_id FROM pg_control_checkpoint())
      ELSE ('x' || left(pg_walfile_name(pg_current_wal_lsn()), 8))::bit(32)::int END";

/// Table `name`'s generation and watermark belong to this cluster (§6.4.3). `haystash_sync.state`
/// is ordinary data: a dump restored into another cluster brings back a watermark from that
/// cluster's transaction counter, possibly above every cursor this one will ever make (endless
/// `410`s). So when the stored `system_identifier` is not this cluster's, or the watermark is
/// above the current `pg_snapshot_xmax` (impossible here), the table gets a new generation, a
/// watermark of 0 and no tombstones (every device syncs it in full again). A state written before
/// `sid` existed just records it.
async fn reset_if_restored(
    st: &AppState,
    conn: &deadpool_postgres::Object,
    name: &str,
) -> Result<(), ApiError> {
    let fake = fake_sid(st);
    let reset = conn
        .query(
            "WITH cur AS (
               SELECT coalesce($2::text, (SELECT system_identifier::text FROM pg_control_system()))
                        AS sid,
                      pg_snapshot_xmax(pg_current_snapshot()) AS xmax),
             old AS (
               SELECT s.tbl, (s.sid IS NOT NULL OR s.watermark > cur.xmax) AS reset
               FROM haystash_sync.state s, cur
               WHERE s.tbl = $1 AND (s.sid IS DISTINCT FROM cur.sid OR s.watermark > cur.xmax)
               FOR UPDATE OF s),
             fixed AS (
               UPDATE haystash_sync.state s SET
                 sid = cur.sid,
                 generation = CASE WHEN old.reset THEN nextval('haystash_sync.generation')
                                   ELSE s.generation END,
                 watermark = CASE WHEN old.reset THEN '0'::xid8 ELSE s.watermark END
               FROM cur, old WHERE s.tbl = old.tbl
               RETURNING old.reset),
             gone AS (
               DELETE FROM haystash_sync.tombstones d
               WHERE d.tbl = $1 AND EXISTS (SELECT 1 FROM fixed WHERE fixed.reset))
             SELECT reset FROM fixed",
            &[&name, &fake],
        )
        .await?;
    if reset.iter().any(|r| r.get::<_, bool>(0)) {
        tracing::warn!(
            "table {name:?}: its offline state came from another cluster (a restore) or is ahead \
             of this one's transactions; new generation, every device syncs it in full again"
        );
    }
    Ok(())
}

/// The cluster, the table's offline state and the snapshot a page is read in.
struct Snapshot {
    /// The cluster's `system_identifier` (or the one a test fakes).
    sid: String,
    tl: i32,
    /// `pg_snapshot_xmin`: every transaction below it has ended.
    xmin: u64,
    xmax: u64,
    watermark: u64,
    /// `None` when the table has no offline state.
    generation: Option<i64>,
}

impl Snapshot {
    async fn read(st: &AppState, tx: &Transaction<'_>, name: &str) -> Result<Snapshot, ApiError> {
        let now = tx
            .query_one(
                &format!(
                    "SELECT s.system_identifier::text, {TIMELINE_SQL},
                    pg_snapshot_xmin(pg_current_snapshot())::text,
                    pg_snapshot_xmax(pg_current_snapshot())::text,
                    st.generation, st.watermark::text
             FROM pg_control_system() s
             LEFT JOIN haystash_sync.state st ON st.tbl = $1"
                ),
                &[&name],
            )
            .await?;
        let xid = |i: usize| -> Result<u64, ApiError> {
            now.get::<_, Option<String>>(i)
                .unwrap_or_else(|| "0".into())
                .parse()
                .map_err(ApiError::internal)
        };
        Ok(Snapshot {
            sid: fake_sid(st).unwrap_or_else(|| now.get(0)),
            tl: now.get(1),
            xmin: xid(2)?,
            xmax: xid(3)?,
            watermark: xid(5)?,
            generation: now.get(4),
        })
    }
}

/// Where a page starts: without `since`, a full sync from 0; else the sealed cursor `since`,
/// which must be this user's for this table, on this cluster, timeline and generation, and not
/// ahead of `now` or behind the table's watermark (`410 resync_required` otherwise). An idle
/// cursor goes on with the range from where it ended to `now`.
fn start_cursor(
    st: &AppState,
    uid: &str,
    name: &str,
    since: Option<&str>,
    now: Snapshot,
    generation: i64,
) -> Result<Cursor, ApiError> {
    let Some(text) = since else {
        return Ok(Cursor {
            sid: now.sid,
            tl: now.tl,
            g: generation,
            ph: ROWS,
            lo: 0,
            hi: now.xmin,
            px: None,
            pk: None,
            full: true,
        });
    };
    let c = open_cursor(st, uid, name, text).ok_or_else(resync)?;
    if c.sid != now.sid || c.tl != now.tl || c.g != generation || c.hi > now.xmax {
        return Err(resync());
    }
    let c = if c.ph == IDLE {
        if now.xmin < c.hi {
            return Err(resync());
        }
        Cursor {
            ph: ROWS,
            lo: c.hi,
            hi: now.xmin,
            px: None,
            pk: None,
            full: false,
            ..c
        }
    } else {
        c
    };
    if !c.full && c.lo < now.watermark {
        return Err(resync());
    }
    Ok(c)
}

/// One page, in one `REPEATABLE READ` transaction (§6.4.3).
async fn page_in(
    st: &AppState,
    conn: &mut deadpool_postgres::Object,
    who: &Caller,
    uid: &str,
    name: &str,
    since: Option<&str>,
    limit: i64,
) -> Result<String, ApiError> {
    let tx = conn
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let t = reachable_offline(st, &tx, who, name).await?;
    let missing = || no_offline_table(name);
    let pk = t.single_pk().ok_or_else(missing)?.to_string();
    let now = Snapshot::read(st, &tx, name).await?;
    let generation = now.generation.ok_or_else(missing)?;
    let mut c = start_cursor(st, uid, name, since, now, generation)?;
    act_as(&tx, &st.roles, who, st.cfg.statement_timeout).await?;
    let mut page = Page::default();
    while c.ph != IDLE && !page.full(limit) {
        fill_phase(&tx, &t, &pk, name, &mut c, &mut page, limit).await?;
    }
    tx.commit().await?;
    let more = c.ph != IDLE;
    let cursor = seal_cursor(st, uid, name, &c);
    Ok(format!(
        "{{\"rows\":[{}],\"deleted\":{},\"cursor\":{},\"more\":{more},\"full\":{}}}",
        page.rows.join(","),
        serde_json::to_string(&page.deleted).map_err(ApiError::internal)?,
        serde_json::to_string(&cursor).map_err(ApiError::internal)?,
        c.full
    ))
}

/// What a page carries so far.
#[derive(Default)]
struct Page {
    /// Rows, as JSON text.
    rows: Vec<String>,
    /// Keys of deleted rows.
    deleted: Vec<String>,
    items: i64,
    /// About how many bytes the items take.
    bytes: usize,
}

impl Page {
    fn full(&self, limit: i64) -> bool {
        self.items >= limit || self.bytes >= PAGE_BYTES
    }
}

/// Add to `page` from the phase cursor `c` is in, until the page is full or the phase done,
/// and move `c` along: past the last item added, or on to the next phase.
async fn fill_phase(
    tx: &Transaction<'_>,
    t: &Table,
    pk: &str,
    name: &str,
    c: &mut Cursor,
    page: &mut Page,
    limit: i64,
) -> Result<(), ApiError> {
    let want = limit - page.items;
    let sql = phase_query(c, t, pk, name, want);
    let portal = tx.bind(&sql.text, &sql.refs()).await?;
    let mut fetched = 0i64;
    let mut stopped = false;
    'fetch: loop {
        let batch = tx.query_portal(&portal, FETCH).await?;
        if batch.is_empty() {
            break;
        }
        for row in batch {
            if fetched == want || page.full(limit) {
                stopped = true;
                break 'fetch;
            }
            fetched += 1;
            let x: String = row.get(0);
            let key: String = row.get(1);
            if c.ph == ROWS {
                let text: String = row.get(2);
                page.bytes += text.len() + 1;
                page.rows.push(text);
            } else {
                page.bytes += key.len() + 3;
                page.deleted.push(key.clone());
            }
            page.items += 1;
            c.px = Some(x.parse().map_err(ApiError::internal)?);
            c.pk = Some(key);
        }
    }
    if !stopped && fetched <= want {
        // The phase is done.
        c.ph = if c.ph == ROWS && !c.full {
            TOMBSTONES
        } else {
            IDLE
        };
        c.px = None;
        c.pk = None;
    }
    Ok(())
}

/// The query for the next `want` items (and one more, to tell whether there are more) of the
/// phase cursor `c` is in: the user's rows written in `[lo, hi)`, or their tombstones, after
/// the cursor's position.
fn phase_query(c: &Cursor, t: &Table, pk: &str, name: &str, want: i64) -> Sql {
    let mut sql = Sql::default();
    let lo = sql.bind(Param::Text(c.lo.to_string()));
    let hi = sql.bind(Param::Text(c.hi.to_string()));
    let n = sql.bind(Param::Int(want + 1));
    let pkq = quote_ident(pk);
    if c.ph == ROWS {
        let after = match (c.px, &c.pk) {
            (Some(px), Some(key)) => {
                let px = sql.bind(Param::Text(px.to_string()));
                let key = sql.bind(Param::Text(key.clone()));
                format!(
                    "t.{XID_COLUMN} >= {lo}::text::xid8 AND \
                     (t.{XID_COLUMN}, t.{pkq}) > ({px}::text::xid8, {key}::text::uuid)"
                )
            }
            _ => format!("t.{XID_COLUMN} >= {lo}::text::xid8"),
        };
        let r = t.row_alias();
        // A full sync takes every row there is now, also those written after `h` (the
        // range after it brings them again, and whatever changed meanwhile).
        let below = if c.full {
            format!("{hi}::text::xid8 IS NOT NULL")
        } else {
            format!("t.{XID_COLUMN} < {hi}::text::xid8")
        };
        sql.text = format!(
            "SELECT t.{XID_COLUMN}::text, t.{pkq}::text,
                        (SELECT to_json({r})::text FROM (SELECT {star}) AS {r})
                 FROM {table} AS t
                 WHERE t.\"owner\" = nullif(current_setting('hs.uid', true), '')
                   AND {below} AND {after}
                 ORDER BY t.{XID_COLUMN}, t.{pkq} LIMIT {n}::int8",
            star = t.star("t"),
            table = t.sql_name(),
        );
    } else {
        let tbl = sql.bind(Param::Text(name.to_string()));
        let after = match (c.px, &c.pk) {
            (Some(px), Some(key)) => {
                let px = sql.bind(Param::Text(px.to_string()));
                let key = sql.bind(Param::Text(key.clone()));
                format!(
                    "d.xid >= {lo}::text::xid8 AND (d.xid, d.pk) > ({px}::text::xid8, {key}::text)"
                )
            }
            _ => format!("d.xid >= {lo}::text::xid8"),
        };
        // A key that exists again as this user's row is not deleted. The owner test is
        // explicit, not left to row-level security: a key moved to another owner is deleted
        // for this one.
        sql.text = format!(
            "SELECT d.xid::text, d.pk, NULL::text FROM haystash_sync.tombstones d
                 WHERE d.tbl = {tbl} AND d.owner = nullif(current_setting('hs.uid', true), '')
                   AND d.xid < {hi}::text::xid8 AND {after}
                   AND NOT EXISTS (SELECT 1 FROM {table} AS t WHERE t.{pkq} = d.pk::uuid
                     AND t.\"owner\" = d.owner)
                 ORDER BY d.xid, d.pk LIMIT {n}::int8",
            table = t.sql_name(),
        );
    }
    sql
}
