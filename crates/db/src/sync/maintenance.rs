//! The hourly maintenance of offline tables (§6.4.3): expired tombstones, old recorded
//! operations, and those of deleted accounts.

use super::APPLIED_RETENTION;
use crate::error::ApiError;
use crate::{pg, AppState};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio_postgres::Transaction;

/// What one maintenance pass removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Maintained {
    pub tombstones_expired: u64,
    pub tombstones_of_deleted_accounts: u64,
    pub applied_removed: u64,
}

/// One maintenance pass (§6.4.3): tombstones older than the retention (raising each table's
/// watermark above the newest xid removed), recorded operations older than 30 days, tombstones
/// and recorded operations of deleted accounts, and tombstones of tables no longer offline.
pub async fn maintain(st: &AppState) -> Result<Maintained, ApiError> {
    let mut out = Maintained::default();
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    expire(st, &tx, &mut out).await?;
    tx.commit().await?;
    forget_deleted_accounts(st, &conn, &mut out).await?;
    Ok(out)
}

/// Tombstones past the retention, with the watermarks they raise; tombstones of tables no
/// longer offline; recorded operations past `APPLIED_RETENTION`.
async fn expire(st: &AppState, tx: &Transaction<'_>, out: &mut Maintained) -> Result<(), ApiError> {
    let secs = st.cfg.tombstone_retention.as_secs_f64();
    let expired = tx
        .query(
            "WITH gone AS (
               DELETE FROM haystash_sync.tombstones
               WHERE deleted_at < now() - make_interval(secs => $1)
               RETURNING tbl, xid)
             SELECT tbl, max(xid)::text, count(*)::int8 FROM gone GROUP BY tbl",
            &[&secs],
        )
        .await?;
    for row in &expired {
        let (tbl, max, n): (String, String, i64) = (row.get(0), row.get(1), row.get(2));
        tx.execute(
            "UPDATE haystash_sync.state
             SET watermark = greatest(watermark, ($2::text::numeric + 1)::text::xid8)
             WHERE tbl = $1",
            &[&tbl, &max],
        )
        .await?;
        out.tombstones_expired += n as u64;
    }
    let orphans = tx
        .execute(
            "DELETE FROM haystash_sync.tombstones d
             WHERE NOT EXISTS (SELECT 1 FROM haystash_sync.state s WHERE s.tbl = d.tbl)",
            &[],
        )
        .await?;
    out.tombstones_expired += orphans;
    let applied_secs = APPLIED_RETENTION.as_secs_f64();
    out.applied_removed += tx
        .execute(
            "DELETE FROM haystash_sync.applied WHERE at < now() - make_interval(secs => $1)",
            &[&applied_secs],
        )
        .await?;
    Ok(())
}

/// The tombstones and recorded operations of accounts the Key Gate says were deleted.
async fn forget_deleted_accounts(
    st: &AppState,
    conn: &tokio_postgres::Client,
    out: &mut Maintained,
) -> Result<(), ApiError> {
    let owners: Vec<String> = conn
        .query(
            "SELECT owner FROM haystash_sync.tombstones
             UNION SELECT owner FROM haystash_sync.applied",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut deleted = Vec::new();
    for o in owners {
        if st.gate.account_state(&o).await == haystash_gate::AccountState::Deleted {
            deleted.push(o);
        }
    }
    if deleted.is_empty() {
        return Ok(());
    }
    out.tombstones_of_deleted_accounts = conn
        .execute(
            "DELETE FROM haystash_sync.tombstones WHERE owner = ANY ($1)",
            &[&deleted],
        )
        .await?;
    out.applied_removed += conn
        .execute(
            "DELETE FROM haystash_sync.applied WHERE owner = ANY ($1)",
            &[&deleted],
        )
        .await?;
    Ok(())
}

/// How often the maintenance pass runs.
const MAINTENANCE_EVERY: Duration = Duration::from_secs(3600);

/// The maintenance task: a pass at start and every hour, until `stop`.
pub(crate) async fn maintenance(st: Arc<AppState>, mut stop: tokio::sync::watch::Receiver<bool>) {
    loop {
        if let Err(e) = maintain(&st).await {
            tracing::warn!("offline tables: maintenance pass failed: {}", e.message);
        }
        tokio::select! {
            _ = stop.wait_for(|s| *s) => return,
            () = tokio::time::sleep(MAINTENANCE_EVERY) => {}
        }
    }
}

/// `sync_lag` of `GET /admin/overview` (§6.4.2).
pub(crate) async fn lag(tx: &Transaction<'_>) -> Result<Value, ApiError> {
    let row = tx
        .query_one(
            "SELECT (pg_snapshot_xmax(s)::text::numeric - pg_snapshot_xmin(s)::text::numeric)::int8,
                    (SELECT extract(epoch FROM now() - min(a.xact_start))::float8
                     FROM pg_stat_activity a
                     WHERE a.xact_start IS NOT NULL AND a.pid <> pg_backend_pid()
                       AND (a.backend_xid IS NOT NULL OR a.backend_xmin IS NOT NULL))
             FROM pg_current_snapshot() s",
            &[],
        )
        .await?;
    let (xids, secs): (i64, Option<f64>) = (row.get(0), row.get(1));
    Ok(json!({ "xids": xids, "oldest_transaction_seconds": secs }))
}
