//! One space's storage on a relay: `spaces/<space id>/space.db` (SQLite) and
//! `spaces/<space id>/segments/<segment id>` (sealed segment bytes).
//!
//! The space crate's [`SqliteStore`] holds genesis, member entries, changes, deliveries and small
//! blobs (manifests, acks, gc records, the space head). A second connection on the same file
//! holds what only a relay needs: the arrival log (pull cursors and replication), sender quota
//! usage, inbox arrival times, segment metadata, snapshot heads and per-peer cursors. Both
//! connections are used only under the space's mutex, one after the other.

use crate::error::{RResult, RelayError};
use crate::wire::{SegmentMeta, SpaceUsage, Usage};
use haystash_core::Claim;
use haystash_space::chain::{resolve, MemberView};
use haystash_space::ids::{DeliveryId, Hash32, SegmentId, SenderId, SpaceId};
use haystash_space::inbox::{DeliveryRef, QuotaUsage};
use haystash_space::store::{LocalStore, SqliteStore};
use haystash_space::Genesis;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS relay_log (pos INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL, key TEXT NOT NULL, at_ms INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS relay_log_kind ON relay_log (kind, pos);
    CREATE TABLE IF NOT EXISTS relay_quota (sender TEXT PRIMARY KEY, usage TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS relay_inbox (key TEXT PRIMARY KEY, sender TEXT NOT NULL,
        id TEXT NOT NULL, at_ms INTEGER NOT NULL, size INTEGER NOT NULL,
        removed INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS relay_segments (id TEXT PRIMARY KEY, kind TEXT NOT NULL,
        size INTEGER NOT NULL, at_ms INTEGER NOT NULL, manifest TEXT NOT NULL,
        dropped INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS relay_snapshots (id TEXT PRIMARY KEY, claim TEXT NOT NULL,
        made_ms INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS relay_peers (peer TEXT PRIMARY KEY, pos INTEGER NOT NULL);
";

pub(crate) struct SpaceDb {
    pub space: SpaceId,
    pub store: SqliteStore,
    db: Connection,
    dir: PathBuf,
    view: Option<MemberView>,
}

pub(crate) fn space_dir(data: &Path, space: &SpaceId) -> PathBuf {
    data.join("spaces").join(space.as_str())
}

impl SpaceDb {
    pub fn open(data: &Path, space: &SpaceId) -> RResult<SpaceDb> {
        let dir = space_dir(data, space);
        std::fs::create_dir_all(dir.join("segments"))?;
        let file = dir.join("space.db");
        let store = SqliteStore::open(&file, space.as_str())?;
        let db = Connection::open(&file)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(SCHEMA)?;
        Ok(SpaceDb {
            space: space.clone(),
            store,
            db,
            dir,
            view: None,
        })
    }

    pub fn genesis(&self) -> RResult<Genesis> {
        self.store
            .genesis()?
            .ok_or_else(|| RelayError::not_found("no such space here"))
    }

    /// The resolved member view (cached; recomputed after member entries change).
    pub fn view(&mut self) -> RResult<&MemberView> {
        if self.view.is_none() {
            let g = self.genesis()?;
            self.view = Some(resolve(&g, &self.store.member_entries()?)?);
        }
        Ok(self.view.as_ref().expect("set above"))
    }

    pub fn set_view(&mut self, v: MemberView) {
        self.view = Some(v);
    }

    // ---- arrival log ---------------------------------------------------------------------

    pub fn log(&self, kind: &str, key: &str, now: u64) -> RResult<u64> {
        self.db.execute(
            "INSERT INTO relay_log (kind, key, at_ms) VALUES (?1, ?2, ?3)",
            params![kind, key, now as i64],
        )?;
        Ok(self.db.last_insert_rowid() as u64)
    }

    /// Log rows after `after`, optionally of one kind, oldest first.
    pub fn log_after(
        &self,
        after: u64,
        kind: Option<&str>,
        limit: usize,
    ) -> RResult<Vec<(u64, String, String)>> {
        let mut st = self.db.prepare(
            "SELECT pos, kind, key FROM relay_log WHERE pos > ?1 AND (?2 IS NULL OR kind = ?2)
             ORDER BY pos LIMIT ?3",
        )?;
        let rows = st.query_map(params![after as i64, kind, limit as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn log_head(&self) -> RResult<u64> {
        Ok(self
            .db
            .query_row("SELECT COALESCE(MAX(pos), 0) FROM relay_log", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    // ---- quotas and inbox ------------------------------------------------------------------

    pub fn quota(&self, sender: &SenderId) -> RResult<QuotaUsage> {
        let s: Option<String> = self
            .db
            .query_row(
                "SELECT usage FROM relay_quota WHERE sender = ?1",
                [sender.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match s {
            Some(s) => serde_json::from_str(&s)?,
            None => QuotaUsage::default(),
        })
    }

    pub fn set_quota(&self, sender: &SenderId, u: &QuotaUsage) -> RResult<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO relay_quota (sender, usage) VALUES (?1, ?2)",
            params![sender.as_str(), serde_json::to_string(u)?],
        )?;
        Ok(())
    }

    pub fn inbox_arrived(&self, r: &DeliveryRef, size: usize, now: u64) -> RResult<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO relay_inbox (key, sender, id, at_ms, size) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![r.key(), r.sender.as_str(), r.id.to_b64(), now as i64, size as i64],
        )?;
        Ok(())
    }

    /// Remove a delivery (its queue slot stays, so a replay is not taken in again).
    pub fn inbox_remove(&mut self, r: &DeliveryRef) -> RResult<bool> {
        let removed = self.store.remove_delivery(r)?;
        self.db.execute(
            "UPDATE relay_inbox SET removed = 1 WHERE key = ?1",
            [r.key()],
        )?;
        Ok(removed)
    }

    /// Deliveries waiting since before `cutoff`.
    pub fn inbox_older_than(&self, cutoff: u64) -> RResult<Vec<DeliveryRef>> {
        let mut st = self.db.prepare(
            "SELECT sender, id FROM relay_inbox WHERE removed = 0 AND at_ms <= ?1",
        )?;
        let rows = st.query_map([cutoff as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = vec![];
        for row in rows {
            let (s, id) = row?;
            let id: [u8; 16] = haystash_core::encoding::unb64_fixed(&id)?;
            out.push(DeliveryRef {
                sender: SenderId(s),
                id: DeliveryId(id),
            });
        }
        Ok(out)
    }

    // ---- hot tier --------------------------------------------------------------------------

    fn segment_path(&self, id: &SegmentId) -> PathBuf {
        self.dir.join("segments").join(id.to_b64())
    }

    /// Metadata and whether it was dropped.
    pub fn segment_meta(&self, id: &SegmentId) -> RResult<Option<(SegmentMeta, Claim, bool)>> {
        let row: Option<(String, i64, i64, String, i64)> = self
            .db
            .query_row(
                "SELECT kind, size, at_ms, manifest, dropped FROM relay_segments WHERE id = ?1",
                [id.to_b64()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        Ok(match row {
            None => None,
            Some((kind, size, at, m, dropped)) => Some((
                SegmentMeta {
                    id: *id,
                    kind,
                    size: size as u64,
                    at_ms: at as u64,
                },
                serde_json::from_str(&m)?,
                dropped != 0,
            )),
        })
    }

    pub fn put_segment(
        &self,
        meta: &SegmentMeta,
        manifest: &Claim,
        bytes: &[u8],
    ) -> RResult<()> {
        let path = self.segment_path(&meta.id);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        self.db.execute(
            "INSERT OR REPLACE INTO relay_segments (id, kind, size, at_ms, manifest, dropped)
             VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                meta.id.to_b64(),
                meta.kind,
                meta.size as i64,
                meta.at_ms as i64,
                serde_json::to_string(manifest)?
            ],
        )?;
        Ok(())
    }

    pub fn segment_bytes(&self, id: &SegmentId) -> RResult<Vec<u8>> {
        Ok(std::fs::read(self.segment_path(id))?)
    }

    pub fn drop_segment(&self, id: &SegmentId) -> RResult<()> {
        match std::fs::remove_file(self.segment_path(id)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.db.execute(
            "UPDATE relay_segments SET dropped = 1 WHERE id = ?1",
            [id.to_b64()],
        )?;
        Ok(())
    }

    /// Held (not dropped) segments, oldest first.
    pub fn segments(&self) -> RResult<Vec<SegmentMeta>> {
        let mut st = self.db.prepare(
            "SELECT id, kind, size, at_ms FROM relay_segments WHERE dropped = 0 ORDER BY at_ms, id",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (id, kind, size, at) = row?;
            out.push(SegmentMeta {
                id: Hash32::from_b64(&id)?,
                kind,
                size: size as u64,
                at_ms: at as u64,
            });
        }
        Ok(out)
    }

    pub fn put_snapshot_head(&self, id: &Hash32, claim: &Claim, made_ms: u64) -> RResult<bool> {
        let n = self.db.execute(
            "INSERT OR IGNORE INTO relay_snapshots (id, claim, made_ms) VALUES (?1, ?2, ?3)",
            params![id.to_b64(), serde_json::to_string(claim)?, made_ms as i64],
        )?;
        Ok(n == 1)
    }

    pub fn snapshot_head(&self, id: &Hash32) -> RResult<Option<Claim>> {
        let s: Option<String> = self
            .db
            .query_row(
                "SELECT claim FROM relay_snapshots WHERE id = ?1",
                [id.to_b64()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match s {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    /// The newest snapshot head (by its maker's time).
    pub fn latest_snapshot_head(&self) -> RResult<Option<Claim>> {
        let s: Option<String> = self
            .db
            .query_row(
                "SELECT claim FROM relay_snapshots ORDER BY made_ms DESC, id LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match s {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    // ---- small claims kept as blobs ----------------------------------------------------------

    pub fn put_claim(&mut self, ns: &str, key: &str, c: &Claim) -> RResult<()> {
        self.store.put_blob(ns, key, &serde_json::to_vec(c)?)?;
        Ok(())
    }

    pub fn claim(&self, ns: &str, key: &str) -> RResult<Option<Claim>> {
        Ok(match self.store.blob(ns, key)? {
            Some(b) => Some(serde_json::from_slice(&b)?),
            None => None,
        })
    }

    // ---- replication cursors -----------------------------------------------------------------

    pub fn peer_cursor(&self, peer: &str) -> RResult<u64> {
        let p: Option<i64> = self
            .db
            .query_row("SELECT pos FROM relay_peers WHERE peer = ?1", [peer], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(p.unwrap_or(0) as u64)
    }

    pub fn set_peer_cursor(&self, peer: &str, pos: u64) -> RResult<()> {
        self.db.execute(
            "INSERT OR REPLACE INTO relay_peers (peer, pos) VALUES (?1, ?2)",
            params![peer, pos as i64],
        )?;
        Ok(())
    }

    // ---- metering ------------------------------------------------------------------------------

    pub fn usage(&self) -> RResult<SpaceUsage> {
        let q = |sql: &str| -> RResult<Usage> {
            let (c, b): (i64, i64) = self.db.query_row(sql, [self.space.as_str()], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            Ok(Usage {
                count: c as u64,
                bytes: b as u64,
            })
        };
        let hot: (i64, i64) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM relay_segments WHERE dropped = 0",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(SpaceUsage {
            space: self.space.clone(),
            member_entries: q(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(claim)), 0) FROM members WHERE space = ?1",
            )?,
            changes: q(
                "SELECT COUNT(*), COALESCE(SUM(LENGTH(claim)), 0) FROM changes WHERE space = ?1",
            )?,
            inbox: q("SELECT COUNT(*), COALESCE(SUM(LENGTH(claim)), 0) FROM deliveries
                      WHERE space = ?1 AND claim IS NOT NULL")?,
            hot: Usage {
                count: hot.0 as u64,
                bytes: hot.1 as u64,
            },
        })
    }
}
