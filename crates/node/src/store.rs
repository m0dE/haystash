//! SQLite storage for a node: stream public keys and verified claims. Nothing else.

use haystash_core::stream::{OpBody, OpKind};
use haystash_core::{crypto, encoding::b64, Claim};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use std::path::Path;

/// Bump when the on-disk format changes incompatibly (v3: hybrid post-quantum claims).
pub const SCHEMA: i32 = 3;
/// Refuse to open a database written by an incompatible build, with a clear message instead of
/// failing later with SQL errors. Fresh files are stamped with `version`.
pub fn schema_guard(conn: &Connection, version: i32, what: &str) -> rusqlite::Result<()> {
    let found: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
        [],
        |r| r.get(0),
    )?;
    if tables == 0 {
        return conn.execute_batch(&format!("PRAGMA user_version={version}"));
    }
    if found != version {
        let msg = format!("{what} database is schema v{found}, this build needs v{version}. This build is not compatible with that data: start from an empty data directory (or move the old one aside).");
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISMATCH),
            Some(msg),
        ));
    }
    Ok(())
}

/// One stream's share of a write batch: (stream id, stream public key, verified ops).
pub type StreamBatch = (String, Vec<u8>, Vec<(Claim, OpBody)>);
/// A replication page: (seq, stream, claim JSON) rows, plus the public keys of their streams.
pub type Replication = (Vec<(i64, String, String)>, Vec<(String, Vec<u8>)>);

pub struct Store {
    conn: Connection,
}

#[derive(Clone, Copy)]
pub struct Inserted {
    pub seq: i64,
    pub new: bool,
}

#[derive(serde::Serialize, Default)]
pub struct Stats {
    pub streams: i64,
    pub ops: i64,
    pub bytes: i64,
    pub shards: i64,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        schema_guard(&conn, SCHEMA, "node")?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA wal_autocheckpoint=0;
             CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS streams(id TEXT PRIMARY KEY, pubkey BLOB NOT NULL, floor INTEGER NOT NULL DEFAULT 0, bytes INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE IF NOT EXISTS ops(seq INTEGER PRIMARY KEY AUTOINCREMENT, stream TEXT NOT NULL, id TEXT NOT NULL, snapshot INTEGER NOT NULL,
               size INTEGER NOT NULL, sig TEXT NOT NULL, claim TEXT NOT NULL, UNIQUE(stream, id));
             CREATE INDEX IF NOT EXISTS ops_by_stream ON ops(stream, seq);
             CREATE TABLE IF NOT EXISTS covered(stream TEXT NOT NULL, id TEXT NOT NULL, by_snapshot TEXT NOT NULL, PRIMARY KEY(stream, id)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS shards(stream TEXT NOT NULL, archive TEXT NOT NULL, idx INTEGER NOT NULL, claim TEXT NOT NULL, PRIMARY KEY(stream, archive, idx)) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS witness(log TEXT PRIMARY KEY, sth TEXT NOT NULL, fork TEXT);",
        )?;
        Ok(Store { conn })
    }

    /// Copy the write-ahead log into the database without blocking writers (run off the write path).
    pub fn checkpoint(&self) -> rusqlite::Result<()> {
        self.conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
    }

    pub fn meta(&self, k: &str) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn
            .query_row("SELECT v FROM meta WHERE k=?1", params![k], |r| r.get(0))
            .optional()
    }

    pub fn set_meta(&self, k: &str, v: &[u8]) -> rusqlite::Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO meta(k, v) VALUES(?1, ?2)",
                params![k, v],
            )
            .map(|_| ())
    }

    /// The node's identity seed: given by configuration, or created on first boot.
    pub fn node_seed(&self, given: Option<[u8; 32]>) -> rusqlite::Result<[u8; 32]> {
        if let Some(seed) = given {
            self.set_meta("node_seed", &seed)?;
            return Ok(seed);
        }
        if let Some(Ok(seed)) = self.meta("node_seed")?.map(<[u8; 32]>::try_from) {
            return Ok(seed);
        }
        let seed = crypto::random();
        self.set_meta("node_seed", &seed)?;
        Ok(seed)
    }

    pub fn stream_key(&self, stream: &str) -> rusqlite::Result<Option<Vec<u8>>> {
        self.conn
            .query_row(
                "SELECT pubkey FROM streams WHERE id=?1",
                params![stream],
                |r| r.get(0),
            )
            .optional()
    }

    /// Bytes stored for a stream (a maintained counter: O(1), checked on every write).
    pub fn stream_bytes(&self, stream: &str) -> rusqlite::Result<i64> {
        Ok(self
            .conn
            .query_row(
                "SELECT bytes FROM streams WHERE id=?1",
                params![stream],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// Stored signatures for these ids (an identical signature means an exact replay).
    pub fn known_sigs(
        &self,
        stream: &str,
        ids: &[String],
    ) -> rusqlite::Result<Vec<Option<String>>> {
        let mut q = self
            .conn
            .prepare_cached("SELECT sig FROM ops WHERE stream=?1 AND id=?2")?;
        ids.iter()
            .map(|id| q.query_row(params![stream, id], |r| r.get(0)).optional())
            .collect()
    }

    /// Group commit: many pushes, one transaction.
    pub fn insert_batch(&mut self, items: &[StreamBatch]) -> rusqlite::Result<Vec<Vec<Inserted>>> {
        let tx = self.conn.transaction()?;
        let out = items
            .iter()
            .map(|(s, k, ops)| insert_tx(&tx, s, k, ops))
            .collect::<rusqlite::Result<_>>()?;
        tx.commit()?;
        Ok(out)
    }

    /// Ops after `since`. Below the compaction floor, return the whole current stream.
    pub fn read(
        &self,
        stream: &str,
        since: i64,
        limit: i64,
    ) -> rusqlite::Result<Vec<(i64, String)>> {
        let floor: i64 = self
            .conn
            .query_row(
                "SELECT floor FROM streams WHERE id=?1",
                params![stream],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let from = if since > 0 && since < floor { 0 } else { since };
        let mut q = self.conn.prepare_cached(
            "SELECT seq, claim FROM ops WHERE stream=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = q.query_map(params![stream, from, limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    /// The newest `n` ops of a stream, oldest first (for "recent activity" views).
    pub fn tail(&self, stream: &str, n: i64) -> rusqlite::Result<Vec<(i64, String)>> {
        let mut q = self.conn.prepare_cached(
            "SELECT seq, claim FROM (SELECT seq, claim FROM ops WHERE stream=?1 ORDER BY seq DESC LIMIT ?2) ORDER BY seq",
        )?;
        let rows = q.query_map(params![stream, n], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    pub fn head(&self, stream: &str) -> rusqlite::Result<serde_json::Value> {
        let mut q = self
            .conn
            .prepare_cached("SELECT id FROM ops WHERE stream=?1 ORDER BY id")?;
        let ids = q
            .query_map(params![stream], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(
            serde_json::json!({ "count": ids.len(), "digest": b64(&crypto::sha256(ids.join(",").as_bytes())[..16]) }),
        )
    }

    /// For a storage statement: do we hold the op, or which snapshot compacted it?
    pub fn lookup(&self, stream: &str, op: &str) -> rusqlite::Result<(bool, Option<String>)> {
        if self
            .conn
            .prepare_cached("SELECT 1 FROM ops WHERE stream=?1 AND id=?2")?
            .exists(params![stream, op])?
        {
            return Ok((true, None));
        }
        let mut current = op.to_string();
        for _ in 0..64 {
            let Some(snap) = self
                .conn
                .query_row(
                    "SELECT by_snapshot FROM covered WHERE stream=?1 AND id=?2",
                    params![stream, current],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            else {
                break;
            };
            if let Some(c) = self
                .conn
                .query_row(
                    "SELECT claim FROM ops WHERE stream=?1 AND id=?2",
                    params![stream, snap],
                    |r| r.get(0),
                )
                .optional()?
            {
                return Ok((false, Some(c)));
            }
            current = snap;
        }
        Ok((false, None))
    }

    /// Peer feed: ops after `since` plus the keys of their streams.
    pub fn replicate(&self, since: i64, limit: i64) -> rusqlite::Result<Replication> {
        let mut q = self.conn.prepare_cached(
            "SELECT seq, stream, claim FROM ops WHERE seq>?1 ORDER BY seq LIMIT ?2",
        )?;
        let rows = q
            .query_map(params![since, limit], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?
            .collect::<rusqlite::Result<Vec<(i64, String, String)>>>()?;
        let mut keys = vec![];
        let mut seen = std::collections::BTreeSet::new();
        for (_, s, _) in &rows {
            if seen.insert(s.clone()) {
                keys.push((s.clone(), self.stream_key(s)?.unwrap_or_default()));
            }
        }
        Ok((rows, keys))
    }

    pub fn put_shard(
        &self,
        stream: &str,
        pubkey: &[u8],
        archive: &str,
        idx: u8,
        claim: &str,
    ) -> rusqlite::Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO streams(id, pubkey) VALUES(?1, ?2)",
            params![stream, pubkey],
        )?;
        self.conn
            .execute(
                "INSERT OR IGNORE INTO shards(stream, archive, idx, claim) VALUES(?1, ?2, ?3, ?4)",
                params![stream, archive, idx as i64, claim],
            )
            .map(|_| ())
    }

    pub fn shards(&self, stream: &str, archive: &str) -> rusqlite::Result<Vec<String>> {
        let mut q = self.conn.prepare_cached(
            "SELECT claim FROM shards WHERE stream=?1 AND archive=?2 ORDER BY idx",
        )?;
        let rows = q.query_map(params![stream, archive], |r| r.get(0))?;
        rows.collect()
    }

    pub fn witness(&self, log: &str) -> rusqlite::Result<Option<(String, Option<String>)>> {
        self.conn
            .query_row(
                "SELECT sth, fork FROM witness WHERE log=?1",
                params![log],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
    }

    pub fn set_witness(&self, log: &str, sth: &str) -> rusqlite::Result<()> {
        self.conn.execute("INSERT INTO witness(log, sth) VALUES(?1, ?2) ON CONFLICT(log) DO UPDATE SET sth=?2", params![log, sth]).map(|_| ())
    }

    pub fn set_fork(&self, log: &str, evidence: &str) -> rusqlite::Result<()> {
        self.conn
            .execute(
                "UPDATE witness SET fork=?2 WHERE log=?1",
                params![log, evidence],
            )
            .map(|_| ())
    }

    pub fn stats(&self) -> rusqlite::Result<Stats> {
        let q = |sql: &str| self.conn.query_row(sql, [], |r| r.get(0));
        Ok(Stats {
            streams: q("SELECT COUNT(*) FROM streams")?,
            ops: q("SELECT COUNT(*) FROM ops")?,
            bytes: q("SELECT COALESCE(SUM(size),0) FROM ops")?,
            shards: q("SELECT COUNT(*) FROM shards")?,
        })
    }

    /// Raw rows, for the breach simulation.
    pub fn dump(&self, limit: i64) -> rusqlite::Result<Vec<serde_json::Value>> {
        let mut q = self
            .conn
            .prepare("SELECT seq, stream, claim FROM ops ORDER BY seq DESC LIMIT ?1")?;
        let rows = q.query_map(params![limit], |r| Ok(serde_json::json!({ "seq": r.get::<_, i64>(0)?, "stream": r.get::<_, String>(1)?, "row": serde_json::from_str::<serde_json::Value>(&r.get::<_, String>(2)?).unwrap_or_default() })))?;
        rows.collect()
    }
}

fn insert_tx(
    tx: &Transaction,
    stream: &str,
    pubkey: &[u8],
    ops: &[(Claim, OpBody)],
) -> rusqlite::Result<Vec<Inserted>> {
    tx.execute(
        "INSERT OR IGNORE INTO streams(id, pubkey) VALUES(?1, ?2)",
        params![stream, pubkey],
    )?;
    let mut ins = tx.prepare_cached("INSERT OR IGNORE INTO ops(stream, id, snapshot, size, sig, claim) VALUES(?1, ?2, ?3, ?4, ?5, ?6)")?;
    let mut seq_of = tx.prepare_cached("SELECT seq FROM ops WHERE stream=?1 AND id=?2")?;
    let mut was_covered = tx.prepare_cached("SELECT 1 FROM covered WHERE stream=?1 AND id=?2")?;
    let mut cover = tx.prepare_cached(
        "INSERT OR IGNORE INTO covered(stream, id, by_snapshot) VALUES(?1, ?2, ?3)",
    )?;
    let mut delete =
        tx.prepare_cached("DELETE FROM ops WHERE stream=?1 AND id=?2 RETURNING seq, size")?;
    let mut floor = tx.prepare_cached("UPDATE streams SET floor = MAX(floor, ?2) WHERE id=?1")?;
    let mut bytes = tx.prepare_cached("UPDATE streams SET bytes = bytes + ?2 WHERE id=?1")?;
    let mut out = Vec::with_capacity(ops.len());
    for (claim, body) in ops {
        let id = claim.id();
        // An op already compacted into a snapshot is never resurrected.
        if was_covered.exists(params![stream, id])? {
            out.push(Inserted { seq: 0, new: false });
            continue;
        }
        let snapshot = body.kind == OpKind::Snapshot;
        let json = serde_json::to_string(claim).expect("claims serialize");
        let n = ins.execute(params![
            stream,
            id,
            snapshot as i64,
            body.ct.len() as i64,
            claim.sig,
            json
        ])?;
        let seq: i64 = seq_of.query_row(params![stream, id], |r| r.get(0))?;
        if n == 1 {
            bytes.execute(params![stream, body.ct.len() as i64])?;
        }
        if n == 1 && snapshot {
            let (mut max, mut freed) = (0i64, 0i64);
            for c in &body.covers {
                cover.execute(params![stream, c, id])?;
                if let Some((s, size)) = delete
                    .query_row(params![stream, c], |r| {
                        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                    })
                    .optional()?
                {
                    max = max.max(s);
                    freed += size;
                }
            }
            floor.execute(params![stream, max])?;
            bytes.execute(params![stream, -freed])?;
        }
        out.push(Inserted { seq, new: n == 1 });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_guard_stamps_fresh_files_and_refuses_incompatible_ones() {
        let dir =
            std::env::temp_dir().join(format!("haystash-schema-{}", b64(&crypto::random::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.db");
        drop(Store::open(&path).unwrap());
        drop(Store::open(&path).unwrap()); // same build reopens fine
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA user_version=2")
            .unwrap();
        let err = Store::open(&path)
            .err()
            .expect("older schema must be refused")
            .to_string();
        assert!(
            err.contains("schema v2") && err.contains("needs v3"),
            "{err}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tail_returns_the_newest_ops_oldest_first() {
        use haystash_core::{HybridClock, Replica, StreamKeys};
        let dir =
            std::env::temp_dir().join(format!("haystash-tail-{}", b64(&crypto::random::<6>())));
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = Store::open(&dir.join("node.db")).unwrap();
        let keys = StreamKeys::generate();
        let mut r = Replica::new(keys.clone());
        let mut c = HybridClock::random();
        let ops: Vec<(Claim, OpBody)> = (0..10)
            .map(|i| {
                let op = r
                    .change(
                        &mut c,
                        None,
                        vec![haystash_core::DocChange::set(
                            "c",
                            &format!("d{i}"),
                            [("i".to_string(), serde_json::json!(i))],
                        )],
                    )
                    .unwrap();
                let body: OpBody = op.open("op", keys.verify_key()).unwrap();
                (op, body)
            })
            .collect();
        store
            .insert_batch(&[(
                keys.id.clone(),
                keys.verify_key().public().to_vec(),
                ops.clone(),
            )])
            .unwrap();
        let tail = store.tail(&keys.id, 3).unwrap();
        let ids: Vec<String> = tail
            .iter()
            .map(|(_, c)| serde_json::from_str::<Claim>(c).unwrap().id())
            .collect();
        let want: Vec<String> = ops[7..].iter().map(|(c, _)| c.id()).collect();
        assert_eq!(ids, want);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
