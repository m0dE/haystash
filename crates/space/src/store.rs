//! Local storage of one space's public objects: genesis, member entries, change claims,
//! inbox deliveries, and named blobs (segments, heads, device metadata). Relays and devices use
//! the same trait. It stores signed claims as they arrived; it does not decide what counts
//! (that is [`crate::chain::resolve`] and [`crate::order::Replica`]). Nothing here is secret
//! except what a device chooses to put in a blob, sealed.

use crate::chain::Genesis;
use crate::change::{ChainTip, VerifiedChange};
use crate::error::Result;
use crate::hlc::Hlc;
use crate::ids::{ChangeId, DeviceId, EntryId};
use crate::inbox::DeliveryRef;
use haystash_core::Claim;
use std::collections::BTreeMap;

/// A change claim with the envelope fields the store indexes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredChange {
    pub id: ChangeId,
    pub device: DeviceId,
    pub seq: u64,
    pub hlc: Hlc,
    pub claim: Claim,
}

impl From<&VerifiedChange> for StoredChange {
    fn from(c: &VerifiedChange) -> Self {
        StoredChange {
            id: c.id,
            device: c.body.device.clone(),
            seq: c.body.seq,
            hlc: c.body.hlc,
            claim: c.claim.clone(),
        }
    }
}

impl StoredChange {
    pub fn tip(&self) -> ChainTip {
        ChainTip {
            seq: self.seq,
            id: self.id,
            hlc: self.hlc,
        }
    }
}

pub trait LocalStore {
    fn genesis(&self) -> Result<Option<Genesis>>;
    fn put_genesis(&mut self, g: &Genesis) -> Result<()>;
    fn member_entries(&self) -> Result<Vec<Claim>>;
    /// False if an entry with this id was already held.
    fn put_member_entry(&mut self, id: EntryId, c: &Claim) -> Result<bool>;
    /// False if a change with this id was already held. Two changes at one `(device, seq)` (a
    /// fork) are both kept: together they are evidence.
    fn put_change(&mut self, c: &StoredChange) -> Result<bool>;
    fn change(&self, id: &ChangeId) -> Result<Option<StoredChange>>;
    /// Changes of `device` with `seq > after`, by seq then id, at most `limit`.
    fn changes_after(
        &self,
        device: &DeviceId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<StoredChange>>;
    /// Per device, the held change with the highest seq (smallest id on a tie).
    fn tips(&self) -> Result<BTreeMap<DeviceId, ChainTip>>;
    /// Queue a delivery. Returns its queue position if new, `None` if already held.
    fn put_delivery(&mut self, d: &DeliveryRef, c: &Claim) -> Result<Option<u64>>;
    /// Deliveries at queue positions after `cursor`, oldest first, at most `limit`.
    fn deliveries_after(&self, cursor: u64, limit: usize) -> Result<Vec<(u64, Claim)>>;
    fn remove_delivery(&mut self, d: &DeliveryRef) -> Result<bool>;
    fn put_blob(&mut self, ns: &str, key: &str, value: &[u8]) -> Result<()>;
    fn blob(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>>;
    fn remove_blob(&mut self, ns: &str, key: &str) -> Result<()>;
    fn blob_keys(&self, ns: &str) -> Result<Vec<String>>;
}

/// An in-memory [`LocalStore`] (tests, simulations, short-lived relays).
#[derive(Default, Clone)]
pub struct MemStore {
    genesis: Option<Genesis>,
    entries: BTreeMap<EntryId, Claim>,
    changes: BTreeMap<ChangeId, StoredChange>,
    by_device: BTreeMap<DeviceId, BTreeMap<(u64, ChangeId), ()>>,
    deliveries: BTreeMap<u64, (String, Claim)>,
    delivery_pos: BTreeMap<String, u64>,
    next_pos: u64,
    blobs: BTreeMap<(String, String), Vec<u8>>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl LocalStore for MemStore {
    fn genesis(&self) -> Result<Option<Genesis>> {
        Ok(self.genesis.clone())
    }
    fn put_genesis(&mut self, g: &Genesis) -> Result<()> {
        self.genesis = Some(g.clone());
        Ok(())
    }
    fn member_entries(&self) -> Result<Vec<Claim>> {
        Ok(self.entries.values().cloned().collect())
    }
    fn put_member_entry(&mut self, id: EntryId, c: &Claim) -> Result<bool> {
        if self.entries.contains_key(&id) {
            return Ok(false);
        }
        self.entries.insert(id, c.clone());
        Ok(true)
    }
    fn put_change(&mut self, c: &StoredChange) -> Result<bool> {
        if self.changes.contains_key(&c.id) {
            return Ok(false);
        }
        self.changes.insert(c.id, c.clone());
        self.by_device
            .entry(c.device.clone())
            .or_default()
            .insert((c.seq, c.id), ());
        Ok(true)
    }
    fn change(&self, id: &ChangeId) -> Result<Option<StoredChange>> {
        Ok(self.changes.get(id).cloned())
    }
    fn changes_after(
        &self,
        device: &DeviceId,
        after: u64,
        limit: usize,
    ) -> Result<Vec<StoredChange>> {
        Ok(self
            .by_device
            .get(device)
            .map(|m| {
                m.range((after.saturating_add(1), ChangeId::default())..)
                    .filter(|((seq, _), _)| *seq > after)
                    .take(limit)
                    .map(|((_, id), _)| self.changes[id].clone())
                    .collect()
            })
            .unwrap_or_default())
    }
    fn tips(&self) -> Result<BTreeMap<DeviceId, ChainTip>> {
        let mut out = BTreeMap::new();
        for (d, m) in &self.by_device {
            if let Some(((seq, _), _)) = m.last_key_value() {
                let (_, id) = m.range((*seq, ChangeId::default())..).next().unwrap().0;
                out.insert(d.clone(), self.changes[id].tip());
            }
        }
        Ok(out)
    }
    fn put_delivery(&mut self, d: &DeliveryRef, c: &Claim) -> Result<Option<u64>> {
        let key = d.key();
        if self.delivery_pos.contains_key(&key) {
            return Ok(None);
        }
        self.next_pos += 1;
        self.delivery_pos.insert(key.clone(), self.next_pos);
        self.deliveries.insert(self.next_pos, (key, c.clone()));
        Ok(Some(self.next_pos))
    }
    fn deliveries_after(&self, cursor: u64, limit: usize) -> Result<Vec<(u64, Claim)>> {
        Ok(self
            .deliveries
            .range(cursor.saturating_add(1)..)
            .filter(|(p, _)| **p > cursor)
            .take(limit)
            .map(|(p, (_, c))| (*p, c.clone()))
            .collect())
    }
    fn remove_delivery(&mut self, d: &DeliveryRef) -> Result<bool> {
        // The position stays reserved, so a removed delivery is not taken in again.
        match self.delivery_pos.get(&d.key()) {
            Some(p) => Ok(self.deliveries.remove(p).is_some()),
            None => Ok(false),
        }
    }
    fn put_blob(&mut self, ns: &str, key: &str, value: &[u8]) -> Result<()> {
        self.blobs.insert((ns.into(), key.into()), value.to_vec());
        Ok(())
    }
    fn blob(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.blobs.get(&(ns.into(), key.into())).cloned())
    }
    fn remove_blob(&mut self, ns: &str, key: &str) -> Result<()> {
        self.blobs.remove(&(ns.into(), key.into()));
        Ok(())
    }
    fn blob_keys(&self, ns: &str) -> Result<Vec<String>> {
        Ok(self
            .blobs
            .keys()
            .filter(|(n, _)| n == ns)
            .map(|(_, k)| k.clone())
            .collect())
    }
}

#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStore;

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use crate::error::Error;
    use rusqlite::{params, Connection, OptionalExtension};

    /// A [`LocalStore`] in one SQLite file. Several spaces may share a file: every row carries
    /// the space it belongs to.
    pub struct SqliteStore {
        conn: Connection,
        space: String,
    }

    fn e(err: rusqlite::Error) -> Error {
        Error::Store(err.to_string())
    }

    fn claim_of(s: String) -> rusqlite::Result<Claim> {
        serde_json::from_str(&s).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
        })
    }

    const SCHEMA: &str = "
        CREATE TABLE IF NOT EXISTS genesis (space TEXT PRIMARY KEY, claim TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS members (space TEXT, id TEXT, claim TEXT NOT NULL,
            PRIMARY KEY (space, id));
        CREATE TABLE IF NOT EXISTS changes (space TEXT, id TEXT, device TEXT NOT NULL,
            seq INTEGER NOT NULL, hlc INTEGER NOT NULL, claim TEXT NOT NULL,
            PRIMARY KEY (space, id));
        CREATE INDEX IF NOT EXISTS changes_by_device ON changes (space, device, seq, id);
        CREATE TABLE IF NOT EXISTS deliveries (space TEXT, pos INTEGER, key TEXT NOT NULL,
            claim TEXT, PRIMARY KEY (space, pos), UNIQUE (space, key));
        CREATE TABLE IF NOT EXISTS blobs (space TEXT, ns TEXT, key TEXT, value BLOB NOT NULL,
            PRIMARY KEY (space, ns, key));
    ";

    impl SqliteStore {
        /// Open (or create) the store for `space` in the file at `path`.
        pub fn open(path: &std::path::Path, space: &str) -> Result<Self> {
            Self::init(Connection::open(path).map_err(e)?, space)
        }
        pub fn in_memory(space: &str) -> Result<Self> {
            Self::init(Connection::open_in_memory().map_err(e)?, space)
        }
        fn init(conn: Connection, space: &str) -> Result<Self> {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")
                .map_err(e)?;
            conn.execute_batch(SCHEMA).map_err(e)?;
            Ok(SqliteStore {
                conn,
                space: space.into(),
            })
        }
        fn row_change(r: &rusqlite::Row) -> rusqlite::Result<StoredChange> {
            let id: String = r.get(0)?;
            Ok(StoredChange {
                id: ChangeId::from_b64(&id).map_err(|_| rusqlite::Error::InvalidQuery)?,
                device: DeviceId(r.get(1)?),
                seq: r.get::<_, i64>(2)? as u64,
                hlc: Hlc(r.get::<_, i64>(3)? as u64),
                claim: claim_of(r.get(4)?)?,
            })
        }
    }

    fn json(c: &impl serde::Serialize) -> String {
        serde_json::to_string(c).expect("serializes")
    }

    impl LocalStore for SqliteStore {
        fn genesis(&self) -> Result<Option<Genesis>> {
            let s: Option<String> = self
                .conn
                .query_row(
                    "SELECT claim FROM genesis WHERE space = ?1",
                    [&self.space],
                    |r| r.get(0),
                )
                .optional()
                .map_err(e)?;
            Ok(match s {
                Some(s) => Some(serde_json::from_str(&s)?),
                None => None,
            })
        }
        fn put_genesis(&mut self, g: &Genesis) -> Result<()> {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO genesis (space, claim) VALUES (?1, ?2)",
                    params![self.space, json(g)],
                )
                .map_err(e)?;
            Ok(())
        }
        fn member_entries(&self) -> Result<Vec<Claim>> {
            let mut st = self
                .conn
                .prepare("SELECT claim FROM members WHERE space = ?1 ORDER BY id")
                .map_err(e)?;
            let rows = st
                .query_map([&self.space], |r| claim_of(r.get(0)?))
                .map_err(e)?;
            rows.collect::<rusqlite::Result<_>>().map_err(e)
        }
        fn put_member_entry(&mut self, id: EntryId, c: &Claim) -> Result<bool> {
            let n = self
                .conn
                .execute(
                    "INSERT OR IGNORE INTO members (space, id, claim) VALUES (?1, ?2, ?3)",
                    params![self.space, id.to_b64(), json(c)],
                )
                .map_err(e)?;
            Ok(n == 1)
        }
        fn put_change(&mut self, c: &StoredChange) -> Result<bool> {
            let n = self
                .conn
                .execute(
                    "INSERT OR IGNORE INTO changes (space, id, device, seq, hlc, claim)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        self.space,
                        c.id.to_b64(),
                        c.device.0,
                        c.seq as i64,
                        c.hlc.0 as i64,
                        json(&c.claim)
                    ],
                )
                .map_err(e)?;
            Ok(n == 1)
        }
        fn change(&self, id: &ChangeId) -> Result<Option<StoredChange>> {
            self.conn
                .query_row(
                    "SELECT id, device, seq, hlc, claim FROM changes WHERE space = ?1 AND id = ?2",
                    params![self.space, id.to_b64()],
                    Self::row_change,
                )
                .optional()
                .map_err(e)
        }
        fn changes_after(
            &self,
            device: &DeviceId,
            after: u64,
            limit: usize,
        ) -> Result<Vec<StoredChange>> {
            let mut st = self
                .conn
                .prepare(
                    "SELECT id, device, seq, hlc, claim FROM changes
                     WHERE space = ?1 AND device = ?2 AND seq > ?3 ORDER BY seq, id LIMIT ?4",
                )
                .map_err(e)?;
            let rows = st
                .query_map(
                    params![
                        self.space,
                        device.0,
                        after.min(i64::MAX as u64) as i64,
                        limit.min(i64::MAX as usize) as i64
                    ],
                    Self::row_change,
                )
                .map_err(e)?;
            let mut out: Vec<StoredChange> = rows.collect::<rusqlite::Result<_>>().map_err(e)?;
            // Base64 text order is not byte order: sort ties by id bytes, as `MemStore` does.
            out.sort_by_key(|c| (c.seq, c.id));
            Ok(out)
        }
        fn tips(&self) -> Result<BTreeMap<DeviceId, ChainTip>> {
            let mut st = self
                .conn
                .prepare(
                    "SELECT id, device, seq, hlc, claim FROM changes c WHERE space = ?1 AND
                     seq = (SELECT MAX(seq) FROM changes WHERE space = ?1 AND device = c.device)",
                )
                .map_err(e)?;
            let rows = st.query_map([&self.space], Self::row_change).map_err(e)?;
            let mut out: BTreeMap<DeviceId, ChainTip> = BTreeMap::new();
            for r in rows {
                let c = r.map_err(e)?;
                let t = c.tip();
                out.entry(c.device)
                    .and_modify(|old| {
                        if t.id < old.id {
                            *old = t
                        }
                    })
                    .or_insert(t);
            }
            Ok(out)
        }
        fn put_delivery(&mut self, d: &DeliveryRef, c: &Claim) -> Result<Option<u64>> {
            let tx = self.conn.transaction().map_err(e)?;
            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM deliveries WHERE space = ?1 AND key = ?2",
                    params![self.space, d.key()],
                    |_| Ok(()),
                )
                .optional()
                .map_err(e)?
                .is_some();
            if exists {
                return Ok(None);
            }
            let pos: i64 = tx
                .query_row(
                    "SELECT COALESCE(MAX(pos), 0) + 1 FROM deliveries WHERE space = ?1",
                    [&self.space],
                    |r| r.get(0),
                )
                .map_err(e)?;
            tx.execute(
                "INSERT INTO deliveries (space, pos, key, claim) VALUES (?1, ?2, ?3, ?4)",
                params![self.space, pos, d.key(), json(c)],
            )
            .map_err(e)?;
            tx.commit().map_err(e)?;
            Ok(Some(pos as u64))
        }
        fn deliveries_after(&self, cursor: u64, limit: usize) -> Result<Vec<(u64, Claim)>> {
            let mut st = self
                .conn
                .prepare(
                    "SELECT pos, claim FROM deliveries WHERE space = ?1 AND pos > ?2
                     AND claim IS NOT NULL ORDER BY pos LIMIT ?3",
                )
                .map_err(e)?;
            let rows = st
                .query_map(
                    params![
                        self.space,
                        cursor.min(i64::MAX as u64) as i64,
                        limit.min(i64::MAX as usize) as i64
                    ],
                    |r| Ok((r.get::<_, i64>(0)? as u64, claim_of(r.get(1)?)?)),
                )
                .map_err(e)?;
            rows.collect::<rusqlite::Result<_>>().map_err(e)
        }
        fn remove_delivery(&mut self, d: &DeliveryRef) -> Result<bool> {
            // Keep the row (and its key) so a removed delivery is not taken in again.
            let n = self
                .conn
                .execute(
                    "UPDATE deliveries SET claim = NULL WHERE space = ?1 AND key = ?2
                     AND claim IS NOT NULL",
                    params![self.space, d.key()],
                )
                .map_err(e)?;
            Ok(n == 1)
        }
        fn put_blob(&mut self, ns: &str, key: &str, value: &[u8]) -> Result<()> {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO blobs (space, ns, key, value) VALUES (?1, ?2, ?3, ?4)",
                    params![self.space, ns, key, value],
                )
                .map_err(e)?;
            Ok(())
        }
        fn blob(&self, ns: &str, key: &str) -> Result<Option<Vec<u8>>> {
            self.conn
                .query_row(
                    "SELECT value FROM blobs WHERE space = ?1 AND ns = ?2 AND key = ?3",
                    params![self.space, ns, key],
                    |r| r.get(0),
                )
                .optional()
                .map_err(e)
        }
        fn remove_blob(&mut self, ns: &str, key: &str) -> Result<()> {
            self.conn
                .execute(
                    "DELETE FROM blobs WHERE space = ?1 AND ns = ?2 AND key = ?3",
                    params![self.space, ns, key],
                )
                .map_err(e)?;
            Ok(())
        }
        fn blob_keys(&self, ns: &str) -> Result<Vec<String>> {
            let mut st = self
                .conn
                .prepare("SELECT key FROM blobs WHERE space = ?1 AND ns = ?2 ORDER BY key")
                .map_err(e)?;
            let rows = st
                .query_map(params![self.space, ns], |r| r.get(0))
                .map_err(e)?;
            rows.collect::<rusqlite::Result<_>>().map_err(e)
        }
    }
}
