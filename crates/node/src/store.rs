//! The piece store: one plain file per piece under `<data>/pieces/`, and a small SQLite index
//! (`<data>/index.sqlite`) with each piece's descriptor and the day's traffic. The store holds
//! sealed, coded bytes only and never looks inside them.

use crate::clock::SharedClock;
use crate::wire::StoreOutcome;
use haystash_pieces::{PieceDescriptor, H32};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DAY_MS: u64 = 86_400_000;

/// Disk and daily traffic caps (design 01 §5.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Caps {
    pub disk_bytes: u64,
    /// Up plus down, per UTC day of the node's clock.
    pub daily_traffic_bytes: u64,
}

impl Caps {
    /// Light-node defaults: 500 MB disk, 50 MB a day (D1 placeholders).
    pub const LIGHT: Caps = Caps {
        disk_bytes: 500_000_000,
        daily_traffic_bytes: 50_000_000,
    };
    /// Anchor defaults: 1 TB disk, 1 TB a day. Configurable.
    pub const ANCHOR: Caps = Caps {
        disk_bytes: 1_000_000_000_000,
        daily_traffic_bytes: 1_000_000_000_000,
    };
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("storage: {0}")]
    Io(#[from] std::io::Error),
    #[error("index: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("over the daily traffic cap")]
    OverTraffic,
}

pub struct PieceStore {
    dir: PathBuf,
    db: Mutex<Connection>,
    caps: Caps,
    clock: SharedClock,
}

fn file_name(blind: &H32, index: u16) -> String {
    format!("{}.{index}", blind.to_b64())
}

impl PieceStore {
    pub fn open(data_dir: &Path, caps: Caps, clock: SharedClock) -> Result<PieceStore, StoreError> {
        let dir = data_dir.join("pieces");
        std::fs::create_dir_all(&dir)?;
        let db = Connection::open(data_dir.join("index.sqlite"))?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS pieces (
                blind TEXT NOT NULL, idx INTEGER NOT NULL, root TEXT NOT NULL,
                size INTEGER NOT NULL, placed_epoch INTEGER NOT NULL, stored_ms INTEGER NOT NULL,
                PRIMARY KEY (blind, idx));
             CREATE TABLE IF NOT EXISTS traffic (day INTEGER PRIMARY KEY, bytes INTEGER NOT NULL);",
        )?;
        Ok(PieceStore {
            dir,
            db: Mutex::new(db),
            caps,
            clock,
        })
    }

    pub fn caps(&self) -> Caps {
        self.caps
    }

    fn path(&self, blind: &H32, index: u16) -> PathBuf {
        self.dir.join(file_name(blind, index))
    }

    fn today(&self) -> u64 {
        self.clock.now_ms() / DAY_MS
    }

    /// Bytes moved today (up plus down).
    pub fn traffic_today(&self) -> u64 {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT bytes FROM traffic WHERE day = ?1",
            params![self.today() as i64],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or(0) as u64
    }

    /// Count `n` bytes against today's cap if they fit. `false` (nothing counted) if not.
    pub fn take_traffic(&self, n: u64) -> bool {
        let today = self.traffic_today();
        if today.saturating_add(n) > self.caps.daily_traffic_bytes {
            return false;
        }
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO traffic (day, bytes) VALUES (?1, ?2)
             ON CONFLICT(day) DO UPDATE SET bytes = bytes + ?2",
            params![self.today() as i64, n as i64],
        )
        .is_ok()
    }

    pub fn traffic_exhausted(&self) -> bool {
        self.traffic_today() >= self.caps.daily_traffic_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT COALESCE(SUM(size), 0) FROM pieces", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0) as u64
    }

    pub fn count(&self) -> u64 {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM pieces", [], |r| r.get::<_, i64>(0))
            .unwrap_or(0) as u64
    }

    /// Full: no room for even a minimum-size piece.
    pub fn is_full(&self) -> bool {
        self.used_bytes() + haystash_pieces::coding::MIN_PIECE_SIZE as u64 > self.caps.disk_bytes
    }

    /// The descriptor of a held piece.
    pub fn descriptor(&self, blind: &H32, index: u16) -> Option<PieceDescriptor> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT root, size FROM pieces WHERE blind = ?1 AND idx = ?2",
            params![blind.to_b64(), index as i64],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|(root, size)| {
            Some(PieceDescriptor {
                blind_id: *blind,
                index,
                root: H32::from_b64(&root).ok()?,
                piece_size: size as u64,
            })
        })
    }

    /// Store a piece. The bytes must match the descriptor's root (design 01 §3.10: a piece is
    /// checked against `piece roots[index]`). Caps are checked before anything is written.
    pub fn put(
        &self,
        desc: &PieceDescriptor,
        bytes: &[u8],
        placed_epoch: u64,
    ) -> Result<StoreOutcome, StoreError> {
        if !desc.matches(bytes) {
            return Ok(StoreOutcome::Refused {
                reason: "piece does not match its root".into(),
            });
        }
        if let Some(have) = self.descriptor(&desc.blind_id, desc.index) {
            if have == *desc && self.read(&desc.blind_id, desc.index)?.as_deref() == Some(bytes) {
                return Ok(StoreOutcome::Stored);
            }
        }
        let existing = self
            .descriptor(&desc.blind_id, desc.index)
            .map(|d| d.piece_size)
            .unwrap_or(0);
        if self.used_bytes() - existing + bytes.len() as u64 > self.caps.disk_bytes {
            return Ok(StoreOutcome::Full {
                reason: "disk cap reached".into(),
            });
        }
        if !self.take_traffic(bytes.len() as u64) {
            return Ok(StoreOutcome::Full {
                reason: "daily traffic cap reached".into(),
            });
        }
        let path = self.path(&desc.blind_id, desc.index);
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO pieces (blind, idx, root, size, placed_epoch, stored_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                desc.blind_id.to_b64(),
                desc.index as i64,
                desc.root.to_b64(),
                desc.piece_size as i64,
                placed_epoch as i64,
                self.clock.now_ms() as i64
            ],
        )?;
        Ok(StoreOutcome::Stored)
    }

    /// The bytes on disk, without counting traffic. `None` if the file is gone.
    pub fn read(&self, blind: &H32, index: u16) -> Result<Option<Vec<u8>>, StoreError> {
        match std::fs::read(self.path(blind, index)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Read a piece to hand out, counting it against today's traffic cap.
    pub fn serve(&self, blind: &H32, index: u16) -> Result<Option<Vec<u8>>, StoreError> {
        if self.descriptor(blind, index).is_none() {
            return Ok(None);
        }
        let Some(b) = self.read(blind, index)? else {
            return Ok(None);
        };
        if !self.take_traffic(b.len() as u64) {
            return Err(StoreError::OverTraffic);
        }
        Ok(Some(b))
    }

    /// Delete every piece of these blind ids. Returns the blind ids that had pieces here.
    pub fn remove(&self, blinds: &[H32]) -> Result<Vec<H32>, StoreError> {
        let mut gone = Vec::new();
        for b in blinds {
            let idx: Vec<i64> = {
                let db = self.db.lock().unwrap();
                let mut st = db.prepare("SELECT idx FROM pieces WHERE blind = ?1")?;
                let v = st
                    .query_map(params![b.to_b64()], |r| r.get(0))?
                    .collect::<Result<Vec<i64>, _>>()?;
                v
            };
            for i in &idx {
                let _ = std::fs::remove_file(self.path(b, *i as u16));
            }
            let db = self.db.lock().unwrap();
            db.execute("DELETE FROM pieces WHERE blind = ?1", params![b.to_b64()])?;
            if !idx.is_empty() {
                gone.push(*b);
            }
        }
        Ok(gone)
    }

    /// Every piece in the index.
    pub fn list(&self) -> Vec<PieceDescriptor> {
        let db = self.db.lock().unwrap();
        let Ok(mut st) = db.prepare("SELECT blind, idx, root, size FROM pieces") else {
            return vec![];
        };
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        });
        let Ok(rows) = rows else { return vec![] };
        rows.filter_map(|r| r.ok())
            .filter_map(|(b, i, root, size)| {
                Some(PieceDescriptor {
                    blind_id: H32::from_b64(&b).ok()?,
                    index: i as u16,
                    root: H32::from_b64(&root).ok()?,
                    piece_size: size as u64,
                })
            })
            .collect()
    }

    /// Test hook: the file disappears (disk loss); the index still lists it.
    pub fn lose(&self, blind: &H32, index: u16) -> bool {
        std::fs::remove_file(self.path(blind, index)).is_ok()
    }

    /// Test hook: flip the first byte of every 4 KB block on disk.
    pub fn corrupt(&self, blind: &H32, index: u16) -> bool {
        let p = self.path(blind, index);
        let Ok(mut b) = std::fs::read(&p) else {
            return false;
        };
        for i in (0..b.len()).step_by(4096) {
            b[i] ^= 0xff;
        }
        std::fs::write(&p, b).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use haystash_pieces::coding::{cut, Code};
    use haystash_pieces::manifest::blind_id;

    fn piece(seed: u8) -> (PieceDescriptor, Vec<u8>) {
        let data = vec![seed; 9000];
        let c = cut(&data, Code::DEFAULT).unwrap();
        let blind = blind_id(&c.layout.segment_hash);
        (
            PieceDescriptor {
                blind_id: blind,
                index: 0,
                root: c.layout.roots[0],
                piece_size: c.layout.piece_size,
            },
            c.pieces[0].clone(),
        )
    }

    #[test]
    fn refuses_a_piece_that_does_not_match_its_root() {
        let dir = tempfile::tempdir().unwrap();
        let s = PieceStore::open(dir.path(), Caps::LIGHT, ManualClock::new(0)).unwrap();
        let (d, mut b) = piece(1);
        b[10] ^= 1;
        assert!(matches!(
            s.put(&d, &b, 0).unwrap(),
            StoreOutcome::Refused { .. }
        ));
        assert_eq!(s.count(), 0);
    }

    #[test]
    fn disk_cap_and_traffic_cap_and_daily_reset() {
        let dir = tempfile::tempdir().unwrap();
        let clock = ManualClock::new(0);
        let caps = Caps {
            disk_bytes: 4096 * 2,
            daily_traffic_bytes: 4096 * 3,
        };
        let s = PieceStore::open(dir.path(), caps, clock.clone()).unwrap();
        let (d1, b1) = piece(1);
        let (d2, b2) = piece(2);
        let (d3, b3) = piece(3);
        assert_eq!(s.put(&d1, &b1, 0).unwrap(), StoreOutcome::Stored);
        assert_eq!(s.put(&d2, &b2, 0).unwrap(), StoreOutcome::Stored);
        assert!(s.is_full());
        assert!(matches!(
            s.put(&d3, &b3, 0).unwrap(),
            StoreOutcome::Full { .. }
        ));
        // One serve fits in the traffic cap, the next does not.
        assert!(s.serve(&d1.blind_id, 0).unwrap().is_some());
        assert!(matches!(
            s.serve(&d1.blind_id, 0),
            Err(StoreError::OverTraffic)
        ));
        clock.advance(DAY_MS);
        assert!(s.serve(&d1.blind_id, 0).unwrap().is_some());
        s.remove(&[d1.blind_id]).unwrap();
        assert_eq!(s.count(), 1);
        assert!(!s.is_full());
    }
}
