//! The availability database: properties, room types, rooms taken per night, room status, the
//! booking references with their dates and relay receipts, a mock email outbox, and which space
//! belongs to which property. **No guest details**: no column here can hold a name, an address,
//! a phone number or a note, and nothing that reaches this module carries them.

use crate::util::{fmt_date, fmt_price};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;

/// A room type of a property.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RoomType {
    pub room_type: String,
    pub total: i64,
    pub price_cents: i64,
}

/// A stay: room type and nights `[from, to)` as day numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stay {
    pub room_type: String,
    pub from: i64,
    pub to: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AvailError {
    UnknownProperty,
    UnknownRoomType(String),
    BadDates(String),
    /// No room of this type left on this night.
    Full {
        room_type: String,
        night: i64,
    },
    Db(String),
}

impl std::fmt::Display for AvailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AvailError::UnknownProperty => write!(f, "no such property"),
            AvailError::UnknownRoomType(t) => write!(f, "no room type {t:?} at this property"),
            AvailError::BadDates(m) => write!(f, "{m}"),
            AvailError::Full { room_type, night } => write!(
                f,
                "no {room_type} room left on the night of {}",
                fmt_date(*night)
            ),
            AvailError::Db(m) => write!(f, "availability database: {m}"),
        }
    }
}

impl From<rusqlite::Error> for AvailError {
    fn from(e: rusqlite::Error) -> Self {
        AvailError::Db(e.to_string())
    }
}

pub type AResult<T> = std::result::Result<T, AvailError>;

/// The longest stay the demo takes in one request.
pub const MAX_NIGHTS: i64 = 60;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS properties (id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS room_types (property TEXT NOT NULL, room_type TEXT NOT NULL,
        total INTEGER NOT NULL, price_cents INTEGER NOT NULL, PRIMARY KEY (property, room_type));
    CREATE TABLE IF NOT EXISTS taken (property TEXT NOT NULL, room_type TEXT NOT NULL,
        night INTEGER NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (property, room_type, night));
    CREATE TABLE IF NOT EXISTS stays (ref TEXT PRIMARY KEY, property TEXT NOT NULL,
        room_type TEXT NOT NULL, from_day INTEGER NOT NULL, to_day INTEGER NOT NULL,
        source TEXT NOT NULL, at_ms INTEGER NOT NULL, relay TEXT, position INTEGER,
        receipt TEXT);
    CREATE TABLE IF NOT EXISTS room_status (property TEXT NOT NULL, room TEXT NOT NULL,
        status TEXT NOT NULL, at_ms INTEGER NOT NULL, PRIMARY KEY (property, room));
    CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, ref TEXT NOT NULL,
        at_ms INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS spaces (property TEXT PRIMARY KEY, space TEXT NOT NULL,
        at_ms INTEGER NOT NULL);
";

/// What the platform keeps of one stay (booking or walk-in).
#[derive(Serialize, Clone, Debug)]
pub struct StayRow {
    #[serde(rename = "ref")]
    pub reference: String,
    pub room_type: String,
    pub from: String,
    pub to: String,
    pub source: String,
    pub at_ms: u64,
    pub relay: Option<String>,
    pub position: Option<u64>,
    /// The relay's signed receipt (claim JSON): proof the sealed booking was queued.
    pub receipt: Option<Value>,
}

pub struct Avail {
    db: Mutex<Connection>,
}

impl Avail {
    /// Open (or create) the database at `path` (in memory if `None`).
    pub fn open(path: Option<&Path>) -> AResult<Avail> {
        let conn = match path {
            Some(p) => Connection::open(p)?,
            None => Connection::open_in_memory()?,
        };
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Avail {
            db: Mutex::new(conn),
        })
    }

    /// Add a property with its room types (kept as they are if the property exists).
    pub fn seed_property(&self, id: &str, name: &str, types: &[RoomType]) -> AResult<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let added = tx.execute(
            "INSERT OR IGNORE INTO properties (id, name) VALUES (?1, ?2)",
            params![id, name],
        )?;
        if added == 1 {
            for t in types {
                tx.execute(
                    "INSERT INTO room_types (property, room_type, total, price_cents)
                     VALUES (?1, ?2, ?3, ?4)",
                    params![id, t.room_type, t.total, t.price_cents],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// The sample property: Harbour View Hotel.
    pub fn seed_sample(&self) -> AResult<()> {
        self.seed_property(
            crate::SAMPLE_PROPERTY,
            "Harbour View Hotel",
            &[
                RoomType {
                    room_type: "double".into(),
                    total: 5,
                    price_cents: 12_000,
                },
                RoomType {
                    room_type: "twin".into(),
                    total: 3,
                    price_cents: 11_000,
                },
                RoomType {
                    room_type: "suite".into(),
                    total: 1,
                    price_cents: 24_000,
                },
            ],
        )
    }

    pub fn property_name(&self, id: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT name FROM properties WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn room_types(&self, property: &str) -> AResult<Vec<RoomType>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT room_type, total, price_cents FROM room_types WHERE property = ?1
             ORDER BY price_cents, room_type",
        )?;
        let rows = st.query_map(params![property], |r| {
            Ok(RoomType {
                room_type: r.get(0)?,
                total: r.get(1)?,
                price_cents: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Check a stay's shape.
    pub fn check_stay(s: &Stay) -> AResult<()> {
        if s.to <= s.from {
            return Err(AvailError::BadDates(
                "the departure date must be after the arrival date".into(),
            ));
        }
        if s.to - s.from > MAX_NIGHTS {
            return Err(AvailError::BadDates(format!(
                "at most {MAX_NIGHTS} nights per stay"
            )));
        }
        Ok(())
    }

    /// Take one room per night for every stay, all or nothing, in one transaction under the
    /// connection's lock: two requests can never both take the last room.
    pub fn reserve(&self, property: &str, stays: &[Stay]) -> AResult<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM properties WHERE id = ?1",
                params![property],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(AvailError::UnknownProperty);
        }
        for s in stays {
            Self::check_stay(s)?;
            let total: Option<i64> = tx
                .query_row(
                    "SELECT total FROM room_types WHERE property = ?1 AND room_type = ?2",
                    params![property, s.room_type],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(total) = total else {
                return Err(AvailError::UnknownRoomType(s.room_type.clone()));
            };
            for night in s.from..s.to {
                let taken: i64 = tx
                    .query_row(
                        "SELECT count FROM taken WHERE property = ?1 AND room_type = ?2
                         AND night = ?3",
                        params![property, s.room_type, night],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or(0);
                if taken >= total {
                    return Err(AvailError::Full {
                        room_type: s.room_type.clone(),
                        night,
                    });
                }
                tx.execute(
                    "INSERT INTO taken (property, room_type, night, count) VALUES (?1, ?2, ?3, 1)
                     ON CONFLICT (property, room_type, night) DO UPDATE SET count = count + 1",
                    params![property, s.room_type, night],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Give back what [`Avail::reserve`] took for one stay (a booking that could not be queued).
    pub fn release(&self, property: &str, s: &Stay) -> AResult<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for night in s.from..s.to {
            tx.execute(
                "UPDATE taken SET count = MAX(count - 1, 0) WHERE property = ?1 AND room_type = ?2
                 AND night = ?3",
                params![property, s.room_type, night],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Rooms of each type left on each night of `[from, from + nights)`.
    pub fn availability(&self, property: &str, from: i64, nights: i64) -> AResult<Value> {
        let name = self
            .property_name(property)
            .ok_or(AvailError::UnknownProperty)?;
        let types = self.room_types(property)?;
        let db = self.db.lock().unwrap();
        let mut out = vec![];
        for t in types {
            let mut left = vec![];
            for night in from..from + nights {
                let taken: i64 = db
                    .query_row(
                        "SELECT count FROM taken WHERE property = ?1 AND room_type = ?2
                         AND night = ?3",
                        params![property, t.room_type, night],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or(0);
                left.push((t.total - taken).max(0));
            }
            out.push(json!({
                "room_type": t.room_type,
                "total": t.total,
                "price": fmt_price(t.price_cents),
                "available": left,
            }));
        }
        let dates: Vec<String> = (from..from + nights).map(fmt_date).collect();
        Ok(json!({
            "property": property,
            "name": name,
            "from": fmt_date(from),
            "nights": nights,
            "dates": dates,
            "room_types": out,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_stay(
        &self,
        reference: &str,
        property: &str,
        s: &Stay,
        source: &str,
        at_ms: u64,
        relay: Option<&str>,
        position: Option<u64>,
        receipt: Option<&Value>,
    ) -> AResult<()> {
        self.db.lock().unwrap().execute(
            "INSERT INTO stays (ref, property, room_type, from_day, to_day, source, at_ms, relay,
             position, receipt) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                reference,
                property,
                s.room_type,
                s.from,
                s.to,
                source,
                at_ms as i64,
                relay,
                position.map(|p| p as i64),
                receipt.map(|r| r.to_string()),
            ],
        )?;
        Ok(())
    }

    pub fn stays(&self, property: &str) -> AResult<Vec<StayRow>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT ref, room_type, from_day, to_day, source, at_ms, relay, position, receipt
             FROM stays WHERE property = ?1 ORDER BY at_ms, ref",
        )?;
        let rows = st.query_map(params![property], |r| {
            Ok(StayRow {
                reference: r.get(0)?,
                room_type: r.get(1)?,
                from: fmt_date(r.get(2)?),
                to: fmt_date(r.get(3)?),
                source: r.get(4)?,
                at_ms: r.get::<_, i64>(5)? as u64,
                relay: r.get(6)?,
                position: r.get::<_, Option<i64>>(7)?.map(|p| p as u64),
                receipt: r
                    .get::<_, Option<String>>(8)?
                    .and_then(|s| serde_json::from_str(&s).ok()),
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    pub fn set_room_status(
        &self,
        property: &str,
        room: &str,
        status: &str,
        at_ms: u64,
    ) -> AResult<()> {
        self.db.lock().unwrap().execute(
            "INSERT INTO room_status (property, room, status, at_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (property, room) DO UPDATE SET status = ?3, at_ms = ?4",
            params![property, room, status, at_ms as i64],
        )?;
        Ok(())
    }

    pub fn room_statuses(&self, property: &str) -> AResult<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT room, status, at_ms FROM room_status WHERE property = ?1 ORDER BY room",
        )?;
        let rows = st.query_map(params![property], |r| {
            Ok(
                json!({"room": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?,
                      "at_ms": r.get::<_, i64>(2)?}),
            )
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// The mock email provider: one confirmation sent for `reference` (no address kept).
    pub fn outbox_add(&self, reference: &str, at_ms: u64) -> AResult<()> {
        self.db.lock().unwrap().execute(
            "INSERT INTO outbox (ref, at_ms) VALUES (?1, ?2)",
            params![reference, at_ms as i64],
        )?;
        Ok(())
    }

    /// `(emails sent, last at)` for a property's stays.
    pub fn outbox(&self, property: &str) -> AResult<(u64, Option<u64>)> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row(
            "SELECT COUNT(*), MAX(o.at_ms) FROM outbox o JOIN stays s ON s.ref = o.ref
             WHERE s.property = ?1",
            params![property],
            |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, Option<i64>>(1)?.map(|v| v as u64),
                ))
            },
        )?)
    }

    pub fn space_of(&self, property: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT space FROM spaces WHERE property = ?1",
                params![property],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn property_of_space(&self, space: &str) -> Option<String> {
        self.db
            .lock()
            .unwrap()
            .query_row(
                "SELECT property FROM spaces WHERE space = ?1",
                params![space],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Register a property's space. First registration wins: `Ok(true)` if this space is (now)
    /// the property's, `Ok(false)` if another space was registered before.
    pub fn set_space(&self, property: &str, space: &str, at_ms: u64) -> AResult<bool> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR IGNORE INTO spaces (property, space, at_ms) VALUES (?1, ?2, ?3)",
            params![property, space, at_ms as i64],
        )?;
        let have: String = db.query_row(
            "SELECT space FROM spaces WHERE property = ?1",
            params![property],
            |r| r.get(0),
        )?;
        Ok(have == space)
    }
}
