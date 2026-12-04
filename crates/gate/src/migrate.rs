//! The one-time move of a Key Gate kept in SQLite (`gate.db`, every release before the gate
//! moved to Postgres) into the gate's Postgres schema (`docs/db/SELF_HOSTING.md`, "Upgrading").
//!
//! Every row of every table is copied, as stored: the secrets stay sealed under the same master
//! key, which never enters the database. The whole copy is one Postgres transaction, made under
//! the gate's hold of the database, and checked row count by row count before it commits, so a
//! migration that stops for any reason leaves the schema as it was. It refuses to copy into a
//! schema that already holds gate data.

use crate::store::{self, DbError, GenericClient, DATA_TABLES};
use crate::Gate;
use anyhow::{bail, Context};
use futures::pin_mut;
use haystash_core::crypto;
use rusqlite::types::ValueRef;
use std::path::{Path, PathBuf};
use tokio_postgres::binary_copy::BinaryCopyInWriter;
use tokio_postgres::types::{ToSql, Type};

/// The SQLite schema version (`PRAGMA user_version`) of the last releases that kept the gate in
/// SQLite.
const SQLITE_VERSION: i32 = 3;

/// Rows read from SQLite at a time.
const BATCH: i64 = 5000;

/// `meta` key: the SHA-256 (hex) of the `gate.db` whose rows the schema holds.
const MIGRATED_FROM: &str = "migrated_from_sqlite";

/// What a migration copied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrateReport {
    /// (table, rows copied), for every table of the gate.
    pub rows: Vec<(String, u64)>,
    /// Sessions from a file older than device-bound sessions (no `sessions.device_id`) are not
    /// copied: they end with the upgrade and everyone signs in again, as that release's own
    /// upgrade did.
    pub sessions_dropped: bool,
}

impl MigrateReport {
    pub fn total(&self) -> u64 {
        self.rows.iter().map(|(_, n)| n).sum()
    }
}

/// One value as SQLite stored it.
enum Val {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

/// A Postgres column of the gate and the type it is read as.
#[derive(Clone)]
struct Column {
    name: String,
    ty: Type,
}

/// Copy every row of the SQLite gate at `path` into `gate`'s schema, in one transaction under
/// the gate's hold of the database. Refuses if the schema already holds gate data, if the file
/// is not a gate database this build knows, or if any value does not fit its column; then
/// nothing is changed. Afterwards the gate's in-memory state (the key-transparency leaves, the
/// password dummy) follows the copied rows.
pub async fn from_sqlite(path: &Path, gate: &Gate) -> anyhow::Result<MigrateReport> {
    let (conn, digest) = open_source(path).await?;
    copy(conn, &digest, gate).await
}

/// The upgrade step a server runs at start (`haystash-db`): if `path` (the data directory's
/// `gate.db`) exists, copy it into the gate's schema with [`from_sqlite`], then rename it to
/// `gate.db.migrated` (with its `-wal` and `-shm` files, if any are left). A file whose rows
/// the schema already holds (the rename did not happen last time) is only renamed. Any other
/// file next to a schema that already holds gate data is refused: the server does not start.
/// Returns what was copied, `None` when there was nothing to do.
pub async fn upgrade_from_file(path: &Path, gate: &Gate) -> anyhow::Result<Option<MigrateReport>> {
    if !path.exists() {
        return Ok(None);
    }
    let (conn, digest) = open_source(path).await?;
    let recorded = {
        let db = gate.db().await?;
        store::meta(&*db, MIGRATED_FROM).await?
    };
    let report = match recorded {
        Some(done) if done == digest => {
            drop(conn);
            None
        }
        _ => Some(copy(conn, &digest, gate).await?),
    };
    set_aside(path)?;
    Ok(report)
}

/// Open the file, fold its write-ahead log into it, check its version, and hash it.
async fn open_source(path: &Path) -> anyhow::Result<(rusqlite::Connection, String)> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let shown = path.display().to_string();
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("cannot open the Key Gate database {shown}"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Everything in the -wal file goes into the main file first, so the hash covers it.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .with_context(|| format!("cannot read {shown} (is another server using it?)"))?;
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version != SQLITE_VERSION {
            bail!(
                "{shown} is a Key Gate database of schema v{version}; this build moves only v{SQLITE_VERSION} \
                 (the last SQLite releases). Start the release that last used it once, then this one."
            );
        }
        let bytes = std::fs::read(&path).with_context(|| format!("cannot read {shown}"))?;
        let digest = crypto::sha256(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok((conn, digest))
    })
    .await?
}

/// Rename `path` (and any `-wal`/`-shm` beside it) to `<name>.migrated`, or
/// `<name>.migrated.<ms>` if that is taken.
fn set_aside(path: &Path) -> anyhow::Result<()> {
    let mut to = PathBuf::from(format!("{}.migrated", path.display()));
    if to.exists() {
        to = PathBuf::from(format!(
            "{}.migrated.{}",
            path.display(),
            haystash_core::hlc::now_ms()
        ));
    }
    std::fs::rename(path, &to).with_context(|| {
        format!(
            "the Key Gate's rows are in Postgres, but {} could not be renamed; rename it by hand",
            path.display()
        )
    })?;
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{suffix}", path.display()));
        if side.exists() {
            let _ = std::fs::rename(&side, format!("{}{suffix}", to.display()));
        }
    }
    Ok(())
}

/// Run `f` on the SQLite connection on the blocking pool, and hand the connection back.
async fn on_source<T: Send + 'static>(
    conn: rusqlite::Connection,
    f: impl FnOnce(&rusqlite::Connection) -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<(rusqlite::Connection, T)> {
    tokio::task::spawn_blocking(move || f(&conn).map(|t| (conn, t))).await?
}

async fn copy(
    conn: rusqlite::Connection,
    digest: &str,
    gate: &Gate,
) -> anyhow::Result<MigrateReport> {
    let mut db = gate.db().await?;
    let tx = db.transaction().await.map_err(DbError::from)?;
    for table in DATA_TABLES {
        if store::count(&tx, table).await? > 0 {
            bail!(
                "the Key Gate's Postgres schema already holds data (table {table}); a gate.db \
                 is moved only into an empty one. Move gate.db aside if its data is already there."
            );
        }
    }
    let mut report = MigrateReport::default();
    let mut conn = conn;
    for table in DATA_TABLES {
        let pg_columns = columns_of(&tx, table).await?;
        let (back, present) = on_source(conn, {
            let table = table.to_string();
            move |c| sqlite_columns(c, &table)
        })
        .await?;
        conn = back;
        let Some(present) = present else {
            // A table the file's release did not have yet.
            report.rows.push((table.to_string(), 0));
            continue;
        };
        if table == "sessions" && !present.iter().any(|c| c == "device_id") {
            report.sessions_dropped = true;
            report.rows.push((table.to_string(), 0));
            continue;
        }
        let mut cols = vec![];
        for col in &pg_columns {
            if present.iter().any(|c| c == &col.name) {
                cols.push(col.clone());
            } else if !col_defaults(&tx, table, &col.name).await? {
                bail!("gate.db table {table} has no column {}", col.name);
            }
        }
        let names = cols
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let types: Vec<Type> = cols.iter().map(|c| c.ty.clone()).collect();
        let sink = tx
            .copy_in(&format!("COPY {table} ({names}) FROM STDIN BINARY"))
            .await
            .map_err(DbError::from)?;
        let writer = BinaryCopyInWriter::new(sink, &types);
        pin_mut!(writer);
        let mut after = i64::MIN;
        let mut copied = 0u64;
        loop {
            let (back, batch) = on_source(conn, {
                let (table, names) = (table.to_string(), names.clone());
                let width = cols.len();
                move |c| read_batch(c, &table, &names, width, after)
            })
            .await?;
            conn = back;
            if batch.is_empty() {
                break;
            }
            for (rowid, values) in batch {
                after = rowid;
                let boxed = values
                    .into_iter()
                    .zip(&cols)
                    .map(|(v, col)| to_param(v, col, table))
                    .collect::<anyhow::Result<Vec<_>>>()?;
                let refs: Vec<&(dyn ToSql + Sync)> = boxed
                    .iter()
                    .map(|b| b.as_ref() as &(dyn ToSql + Sync))
                    .collect();
                writer
                    .as_mut()
                    .write(&refs)
                    .await
                    .map_err(DbError::from)
                    .with_context(|| format!("copying table {table}"))?;
                copied += 1;
            }
        }
        writer.finish().await.map_err(DbError::from)?;
        let counted = store::count(&tx, table).await?;
        if counted as u64 != copied {
            bail!("table {table}: {copied} rows read, {counted} in Postgres; nothing was moved");
        }
        report.rows.push((table.to_string(), copied));
    }
    // The master key must be the one the file's secrets were sealed under: one device secret
    // and one recovery secret, if there are any, must open.
    let device = tx
        .query_opt("SELECT id, secret FROM devices WHERE secret IS NOT NULL LIMIT 1", &[])
        .await
        .map_err(DbError::from)?;
    let recovery = tx
        .query_opt(
            "SELECT id, recovery_secret FROM users WHERE recovery_secret IS NOT NULL LIMIT 1",
            &[],
        )
        .await
        .map_err(DbError::from)?;
    let opens = device.is_none_or(|r| gate.opens(r.get(0), r.get(1)))
        && recovery.is_none_or(|r| gate.opens(&format!("{}/recovery", r.get::<_, String>(0)), r.get(1)));
    if !opens {
        bail!(
            "the master key (gate.master.key) is not the one gate.db's secrets are sealed under; \
             restore the master key that belongs to it. Nothing was moved."
        );
    }
    // The access log and mailbox numbers go on from the highest SQLite ever handed out
    // (AUTOINCREMENT never reuses one; clients keep the mailbox's as a cursor).
    for table in ["events", "mailbox"] {
        let (back, used) = on_source(conn, {
            let table = table.to_string();
            move |c| sqlite_sequence(c, &table)
        })
        .await?;
        conn = back;
        let max: i64 = tx
            .query_one(&format!("SELECT COALESCE(MAX(seq), 0) FROM {table}"), &[])
            .await
            .map_err(DbError::from)?
            .get(0);
        let next = max.max(used);
        if next > 0 {
            tx.execute(
                &format!("SELECT setval(pg_get_serial_sequence('{table}', 'seq'), $1, true)"),
                &[&next],
            )
            .await
            .map_err(DbError::from)?;
        }
    }
    tx.execute(
        "INSERT INTO meta(k, v) VALUES($1, $2) ON CONFLICT (k) DO UPDATE SET v=excluded.v",
        &[&MIGRATED_FROM, &digest],
    )
    .await
    .map_err(DbError::from)?;
    tx.commit().await.map_err(DbError::from)?;
    drop(db);
    drop(conn);
    gate.load_kt_leaves().await?;
    gate.refresh_dummy().await;
    Ok(report)
}

/// The columns of the gate's `table`, in order, without the ones Postgres numbers itself
/// (`tickets.n`).
async fn columns_of(db: &impl GenericClient, table: &str) -> anyhow::Result<Vec<Column>> {
    let rows = db
        .query(
            "SELECT a.attname::text, a.atttypid FROM pg_attribute a
               WHERE a.attrelid = $1::text::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attidentity = ''
               ORDER BY a.attnum",
            &[&table],
        )
        .await
        .map_err(DbError::from)?;
    let mut out = vec![];
    for r in rows {
        let name: String = r.get(0);
        let oid: u32 = r.get(1);
        let ty = Type::from_oid(oid).context("unexpected column type")?;
        if ![Type::TEXT, Type::INT8, Type::BYTEA].contains(&ty) {
            bail!("unexpected type of {table}.{name}");
        }
        out.push(Column { name, ty });
    }
    // Identity columns that are also the primary key (`events.seq`, `mailbox.seq`) are copied
    // as they were.
    for (t, c) in [("events", "seq"), ("mailbox", "seq")] {
        if t == table {
            out.insert(
                0,
                Column {
                    name: c.into(),
                    ty: Type::INT8,
                },
            );
        }
    }
    Ok(out)
}

/// Whether a column left out of the copy gets a value of its own (nullable, or a default).
async fn col_defaults(db: &impl GenericClient, table: &str, column: &str) -> anyhow::Result<bool> {
    Ok(db
        .query_one(
            "SELECT NOT a.attnotnull OR a.atthasdef FROM pg_attribute a
               WHERE a.attrelid = $1::text::regclass AND a.attname = $2",
            &[&table, &column],
        )
        .await
        .map_err(DbError::from)?
        .get(0))
}

/// The column names of `table` in the file, `None` if it has no such table.
fn sqlite_columns(c: &rusqlite::Connection, table: &str) -> anyhow::Result<Option<Vec<String>>> {
    let exists: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(None);
    }
    let mut st = c.prepare(&format!("PRAGMA table_info({table})"))?;
    let names = st
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(names))
}

/// The highest number `AUTOINCREMENT` handed out in `table`, 0 if none is recorded.
fn sqlite_sequence(c: &rusqlite::Connection, table: &str) -> anyhow::Result<i64> {
    let has: bool = c.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence')",
        [],
        |r| r.get(0),
    )?;
    if !has {
        return Ok(0);
    }
    Ok(c.query_row(
        "SELECT COALESCE(MAX(seq), 0) FROM sqlite_sequence WHERE name=?1",
        [table],
        |r| r.get(0),
    )?)
}

/// Up to `BATCH` rows of `table` after `rowid`, in rowid order (the order they were written).
fn read_batch(
    c: &rusqlite::Connection,
    table: &str,
    names: &str,
    width: usize,
    after: i64,
) -> anyhow::Result<Vec<(i64, Vec<Val>)>> {
    let mut st = c.prepare(&format!(
        "SELECT rowid, {names} FROM {table} WHERE rowid > ?1 ORDER BY rowid LIMIT {BATCH}"
    ))?;
    let mut rows = st.query([after])?;
    let mut out = vec![];
    while let Some(r) = rows.next()? {
        let rowid: i64 = r.get(0)?;
        let mut values = Vec::with_capacity(width);
        for i in 0..width {
            values.push(match r.get_ref(i + 1)? {
                ValueRef::Null => Val::Null,
                ValueRef::Integer(n) => Val::Int(n),
                ValueRef::Text(t) => Val::Text(
                    String::from_utf8(t.to_vec())
                        .with_context(|| format!("{table}: text that is not UTF-8"))?,
                ),
                ValueRef::Blob(b) => Val::Blob(b.to_vec()),
                ValueRef::Real(_) => bail!("{table}: a real number where the gate stores none"),
            });
        }
        out.push((rowid, values));
    }
    Ok(out)
}

/// A value as the parameter of its Postgres column; a value of another kind is refused.
fn to_param(v: Val, col: &Column, table: &str) -> anyhow::Result<Box<dyn ToSql + Sync + Send>> {
    Ok(match (v, &col.ty) {
        (Val::Null, t) if *t == Type::TEXT => Box::new(None::<String>),
        (Val::Null, t) if *t == Type::INT8 => Box::new(None::<i64>),
        (Val::Null, _) => Box::new(None::<Vec<u8>>),
        (Val::Text(s), t) if *t == Type::TEXT => Box::new(s),
        (Val::Int(n), t) if *t == Type::INT8 => Box::new(n),
        (Val::Blob(b), t) if *t == Type::BYTEA => Box::new(b),
        _ => bail!(
            "gate.db table {table}, column {}: a value of an unexpected kind; nothing was moved",
            col.name
        ),
    })
}
