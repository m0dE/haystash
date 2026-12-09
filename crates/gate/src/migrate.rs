//! The one-time move of a Key Gate kept in SQLite (`gate.db`, every release before the gate
//! moved to Postgres) into the gate's Postgres schema (`docs/db/SELF_HOSTING.md`, "Upgrading").
//!
//! Every row of every table is copied: the secrets stay sealed under the same master key, which
//! never enters the database. On the way, what the Postgres schema keeps differently is made so
//! (`integrity`): password hashes are sealed, token hashes and invite codes keyed, and the rows
//! that grant power and the access-log entries get their MACs. NUL characters, which Postgres
//! cannot store, are dropped from names; anywhere else they stop the move, naming the row. The
//! whole copy is one Postgres transaction, made under the gate's hold of the database, and
//! checked row count by row count before it commits, so a migration that stops for any reason
//! leaves the schema as it was. It refuses to copy into a schema that already holds gate data.

use crate::integrity::F;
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
/// nothing is changed. Afterwards the gate's in-memory state (the password dummy) follows the
/// copied rows.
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
    conn: Source,
    f: impl FnOnce(&Source) -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<(Source, T)> {
    tokio::task::spawn_blocking(move || f(&conn).map(|t| (conn, t))).await?
}

/// The SQLite connection, handed to and back from the blocking pool between steps.
type Source = rusqlite::Connection;

async fn copy(conn: Source, digest: &str, gate: &Gate) -> anyhow::Result<MigrateReport> {
    let mut db = gate.db().await?;
    let tx = db.transaction().await.map_err(DbError::from)?;
    // A large file's copy may take longer than one ordinary statement is allowed (`store`).
    tx.batch_execute("SET LOCAL statement_timeout = 0")
        .await
        .map_err(DbError::from)?;
    refuse_unless_empty(&tx).await?;
    let mut report = MigrateReport::default();
    let mut conn = conn;
    for table in DATA_TABLES {
        let (back, copied) = copy_table(&tx, conn, gate, table).await?;
        conn = back;
        match copied {
            Copied::Rows(n) => report.rows.push((table.to_string(), n)),
            Copied::Absent => report.rows.push((table.to_string(), 0)),
            Copied::SessionsDropped => {
                report.sessions_dropped = true;
                report.rows.push((table.to_string(), 0));
            }
        }
    }
    check_key_opens(&tx, gate).await?;
    let conn = continue_sequences(&tx, conn).await?;
    tx.execute(
        "INSERT INTO meta(k, v) VALUES($1, $2) ON CONFLICT (k) DO UPDATE SET v=excluded.v",
        &[&MIGRATED_FROM, &digest],
    )
    .await
    .map_err(DbError::from)?;
    tx.commit().await.map_err(DbError::from)?;
    drop(db);
    drop(conn);
    // The moved manifest is anchored (`anchor`) from now on.
    gate.check_manifest_anchor().await?;
    gate.refresh_dummy().await;
    Ok(report)
}

/// A gate.db is moved only into a schema without gate data.
async fn refuse_unless_empty(tx: &impl GenericClient) -> anyhow::Result<()> {
    for table in DATA_TABLES {
        if store::count(tx, table).await? > 0 {
            bail!(
                "the Key Gate's Postgres schema already holds data (table {table}); a gate.db \
                 is moved only into an empty one. Move gate.db aside if its data is already there."
            );
        }
    }
    Ok(())
}

/// What [`copy_table`] did with one table.
enum Copied {
    Rows(u64),
    /// A table the file's release did not have yet.
    Absent,
    /// Sessions from before device-bound sessions ([`MigrateReport::sessions_dropped`]).
    SessionsDropped,
}

/// Copy every row of `table`, shaped for the Postgres schema (`shape_row`), with `COPY`, and
/// check the count.
async fn copy_table(
    tx: &deadpool_postgres::Transaction<'_>,
    conn: Source,
    gate: &Gate,
    table: &str,
) -> anyhow::Result<(Source, Copied)> {
    let pg_columns = columns_of(tx, table).await?;
    let (mut conn, present) = on_source(conn, {
        let table = table.to_string();
        move |c| sqlite_columns(c, &table)
    })
    .await?;
    let Some(present) = present else {
        return Ok((conn, Copied::Absent));
    };
    if table == "sessions" && !present.iter().any(|c| c == "device_id") {
        return Ok((conn, Copied::SessionsDropped));
    }
    let mut cols = vec![];
    for col in &pg_columns {
        if present.iter().any(|c| c == &col.name) {
            cols.push(col.clone());
        } else if !col_defaults(tx, table, &col.name).await? {
            bail!("gate.db table {table} has no column {}", col.name);
        }
    }
    let names = cols
        .iter()
        .map(|c| c.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    // The rows' MACs go in a column of their own, made here.
    let with_mac = MAC_TABLES.contains(&table);
    let mut types: Vec<Type> = cols.iter().map(|c| c.ty.clone()).collect();
    let mut copy_names = names.clone();
    if with_mac {
        types.push(Type::BYTEA);
        copy_names.push_str(", mac");
    }
    let sink = tx
        .copy_in(&format!("COPY {table} ({copy_names}) FROM STDIN BINARY"))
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
        for (rowid, mut values) in batch {
            after = rowid;
            let mac = shape_row(gate, table, &cols, &mut values, rowid)?;
            let mut boxed = values
                .into_iter()
                .zip(&cols)
                .map(|(v, col)| to_param(v, col, table))
                .collect::<anyhow::Result<Vec<_>>>()?;
            if with_mac {
                boxed.push(Box::new(mac));
            }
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
    let counted = store::count(tx, table).await?;
    if counted as u64 != copied {
        bail!("table {table}: {copied} rows read, {counted} in Postgres; nothing was moved");
    }
    Ok((conn, Copied::Rows(copied)))
}

/// The master key must be the one the file's secrets were sealed under: one device secret, one
/// recovery secret and one wrap's gate half, if there are any, must open, and every manifest
/// must carry the gate's signature (the master key's signing key).
async fn check_key_opens(tx: &impl GenericClient, gate: &Gate) -> anyhow::Result<()> {
    let wrap = tx
        .query_opt("SELECT user_id, secret FROM wraps LIMIT 1", &[])
        .await
        .map_err(DbError::from)?;
    let manifests = tx
        .query("SELECT claim FROM manifest", &[])
        .await
        .map_err(DbError::from)?;
    let signed = manifests.iter().all(|r| gate.signed_manifest(r.get(0)));
    let device = tx
        .query_opt(
            "SELECT id, secret FROM devices WHERE secret IS NOT NULL LIMIT 1",
            &[],
        )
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
        && recovery.is_none_or(|r| gate.opens(&crate::recovery::secret_id(r.get(0)), r.get(1)))
        && wrap.is_none_or(|r| gate.opens(&crate::wraps::context(r.get(0)), r.get(1)))
        && signed;
    if !opens {
        bail!(
            "the master key (gate.master.key) is not the one gate.db's secrets are sealed under, \
             or gate.db was written before Haystash moved to ML-KEM-1024 and ML-DSA-87 \
             (7 December 2026), whose keys can't be opened any more. In the first case restore \
             the master key that belongs to it; in the second, set gate.db aside and start fresh. \
             Nothing was moved."
        );
    }
    Ok(())
}

/// The access log's numbers (and those of the old `mailbox` table) go on from the highest
/// SQLite ever handed out: `AUTOINCREMENT` never reuses one.
async fn continue_sequences(tx: &impl GenericClient, conn: Source) -> anyhow::Result<Source> {
    let mut conn = conn;
    for table in IDENTITY_TABLES {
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
    Ok(conn)
}

/// The tables whose primary key `seq` is an identity that the copy keeps as it was.
const IDENTITY_TABLES: [&str; 2] = ["events", "mailbox"];

/// The tables whose rows get a MAC on the way (`integrity`).
const MAC_TABLES: [&str; 7] = [
    "users", "devices", "sessions", "tickets", "policy", "wraps", "events",
];

/// Columns that are display text only: a NUL character in them is dropped rather than stopping
/// the move. (`grants` belonged to the removed network product; an old file may still hold rows.)
const DISPLAY: [(&str, &str); 7] = [
    ("users", "name"),
    ("devices", "name"),
    ("pending", "name"),
    ("grants", "label"),
    ("wraps", "name"),
    ("invites", "name"),
    ("imports", "name"),
];

/// Make one row of `table` what the Postgres schema keeps (see the module documentation), and
/// return its MAC (`None` for tables without one).
fn shape_row(
    gate: &Gate,
    table: &str,
    cols: &[Column],
    v: &mut [Val],
    rowid: i64,
) -> anyhow::Result<Option<Vec<u8>>> {
    let at = |name: &str| cols.iter().position(|c| c.name == name);
    for (i, c) in cols.iter().enumerate() {
        if let Val::Text(t) = &v[i] {
            if t.contains('\0') {
                if DISPLAY.contains(&(table, c.name.as_str())) {
                    let cleaned = t.replace('\0', "");
                    v[i] = Val::Text(cleaned);
                } else {
                    let shown = row_name(cols, v, rowid);
                    bail!(
                        "gate.db table {table}, column {}, {shown}: holds a NUL character, which \
                         Postgres cannot store; nothing was moved. Remove it in gate.db first, for \
                         example: sqlite3 gate.db \"UPDATE {table} SET {} = replace({}, char(0), '') \
                         WHERE rowid = {rowid}\" (with the server stopped), then start again.",
                        c.name,
                        c.name,
                        c.name
                    );
                }
            }
        }
    }
    let text = |v: &[Val], name: &str| -> anyhow::Result<Option<String>> {
        match at(name).map(|i| &v[i]) {
            Some(Val::Text(t)) => Ok(Some(t.clone())),
            Some(Val::Null) | None => Ok(None),
            Some(_) => bail!("gate.db table {table}, column {name}: a value of an unexpected kind"),
        }
    };
    let need = |v: &[Val], name: &str| -> anyhow::Result<String> {
        text(v, name)?.with_context(|| format!("gate.db table {table}: {name} missing"))
    };
    let int = |v: &[Val], name: &str| -> anyhow::Result<i64> {
        match at(name).map(|i| &v[i]) {
            Some(Val::Int(n)) => Ok(*n),
            _ => bail!("gate.db table {table}, column {name}: a value of an unexpected kind"),
        }
    };
    let mut set = |v: &mut [Val], name: &str, to: Val| {
        if let Some(i) = at(name) {
            v[i] = to;
        }
    };
    let keyed =
        |v: &mut [Val], set: &mut dyn FnMut(&mut [Val], &str, Val)| -> anyhow::Result<Vec<u8>> {
            let old = match at("hash").map(|i| &v[i]) {
                Some(Val::Blob(b)) => b.clone(),
                _ => bail!("gate.db table {table}, column hash: a value of an unexpected kind"),
            };
            let hash = gate.keyed_token_hash(&old);
            set(v, "hash", Val::Blob(hash.clone()));
            Ok(hash)
        };
    Ok(match table {
        "users" => {
            let id = need(v, "id")?;
            let row = crate::rows::UserRow {
                pw: gate.seal_pw("users", &id, &need(v, "pw")?),
                status: need(v, "status")?,
                sign_pub: need(v, "sign_pub")?,
                box_pub: need(v, "box_pub")?,
                entry: need(v, "entry")?,
                id,
            };
            set(v, "pw", Val::Text(row.pw.clone()));
            Some(gate.user_mac(&row))
        }
        "imports" => {
            let sealed = gate.seal_pw("imports", &need(v, "id")?, &need(v, "pw")?);
            set(v, "pw", Val::Text(sealed));
            None
        }
        "invites" => {
            let hashed = gate.invite_hash(&need(v, "code")?);
            set(v, "code", Val::Text(hashed));
            None
        }
        "sessions" => {
            let hash = keyed(v, &mut set)?;
            let device = text(v, "device_id")?;
            Some(gate.session_mac(
                &hash,
                &need(v, "user_id")?,
                device.as_deref(),
                int(v, "expires")?,
            ))
        }
        "tickets" => {
            let hash = keyed(v, &mut set)?;
            Some(crate::tickets::ticket_mac(
                gate,
                &hash,
                &need(v, "user_id")?,
                &need(v, "kind")?,
                int(v, "expires")?,
            ))
        }
        "devices" => Some(gate.device_mac(
            &need(v, "id")?,
            &need(v, "user_id")?,
            &need(v, "sign_pub")?,
            &need(v, "status")?,
        )),
        "policy" => {
            let (k, val) = (need(v, "k")?, need(v, "v")?);
            Some(gate.row_mac("policy", &[F::S(&k), F::S(&val)]))
        }
        "wraps" => {
            let (user, kind, reference) = (need(v, "user_id")?, need(v, "kind")?, need(v, "ref")?);
            Some(gate.row_mac(
                "wraps",
                &crate::wraps::wrap_fields(&user, &kind, &reference),
            ))
        }
        "events" => Some(gate.event_mac(&need(v, "user_id")?, &need(v, "hash")?)),
        _ => None,
    })
}

/// How an error names a row: its `id` when it has a readable one, else its SQLite rowid.
fn row_name(cols: &[Column], v: &[Val], rowid: i64) -> String {
    match cols.iter().position(|c| c.name == "id").map(|i| &v[i]) {
        Some(Val::Text(id)) if !id.contains('\0') => format!("row id {id}"),
        _ => format!("rowid {rowid}"),
    }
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
    if IDENTITY_TABLES.contains(&table) {
        out.insert(
            0,
            Column {
                name: "seq".into(),
                ty: Type::INT8,
            },
        );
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
