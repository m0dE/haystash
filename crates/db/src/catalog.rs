//! What Postgres says about the tables in schema `public`: the only source of identifiers the
//! server ever puts in SQL (`docs/db/SPEC.md` §6). A table or column name that is not here is
//! refused before any SQL mentions it, and every name taken from here is quoted.

use crate::access::Access;
use crate::error::ApiError;
use haystash_core::locked::{
    ManifestBody, CHECK_LOCKED, CHECK_LOCKED_OFFLINE, CHECK_LOCKING, CHECK_LOCKING_OFFLINE,
};
use serde::Deserialize;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::Json;
use tokio_postgres::GenericClient;

/// Lock state of a column, from its `hs_lock_` constraint or the manifest (§3, §4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Locking,
    Locked,
}

impl LockState {
    pub fn as_str(self) -> &'static str {
        match self {
            LockState::Locking => "locking",
            LockState::Locked => "locked",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Column {
    pub name: String,
    /// Postgres's own spelling (`format_type`).
    pub pg_type: String,
    pub nullable: bool,
    /// SQL text of the default, if any.
    pub default: Option<String>,
    pub generated: bool,
    pub identity: bool,
    /// State given by the column's `hs_lock_<column>` constraint, if it has one. A constraint
    /// that is neither of the two exact forms, or more than one `hs_lock_` constraint on the
    /// column, counts as `Locked` (fail closed) and sets `constraint_malformed`.
    pub constraint: Option<LockState>,
    /// The column has an `hs_lock_` constraint whose definition is not one the server makes, or
    /// more than one.
    pub constraint_malformed: bool,
    /// The logical type recorded with that constraint (its comment), if any.
    pub constraint_type: Option<String>,
    /// The column's lock state: the manifest's, or else the constraint's (§3: a column is
    /// locked if the manifest says so **or** it carries the constraint). Set by
    /// `Table::apply_manifest`.
    pub lock: Option<LockState>,
    /// The logical type: for a locked column the type before locking, otherwise the mapping of
    /// `pg_type` (§4.4), if it has one.
    pub logical_type: Option<String>,
}

impl Column {
    /// The column's lock constraint is what its lock state needs (§4.4): present, one of the two
    /// exact forms, the only `hs_lock_` constraint on the column, and not weaker than the
    /// manifest says (a `locking` entry whose column already has the locked check is a finished
    /// lock the manifest has not caught up with, which reconcile completes). `true` for a column
    /// that is not locked. Meaningful once the manifest is applied.
    pub fn constraint_ok(&self) -> bool {
        match (self.lock, self.constraint) {
            (None, _) => true,
            (Some(_), None) => false,
            _ if self.constraint_malformed => false,
            (Some(LockState::Locked), Some(LockState::Locking)) => false,
            _ => true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Table {
    pub name: String,
    pub access: Access,
    pub columns: Vec<Column>,
    /// Primary key columns, in key order.
    pub pk: Vec<String>,
    /// Row-level security is enabled (`relrowsecurity`). Users and anonymous callers never
    /// reach a table where it is off, whatever its mode says (§4.3).
    pub rls: bool,
    /// The table has a row in `haystash.tables`: the server manages its policies.
    pub registered: bool,
    /// Names of the restrictive `hs_` policies on the table.
    pub restrictive: Vec<String>,
    /// The restrictive `hs_` policies (command, roles, expressions) are exactly the ones the
    /// server last made, as recorded by `rebuild_policies` in `haystash.tables.policies`.
    pub restrictive_intact: bool,
    /// Columns whose names start with `_hs_` (§6.4.1): never in `columns`, never reachable
    /// through the API.
    pub hidden: Vec<String>,
    /// The table has `_hs_xid` of type `xid8`.
    pub xid_column: bool,
    /// Offline is on: the table has a row in `haystash_sync.state` (§6.4).
    pub offline: bool,
    /// A valid index leads with `(owner, _hs_xid)`.
    pub offline_index: bool,
    /// The four `hs_sync_` triggers are present and enabled.
    pub offline_triggers: bool,
    /// On an offline table, a lock constraint in the wider form is still `NOT VALID`: turning
    /// offline on adds it so (widening cannot fail a row, and checking every row would hold
    /// `ACCESS EXCLUSIVE` for the whole scan), and it is validated right after, without blocking
    /// writes (§6.4.1). Not offline for devices until then.
    pub offline_unvalidated: bool,
}

impl Table {
    /// Offline as devices see it (§6.4.1): on, and its column, triggers and index in place.
    pub fn offline_ready(&self) -> bool {
        self.offline
            && self.xid_column
            && self.offline_triggers
            && self.offline_index
            && !self.offline_unvalidated
    }

    /// Every visible column of alias `alias`: `alias.*` when the table has no reserved column,
    /// else the visible columns one by one, so `_hs_*` never leaves the server (§6.4.1).
    pub fn star(&self, alias: &str) -> String {
        if self.hidden.is_empty() {
            return format!("{alias}.*");
        }
        if self.columns.is_empty() {
            // A row of no visible columns.
            return "NULL::int AS hs_none".into();
        }
        self.columns
            .iter()
            .map(|c| format!("{alias}.{}", quote_ident(&c.name)))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }

    /// The primary key when it is a single column that is not locked. A locked (manifest) column
    /// is never reported or used as the key (§2.5): a table keyed on one has none, and cannot be
    /// settled.
    pub fn single_pk(&self) -> Option<&str> {
        match self.pk.as_slice() {
            [one] if !self.key_is_locked() => Some(one),
            _ => None,
        }
    }

    /// A column of the primary key is locked (§2.5): someone moved the key onto a locked column.
    pub fn key_is_locked(&self) -> bool {
        self.pk
            .iter()
            .any(|k| self.column(k).is_some_and(|c| c.lock.is_some()))
    }

    pub fn has_owner(&self) -> bool {
        self.column("owner").is_some()
    }

    /// `public."<name>"`.
    pub fn sql_name(&self) -> String {
        format!("public.{}", quote_ident(&self.name))
    }

    /// A name for a statement's rows (`to_json(<alias>)`) that is none of the table's columns:
    /// inside `to_json(r)`, a column named `r` would be taken instead of the row.
    pub fn row_alias(&self) -> String {
        let mut alias = String::from("hs_row");
        while self.column(&alias).is_some() {
            alias.push('_');
        }
        alias
    }

    /// The server manages this table's policies and grants (§4.3): it has a row in
    /// `haystash.tables` or a lock constraint. The server changes no other table.
    pub fn managed(&self) -> bool {
        self.registered || self.columns.iter().any(|c| c.constraint.is_some())
    }

    /// The server's restrictive policies for the table's access mode are in place and unaltered
    /// (§4.3), so a permissive policy added by hand cannot widen what users reach. Users and
    /// anonymous callers are not served a table without them; rebuilding its policies (or a
    /// restart) restores them.
    pub fn restrictive_in_place(&self) -> bool {
        let needed: &[&str] = match self.access {
            Access::Private => &[],
            Access::Owner => &["hs_owner_only"],
            Access::PublicRead => &["hs_insert_only", "hs_update_only", "hs_delete_only"],
        };
        needed.is_empty()
            || (self.restrictive_intact
                && needed
                    .iter()
                    .all(|n| self.restrictive.iter().any(|r| r == n)))
    }

    pub fn locked_columns(&self) -> impl Iterator<Item = &Column> {
        self.columns.iter().filter(|c| c.lock.is_some())
    }

    /// Locked columns whose lock constraint is missing or not what it should be
    /// ([`Column::constraint_ok`]).
    pub fn broken_constraints(&self) -> impl Iterator<Item = &Column> {
        self.columns.iter().filter(|c| !c.constraint_ok())
    }

    /// Merge the manifest into each column's lock state and logical type.
    pub fn apply_manifest(&mut self, m: Option<&ManifestBody>) {
        for c in &mut self.columns {
            let listed = crate::manifest::listed(m, &self.name, &c.name);
            c.lock = match listed.map(|l| l.state.as_str()) {
                Some("locking") => Some(LockState::Locking),
                // A dropped name should never be back in a table (§3); if it is, nothing but a
                // cell or null goes into it.
                Some(_) => Some(LockState::Locked),
                None => c.constraint,
            };
            c.logical_type = match (listed, c.lock) {
                (Some(l), _) => Some(l.logical_type.clone()),
                (None, Some(_)) => Some(c.constraint_type.clone().unwrap_or_else(|| "text".into())),
                (None, None) => logical_type(&c.pg_type).map(str::to_string),
            };
        }
    }
}

/// `"name"`, with any `"` doubled. The only way an identifier enters SQL.
pub fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The ten logical types a locked column may have (§4.4, §6.3).
pub const LOGICAL_TYPES: [&str; 10] = [
    "text",
    "integer",
    "bigint",
    "numeric",
    "boolean",
    "timestamptz",
    "date",
    "jsonb",
    "uuid",
    "double precision",
];

/// Map Postgres's spelling of a type (`format_type`) to its logical name (§4.4), if it has one.
pub fn logical_type(pg_type: &str) -> Option<&'static str> {
    let base = pg_type.split('(').next().unwrap_or(pg_type).trim();
    Some(match base {
        "text" | "character varying" | "character" | "citext" | "public.citext" => "text",
        "smallint" | "integer" => "integer",
        "bigint" => "bigint",
        "numeric" => "numeric",
        "boolean" => "boolean",
        "timestamp with time zone" | "timestamptz" => "timestamptz",
        "date" => "date",
        "json" | "jsonb" => "jsonb",
        "uuid" => "uuid",
        "real" | "double precision" => "double precision",
        _ => return None,
    })
}

#[derive(Deserialize)]
struct RawColumn {
    name: String,
    #[serde(rename = "type")]
    pg_type: String,
    not_null: bool,
    default: Option<String>,
    generated: bool,
    identity: bool,
}

#[derive(Deserialize)]
struct RawLock {
    column: String,
    quoted: String,
    def: String,
    #[serde(rename = "type")]
    logical_type: Option<String>,
}

/// The restrictive `hs_` policies of relation `c` as JSON: name, command, roles (sorted),
/// `USING` and `WITH CHECK` as Postgres prints them. `rebuild_policies` records it in
/// `haystash.tables.policies`; the catalog compares the live value with the record.
macro_rules! restrictive_json {
    () => {
        r#"(SELECT coalesce(jsonb_agg(jsonb_build_object(
      'name', p.polname::text, 'cmd', p.polcmd::text,
      'roles', (SELECT jsonb_agg(n ORDER BY n) FROM (SELECT CASE WHEN r = 0 THEN 'public'
                  ELSE r::regrole::text END AS n FROM unnest(p.polroles) AS r) q),
      'using', pg_get_expr(p.polqual, p.polrelid),
      'check', pg_get_expr(p.polwithcheck, p.polrelid)) ORDER BY p.polname), '[]'::jsonb)
    FROM pg_policy p
    WHERE p.polrelid = c.oid AND NOT p.polpermissive AND starts_with(p.polname::text, 'hs_'))"#
    };
}

/// Record the restrictive policies of table `$2` (`public."name"`) for registered table `$1`.
pub(crate) const RECORD_POLICIES_SQL: &str = concat!(
    "UPDATE haystash.tables t SET policies = (SELECT ",
    restrictive_json!(),
    " FROM pg_class c WHERE c.oid = to_regclass($2)) WHERE t.name = $1"
);

/// Whether a column name is reserved for the server (§6.4.1): starts with `_hs_`.
pub fn reserved(name: &str) -> bool {
    name.starts_with("_hs_")
}

/// The regex of a lock constraint in `state`, on a table that is (or is not) offline (§2.4).
pub fn check_regex(state: LockState, offline: bool) -> &'static str {
    match (state, offline) {
        (LockState::Locked, false) => CHECK_LOCKED,
        (LockState::Locking, false) => CHECK_LOCKING,
        (LockState::Locked, true) => CHECK_LOCKED_OFFLINE,
        (LockState::Locking, true) => CHECK_LOCKING_OFFLINE,
    }
}

/// The names of the triggers an offline table carries (§6.4.1).
pub const SYNC_TRIGGERS: [&str; 4] = [
    "hs_sync_stamp",
    "hs_sync_deleted",
    "hs_sync_moved",
    "hs_sync_truncate",
];

/// One query for one table (`Some(name)`) or every table in `public` (`None`).
const CATALOG_SQL: &str = concat!(
    r#"
SELECT c.relname::text,
  coalesce((SELECT t.access FROM haystash.tables t WHERE t.name = c.relname), ''),
  coalesce((SELECT jsonb_agg(jsonb_build_object(
      'name', a.attname, 'type', format_type(a.atttypid, a.atttypmod), 'not_null', a.attnotnull,
      'default', pg_get_expr(d.adbin, d.adrelid),
      'generated', a.attgenerated::text <> '', 'identity', a.attidentity::text <> '')
      ORDER BY a.attnum)
    FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped), '[]'::jsonb),
  coalesce((SELECT jsonb_agg(a.attname ORDER BY array_position(i.indkey::int2[], a.attnum))
    FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey)
    WHERE i.indrelid = c.oid AND i.indisprimary), '[]'::jsonb),
  coalesce((SELECT jsonb_agg(jsonb_build_object(
      'column', a.attname, 'quoted', quote_ident(a.attname), 'def', pg_get_constraintdef(k.oid),
      'type', obj_description(k.oid, 'pg_constraint')))
    FROM pg_constraint k JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1]
    WHERE k.conrelid = c.oid AND k.contype = 'c' AND starts_with(k.conname::text, 'hs_lock_')),
    '[]'::jsonb),
  c.relrowsecurity,
  coalesce((SELECT array_agg(p.polname::text ORDER BY p.polname) FROM pg_policy p
    WHERE p.polrelid = c.oid AND NOT p.polpermissive AND starts_with(p.polname::text, 'hs_')),
    '{}'::text[]),
  coalesce("#,
    restrictive_json!(),
    r#" = (SELECT t.policies FROM haystash.tables t WHERE t.name = c.relname), false),
  EXISTS (SELECT 1 FROM haystash_sync.state s WHERE s.tbl = c.relname),
  EXISTS (SELECT 1 FROM pg_index i
    JOIN pg_attribute a1 ON a1.attrelid = i.indrelid AND a1.attnum = i.indkey[0]
    JOIN pg_attribute a2 ON a2.attrelid = i.indrelid AND a2.attnum = i.indkey[1]
    WHERE i.indrelid = c.oid AND i.indisvalid AND i.indpred IS NULL
      AND a1.attname = 'owner' AND a2.attname = '_hs_xid'),
  (SELECT count(*) FROM pg_trigger g WHERE g.tgrelid = c.oid AND NOT g.tgisinternal
    AND g.tgenabled <> 'D'
    AND g.tgname IN ('hs_sync_stamp', 'hs_sync_deleted', 'hs_sync_moved', 'hs_sync_truncate')) = 4
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition
  AND ($1::text IS NULL OR c.relname = $1)
ORDER BY c.relname
"#
);

/// The state of an `hs_lock_` constraint whose definition, as Postgres prints it, is exactly one
/// of the four the server makes (§4.4, §6.4), or `None` for anything else, with whether it is
/// in the form that accepts Offline cells. `quoted` is the column name as Postgres quotes it.
/// Postgres doubles backslashes in the printed regex when `standard_conforming_strings` is off,
/// so both spellings are accepted.
pub fn constraint_form(quoted: &str, def: &str) -> Option<(LockState, bool)> {
    for (state, offline) in [
        (LockState::Locked, false),
        (LockState::Locking, false),
        (LockState::Locked, true),
        (LockState::Locking, true),
    ] {
        let regex = check_regex(state, offline);
        for literal in [regex.to_string(), regex.replace('\\', "\\\\")] {
            if def == format!("CHECK ((({quoted} IS NULL) OR ({quoted} ~ '{literal}'::text)))") {
                return Some((state, offline));
            }
        }
    }
    None
}

async fn load<C: GenericClient>(client: &C, name: Option<&str>) -> Result<Vec<Table>, ApiError> {
    client
        .query(CATALOG_SQL, &[&name])
        .await?
        .iter()
        .map(table_from_row)
        .collect()
}

/// One row of [`CATALOG_SQL`] as a [`Table`], without the manifest.
fn table_from_row(row: &tokio_postgres::Row) -> Result<Table, ApiError> {
    // A schema change committed while the query ran can leave a definition it prints NULL
    // (`pg_get_constraintdef` of a constraint just dropped): a retryable error, never a panic.
    // Readers that must not race hold a lock on the table first ([`lock_table`]).
    let changed =
        |_| ApiError::conflict("busy", "a table changed while it was being read; try again");
    let Json(raw): Json<Vec<RawColumn>> = row.try_get(2).map_err(changed)?;
    let Json(pk): Json<Vec<String>> = row.try_get(3).map_err(changed)?;
    let Json(locks): Json<Vec<RawLock>> = row.try_get(4).map_err(changed)?;
    let access: String = row.get(1);
    let registered = !access.is_empty();
    let access = if registered { access } else { "private".into() };
    let offline: bool = row.get(8);
    let (locks, offline_unvalidated) = accept_unvalidated(locks, offline);
    let (mut hidden, mut xid_column) = (Vec::new(), false);
    let columns = raw
        .into_iter()
        .filter(|c| {
            if reserved(&c.name) {
                xid_column |= c.name == "_hs_xid" && c.pg_type == "xid8";
                hidden.push(c.name.clone());
                false
            } else {
                true
            }
        })
        .map(|c| column_from_raw(c, &locks, offline))
        .collect();
    Ok(Table {
        name: row.get(0),
        access: Access::parse(&access).map_err(|_| {
            ApiError::internal(format!(
                "haystash.tables holds an unknown access mode {access:?}"
            ))
        })?,
        columns,
        pk,
        rls: row.get(5),
        registered,
        restrictive: row.get(6),
        restrictive_intact: row.get(7),
        hidden,
        xid_column,
        offline,
        offline_index: row.get(9),
        offline_triggers: row.get(10),
        offline_unvalidated,
    })
}

/// Only the wider form, only on an offline table, may be `NOT VALID` (see
/// [`Table::offline_unvalidated`]): such a definition is read without its suffix, and the
/// second value says one was found. Anything else stays "not the server's".
fn accept_unvalidated(locks: Vec<RawLock>, offline: bool) -> (Vec<RawLock>, bool) {
    let mut unvalidated = false;
    let locks = locks
        .into_iter()
        .map(|mut l| {
            if let Some(def) = l.def.strip_suffix(" NOT VALID") {
                if offline && constraint_form(&l.quoted, def).is_some_and(|(_, o)| o) {
                    l.def = def.to_string();
                    unvalidated = true;
                }
            }
            l
        })
        .collect();
    (locks, unvalidated)
}

/// A column with its `hs_lock_` constraint (if any) read; the manifest is applied later.
fn column_from_raw(c: RawColumn, locks: &[RawLock], offline: bool) -> Column {
    let mut mine = locks.iter().filter(|l| l.column == c.name);
    let lock = mine.next();
    // A second one could allow what the first forbids: not the server's.
    let more = mine.next().is_some();
    // A form wider than the table allows (Offline cells on a table that is not offline) is not
    // the server's either; a narrower one on an offline table is repaired the same way.
    let state =
        lock.map(|l| constraint_form(&l.quoted, &l.def).filter(|(_, o)| !more && *o == offline));
    Column {
        constraint: state.map(|s| s.map_or(LockState::Locked, |(s, _)| s)),
        constraint_malformed: state.is_some_and(|s| s.is_none()),
        constraint_type: lock.and_then(|l| l.logical_type.clone()),
        lock: None,
        logical_type: None,
        name: c.name,
        pg_type: c.pg_type,
        nullable: !c.not_null,
        default: c.default,
        generated: c.generated,
        identity: c.identity,
    }
}

/// Lock table `name` of `public` in `mode` (`"ACCESS SHARE"`, `"ACCESS EXCLUSIVE"`, …) for the
/// rest of `tx`, so that no schema change can alter it between a catalog read and what follows.
/// `false` (and `tx` aborted) when there is no such table. The caller has set a lock timeout.
pub async fn lock_table(
    tx: &tokio_postgres::Transaction<'_>,
    name: &str,
    mode: &str,
) -> Result<bool, ApiError> {
    match tx
        .batch_execute(&format!(
            "LOCK TABLE public.{} IN {mode} MODE",
            quote_ident(name)
        ))
        .await
    {
        Ok(()) => Ok(true),
        Err(e) if e.code() == Some(&SqlState::UNDEFINED_TABLE) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// `404 not_found` for a table that does not exist.
pub(crate) fn no_table(name: &str) -> ApiError {
    ApiError::not_found(format!("no table named {name:?}"))
}

/// Table `name` locked in `mode` for the rest of `tx` ([`lock_table`]), then read with the
/// manifest as it is once the lock is held, which is returned with it; `404 not_found` when
/// there is no such table. The caller has set a lock timeout.
pub(crate) async fn locked_table(
    st: &crate::AppState,
    tx: &tokio_postgres::Transaction<'_>,
    name: &str,
    mode: &str,
) -> Result<(Table, Option<ManifestBody>), ApiError> {
    if !lock_table(tx, name, mode).await? {
        return Err(no_table(name));
    }
    let m = st.manifest_body();
    let t = table(tx, name, m.as_ref())
        .await?
        .ok_or_else(|| no_table(name))?;
    Ok((t, m))
}

/// Lock every table of `public` in `ACCESS SHARE` mode for the rest of `tx`, before reading all
/// their definitions. A table dropped meanwhile gives `409 busy`. The caller has set a lock
/// timeout.
pub async fn lock_all_shared(tx: &tokio_postgres::Transaction<'_>) -> Result<(), ApiError> {
    let names: Option<String> = tx
        .query_one(
            "SELECT string_agg(format('public.%I', c.relname), ', ')
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relispartition",
            &[],
        )
        .await?
        .get(0);
    let Some(names) = names else { return Ok(()) };
    match tx
        .batch_execute(&format!("LOCK TABLE {names} IN ACCESS SHARE MODE"))
        .await
    {
        Ok(()) => Ok(()),
        Err(e) if e.code() == Some(&SqlState::UNDEFINED_TABLE) => Err(ApiError::conflict(
            "busy",
            "a table was dropped while the tables were read; try again",
        )),
        Err(e) => Err(e.into()),
    }
}

/// One table of `public`, with the manifest applied, or `None` if there is no such table.
pub async fn table<C: GenericClient>(
    client: &C,
    name: &str,
    m: Option<&ManifestBody>,
) -> Result<Option<Table>, ApiError> {
    let mut t = load(client, Some(name)).await?.pop();
    if let Some(t) = t.as_mut() {
        t.apply_manifest(m);
    }
    Ok(t)
}

/// Table `name` of `public`: its access mode (`private` when unregistered) and whether
/// row-level security is on, or `None` if there is no such table. Reads only `pg_class` and
/// `haystash.tables`, so unlike [`table`] it never waits on a lock held on the table itself
/// (`pg_get_expr` opens the relation it prints for).
pub async fn access_of<C: GenericClient>(
    client: &C,
    name: &str,
) -> Result<Option<(Access, bool)>, ApiError> {
    let row = client
        .query_opt(
            "SELECT coalesce(t.access, 'private'), c.relrowsecurity
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             LEFT JOIN haystash.tables t ON t.name = c.relname
             WHERE n.nspname = 'public' AND c.relname = $1 AND c.relkind IN ('r', 'p')
               AND NOT c.relispartition",
            &[&name],
        )
        .await?;
    row.map(|r| {
        let access: String = r.get(0);
        Access::parse(&access)
            .map(|a| (a, r.get(1)))
            .map_err(|_| ApiError::internal(format!("unknown access mode {access:?}")))
    })
    .transpose()
}

/// Every table of `public`, without the manifest, on a pooled connection, waiting at most 5 s
/// for a table a schema change holds (`409 busy`).
pub async fn tables_bounded(pool: &deadpool_postgres::Pool) -> Result<Vec<Table>, ApiError> {
    let mut conn = crate::pg::conn(pool).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(crate::pg::LOCK_TIMEOUT).await?;
    let all = tables(&*tx, None).await?;
    tx.commit().await?;
    Ok(all)
}

/// Every table of `public`, with the manifest applied, sorted by name.
pub async fn tables<C: GenericClient>(
    client: &C,
    m: Option<&ManifestBody>,
) -> Result<Vec<Table>, ApiError> {
    let mut all = load(client, None).await?;
    for t in &mut all {
        t.apply_manifest(m);
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constraint_state(quoted: &str, def: &str) -> Option<LockState> {
        constraint_form(quoted, def).map(|(s, _)| s)
    }

    #[test]
    fn constraint_definitions_must_match_exactly() {
        let locked = format!("CHECK (((body IS NULL) OR (body ~ '{CHECK_LOCKED}'::text)))");
        let locking = format!("CHECK (((body IS NULL) OR (body ~ '{CHECK_LOCKING}'::text)))");
        assert_eq!(constraint_state("body", &locked), Some(LockState::Locked));
        assert_eq!(constraint_state("body", &locking), Some(LockState::Locking));
        let doubled = locked.replace('\\', "\\\\");
        assert_eq!(constraint_state("body", &doubled), Some(LockState::Locked));
        assert_eq!(constraint_state("other", &locked), None);
        for bad in [
            "CHECK (true)".to_string(),
            "CHECK (((body IS NULL) OR (body ~ '^hs0\\.'::text)))".to_string(),
            locked.replace("IS NULL", "IS NOT NULL"),
            format!("{locked} NOT VALID"),
        ] {
            assert_eq!(constraint_state("body", &bad), None, "{bad}");
        }
    }

    #[test]
    fn quoting_doubles_quotes() {
        assert_eq!(quote_ident("notes"), "\"notes\"");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
    }

    #[test]
    fn postgres_spellings_map_to_logical_types() {
        for (pg, logical) in [
            ("character varying(20)", "text"),
            ("character varying", "text"),
            ("character(3)", "text"),
            ("citext", "text"),
            ("smallint", "integer"),
            ("real", "double precision"),
            ("numeric(10,2)", "numeric"),
            ("json", "jsonb"),
            ("timestamp with time zone", "timestamptz"),
            ("uuid", "uuid"),
            ("date", "date"),
            ("boolean", "boolean"),
            ("bigint", "bigint"),
        ] {
            assert_eq!(logical_type(pg), Some(logical), "{pg}");
        }
        for pg in ["timestamp without time zone", "bytea", "text[]", "interval"] {
            assert_eq!(logical_type(pg), None, "{pg}");
        }
        for t in LOGICAL_TYPES {
            assert_eq!(logical_type(t), Some(t));
        }
    }
}
