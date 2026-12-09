//! Locking a column that already holds data (`docs/db/SPEC.md` §5): the dry-run report and its
//! blockers, step 1 (convert every value to a Waiting cell inside Postgres), the final swap to
//! `locked`, purge and scrub.
//!
//! **Interruption.** Every step is one Postgres transaction followed, at most, by one manifest
//! advance, so the process can stop anywhere:
//!
//! - before step 1 commits, nothing has changed;
//! - after step 1 commits and before the manifest says `locking`, the column carries its
//!   `CHECK_LOCKING` constraint, so the server already treats it as locked, and reconcile (at
//!   startup, before every admin change, and on the sealer's next tick after a failed advance)
//!   adds the manifest entry;
//! - the sealer works in transactions of at most 500 rows, each replacement conditional;
//! - the final swap re-counts Waiting cells under `ACCESS EXCLUSIVE` before it changes the
//!   constraint; if the manifest advance after it fails, reconcile finishes it.

use crate::access::Access;
use crate::catalog::{self, quote_ident, Column, LockState, Table};
use crate::error::ApiError;
use crate::manifest::{advance_manifest, SchemaGuard};
use crate::pg;
use crate::schema::{put_lock_constraint, rebuild_policies, require_lock_constraints};
use crate::AppState;
use axum::http::StatusCode;
use haystash_core::locked::{ManifestColumn, MAX_VALUE_BYTES};
use haystash_gate::AccountState;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use tokio_postgres::Transaction;

/// Session settings under which Postgres prints values exactly as §2.2 wants them: times in UTC,
/// floating-point numbers in their shortest exact form.
const PRINT_SETTINGS: &str = "SET LOCAL TimeZone = 'UTC'; SET LOCAL extra_float_digits = 1";

/// One reason a column cannot be locked yet (§5, §6.3).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Blocker {
    pub code: &'static str,
    pub count: u64,
    pub detail: String,
}

/// The dry-run report (§5).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    pub table: String,
    pub column: String,
    /// The logical type, or Postgres's spelling when the type has none.
    #[serde(rename = "type")]
    pub logical_type: String,
    pub rows_total: u64,
    /// Rows whose value is SQL `NULL` (or a JSON `null` in a `jsonb` column): they stay `NULL`.
    pub rows_null: u64,
    /// Values whose owner has keys now: sealed right after the lock starts.
    pub rows_sealable_now: u64,
    /// Values whose owner exists but has no keys yet (imported and not claimed, or a sign-up
    /// not finished): Waiting cells until they do.
    pub rows_waiting: u64,
    pub owners_waiting: u64,
    /// Values whose owner's account was deleted: the sealer sets them to `NULL`.
    pub rows_owner_deleted: u64,
    /// Values whose owner's account is active but has no key (a Key Gate anomaly, logged): they
    /// stay Waiting and are never purged.
    pub rows_owner_without_keys: u64,
    pub blockers: Vec<Blocker>,
}

/// What a lock request did.
pub enum Begin {
    /// Step 1 committed; the column is now in this state in Postgres.
    Started {
        state: LockState,
        logical_type: String,
    },
    /// Nothing changed.
    Blocked(Report),
}

fn blocker(code: &'static str, count: u64, detail: impl Into<String>) -> Blocker {
    Blocker {
        code,
        count,
        detail: detail.into(),
    }
}

/// `true` when the column's values become SQL `NULL` in the lock (a JSON `null` in `jsonb`).
fn non_null(logical: &str, c: &str) -> String {
    if logical == "jsonb" {
        format!("({c} IS NOT NULL AND jsonb_typeof(to_jsonb({c})) <> 'null')")
    } else {
        format!("({c} IS NOT NULL)")
    }
}

/// The compact JSON text of a non-null value of logical type `logical` (§2.2), computed by
/// Postgres. Scalars use `to_json`, which prints them with the type's own output function (so a
/// `double precision` keeps its shortest exact form); `bigint` and `numeric` become JSON strings;
/// `json` and `jsonb` are normalised through `jsonb`.
fn json_text(logical: &str, c: &str) -> String {
    match logical {
        "bigint" | "numeric" => format!("to_json({c}::text)::text"),
        "jsonb" => format!("to_jsonb({c})::text"),
        _ => format!("to_json({c})::text"),
    }
}

/// `'hs0.' || <json>` for non-null values, else `NULL`: the `USING` of step 1.
fn waiting_expr(logical: &str, c: &str) -> String {
    format!(
        "CASE WHEN {} THEN 'hs0.' || {} END",
        non_null(logical, c),
        json_text(logical, c)
    )
}

/// Values JSON (as a device reads it) cannot hold exactly. `numeric` and `double precision`
/// may hold `NaN` and infinities, which have no JSON number; a `jsonb` number must be one a
/// device's 64-bit number holds exactly (an integer within i64/u64, or a float that survives a
/// round trip through `double precision`; very large and very small magnitudes count as not).
fn unrepresentable(logical: &str, c: &str) -> Option<String> {
    match logical {
        "numeric" | "double precision" => {
            Some(format!("{c}::text IN ('NaN', 'Infinity', '-Infinity')"))
        }
        // Every step is inside a `CASE`, so Postgres never casts a string, or a number out of
        // `double precision` range, whatever order it evaluates conditions in: such a value is a
        // blocker, never an error.
        "jsonb" => Some(format!(
            "EXISTS (SELECT 1 FROM jsonb_path_query(to_jsonb({c}), 'strict $.**') AS v(j)
                     WHERE CASE WHEN jsonb_typeof(j) <> 'number' THEN false
                           ELSE (SELECT CASE
                                   WHEN n = 0 THEN false
                                   WHEN n = trunc(n) AND n BETWEEN -9223372036854775808
                                                          AND 18446744073709551615 THEN false
                                   WHEN abs(n) >= 1e308 OR abs(n) < 1e-307 THEN true
                                   ELSE ((j #>> '{{}}')::float8::text)::numeric <> n
                                 END
                                 FROM (SELECT (j #>> '{{}}')::numeric AS n) AS x)
                           END)"
        )),
        _ => None,
    }
}

/// How the sealer will treat an owner's values (§5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum OwnerFate {
    /// The account has keys: seal to this box public key.
    Seal(Vec<u8>),
    /// The account was deleted: set to `NULL`.
    Remove,
    /// The account exists without keys yet (imported, or a sign-up not finished): wait.
    Wait,
    /// The account is active (or suspended) but has no box public key, which the Key Gate should
    /// never hold: its cells are left, never purged, and it is logged.
    NoKeys,
    /// No such user or imported user.
    Unknown,
}

async fn owner_fate(gate: &haystash_gate::Gate, owner: &str) -> OwnerFate {
    if let Some(key) = gate.box_public(owner).await {
        return OwnerFate::Seal(key);
    }
    match gate.account_state(owner).await {
        AccountState::Deleted => OwnerFate::Remove,
        AccountState::Unknown => OwnerFate::Unknown,
        AccountState::Active | AccountState::Suspended => OwnerFate::NoKeys,
        AccountState::Pending | AccountState::Imported => OwnerFate::Wait,
    }
}

/// The fate of each owner, looked up in the Key Gate.
pub(crate) async fn fates(st: &AppState, owners: Vec<String>) -> HashMap<String, OwnerFate> {
    let mut out = HashMap::with_capacity(owners.len());
    for o in owners {
        let f = owner_fate(&st.gate, &o).await;
        out.insert(o, f);
    }
    out
}

/// SQL: whether the (quoted) column `qc` holds a Waiting cell.
pub(crate) fn is_waiting(qc: &str) -> String {
    format!("left({qc}, 4) = 'hs0.'")
}

/// The number of Waiting cells of `column` per owner (`None`: rows without one).
pub(crate) async fn waiting_by_owner(
    tx: &Transaction<'_>,
    t: &Table,
    column: &str,
) -> Result<Vec<(Option<String>, u64)>, ApiError> {
    let rows = tx
        .query(
            &format!(
                "SELECT \"owner\", count(*)::int8 FROM {} WHERE {} GROUP BY \"owner\"",
                t.sql_name(),
                is_waiting(&quote_ident(column))
            ),
            &[],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| (r.get(0), r.get::<_, i64>(1) as u64))
        .collect())
}

/// Whether `column` holds any Waiting cell.
pub(crate) async fn has_waiting(
    tx: &Transaction<'_>,
    t: &Table,
    column: &str,
) -> Result<bool, ApiError> {
    Ok(tx
        .query_one(
            &format!(
                "SELECT EXISTS (SELECT 1 FROM {} WHERE {})",
                t.sql_name(),
                is_waiting(&quote_ident(column))
            ),
            &[],
        )
        .await?
        .get(0))
}

/// The owners named in `counts`, for a lookup of their fates.
fn owners_of<T>(counts: &[(Option<String>, T)]) -> Vec<String> {
    counts.iter().filter_map(|(o, _)| o.clone()).collect()
}

/// The blockers that depend only on the table's definition and the objects using the column.
fn structural_blockers(t: &Table, c: &Column, dependents: &[String]) -> Vec<Blocker> {
    let mut b = definition_blockers(t, c);
    b.extend(dependent_blockers(dependents));
    b
}

/// The blockers in the table's and the column's own definition.
fn definition_blockers(t: &Table, c: &Column) -> Vec<Blocker> {
    let mut b = Vec::new();
    let pk = t.single_pk();
    if pk.is_none() {
        b.push(blocker(
            "no_primary_key",
            0,
            "the table has no single-column primary key; add one first",
        ));
    }
    let owner = t.column("owner");
    match owner {
        None => b.push(blocker(
            "no_owner_column",
            0,
            "the table has no owner column, so no value can be tied to a user; add a text column \"owner\" holding user ids",
        )),
        Some(o) if o.pg_type != "text" || o.lock.is_some() => b.push(blocker(
            "no_owner_column",
            0,
            "the owner column must be of type text and hold user ids; convert it first",
        )),
        Some(_) => {}
    }
    if t.access == Access::PublicRead {
        b.push(blocker(
            "access_public_read",
            0,
            "the table is public_read; a table with a locked column must be private or owner",
        ));
    }
    if pk == Some(c.name.as_str()) || (pk.is_none() && t.pk.contains(&c.name)) {
        b.push(blocker(
            "column_is_primary_key",
            0,
            "the primary key cannot be locked",
        ));
    }
    if c.name == "owner" {
        b.push(blocker(
            "column_is_owner",
            0,
            "the owner column cannot be locked",
        ));
    }
    if let Some(state) = c.lock {
        b.push(blocker(
            "already_locked",
            0,
            format!(
                "the column is already {}; a locked column is never converted twice",
                state.as_str()
            ),
        ));
    }
    if c.generated {
        b.push(blocker(
            "column_is_generated",
            0,
            "the column is generated from an expression; drop the expression first",
        ));
    }
    if c.default.is_some() || c.identity {
        b.push(blocker(
            "column_has_default",
            0,
            format!(
                "the column has a default ({}); drop it first",
                c.default.as_deref().unwrap_or("identity")
            ),
        ));
    }
    if c.lock.is_none() && catalog::logical_type(&c.pg_type).is_none() {
        b.push(blocker(
            "unsupported_type",
            0,
            format!(
                "type {} cannot be locked; convert it to one of: {} first",
                c.pg_type,
                catalog::LOGICAL_TYPES.join(", ")
            ),
        ));
    }
    if format!("hs_lock_{}", c.name).len() > 63 {
        b.push(blocker(
            "column_name_too_long",
            0,
            "the column name is too long to carry its lock constraint; use at most 55 bytes",
        ));
    }
    b
}

/// One blocker per kind of object using the column ([`dependents`]), naming them.
fn dependent_blockers(dependents: &[String]) -> Vec<Blocker> {
    let mut b = Vec::new();
    // `kind:name` → the blocker it belongs to.
    let code_of = |d: &str| match d.split_once(':').map_or(d, |(k, _)| k) {
        "index" => "column_has_index",
        "foreign_key" => "column_has_foreign_key",
        _ => "column_has_dependents",
    };
    for (code, what) in [
        ("column_has_index", "index"),
        ("column_has_foreign_key", "foreign key"),
        ("column_has_dependents", "object"),
    ] {
        let found: Vec<&String> = dependents.iter().filter(|d| code_of(d) == code).collect();
        if found.is_empty() {
            continue;
        }
        let names: Vec<String> = found
            .iter()
            .map(|d| match code {
                "column_has_dependents" => d.replacen(':', " ", 1),
                _ => d.split_once(':').map_or(d.as_str(), |(_, n)| n).to_string(),
            })
            .collect();
        b.push(blocker(
            code,
            found.len() as u64,
            format!(
                "the column is used by {what} {}; drop or change it first",
                names.join(", ")
            ),
        ));
    }
    b
}

/// Objects that depend on column `c` of table `t`, as `kind:name`: indexes, foreign keys (either
/// side), and anything else that would stop its type changing (check and other constraints,
/// views and rules, policies other than the server's own, triggers, statistics).
async fn dependents(tx: &Transaction<'_>, t: &Table, c: &str) -> Result<Vec<String>, ApiError> {
    let rows = tx
        .query(
            "WITH col AS (
               SELECT a.attrelid AS rel, a.attnum AS num FROM pg_attribute a
               WHERE a.attrelid = to_regclass($1) AND a.attname = $2)
             SELECT 'index:' || i.indexrelid::regclass::text FROM pg_index i, col
               WHERE i.indrelid = col.rel AND (col.num = ANY (i.indkey::int2[])
                 OR EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                            AND d.objid = i.indexrelid AND d.refobjid = col.rel AND d.refobjsubid = col.num))
             UNION
             SELECT 'foreign_key:' || k.conname FROM pg_constraint k, col
               WHERE k.contype = 'f' AND ((k.conrelid = col.rel AND col.num = ANY (k.conkey))
                                       OR (k.confrelid = col.rel AND col.num = ANY (k.confkey)))
             UNION
             SELECT 'constraint:' || k.conname FROM pg_constraint k, col
               WHERE k.conrelid = col.rel AND k.contype NOT IN ('f', 'p', 'u', 'x')
                 AND col.num = ANY (k.conkey) AND NOT starts_with(k.conname::text, 'hs_lock_')
             UNION
             SELECT 'view:' || r.ev_class::regclass::text FROM pg_depend d
               JOIN pg_rewrite r ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid, col
               WHERE d.refobjid = col.rel AND d.refobjsubid = col.num AND r.ev_class <> col.rel
             UNION
             SELECT 'rule:' || r.rulename FROM pg_depend d
               JOIN pg_rewrite r ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid, col
               WHERE d.refobjid = col.rel AND d.refobjsubid = col.num AND r.ev_class = col.rel
             UNION
             SELECT 'policy:' || p.polname FROM pg_depend d
               JOIN pg_policy p ON d.classid = 'pg_policy'::regclass AND d.objid = p.oid, col
               WHERE d.refobjid = col.rel AND d.refobjsubid = col.num
                 AND NOT starts_with(p.polname::text, 'hs_')
             UNION
             SELECT 'trigger:' || g.tgname FROM pg_depend d
               JOIN pg_trigger g ON d.classid = 'pg_trigger'::regclass AND d.objid = g.oid, col
               WHERE d.refobjid = col.rel AND d.refobjsubid = col.num
             UNION
             SELECT 'statistics:' || s.stxname FROM pg_statistic_ext s, col
               WHERE s.stxrelid = col.rel AND col.num = ANY (s.stxkeys::int2[])
             ORDER BY 1",
            &[&t.sql_name(), &c],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get(0)).collect())
}

/// The §5 report for column `column` of `t` (read with the manifest applied), in `tx`. Runs
/// only reads. The owners' accounts are looked up in the Key Gate.
pub(crate) async fn report(
    st: &AppState,
    tx: &Transaction<'_>,
    t: &Table,
    column: &str,
) -> Result<Report, ApiError> {
    let c = t
        .column(column)
        .ok_or_else(|| ApiError::not_found(format!("no column named {column:?}")))?;
    tx.batch_execute(PRINT_SETTINGS).await?;
    let deps = dependents(tx, t, column).await?;
    let mut blockers = structural_blockers(t, c, &deps);
    let logical = c
        .logical_type
        .clone()
        .or_else(|| catalog::logical_type(&c.pg_type).map(str::to_string));
    let mut report = Report {
        table: t.name.clone(),
        column: column.to_string(),
        logical_type: logical.clone().unwrap_or_else(|| c.pg_type.clone()),
        rows_total: 0,
        rows_null: 0,
        rows_sealable_now: 0,
        rows_waiting: 0,
        owners_waiting: 0,
        rows_owner_deleted: 0,
        rows_owner_without_keys: 0,
        blockers: Vec::new(),
    };
    let qc = quote_ident(column);
    let table = t.sql_name();
    // Only a column that can be converted is examined value by value.
    let examinable = c.lock.is_none() && logical.is_some();
    let present = match &logical {
        Some(l) if examinable => non_null(l, &qc),
        _ => format!("({qc} IS NOT NULL)"),
    };
    let row = tx
        .query_one(
            &format!("SELECT count(*)::int8, count(*) FILTER (WHERE {present})::int8 FROM {table}"),
            &[],
        )
        .await?;
    let (total, present_rows): (i64, i64) = (row.get(0), row.get(1));
    report.rows_total = total as u64;
    report.rows_null = (total - present_rows) as u64;
    if examinable {
        let l = logical.as_deref().unwrap_or("text");
        blockers.extend(value_blockers(tx, &table, &qc, l, &present).await?);
    }
    // Owners: every row needs an owner the Key Gate knows (§5).
    let owner_ok = t
        .column("owner")
        .is_some_and(|o| o.pg_type == "text" && o.lock.is_none());
    if owner_ok {
        let orphans = count_owners(st, tx, &table, &present, &mut report).await?;
        if orphans > 0 {
            blockers.push(blocker(
                "rows_without_owner",
                orphans,
                format!(
                    "{orphans} rows have an owner that is empty or matches no user or imported user; \
                     import those users, change the rows' owner, or delete the rows first"
                ),
            ));
        }
    }
    report.blockers = blockers;
    Ok(report)
}

/// The blockers among the values (`present` ones) of column `qc` of logical type `l`: values
/// JSON cannot hold exactly, and values too large to lock.
async fn value_blockers(
    tx: &Transaction<'_>,
    table: &str,
    qc: &str,
    l: &str,
    present: &str,
) -> Result<Vec<Blocker>, ApiError> {
    let unrep = unrepresentable(l, qc).unwrap_or_else(|| "false".into());
    let row = tx
        .query_one(
            &format!(
                "SELECT count(*) FILTER (WHERE {present} AND {unrep})::int8,
                        count(*) FILTER (WHERE {present} AND octet_length({}) > {MAX_VALUE_BYTES})::int8
                 FROM {table}",
                json_text(l, qc)
            ),
            &[],
        )
        .await?;
    let (unrep_rows, large_rows): (i64, i64) = (row.get(0), row.get(1));
    let mut blockers = Vec::new();
    if unrep_rows > 0 {
        blockers.push(blocker(
            "unrepresentable_values",
            unrep_rows as u64,
            match l {
                "jsonb" => format!(
                    "{unrep_rows} values hold a number a device cannot store exactly (beyond 64-bit range or precision); change them first"
                ),
                _ => format!(
                    "{unrep_rows} values are NaN or infinite, which JSON cannot hold; change them first"
                ),
            },
        ));
    }
    if large_rows > 0 {
        blockers.push(blocker(
            "value_too_large",
            large_rows as u64,
            format!("{large_rows} values are larger than 1 MiB as JSON; a locked value is limited to 1 MiB"),
        ));
    }
    Ok(blockers)
}

/// Count the rows (and their `present` values) by what the sealer will do with their owner,
/// into `report`; returns the rows whose owner is empty or unknown.
async fn count_owners(
    st: &AppState,
    tx: &Transaction<'_>,
    table: &str,
    present: &str,
    report: &mut Report,
) -> Result<u64, ApiError> {
    let rows = tx
        .query(
            &format!(
                "SELECT \"owner\", count(*)::int8, count(*) FILTER (WHERE {present})::int8
                 FROM {table} GROUP BY \"owner\""
            ),
            &[],
        )
        .await?;
    let owners: Vec<(Option<String>, i64, i64)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    let fate_of = fates(
        st,
        owners.iter().filter_map(|(o, _, _)| o.clone()).collect(),
    )
    .await;
    let mut orphans = 0;
    for (owner, all, vals) in owners {
        let (all, vals) = (all as u64, vals as u64);
        let fate = owner.as_ref().and_then(|o| fate_of.get(o));
        match fate.unwrap_or(&OwnerFate::Unknown) {
            OwnerFate::Seal(_) => report.rows_sealable_now += vals,
            OwnerFate::Remove => report.rows_owner_deleted += vals,
            OwnerFate::Wait => {
                report.rows_waiting += vals;
                if vals > 0 {
                    report.owners_waiting += 1;
                }
            }
            OwnerFate::NoKeys => {
                report.rows_owner_without_keys += vals;
                if let Some(o) = &owner {
                    st.sealer.anomaly(o);
                }
            }
            OwnerFate::Unknown => orphans += all,
        }
    }
    Ok(orphans)
}

/// `POST …/lock` with `dry_run`: the report, in a read-only transaction.
pub async fn dry_run(st: &AppState, table: &str, column: &str) -> Result<Report, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!("SET TRANSACTION READ ONLY; {}", pg::LOCK_TIMEOUT))
        .await?;
    let (t, _) = catalog::locked_table(st, &tx, table, "ACCESS SHARE").await?;
    let r = report(st, &tx, &t, column).await?;
    tx.rollback().await?;
    Ok(r)
}

/// Step 1 of §5, for a caller holding the schema-change lock: in one transaction holding
/// `ACCESS EXCLUSIVE` on the table, check the blockers again, drop `NOT NULL`, convert the column
/// to `text` with every non-null value as a Waiting cell (inside Postgres: no value passes
/// through the server), and add the lock constraint and policies. A column with no values goes
/// straight to `locked`. The manifest is not touched: the caller advances it (step 2).
pub async fn begin_locked(
    st: &AppState,
    _guard: &SchemaGuard<'_>,
    table: &str,
    column: &str,
) -> Result<Begin, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, manifest) = catalog::locked_table(st, &tx, table, "ACCESS EXCLUSIVE").await?;
    require_lock_constraints(&t)?;
    let r = report(st, &tx, &t, column).await?;
    if !r.blockers.is_empty() {
        return Ok(Begin::Blocked(r));
    }
    let logical = r.logical_type.clone();
    let state = if r.rows_total == r.rows_null {
        LockState::Locked
    } else {
        LockState::Locking
    };
    let qc = quote_ident(column);
    // Statistics target 0 in the same ALTER: Postgres keeps no sample of the Waiting cells
    // (M2). The type change has already removed the samples of the old values.
    tx.batch_execute(&format!(
        "ALTER TABLE {} ALTER COLUMN {qc} DROP NOT NULL, ALTER COLUMN {qc} TYPE text USING ({}), \
         ALTER COLUMN {qc} SET STATISTICS 0",
        t.sql_name(),
        waiting_expr(&logical, &qc)
    ))
    .await?;
    // The table becomes one the server manages (as `private`, the mode it already has), so an
    // interrupted lock is completed by reconcile (L4).
    tx.execute(
        "INSERT INTO haystash.tables(name, access) VALUES ($1, 'private') ON CONFLICT (name) DO NOTHING",
        &[&table],
    )
    .await?;
    put_lock_constraint(&tx, table, column, &logical, state).await?;
    rebuild_policies(&tx, &st.roles, manifest.as_ref(), table).await?;
    // The column's values changed without a write: devices sync again (§6.4.1).
    crate::sync::bump(&tx, table).await?;
    tx.commit().await?;
    Ok(Begin::Started {
        state,
        logical_type: logical,
    })
}

/// The manifest entry for a column moving to `state`.
pub(crate) fn entry(table: &str, column: &str, logical: &str, state: &str) -> ManifestColumn {
    ManifestColumn {
        table: table.into(),
        column: column.into(),
        logical_type: logical.into(),
        state: state.into(),
        since: 0,
    }
}

/// `503 manifest_pending`: Postgres changed and enforces the lock, the manifest will follow.
pub(crate) fn manifest_pending(st: &AppState, what: &str, e: ApiError) -> ApiError {
    tracing::warn!("{what}; manifest not yet advanced: {}", e.message);
    st.sealer.need_reconcile();
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "manifest_pending",
        "the change is made and enforced in Postgres, but the manifest could not be updated yet; \
         the server adds it to the manifest automatically on its next attempt",
    )
}

/// What [`finish_locked`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Finish {
    /// The lock is complete: cells purged, and the manifest version.
    Locked { purged: u64, version: u64 },
    /// The column is not `locking` (gone, already locked, or never locked).
    NotLocking,
    /// Waiting cells are left. With `purge`: some of their owners have keys now, so a sealer
    /// pass must run first.
    Waiting,
    /// With `purge`: Waiting cells of active accounts without a key; nothing was changed.
    OwnersWithoutKeys { rows: u64, owners: Vec<String> },
}

/// The final step of §5, for a caller holding the schema-change lock: when `column` is `locking`
/// and holds no Waiting cell, swap its constraint to `CHECK_LOCKED` (counting again under
/// `ACCESS EXCLUSIVE`, in one transaction) and advance the manifest to `locked`.
///
/// With `purge` (after a full sealer pass), the Waiting cells left are first set to `NULL` in the
/// same transaction, but only when none of their owners has keys (else [`Finish::Waiting`]: seal
/// again) or is an active account without a key (else [`Finish::OwnersWithoutKeys`]). Only the
/// cells of the owners looked up are removed, and if one of them has keys by the time they are,
/// the transaction is rolled back and the answer is [`Finish::Waiting`] (L1).
pub async fn finish_locked(
    st: &AppState,
    _guard: &SchemaGuard<'_>,
    table: &str,
    column: &str,
    purge: bool,
) -> Result<Finish, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    if !catalog::lock_table(&tx, table, "ACCESS EXCLUSIVE").await? {
        return Ok(Finish::NotLocking);
    }
    let manifest = st.manifest_body();
    let Some(t) = catalog::table(&*tx, table, manifest.as_ref()).await? else {
        return Ok(Finish::NotLocking);
    };
    let Some(c) = t.column(column) else {
        return Ok(Finish::NotLocking);
    };
    require_lock_constraints(&t)?;
    let listed = manifest.as_ref().and_then(|m| {
        m.columns
            .iter()
            .find(|e| e.table == table && e.column == column)
            .cloned()
    });
    let logical = listed
        .as_ref()
        .map(|e| e.logical_type.clone())
        .or_else(|| c.constraint_type.clone())
        .unwrap_or_else(|| "text".into());
    let locked = entry(table, column, &logical, "locked");
    match (c.constraint, listed.as_ref().map(|e| e.state.as_str())) {
        (Some(LockState::Locking), None | Some("locking")) if !c.constraint_malformed => {}
        // Swapped already, the manifest did not follow: finish that.
        (Some(LockState::Locked), Some("locking")) if !c.constraint_malformed => {
            drop(tx);
            let version = advance_manifest(st, &[locked])
                .await
                .map_err(|e| manifest_pending(st, "lock finished", e))?;
            return Ok(Finish::Locked { purged: 0, version });
        }
        _ => return Ok(Finish::NotLocking),
    }
    let mut purged = 0;
    if purge {
        match purge_waiting(st, &tx, &t, column).await? {
            Purge::Removed(n) => purged = n,
            Purge::Stopped(finish) => return Ok(finish),
        }
    }
    if has_waiting(&tx, &t, column).await? {
        return Ok(Finish::Waiting);
    }
    put_lock_constraint(&tx, table, column, &logical, LockState::Locked).await?;
    rebuild_policies(&tx, &st.roles, manifest.as_ref(), table).await?;
    tx.commit().await?;
    drop(conn);
    if listed.is_none() {
        // The manifest never heard of the lock (its step 2 failed): list it first.
        advance_manifest(st, &[entry(table, column, &logical, "locking")])
            .await
            .map_err(|e| manifest_pending(st, "lock finished", e))?;
    }
    let version = advance_manifest(st, &[locked])
        .await
        .map_err(|e| manifest_pending(st, "lock finished", e))?;
    tracing::info!("{table}.{column} is locked");
    Ok(Finish::Locked { purged, version })
}

/// What [`purge_waiting`] did.
enum Purge {
    /// This many Waiting cells were set to `NULL`.
    Removed(u64),
    /// Nothing was removed; the finish ends here.
    Stopped(Finish),
}

/// In the final step's transaction: set the Waiting cells of `column` to `NULL`, unless an owner
/// has keys ([`Finish::Waiting`]) or is an active account without a key
/// ([`Finish::OwnersWithoutKeys`]). Only the cells of the owners looked up are removed, and if
/// one of them has keys once they are, the caller must roll back ([`Finish::Waiting`], L1).
async fn purge_waiting(
    st: &AppState,
    tx: &Transaction<'_>,
    t: &Table,
    column: &str,
) -> Result<Purge, ApiError> {
    let counts = waiting_by_owner(tx, t, column).await?;
    let fate_of = fates(st, owners_of(&counts)).await;
    let (mut no_keys, mut no_keys_rows) = (Vec::new(), 0);
    // The owners this purge decides to remove (L1): never signed in, deleted, or unknown.
    let mut removable: Vec<String> = Vec::new();
    for (owner, n) in &counts {
        match owner.as_ref().and_then(|o| fate_of.get(o)) {
            Some(OwnerFate::Seal(_)) => return Ok(Purge::Stopped(Finish::Waiting)),
            Some(OwnerFate::NoKeys) => {
                no_keys.push(owner.clone().unwrap_or_default());
                no_keys_rows += *n;
            }
            _ => removable.extend(owner.clone()),
        }
    }
    if !no_keys.is_empty() {
        return Ok(Purge::Stopped(Finish::OwnersWithoutKeys {
            rows: no_keys_rows,
            owners: no_keys,
        }));
    }
    #[cfg(feature = "test-hooks")]
    st.sealer.purge_pause.point().await;
    let qc = quote_ident(column);
    let removed = tx
        .execute(
            &format!(
                "UPDATE {} SET {qc} = NULL WHERE {}
                   AND (\"owner\" IS NULL OR \"owner\" = ANY ($1::text[]))",
                t.sql_name(),
                is_waiting(&qc)
            ),
            &[&removable],
        )
        .await?;
    // An owner who got keys since the lookup (a claim completing now) keeps their values:
    // nothing is removed, and the purge seals again.
    let now = fates(st, removable).await;
    if now.values().any(|f| matches!(f, OwnerFate::Seal(_))) {
        return Ok(Purge::Stopped(Finish::Waiting));
    }
    Ok(Purge::Removed(removed))
}

/// `POST /admin/tables/{t}/scrub` (§5): `VACUUM (FULL, ANALYZE)` the table, so old row versions
/// that still hold plaintext leave the table file and the planner statistics are taken afresh
/// (a locked column has none). `VACUUM` cannot run in a transaction, so it runs on a
/// connection of its own with a session lock timeout, which is reset afterwards; a connection
/// that fails on the way is closed rather than returned to the pool.
pub async fn scrub(st: &AppState, table: &str) -> Result<(), ApiError> {
    let conn = pg::admin_conn(st).await?;
    let exists = catalog::access_of(&**conn, table).await?.is_some();
    if !exists {
        return Err(catalog::no_table(table));
    }
    let result = async {
        conn.batch_execute("SET lock_timeout = '5s'").await?;
        conn.batch_execute(&format!(
            "VACUUM (FULL, ANALYZE) public.{}",
            quote_ident(table)
        ))
        .await?;
        conn.batch_execute("RESET lock_timeout").await?;
        Ok::<_, ApiError>(())
    }
    .await;
    if result.is_err() {
        drop(deadpool_postgres::Object::take(conn));
    }
    result
}

/// The `(table, column)` pairs a table's drop retires: its locked columns, listed or not.
/// As `(column, logical type, state)`; the manifest's type and state win over the constraint's.
pub(crate) fn retired_by_drop(st: &AppState, t: &Table) -> Vec<(String, String, String)> {
    let mut out: BTreeMap<String, (String, String)> = BTreeMap::new();
    for c in t.locked_columns() {
        let state = c.constraint.map_or("locked", |s| s.as_str());
        out.insert(
            c.name.clone(),
            (
                c.logical_type.clone().unwrap_or_else(|| "text".into()),
                state.into(),
            ),
        );
    }
    if let Some(m) = st.manifest_body() {
        for e in m.columns.iter().filter(|e| e.table == t.name) {
            if e.state != "dropped" {
                out.insert(e.column.clone(), (e.logical_type.clone(), e.state.clone()));
            }
        }
    }
    out.into_iter().map(|(c, (l, s))| (c, l, s)).collect()
}

/// Advance the manifest so that each `(column, type, state)` of `table` is `dropped`, listing
/// first any the manifest does not know yet (a new entry cannot start `dropped`).
pub(crate) async fn retire(
    st: &AppState,
    table: &str,
    columns: &[(String, String, String)],
) -> Result<u64, ApiError> {
    let listed = |c: &str| {
        st.manifest_body()
            .is_some_and(|m| m.columns.iter().any(|e| e.table == table && e.column == c))
    };
    let unlisted: Vec<ManifestColumn> = columns
        .iter()
        .filter(|(c, _, _)| !listed(c))
        .map(|(c, l, s)| {
            entry(
                table,
                c,
                l,
                if s == "locking" { "locking" } else { "locked" },
            )
        })
        .collect();
    if !unlisted.is_empty() {
        advance_manifest(st, &unlisted).await?;
    }
    let dropped: Vec<ManifestColumn> = columns
        .iter()
        .map(|(c, l, _)| entry(table, c, l, "dropped"))
        .collect();
    advance_manifest(st, &dropped).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bigint_and_numeric_become_strings_and_jsonb_null_becomes_null() {
        assert_eq!(json_text("bigint", "\"n\""), "to_json(\"n\"::text)::text");
        assert_eq!(json_text("numeric", "\"n\""), "to_json(\"n\"::text)::text");
        assert_eq!(json_text("integer", "\"n\""), "to_json(\"n\")::text");
        assert!(non_null("jsonb", "\"j\"").contains("jsonb_typeof"));
        assert_eq!(non_null("text", "\"t\""), "(\"t\" IS NOT NULL)");
        assert!(waiting_expr("text", "\"t\"").starts_with("CASE WHEN"));
        assert!(unrepresentable("text", "\"t\"").is_none());
    }
}
