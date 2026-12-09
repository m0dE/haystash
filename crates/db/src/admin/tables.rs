//! Tables (§6.3): their shape as the admin API shows it, creating and deleting them, their
//! access and offline modes, and repairing their policies.

use super::{body_or_empty, confirmed, parse, rows_have, St};
use crate::access::Access;
use crate::catalog::{self, quote_ident, Column, Table};
use crate::data::read_json;
use crate::error::ApiError;
use crate::lock;
use crate::manifest::{listed, schema_guard};
use crate::schema::{
    complete_pending, create_table_locked, repair_locked, require_lock_constraints,
    set_access_locked, ColumnSpec, Repair,
};
use crate::sync::{self, Offline};
use crate::{pg, AppState};
use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use haystash_core::locked::ManifestBody;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Instant;
use tokio_postgres::error::SqlState;
use tokio_postgres::Transaction;

/// The stored forms a locked column's cells are counted by, in the order of the `Table`'s
/// `waiting_rows`, `sealed_rows`, `device_rows` and `offline_rows` (§2.4).
const CELL_PREFIXES: [&str; 4] = ["hs0.", "hs1.s.", "hs1.k.", "hs1.o."];

/// Run counting query `sql` in `tx` with what is left before `deadline` as its statement timeout.
/// `None` when the time runs out (the transaction carries on, through a savepoint).
pub(super) async fn count_within(
    tx: &Transaction<'_>,
    sql: &str,
    deadline: Instant,
) -> Result<Option<tokio_postgres::Row>, ApiError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Ok(None);
    }
    tx.batch_execute(&format!(
        "SAVEPOINT hs_count; SET LOCAL statement_timeout = {}",
        left.as_millis().max(1)
    ))
    .await?;
    match tx.query_one(sql, &[]).await {
        Ok(row) => {
            tx.batch_execute("RELEASE SAVEPOINT hs_count; SET LOCAL statement_timeout = DEFAULT")
                .await?;
            Ok(Some(row))
        }
        Err(e) if e.code() == Some(&SqlState::QUERY_CANCELED) => {
            tx.batch_execute("ROLLBACK TO SAVEPOINT hs_count; RELEASE SAVEPOINT hs_count")
                .await?;
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// `Table = {name, access, pk, row_count, columns, policies_intact}` (§6.3), counting rows and
/// each locked column's cells by form, in `tx`. The counts share a time budget ending at
/// `deadline`; past it they are `null` (`row_count: number | null`, and the same for the cell
/// counts).
async fn table_json(
    tx: &Transaction<'_>,
    t: &Table,
    m: Option<&ManifestBody>,
    deadline: Instant,
) -> Result<Value, ApiError> {
    let mut select = vec!["count(*)::int8".to_string()];
    for c in t.locked_columns() {
        let q = quote_ident(&c.name);
        for prefix in CELL_PREFIXES {
            select.push(format!(
                "count(*) FILTER (WHERE left({q}, {}) = '{prefix}')::int8",
                prefix.len()
            ));
        }
    }
    let row = count_within(
        tx,
        &format!("SELECT {} FROM {}", select.join(", "), t.sql_name()),
        deadline,
    )
    .await?;
    if row.is_none() {
        tracing::warn!(
            "counting the rows of table {:?} took too long; the admin API shows its counts as null",
            t.name
        );
    }
    let n = |k: usize| row.as_ref().map(|r| r.get::<_, i64>(k));
    // The cell counts of the next locked column start here.
    let mut next = 1;
    let mut columns = Vec::with_capacity(t.columns.len());
    for c in &t.columns {
        let lock = c.lock.map(|state| {
            let first = next;
            next += CELL_PREFIXES.len();
            json!({
                "state": state.as_str(),
                "since": listed(m, &t.name, &c.name).map(|e| e.since),
                "waiting_rows": n(first),
                "sealed_rows": n(first + 1),
                "device_rows": n(first + 2),
                "offline_rows": n(first + 3),
                "constraint_ok": c.constraint_ok(),
            })
        });
        columns.push(column_json(c, lock));
    }
    Ok(json!({
        "name": t.name,
        "access": t.access.as_str(),
        "pk": t.single_pk(),
        "row_count": n(0),
        "columns": columns,
        "policies_intact": policies_intact(t),
        "offline": t.offline_ready(),
        "offline_building": t.offline && !t.offline_ready(),
    }))
}

/// One column of a `Table`; `lock` is its lock with counts, or `null`.
fn column_json(c: &Column, lock: Option<Value>) -> Value {
    json!({
        "name": c.name,
        "type": c.logical_type.clone().unwrap_or_else(|| c.pg_type.clone()),
        "nullable": c.nullable,
        "default": c.default,
        "lock": lock,
    })
}

/// Whether users and anonymous callers are served the table as its mode says: a table the
/// server manages has row-level security on and its restrictive policies unaltered (§4.3), and
/// every locked column has its lock constraint (§4.4; `t` read with the manifest applied), and
/// the primary key is not a locked column (§2.5).
pub(crate) fn policies_intact(t: &Table) -> bool {
    (!t.managed() || (t.rls && t.restrictive_in_place()))
        && t.broken_constraints().next().is_none()
        && !t.key_is_locked()
}

/// One table as JSON, in a fresh transaction waiting at most 5 s for its lock.
pub(super) async fn read_table(st: &AppState, name: &str) -> Result<Value, ApiError> {
    let mut conn = pg::admin_conn(st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, m) = catalog::locked_table(st, &tx, name, "ACCESS SHARE").await?;
    let v = table_json(
        &tx,
        &t,
        m.as_ref(),
        Instant::now() + st.cfg.admin_count_budget,
    )
    .await?;
    tx.commit().await?;
    Ok(v)
}

pub(super) async fn list_tables(State(st): St) -> Result<Response, ApiError> {
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    catalog::lock_all_shared(&tx).await?;
    let m = st.manifest_body();
    let mut out = Vec::new();
    let deadline = Instant::now() + st.cfg.admin_count_budget;
    for t in catalog::tables(&*tx, m.as_ref()).await? {
        out.push(table_json(&tx, &t, m.as_ref(), deadline).await?);
    }
    tx.commit().await?;
    Ok(Json(json!({ "tables": out })).into_response())
}

pub(super) async fn get_table(State(st): St, Path(t): Path<String>) -> Result<Response, ApiError> {
    Ok(Json(read_table(&st, &t).await?).into_response())
}

/// A column of `POST /admin/tables` and `POST /admin/tables/{t}/columns`.
#[derive(Deserialize)]
pub(super) struct NewColumn {
    pub(super) name: String,
    #[serde(rename = "type")]
    pub(super) ty: String,
    pub(super) nullable: Option<bool>,
    #[serde(default)]
    pub(super) locked: bool,
    #[serde(default)]
    pub(super) primary_key: bool,
}

impl NewColumn {
    fn spec(&self) -> ColumnSpec {
        ColumnSpec {
            name: self.name.clone(),
            ty: self.ty.clone(),
            nullable: self.nullable.unwrap_or(true),
            locked: self.locked,
            primary_key: self.primary_key,
        }
    }
}

#[derive(Deserialize)]
struct NewTable {
    name: String,
    access: Option<String>,
    #[serde(default)]
    columns: Vec<NewColumn>,
    #[serde(default)]
    bare: bool,
}

pub(super) async fn create_table(State(st): St, req: Request) -> Result<Response, ApiError> {
    let spec: NewTable = parse(
        read_json(req.into_body()).await?,
        "{name, access?, columns: [{name, type, nullable?, locked?, primary_key?}], bare?}",
    )?;
    let access = Access::parse(spec.access.as_deref().unwrap_or("private"))?;
    let columns: Vec<ColumnSpec> = spec.columns.iter().map(NewColumn::spec).collect();
    let guard = schema_guard(&st).await?;
    create_table_locked(&st, &guard, &spec.name, access, &columns, spec.bare).await?;
    drop(guard);
    let t = read_table(&st, &spec.name).await?;
    Ok((StatusCode::CREATED, Json(t)).into_response())
}

pub(super) async fn delete_table(
    State(st): St,
    Path(name): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    let body = body_or_empty(req.into_body()).await?;
    confirmed(&body, &name)?;
    let guard = schema_guard(&st).await?;
    complete_pending(&st, &guard).await;
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(pg::LOCK_TIMEOUT).await?;
    let (t, _) = catalog::locked_table(&st, &tx, &name, "ACCESS EXCLUSIVE").await?;
    require_lock_constraints(&t)?;
    let retired = lock::retired_by_drop(&st, &t);
    tx.batch_execute(&format!("DROP TABLE {}", t.sql_name()))
        .await?;
    tx.execute("DELETE FROM haystash.tables WHERE name = $1", &[&name])
        .await?;
    sync::forget(&tx, &name).await?;
    tx.commit().await?;
    drop(conn);
    let version = if retired.is_empty() {
        st.manifest_version()
    } else {
        lock::retire(&st, &name, &retired)
            .await
            .map_err(|e| lock::manifest_pending(&st, "table deleted", e))?
    };
    tracing::warn!("table {name:?} was deleted through the admin API");
    Ok(Json(json!({ "ok": true, "manifest_version": version })).into_response())
}

/// `PATCH /admin/tables/{t}` `{"offline": bool}` (§6.4.1): the `Table`, or `409
/// offline_cells_remain` with `{count}` while Offline cells remain.
pub(super) async fn patch_table(
    State(st): St,
    Path(table): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Body {
        offline: bool,
    }
    let b: Body = parse(
        read_json(req.into_body()).await?,
        "{\"offline\": true | false}",
    )?;
    let guard = schema_guard(&st).await?;
    let r = sync::set_offline_locked(&st, &guard, &table, b.offline).await?;
    drop(guard);
    if let Offline::CellsRemain { count, columns, pk } = r {
        return Ok(offline_cells_remain(&table, count, &columns, &pk));
    }
    Ok(Json(read_table(&st, &table).await?).into_response())
}

/// `409 offline_cells_remain`: offline cannot be turned off while `count` rows of `table` hold
/// an Offline cell in `columns`; the message says how to give those values up (`pk` is the
/// table's key).
fn offline_cells_remain(table: &str, count: u64, columns: &[String], pk: &str) -> Response {
    let sql_name = format!("public.{}", quote_ident(table));
    let clear = columns
        .iter()
        .map(|c| {
            let q = quote_ident(c);
            format!("UPDATE {sql_name} SET {q} = NULL WHERE left({q}, 6) = 'hs1.o.';")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let nulls = columns
        .iter()
        .map(|c| format!("{c:?}: null"))
        .collect::<Vec<_>>()
        .join(", ");
    let named = columns
        .iter()
        .map(|c| format!("column {c:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "offline_cells_remain",
            "message": format!(
                "{} an Offline cell (in {named}), written by a device while its keys \
                 were closed; offline stays on until none is left. Each settles when \
                 a device of the row's owner next unlocks and syncs. To give those \
                 values up instead, write null to them: with the service key, PATCH \
                 /v1/rows/{table}?{pk}=eq.<key> with {{{nulls}}} for each such row, \
                 or in SQL: {clear}",
                rows_have(count),
            ),
            "count": count,
            "columns": columns,
        })),
    )
        .into_response()
}

pub(super) async fn set_access(
    State(st): St,
    Path(table): Path<String>,
    req: Request,
) -> Result<Response, ApiError> {
    #[derive(Deserialize)]
    struct Body {
        access: String,
    }
    let b: Body = parse(read_json(req.into_body()).await?, "{\"access\": <mode>}")?;
    let access = Access::parse(&b.access)?;
    let guard = schema_guard(&st).await?;
    set_access_locked(&st, &guard, &table, access).await?;
    drop(guard);
    Ok(Json(read_table(&st, &table).await?).into_response())
}

/// `POST /admin/tables/{t}/policies/repair` (§4.4, §6.3): lock constraints put back, access rules
/// installed again; the `Table`. `409 not_cells` (nothing changed) while a locked column holds
/// values that are neither a cell nor null.
pub(super) async fn repair_policies(
    State(st): St,
    Path(table): Path<String>,
) -> Result<Response, ApiError> {
    let guard = schema_guard(&st).await?;
    if let Repair::NotCells(columns) = repair_locked(&st, &guard, &table).await? {
        return Ok(not_cells(&table, &columns));
    }
    drop(guard);
    Ok(Json(read_table(&st, &table).await?).into_response())
}

/// `409 not_cells`: locked columns of `table` hold values that are neither a cell nor null,
/// `(column, how many)`.
fn not_cells(table: &str, columns: &[(String, u64)]) -> Response {
    let count: u64 = columns.iter().map(|(_, n)| n).sum();
    let named: Vec<String> = columns
        .iter()
        .map(|(c, n)| format!("{} in {table}.{c}", values_are(*n)))
        .collect();
    (
        StatusCode::CONFLICT,
        Json(json!({
            "error": "not_cells",
            "message": format!(
                "{} neither a cell nor null, so the lock constraint cannot be put back; \
                 set them to null (or restore them from a backup) and repair again",
                named.join(", ")
            ),
            "count": count,
            "columns": columns
                .iter()
                .map(|(c, n)| json!({ "name": c, "count": n }))
                .collect::<Vec<_>>(),
        })),
    )
        .into_response()
}

/// "1 value is", "2 values are".
fn values_are(n: u64) -> String {
    if n == 1 {
        "1 value is".into()
    } else {
        format!("{n} values are")
    }
}
