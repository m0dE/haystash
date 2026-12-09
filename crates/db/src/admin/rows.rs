//! A table's rows (§6.3): viewed exactly as stored, and bulk inserts.

use super::{rows_have, St, MAX_INSERT_ROWS, MAX_VIEW_ROWS};
use crate::catalog::{self, quote_ident, Table};
use crate::data::{read_json, MAX_RESPONSE};
use crate::error::ApiError;
use crate::pg;
use crate::query::{whole_number, MAX_OFFSET};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use haystash_gate::{AccountState, Gate};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// Rows a row view returns unless `limit` says otherwise.
const DEFAULT_VIEW_ROWS: i64 = 50;

#[derive(Deserialize)]
pub(super) struct Page {
    limit: Option<String>,
    offset: Option<String>,
}

/// `GET /admin/tables/{t}/rows?limit&offset`: `{rows, total}`, every row as stored (locked
/// cells are never opened), in key order.
pub(super) async fn view_rows(
    State(st): St,
    Path(table): Path<String>,
    Query(p): Query<Page>,
) -> Result<Response, ApiError> {
    let number = |v: &Option<String>, default: i64, name: &str| {
        v.as_deref().map_or(Ok(default), |s| whole_number(name, s))
    };
    let limit = number(&p.limit, DEFAULT_VIEW_ROWS, "limit")?.min(MAX_VIEW_ROWS);
    let offset = number(&p.offset, 0, "offset")?.min(MAX_OFFSET);
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '60s'; SET TRANSACTION READ ONLY",
        pg::LOCK_TIMEOUT
    ))
    .await?;
    if !catalog::lock_table(&tx, &table, "ACCESS SHARE").await? {
        return Err(catalog::no_table(&table));
    }
    let t = catalog::table(&*tx, &table, None)
        .await?
        .ok_or_else(|| catalog::no_table(&table))?;
    let order = if t.pk.is_empty() {
        String::new()
    } else {
        format!(" ORDER BY {}", quoted_list(&t.pk))
    };
    let total: i64 = tx
        .query_one(&format!("SELECT count(*)::int8 FROM {}", t.sql_name()), &[])
        .await?
        .get(0);
    let rows = tx
        .query(
            &format!(
                "SELECT to_json({r})::text FROM (SELECT {} FROM {} AS t{order} LIMIT $1 OFFSET $2) AS {r}",
                t.star("t"),
                t.sql_name(),
                r = t.row_alias()
            ),
            &[&limit, &offset],
        )
        .await?;
    tx.commit().await?;
    let mut size = 0;
    let mut out = Vec::with_capacity(rows.len());
    for r in &rows {
        let text: String = r.get(0);
        size += text.len() + 1;
        if size > MAX_RESPONSE {
            return Err(ApiError::bad(
                "response_too_large",
                "the response would exceed 32 MiB; ask for fewer rows",
            ));
        }
        out.push(text);
    }
    let body = format!("{{\"rows\":[{}],\"total\":{total}}}", out.join(","));
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

/// `"a", "b", …`: each name quoted.
fn quoted_list(names: &[String]) -> String {
    names
        .iter()
        .map(|k| quote_ident(k))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The body of a bulk insert: an array of 1 to [`MAX_INSERT_ROWS`] objects.
fn insert_body(body: Value) -> Result<Vec<Map<String, Value>>, ApiError> {
    match body {
        Value::Array(a) if !a.is_empty() && a.len() <= MAX_INSERT_ROWS => a
            .into_iter()
            .map(|v| match v {
                Value::Object(o) => Ok(o),
                _ => Err(ApiError::bad(
                    "invalid_body",
                    "every row must be a JSON object",
                )),
            })
            .collect(),
        _ => Err(ApiError::bad(
            "invalid_body",
            format!("send an array of 1 to {MAX_INSERT_ROWS} row objects"),
        )),
    }
}

/// Every row of a bulk insert, checked before any SQL carries a value: objects with one set of
/// keys, every key a column, `null` for every locked column.
fn check_rows(t: &Table, rows: &[Map<String, Value>]) -> Result<Vec<String>, ApiError> {
    let keys: Vec<String> = rows[0].keys().cloned().collect();
    for (i, r) in rows.iter().enumerate() {
        if r.len() != keys.len() || !keys.iter().all(|k| r.contains_key(k)) {
            return Err(ApiError::bad(
                "inconsistent_rows",
                format!(
                    "row {i} has different columns from row 0; every row needs the same columns"
                ),
            ));
        }
        for (k, v) in r {
            let c = t.column(k).ok_or_else(|| {
                ApiError::bad(
                    "unknown_column",
                    format!("table {:?} has no column {k:?}", t.name),
                )
            })?;
            if c.lock.is_some() && !v.is_null() {
                return Err(ApiError::forbidden(
                    "locked_column",
                    format!(
                        "row {i}: column {k:?} is locked; an import may write only null to it \
                         (lock the column after importing its values)"
                    ),
                ));
            }
        }
    }
    Ok(keys)
}

/// Query options of a bulk insert (§6.3).
#[derive(Deserialize)]
pub(super) struct InsertOptions {
    /// `skip`: rows whose primary key already exists are left as they are.
    on_conflict: Option<String>,
    /// For a table with an `owner` column, rows whose owner is not a user or imported user in the
    /// Key Gate: refused by default, `skip` leaves them out, `allow` inserts them anyway.
    unknown_owners: Option<String>,
}

/// What a bulk insert does with rows whose owner the Key Gate does not know (§6.3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnknownOwners {
    Refuse,
    Skip,
    Allow,
}

impl UnknownOwners {
    fn parse(value: Option<&str>) -> Result<UnknownOwners, ApiError> {
        match value {
            None => Ok(UnknownOwners::Refuse),
            Some("skip") => Ok(UnknownOwners::Skip),
            Some("allow") => Ok(UnknownOwners::Allow),
            Some(_) => Err(ApiError::bad(
                "invalid_query",
                "unknown_owners may only be \"skip\" or \"allow\"",
            )),
        }
    }
}

/// Owner values a refused bulk insert names as examples.
const UNKNOWN_OWNER_EXAMPLES: usize = 5;

fn skip_option(value: Option<&str>, name: &str) -> Result<bool, ApiError> {
    match value {
        None => Ok(false),
        Some("skip") => Ok(true),
        Some(_) => Err(ApiError::bad(
            "invalid_query",
            format!("{name} may only be \"skip\""),
        )),
    }
}

/// The owners of `rows` that the Key Gate knows as a user or imported user that still exists,
/// each asked once.
async fn known_owners(gate: &Gate, rows: &[Map<String, Value>]) -> HashSet<String> {
    let owners: HashSet<&str> = rows
        .iter()
        .filter_map(|r| r.get("owner").and_then(Value::as_str))
        .collect();
    let mut known = HashSet::new();
    for o in owners {
        let state = gate.account_state(o).await;
        if matches!(
            state,
            AccountState::Active
                | AccountState::Suspended
                | AccountState::Pending
                | AccountState::Imported
        ) {
            known.insert(o.to_string());
        }
    }
    known
}

/// `400 unknown_owner`: `unknown` holds the owner of each refused row (`null` for none).
fn unknown_owner_refused(unknown: Vec<Value>) -> Response {
    let count = unknown.len();
    let mut examples: Vec<Value> = Vec::new();
    for o in unknown {
        if examples.len() == UNKNOWN_OWNER_EXAMPLES {
            break;
        }
        if !examples.contains(&o) {
            examples.push(o);
        }
    }
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "error": "unknown_owner",
            "message": format!(
                "{} an owner that is not a user or imported user in the Key \
                 Gate, and would block every lock on this table; nothing was \
                 inserted. Import those users first, or send \
                 unknown_owners=skip to leave such rows out (or \
                 unknown_owners=allow to insert them anyway)",
                rows_have(count as u64)
            ),
            "count": count,
            "examples": examples,
        })),
    )
        .into_response()
}

/// The statement inserting `$1` (a JSON array of rows with columns `keys`) into `t`, leaving
/// rows whose key exists alone when `skip_existing`.
fn insert_sql(t: &Table, keys: &[String], skip_existing: bool) -> Result<String, ApiError> {
    let conflict = if skip_existing {
        if t.pk.is_empty() {
            return Err(ApiError::bad(
                "no_primary_key",
                format!(
                    "table {:?} has no primary key; drop on_conflict=skip",
                    t.name
                ),
            ));
        }
        format!(" ON CONFLICT ({}) DO NOTHING", quoted_list(&t.pk))
    } else {
        String::new()
    };
    let name = t.sql_name();
    Ok(if keys.is_empty() {
        format!("INSERT INTO {name} SELECT FROM jsonb_array_elements($1::jsonb){conflict}")
    } else {
        let cols = quoted_list(keys);
        format!(
            "INSERT INTO {name} ({cols}) SELECT {cols} FROM jsonb_populate_recordset(NULL::{name}, $1::jsonb){conflict}"
        )
    })
}

/// `POST /admin/tables/{t}/rows?on_conflict&unknown_owners` with an array of rows: `201
/// {inserted, existing, unknown_owner}`. Every row is checked before any is written.
pub(super) async fn insert_rows(
    State(st): St,
    Path(table): Path<String>,
    Query(opts): Query<InsertOptions>,
    req: Request,
) -> Result<Response, ApiError> {
    let skip_existing = skip_option(opts.on_conflict.as_deref(), "on_conflict")?;
    let unknown_owners = UnknownOwners::parse(opts.unknown_owners.as_deref())?;
    let mut rows = insert_body(read_json(req.into_body()).await?)?;
    let mut conn = pg::admin_conn(&st).await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "{}; SET LOCAL statement_timeout = '60s'",
        pg::LOCK_TIMEOUT
    ))
    .await?;
    if catalog::access_of(&*tx, &table).await?.is_none() {
        return Err(catalog::no_table(&table));
    }
    // Hold the table against a lock starting between the check and the insert.
    tx.batch_execute(&format!(
        "LOCK TABLE public.{} IN ROW EXCLUSIVE MODE",
        quote_ident(&table)
    ))
    .await?;
    let t = catalog::table(&*tx, &table, st.manifest_body().as_ref())
        .await?
        .ok_or_else(|| catalog::no_table(&table))?;
    // Every row is checked, the ones an option leaves out included.
    let keys = check_rows(&t, &rows)?;
    if !t.has_owner() && opts.unknown_owners.is_some() {
        return Err(ApiError::bad(
            "no_owner_column",
            format!("table {table:?} has no owner column; drop unknown_owners"),
        ));
    }
    let mut unknown_owner = 0;
    if t.has_owner() {
        let known = known_owners(&st.gate, &rows).await;
        // A row without an owner, or with one that is not text, has no known owner.
        let is_known = |r: &Map<String, Value>| {
            r.get("owner")
                .and_then(Value::as_str)
                .is_some_and(|o| known.contains(o))
        };
        let unknown: Vec<Value> = rows
            .iter()
            .filter(|r| !is_known(r))
            .map(|r| r.get("owner").cloned().unwrap_or(Value::Null))
            .collect();
        unknown_owner = unknown.len();
        match unknown_owners {
            UnknownOwners::Refuse if unknown_owner > 0 => {
                return Ok(unknown_owner_refused(unknown))
            }
            UnknownOwners::Skip => rows.retain(is_known),
            UnknownOwners::Refuse | UnknownOwners::Allow => {}
        }
    }
    let insert = insert_sql(&t, &keys, skip_existing)?;
    let offered = rows.len() as u64;
    let inserted = if rows.is_empty() {
        0
    } else {
        let rows = Value::Array(rows.into_iter().map(Value::Object).collect());
        tx.execute(&insert, &[&rows]).await?
    };
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "inserted": inserted,
            "existing": offered - inserted,
            "unknown_owner": unknown_owner,
        })),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_bodies_are_arrays_of_objects() {
        assert_eq!(insert_body(json!([{}, {"a": 1}])).unwrap().len(), 2);
        let too_many = Value::Array(vec![json!({}); MAX_INSERT_ROWS + 1]);
        for bad in [
            json!([]),
            json!({}),
            json!([1]),
            json!([{}, null]),
            too_many,
        ] {
            assert_eq!(insert_body(bad).unwrap_err().code, "invalid_body");
        }
    }
}
