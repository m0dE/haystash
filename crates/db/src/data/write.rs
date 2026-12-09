//! Writes through `/v1/rows/{table}` (§6.2): insert, update and delete, with the manifest
//! precondition (§3.2), the checks on locked and owner columns, and operation ids (§6.4.4).

use super::{
    is_device_cell, is_offline_cell, json_text, read_json, rows_body, run_unfiltered,
    sign_in_to_write, St, MANIFEST_HEADER, MAX_ROWS,
};
use crate::auth::{caller, Caller};
use crate::catalog::{quote_ident, Table};
use crate::error::{respond, ApiError};
use crate::query::{self, known, Param, RowQuery, Sql};
use crate::sync::{self, Op};
use crate::AppState;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde_json::{json, Map, Value};

/// What kind of write a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Insert,
    Update,
    Delete,
}

/// A write: its kind and its operation id (§6.4.4).
pub(super) struct Write {
    pub(super) kind: Kind,
    pub(super) op: Option<Op>,
    /// Made against an older manifest (§3.2). With an operation id this is answered only once
    /// the id is known not to be recorded: a retry of an operation already applied gets its
    /// recorded outcome, not `manifest_stale` (which would have the device rewrite it, and the
    /// rewrite be refused as `op_reused`).
    pub(super) stale: bool,
}

/// §3.2 precondition: a write made against an older manifest is refused before its body is
/// read. A session caller that sends no header is taken to have seen none.
fn check_manifest_header(st: &AppState, headers: &HeaderMap, who: &Caller) -> Result<(), ApiError> {
    let given = match headers.get(MANIFEST_HEADER) {
        None => None,
        Some(v) => Some(
            v.to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    ApiError::bad(
                        "invalid_manifest_header",
                        "x-haystash-manifest must be a version number",
                    )
                })?,
        ),
    };
    let current = st.manifest_version();
    let stale = match who {
        Caller::User(_) => given.unwrap_or(0) < current,
        _ => given.is_some_and(|g| g < current),
    };
    if stale {
        Err(ApiError::manifest_stale())
    } else {
        Ok(())
    }
}

/// Check one row bound for a write: known columns, values for locked columns (§6.2) and the
/// owner column (a session caller cannot set it to anyone else).
fn check_row(
    t: &Table,
    who: &Caller,
    row: &Map<String, Value>,
    insert: bool,
) -> Result<(), ApiError> {
    for (k, v) in row {
        let c = known(t, k)?;
        if c.lock.is_some() && !v.is_null() {
            check_locked_value(t, who, k, v)?;
        }
        if k == "owner" {
            if let Caller::User(uid) = who {
                if !insert || v.as_str() != Some(uid.as_str()) {
                    return Err(ApiError::forbidden(
                        "owner_column",
                        "the owner column is set by the server and cannot be changed",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// A value other than null for locked column `k` of `t`: never from the service key; from a
/// session, a Device cell, or an Offline cell on an offline table. Anything else was written
/// against an older manifest.
fn check_locked_value(t: &Table, who: &Caller, k: &str, v: &Value) -> Result<(), ApiError> {
    if *who == Caller::Service {
        return Err(ApiError::forbidden(
            "locked_column",
            format!("column {k:?} is locked: a service key may write only null to it"),
        ));
    }
    let cell = v.as_str().unwrap_or_default();
    if is_offline_cell(cell) {
        // Sealed by the owner's own device while offline (§6.4.4): only on an offline table,
        // and only into the caller's own rows (the owner rule).
        if !t.offline {
            return Err(ApiError::bad(
                "not_offline",
                format!(
                    "table {:?} is not offline: write Device cells to {k:?}",
                    t.name
                ),
            ));
        }
    } else if !is_device_cell(cell) {
        return Err(ApiError::manifest_stale());
    }
    Ok(())
}

/// Run write `build` for `who` and answer it: the rows written; on an offline table, `404
/// row_gone` for an update or delete with an operation id that matched nothing, and pings to
/// the streams of the rows' owners (§6.4.4); a recorded outcome for an operation already
/// applied.
async fn run_write(
    st: &AppState,
    who: &Caller,
    name: &str,
    write: Write,
    build: impl FnOnce(&Table) -> Result<Sql, ApiError>,
) -> Result<Response, ApiError> {
    let done = run_unfiltered(st, who, name, Some(&write), build)
        .await
        .map_err(|e| e.for_caller(who))?;
    if let Some((status, body)) = done.replay {
        return Ok(sync::replay(status, body));
    }
    let t = done.table;
    if t.offline && !done.rows.is_empty() {
        st.sync.hub.ping(&t.name, &owners_of(who, &done.rows));
    }
    let (status, body) = outcome(write.kind, &t, write.op.is_some(), &done.rows);
    if status == StatusCode::NOT_FOUND {
        return Err(sync::row_gone());
    }
    Ok(json_text(status, body))
}

/// The owners of rows written: the signed-in caller, or each row's `owner` for the service key.
fn owners_of(who: &Caller, rows: &[String]) -> Vec<String> {
    match who {
        Caller::User(uid) => vec![uid.clone()],
        _ => {
            let mut owners: Vec<String> = rows
                .iter()
                .filter_map(|r| serde_json::from_str::<Value>(r).ok())
                .filter_map(|r| r.get("owner").and_then(Value::as_str).map(str::to_string))
                .collect();
            owners.sort();
            owners.dedup();
            owners
        }
    }
}

/// The status and body of a write that ran: `404 row_gone` for an update or delete carrying an
/// operation id that matched nothing on an offline table (§6.4.4), else the rows.
pub(super) fn outcome(kind: Kind, t: &Table, op: bool, rows: &[String]) -> (StatusCode, String) {
    if op && rows.is_empty() && kind != Kind::Insert && t.offline {
        let e = sync::row_gone();
        return (
            e.status,
            json!({ "error": e.code, "message": e.message }).to_string(),
        );
    }
    let status = if kind == Kind::Insert {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    (status, rows_body(rows))
}

/// Caller, then the manifest precondition, then the body: in that order (§3.2). Also the
/// operation id, if any (§6.4.4). A write carrying an operation id is not refused for an older
/// manifest here: it may be the retry of one already applied (see [`Write::stale`]).
pub(super) async fn write_prelude(
    st: &AppState,
    req: Request,
) -> Result<(Caller, Value, Option<String>, bool), ApiError> {
    let (parts, body) = req.into_parts();
    let who = caller(st, &parts.headers).await?;
    let (op, stale) = write_checks(st, &parts.headers, &who)?;
    Ok((who, read_json(body).await?, op, stale))
}

/// The checks every write starts with: the manifest precondition (§3.2), deferred to
/// [`super::rows_in`] when the write carries an operation id; a caller; the operation id, if
/// any (§6.4.4).
fn write_checks(
    st: &AppState,
    headers: &HeaderMap,
    who: &Caller,
) -> Result<(Option<String>, bool), ApiError> {
    // Only a valid id from a session defers it (any other is refused below, as before).
    let has_op = matches!(sync::op_id(headers, who), Ok(Some(_)));
    let stale = match check_manifest_header(st, headers, who) {
        Ok(()) => false,
        Err(e) if e.code == "manifest_stale" && has_op => true,
        Err(e) => return Err(e),
    };
    if *who == Caller::Anon {
        return Err(sign_in_to_write());
    }
    Ok((sync::op_id(headers, who)?, stale))
}

/// The write of `kind`: its operation, fingerprinted from the request (§6.4.4), and whether it
/// was made against an older manifest.
fn write_of(
    kind: Kind,
    (id, stale): (Option<String>, bool),
    method: &str,
    table: &str,
    params: &[(String, String)],
    body: &Value,
) -> Write {
    let op = id.map(|id| Op {
        fingerprint: sync::fingerprint(method, table, params, &body.to_string()),
        id,
    });
    Write { kind, op, stale }
}

/// `POST /v1/rows/{table}`.
pub(super) async fn insert_rows(State(st): St, Path(name): Path<String>, req: Request) -> Response {
    respond(insert_inner(&st, &name, req).await)
}

/// The rows of an insert's body: one row object, or an array of 1 to `MAX_ROWS` of them.
fn insert_body(body: Value) -> Result<Vec<Map<String, Value>>, ApiError> {
    match body {
        Value::Object(o) => Ok(vec![o]),
        Value::Array(a) if !a.is_empty() && a.len() <= MAX_ROWS => a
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
            format!("send a row object or an array of 1 to {MAX_ROWS} row objects"),
        )),
    }
}

async fn insert_inner(st: &AppState, name: &str, req: Request) -> Result<Response, ApiError> {
    let (who, body, op, stale) = write_prelude(st, req).await?;
    let write = write_of(Kind::Insert, (op, stale), "POST", name, &[], &body);
    let mut rows = insert_body(body)?;
    run_write(st, &who, name, write, |t| {
        if let Caller::User(uid) = &who {
            if t.has_owner() {
                for r in &mut rows {
                    if !r.contains_key("owner") {
                        r.insert("owner".into(), Value::String(uid.clone()));
                    }
                }
            }
        }
        let keys: Vec<String> = rows[0].keys().cloned().collect();
        for r in &rows {
            if r.len() != keys.len() || !keys.iter().all(|k| r.contains_key(k)) {
                return Err(ApiError::bad(
                    "inconsistent_rows",
                    "every row in one insert must have the same columns",
                ));
            }
            check_row(t, &who, r, true)?;
        }
        let mut sql = Sql::default();
        let p = sql.bind(Param::Json(Value::Array(
            rows.iter().cloned().map(Value::Object).collect(),
        )));
        let table = t.sql_name();
        let insert = if keys.is_empty() {
            format!("INSERT INTO {table} AS t SELECT FROM jsonb_array_elements({p}::jsonb)")
        } else {
            let cols = keys.iter().map(|k| quote_ident(k)).collect::<Vec<_>>().join(", ");
            format!(
                "INSERT INTO {table} AS t ({cols}) SELECT {cols} FROM jsonb_populate_recordset(NULL::{table}, {p}::jsonb)"
            )
        };
        let r = t.row_alias();
        sql.text = format!(
            "WITH {r} AS ({insert} RETURNING {}) SELECT to_json({r})::text FROM {r}",
            t.star("t")
        );
        Ok(sql)
    })
    .await
}

/// The filters of an update or delete: at least one.
fn filtered_query(params: &[(String, String)]) -> Result<RowQuery, ApiError> {
    let q = RowQuery::parse(params)?;
    if q.filters.is_empty() {
        return Err(ApiError::bad(
            "filter_required",
            "updates and deletes need at least one filter",
        ));
    }
    Ok(q)
}

/// `PATCH /v1/rows/{table}?<filters>`.
pub(super) async fn update_rows(
    State(st): St,
    Path(name): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
    req: Request,
) -> Response {
    respond(update_inner(&st, &name, &params, req).await)
}

async fn update_inner(
    st: &AppState,
    name: &str,
    params: &[(String, String)],
    req: Request,
) -> Result<Response, ApiError> {
    let (who, body, op, stale) = write_prelude(st, req).await?;
    let write = write_of(Kind::Update, (op, stale), "PATCH", name, params, &body);
    let q = filtered_query(params)?;
    let Value::Object(set) = body else {
        return Err(ApiError::bad(
            "invalid_body",
            "send an object of the columns to set",
        ));
    };
    if set.is_empty() {
        return Err(ApiError::bad(
            "invalid_body",
            "send at least one column to set",
        ));
    }
    run_write(st, &who, name, write, |t| {
        q.check(t)?;
        if let (Caller::User(_), Some(k)) = (&who, set.keys().find(|k| t.pk.contains(k))) {
            return Err(ApiError::bad(
                "immutable_column",
                format!("column {k:?} is the primary key: a row's key cannot be changed"),
            ));
        }
        check_row(t, &who, &set, false)?;
        let mut sql = Sql::default();
        let p = sql.bind(Param::Json(Value::Object(set.clone())));
        let filters = query::where_clause(t, &q.filters, "t", &mut sql);
        let assignments = set
            .keys()
            .map(|k| format!("{0} = s.{0}", quote_ident(k)))
            .collect::<Vec<_>>()
            .join(", ");
        let (table, r) = (t.sql_name(), t.row_alias());
        sql.text = format!(
            "WITH s AS (SELECT * FROM jsonb_populate_record(NULL::{table}, {p}::jsonb)), \
             {r} AS (UPDATE {table} AS t SET {assignments} FROM s{filters} RETURNING {star}) \
             SELECT to_json({r})::text FROM {r}",
            star = t.star("t")
        );
        Ok(sql)
    })
    .await
}

/// `DELETE /v1/rows/{table}?<filters>`.
pub(super) async fn delete_rows(
    State(st): St,
    Path(name): Path<String>,
    Query(params): Query<Vec<(String, String)>>,
    req: Request,
) -> Response {
    respond(delete_inner(&st, &name, &params, req.headers()).await)
}

async fn delete_inner(
    st: &AppState,
    name: &str,
    params: &[(String, String)],
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let who = caller(st, headers).await?;
    let checked = write_checks(st, headers, &who)?;
    let write = write_of(Kind::Delete, checked, "DELETE", name, params, &Value::Null);
    let q = filtered_query(params)?;
    run_write(st, &who, name, write, |t| {
        q.check(t)?;
        let mut sql = Sql::default();
        let filters = query::where_clause(t, &q.filters, "t", &mut sql);
        let r = t.row_alias();
        sql.text = format!(
            "WITH {r} AS (DELETE FROM {} AS t{filters} RETURNING {}) SELECT to_json({r})::text FROM {r}",
            t.sql_name(),
            t.star("t")
        );
        Ok(sql)
    })
    .await
}
