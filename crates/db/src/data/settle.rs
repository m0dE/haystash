//! `POST /v1/settle/{table}` (§2.5, §6.2): a device replaces its owner's Sealed, Offline or
//! Waiting cells with Device cells, each only while it is still the exact cell the device
//! opened (compare-and-swap).

use super::write::write_prelude;
use super::{is_device_cell, reachable, RequestConn, St, MAX_ROWS};
use crate::access::Access;
use crate::auth::Caller;
use crate::catalog::{quote_ident, Table};
use crate::error::{respond, ApiError};
use crate::pg::act_as;
use crate::query::{known, Param, Sql};
use crate::AppState;
use axum::extract::{Path, Request, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

pub(super) async fn settle(State(st): St, Path(name): Path<String>, req: Request) -> Response {
    respond(settle_inner(&st, &name, req).await)
}

/// Replace the caller's own Sealed, Offline or Waiting cells with Device cells; a cell in any
/// other form is left as it is. Answers `{"settled": <rows changed>}`.
async fn settle_inner(st: &AppState, name: &str, req: Request) -> Result<Response, ApiError> {
    let (who, body, _, stale) = write_prelude(st, req).await?;
    if stale {
        // A settle is never an outbox operation: an older manifest is refused at once.
        return Err(ApiError::manifest_stale());
    }
    let Caller::User(uid) = &who else {
        return Err(ApiError::forbidden(
            "session_required",
            "only a signed-in user settles cells",
        ));
    };
    let entries = match body {
        Value::Array(a) if a.len() <= MAX_ROWS => a,
        _ => {
            return Err(ApiError::bad(
                "invalid_body",
                format!("send an array of at most {MAX_ROWS} {{pk, set}} entries"),
            ))
        }
    };
    let settled = RequestConn::with(st, async |conn| {
        settle_in(st, conn, &who, name, &entries).await
    })
    .await;
    // Errors as the caller may see them, the commit's too (a deferred constraint).
    let (settled, offline) = settled.map_err(|e| e.for_caller(&who))?;
    if offline && settled > 0 {
        st.sync.hub.ping(name, std::slice::from_ref(uid));
    }
    Ok(Json(json!({ "settled": settled })).into_response())
}

/// [`settle_inner`]'s transaction: how many rows were settled, and whether the table is offline.
async fn settle_in(
    st: &AppState,
    conn: &mut deadpool_postgres::Object,
    who: &Caller,
    name: &str,
    entries: &[Value],
) -> Result<(u64, bool), ApiError> {
    let tx = conn.transaction().await?;
    let t = reachable(st, &tx, who, name, true).await?;
    if t.access != Access::Owner {
        return Err(ApiError::bad(
            "not_locked",
            format!("table {name:?} has no locked columns"),
        ));
    }
    if t.key_is_locked() {
        return Err(ApiError::bad(
            "locked_primary_key",
            format!("table {name:?} is keyed on a locked column, so its cells cannot be settled"),
        ));
    }
    let pk = t.single_pk().ok_or_else(|| {
        ApiError::bad(
            "no_primary_key",
            format!("table {name:?} has no single-column primary key"),
        )
    })?;
    let statements = entries
        .iter()
        .map(|e| settle_statement(&t, pk, e))
        .collect::<Result<Vec<_>, _>>()?;
    act_as(&tx, &st.roles, who, st.cfg.statement_timeout).await?;
    let mut settled = 0u64;
    for sql in &statements {
        settled += tx.execute(&sql.text, &sql.refs()).await?;
    }
    tx.commit().await?;
    Ok((settled, t.offline))
}

/// The update for one entry `{"pk": <value>, "set": {<column>: {"cell", "was"}}}` of table
/// `t`, keyed on `pk`: it changes only the caller's own row, and only cells still as opened.
fn settle_statement(t: &Table, pk: &str, entry: &Value) -> Result<Sql, ApiError> {
    let (Some(pk_value), Some(Value::Object(set))) = (entry.get("pk"), entry.get("set")) else {
        return Err(ApiError::bad(
            "invalid_body",
            "each entry is {\"pk\": <value>, \"set\": {<column>: <cell>}}",
        ));
    };
    if set.is_empty() || pk_value.is_null() {
        return Err(ApiError::bad(
            "invalid_body",
            "each entry needs a pk and at least one column",
        ));
    }
    let mut sql = Sql::default();
    let key = sql.bind(Param::Json(json!({ pk: pk_value })));
    let (mut assignments, mut settleable) = (Vec::new(), Vec::new());
    for (column, cell) in set {
        if known(t, column)?.lock.is_none() {
            return Err(ApiError::bad(
                "not_locked",
                format!("column {column:?} is not locked"),
            ));
        }
        let (new, was) = settle_cell(column, cell)?;
        let c = quote_ident(column);
        let p = sql.bind(Param::Text(new.into()));
        let was = sql.bind(Param::Text(was.into()));
        // Compare-and-swap (§2.5): only the exact cell the device opened is replaced.
        let upgradable = format!(
            "((left({c}, 6) IN ('hs1.s.', 'hs1.o.') OR left({c}, 4) = 'hs0.') \
             AND encode(sha256(convert_to({c}, 'UTF8')), 'hex') = {was}::text)"
        );
        assignments.push(format!(
            "{c} = CASE WHEN {upgradable} THEN {p}::text ELSE {c} END"
        ));
        settleable.push(upgradable);
    }
    let table = t.sql_name();
    let pkc = quote_ident(pk);
    sql.text = format!(
        "UPDATE {table} SET {} WHERE {pkc} = (jsonb_populate_record(NULL::{table}, {key}::jsonb)).{pkc} \
         AND \"owner\" = nullif(current_setting('hs.uid', true), '') AND ({})",
        assignments.join(", "),
        settleable.join(" OR ")
    );
    Ok(sql)
}

/// The new Device cell for `column` and the digest of the cell it replaces (lowercase hex
/// SHA-256), from `{"cell": <Device cell>, "was": <digest>}`.
fn settle_cell<'a>(column: &str, cell: &'a Value) -> Result<(&'a str, &'a str), ApiError> {
    let (Some(new), Some(was)) = (
        cell.get("cell").and_then(Value::as_str),
        cell.get("was").and_then(Value::as_str),
    ) else {
        return Err(ApiError::bad(
            "invalid_cell",
            format!(
                "the value for {column:?} is not {{\"cell\": <Device cell>, \"was\": \
                 <digest of the cell opened>}}"
            ),
        ));
    };
    if !is_device_cell(new) {
        return Err(ApiError::bad(
            "invalid_cell",
            format!("the value for {column:?} is not a Device cell"),
        ));
    }
    if was.len() != 64 || !was.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ApiError::bad(
            "invalid_cell",
            format!("\"was\" for {column:?} is not a SHA-256 in lowercase hex"),
        ));
    }
    Ok((new, was))
}
