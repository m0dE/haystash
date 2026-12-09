//! Operation ids (§6.4.4): an outbox write carries `x-haystash-op`, and its outcome is recorded
//! with it, so a retry gets the same answer instead of applying twice.

use crate::auth::Caller;
use crate::error::ApiError;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use haystash_core::encoding::{b64, Transcript};
use tokio_postgres::Transaction;

/// The `x-haystash-op` header.
pub const OP_HEADER: &str = "x-haystash-op";
/// Set on an answer replayed from `haystash_sync.applied`.
pub const REPLAYED_HEADER: &str = "x-haystash-replayed";

/// An outbox operation: its id and the fingerprint of its request.
#[derive(Clone, Debug)]
pub(crate) struct Op {
    pub id: String,
    pub fingerprint: String,
}

/// The operation id of a request, if any: 1 to 64 of `A-Z a-z 0-9 _ -`, from a session caller
/// only (`400 invalid_op` otherwise).
pub(crate) fn op_id(headers: &HeaderMap, who: &Caller) -> Result<Option<String>, ApiError> {
    let Some(v) = headers.get(OP_HEADER) else {
        return Ok(None);
    };
    let bad = |m: &str| ApiError::bad("invalid_op", m.to_string());
    let id = v.to_str().map_err(|_| bad("x-haystash-op is not text"))?;
    let ok = (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !ok {
        return Err(bad(
            "x-haystash-op must be 1 to 64 characters from A-Z, a-z, 0-9, _ and -",
        ));
    }
    if !matches!(who, Caller::User(_)) {
        return Err(bad("only a signed-in user's writes carry x-haystash-op"));
    }
    Ok(Some(id.to_string()))
}

/// The fingerprint of a write: method, table, query parameters and body.
pub(crate) fn fingerprint(
    method: &str,
    table: &str,
    params: &[(String, String)],
    body: &str,
) -> String {
    let mut t = Transcript::new("haystash-op:v1");
    t.str(method).str(table);
    for (k, v) in params {
        t.str(k).str(v);
    }
    t.str(body);
    haystash_core::locked::cell_digest(&b64(&t.into_bytes()))
}

/// The recorded outcome of `op` for the user `hs.uid` names, inside a transaction acting as
/// that user (§6.4.4). Concurrent requests with one id take turns (an advisory lock until the
/// transaction ends). `409 op_reused` when the id was used for another request.
pub(crate) async fn recorded(
    tx: &Transaction<'_>,
    uid: &str,
    op: &Op,
) -> Result<Option<(StatusCode, String)>, ApiError> {
    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 7243))",
        &[&format!("hs-op/{uid}/{}", op.id)],
    )
    .await?;
    let row = tx
        .query_opt(
            "SELECT fingerprint, status, body FROM haystash_sync.applied WHERE owner = $1 AND op = $2",
            &[&uid, &op.id],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let fp: String = row.get(0);
    if fp != op.fingerprint {
        return Err(ApiError::conflict(
            "op_reused",
            "this operation id was already used for a different request",
        ));
    }
    let status: i16 = row.get(1);
    Ok(Some((
        StatusCode::from_u16(status as u16).map_err(ApiError::internal)?,
        row.get(2),
    )))
}

/// Record the outcome of `op` in the same transaction as its write: its status, and for an
/// error its body. The rows of a success are not kept (no copy of row data outlives the row in
/// `haystash_sync.applied`); a replay answers `{"rows": []}` with the original status.
pub(crate) async fn record(
    tx: &Transaction<'_>,
    uid: &str,
    op: &Op,
    status: StatusCode,
    body: &str,
) -> Result<(), ApiError> {
    let body = if status.is_success() {
        "{\"rows\":[]}"
    } else {
        body
    };
    tx.execute(
        "INSERT INTO haystash_sync.applied (owner, op, fingerprint, status, body)
         VALUES ($1, $2, $3, $4, $5)",
        &[
            &uid,
            &op.id,
            &op.fingerprint,
            &(status.as_u16() as i16),
            &body,
        ],
    )
    .await?;
    Ok(())
}

/// A replayed answer.
pub(crate) fn replay(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::HeaderName::from_static(REPLAYED_HEADER), "1"),
        ],
        body,
    )
        .into_response()
}

/// `404 row_gone` (§6.4.4).
pub(crate) fn row_gone() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "row_gone",
        "no row matched: it was deleted or never existed",
    )
}
