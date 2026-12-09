//! Device approval: a new device asks (`POST /pending`), one of the account's devices vouches
//! for it with the user's key and hands it the keys sealed to its box key, and the new device
//! picks them up (`GET /pending/{id}`).

use crate::custody::{self, key_of};
use crate::error::{bad, forbidden, not_found, ApiResult};
use crate::http::G;
use crate::rows::new_id;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::encoding::unb64;
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};

/// How long a request waits for approval before `GET /pending` stops listing it.
const PENDING_MS: u64 = 15 * 60_000;

#[derive(Deserialize)]
pub(crate) struct PendingReq {
    name: String,
    sign_pub: String,
    box_pub: String,
}

/// `POST /pending`: a new device's request, with the code both devices show.
pub(crate) async fn create_pending(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<PendingReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let sp = key_of(&r.sign_pub, crypto::SIGN_PUB_LEN).ok_or_else(|| bad("bad key"))?;
    let bp = key_of(&r.box_pub, crypto::BOX_PUB_LEN).ok_or_else(|| bad("bad key"))?;
    if r.name.is_empty() || r.name.len() > 80 {
        return Err(bad("device name must be 1-80 characters"));
    }
    let code = haystash_core::custody::approval_code(&sp, &bp);
    let id = new_id("p");
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    tx.execute(
        "INSERT INTO pending(id, user_id, name, sign_pub, box_pub, code, status, created) VALUES($1, $2, $3, $4, $5, $6, 'waiting', $7)",
        &[&id, &s.user, &r.name, &r.sign_pub, &r.box_pub, &code, &(now_ms() as i64)],
    )
    .await?;
    g.log_in(
        &tx,
        &s.user,
        "device_approval_requested",
        "medium",
        json!({ "pending": id, "device_name": r.name }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "id": id, "code": code })))
}

/// `GET /pending`: the account's requests still waiting.
pub(crate) async fn list_pending(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    let rows: Vec<Value> = db
        .query(
            "SELECT id, name, sign_pub, box_pub, code, created FROM pending WHERE user_id=$1 AND status='waiting' AND created>$2",
            &[&s.user, &((now_ms() - PENDING_MS) as i64)],
        )
        .await?
        .iter()
        .map(|r| {
            json!({ "id": r.get::<_, String>(0), "name": r.get::<_, String>(1), "sign_pub": r.get::<_, String>(2), "box_pub": r.get::<_, String>(3), "code": r.get::<_, String>(4), "created": r.get::<_, i64>(5) })
        })
        .collect();
    Ok(Json(json!({ "pending": rows })))
}

/// `GET /pending/{id}`: a request's status, and once approved the keys sealed to it.
pub(crate) async fn get_pending(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    let row: Option<(String, Option<String>)> = db
        .query_opt(
            "SELECT status, sealed FROM pending WHERE id=$1 AND user_id=$2",
            &[&id, &s.user],
        )
        .await?
        .map(|r| (r.get(0), r.get(1)));
    let (status, sealed) = row.ok_or_else(|| not_found("no such request"))?;
    Ok(Json(json!({ "status": status, "sealed": sealed })))
}

#[derive(Deserialize)]
pub(crate) struct ApproveReq {
    sealed: String,
    proof: Claim,
}

/// `POST /pending/{id}/approve`: approve a waiting request with a claim by the user's key.
pub(crate) async fn approve_pending(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<ApproveReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let mut db = g.db().await?;
    let (box_pub, name): (String, String) = db
        .query_opt(
            "SELECT box_pub, name FROM pending WHERE id=$1 AND user_id=$2 AND status='waiting'",
            &[&id, &s.user],
        )
        .await?
        .map(|r| (r.get(0), r.get(1)))
        .ok_or_else(|| not_found("no such request"))?;
    let user_pub = g.sign_pub_in(&*db, &s.user).await?;
    if !custody::check_approval(&user_pub, &id, &box_pub, &r.proof) {
        return Err(forbidden("approval must be signed by one of your devices"));
    }
    unb64(&r.sealed).map_err(|_| bad("bad sealed key"))?;
    let tx = db.transaction().await?;
    tx.execute(
        "UPDATE pending SET status='approved', sealed=$2 WHERE id=$1",
        &[&id, &r.sealed],
    )
    .await?;
    g.log_in(
        &tx,
        &s.user,
        "device_approved",
        "medium",
        json!({ "pending": id, "device_name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}
