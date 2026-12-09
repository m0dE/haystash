//! Devices: unlocking (the one place the gate releases a device's factor, around
//! `custody::decide_unlock`), adding a device with the user's key, setting its wrap, and
//! revoking it.

use crate::custody::{self, DeviceRecord};
use crate::error::{bad, forbidden, not_found, unlock_refusal, ApiError, ApiResult, OTHER_DEVICE};
use crate::http::G;
use crate::rows::new_id;
use crate::sessions::{device_session_in, session_in, tie_session};
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};

/// A device row as an unlock reads it, checked.
struct DeviceRow {
    sign_pub: String,
    wrap: Option<String>,
    secret: Option<Vec<u8>>,
    status: String,
    name: String,
}

/// The devices of `user`, oldest first, as `/me` and the admin show them.
pub(crate) async fn devices_json(db: &impl GenericClient, user: &str) -> DbResult<Vec<Value>> {
    let rows = db
        .query(
            "SELECT id, name, status, created, last_unlock, unlocks, wrap IS NOT NULL FROM devices WHERE user_id=$1 ORDER BY created",
            &[&user],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            json!({ "id": r.get::<_, String>(0), "name": r.get::<_, String>(1), "status": r.get::<_, String>(2), "created": r.get::<_, i64>(3),
                    "last_unlock": r.get::<_, Option<i64>>(4), "unlocks": r.get::<_, i64>(5), "ready": r.get::<_, bool>(6) })
        })
        .collect())
}

/// Device `id` of `user`, its row checked.
async fn device_in(
    g: &Gate,
    db: &impl GenericClient,
    id: &str,
    user: &str,
) -> DbResult<Option<DeviceRow>> {
    let Some(row) = db
        .query_opt(
            "SELECT sign_pub, wrap, secret, status, name, mac FROM devices WHERE id=$1 AND user_id=$2",
            &[&id, &user],
        )
        .await?
    else {
        return Ok(None);
    };
    let d = DeviceRow {
        sign_pub: row.get(0),
        wrap: row.get(1),
        secret: row.get(2),
        status: row.get(3),
        name: row.get(4),
    };
    let mac: Option<Vec<u8>> = row.get(5);
    g.check_device(id, user, &d.sign_pub, &d.status, mac.as_deref())?;
    Ok(Some(d))
}

/// Unlocks `user` made in the last minute.
async fn unlocks_last_minute(db: &impl GenericClient, user: &str, now: u64) -> DbResult<i64> {
    Ok(db
        .query_one(
            "SELECT COUNT(*) FROM events WHERE user_id=$1 AND kind='unlock' AND at>$2",
            &[&user, &((now - 60_000) as i64)],
        )
        .await?
        .get(0))
}

/// Mark a device revoked and end its sessions, in `db`'s transaction. Returns whether `id` was
/// a device of `user` (any user's when `None`).
pub(crate) async fn revoke_device(
    g: &Gate,
    db: &impl GenericClient,
    id: &str,
    user: Option<&str>,
) -> DbResult<bool> {
    let row = db
        .query_opt(
            "UPDATE devices SET status='revoked', secret=NULL, wrap=NULL WHERE id=$1 AND ($2::text IS NULL OR user_id=$2)
               RETURNING user_id, sign_pub",
            &[&id, &user],
        )
        .await?;
    let Some(r) = row else {
        return Ok(false);
    };
    let mac = g.device_mac(id, r.get(0), r.get(1), "revoked");
    db.execute("UPDATE devices SET mac=$2 WHERE id=$1", &[&id, &mac])
        .await?;
    db.execute("DELETE FROM sessions WHERE device_id=$1", &[&id])
        .await?;
    Ok(true)
}

#[derive(Deserialize)]
pub(crate) struct UnlockReq {
    device_id: String,
    proof: Claim,
}

/// `POST /unlock`: HTTP around `custody::decide_unlock`, the one place the gate decides to
/// release its factor.
pub(crate) async fn unlock(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<UnlockReq>,
) -> ApiResult<Json<Value>> {
    let hash = g.required_session_hash(&h)?;
    // The session, the decision and the release under one hold of the database: a revocation
    // or sign-out that lands first wins.
    let mut db = g.db().await?;
    let (s, tied) = session_in(&g, &*db, &hash).await?;
    if tied.as_deref().is_some_and(|d| d != r.device_id) {
        g.log_in(
            &*db,
            &s.user,
            "unlock_denied",
            "high",
            json!({ "reason": "session belongs to another device", "device": r.device_id }),
        )
        .await?;
        return Err(forbidden(OTHER_DEVICE));
    }
    let policy = g.policy_in(&*db).await?;
    let now = now_ms();
    let dev = device_in(&g, &*db, &r.device_id, &s.user).await?;
    let recent = unlocks_last_minute(&*db, &s.user, now).await?;
    let record = dev.as_ref().map(|d| DeviceRecord {
        key: &d.sign_pub,
        active: d.status == "active",
        ready: d.wrap.is_some() && d.secret.is_some(),
    });
    if let Err(d) = custody::decide_unlock(
        record,
        &r.proof,
        &s.user,
        &r.device_id,
        now,
        recent,
        policy.max_unlocks_per_minute,
    ) {
        g.log_in(
            &*db,
            &s.user,
            "unlock_denied",
            d.risk,
            json!({ "reason": d.reason, "device": r.device_id, "device_name": dev.as_ref().map(|d| d.name.clone()) }),
        )
        .await?;
        if d.reason == custody::DEVICE_REVOKED {
            // A session that presents a revoked device ends with the refusal (SPEC §7 item 11).
            db.execute("DELETE FROM sessions WHERE hash=$1", &[&hash])
                .await?;
        }
        let code = if d.reason == custody::RATE_LIMITED {
            StatusCode::TOO_MANY_REQUESTS
        } else {
            StatusCode::FORBIDDEN
        };
        return Err(ApiError(code, unlock_refusal(d.reason)));
    }
    let Some(DeviceRow {
        wrap: Some(wrap),
        secret: Some(secret),
        name,
        ..
    }) = dev
    else {
        unreachable!("decide_unlock checked readiness")
    };
    let gate_secret = g.dec_secret(&r.device_id, &secret)?;
    let tx = db.transaction().await?;
    tx.execute(
        "UPDATE devices SET last_unlock=$2, unlocks = unlocks + 1 WHERE id=$1",
        &[&r.device_id, &(now as i64)],
    )
    .await?;
    tie_session(&g, &tx, &hash, &r.device_id).await?;
    g.log_in(
        &tx,
        &s.user,
        "unlock",
        "info",
        json!({ "device": r.device_id, "device_name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({ "gate_secret": b64(&gate_secret), "wrap": wrap, "offline_grace_minutes": policy.offline_grace_minutes }),
    ))
}

#[derive(Deserialize)]
pub(crate) struct RegisterDeviceReq {
    name: String,
    key: String,
    /// A `device` claim by the *user* key: proves the caller holds the root.
    proof: Claim,
}

/// `POST /devices`: add a device, with a claim by the user's key, to a session that belongs to
/// no device yet (after recovery or approval). The session then belongs to the new device.
pub(crate) async fn register_device(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<RegisterDeviceReq>,
) -> ApiResult<Json<Value>> {
    let hash = g.required_session_hash(&h)?;
    // The session, the decision and the release under one hold of the database (see `unlock`).
    let mut db = g.db().await?;
    let (s, tied) = session_in(&g, &*db, &hash).await?;
    if r.name.is_empty() || r.name.len() > 80 {
        return Err(bad("device name must be 1-80 characters"));
    }
    let denied = |reason: &'static str| json!({ "reason": reason, "device_name": r.name });
    if tied.is_some() {
        g.log_in(
            &*db,
            &s.user,
            "device_denied",
            "high",
            denied("session belongs to another device"),
        )
        .await?;
        return Err(forbidden(OTHER_DEVICE));
    }
    let user_pub = g.sign_pub_in(&*db, &s.user).await?;
    if !custody::check_device(&user_pub, &s.user, &r.key, &r.proof) {
        g.log_in(
            &*db,
            &s.user,
            "device_denied",
            "high",
            denied("invalid proof of key possession"),
        )
        .await?;
        return Err(forbidden(
            "only a device holding your keys can add a new device",
        ));
    }
    let id = new_id("d");
    let secret = crypto::random::<32>();
    // The sign-in that enrolls this device (after recovery or approval) now belongs to it.
    let tx = db.transaction().await?;
    let created = now_ms() as i64;
    g.insert_device(&tx, &id, &s.user, &r.name, &r.key, &secret, created)
        .await?;
    tie_session(&g, &tx, &hash, &id).await?;
    g.log_in(
        &tx,
        &s.user,
        "device_added",
        "medium",
        json!({ "device": id, "device_name": r.name }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({ "device_id": id, "gate_secret": b64(&secret) }),
    ))
}

impl Gate {
    /// Insert an active device of `user` holding gate secret `secret` (sealed) and no wrap yet.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn insert_device(
        &self,
        db: &impl GenericClient,
        id: &str,
        user: &str,
        name: &str,
        key: &str,
        secret: &[u8; 32],
        created: i64,
    ) -> DbResult<()> {
        db.execute(
            "INSERT INTO devices(id, user_id, name, sign_pub, secret, status, created, mac) VALUES($1, $2, $3, $4, $5, 'active', $6, $7)",
            &[&id, &user, &name, &key, &self.enc_secret(id, secret), &created, &self.device_mac(id, user, key, "active")],
        )
        .await?;
        Ok(())
    }
}

#[derive(Deserialize)]
pub(crate) struct WrapReq {
    wrap: String,
}

/// `PUT /devices/{id}/wrap`: the wrap of a device added with `/devices`, once.
pub(crate) async fn put_wrap(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(r): Json<WrapReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    unb64(&r.wrap).map_err(|_| bad("bad wrap"))?;
    let n = g
        .db()
        .await?
        .execute(
            "UPDATE devices SET wrap=$3 WHERE id=$1 AND user_id=$2 AND wrap IS NULL AND status='active'",
            &[&id, &s.user, &r.wrap],
        )
        .await?;
    if n != 1 {
        return Err(bad("device not found or already set up"));
    }
    Ok(Json(json!({ "ok": true })))
}

/// `DELETE /devices/{id}`: revoke one of the account's devices, from a session that belongs to
/// a device.
pub(crate) async fn revoke_own_device(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let mut db = g.db().await?;
    let s = device_session_in(&g, &*db, &h).await?;
    let tx = db.transaction().await?;
    if !revoke_device(&g, &tx, &id, Some(&s.user)).await? {
        return Err(not_found("no such device"));
    }
    g.log_in(
        &tx,
        &s.user,
        "device_revoked",
        "medium",
        json!({ "device": id, "by": "user" }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}
