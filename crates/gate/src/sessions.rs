//! Sessions: how a request's bearer token is found and checked, how sessions are made and tied
//! to a device (one session, one device: SPEC §7 item 11), and the routes that only read the
//! session's own account (`/me`, `/logout`).

use crate::error::{
    forbidden, sign_in_required, unauthorized, ApiError, ApiResult, DEVICE_REQUIRED,
    SESSION_EXPIRED,
};
use crate::http::G;
use crate::rows::{USER_COLS, USER_COLS_LEN};
use crate::store::{DbResult, GenericClient};
use crate::{devices, wraps, Gate};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::{crypto, encoding::b64, hlc::now_ms};
use serde_json::{json, Value};

pub struct Session {
    pub user: String,
}

/// The bearer token of a request, if it carries one.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
}

/// The refusal of a sign-in (password or ticket) for a suspended or deleted account.
pub(crate) fn account_closed(status: &str) -> ApiError {
    forbidden(format!("this account is {status}; contact the platform"))
}

impl Gate {
    /// How a request's session is stored: the keyed hash of its bearer token.
    pub(crate) fn session_hash(&self, headers: &HeaderMap) -> Option<Vec<u8>> {
        bearer(headers).map(|t| self.token_hash(t))
    }

    /// [`Gate::session_hash`], or `401 sign in required` when the request carries no token.
    pub(crate) fn required_session_hash(&self, headers: &HeaderMap) -> ApiResult<Vec<u8>> {
        self.session_hash(headers).ok_or_else(sign_in_required)
    }

    /// The live session of a request.
    pub async fn session(&self, headers: &HeaderMap) -> ApiResult<Session> {
        let hash = self.required_session_hash(headers)?;
        let db = self.db().await?;
        Ok(session_in(self, &*db, &hash).await?.0)
    }

    /// A new session for `user`, tied to `device` if it already has one (sign-up). A sign-in's
    /// session is tied later, by its first unlock or enrolment.
    pub(crate) async fn new_session(
        &self,
        db: &impl GenericClient,
        user: &str,
        device: Option<&str>,
    ) -> DbResult<String> {
        let tok = b64(&crypto::random::<32>());
        let exp = (now_ms() + self.policy_in(db).await?.session_hours * 3_600_000) as i64;
        let hash = self.token_hash(&tok);
        db.execute(
            "INSERT INTO sessions(hash, user_id, created, expires, device_id, mac) VALUES($1, $2, $3, $4, $5, $6)",
            &[
                &hash,
                &user,
                &(now_ms() as i64),
                &exp,
                &device,
                &self.session_mac(&hash, user, device, exp),
            ],
        )
        .await?;
        Ok(tok)
    }
}

/// The live session stored under `hash`, and the device it belongs to (none yet after `/login`),
/// read under the caller's hold of the database: a handler that decides on the session and
/// acts on it under that one hold cannot be overtaken by a revocation or sign-out in between.
/// The session row and its account's row are both checked.
pub(crate) async fn session_in(
    g: &Gate,
    db: &impl GenericClient,
    hash: &[u8],
) -> ApiResult<(Session, Option<String>)> {
    let row = db
        .query_opt(
            &format!("SELECT s.user_id, s.expires, s.device_id, s.mac, {USER_COLS} FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash=$1"),
            &[&hash],
        )
        .await?;
    let Some(row) = row else {
        return Err(unauthorized(SESSION_EXPIRED));
    };
    let (user, exp, device): (String, i64, Option<String>) = (row.get(0), row.get(1), row.get(2));
    let mac: Option<Vec<u8>> = row.get(3);
    g.check_session(hash, &user, device.as_deref(), exp, mac.as_deref())?;
    let account = g.user_from(&row, 4)?;
    if exp as u64 <= now_ms() {
        return Err(unauthorized(SESSION_EXPIRED));
    }
    if account.status == "suspended" || account.status == "deleted" {
        return Err(forbidden(format!("account {}", account.status)));
    }
    db.execute(
        "UPDATE users SET last_seen=$2 WHERE id=$1",
        &[&user, &(now_ms() as i64)],
    )
    .await?;
    Ok((Session { user }, device))
}

/// The live session of a request that belongs to a device, under the caller's hold of the
/// database. A session that belongs to no device yet (after `/login` or `/ticket`, before an
/// unlock or enrolment) cannot revoke devices: `403 device_required`.
pub(crate) async fn device_session_in(
    g: &Gate,
    db: &impl GenericClient,
    headers: &HeaderMap,
) -> ApiResult<Session> {
    let hash = g.required_session_hash(headers)?;
    match session_in(g, db, &hash).await? {
        (s, Some(_)) => Ok(s),
        (_, None) => Err(forbidden(DEVICE_REQUIRED)),
    }
}

/// Tie a session that belongs to no device yet to `device` (SPEC §7 item 11), with its new MAC.
/// Callers have already checked the session (one session, one device).
pub(crate) async fn tie_session(
    g: &Gate,
    db: &impl GenericClient,
    hash: &[u8],
    device: &str,
) -> DbResult<()> {
    let row = db
        .query_opt(
            "UPDATE sessions SET device_id=$2 WHERE hash=$1 AND device_id IS NULL RETURNING user_id, expires",
            &[&hash, &device],
        )
        .await?;
    if let Some(r) = row {
        let mac = g.session_mac(hash, r.get(0), Some(device), r.get(1));
        db.execute("UPDATE sessions SET mac=$2 WHERE hash=$1", &[&hash, &mac])
            .await?;
    }
    Ok(())
}

/// `POST /logout`: end the request's session, if it has one.
pub(crate) async fn logout(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    if let Some(hash) = g.session_hash(&h) {
        g.db()
            .await?
            .execute("DELETE FROM sessions WHERE hash=$1", &[&hash])
            .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// `GET /me`: the session's account, its devices, passkeys and Keeper wrap.
pub(crate) async fn me(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    let r = db
        .query_one(
            &format!("SELECT {USER_COLS}, u.email, u.name, u.created FROM users u WHERE u.id=$1"),
            &[&s.user],
        )
        .await?;
    let u = g.user_from(&r, 0)?;
    let (email, name, created): (String, String, i64) = (
        r.get(USER_COLS_LEN),
        r.get(USER_COLS_LEN + 1),
        r.get(USER_COLS_LEN + 2),
    );
    let policy = g.policy_in(&*db).await?;
    let keeper = g.keeper && wraps::keeper_set_in(&*db, &s.user).await?;
    Ok(Json(
        json!({ "id": s.user, "email": email, "name": name, "status": u.status, "created": created, "sign_pub": u.sign_pub, "box_pub": u.box_pub,
                "devices": devices::devices_json(&*db, &s.user).await?, "policy": { "offline_grace_minutes": policy.offline_grace_minutes },
                "passkeys": wraps::passkeys_in(&*db, &s.user).await?, "keeper": keeper }),
    ))
}
