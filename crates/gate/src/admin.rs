//! The platform admin API (`/admin/...`, under the admin token): manage users without access to
//! their data, read the access log, set the policy, and invite people.

use crate::devices::{devices_json, revoke_device};
use crate::error::{bad, conflict, not_found, too_many, unauthorized, ApiResult};
use crate::events::events_json;
use crate::http::G;
use crate::policy::Policy;
use crate::rows::UserRow;
use crate::signup::valid_email;
use crate::store::{DbResult, GenericClient};
use crate::Gate;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};

/// The access-log stream for platform-wide events. Not a valid user or import id.
const POLICY_LOG: &str = "gate:policy";

/// The most users `GET /admin/users` returns at once, and its default (SPEC §7 item 13).
const USERS_PAGE: i64 = 500;

impl Gate {
    pub fn require_admin(&self, headers: &HeaderMap) -> ApiResult<()> {
        let given = headers
            .get("x-admin-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !self.admin_token.is_empty()
            && crypto::ct_eq(given.as_bytes(), self.admin_token.as_bytes())
        {
            Ok(())
        } else {
            Err(unauthorized("platform admin token required"))
        }
    }

    pub async fn user_status(&self, user: &str) -> Option<String> {
        let db = self.db().await.ok()?;
        match self.user_in(&*db, user).await {
            Ok(u) => u.map(|u| u.status),
            Err(_) => None,
        }
    }

    pub async fn user_name(&self, user: &str) -> Option<(String, String)> {
        self.db()
            .await
            .ok()?
            .query_opt("SELECT name, email FROM users WHERE id=$1", &[&user])
            .await
            .ok()
            .flatten()
            .map(|r| (r.get(0), r.get(1)))
    }

    /// Active user id for an email (for host apps adding members by email).
    pub async fn find_user(&self, email: &str) -> Option<String> {
        let db = self.db().await.ok()?;
        let r = db
            .query_opt(
                &format!(
                    "SELECT {} FROM users u WHERE u.email=$1 AND u.status='active'",
                    crate::rows::USER_COLS
                ),
                &[&email.trim().to_lowercase()],
            )
            .await
            .ok()
            .flatten()?;
        self.user_from(&r, 0).ok().map(|u| u.id)
    }

    /// Deletion guard (SPEC §7.8): at most `max_deletes_per_hour` user or import deletions per
    /// hour, never more than the operator's ceiling. A refusal is a high-risk event for `id`.
    pub(crate) async fn deletion_allowed(
        &self,
        db: &impl GenericClient,
        id: &str,
    ) -> ApiResult<()> {
        let limit = self
            .policy_in(db)
            .await?
            .max_deletes_per_hour
            .min(self.max_deletes_ceiling);
        let recent: i64 = db
            .query_one(
                "SELECT COUNT(*) FROM events WHERE kind='account_deleted' AND at>$1",
                &[&((now_ms() - 3_600_000) as i64)],
            )
            .await?
            .get(0);
        if recent < limit {
            return Ok(());
        }
        self.log_in(
            db,
            id,
            "account_delete_refused",
            "high",
            json!({ "by": "platform", "reason": "deletion limit reached", "max_deletes_per_hour": limit }),
        )
        .await?;
        Err(too_many(
            "too many account deletions in the last hour; try again later",
        ))
    }
}

pub(crate) async fn admin_overview(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let day = (now_ms() - 86_400_000) as i64;
    let row = db
        .query_one(
            "SELECT (SELECT COUNT(*) FROM users WHERE status!='deleted'),
                    (SELECT COUNT(*) FROM users WHERE status='active'),
                    (SELECT COUNT(*) FROM users WHERE status='suspended'),
                    (SELECT COUNT(*) FROM devices WHERE status='active'),
                    (SELECT COUNT(*) FROM events WHERE kind='unlock' AND at>$1),
                    (SELECT COUNT(*) FROM events WHERE risk IN ('medium','high') AND at>$1)",
            &[&day],
        )
        .await?;
    Ok(Json(json!({
        "users": row.get::<_, i64>(0),
        "active_users": row.get::<_, i64>(1),
        "suspended_users": row.get::<_, i64>(2),
        "devices": row.get::<_, i64>(3),
        "unlocks_24h": row.get::<_, i64>(4),
        "risk_events_24h": row.get::<_, i64>(5),
        // What the removed grants always counted in this product (no service configured).
        "active_grants": 0,
    })))
}

#[derive(Deserialize)]
pub(crate) struct UserQuery {
    q: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

/// `GET /admin/users?q&limit&offset`: `{users, total}`, where `total` counts every user
/// matching `q`. `limit` is clamped to 0..=500 (default 500), `offset` to 0 or more.
pub(crate) async fn admin_users(
    State(g): G,
    h: HeaderMap,
    Query(q): Query<UserQuery>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let pat = format!("%{}%", q.q.unwrap_or_default().to_lowercase());
    let limit = q.limit.unwrap_or(USERS_PAGE).clamp(0, USERS_PAGE);
    let offset = q.offset.unwrap_or(0).max(0);
    let total: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM users u WHERE (lower(u.email) LIKE $1 OR lower(u.name) LIKE $1)",
            &[&pat],
        )
        .await?
        .get(0);
    let rows: Vec<Value> = db
        .query(
            "SELECT u.id, u.email, u.name, u.status, u.created, u.last_seen,
                    (SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id AND d.status='active'),
                    (SELECT COUNT(*) FROM events e WHERE e.user_id=u.id AND e.risk IN ('medium','high') AND e.at>$2)
             FROM users u WHERE (lower(u.email) LIKE $1 OR lower(u.name) LIKE $1) ORDER BY u.created DESC, u.id LIMIT $3 OFFSET $4",
            &[&pat, &((now_ms() - 7 * 86_400_000) as i64), &limit, &offset],
        )
        .await?
        .iter()
        .map(|r| {
            json!({ "id": r.get::<_, String>(0), "email": r.get::<_, String>(1), "name": r.get::<_, String>(2), "status": r.get::<_, String>(3),
                    "created": r.get::<_, i64>(4), "last_seen": r.get::<_, Option<i64>>(5), "devices": r.get::<_, i64>(6), "risk_7d": r.get::<_, i64>(7) })
        })
        .collect();
    Ok(Json(json!({ "users": rows, "total": total })))
}

pub(crate) async fn admin_user(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let row: Option<(String, String, String, i64, Option<i64>)> = db
        .query_opt(
            "SELECT email, name, status, created, last_seen FROM users WHERE id=$1",
            &[&id],
        )
        .await?
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)));
    let (email, name, status, created, last_seen) = row.ok_or_else(|| not_found("no such user"))?;
    let sessions: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM sessions WHERE user_id=$1 AND expires>$2",
            &[&id, &(now_ms() as i64)],
        )
        .await?
        .get(0);
    Ok(Json(
        json!({ "id": id, "email": email, "name": name, "status": status, "created": created, "last_seen": last_seen, "sessions": sessions,
                "devices": devices_json(&*db, &id).await?, "events": events_json(&*db, &id, 200).await?,
                // What the removed grants always listed in this product (no service configured).
                "grants": [] }),
    ))
}

/// A status change the admin makes: from one of `from` to `to`, logged as `kind` at `risk`.
struct StatusChange {
    from: &'static str,
    to: &'static str,
    kind: &'static str,
    risk: &'static str,
}

const SUSPEND: StatusChange = StatusChange {
    from: "active",
    to: "suspended",
    kind: "account_suspended",
    risk: "high",
};

const REACTIVATE: StatusChange = StatusChange {
    from: "suspended",
    to: "active",
    kind: "account_reactivated",
    risk: "medium",
};

async fn admin_set_status(g: &Gate, id: &str, change: StatusChange) -> ApiResult<Json<Value>> {
    let mut db = g.db().await?;
    let mut account = g
        .user_in(&*db, id)
        .await?
        .ok_or_else(|| not_found("no such user"))?;
    let status = account.status.clone();
    if status == "pending" {
        // An unfinished signup or claim: it has no usable keys yet, and making it active here
        // would bypass `/signup/complete` (and leave a claim's import behind).
        return Err(conflict("this account has not finished signing up"));
    }
    if status != change.from {
        return Err(bad(format!("user is {status}")));
    }
    let tx = db.transaction().await?;
    account.status = change.to.into();
    g.put_user(&tx, &account).await?;
    if change.to != "active" {
        tx.execute("DELETE FROM sessions WHERE user_id=$1", &[&id])
            .await?;
    }
    g.log_in(
        &tx,
        id,
        change.kind,
        change.risk,
        json!({ "by": "platform" }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}

pub(crate) async fn admin_suspend(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    admin_set_status(&g, &id, SUSPEND).await
}

pub(crate) async fn admin_reactivate(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    admin_set_status(&g, &id, REACTIVATE).await
}

pub(crate) async fn admin_signout(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    let n = tx
        .execute("DELETE FROM sessions WHERE user_id=$1", &[&id])
        .await?;
    g.log_in(
        &tx,
        &id,
        "signed_out_everywhere",
        "medium",
        json!({ "by": "platform", "sessions": n }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "sessions_ended": n })))
}

/// Crypto-shredding: destroy every gate secret and wrapped root for the user. Without the
/// gate share no device or recovery code can ever unwrap their root again, so every copy of
/// their locked data becomes permanently unreadable.
pub(crate) async fn admin_delete_user(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let mut db = g.db().await?;
    let exists = db
        .query_opt(
            "SELECT 1 FROM users WHERE id=$1 AND status!='deleted'",
            &[&id],
        )
        .await?;
    if exists.is_none() {
        return Err(not_found("no such user"));
    }
    // A refusal is logged and stays logged; the deletion itself is one transaction.
    g.deletion_allowed(&*db, &id).await?;
    let tx = db.transaction().await?;
    if !mark_deleted(&g, &tx, &id).await? {
        return Err(not_found("no such user"));
    }
    // An unfinished claim must not be claimable again once its account is deleted.
    tx.execute("DELETE FROM imports WHERE id=$1", &[&id])
        .await?;
    let d = shred_devices(&g, &tx, &id).await?;
    tx.execute("DELETE FROM sessions WHERE user_id=$1", &[&id])
        .await?;
    // Passkey and Keeper wraps hold gate halves too.
    tx.execute("DELETE FROM wraps WHERE user_id=$1", &[&id])
        .await?;
    g.log_in(
        &tx,
        &id,
        "account_deleted",
        "high",
        json!({ "by": "platform", "devices_shredded": d }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true, "devices_shredded": d })))
}

/// Mark user `id` deleted, its recovery secret and password gone, with the row's new MAC.
/// An account without a password frees its display email (it never signed in with it). The
/// row is not checked first: a deletion shreds whatever the row holds. False if there was no
/// such user left to delete.
async fn mark_deleted(g: &Gate, tx: &impl GenericClient, id: &str) -> DbResult<bool> {
    let Some(row) = tx
        .query_opt(
            "UPDATE users SET status='deleted', recovery_secret=NULL, recovery_wrap=NULL, pw='!',
                              email=CASE WHEN pw='' THEN 'id:' || id ELSE email END
                            WHERE id=$1 AND status!='deleted' RETURNING sign_pub, box_pub, entry",
            &[&id],
        )
        .await?
    else {
        return Ok(false);
    };
    let deleted = UserRow {
        id: id.into(),
        status: "deleted".into(),
        pw: "!".into(),
        sign_pub: row.get(0),
        box_pub: row.get(1),
        entry: row.get(2),
    };
    g.put_user(tx, &deleted).await?;
    Ok(true)
}

/// Revoke every device of `user`, its gate secret and wrap gone, with the rows' new MACs.
/// Returns how many devices there were.
async fn shred_devices(g: &Gate, tx: &impl GenericClient, user: &str) -> DbResult<u64> {
    let shredded = tx
        .query(
            "UPDATE devices SET status='revoked', secret=NULL, wrap=NULL WHERE user_id=$1 RETURNING id, sign_pub",
            &[&user],
        )
        .await?;
    for r in &shredded {
        let device: String = r.get(0);
        let mac = g.device_mac(&device, user, r.get(1), "revoked");
        tx.execute("UPDATE devices SET mac=$2 WHERE id=$1", &[&device, &mac])
            .await?;
    }
    Ok(shredded.len() as u64)
}

pub(crate) async fn admin_revoke_device(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    let user: String = tx
        .query_opt("SELECT user_id FROM devices WHERE id=$1", &[&id])
        .await?
        .map(|r| r.get(0))
        .ok_or_else(|| not_found("no such device"))?;
    revoke_device(&g, &tx, &id, None).await?;
    g.log_in(
        &tx,
        &user,
        "device_revoked",
        "high",
        json!({ "device": id, "by": "platform" }),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub(crate) struct EventQuery {
    risk: Option<String>,
    limit: Option<i64>,
}

/// `GET /admin/events?risk=elevated&limit`: the newest events of every user (1 to 2000, default
/// 200), only the medium- and high-risk ones with `risk=elevated`.
pub(crate) async fn admin_events(
    State(g): G,
    h: HeaderMap,
    Query(q): Query<EventQuery>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let only_risky = q.risk.as_deref() == Some("elevated");
    let rows: Vec<Value> = db
        .query(
            "SELECT e.seq, e.user_id, u.email, e.kind, e.risk, e.detail, e.at FROM events e LEFT JOIN users u ON u.id=e.user_id WHERE (NOT $1::bool OR e.risk IN ('medium','high')) ORDER BY e.seq DESC LIMIT $2",
            &[&only_risky, &q.limit.unwrap_or(200).clamp(1, 2000)],
        )
        .await?
        .iter()
        .map(|r| {
            json!({ "seq": r.get::<_, i64>(0), "user": r.get::<_, String>(1), "email": r.get::<_, Option<String>>(2), "kind": r.get::<_, String>(3),
                    "risk": r.get::<_, String>(4), "detail": serde_json::from_str::<Value>(&r.get::<_, String>(5)).unwrap_or_default(), "at": r.get::<_, i64>(6) })
        })
        .collect();
    Ok(Json(json!({ "events": rows })))
}

/// `GET /admin/policy`: the policy in force. The deletion limit never reads above the
/// operator's ceiling, which may have been lowered since it was stored.
pub(crate) async fn admin_get_policy(State(g): G, h: HeaderMap) -> ApiResult<Json<Policy>> {
    g.require_admin(&h)?;
    let mut p = g.policy_in(&*g.db().await?).await?;
    p.max_deletes_per_hour = p.max_deletes_per_hour.min(g.max_deletes_ceiling);
    Ok(Json(p))
}

/// `old` (its deletion limit as it reads, capped by `ceiling`) with the fields `given` sets.
fn merged_policy(old: &Policy, ceiling: i64, given: &Value) -> ApiResult<Policy> {
    let given = given
        .as_object()
        .ok_or_else(|| bad("policy must be an object"))?;
    let mut merged = json!(Policy {
        max_deletes_per_hour: old.max_deletes_per_hour.min(ceiling),
        ..old.clone()
    });
    let fields = merged.as_object_mut().expect("a policy is an object");
    for (k, val) in given {
        fields.insert(k.clone(), val.clone());
    }
    let p: Policy = serde_json::from_value(merged).map_err(|e| bad(format!("bad policy: {e}")))?;
    if p.max_unlocks_per_minute < 1
        || p.session_hours == 0
        || p.lock_after_failed_logins < 1
        || !(0..=ceiling).contains(&p.max_deletes_per_hour)
        || p.offline_grace_minutes > 60 * 24 * 30
    {
        return Err(bad("policy values out of range"));
    }
    Ok(p)
}

/// The names of the fields that differ between two policies, in order.
fn changed_fields(before: &Value, after: &Value) -> Vec<String> {
    let mut changed: Vec<String> = after
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, v)| before.get(k.as_str()) != Some(v))
        .map(|(k, _)| k.clone())
        .collect();
    changed.sort();
    changed
}

/// `PUT /admin/policy`: change the policy. Fields the request leaves out keep their current
/// values (the deletion limit as it reads, capped by the ceiling); the deletion limit can never
/// exceed the operator's ceiling. Every change is a high-risk event.
pub(crate) async fn admin_put_policy(
    State(g): G,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> ApiResult<Json<Policy>> {
    g.require_admin(&h)?;
    let mut db = g.db().await?;
    let old = g.policy_in(&*db).await?;
    let p = merged_policy(&old, g.max_deletes_ceiling, &v)?;
    let (before, after) = (json!(old), json!(p));
    let changed = changed_fields(&before, &after);
    let tx = db.transaction().await?;
    g.put_policy_in(&tx, &after.to_string()).await?;
    if !changed.is_empty() {
        g.log_in(
            &tx,
            POLICY_LOG,
            "policy_changed",
            "high",
            json!({ "by": "platform", "changed": changed }),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(p))
}

#[derive(Deserialize)]
pub(crate) struct InviteReq {
    email: String,
    name: String,
}

/// `POST /admin/invites`: an invite code for `email`, shown this once.
pub(crate) async fn admin_invite(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<InviteReq>,
) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let email = r.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(bad("enter a valid email address"));
    }
    let code = haystash_core::encoding::base32(&crypto::random::<10>());
    g.db()
        .await?
        .execute(
            "INSERT INTO invites(code, email, name, created) VALUES($1, $2, $3, $4)",
            &[
                &g.invite_hash(&code),
                &email,
                &r.name.trim(),
                &(now_ms() as i64),
            ],
        )
        .await?;
    Ok(Json(json!({ "code": code, "email": email })))
}

/// `GET /admin/invites`: the newest 200 invites, without their codes.
pub(crate) async fn admin_invites(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    g.require_admin(&h)?;
    let db = g.db().await?;
    let rows: Vec<Value> = db
        .query(
            "SELECT email, name, created, used FROM invites ORDER BY created DESC LIMIT 200",
            &[],
        )
        .await?
        .iter()
        // The code itself is shown once, when the invite is made: only its keyed hash is kept.
        .map(|r| json!({ "email": r.get::<_, String>(0), "name": r.get::<_, String>(1), "created": r.get::<_, i64>(2), "used": r.get::<_, Option<i64>>(3) }))
        .collect();
    Ok(Json(json!({ "invites": rows })))
}
