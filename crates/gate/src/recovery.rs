//! The recovery code: releasing its gate half (`/recover`) under the daily budget, and replacing
//! it in two steps (`/recovery/new`, then `PUT /recovery`).

use crate::custody;
use crate::error::{bad, forbidden, too_many, ApiResult};
use crate::http::G;
use crate::store::GenericClient;
use crate::Gate;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};

/// What the recovery gate secret of `user` is sealed for (`Gate::enc_secret`).
pub(crate) fn secret_id(user: &str) -> String {
    format!("{user}/recovery")
}

/// Recoveries an account may start per day (`max_recoveries_per_day`), counting the recovery
/// code's, passkeys' and the Keeper wrap's together (SPEC §7 items 18 and 19). Beyond it the
/// refusal is logged and answered `429`.
pub(crate) async fn recovery_budget_in(
    g: &Gate,
    db: &impl GenericClient,
    user: &str,
) -> ApiResult<()> {
    let n: i64 = db
        .query_one(
            "SELECT COUNT(*) FROM events WHERE user_id=$1 AND kind IN ('recovery_started', 'passkey_recovery_started', 'keeper_recovery_started') AND at>$2",
            &[&user, &((now_ms() - 86_400_000) as i64)],
        )
        .await?
        .get(0);
    if n < g.policy_in(db).await?.max_recoveries_per_day {
        return Ok(());
    }
    g.log_in(
        db,
        user,
        "recovery_denied",
        "high",
        json!({ "reason": "rate limited" }),
    )
    .await?;
    Err(too_many("too many recovery attempts today"))
}

/// `POST /recover`: the recovery wrap and its gate half, for a signed-in session.
pub(crate) async fn recover(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    recovery_budget_in(&g, &*db, &s.user).await?;
    let (wrap, secret): (Option<String>, Option<Vec<u8>>) = db
        .query_one(
            "SELECT recovery_wrap, recovery_secret FROM users WHERE id=$1",
            &[&s.user],
        )
        .await
        .map(|r| (r.get(0), r.get(1)))?;
    let (Some(wrap), Some(secret)) = (wrap, secret) else {
        return Err(forbidden("recovery is not available for this account"));
    };
    let rs = g.dec_secret(&secret_id(&s.user), &secret)?;
    g.log_in(&*db, &s.user, "recovery_started", "medium", json!({}))
        .await?;
    Ok(Json(
        json!({ "recovery_gate_secret": b64(&rs), "recovery_wrap": wrap }),
    ))
}

/// `POST /recovery/new`, replacing a recovery code, step 1: a fresh recovery gate secret, plus
/// a ticket (the gate's own sealed copy, bound to this user) to hand back in step 2. Nothing
/// changes yet: the current recovery code keeps working until step 2 succeeds.
pub(crate) async fn new_recovery_secret(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let secret = crypto::random::<32>();
    let ticket = g.enc_secret(&secret_id(&s.user), &secret);
    Ok(Json(
        json!({ "recovery_gate_secret": b64(&secret), "ticket": b64(&ticket) }),
    ))
}

#[derive(Deserialize)]
pub(crate) struct ReplaceRecoveryReq {
    /// A `recovery` claim by the *user* key, carrying the new wrap and the step-1 ticket.
    proof: Claim,
}

/// `PUT /recovery`, replacing a recovery code, step 2: swap in the new wrap and secret. The old
/// code stops working with the gate at this moment.
pub(crate) async fn replace_recovery(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<ReplaceRecoveryReq>,
) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let mut db = g.db().await?;
    let user_pub = g.sign_pub_in(&*db, &s.user).await?;
    let Some((wrap, ticket)) =
        custody::check_recovery_replace(&user_pub, &s.user, &r.proof, now_ms())
    else {
        g.log_in(
            &*db,
            &s.user,
            "recovery_replace_denied",
            "high",
            json!({ "reason": "invalid proof of key possession" }),
        )
        .await?;
        return Err(forbidden(
            "only a device holding your keys can replace your recovery code",
        ));
    };
    let ticket = unb64(&ticket).map_err(|_| bad("bad ticket"))?;
    // The ticket must be a secret this gate sealed for this user (step 1).
    g.dec_secret(&secret_id(&s.user), &ticket)
        .map_err(|_| bad("bad ticket"))?;
    let tx = db.transaction().await?;
    let n = tx
        .execute(
            "UPDATE users SET recovery_wrap=$2, recovery_secret=$3 WHERE id=$1 AND status='active'",
            &[&s.user, &wrap, &ticket],
        )
        .await?;
    if n != 1 {
        return Err(forbidden("this account can't change its recovery code"));
    }
    g.log_in(&tx, &s.user, "recovery_replaced", "medium", json!({}))
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}
