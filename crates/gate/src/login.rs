//! Sign-in with a password (`/login`, SPEC §7 items 2, 3, 14 and 15).

use crate::error::{internal, unauthorized, ApiResult};
use crate::http::{parse_body, G};
use crate::imports;
use crate::lockout::too_many_attempts;
use crate::rows::USER_COLS;
use crate::sessions::account_closed;
use crate::{pwlimit, Gate};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Deserialize)]
pub(crate) struct LoginReq {
    email: String,
    password: String,
}

/// What a sign-in's check came to.
enum SignIn {
    /// The user id and the new session.
    Session(String, String),
    ClaimRequired,
    Refused,
}

pub(crate) async fn login(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    g.password_signin_on()?;
    let r: LoginReq = parse_body(&body)?;
    let check = g.password_check(g.client_of(&h, peer)).await?;
    // The failure floor counts from the moment this request's check starts (§7 item 15).
    let started = tokio::time::Instant::now();
    let g2 = g.clone();
    let out = check
        .run_async(move |hashing| async move { login_checked(&g2, &r, &hashing).await })
        .await
        .unwrap_or_else(|| Err(internal("sign-in failed")));
    match out? {
        SignIn::Session(user, session) => Ok(Json(json!({ "user_id": user, "session": session }))),
        SignIn::ClaimRequired => {
            g.hold_failure(started).await;
            Ok(Json(json!({ "claim_required": true })))
        }
        SignIn::Refused => {
            g.hold_failure(started).await;
            Err(unauthorized("email or password is incorrect"))
        }
    }
}

/// What an email is checked against at `/login`.
#[derive(Default)]
struct Target {
    /// The account's id (none for an import or an unknown email).
    user: Option<String>,
    /// The hash to check, opened.
    hash: Option<String>,
    status: Option<String>,
    imported: bool,
}

/// The import or account of `email`. An account without a password (`''`: made through
/// tickets, or imported without a hash) is answered exactly as an unknown email: the dummy
/// check, and nothing recorded against it (SPEC §7 item 17).
async fn target_of(
    g: &Gate,
    db: &impl crate::store::GenericClient,
    email: &str,
) -> ApiResult<Target> {
    let target = match imports::import_for(g, db, email).await? {
        Some(i) => Target {
            hash: Some(i.pw),
            imported: true,
            ..Target::default()
        },
        None => match db
            .query_opt(
                &format!("SELECT {USER_COLS} FROM users u WHERE u.email=$1"),
                &[&email],
            )
            .await?
        {
            Some(r) => {
                let u = g.user_from(&r, 0)?;
                Target {
                    hash: Some(g.open_pw("users", &u.id, &u.pw)?),
                    user: Some(u.id),
                    status: Some(u.status),
                    imported: false,
                }
            }
            None => Target::default(),
        },
    };
    Ok(match target.hash.as_deref() {
        Some("") => Target::default(),
        _ => target,
    })
}

/// Sign-in proper, run under a password-check slot. Attempts are counted per email whether or
/// not it exists, every sign-in does one hash verification, and every failure (and
/// `claim_required`) is held to the failure floor, so an unknown or imported email answers like
/// any other (SPEC §7.2-3, L7). An imported email is checked against its imported hash until
/// its claim completes. An account whose sign-up was never completed is refused exactly as a
/// wrong password is (§7 item 14).
async fn login_checked(
    g: &Arc<Gate>,
    r: &LoginReq,
    hashing: &pwlimit::Hashing,
) -> ApiResult<SignIn> {
    let email = r.email.trim().to_lowercase();
    let (attempt, t) = {
        let mut db = g.db().await?;
        let attempt = g
            .attempt_begin(&mut db, &email, true)
            .await?
            .ok_or_else(too_many_attempts)?;
        (attempt, target_of(g, &*db, &email).await?)
    };
    let own = !t.imported && t.hash.is_some();
    let unfinished = t.status.as_deref() == Some("pending");
    let ok = {
        let (g, password, hash) = (g.clone(), r.password.clone(), t.hash.clone());
        hashing
            .blocking(move || {
                let ok = g.check_password(hash.as_deref(), own, &password);
                if ok && unfinished {
                    // Refused like a wrong password, at the same cost.
                    g.match_dummy_cost(&password);
                }
                ok
            })
            .await
    };
    if !ok || unfinished {
        g.attempt_failed(&*g.db().await?, &attempt, t.user.as_deref(), "login_failed")
            .await?;
        return Ok(SignIn::Refused);
    }
    g.attempt_cleared(&*g.db().await?, &email).await?;
    if t.imported {
        return Ok(SignIn::ClaimRequired);
    }
    let (Some(user), Some(status)) = (t.user, t.status) else {
        return Ok(SignIn::Refused); // unreachable: it verified
    };
    if status == "suspended" || status == "deleted" {
        return Err(account_closed(&status));
    }
    let session = g.new_session(&*g.db().await?, &user, None).await?;
    Ok(SignIn::Session(user, session))
}
