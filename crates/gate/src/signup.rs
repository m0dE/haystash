//! Sign-up with a password (`/signup`, `/signup/complete`), including the claim of an imported
//! account and the restart of an unfinished sign-up (SPEC §7 items 4, 10, 14 to 16).

use crate::custody::{self, key_of};
use crate::error::{
    bad, conflict, forbidden, internal, too_many, unauthorized, ApiResult, EMAIL_TAKEN,
    SESSION_EXPIRED,
};
use crate::http::{parse_body, G};
use crate::imports::{self, Import};
use crate::lockout::{too_many_attempts, Attempt};
use crate::recovery;
use crate::rows::{new_id, UserRow, USER_COLS, USER_COLS_LEN};
use crate::store::{DbResult, GenericClient};
use crate::{pwlimit, Gate};
use argon2::password_hash::{PasswordHasher, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

/// An unfinished ordinary sign-up older than this can be started over without its password
/// (SPEC §7 item 10).
const UNFINISHED_SIGNUP_MS: u64 = 15 * 60 * 1000;

/// The shortest password `/signup` accepts for a new account.
const MIN_PASSWORD_LEN: usize = 10;

pub(crate) fn valid_email(e: &str) -> bool {
    let e = e.trim();
    e.len() <= 254
        && e.contains('@')
        && !e.starts_with('@')
        && !e.ends_with('@')
        && !e.contains(char::is_whitespace)
}

#[derive(Deserialize)]
pub(crate) struct SignupDevice {
    pub(crate) name: String,
    pub(crate) key: String,
}

#[derive(Deserialize)]
pub(crate) struct SignupReq {
    email: String,
    name: String,
    password: String,
    sign_pub: String,
    box_pub: String,
    entry: Claim,
    device: SignupDevice,
    invite: Option<String>,
}

/// `/signup`. The per-address budget comes first, then a password-check slot, and only then
/// anything about the email (SPEC §7 items 15 and 16).
pub(crate) async fn signup(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    g.password_signin_on()?;
    let r: SignupReq = parse_body(&body)?;
    let ip = g.client_of(&h, peer);
    if !g.signups.allow(ip) {
        return Err(too_many(
            "too many sign-ups from this address; try again later",
        ));
    }
    let check = g.password_check(ip).await?;
    // The failure floor counts from the moment this request's check starts (§7 item 15).
    let started = tokio::time::Instant::now();
    let g2 = g.clone();
    let (out, checked) = check
        .run_async(move |hashing| async move {
            let mut checked = false;
            let out = signup_checked(&g2, r, &hashing, &mut checked).await;
            (out, checked)
        })
        .await
        .unwrap_or_else(|| (Err(internal("sign-up failed")), true));
    if out.is_err() && checked {
        g.hold_failure(started).await;
    }
    out
}

/// The account that holds an email at `/signup`.
struct Holder {
    id: String,
    status: String,
    /// Opened: `''` for an account without a password.
    pw: String,
    created: i64,
}

impl Holder {
    /// An ordinary sign-up (with a password) that was never finished.
    fn unfinished(&self) -> bool {
        self.status == "pending" && !self.pw.is_empty()
    }

    /// Old enough to be started over without its password.
    fn expired(&self) -> bool {
        (self.created.max(0) as u64) + UNFINISHED_SIGNUP_MS < now_ms()
    }
}

/// Remove an unfinished (pending) sign-up, enrolment or claim so it can be started over (SPEC
/// §7 item 10). Nothing is removed if `id` is no longer pending; an unfinished claim's import
/// stays.
pub(crate) async fn discard_unfinished(db: &impl GenericClient, id: &str) -> DbResult<()> {
    let pending = db
        .query_opt(
            "SELECT 1 FROM users WHERE id=$1 AND status='pending'",
            &[&id],
        )
        .await?;
    if pending.is_some() {
        for sql in [
            "DELETE FROM sessions WHERE user_id=$1",
            "DELETE FROM devices WHERE user_id=$1",
            "DELETE FROM pending WHERE user_id=$1",
            "DELETE FROM wraps WHERE user_id=$1",
            "DELETE FROM users WHERE id=$1 AND status='pending'",
        ] {
            db.execute(sql, &[&id]).await?;
        }
    }
    Ok(())
}

/// What `/signup` finds at an email before it checks the password, read under one hold of the
/// database: its import, the account that holds it, and the counted attempt.
struct Found {
    import: Option<Import>,
    holder: Option<Holder>,
    attempt: Option<Attempt>,
}

/// An imported email whose password verifies is a claim (SPEC §7.4). Any other attempt at a
/// taken email counts as a failed sign-in and is then answered exactly as for an existing
/// account, so an imported email can't be told from one without its password (§7.5, L7).
/// Every signup does one hash verification, so none of these differ in work done.
async fn find_signup(g: &Gate, email: &str) -> ApiResult<Found> {
    let mut db = g.db().await?;
    let import = imports::import_for(g, &*db, email).await?;
    let holder = match db
        .query_opt(
            &format!("SELECT {USER_COLS}, u.created FROM users u WHERE u.email=$1"),
            &[&email],
        )
        .await?
    {
        Some(r) => {
            let u = g.user_from(&r, 0)?;
            Some(Holder {
                pw: g.open_pw("users", &u.id, &u.pw)?,
                id: u.id,
                status: u.status,
                created: r.get(USER_COLS_LEN),
            })
        }
        None => None,
    };
    // An attempt at a taken email is counted before its check (one step with the lockout
    // check), unless it is a restart of an unfinished sign-up old enough to need no password,
    // which never counted. An account without a password (made through tickets, SPEC §7 item
    // 17) is never restarted here: it is simply taken.
    let expired = holder
        .as_ref()
        .is_some_and(|h| import.is_none() && h.unfinished() && h.expired());
    let attempt = match import.is_some() || holder.is_some() {
        true => Some(
            g.attempt_begin(&mut db, email, !expired)
                .await?
                .ok_or_else(too_many_attempts)?,
        ),
        false => None,
    };
    Ok(Found {
        import,
        holder,
        attempt,
    })
}

/// Signup proper, run under a password-check slot; its checking and hashing run on the
/// blocking pool through `hashing`, never under the database hold. Sets `checked` once a
/// password has been verified, after which every refusal is held to the failure floor by
/// `signup`.
async fn signup_checked(
    g: &Arc<Gate>,
    r: SignupReq,
    hashing: &pwlimit::Hashing,
    checked: &mut bool,
) -> ApiResult<Json<Value>> {
    let email = r.email.trim().to_lowercase();
    if !valid_email(&email) {
        return Err(bad("enter a valid email address"));
    }
    let Found {
        import,
        holder,
        attempt,
    } = find_signup(g, &email).await?;
    // An unfinished ordinary sign-up (not a claim in progress, which is checked against its
    // import) is checked against its own password: still the one verification (§7 item 10).
    let unfinished = holder
        .as_ref()
        .filter(|h| import.is_none() && h.unfinished());
    // An import without a password (`''`) is never a claim: checked against the dummy, it is
    // the taken email it looks like.
    let hash: Option<String> = match &import {
        Some(i) => Some(i.pw.clone()).filter(|pw| !pw.is_empty()),
        None => unfinished.map(|h| h.pw.clone()),
    };
    let verified = {
        let (g, own, password) = (g.clone(), unfinished.is_some(), r.password.clone());
        hashing
            .blocking(move || g.check_password(hash.as_deref(), own, &password))
            .await
    };
    *checked = true;
    let claim = import.filter(|_| verified);
    // Start an unfinished sign-up over when the password matches it, or when it is more than
    // 15 minutes old (then the email is as good as free).
    let restart = unfinished
        .filter(|h| verified || h.expired())
        .map(|h| h.id.clone());
    if let Some(attempt) = &attempt {
        let db = g.db().await?;
        if claim.is_some() || (restart.is_some() && verified) {
            g.attempt_cleared(&*db, &email).await?;
        } else {
            // Nothing is recorded against an account without a password (§7 item 17).
            let user = holder
                .as_ref()
                .filter(|h| !h.pw.is_empty())
                .map(|h| h.id.as_str());
            g.attempt_failed(&*db, attempt, user, "signup_refused")
                .await?;
        }
    }
    if claim.is_none() && r.password.len() < MIN_PASSWORD_LEN {
        return Err(bad("password must be at least 10 characters"));
    }
    // A claim keeps the imported name when there is one.
    let name = claim
        .as_ref()
        .and_then(|i| i.name.as_deref())
        .unwrap_or(&r.name)
        .trim();
    if name.is_empty() || name.len() > 80 || r.device.name.len() > 80 {
        return Err(bad("name must be 1-80 characters"));
    }
    let keys = NewKeys {
        sign_pub: &r.sign_pub,
        box_pub: &r.box_pub,
        entry: &r.entry,
        device: &r.device,
    };
    check_new_keys(&email, &keys)?;
    let hash = {
        let password = r.password.clone();
        hashing.blocking(move || hash_password(&password)).await
    }
    .map_err(|e| bad(e.to_string()))?;
    let account = NewAccount {
        email: &email,
        name,
        pw: &hash,
        keys: &keys,
    };
    create_account(
        g,
        account,
        claim.as_ref(),
        restart.as_deref(),
        r.invite.as_deref(),
    )
    .await
}

/// The gate's own Argon2 hash of a new password, measured as hashing.
fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    pwlimit::hashing(|| {
        Argon2::default()
            .hash_password(
                password.as_bytes(),
                &SaltString::encode_b64(&crypto::random::<16>()).unwrap(),
            )
            .map(|h| h.to_string())
    })
}

/// A password account `/signup` is about to make.
struct NewAccount<'a> {
    email: &'a str,
    name: &'a str,
    /// The gate's own hash of its password.
    pw: &'a str,
    keys: &'a NewKeys<'a>,
}

/// The account's rows, in one transaction with the removal of any unfinished sign-up it
/// replaces (`restart`) and the use of its invite. Nothing goes to the access log until
/// `/signup/complete` (SPEC §7 item 16).
async fn create_account(
    g: &Gate,
    a: NewAccount<'_>,
    claim: Option<&Import>,
    restart: Option<&str>,
    invite: Option<&str>,
) -> ApiResult<Json<Value>> {
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    let policy = g.policy_in(&tx).await?;
    if claim.is_none() && policy.invite_only {
        use_invite(g, &tx, a.email, invite.unwrap_or(""), restart.is_some()).await?;
    }
    let user = match claim {
        Some(i) if imports::begin_claim(g, &tx, &i.id, a.email).await? => i.id.clone(),
        Some(_) => return Err(conflict(EMAIL_TAKEN)),
        None => {
            // If the unfinished sign-up was finished or replaced meanwhile, nothing is removed
            // and the email is taken.
            if let Some(old) = restart {
                discard_unfinished(&tx, old).await?;
            }
            let taken = tx
                .query_opt(
                    "SELECT 1 FROM users WHERE email=$1 UNION ALL SELECT 1 FROM imports WHERE email=$1 LIMIT 1",
                    &[&a.email],
                )
                .await?;
            if taken.is_some() {
                return Err(conflict(EMAIL_TAKEN));
            }
            new_id("u")
        }
    };
    let answer = g
        .begin_account(&tx, &user, a.email, a.name, a.pw, a.keys)
        .await?;
    tx.commit().await?;
    Ok(Json(answer))
}

/// On an invite-only platform: the invite `code` must have been made for `email` and not used
/// yet; a restart may present the invite its unfinished sign-up used. Codes are stored as keyed
/// hashes.
async fn use_invite(
    g: &Gate,
    tx: &impl GenericClient,
    email: &str,
    code: &str,
    restart: bool,
) -> ApiResult<()> {
    let code = g.invite_hash(code);
    let ok: Option<String> = tx
        .query_opt(
            "SELECT email FROM invites WHERE code=$1 AND (used IS NULL OR $2::bool)",
            &[&code, &restart],
        )
        .await?
        .map(|r| r.get(0));
    if ok.as_deref().map(str::to_lowercase).as_deref() != Some(email) {
        return Err(forbidden(
            "this platform is invite-only; use the invite code sent to this email",
        ));
    }
    tx.execute(
        "UPDATE invites SET used=$2 WHERE code=$1",
        &[&code, &(now_ms() as i64)],
    )
    .await?;
    Ok(())
}

/// The keys an account is set up with (`/signup`, `/enroll`): made on its first device.
pub(crate) struct NewKeys<'a> {
    pub(crate) sign_pub: &'a str,
    pub(crate) box_pub: &'a str,
    pub(crate) entry: &'a Claim,
    pub(crate) device: &'a SignupDevice,
}

/// The account's entry must be signed by the keys it names and name the account as `identity`
/// (its email, or `id:<user id>` for an account set up through a ticket), and the device key
/// must be a signing key.
pub(crate) fn check_new_keys(identity: &str, k: &NewKeys) -> ApiResult<()> {
    custody::check_signup(identity, k.sign_pub, k.box_pub, k.entry).map_err(bad)?;
    key_of(&k.device.key, crypto::SIGN_PUB_LEN).ok_or_else(|| bad("bad device key"))?;
    Ok(())
}

impl Gate {
    /// The rows of an account that has begun, in the caller's transaction: the user (pending,
    /// with `pw`, which is `''` for an account without a password), its first device with its
    /// gate secret, the recovery gate secret, and a session tied to that device. Returns the
    /// answer of `/signup`; `/signup/complete` finishes it.
    pub(crate) async fn begin_account(
        &self,
        tx: &impl GenericClient,
        user: &str,
        email: &str,
        name: &str,
        pw: &str,
        k: &NewKeys<'_>,
    ) -> DbResult<Value> {
        let device = new_id("d");
        let dsecret = crypto::random::<32>();
        let rsecret = crypto::random::<32>();
        let now = now_ms() as i64;
        let row = UserRow {
            id: user.into(),
            status: "pending".into(),
            pw: self.seal_pw("users", user, pw),
            sign_pub: k.sign_pub.into(),
            box_pub: k.box_pub.into(),
            entry: serde_json::to_string(k.entry).unwrap(),
        };
        tx.execute(
            "INSERT INTO users(id, email, name, pw, status, created, sign_pub, box_pub, entry, recovery_secret, mac) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[&user, &email, &name, &row.pw, &row.status, &now, &row.sign_pub, &row.box_pub, &row.entry, &self.enc_secret(&recovery::secret_id(user), &rsecret), &self.user_mac(&row)],
        )
        .await?;
        self.insert_device(
            tx,
            &device,
            user,
            &k.device.name,
            &k.device.key,
            &dsecret,
            now,
        )
        .await?;
        let session = self.new_session(tx, user, Some(&device)).await?;
        Ok(
            json!({ "user_id": user, "device_id": device, "session": session, "device_gate_secret": b64(&dsecret), "recovery_gate_secret": b64(&rsecret) }),
        )
    }
}

#[derive(Deserialize)]
pub(crate) struct CompleteReq {
    device_id: String,
    device_wrap: String,
    recovery_wrap: String,
}

/// Finish a sign-up or claim. Only the session `/signup` issued for this device can (SPEC §7
/// item 14): it is the only session tied to the device of an account still pending. The
/// account then enters the access log (§7 item 16).
pub(crate) async fn signup_complete(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<CompleteReq>,
) -> ApiResult<Json<Value>> {
    let hash = g.required_session_hash(&h)?;
    let mut db = g.db().await?;
    let (user, tied, expires, mac): (String, Option<String>, i64, Option<Vec<u8>>) = db
        .query_opt(
            "SELECT user_id, device_id, expires, mac FROM sessions WHERE hash=$1 AND expires>$2",
            &[&hash, &(now_ms() as i64)],
        )
        .await?
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .ok_or_else(|| unauthorized(SESSION_EXPIRED))?;
    g.check_session(&hash, &user, tied.as_deref(), expires, mac.as_deref())?;
    unb64(&r.device_wrap).map_err(|_| bad("bad wrap"))?;
    unb64(&r.recovery_wrap).map_err(|_| bad("bad wrap"))?;
    if tied.as_deref() != Some(r.device_id.as_str()) {
        return Err(bad("device already set up"));
    }
    let tx = db.transaction().await?;
    let n = tx
        .execute(
            "UPDATE devices SET wrap=$3 WHERE id=$1 AND user_id=$2 AND wrap IS NULL
               AND EXISTS (SELECT 1 FROM users WHERE id=$2 AND status='pending')",
            &[&r.device_id, &user, &r.device_wrap],
        )
        .await?;
    if n != 1 {
        // An identical repeat, from a device that did not hear the answer, gets the same answer
        // (SPEC §7 item 10). Anything else is refused.
        let repeat = tx
            .query_opt(
                "SELECT 1 FROM devices d JOIN users u ON u.id=d.user_id
                   WHERE d.id=$1 AND d.user_id=$2 AND d.wrap=$3 AND u.recovery_wrap=$4 AND u.status!='pending'",
                &[&r.device_id, &user, &r.device_wrap, &r.recovery_wrap],
            )
            .await?;
        return match repeat {
            Some(_) => Ok(Json(json!({ "ok": true }))),
            None => Err(bad("device already set up")),
        };
    }
    let mut account = g
        .user_in(&tx, &user)
        .await?
        .filter(|u| u.status == "pending")
        .ok_or_else(|| bad("device already set up"))?;
    account.status = "active".into();
    g.put_user(&tx, &account).await?;
    tx.execute(
        "UPDATE users SET recovery_wrap=$2 WHERE id=$1",
        &[&user, &r.recovery_wrap],
    )
    .await?;
    // A claim is finished: the account is no longer an import (SPEC §7.4).
    let claimed: Option<String> = match tx
        .query_opt("DELETE FROM imports WHERE id=$1 RETURNING pw", &[&user])
        .await?
    {
        Some(r) => Some(g.open_pw("imports", &user, r.get(0))?),
        None => None,
    };
    let device_name: String = tx
        .query_one(
            "SELECT name FROM devices WHERE user_id=$1 AND id=$2",
            &[&user, &r.device_id],
        )
        .await?
        .get(0);
    g.log_in(
        &tx,
        &user,
        "account_created",
        "info",
        json!({ "device": r.device_id, "device_name": device_name, "claimed": claimed.is_some() }),
    )
    .await?;
    // Started before the commit, so it runs even if this request ends right after it (it
    // waits for the database, so it sees the committed rows).
    if let Some(pw) = claimed {
        g.in_background(move |g| async move { g.dummy_after_removal(&pw).await });
    }
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}
