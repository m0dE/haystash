//! Extra wraps of an account's keys beside the recovery code (`docs/db/SPEC.md` §7 items 18 and
//! 19): passkeys (opened by a passkey's PRF output) and the Keeper wrap (opened by the Keeper's
//! secret, off unless the gate is started with [`crate::GateOptions::keeper`]).
//!
//! Each wrap is stored with the gate's half, sealed as the recovery secret is (under the context
//! `{user}/wrap`, so a recovery ticket is never a wrap ticket nor the other way round). Adding or
//! removing one needs a session that belongs to a device, and adding one a `wrap` claim signed by
//! the user's key; opening one releases the gate's half to any live session of the account,
//! under the same daily budget as `/recover`.

use crate::custody::check_wrap_add;
use crate::{
    bad, device_session_in, forbidden, not_found, parse_body, recovery_budget_in,
    session_in, unauthorized, ApiError, ApiResult, Gate, G,
};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::custody::WrapProof;
use haystash_core::encoding::{b64, unb64};
use haystash_core::{crypto, hlc::now_ms};
use crate::integrity::F;
use crate::store::{DbResult, GenericClient};
use serde::Deserialize;
use serde_json::{json, Value};

pub(crate) const PASSKEY_EXISTS: &str = "this passkey is already recorded for this account";
pub(crate) const TOO_MANY_PASSKEYS: &str = "an account can hold at most 10 passkeys";
pub(crate) const NO_SUCH_PASSKEY: &str = "no such passkey";
pub(crate) const KEEPER_OFF: &str = "the Keeper is turned off on this platform";
pub(crate) const KEEPER_NOT_SET: &str = "no Keeper wrap is set for this account";

/// Passkeys one account may hold.
const MAX_PASSKEYS: i64 = 10;
/// The longest credential id accepted, in characters.
const MAX_CREDENTIAL_CHARS: usize = 1400;
/// The longest wrap name, in bytes.
const MAX_NAME_BYTES: usize = 80;

const PASSKEY: &str = "passkey";
const KEEPER: &str = "keeper";

/// The sealing context of a wrap's gate half: one per user, apart from the recovery secret's.
pub(crate) fn context(user: &str) -> String {
    format!("{user}/wrap")
}

/// The fields of a wrap row its MAC covers (`integrity`): whose it is and which it is. (The
/// row's `id` is not among them: a Keeper wrap set again keeps its first id.)
pub(crate) fn wrap_fields<'a>(user: &'a str, kind: &'a str, reference: &'a str) -> [F<'a>; 3] {
    [F::S(user), F::S(kind), F::S(reference)]
}

/// A WebAuthn credential id as base64url text: 1 to 1400 characters of `A-Z a-z 0-9 - _`.
fn valid_credential(id: &str) -> bool {
    (1..=MAX_CREDENTIAL_CHARS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn keeper_on(g: &Gate) -> ApiResult<()> {
    if g.keeper {
        Ok(())
    } else {
        Err(forbidden(KEEPER_OFF))
    }
}

/// `POST /wraps/new`: a fresh gate half and the gate's sealed copy of it bound to this user, as
/// `/recovery/new` gives. Nothing is recorded until the wrap comes back with its ticket.
pub(crate) async fn new_half(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = device_session_in(&g, &*g.db().await?, &h).await?;
    let secret = crypto::random::<32>();
    let ticket = g.enc_secret(&context(&s.user), &secret);
    Ok(Json(
        json!({ "gate_secret": b64(&secret), "ticket": b64(&ticket) }),
    ))
}

#[derive(Deserialize)]
pub(crate) struct AddReq {
    /// A `wrap` claim by the *user* key.
    proof: Claim,
}

/// The checked claim of a request to record a wrap of `kind`, and the gate half its ticket holds
/// (still sealed, as stored). A refused claim is logged as `wrap_denied`.
async fn checked_add(
    g: &Gate,
    db: &impl GenericClient,
    user: &str,
    kind: &str,
    proof: &Claim,
) -> ApiResult<(WrapProof, Vec<u8>)> {
    let user_pub = g.sign_pub_in(db, user).await?;
    let p = check_wrap_add(&user_pub, user, kind, proof, now_ms())
        .filter(|p| kind != KEEPER || p.r#ref.is_empty());
    let Some(p) = p else {
        g.log_in(
            db,
            user,
            "wrap_denied",
            "high",
            json!({ "kind": kind, "reason": "invalid proof of key possession" }),
        )
        .await?;
        return Err(forbidden(
            "only a device holding your keys can add a way to open them",
        ));
    };
    let ticket = unb64(&p.ticket).map_err(|_| bad("bad ticket"))?;
    // The ticket must be a half this gate sealed for this user's wraps (`/wraps/new`).
    g.dec_secret(&context(user), &ticket)
        .map_err(|_| bad("bad ticket"))?;
    Ok((p, ticket))
}

/// The account may record wraps: it finished signing up and is not closed.
async fn active(db: &impl GenericClient, user: &str) -> ApiResult<()> {
    db.query_opt(
        "SELECT 1 FROM users WHERE id=$1 AND status='active'",
        &[&user],
    )
    .await?
    .map(|_| ())
    .ok_or_else(|| forbidden("this account can't add a way to open its keys"))
}

/// `POST /passkeys {proof}`: record a passkey wrap. `201 {id}`.
pub(crate) async fn add_passkey(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<AddReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let mut db = g.db().await?;
    let s = device_session_in(&g, &*db, &h).await?;
    let (p, ticket) = checked_add(&g, &*db, &s.user, PASSKEY, &r.proof).await?;
    if !valid_credential(&p.r#ref) {
        return Err(bad(
            "a passkey id must be 1 to 1400 characters of base64url",
        ));
    }
    let name = p.name.trim();
    if name.is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(bad("a passkey name must be 1 to 80 bytes"));
    }
    active(&*db, &s.user).await?;
    let tx = db.transaction().await?;
    let exists = tx
        .query_opt(
            "SELECT 1 FROM wraps WHERE user_id=$1 AND kind=$2 AND ref=$3",
            &[&s.user, &PASSKEY, &p.r#ref],
        )
        .await?;
    if exists.is_some() {
        return Err(ApiError(StatusCode::CONFLICT, PASSKEY_EXISTS.into()));
    }
    let held: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM wraps WHERE user_id=$1 AND kind=$2",
            &[&s.user, &PASSKEY],
        )
        .await?
        .get(0);
    if held >= MAX_PASSKEYS {
        return Err(bad(TOO_MANY_PASSKEYS));
    }
    tx.execute(
        "INSERT INTO wraps(id, user_id, kind, ref, name, wrap, secret, created, mac) VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        &[&crate::new_id("w"), &s.user, &PASSKEY, &p.r#ref, &name, &p.wrap, &ticket, &(now_ms() as i64),
          &g.row_mac("wraps", &wrap_fields(&s.user, PASSKEY, &p.r#ref))],
    )
    .await?;
    g.log_in(
        &tx,
        &s.user,
        "passkey_added",
        "medium",
        json!({ "passkey": p.r#ref, "name": name }),
    )
    .await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(json!({ "id": p.r#ref }))))
}

/// `GET /passkeys`: the account's passkeys, oldest first.
pub(crate) async fn list_passkeys(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = g.session(&h).await?;
    let db = g.db().await?;
    let passkeys: Vec<Value> = db
        .query(
            "SELECT ref, name, created, last_used FROM wraps WHERE user_id=$1 AND kind=$2 ORDER BY created, ref",
            &[&s.user, &PASSKEY],
        )
        .await?
        .iter()
        .map(|r| {
            json!({ "id": r.get::<_, String>(0), "name": r.get::<_, String>(1),
                    "created": r.get::<_, i64>(2), "last_used": r.get::<_, Option<i64>>(3) })
        })
        .collect();
    Ok(Json(json!({ "passkeys": passkeys })))
}

/// Release the wrap of `kind`/`reference` of the session's own account, with the gate's half:
/// under the recovery budget, setting `last_used`, logged as `event`. `None` when there is no
/// such wrap (nothing is counted).
async fn open_wrap(
    g: &Gate,
    h: &HeaderMap,
    kind: &str,
    reference: &str,
    event: &str,
    detail: Value,
) -> ApiResult<Option<Json<Value>>> {
    let hash = g.session_hash(h).ok_or_else(|| unauthorized("sign in required"))?;
    // The session, the budget and the release under one hold of the lock (see `unlock`).
    let mut db = g.db().await?;
    let (s, _) = session_in(g, &*db, &hash).await?;
    recovery_budget_in(g, &*db, &s.user).await?;
    let row = db
        .query_opt(
            "SELECT id, wrap, secret, mac FROM wraps WHERE user_id=$1 AND kind=$2 AND ref=$3",
            &[&s.user, &kind, &reference],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let (id, wrap, secret): (String, String, Vec<u8>) = (row.get(0), row.get(1), row.get(2));
    let mac: Option<Vec<u8>> = row.get(3);
    g.check_row(
        "wraps",
        &id,
        &wrap_fields(&s.user, kind, reference),
        mac.as_deref(),
    )?;
    let half = g.dec_secret(&context(&s.user), &secret)?;
    let tx = db.transaction().await?;
    tx.execute(
        "UPDATE wraps SET last_used=$2 WHERE id=$1",
        &[&id, &(now_ms() as i64)],
    )
    .await?;
    g.log_in(&tx, &s.user, event, "medium", detail).await?;
    tx.commit().await?;
    Ok(Some(Json(
        json!({ "gate_secret": b64(&half), "wrap": wrap }),
    )))
}

#[derive(Deserialize)]
pub(crate) struct OpenReq {
    id: String,
}

/// `POST /passkeys/open {id}`: the passkey's wrap and the gate's half.
pub(crate) async fn open_passkey(
    State(g): G,
    h: HeaderMap,
    Json(r): Json<OpenReq>,
) -> ApiResult<Json<Value>> {
    open_wrap(
        &g,
        &h,
        PASSKEY,
        &r.id,
        "passkey_recovery_started",
        json!({ "passkey": r.id }),
    )
    .await?
    .ok_or_else(|| not_found(NO_SUCH_PASSKEY))
}

/// Remove the wrap of `kind`/`reference` from the account of a device's session; whether there
/// was one. Logged as `event` when there was.
async fn remove_wrap(
    g: &Gate,
    h: &HeaderMap,
    kind: &str,
    reference: &str,
    event: &str,
    detail: Value,
) -> ApiResult<bool> {
    let mut db = g.db().await?;
    let s = device_session_in(g, &*db, h).await?;
    let tx = db.transaction().await?;
    let n = tx
        .execute(
            "DELETE FROM wraps WHERE user_id=$1 AND kind=$2 AND ref=$3",
            &[&s.user, &kind, &reference],
        )
        .await?;
    if n == 0 {
        return Ok(false);
    }
    g.log_in(&tx, &s.user, event, "medium", detail).await?;
    tx.commit().await?;
    Ok(true)
}

/// `DELETE /passkeys/{id}`.
pub(crate) async fn remove_passkey(
    State(g): G,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    if !remove_wrap(
        &g,
        &h,
        PASSKEY,
        &id,
        "passkey_removed",
        json!({ "passkey": id }),
    )
    .await?
    {
        return Err(not_found(NO_SUCH_PASSKEY));
    }
    Ok(Json(json!({ "ok": true })))
}

/// `GET /keeper`: `{set}`.
pub(crate) async fn keeper_status(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    keeper_on(&g)?;
    let s = g.session(&h).await?;
    let db = g.db().await?;
    Ok(Json(json!({ "set": keeper_set_in(&*db, &s.user).await? })))
}

/// Does `user` hold a Keeper wrap?
pub(crate) async fn keeper_set_in(db: &impl GenericClient, user: &str) -> DbResult<bool> {
    Ok(db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM wraps WHERE user_id=$1 AND kind=$2)",
            &[&user, &KEEPER],
        )
        .await?
        .get(0))
}

/// How many passkeys `user` holds.
pub(crate) async fn passkeys_in(db: &impl GenericClient, user: &str) -> DbResult<i64> {
    Ok(db
        .query_one(
            "SELECT COUNT(*) FROM wraps WHERE user_id=$1 AND kind=$2",
            &[&user, &PASSKEY],
        )
        .await?
        .get(0))
}

/// `PUT /keeper {proof}`: set the Keeper wrap, replacing the one before. The body is read after
/// the setting is checked, so a gate with the Keeper off answers `keeper_off` to anything.
pub(crate) async fn set_keeper(State(g): G, h: HeaderMap, body: Bytes) -> ApiResult<Json<Value>> {
    keeper_on(&g)?;
    let mut db = g.db().await?;
    let s = device_session_in(&g, &*db, &h).await?;
    let r: AddReq = parse_body(&body)?;
    let (p, ticket) = checked_add(&g, &*db, &s.user, KEEPER, &r.proof).await?;
    let name = p.name.trim();
    if name.len() > MAX_NAME_BYTES {
        return Err(bad("a Keeper wrap's name must be at most 80 bytes"));
    }
    active(&*db, &s.user).await?;
    let tx = db.transaction().await?;
    tx.execute(
        "INSERT INTO wraps(id, user_id, kind, ref, name, wrap, secret, created, mac) VALUES($1, $2, $3, '', $4, $5, $6, $7, $8)
         ON CONFLICT(user_id, kind, ref) DO UPDATE SET name=excluded.name, wrap=excluded.wrap, secret=excluded.secret,
           created=excluded.created, last_used=NULL, mac=excluded.mac",
        &[&crate::new_id("w"), &s.user, &KEEPER, &name, &p.wrap, &ticket, &(now_ms() as i64),
          &g.row_mac("wraps", &wrap_fields(&s.user, KEEPER, ""))],
    )
    .await?;
    g.log_in(&tx, &s.user, "keeper_set", "medium", json!({})).await?;
    tx.commit().await?;
    Ok(Json(json!({ "ok": true })))
}

/// `POST /keeper/open`: the Keeper wrap and the gate's half.
pub(crate) async fn open_keeper(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    keeper_on(&g)?;
    open_wrap(&g, &h, KEEPER, "", "keeper_recovery_started", json!({}))
        .await?
        .ok_or_else(|| not_found(KEEPER_NOT_SET))
}

/// `DELETE /keeper`.
pub(crate) async fn remove_keeper(State(g): G, h: HeaderMap) -> ApiResult<Json<Value>> {
    keeper_on(&g)?;
    if !remove_wrap(&g, &h, KEEPER, "", "keeper_removed", json!({})).await? {
        return Err(not_found(KEEPER_NOT_SET));
    }
    Ok(Json(json!({ "ok": true })))
}
