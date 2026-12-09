//! Sign-in by the app through one-time tickets (`docs/db/SPEC.md` §7 item 17).
//!
//! An app with its own sign-in has its backend mint a ticket for a user it signed in itself
//! ([`Gate::mint_ticket`]); the device redeems it at `/ticket`. A ticket says who the user is and
//! nothing more: an account that has keys gets an ordinary session that belongs to no device yet
//! (as after `/login`), and an account without keys gets a one-time enrolment pass for `/enroll`,
//! which sets up its first device exactly as `/signup` does. No session ever exists for an
//! account without keys.
//!
//! Tickets and passes are 256 random bits; only their keyed hash is stored (`integrity`), and
//! each is consumed by the one statement that reads it, so two redemptions of one ticket cannot
//! both succeed.

use crate::error::{bad, conflict, too_many, unauthorized, ApiResult};
use crate::http::G;
use crate::imports::{self, account_state_in, no_email};
use crate::integrity::F;
use crate::rows::{USER_COLS, USER_COLS_LEN};
use crate::sessions::account_closed;
use crate::signup::{check_new_keys, discard_unfinished, valid_email, NewKeys, SignupDevice};
use crate::store::{DbResult, GenericClient};
use crate::{AccountState, Gate};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use haystash_core::claim::Claim;
use haystash_core::encoding::b64;
use haystash_core::{crypto, hlc::now_ms};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;

/// How long a sign-in ticket is good for, in seconds.
const SIGNIN_SECONDS: u64 = 60;

/// How long an enrolment pass is good for.
const ENROLL_MS: u64 = 5 * 60_000;

/// Unused sign-in tickets kept per user; minting another drops the oldest.
const UNUSED_PER_USER: i64 = 5;

/// Ticket redemptions and enrolments one client address may make per minute (together).
pub(crate) const TICKET_REDEMPTIONS_PER_MINUTE: f64 = 30.0;

/// The `kind` of a ticket row.
const SIGNIN: &str = "signin";
const ENROLL: &str = "enroll";

/// The one answer for a ticket that is unknown, used, expired or malformed, or whose account was
/// deleted.
const NOT_VALID: &str = "this ticket is not valid";
const PASS_NOT_VALID: &str = "this enrolment pass is not valid";

/// A one-time sign-in ticket, for the app's backend to hand to its user's device.
pub struct Ticket {
    pub ticket: String,
    /// Seconds: 60.
    pub expires_in: u64,
}

impl std::fmt::Debug for Ticket {
    /// Never shows the ticket itself.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket")
            .field("ticket", &"<secret>")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Why a ticket was not minted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MintError {
    /// Not `[A-Za-z0-9_-]{1,64}`.
    InvalidId,
    Suspended,
    /// The user or import was deleted (ids are not reused).
    Deleted,
    /// The gate's database failed (logged).
    Internal,
}

impl std::fmt::Display for MintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            MintError::InvalidId => "invalid user id",
            MintError::Suspended => "this user is suspended",
            MintError::Deleted => "this user was deleted",
            MintError::Internal => "the Key Gate could not mint a ticket",
        })
    }
}

impl std::error::Error for MintError {}

/// A new ticket or pass: what the device is given, and the keyed hash that is stored.
fn new_secret(g: &Gate) -> (String, Vec<u8>) {
    let secret = b64(&crypto::random::<32>());
    let hash = g.token_hash(&secret);
    (secret, hash)
}

/// The fields of a `tickets` row its MAC covers (`integrity`).
fn ticket_fields<'a>(hash: &'a [u8], user: &'a str, kind: &'a str, expires: i64) -> [F<'a>; 4] {
    [F::B(hash), F::S(user), F::S(kind), F::I(expires)]
}

pub(crate) fn ticket_mac(g: &Gate, hash: &[u8], user: &str, kind: &str, expires: i64) -> Vec<u8> {
    g.row_mac("tickets", &ticket_fields(hash, user, kind, expires))
}

/// Store a ticket or pass of `kind` for `user`, good for `lifetime_ms`.
async fn store(
    g: &Gate,
    db: &impl GenericClient,
    hash: &[u8],
    user: &str,
    kind: &str,
    lifetime_ms: u64,
) -> DbResult<()> {
    let now = now_ms();
    let expires = (now + lifetime_ms) as i64;
    db.execute(
        "INSERT INTO tickets(hash, user_id, kind, expires, created, mac) VALUES($1, $2, $3, $4, $5, $6)",
        &[&hash, &user, &kind, &expires, &(now as i64), &ticket_mac(g, hash, user, kind, expires)],
    )
    .await?;
    Ok(())
}

/// Consume a live ticket of `kind`: the one statement that finds it also deletes it. Its row is
/// checked before it is used.
async fn consume(
    g: &Gate,
    db: &impl GenericClient,
    secret: &str,
    kind: &str,
) -> DbResult<Option<String>> {
    let hash = g.token_hash(secret);
    let Some(r) = db
        .query_opt(
            "DELETE FROM tickets WHERE hash=$1 AND kind=$2 AND expires>$3 RETURNING user_id, expires, mac",
            &[&hash, &kind, &(now_ms() as i64)],
        )
        .await?
    else {
        return Ok(None);
    };
    let (user, expires, mac): (String, i64, Option<Vec<u8>>) = (r.get(0), r.get(1), r.get(2));
    g.check_row(
        "tickets",
        &user,
        &ticket_fields(&hash, &user, kind, expires),
        mac.as_deref(),
    )?;
    Ok(Some(user))
}

/// Does `id` have a password: a users or imports row whose `pw` is not `''`? A deleted
/// account's `'!'` counts, so a mint never takes its email.
async fn has_password(db: &impl GenericClient, id: &str) -> DbResult<bool> {
    Ok(db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND pw!='')
                 OR EXISTS(SELECT 1 FROM imports WHERE id=$1 AND pw!='')",
            &[&id],
        )
        .await?
        .get(0))
}

/// SPEC §7 item 17, "Email and name are for display only": an account without a password takes
/// the email and name a mint gives. The email is taken from other accounts without a password
/// (they fall back to `id:<id>`), never from one with a password, in which case it stays as it
/// was. The caller has checked that `id` has no password.
async fn show(
    db: &impl GenericClient,
    id: &str,
    email: Option<&str>,
    name: Option<&str>,
) -> DbResult<()> {
    if let Some(email) = email {
        let holders: Vec<String> = db
            .query(
                "SELECT id FROM users WHERE email=$1 AND id!=$2
                 UNION SELECT id FROM imports WHERE email=$1 AND id!=$2",
                &[&email, &id],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let mut free = true;
        for holder in &holders {
            free &= !has_password(db, holder).await?;
        }
        if free {
            for holder in &holders {
                for table in ["users", "imports"] {
                    db.execute(
                        &format!("UPDATE {table} SET email=$3 WHERE id=$1 AND email=$2"),
                        &[holder, &email, &no_email(holder)],
                    )
                    .await?;
                }
            }
            db.execute("UPDATE users SET email=$2 WHERE id=$1", &[&id, &email])
                .await?;
            db.execute("UPDATE imports SET email=$2 WHERE id=$1", &[&id, &email])
                .await?;
        }
    }
    if let Some(name) = name {
        db.execute("UPDATE users SET name=$2 WHERE id=$1", &[&id, &name])
            .await?;
        db.execute("UPDATE imports SET name=$2 WHERE id=$1", &[&id, &name])
            .await?;
    }
    Ok(())
}

/// A display name as a mint or enrolment gives it: trimmed, 1 to 80 bytes, else none.
fn display_name(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|n| (1..=80).contains(&n.len()))
}

impl Gate {
    /// SPEC §7 item 17 "Mint" and "Email and name are for display only". A ticket for `id`, good
    /// for 60 seconds and one use. An id the gate has never seen is recorded as a user without
    /// keys (an import without a password). `email` is trimmed and lower-cased and must be a
    /// valid email, and `name` 1 to 80 bytes once trimmed; otherwise each is ignored. Neither
    /// ever makes a mint fail.
    pub async fn mint_ticket(
        &self,
        id: &str,
        email: Option<&str>,
        name: Option<&str>,
    ) -> Result<Ticket, MintError> {
        if !imports::valid_id(id) {
            return Err(MintError::InvalidId);
        }
        // Text with a NUL character cannot be stored; like any other unusable value, ignored.
        let email = email
            .map(|e| e.trim().to_lowercase())
            .filter(|e| valid_email(e) && !e.contains('\0'));
        let name = display_name(name).filter(|n| !n.contains('\0'));
        let (ticket, hash) = new_secret(self);
        let minted = mint_in(self, id, email.as_deref(), name, &hash).await;
        match minted {
            Ok(Ok(())) => Ok(Ticket {
                ticket,
                expires_in: SIGNIN_SECONDS,
            }),
            Ok(Err(refused)) => Err(refused),
            Err(e) => {
                tracing::warn!("minting a sign-in ticket failed: {e}");
                Err(MintError::Internal)
            }
        }
    }
}

/// [`Gate::mint_ticket`] in one transaction, committed only when a ticket is stored.
async fn mint_in(
    g: &Gate,
    id: &str,
    email: Option<&str>,
    name: Option<&str>,
    hash: &[u8],
) -> DbResult<Result<(), MintError>> {
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    let now = now_ms() as i64;
    match account_state_in(g, &tx, id).await? {
        AccountState::Suspended => return Ok(Err(MintError::Suspended)),
        AccountState::Deleted => return Ok(Err(MintError::Deleted)),
        AccountState::Unknown => {
            tx.execute(
                "INSERT INTO imports(id, email, name, pw, created) VALUES($1, $2, NULL, '', $3)",
                &[&id, &no_email(id), &now],
            )
            .await?;
        }
        AccountState::Active | AccountState::Pending | AccountState::Imported => {}
    }
    if !has_password(&tx, id).await? {
        show(&tx, id, email, name).await?;
    }
    tx.execute("DELETE FROM tickets WHERE expires<=$1", &[&now])
        .await?;
    store(g, &tx, hash, id, SIGNIN, SIGNIN_SECONDS * 1000).await?;
    tx.execute(
        "DELETE FROM tickets WHERE user_id=$1 AND kind=$2 AND hash NOT IN
           (SELECT hash FROM tickets WHERE user_id=$1 AND kind=$2 ORDER BY created DESC, n DESC LIMIT $3)",
        &[&id, &SIGNIN, &UNUSED_PER_USER],
    )
    .await?;
    tx.commit().await?;
    Ok(Ok(()))
}

impl Gate {
    /// The per-address budget of `/ticket` and `/enroll` together.
    fn redemption_allowed(
        &self,
        h: &HeaderMap,
        peer: Option<ConnectInfo<SocketAddr>>,
    ) -> ApiResult<()> {
        match self.redemptions.allow(self.client_of(h, peer)) {
            true => Ok(()),
            false => Err(too_many(
                "too many sign-in tickets from this address; try again in a minute",
            )),
        }
    }
}

#[derive(Deserialize)]
struct RedeemReq {
    ticket: String,
}

/// `POST /ticket {ticket}`: `{user_id, enrolled: true, session}` for an account that has keys,
/// `{user_id, enrolled: false, enroll}` for one that has none yet; the same `401` for any
/// ticket that is not valid and for a deleted account; `403` for a suspended one.
pub(crate) async fn redeem(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    g.redemption_allowed(&h, peer)?;
    let ticket = serde_json::from_slice::<RedeemReq>(&body)
        .map_err(|_| unauthorized(NOT_VALID))?
        .ticket;
    let mut db = g.db().await?;
    let tx = db.transaction().await?;
    let Some(user) = consume(&g, &tx, &ticket, SIGNIN).await? else {
        return Err(unauthorized(NOT_VALID));
    };
    let answer = match account_state_in(&g, &tx, &user).await? {
        AccountState::Active => {
            let session = g.new_session(&tx, &user, None).await?;
            Ok(json!({ "user_id": user, "enrolled": true, "session": session }))
        }
        AccountState::Suspended => Err(account_closed("suspended")),
        AccountState::Imported | AccountState::Pending => {
            let (pass, hash) = new_secret(&g);
            store(&g, &tx, &hash, &user, ENROLL, ENROLL_MS).await?;
            Ok(json!({ "user_id": user, "enrolled": false, "enroll": pass }))
        }
        AccountState::Deleted | AccountState::Unknown => Err(unauthorized(NOT_VALID)),
    };
    // The ticket is spent whatever the answer.
    tx.commit().await?;
    answer.map(Json)
}

#[derive(Deserialize)]
struct EnrollReq {
    enroll: String,
    sign_pub: String,
    box_pub: String,
    entry: Claim,
    device: SignupDevice,
    name: Option<String>,
}

/// `POST /enroll {enroll, sign_pub, box_pub, entry, device: {name, key}, name?}`: the first
/// device of an account without keys, with the answer of `/signup`; `/signup/complete` finishes
/// it. The same work as a claim, without a password: the directory entry names the account
/// `id:<user id>`, an unfinished sign-up of the account is discarded, and the account keeps the
/// email and name on record. `401` for a pass that is not valid, `409` for an account that is
/// already set up. A refused enrolment leaves its pass as it was.
pub(crate) async fn enroll(
    State(g): G,
    peer: Option<ConnectInfo<SocketAddr>>,
    h: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    g.redemption_allowed(&h, peer)?;
    let r: EnrollReq =
        serde_json::from_slice(&body).map_err(|_| bad("malformed enrolment request"))?;
    if r.device.name.len() > 80 {
        return Err(bad("name must be 1-80 characters"));
    }
    let mut db = g.db().await?;
    // Every refusal below drops the transaction, so the pass is spent only by a success.
    let tx = db.transaction().await?;
    let user = consume(&g, &tx, &r.enroll, ENROLL)
        .await?
        .ok_or_else(|| unauthorized(PASS_NOT_VALID))?;
    let keys = NewKeys {
        sign_pub: &r.sign_pub,
        box_pub: &r.box_pub,
        entry: &r.entry,
        device: &r.device,
    };
    check_new_keys(&no_email(&user), &keys)?;
    let (email, name) = on_record(&g, &tx, &user).await?;
    let name = name
        .or_else(|| display_name(r.name.as_deref()).map(str::to_string))
        .unwrap_or_else(|| user.clone());
    let answer = g
        .begin_account(&tx, &user, &email, &name, "", &keys)
        .await?;
    tx.commit().await?;
    Ok(Json(answer))
}

/// Make way for the first device of `user`, as a claim does: an unfinished enrolment or claim
/// of the account is discarded; an account already set up, or an ordinary password sign-up in
/// progress, is refused (409). Returns the email and name on record (the import's, else the
/// discarded sign-up's). The email falls back to `id:<user>` if another account now holds it.
async fn on_record(
    g: &Gate,
    db: &impl GenericClient,
    user: &str,
) -> ApiResult<(String, Option<String>)> {
    let row: Option<(String, String, String)> = match db
        .query_opt(
            &format!("SELECT {USER_COLS}, u.email, u.name FROM users u WHERE u.id=$1"),
            &[&user],
        )
        .await?
    {
        Some(r) => Some((
            g.user_from(&r, 0)?.status,
            r.get(USER_COLS_LEN),
            r.get(USER_COLS_LEN + 1),
        )),
        None => None,
    };
    // An ordinary password sign-up in progress (no import behind it) is never discarded.
    let ordinary: bool = db
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND pw!='')
               AND NOT EXISTS(SELECT 1 FROM imports WHERE id=$1)",
            &[&user],
        )
        .await?
        .get(0);
    let mut record = match row {
        Some((status, email, name)) if status == "pending" && !ordinary => {
            discard_unfinished(db, user).await?;
            Some((email, Some(name)))
        }
        Some(_) => return Err(conflict("this account is already set up")),
        None => None,
    };
    let import: Option<(String, Option<String>, bool)> = db
        .query_opt(
            "SELECT email, name, deleted IS NOT NULL FROM imports WHERE id=$1",
            &[&user],
        )
        .await?
        .map(|r| (r.get(0), r.get(1), r.get(2)));
    match import {
        Some((_, _, true)) => return Err(unauthorized(PASS_NOT_VALID)),
        Some((email, name, false)) => {
            let pending_name = record.and_then(|(_, n)| n);
            record = Some((email, name.or(pending_name)));
        }
        None => {}
    }
    let (email, name) = record.ok_or_else(|| unauthorized(PASS_NOT_VALID))?;
    let taken = db
        .query_opt(
            "SELECT 1 FROM users WHERE email=$1 AND id!=$2",
            &[&email, &user],
        )
        .await?;
    let email = match taken {
        Some(_) => no_email(user),
        None => email,
    };
    Ok((email, name))
}
