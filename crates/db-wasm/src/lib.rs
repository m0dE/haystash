//! The device side of Haystash DB (`docs/db/SPEC.md` §3, §8): the account, the manifest the
//! device has accepted, and the locking and opening of rows. JavaScript supplies `fetch`,
//! storage and the query builder.
//!
//! Every decision about what may be sent or trusted is made here: all cryptography; whether a
//! manifest is accepted, and the merge of the state tabs store (`merge_stored`); whether this
//! client is behind that state and must refuse to write or filter (`check_current`); which
//! columns a request may name, what each written row becomes (`lock_rows`), what a read asks
//! for (`read_select`), and which rows are settled under which key (`open_rows`); the approval
//! code, and whether a sealed root is accepted; which session is current and whether an auth
//! call may still install an account (the generation).
//!
//! JavaScript still decides, and a reviewer should check it against the SPEC: when to fetch
//! the manifest and the schema, and how often to retry (a refused `manifest_stale` write or
//! settle is retried once; a stale header gets two refreshes); where values are stored, under
//! which keys, and whether a Web Lock is taken; that a settle is sent only under the session
//! its rows were opened with; which stored factors are offered at sign-in (those kept for the
//! typed email) and the `refused` mark; and the order of auth calls (the `turn` queue, with
//! the generation checked here again before anything is installed).
//!
//! [`Client`] is plain Rust so it can be tested natively against a real Key Gate. The
//! `#[wasm_bindgen]` class in `wasm.rs` is a thin wrapper around it.
//!
//! Errors never carry a value, a password, a recovery code, a session or a key: only codes,
//! table and column names, and the Key Gate's own error sentences.

use haystash_core::claim::Claim;
use haystash_core::locked::{self, ManifestBody, ManifestError, ManifestState};
use haystash_sdk::account::{account_key, ticket_handle, Account, SignIn};
use haystash_sdk::wraps::{self, OneTimeKey};
use haystash_sdk::{DeviceCreds, Error, Pending, Platform, Unconfirmed};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

mod offline;
#[cfg(target_arch = "wasm32")]
mod wasm;

/// An error with a stable `code` the app can branch on. `status` is the HTTP status that caused
/// it, or 0 when it was found on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbError {
    pub code: &'static str,
    pub message: String,
    pub status: u16,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

fn cancelled() -> DbError {
    local(
        "cancelled",
        "another sign-in, sign-up or sign-out on this device started meanwhile",
    )
}

/// A sign-up or claim whose last step could not be confirmed (SPEC §7 item 10).
fn unconfirmed() -> DbError {
    local(
        "unconfirmed",
        "the server did not confirm the new account: show the recovery code now (it cannot be shown again), then sign in with the same email and password; if that sign-in is refused, sign up again",
    )
}

fn keeper_unconfigured() -> DbError {
    local(
        "keeper_unconfigured",
        "this client has no Keeper: pass createClient(url, { keeper: { url } })",
    )
}

fn local(code: &'static str, message: impl Into<String>) -> DbError {
    DbError {
        code,
        message: message.into(),
        status: 0,
    }
}

/// One code per device rule (§3.1, L5).
fn manifest_error(e: ManifestError) -> DbError {
    let code = match e {
        ManifestError::BadSignature => "manifest_bad_signature",
        ManifestError::GateKeyChanged => "manifest_gate_key_changed",
        ManifestError::WrongProject => "manifest_wrong_project",
        ManifestError::Rollback => "manifest_rollback",
        ManifestError::Downgrade { .. } => "manifest_downgrade",
        ManifestError::PinMissing { .. } => "manifest_pin_missing",
        ManifestError::Malformed => "manifest_malformed",
        ManifestError::StateBackwards { .. } => "manifest_state_backwards",
        ManifestError::Equivocation => "manifest_equivocation",
    };
    local(
        code,
        format!("Refusing the server's list of locked columns: {e}. Nothing more is sent or read until the app is reloaded with a valid one."),
    )
}

/// A Key Gate failure. `other` names a failure found on this device. The gate's own codes (§7
/// item 12) come first: a session that has ended is `unauthorized`, as from `/v1` (§8).
fn gate_error(e: Error, other: &'static str) -> DbError {
    match e {
        Error::Api(status, message, code) => DbError {
            code: match (code.as_deref(), status) {
                (Some("session_expired"), _) => "unauthorized",
                (Some("email_taken"), _) => "email_taken",
                (Some("device_revoked"), _) => "device_revoked",
                (Some("device_incomplete"), _) => "device_incomplete",
                (Some("passkey_exists"), _) => "passkey_exists",
                (Some("too_many_passkeys"), _) => "too_many_passkeys",
                (Some("no_such_passkey"), _) => "no_passkey",
                (Some("keeper_off"), _) => "keeper_off",
                (Some("keeper_not_set"), _) => "keeper_not_set",
                (_, 400) => "bad_request",
                (_, 401) => "invalid_credentials",
                (_, 403) => "forbidden",
                (_, 404) => "not_found",
                (_, 409) => "conflict",
                (_, 429) => "too_many_attempts",
                _ => "gate_error",
            },
            message,
            status,
        },
        Error::Network(_) => local("network", "could not reach the server"),
        Error::Protocol(m) => local(other, m),
        Error::Core(e) => local(other, e.to_string()),
        Error::Unconfirmed(_) => unconfirmed(),
        Error::SignUpRefused => local(
            "sign_up_refused",
            "the server answered the sign-up with an account this device already holds factors for: refused, and nothing was stored",
        ),
        Error::ClaimRefused => local(
            "claim_refused",
            "the server asks to create this account again, but this device holds its factors: refused, and they are kept",
        ),
        Error::WrongUser => local(
            "wrong_user",
            "the server answered the ticket for another user than the one signing in: refused, and nobody was signed in",
        ),
        Error::Coded(code, message) => local(code, message),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct User {
    pub id: String,
    /// The email the account is kept under; for an account that signs in with tickets, its
    /// handle `id:<user id>`, which JavaScript sees as `null` (§8: the app knows the email).
    #[serde(serialize_with = "shown_email")]
    pub email: String,
}

fn shown_email<S: Serializer>(email: &str, s: S) -> Result<S::Ok, S::Error> {
    match email.starts_with("id:") {
        true => s.serialize_none(),
        false => s.serialize_str(email),
    }
}

/// What a new recovery code is authorised with.
enum Reauth {
    Password(String),
    /// A fresh ticket, for an account that signs in with tickets.
    Ticket(String),
}

/// This device is enrolled. `creds` are the device's own factors, for the app's encrypted
/// storage; `recovery_code` is shown to the user once (sign-up, or the first sign-in of an
/// imported user).
///
/// `cancelled`: a sign-out came while this call was on its way (or someone was signed in by
/// then), so its account was not installed. The device is still enrolled (keep `creds`), and a
/// recovery code must still be shown.
///
/// `unconfirmed`: a sign-up or claim whose last step could not be confirmed (SPEC §7 item 10).
/// Nobody was signed in. Keep `creds` and show the recovery code; the person then signs in.
///
/// `replaces`: these factors may replace factors already stored for this email. Only a
/// completed recovery or approval, or a sign-up the app asked for, may (§8, "A server's word
/// alone never deletes a device's factors"); otherwise `creds` are stored only where none are.
/// Factors replaced are never deleted: the caller sets them aside (the five most recent),
/// and offers them again at sign-in ([`sign_in_kept`](Client::sign_in_kept)).
pub struct Enrolled {
    pub user: User,
    pub creds: DeviceCreds,
    pub recovery_code: Option<String>,
    pub cancelled: bool,
    pub unconfirmed: Option<DbError>,
    pub replaces: bool,
}

pub enum SignInOutcome {
    SignedIn(Enrolled),
    /// The password was right but this device is not enrolled: recover or request approval.
    /// `refused`: factors were given for this email and the server refused them (said the
    /// device is revoked, or named another user). They are the server's word alone, so the
    /// caller keeps them, marked refused, until recovery or approval completes (§8).
    /// `has_passkey`, `has_keeper`: the account has a passkey, or a Keeper wrap, to recover
    /// with (each `false` when the gate could not say).
    NewDevice {
        user: User,
        refused: bool,
        has_passkey: bool,
        has_keeper: bool,
    },
    /// A claim whose last step could not be confirmed: nobody is signed in (see [`Enrolled`]).
    Unconfirmed(Enrolled),
}

/// Rows as the app sees them, and the settle request to send (§2.5): for each row with cells
/// to settle, its primary key's value as the server sent it (taken before anything was opened)
/// and the Device cells. JavaScript posts `settle` exactly as it is.
pub struct Opened {
    pub rows: Vec<Value>,
    pub settle: Vec<(Value, Map<String, Value>)>,
    /// A primary key this client asked for on its own (see [`Client::read_select`]) and so
    /// removed from `rows`; remove it from anything else shown to the app too.
    pub hidden: Option<String>,
}

/// What [`Client::merge_stored`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Merged {
    /// This client knows more than what is stored: store its state.
    pub write: bool,
    /// The merged state is newer than this client's manifest: fetch the manifest first.
    pub ahead: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// The app's `gateKey` option: trusted over any key the server offers.
    pub gate_key: Option<String>,
    /// The app's `pinned` option: `"table.column"` that must be listed and not dropped.
    pub pins: Vec<String>,
    pub device_name: String,
    /// The app's `keeper.url` option (SPEC §8, §13): where the Keeper is. From the app's code,
    /// never from the server; without it every Keeper call is `keeper_unconfigured`.
    pub keeper_url: Option<String>,
}

/// What `navigator.credentials` needs from Rust for a passkey (SPEC §8): the fixed PRF salt, and
/// a random challenge (checked by nobody: the passkey is a source of key material here, not a
/// sign-in).
pub struct PasskeyParams {
    pub salt: [u8; 32],
    pub challenge: [u8; 32],
}

/// A stored manifest state must be one a device could have written: once anything was
/// accepted it has a gate key, and once a signed manifest was accepted it has a project.
pub fn check_state(state: &ManifestState) -> Result<(), DbError> {
    let signed = state.version > 0 || !state.seen.is_empty();
    if (signed && (state.gate_key.is_none() || state.project.is_none()))
        || (state.project.is_some() && !signed)
    {
        return Err(local(
            "storage_unreadable",
            "the stored list of locked columns is not valid",
        ));
    }
    Ok(())
}

/// The app's `pinned` option: each entry `"table.column"`.
pub fn check_pins(pins: &[String]) -> Result<(), DbError> {
    match pins.iter().find(|p| {
        !p.split_once('.')
            .is_some_and(|(t, c)| !t.is_empty() && !c.is_empty() && !c.contains('.'))
    }) {
        Some(p) => Err(local(
            "bad_pin",
            format!("pinned: {p:?} is not \"table.column\""),
        )),
        None => Ok(()),
    }
}

/// `GET /v1/manifest` (§6.2).
#[derive(Deserialize)]
struct ManifestResponse {
    gate_key: String,
    claim: Option<Claim>,
}

/// Where the session of an account about to be installed came from.
#[derive(Clone, Copy)]
enum Source {
    /// This call created it (sign-up, sign-in): a cancelled call ends it.
    Created,
    /// It was given to this call (resume): a cancelled call leaves it alone.
    Given,
    /// It is the session of the new-device sign-in with this id (recover, approval), which
    /// must still be the current one. A cancelled call leaves it alone.
    NewDevice(u32),
}

/// A sign-in that found this device not enrolled.
#[derive(Clone)]
struct NewDevice {
    /// Tells this sign-in apart from a later one, so an approval polls only its own.
    id: u32,
    user_id: String,
    email: String,
    session: String,
    pending: Option<Rc<Pending>>,
    /// The account's passkey credential ids as listed when this sign-in was answered (checked
    /// and capped: [`wraps::credential_ids`]), so `usePasskey` prompts with no request first.
    passkeys: Vec<String>,
}

/// The signed-in user's passkey credential ids as last listed: what `addPasskey` excludes, with
/// no request between the click and the prompt (§8). Cleared at sign-out and whenever another
/// user is installed.
struct KnownPasskeys {
    user: String,
    ids: Vec<String>,
}

struct Inner {
    platform: Platform,
    opts: Options,
    state: ManifestState,
    /// The accepted manifest; version 0 with no columns until the first column is locked.
    manifest: ManifestBody,
    account: Option<Rc<Account>>,
    new_device: Option<NewDevice>,
    /// Set by the first refused manifest; returned by every call after (§3.1).
    poisoned: Option<DbError>,
    /// Bumped by `sign_out`. Every auth call names the generation it was made in; one made
    /// before a sign-out is cancelled and installs nothing (§8, "Order of auth calls"). The
    /// JavaScript client also runs auth calls one at a time; this is the backstop.
    generation: u32,
    /// The id of the last new-device sign-in.
    sign_ins: u32,
    /// Each table's primary key as `GET /v1/schema` named it (`None`: it has none). Only ever
    /// used to name a row to settle, and refused when it is a manifest column (§2.5).
    pks: BTreeMap<String, Option<String>>,
    /// The one-time key of the last `keeper_nonce`, for the next `set_keeper` or `use_keeper`;
    /// dropped by its success, and kept otherwise until replaced or the app signs out (a sign-in
    /// in between keeps it: the app gets its id token before it signs in).
    one_time: Option<Rc<OneTimeKey>>,
    known: Option<KnownPasskeys>,
    /// Bumped by every change to `known`, so a listing that was already on its way when
    /// another change came does not overwrite it.
    known_epoch: u32,
    /// The local copy of offline tables open on this device, if any (`offline.rs`).
    local: Option<offline::Local>,
}

impl Inner {
    /// Forget the known passkey ids, and drop any listing still on its way.
    fn forget_passkeys(&mut self) {
        self.known = None;
        self.known_epoch = self.known_epoch.wrapping_add(1);
    }

    /// Not refused.
    fn check(&self) -> Result<(), DbError> {
        match &self.poisoned {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// Not refused, and holding a manifest that covers everything this device has seen: its
    /// version, and every column in at least the furthest state seen (another tab may know
    /// more: §3.1). Nothing is sent, and no filter passes, until then.
    fn check_current(&self) -> Result<(), DbError> {
        self.check()?;
        if !self.state.covered_by(&self.manifest) {
            return Err(local(
                "manifest_refresh_failed",
                "this device has seen a newer list of locked columns than this client holds; nothing is sent until it is fetched",
            ));
        }
        Ok(())
    }

    /// May an account from a call made in `generation` be installed now?
    fn may_install(&self, generation: u32, from: Source) -> bool {
        self.generation == generation
            && self.account.is_none()
            && match from {
                Source::NewDevice(id) => self.new_device.as_ref().is_some_and(|n| n.id == id),
                Source::Created | Source::Given => true,
            }
    }

    fn refuse(&mut self, e: ManifestError) -> Result<u64, DbError> {
        let e = manifest_error(e);
        self.poisoned = Some(e.clone());
        Err(e)
    }

    /// The server has no manifest yet (`claim: null`). The same rules apply, as far as they can
    /// without a signed body: a device that has seen a manifest calls this a rollback.
    fn accept_empty(&mut self, offered: &str) -> Result<(), ManifestError> {
        let trusted = self
            .opts
            .gate_key
            .as_deref()
            .or(self.state.gate_key.as_deref())
            .unwrap_or(offered);
        if trusted != offered {
            return Err(ManifestError::GateKeyChanged);
        }
        if self.state.version > 0 || !self.state.seen.is_empty() {
            return Err(ManifestError::Rollback);
        }
        if let Some(pin) = self.opts.pins.first() {
            return Err(ManifestError::PinMissing { pin: pin.clone() });
        }
        if self.state.gate_key.is_none() {
            self.state.gate_key = Some(offered.to_string());
        }
        Ok(())
    }

    fn columns<'a>(&'a self, table: &'a str) -> impl Iterator<Item = &'a locked::ManifestColumn> {
        self.manifest
            .columns
            .iter()
            .filter(move |c| c.table == table)
    }

    /// A manifest column of `table` whose name differs from `name` only in letter case.
    fn case_twin<'a>(&'a self, table: &'a str, name: &str) -> Option<&'a locked::ManifestColumn> {
        let lower = name.to_lowercase();
        self.columns(table)
            .find(|c| c.column != name && c.column.to_lowercase() == lower)
    }

    /// Is `name` a manifest column of `table`, in any state, or one differing only in case?
    fn is_manifest_column(&self, table: &str, name: &str) -> bool {
        self.columns(table).any(|c| c.column == name) || self.case_twin(table, name).is_some()
    }

    /// The primary key of `table` this client may use to settle, if the schema named one. A
    /// key that is a manifest column is refused (§2.5): a server naming one would otherwise
    /// be sent an opened value back as a "key".
    fn settle_key(&self, table: &str) -> Result<Option<&str>, DbError> {
        match self.pks.get(table).and_then(|k| k.as_deref()) {
            Some(pk) if self.is_manifest_column(table, pk) => Err(local(
                "locked_primary_key",
                format!("the server names the locked column {table}.{pk} as the primary key; refusing its rows"),
            )),
            pk => Ok(pk),
        }
    }

    /// The key a read of `select` must add so its cells can settle (item 6 of the fix plan):
    /// the read names a manifest column but not the key.
    fn added_key(&self, table: &str, select: &str) -> Option<String> {
        let pk = self.settle_key(table).ok().flatten()?;
        let names: Vec<&str> = select.split(',').collect();
        let touches = names
            .iter()
            .any(|n| *n == "*" || self.is_manifest_column(table, n));
        (touches && !names.iter().any(|n| *n == "*" || *n == pk)).then(|| pk.to_string())
    }

    /// The keys, if any row touches a manifest column of `table` with a value.
    fn keys_for(
        &self,
        table: &str,
        rows: &[Map<String, Value>],
        what: &str,
    ) -> Result<Option<Rc<Account>>, DbError> {
        if let Some(a) = &self.account {
            return Ok(Some(a.clone()));
        }
        let touched = self.columns(table).find(|c| {
            rows.iter().any(|r| {
                r.get(&c.column)
                    .is_some_and(|v| !v.is_null() || c.state == "dropped")
            })
        });
        match touched {
            Some(c) => Err(local(
                "not_signed_in",
                format!("{table}.{} is locked: sign in to {what} it", c.column),
            )),
            None => Ok(None),
        }
    }
}

/// End a gate session nobody holds any more, best effort.
async fn end_session(p: &Platform, session: &str) {
    let _ = p.gate("POST", "/logout", Some(session), None).await;
}

/// One entry of a `POST /v1/settle` body (§6.2): `set` is as `locked::open_row` made it
/// (each column `{cell, was}`, compare-and-swap, §2.5).
pub(crate) fn settle_entry(pk: Value, set: Map<String, Value>) -> Value {
    json!({ "pk": pk, "set": set })
}

fn rows_of(rows: &Value) -> Result<Vec<Map<String, Value>>, DbError> {
    rows.as_array()
        .and_then(|a| a.iter().map(|r| r.as_object().cloned()).collect())
        .ok_or_else(|| local("invalid_rows", "rows must be an array of objects"))
}

/// The device client. Cheap to clone; clones share one state.
#[derive(Clone)]
pub struct Client {
    inner: Rc<RefCell<Inner>>,
}

impl Client {
    /// `state`: the manifest state this device stored for this server (§3.1), or the default.
    pub fn new(platform: Platform, state: ManifestState, opts: Options) -> Client {
        Client {
            inner: Rc::new(RefCell::new(Inner {
                platform,
                opts,
                state,
                manifest: ManifestBody {
                    project: String::new(),
                    version: 0,
                    at: 0,
                    columns: vec![],
                },
                account: None,
                new_device: None,
                poisoned: None,
                generation: 0,
                sign_ins: 0,
                pks: BTreeMap::new(),
                one_time: None,
                known: None,
                known_epoch: 0,
                local: None,
            })),
        }
    }

    /// The error every call returns once a manifest was refused.
    pub fn check(&self) -> Result<(), DbError> {
        self.inner.borrow().check()
    }

    /// Check a `GET /v1/manifest` response against the device rules (§3.1) and use it. Returns
    /// the accepted version. A refusal stops this client for good.
    pub fn apply_manifest(&self, response: &str) -> Result<u64, DbError> {
        let mut i = self.inner.borrow_mut();
        i.check()?;
        let Ok(r) = serde_json::from_str::<ManifestResponse>(response) else {
            return i.refuse(ManifestError::Malformed);
        };
        let Some(claim) = r.claim else {
            return match i.accept_empty(&r.gate_key) {
                Ok(()) => Ok(0),
                Err(e) => i.refuse(e),
            };
        };
        let Inner { state, opts, .. } = &mut *i;
        match state.accept(&claim, &r.gate_key, opts.gate_key.as_deref(), &opts.pins) {
            Ok(body) => {
                i.manifest = body;
                Ok(i.manifest.version)
            }
            Err(e) => i.refuse(e),
        }
    }

    /// What to store so the rules hold across reloads: only ever stored as a merge with what is
    /// stored already (see [`merge_stored`](Client::merge_stored)).
    pub fn manifest_state(&self) -> ManifestState {
        self.inner.borrow().state.clone()
    }

    /// Merge the manifest state stored for this server (by another tab, or by this one) into
    /// this client's (§3.1): call it before every check of a manifest and before every request
    /// that sends values. `stored`: the stored JSON, or `None` if nothing is stored.
    ///
    /// `write`: this client knows something the stored state does not, so store
    /// [`manifest_state`](Client::manifest_state) (under the same lock as this read). `ahead`:
    /// the merged state is newer than the manifest this client holds, so fetch the manifest
    /// before sending anything; until then rows are not locked and filters not checked. A
    /// stored state with another gate key or project stops this client, as a refused manifest
    /// does. `ahead` is true whenever the held manifest does not cover the merged state (a
    /// lower version, a column missing, or one in an earlier state).
    ///
    /// It works on a stopped client too: what a refusal taught it (the columns of a second
    /// list at one version, rule 7) must still be stored for the other tabs.
    pub fn merge_stored(&self, stored: Option<&str>) -> Result<Merged, DbError> {
        let mut i = self.inner.borrow_mut();
        let stored = match stored {
            None => ManifestState::default(),
            Some(text) => {
                let s: ManifestState = serde_json::from_str(text).map_err(|_| {
                    local(
                        "storage_unreadable",
                        "the stored list of locked columns is unreadable",
                    )
                })?;
                check_state(&s)?;
                s
            }
        };
        if let Err(e) = i.state.merge(&stored) {
            i.refuse(e)?;
        }
        Ok(Merged {
            write: i.state != stored,
            ahead: !i.state.covered_by(&i.manifest),
        })
    }

    pub fn manifest_version(&self) -> u64 {
        self.inner.borrow().manifest.version
    }

    /// Does an `x-haystash-manifest` response header name a newer manifest than this one?
    pub fn is_stale(&self, header: &str) -> bool {
        header
            .trim()
            .parse::<u64>()
            .is_ok_and(|v| v > self.inner.borrow().manifest.version)
    }

    /// Refuse a filter or ordering on a manifest column, whatever its state, before any request
    /// is made (§3.2). A name that differs from a manifest column only in letter case is
    /// refused too, rather than sent.
    pub fn check_columns(&self, table: &str, columns: &[String]) -> Result<(), DbError> {
        let i = self.inner.borrow();
        i.check_current()?;
        for col in columns {
            if let Some(c) = i.columns(table).find(|c| c.column == *col) {
                return Err(local(
                    "locked_column",
                    format!(
                        "{table}.{} is locked: the server cannot filter or order on it",
                        c.column
                    ),
                ));
            }
            if let Some(c) = i.case_twin(table, col) {
                return Err(local(
                    "locked_column",
                    format!(
                        "{col} differs from the locked column {table}.{} only in letter case",
                        c.column
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Does a request on `table` need the schema first? Only a table with manifest columns
    /// does, and only until its primary key is known.
    pub fn schema_wanted(&self, table: &str) -> bool {
        let i = self.inner.borrow();
        i.poisoned.is_none() && i.columns(table).next().is_some() && !i.pks.contains_key(table)
    }

    /// Use a `GET /v1/schema` response (§6.2): each table's primary key, for settling. A table
    /// the response does not list stays unknown.
    pub fn use_schema(&self, response: &str) -> Result<(), DbError> {
        let v: Value = serde_json::from_str(response)
            .map_err(|_| local("bad_response", "the schema is not JSON"))?;
        let tables = v["tables"]
            .as_object()
            .ok_or_else(|| local("bad_response", "the schema lists no tables"))?;
        let mut i = self.inner.borrow_mut();
        for (name, t) in tables {
            i.pks
                .insert(name.clone(), t["pk"].as_str().map(str::to_string));
        }
        Ok(())
    }

    /// The `select` to send for a read the app made with `select` (`*` or a comma-separated
    /// list): with the primary key added when the read names a manifest column but not the
    /// key, so its Sealed and Waiting cells can settle. `open_rows_selected` removes it again.
    pub fn read_select(&self, table: &str, select: &str) -> String {
        match self.inner.borrow().added_key(table, select) {
            Some(pk) => format!("{select},{pk}"),
            None => select.to_string(),
        }
    }

    /// Replace every locked value in `rows` (a JSON array of objects) with a Device cell (§3.2).
    /// A row's `owner`, if given, must be the signed-in user: the cell is bound to it.
    pub fn lock_rows(&self, table: &str, rows: &Value) -> Result<Value, DbError> {
        let i = self.inner.borrow();
        i.check_current()?;
        let mut rows = rows_of(rows)?;
        for key in rows.iter().flat_map(|r| r.keys()) {
            if let Some(c) = i.case_twin(table, key) {
                return Err(local(
                    "invalid_rows",
                    format!(
                        "{key} differs from the locked column {table}.{} only in letter case",
                        c.column
                    ),
                ));
            }
        }
        let Some(account) = i.keys_for(table, &rows, "write")? else {
            return Ok(Value::Array(rows.into_iter().map(Value::Object).collect()));
        };
        for row in &mut rows {
            let locks = i.columns(table).any(|c| row.contains_key(&c.column));
            match row.get("owner") {
                Some(Value::String(o)) if *o != account.user_id && locks => {
                    return Err(local(
                        "owner_mismatch",
                        "a row with locked values must belong to the signed-in user",
                    ))
                }
                Some(o) if !o.is_string() && locks => {
                    return Err(local("owner_mismatch", "a row's owner must be a string"))
                }
                _ => {}
            }
            locked::lock_row(account.keys(), &i.manifest, table, &account.user_id, row)
                .map_err(|e| local("invalid_value", e.to_string()))?;
        }
        Ok(Value::Array(rows.into_iter().map(Value::Object).collect()))
    }

    /// Open every locked value in `rows` as returned by the server. A value that is not a cell,
    /// or does not open, fails the whole read: it is never returned as data (§3.2).
    pub fn open_rows(&self, table: &str, rows: &Value) -> Result<Opened, DbError> {
        self.open_rows_selected(table, rows, None)
    }

    /// [`open_rows`](Client::open_rows) for a read the app made with `select`: a primary key
    /// that [`read_select`](Client::read_select) added is removed from the rows (`hidden`).
    ///
    /// Each row's settle key is its primary key's value as received, taken before anything is
    /// opened (§2.5). When the schema names a manifest column as the primary key, the rows are
    /// refused (`locked_primary_key`) and nothing is settled.
    pub fn open_rows_selected(
        &self,
        table: &str,
        rows: &Value,
        select: Option<&str>,
    ) -> Result<Opened, DbError> {
        let i = self.inner.borrow();
        i.check()?;
        let mut rows = rows_of(rows)?;
        let pk = i.settle_key(table)?;
        let hidden = select.and_then(|s| i.added_key(table, s));
        let mut settle = Vec::new();
        if let Some(account) = i.keys_for(table, &rows, "read")? {
            for row in rows.iter_mut() {
                // As the server sent it: the key column is never a manifest column, so it is
                // never opened, and this is taken before anything else in the row is.
                let key = pk
                    .and_then(|k| row.get(k))
                    .filter(|v| !v.is_null())
                    .cloned();
                // The row's own owner; a row selected without it is the caller's own (§4.3).
                let owner = match row.get("owner") {
                    Some(Value::String(o)) => o.clone(),
                    _ => account.user_id.clone(),
                };
                let set = locked::open_row(account.keys(), &i.manifest, table, &owner, row)
                    .map_err(|e| local("bad_cell", e.to_string()))?;
                if let (Some(key), false) = (key, set.is_empty()) {
                    settle.push((key, set));
                }
            }
        }
        if let Some(h) = &hidden {
            for row in &mut rows {
                row.remove(h);
            }
        }
        Ok(Opened {
            rows: rows.into_iter().map(Value::Object).collect(),
            settle,
            hidden,
        })
    }

    pub fn user(&self) -> Option<User> {
        self.inner.borrow().account.as_ref().map(|a| User {
            id: a.user_id.clone(),
            email: a.email.clone(),
        })
    }

    /// The bearer token for `/v1` requests.
    pub fn session(&self) -> Option<String> {
        self.inner
            .borrow()
            .account
            .as_ref()
            .map(|a| a.session.clone())
    }

    /// The current generation: pass it to an auth call made now.
    pub fn generation(&self) -> u32 {
        self.inner.borrow().generation
    }

    /// An auth call made in `generation` may start: not refused, and no sign-out since. Returns
    /// the platform and this device's name.
    fn start(&self, generation: u32) -> Result<(Platform, String), DbError> {
        let i = self.inner.borrow();
        i.check()?;
        if i.generation != generation {
            return Err(cancelled());
        }
        Ok((i.platform.clone(), i.opts.device_name.clone()))
    }

    /// An auth call made in `generation` failed: after a sign-out that is only `cancelled`.
    fn failed(&self, generation: u32, e: DbError) -> DbError {
        if self.generation() == generation {
            e
        } else {
            cancelled()
        }
    }

    fn signed_in(&self) -> Result<Rc<Account>, DbError> {
        let i = self.inner.borrow();
        i.check()?;
        i.account
            .clone()
            .ok_or_else(|| local("not_signed_in", "sign in first"))
    }

    /// Install `account`, from a call made in `generation`, if it still may be. Otherwise report
    /// it as cancelled, ending its session only if this call created it.
    async fn finish(
        &self,
        account: Account,
        recovery_code: Option<String>,
        generation: u32,
        from: Source,
    ) -> Enrolled {
        let mut e = Enrolled {
            user: User {
                id: account.user_id.clone(),
                email: account.email.clone(),
            },
            creds: account.creds.clone(),
            recovery_code,
            cancelled: false,
            unconfirmed: None,
            replaces: matches!(from, Source::NewDevice(_)),
        };
        let (p, refused, dropped) = {
            let mut i = self.inner.borrow_mut();
            if i.may_install(generation, from) {
                if i.known.as_ref().is_some_and(|k| k.user != account.user_id) {
                    i.forget_passkeys();
                }
                i.account = Some(Rc::new(account));
                // A new-device sign-in this account does not continue is dropped: end it.
                let dropped = i
                    .new_device
                    .take()
                    .filter(|n| !matches!(from, Source::NewDevice(id) if id == n.id));
                (i.platform.clone(), None, dropped)
            } else {
                (i.platform.clone(), Some(account), None)
            }
        };
        if let Some(n) = dropped {
            end_session(&p, &n.session).await;
        }
        if let Some(account) = refused {
            e.cancelled = true;
            if let Source::Created = from {
                let _ = account.sign_out().await;
            }
        }
        e
    }

    /// A sign-up or claim, from a call made in `generation`, that could not be confirmed:
    /// nothing is installed, and the sign-up's session is left alone, since a repeat of its
    /// last step may still be on its way to the gate. `cancelled` after a sign-out, as for
    /// [`finish`](Client::finish).
    fn unconfirmed(&self, u: Unconfirmed, email: &str, generation: u32) -> Enrolled {
        Enrolled {
            user: User {
                id: u.user_id,
                email: account_key(email),
            },
            creds: u.creds,
            recovery_code: Some(u.code.display()),
            cancelled: self.generation() != generation,
            unconfirmed: Some(unconfirmed()),
            replaces: false,
        }
    }

    /// Each auth call takes the [`generation`](Client::generation) it was made in.
    pub async fn sign_up(
        &self,
        email: &str,
        password: &str,
        name: &str,
        generation: u32,
    ) -> Result<Enrolled, DbError> {
        self.sign_up_holding(email, password, name, &[], generation)
            .await
    }

    /// `held`: every user id this device holds factors for. A sign-up answered with one of them
    /// is `sign_up_refused`, and nothing is stored (§8).
    pub async fn sign_up_holding(
        &self,
        email: &str,
        password: &str,
        name: &str,
        held: &[String],
        generation: u32,
    ) -> Result<Enrolled, DbError> {
        let (p, device) = self.start(generation)?;
        match Account::sign_up_holding(&p, email, name, password, &device, held).await {
            Ok((account, code)) => {
                let mut e = self
                    .finish(account, Some(code.display()), generation, Source::Created)
                    .await;
                // The app asked for a new account under this email: its factors are the
                // current ones now; factors kept from before are set aside, not deleted.
                e.replaces = true;
                Ok(e)
            }
            Err(Error::Unconfirmed(u)) => Ok(self.unconfirmed(*u, email, generation)),
            Err(e) => Err(self.failed(generation, gate_error(e, "sign_up_failed"))),
        }
    }

    /// Stay signed in: unlock with a stored session and this device's factors (SPEC §8,
    /// `persistSession`). Only a 401 or 403 from the gate is `session_refused` (the stored
    /// session is no good any more), or `device_revoked` when the gate says this device is
    /// revoked (offline tables wipe its local copy); anything else can be retried.
    pub async fn resume(
        &self,
        email: &str,
        session: &str,
        creds: DeviceCreds,
        generation: u32,
    ) -> Result<Enrolled, DbError> {
        let (p, _) = self.start(generation)?;
        match Account::resume(&p, email, session, creds).await {
            Ok(account) => Ok(self.finish(account, None, generation, Source::Given).await),
            Err(e) => Err(self.failed(
                generation,
                match e {
                    // A revoked device is told apart: its local copy is wiped (§8).
                    Error::Api(status @ (401 | 403), message, code) => DbError {
                        code: match code.as_deref() {
                            Some("device_revoked") => "device_revoked",
                            _ => "session_refused",
                        },
                        message,
                        status,
                    },
                    Error::Network(_) => local("network", "could not reach the server"),
                    _ => local("resume_failed", "could not resume the session; try again"),
                },
            )),
        }
    }

    /// `creds`: this device's stored factors for this email, if any.
    pub async fn sign_in(
        &self,
        email: &str,
        password: &str,
        creds: Option<DeviceCreds>,
        generation: u32,
    ) -> Result<SignInOutcome, DbError> {
        self.sign_in_kept(
            email,
            password,
            creds.into_iter().collect(),
            &[],
            generation,
        )
        .await
    }

    /// `kept`: every record of factors this device keeps for this email, current first, then
    /// the ones set aside, newest first. Those whose user id the sign-in names are tried in
    /// that order until one unlocks (§8). `held`: every user id this device holds factors for.
    pub async fn sign_in_kept(
        &self,
        email: &str,
        password: &str,
        kept: Vec<DeviceCreds>,
        held: &[String],
        generation: u32,
    ) -> Result<SignInOutcome, DbError> {
        let (p, device) = self.start(generation)?;
        let holding = !kept.is_empty();
        let r = match Account::sign_in_kept(&p, email, password, kept, held, &device).await {
            // The server says this device was revoked, and that sign-in's session is ended. Sign
            // in again as a new device (§8, "A revoked device"); the factors are reported as
            // refused, not dropped: the server's word alone never deletes them.
            Err(e) if holding && e.code() == Some("device_revoked") => {
                Account::sign_in_holding(&p, email, password, &device).await
            }
            r => r,
        };
        self.sign_in_outcome(&p, r, email, holding, generation)
            .await
    }

    /// Sign in with a ticket the app's backend obtained for `user_id` (SPEC §7 item 17, §8), in
    /// place of an email and password: the same outcomes, generation and new-device bookkeeping
    /// as [`sign_in_kept`](Client::sign_in_kept), the account kept as `id:<user_id>`. `kept`:
    /// every record of factors this device holds for `user_id`, under any key, those kept for
    /// the handle first (current, then newest first); `held`: every user id this device holds
    /// factors for. An account without keys is enrolled over factors only if every record for
    /// `user_id` is marked [`unconfirmed`](DeviceCreds::unconfirmed). `wrong_user` when the server names anyone else. A
    /// revoked device is not retried here: a ticket works once (the app gets a new one).
    pub async fn sign_in_ticket(
        &self,
        user_id: &str,
        ticket: &str,
        kept: Vec<DeviceCreds>,
        held: &[String],
        generation: u32,
    ) -> Result<SignInOutcome, DbError> {
        let (p, device) = self.start(generation)?;
        let holding = !kept.is_empty();
        let r = Account::sign_in_ticket(&p, user_id, ticket, kept, held, &device).await;
        let mut o = self
            .sign_in_outcome(&p, r, &ticket_handle(user_id), holding, generation)
            .await?;
        // Unlocked with factors given, or enrolled where every record this device holds for the
        // user is one it marked unconfirmed (Rust refuses otherwise): the new factors become
        // the current ones, and those replaced are set aside, never deleted.
        if let SignInOutcome::SignedIn(e) | SignInOutcome::Unconfirmed(e) = &mut o {
            e.replaces = true;
        }
        Ok(o)
    }

    /// The outcome of a sign-in from a call made in `generation`. `email`: what the account is
    /// kept under (the email typed, or the ticket handle); `holding`: factors were offered.
    async fn sign_in_outcome(
        &self,
        p: &Platform,
        r: Result<SignIn, Error>,
        email: &str,
        holding: bool,
        generation: u32,
    ) -> Result<SignInOutcome, DbError> {
        let r = match r {
            Ok(r) => r,
            Err(Error::Unconfirmed(u)) => {
                return Ok(SignInOutcome::Unconfirmed(
                    self.unconfirmed(*u, email, generation),
                ))
            }
            Err(e) => return Err(self.failed(generation, gate_error(e, "unlock_failed"))),
        };
        match r {
            SignIn::SignedIn {
                account,
                recovery_code,
            } => {
                // Unlocked with the factors given (no claim): they are the stored ones, and
                // writing them back only clears a `refused` mark.
                let unlocked = recovery_code.is_none();
                let mut e = self
                    .finish(
                        *account,
                        recovery_code.map(|c| c.display()),
                        generation,
                        Source::Created,
                    )
                    .await;
                e.replaces = unlocked;
                Ok(SignInOutcome::SignedIn(e))
            }
            SignIn::NewDevice { user_id, session } => {
                // What else this person could recover with; a failure of either is `false`. The
                // Keeper wrap is asked about only by a client configured with a Keeper (with the
                // Keeper off the gate answers 403, which browsers log as an error).
                let configured = self.inner.borrow().opts.keeper_url.is_some();
                let keeper = async {
                    match configured {
                        true => wraps::keeper_set(p, &session).await.unwrap_or(false),
                        false => false,
                    }
                };
                let (passkeys, has_keeper) = futures::join!(wraps::passkeys(p, &session), keeper);
                let passkeys = passkeys
                    .map(|l| wraps::credential_ids(&l))
                    .unwrap_or_default();
                let has_passkey = !passkeys.is_empty();
                if !self.inner.borrow().may_install(generation, Source::Created) {
                    end_session(p, &session).await;
                    return Err(cancelled());
                }
                let user = User {
                    id: user_id.clone(),
                    email: account_key(email),
                };
                let replaced = {
                    let mut i = self.inner.borrow_mut();
                    i.sign_ins = i.sign_ins.wrapping_add(1);
                    let id = i.sign_ins;
                    i.new_device.replace(NewDevice {
                        id,
                        user_id,
                        email: user.email.clone(),
                        session,
                        pending: None,
                        passkeys,
                    })
                };
                if let Some(n) = replaced {
                    end_session(p, &n.session).await;
                }
                Ok(SignInOutcome::NewDevice {
                    user,
                    refused: holding,
                    has_passkey,
                    has_keeper,
                })
            }
        }
    }

    /// The platform, this device's name and the sign-in that found this device not enrolled.
    fn new_device(&self, generation: u32) -> Result<(Platform, String, NewDevice), DbError> {
        let (p, device) = self.start(generation)?;
        let n = self.inner.borrow().new_device.clone();
        let n = n.ok_or_else(|| local("not_signing_in", "sign in on this device first"))?;
        Ok((p, device, n))
    }

    /// New device: enroll with the recovery code. The factors are kept under the email typed
    /// for the sign-in, never one the server sends (§8).
    pub async fn recover(&self, code: &str, generation: u32) -> Result<Enrolled, DbError> {
        let (p, device, n) = self.new_device(generation)?;
        let account = Account::recover(&p, &n.session, &n.user_id, &n.email, code, &device)
            .await
            .map_err(|e| self.failed(generation, gate_error(e, "recovery_failed")))?;
        Ok(self
            .finish(account, None, generation, Source::NewDevice(n.id))
            .await)
    }

    /// New device: the credential ids of the account's passkeys, for `allowCredentials` (they
    /// only narrow which passkey the browser offers), as listed when the sign-in was answered:
    /// no request is made. `no_passkey` when it has none.
    pub fn new_device_passkeys(&self, generation: u32) -> Result<Vec<String>, DbError> {
        let (_, _, n) = self.new_device(generation)?;
        if n.passkeys.is_empty() {
            return Err(local("no_passkey", "this account has no passkey"));
        }
        Ok(n.passkeys)
    }

    /// The signed-in account's passkey credential ids as this client last listed them (after a
    /// sign-in, [`refresh_passkeys`](Client::refresh_passkeys); every list, add and remove):
    /// what `addPasskey` excludes. Empty until filled.
    pub fn known_passkeys(&self) -> Vec<String> {
        let i = self.inner.borrow();
        match (&i.account, &i.known) {
            (Some(a), Some(k)) if k.user == a.user_id => k.ids.clone(),
            _ => vec![],
        }
    }

    /// Fill [`known_passkeys`](Client::known_passkeys) for the signed-in account (JavaScript
    /// calls it in the background after each sign-in or resume).
    pub fn refresh_passkeys(&self) -> impl std::future::Future<Output = Result<(), DbError>> {
        let list = self.list_passkeys();
        async move { list.await.map(|_| ()) }
    }

    /// Replace the known ids of `user` with `ids` (a listing that started at `epoch`, which is
    /// dropped if anything changed them since, a sign-out included), or edit them with `edit`.
    fn know(
        &self,
        user: &str,
        epoch: Option<u32>,
        ids: Option<Vec<String>>,
        edit: impl FnOnce(&mut Vec<String>),
    ) {
        let mut i = self.inner.borrow_mut();
        if epoch.is_some_and(|e| e != i.known_epoch) {
            return;
        }
        if let Some(ids) = ids {
            i.known = Some(KnownPasskeys {
                user: user.into(),
                ids,
            });
        }
        match &mut i.known {
            Some(k) if k.user == user => edit(&mut k.ids),
            _ => return,
        }
        i.known_epoch = i.known_epoch.wrapping_add(1);
    }

    /// New device: enroll with a passkey, as [`recover`](Client::recover) does with the code.
    /// `prf`: what the passkey `credential_id` gave for the fixed salt, used at once and never
    /// kept. `passkey_failed` when it does not open the account's keys.
    pub async fn use_passkey(
        &self,
        credential_id: &str,
        prf: &[u8; 32],
        generation: u32,
    ) -> Result<Enrolled, DbError> {
        let (p, device, n) = self.new_device(generation)?;
        let account = Account::recover_with_passkey(
            &p,
            &n.session,
            &n.user_id,
            &n.email,
            credential_id,
            prf,
            &device,
        )
        .await
        .map_err(|e| self.failed(generation, gate_error(e, "passkey_failed")))?;
        Ok(self
            .finish(account, None, generation, Source::NewDevice(n.id))
            .await)
    }

    /// New device: enroll with the Keeper, as [`recover`](Client::recover) does with the code.
    /// `id_token` must carry the nonce of the last [`keeper_nonce`](Client::keeper_nonce).
    pub async fn use_keeper(&self, id_token: &str, generation: u32) -> Result<Enrolled, DbError> {
        let (url, one_time) = self.keeper()?;
        let (p, device, n) = self.new_device(generation)?;
        let account = Account::recover_with_keeper(
            &p, &n.session, &n.user_id, &n.email, &url, id_token, &one_time, &device,
        )
        .await
        .map_err(|e| self.failed(generation, gate_error(e, "keeper_failed")))?;
        self.used(&one_time);
        Ok(self
            .finish(account, None, generation, Source::NewDevice(n.id))
            .await)
    }

    /// The fixed PRF salt and a fresh random challenge, for one `navigator.credentials` call.
    pub fn passkey_params(&self) -> PasskeyParams {
        PasskeyParams {
            salt: wraps::passkey_salt(),
            challenge: haystash_core::crypto::random::<32>(),
        }
    }

    /// Make a fresh one-time key (replacing any before) and return the nonce the app passes to
    /// its Google or Apple sign-in. `keeper_unconfigured` without the `keeper` option.
    pub fn keeper_nonce(&self) -> Result<String, DbError> {
        let mut i = self.inner.borrow_mut();
        i.check()?;
        if i.opts.keeper_url.is_none() {
            return Err(keeper_unconfigured());
        }
        let key = OneTimeKey::generate();
        let nonce = key.nonce();
        i.one_time = Some(Rc::new(key));
        Ok(nonce)
    }

    /// A one-time key served a successful Keeper call: drop it, unless a newer one replaced it
    /// meanwhile (§8: kept after a refusal or a failure, so a retry works).
    fn used(&self, one_time: &Rc<OneTimeKey>) {
        let mut i = self.inner.borrow_mut();
        if i.one_time.as_ref().is_some_and(|k| Rc::ptr_eq(k, one_time)) {
            i.one_time = None;
        }
    }

    /// The Keeper's address and the one-time key of the last `keeper_nonce`.
    fn keeper(&self) -> Result<(String, Rc<OneTimeKey>), DbError> {
        let i = self.inner.borrow();
        i.check()?;
        let url = i.opts.keeper_url.clone().ok_or_else(keeper_unconfigured)?;
        let one_time = i.one_time.clone().ok_or_else(|| {
            local(
                "keeper_failed",
                "call keeperNonce() first, and sign in with Google or Apple with the nonce it gives",
            )
        })?;
        Ok((url, one_time))
    }

    /// New device: ask a signed-in device to approve this one. Returns the code to show (made
    /// here, from this device's keys and a secret part; never one the server sent), and the id
    /// of this new-device sign-in, for `poll_approval`.
    pub async fn request_approval(&self, generation: u32) -> Result<(String, u32), DbError> {
        let (p, device, n) = self.new_device(generation)?;
        let pending = Account::request_approval(&p, &n.session, &device)
            .await
            .map_err(|e| self.failed(generation, gate_error(e, "approval_failed")))?;
        let mut i = self.inner.borrow_mut();
        if i.generation != generation {
            return Err(cancelled());
        }
        let code = pending.code.clone();
        match i.new_device.as_mut() {
            Some(m) if m.id == n.id => m.pending = Some(Rc::new(pending)),
            _ => return Err(cancelled()),
        }
        Ok((code, n.id))
    }

    /// New device: `None` until approved; then this device is enrolled. `generation` and `id`
    /// are what `request_approval` was made in and returned. Cancelled once anyone is signed in
    /// or that new-device sign-in was replaced or dropped. `approval_abandoned` once keys that
    /// do not open with this device's code arrived: the request is given up, for good.
    pub async fn poll_approval(
        &self,
        generation: u32,
        id: u32,
    ) -> Result<Option<Enrolled>, DbError> {
        let (p, _) = self.start(generation)?;
        let n = {
            let i = self.inner.borrow();
            match &i.new_device {
                Some(n) if n.id == id && i.account.is_none() => n.clone(),
                _ => return Err(cancelled()),
            }
        };
        let pending = n
            .pending
            .ok_or_else(|| local("not_signing_in", "request approval first"))?;
        let account = Account::complete_approval(&p, &n.session, &n.user_id, &n.email, &pending)
            .await
            .map_err(|e| {
                let mut e = gate_error(e, "approval_failed");
                // A root that does not open with this device's code: given up (SPEC §8).
                if pending.abandoned() {
                    e.code = "approval_abandoned";
                }
                self.failed(generation, e)
            })?;
        Ok(match account {
            Some(a) => Some(
                self.finish(a, None, generation, Source::NewDevice(n.id))
                    .await,
            ),
            None => None,
        })
    }

    /// Approve a waiting device with the code it shows.
    ///
    /// This and the next two calls use the session signed in when they are made (not when
    /// first polled), so a caller that reads [`session`](Client::session) just before knows
    /// which session an `unauthorized` answer is about.
    pub fn approve_device(
        &self,
        id: &str,
        code: &str,
    ) -> impl std::future::Future<Output = Result<(), DbError>> {
        let (account, id, code) = (self.signed_in(), id.to_string(), code.to_string());
        async move {
            account?
                .approve_device(&id, &code)
                .await
                .map_err(|e| gate_error(e, "approval_failed"))
        }
    }

    /// Devices waiting for approval: `{id, name, created}`. Their codes are not listed: the
    /// user reads the code on the new device and types it here.
    pub fn pending_devices(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Value>, DbError>> {
        let account = self.signed_in();
        async move {
            let list = account?
                .pending_devices()
                .await
                .map_err(|e| gate_error(e, "gate_error"))?;
            Ok(list
                .iter()
                .map(|d| json!({ "id": d["id"], "name": d["name"], "created": d["created"] }))
                .collect())
        }
    }

    /// A new recovery code (needs the password); the old one stops working.
    pub fn new_recovery_code(
        &self,
        password: &str,
    ) -> impl std::future::Future<Output = Result<String, DbError>> {
        self.replace_recovery_code(Reauth::Password(password.into()))
    }

    /// [`new_recovery_code`](Client::new_recovery_code) for an account that signs in with
    /// tickets: a fresh ticket for this user takes the place of the password (`wrong_user` for
    /// a ticket for anyone else).
    pub fn new_recovery_code_with_ticket(
        &self,
        ticket: &str,
    ) -> impl std::future::Future<Output = Result<String, DbError>> {
        self.replace_recovery_code(Reauth::Ticket(ticket.into()))
    }

    fn replace_recovery_code(
        &self,
        reauth: Reauth,
    ) -> impl std::future::Future<Output = Result<String, DbError>> {
        let account = self.signed_in();
        async move {
            let account = account?;
            let code = match &reauth {
                Reauth::Password(password) => account.new_recovery_code(password).await,
                Reauth::Ticket(ticket) => account.new_recovery_code_with_ticket(ticket).await,
            }
            .map_err(|e| gate_error(e, "gate_error"))?;
            Ok(code.display())
        }
    }

    /// Record a passkey for the signed-in user. `prf`: what the passkey `credential_id` gave for
    /// the fixed salt (asked once more after it was created, §8), used at once, never kept.
    pub fn add_passkey(
        &self,
        credential_id: &str,
        name: &str,
        prf: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<String, DbError>> {
        let (c, account) = (self.clone(), self.signed_in());
        let (credential_id, name, prf) = (credential_id.to_string(), name.to_string(), *prf);
        async move {
            let mut prf = prf;
            let r = match account {
                Ok(a) => a
                    .add_passkey(&credential_id, &name, &prf)
                    .await
                    .map(|id| (id, a.user_id.clone()))
                    .map_err(|e| gate_error(e, "passkey_failed")),
                Err(e) => Err(e),
            };
            prf.fill(0);
            std::hint::black_box(&prf);
            let (id, user) = r?;
            c.know(&user, None, None, |ids| {
                if !ids.contains(&id) {
                    ids.push(id.clone());
                }
            });
            Ok(id)
        }
    }

    /// The signed-in user's passkeys: `{id, name, created, lastUsed}` each, oldest first.
    pub fn list_passkeys(&self) -> impl std::future::Future<Output = Result<Vec<Value>, DbError>> {
        let (c, account) = (self.clone(), self.signed_in());
        let epoch = self.inner.borrow().known_epoch;
        async move {
            let account = account?;
            let list = account
                .list_passkeys()
                .await
                .map_err(|e| gate_error(e, "gate_error"))?;
            c.know(
                &account.user_id,
                Some(epoch),
                Some(wraps::credential_ids(&list)),
                |_| {},
            );
            Ok(list
                .iter()
                .map(|k| json!({ "id": k["id"], "name": k["name"], "created": k["created"], "lastUsed": k["last_used"] }))
                .collect())
        }
    }

    pub fn remove_passkey(
        &self,
        id: &str,
    ) -> impl std::future::Future<Output = Result<(), DbError>> {
        let (c, account, id) = (self.clone(), self.signed_in(), id.to_string());
        async move {
            let account = account?;
            account
                .remove_passkey(&id)
                .await
                .map_err(|e| gate_error(e, "gate_error"))?;
            c.know(&account.user_id, None, None, |ids| ids.retain(|k| *k != id));
            Ok(())
        }
    }

    /// Record the Keeper wrap for the signed-in user; `id_token` must carry the nonce of the
    /// last [`keeper_nonce`](Client::keeper_nonce).
    pub fn set_keeper(
        &self,
        id_token: &str,
    ) -> impl std::future::Future<Output = Result<(), DbError>> {
        let (c, account, keeper) = (self.clone(), self.signed_in(), self.keeper());
        let id_token = id_token.to_string();
        async move {
            let account = account?;
            let (url, one_time) = keeper?;
            account
                .set_keeper(&url, &id_token, &one_time)
                .await
                .map_err(|e| gate_error(e, "keeper_failed"))?;
            c.used(&one_time);
            Ok(())
        }
    }

    pub fn remove_keeper(&self) -> impl std::future::Future<Output = Result<(), DbError>> {
        let account = self.signed_in();
        async move {
            account?
                .remove_keeper()
                .await
                .map_err(|e| gate_error(e, "gate_error"))
        }
    }

    /// The server answered `unauthorized` to a call made with `session` (§8, "When the session
    /// ends on the server"). If it is still this device's session, sign out here at once: the
    /// keys are forgotten and nothing is sent, since the server has already ended it. Returns
    /// whether it was. A later sign-in's session is never touched, and calls already made keep
    /// their turn: this is not the app's `signOut`.
    pub fn session_ended(&self, session: &str) -> bool {
        let mut i = self.inner.borrow_mut();
        let current = i.account.as_ref().is_some_and(|a| a.session == session);
        if current {
            i.account = None;
            i.forget_passkeys();
        }
        current
    }

    /// End a gate session this device stored but could not delete, best effort.
    pub fn end_stored_session(&self, session: String) -> impl std::future::Future<Output = ()> {
        let p = self.inner.borrow().platform.clone();
        async move { end_session(&p, &session).await }
    }

    /// Sign out at once: forget the keys and any new-device sign-in on this device. With
    /// `cancel` (the app's `signOut`), every auth call made before is cancelled; without it (a
    /// sign-in that first signs the previous user out) calls keep their turn. Works even after
    /// a refused manifest. The returned future ends the gate sessions, best effort.
    pub fn sign_out(&self, cancel: bool) -> impl std::future::Future<Output = Result<(), DbError>> {
        let (p, account, new_device) = {
            let mut i = self.inner.borrow_mut();
            if cancel {
                i.generation = i.generation.wrapping_add(1);
                i.one_time = None;
            }
            i.forget_passkeys();
            (i.platform.clone(), i.account.take(), i.new_device.take())
        };
        async move {
            if let Some(n) = new_device {
                end_session(&p, &n.session).await;
            }
            match account {
                Some(a) => a.sign_out().await.map_err(|e| gate_error(e, "gate_error")),
                None => Ok(()),
            }
        }
    }
}
