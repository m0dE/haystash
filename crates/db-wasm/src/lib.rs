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

use haystash_core::locked::{ManifestBody, ManifestState};
use haystash_sdk::account::Account;
use haystash_sdk::wraps::OneTimeKey;
use haystash_sdk::{DeviceCreds, Pending, Platform};
use serde::{Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

mod auth;
mod error;
mod factors;
mod offline;
mod rows;
#[cfg(target_arch = "wasm32")]
mod wasm;

use error::local;
pub use error::DbError;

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

/// The manifest state stored for this server: `None` (nothing stored) is the default; stored
/// text must parse and pass [`check_state`].
pub(crate) fn parse_state(stored: Option<&str>) -> Result<ManifestState, DbError> {
    let Some(text) = stored else {
        return Ok(ManifestState::default());
    };
    let state: ManifestState = serde_json::from_str(text).map_err(|_| {
        local(
            "storage_unreadable",
            "the stored list of locked columns is unreadable",
        )
    })?;
    check_state(&state)?;
    Ok(state)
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
    /// and capped: [`credential_ids`](haystash_sdk::wraps::credential_ids)), so `usePasskey`
    /// prompts with no request first.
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
}

/// One entry of a `POST /v1/settle` body (§6.2): `set` is as `locked::open_row` made it
/// (each column `{cell, was}`, compare-and-swap, §2.5).
pub(crate) fn settle_entry(pk: Value, set: Map<String, Value>) -> Value {
    json!({ "pk": pk, "set": set })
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
}
