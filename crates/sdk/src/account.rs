//! A signed-in account: the custody protocol with the Key Gate. Haystash DB apps use it to hold
//! the user's keys for locked columns (`docs/db/SPEC.md` §7, §8).

use crate::platform::s;
use crate::session::{
    end_session, gate_approve, gate_approved_keys, gate_check_password, gate_enroll,
    gate_finish_first_device, gate_recovery_keys, gate_request_approval, gate_signup, gate_unlock,
    FirstDevice, NewAccount,
};
use crate::wraps::{self, keeper_keys, keeper_secret, passkey_keys, prf_secret, OneTimeKey};
use crate::{DeviceCreds, Error, Pending, Platform};
use haystash_core::claim::Claim;
use haystash_core::crypto::Secret;
use haystash_core::custody::{
    RecoveryCode, RecoveryProof, UserKeys, Wrap, WrapProof, KIND_RECOVERY, KIND_WRAP,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The most records marked unconfirmed a device holds for one user: a ticket answered
/// `enrolled: false` is refused once it holds this many (they all stay below the five records
/// a device keeps per account, so none is ever pushed out by this path).
pub const MAX_UNCONFIRMED: usize = 3;

/// A signed-in, unlocked account on this device.
pub struct Account {
    pub user_id: String,
    pub email: String,
    pub session: String,
    pub creds: DeviceCreds,
    keys: UserKeys,
    platform: Platform,
}

pub enum SignIn {
    /// Unlocked on this device. `recovery_code` is set when this sign-in claimed an imported
    /// account: it was created just now and must be shown to the user once.
    SignedIn {
        account: Box<Account>,
        recovery_code: Option<RecoveryCode>,
    },
    /// The password was right but this device is not enrolled: use a recovery code or ask an
    /// existing device to approve it.
    NewDevice { user_id: String, session: String },
}

impl SignIn {
    fn signed_in(account: Account, recovery_code: Option<RecoveryCode>) -> SignIn {
        SignIn::SignedIn {
            account: Box::new(account),
            recovery_code,
        }
    }
}

/// What this client calls an account that signs in with tickets: `id:<user id>`, made from the
/// id the app gave, never from anything the server sends. The directory entry names the account
/// this way, and it takes the place of the email in [`Account::email`] (SPEC §7 item 17, §8).
pub fn ticket_handle(user_id: &str) -> String {
    format!("id:{user_id}")
}

/// An account's email as it is kept: trimmed and lower-cased. A [`ticket_handle`] keeps its user
/// id exactly as it is (ids are case-sensitive).
pub fn account_key(email: &str) -> String {
    let email = email.trim();
    match email.starts_with("id:") {
        true => email.to_string(),
        false => email.to_lowercase(),
    }
}

/// What a redeemed ticket gives.
enum Redeemed {
    /// The account has keys: a session that belongs to no device yet.
    Session(String),
    /// The account has no keys yet: a one-time enrolment pass.
    Enroll(String),
}

/// `POST /ticket`, for `user_id` only. An answer for anyone else is [`Error::WrongUser`]; a
/// session that came with an answer not used is ended at once.
async fn redeem(p: &Platform, user_id: &str, ticket: &str) -> Result<Redeemed, Error> {
    let r = p
        .gate("POST", "/ticket", None, Some(json!({ "ticket": ticket })))
        .await?;
    let session = r["session"].as_str().map(String::from);
    let answer = match (
        r["user_id"].as_str() == Some(user_id),
        r["enrolled"].as_bool(),
    ) {
        (false, _) => Err(Error::WrongUser),
        (true, Some(true)) => match session {
            Some(session) => return Ok(Redeemed::Session(session)),
            None => Err(Error::Protocol("missing session".into())),
        },
        (true, Some(false)) => s(&r, "enroll").map(Redeemed::Enroll),
        (true, None) => Err(Error::Protocol("missing enrolled".into())),
    };
    if let Some(session) = session {
        end_session(p, &session).await;
    }
    answer
}

/// `POST /enroll`: the first device of `user_id`, an account without keys, as a sign-up makes
/// it, the directory entry naming the account `id:<user id>`; then [`gate_finish_first_device`].
async fn enroll_first(
    p: &Platform,
    user_id: &str,
    pass: &str,
    device_name: &str,
    held: &[String],
) -> Result<NewAccount, Error> {
    let first = FirstDevice::new(&ticket_handle(user_id));
    let mut body = first.body(device_name);
    body.insert("enroll".into(), json!(pass));
    let r = p
        .gate("POST", "/enroll", None, Some(Value::Object(body)))
        .await?;
    if r["user_id"].as_str() != Some(user_id) {
        if let Some(session) = r["session"].as_str() {
            end_session(p, session).await;
        }
        return Err(Error::WrongUser);
    }
    gate_finish_first_device(p, first, &r, held).await
}

/// A display name for a claim, from the email's local part (the gate keeps the imported name
/// when it has one). At most 80 bytes.
fn claim_name(email: &str) -> String {
    let local = email.split('@').next().unwrap_or(email);
    let mut name = String::new();
    for c in local.chars() {
        if name.len() + c.len_utf8() > 80 {
            break;
        }
        name.push(c);
    }
    name
}

impl Account {
    fn from_parts(
        p: &Platform,
        email: String,
        session: String,
        keys: UserKeys,
        mut creds: DeviceCreds,
    ) -> Account {
        // These factors opened the keys (or were just confirmed by the gate): the account is
        // finished, whatever this device marked before.
        creds.unconfirmed = false;
        Account {
            user_id: creds.user_id.clone(),
            email,
            session,
            creds,
            keys,
            platform: p.clone(),
        }
    }

    /// If the last step could not be confirmed the result is [`Error::Unconfirmed`]: keep its
    /// `creds` and show its `code`, then sign in (SPEC §7 item 10).
    pub async fn sign_up(
        p: &Platform,
        email: &str,
        name: &str,
        password: &str,
        device_name: &str,
    ) -> Result<(Account, RecoveryCode), Error> {
        Self::sign_up_holding(p, email, name, password, device_name, &[]).await
    }

    /// As [`sign_up`](Account::sign_up), on a device that holds factors for the user ids in
    /// `held`: an answer naming one of them is [`Error::SignUpRefused`], and nothing is stored.
    pub async fn sign_up_holding(
        p: &Platform,
        email: &str,
        name: &str,
        password: &str,
        device_name: &str,
        held: &[String],
    ) -> Result<(Account, RecoveryCode), Error> {
        let email = email.trim().to_lowercase();
        let NewAccount {
            session,
            keys,
            creds,
            code,
            ..
        } = gate_signup(p, &email, name, password, device_name, held).await?;
        Ok((Self::from_parts(p, email, session, keys, creds), code))
    }

    /// Handles `claim_required` by enrolling; then `recovery_code` is Some. A claim whose last
    /// step could not be confirmed is [`Error::Unconfirmed`], as for `sign_up`. With `creds`
    /// given, a `claim_required` answer is [`Error::ClaimRefused`].
    pub async fn sign_in(
        p: &Platform,
        email: &str,
        password: &str,
        creds: Option<DeviceCreds>,
        device_name: &str,
    ) -> Result<SignIn, Error> {
        Self::sign_in_kept(
            p,
            email,
            password,
            creds.into_iter().collect(),
            &[],
            device_name,
        )
        .await
    }

    /// As [`sign_in`](Account::sign_in), with every record of factors this device keeps for
    /// this email, current first, then the kept ones newest first: it tries, in that order,
    /// each whose user id is the one `/login` names, until one unlocks (SPEC §8). `held`: every
    /// user id this device holds factors for (any email); a claim naming one is refused.
    pub async fn sign_in_kept(
        p: &Platform,
        email: &str,
        password: &str,
        kept: Vec<DeviceCreds>,
        held: &[String],
        device_name: &str,
    ) -> Result<SignIn, Error> {
        let holding = !kept.is_empty();
        Self::sign_in_inner(p, email, password, kept, holding, held, device_name).await
    }

    /// Sign in without offering factors, on a device that still holds factors for this email
    /// (the server said they were refused). A new-device answer is all it can lead to: a
    /// `claim_required` answer is [`Error::ClaimRefused`].
    pub async fn sign_in_holding(
        p: &Platform,
        email: &str,
        password: &str,
        device_name: &str,
    ) -> Result<SignIn, Error> {
        Self::sign_in_inner(p, email, password, Vec::new(), true, &[], device_name).await
    }

    async fn sign_in_inner(
        p: &Platform,
        email: &str,
        password: &str,
        kept: Vec<DeviceCreds>,
        holding: bool,
        held: &[String],
        device_name: &str,
    ) -> Result<SignIn, Error> {
        let email = email.trim().to_lowercase();
        let login = || async {
            p.gate(
                "POST",
                "/login",
                None,
                Some(json!({ "email": email, "password": password })),
            )
            .await
        };
        let r = login().await?;
        if r["claim_required"] == json!(true) {
            if holding {
                return Err(Error::ClaimRefused);
            }
            // First sign-in of an imported user: claiming creates the keys on this device.
            let (account, code) =
                Self::sign_up_holding(p, &email, &claim_name(&email), password, device_name, held)
                    .await?;
            return Ok(SignIn::signed_in(account, Some(code)));
        }
        let (user, mut session) = (s(&r, "user_id")?, s(&r, "session")?);
        let mut tries = kept.into_iter().filter(|c| c.user_id == user).peekable();
        let Some(mut c) = tries.next() else {
            return Ok(SignIn::NewDevice {
                user_id: user,
                session,
            });
        };
        // Each record kept for this user, in order, until one unlocks. A refused unlock may
        // end the session, so the next record gets a sign-in of its own. A refused record is
        // left as it is: only the caller ever replaces stored factors.
        loop {
            match gate_unlock(p, &session, &c, p.now()).await {
                Ok(keys) => {
                    let account = Self::from_parts(p, email, session, keys, c);
                    return Ok(SignIn::signed_in(account, None));
                }
                Err(e @ Error::Api(..)) if tries.peek().is_some() => drop(e),
                Err(e) => return Err(e),
            }
            let r = login().await?;
            if r["claim_required"] == json!(true) {
                return Err(Error::ClaimRefused);
            }
            if s(&r, "user_id")? != user {
                return Err(Error::Protocol(
                    "the server named another user on signing in again".into(),
                ));
            }
            session = s(&r, "session")?;
            c = tries.next().expect("peeked above");
        }
    }

    /// Sign in with a ticket the app's backend obtained for `user_id` (SPEC §7 item 17, §8).
    /// `kept`: every record of factors this device holds for `user_id`, under any key, those
    /// kept for [`ticket_handle`]`(user_id)` first (current, then newest first); `held`: every
    /// user id this device holds factors for. The account is kept as the handle.
    ///
    /// A ticket answered for anyone else is [`Error::WrongUser`]. An account without keys yet
    /// is enrolled here (`recovery_code` is then Some; [`Error::Unconfirmed`] as for `sign_up`),
    /// unless this device holds factors for `user_id` that it did not mark
    /// [`unconfirmed`](DeviceCreds::unconfirmed): then [`Error::SignUpRefused`], and
    /// no `/enroll` is sent. An account with keys is unlocked with the first kept record that
    /// the gate lists as an active, ready device; with none, the same session continues as
    /// a new device (a ticket works once). An unlock refused as `device_revoked` all the same
    /// is returned as it is: the app gets a new ticket and calls again.
    pub async fn sign_in_ticket(
        p: &Platform,
        user_id: &str,
        ticket: &str,
        kept: Vec<DeviceCreds>,
        held: &[String],
        device_name: &str,
    ) -> Result<SignIn, Error> {
        match redeem(p, user_id, ticket).await? {
            Redeemed::Session(session) => Self::unlock_ticket(p, user_id, session, kept).await,
            Redeemed::Enroll(pass) => {
                Self::enroll_ticket(p, user_id, &pass, &kept, held, device_name).await
            }
        }
    }

    /// [`sign_in_ticket`](Account::sign_in_ticket) for an account without keys yet: enrol this
    /// device as its first.
    async fn enroll_ticket(
        p: &Platform,
        user_id: &str,
        pass: &str,
        kept: &[DeviceCreds],
        held: &[String],
        device_name: &str,
    ) -> Result<SignIn, Error> {
        // Only factors this device itself marked unconfirmed may be enrolled over: the account
        // they were made for was never finished (SPEC §8). At most MAX_UNCONFIRMED of them, so
        // a server that keeps answering as if each enrolment failed cannot push a real record
        // out of the device's kept records.
        let mine: Vec<&DeviceCreds> = kept.iter().filter(|c| c.user_id == user_id).collect();
        let marked: BTreeSet<&str> = mine.iter().map(|c| c.device_id.as_str()).collect();
        let unfinished = !mine.is_empty()
            && mine.iter().all(|c| c.unconfirmed)
            && marked.len() < MAX_UNCONFIRMED;
        if !unfinished && (!mine.is_empty() || held.iter().any(|h| h == user_id)) {
            return Err(Error::SignUpRefused);
        }
        let others: Vec<String> = held.iter().filter(|h| *h != user_id).cloned().collect();
        let NewAccount {
            session,
            keys,
            creds,
            code,
            ..
        } = enroll_first(p, user_id, pass, device_name, &others).await?;
        let account = Self::from_parts(p, ticket_handle(user_id), session, keys, creds);
        Ok(SignIn::signed_in(account, Some(code)))
    }

    /// [`sign_in_ticket`](Account::sign_in_ticket) for an account with keys: unlock with the
    /// first kept record the gate lists as usable, else continue as a new device.
    async fn unlock_ticket(
        p: &Platform,
        user_id: &str,
        session: String,
        kept: Vec<DeviceCreds>,
    ) -> Result<SignIn, Error> {
        let mine: Vec<DeviceCreds> = kept.into_iter().filter(|c| c.user_id == user_id).collect();
        if mine.is_empty() {
            return Ok(SignIn::NewDevice {
                user_id: user_id.into(),
                session,
            });
        }
        // A refused unlock of a revoked device ends the session, and there is no second sign-in
        // with the same ticket: offer only the devices the gate lists as active and ready.
        let me = match p.gate("GET", "/me", Some(&session), None).await {
            Ok(me) => me,
            Err(e) => {
                end_session(p, &session).await;
                return Err(e);
            }
        };
        let usable: Vec<&str> = me["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|d| d["status"] == "active" && d["ready"] == true)
            .filter_map(|d| d["id"].as_str())
            .collect();
        let mut tries = mine
            .into_iter()
            .filter(|c| usable.contains(&c.device_id.as_str()))
            .peekable();
        // Other refusals leave the session as it was, so the next record uses it too. A refused
        // record is left as it is: only the caller ever replaces stored factors.
        while let Some(c) = tries.next() {
            match gate_unlock(p, &session, &c, p.now()).await {
                Ok(keys) => {
                    let account = Self::from_parts(p, ticket_handle(user_id), session, keys, c);
                    return Ok(SignIn::signed_in(account, None));
                }
                Err(e) if e.code() == Some("device_revoked") => return Err(e),
                Err(e @ Error::Api(..)) if tries.peek().is_some() => drop(e),
                Err(e) => {
                    end_session(p, &session).await;
                    return Err(e);
                }
            }
        }
        Ok(SignIn::NewDevice {
            user_id: user_id.into(),
            session,
        })
    }

    /// Stay signed in across a reload: unlock with a stored session and this device's stored
    /// factors, without the password. The Key Gate still has to agree, so a session that was
    /// signed out, a suspended or deleted account, or a revoked device is refused.
    pub async fn resume(
        p: &Platform,
        email: &str,
        session: &str,
        creds: DeviceCreds,
    ) -> Result<Account, Error> {
        let keys = gate_unlock(p, session, &creds, p.now()).await?;
        Ok(Self::from_parts(
            p,
            account_key(email),
            session.into(),
            keys,
            creds,
        ))
    }

    /// New device: open the keys with the recovery code and enroll this device. `email` is the
    /// one the person typed to sign in: the account is kept under it, never under an email the
    /// server sends (SPEC §8).
    pub async fn recover(
        p: &Platform,
        session: &str,
        user_id: &str,
        email: &str,
        code: &str,
        device_name: &str,
    ) -> Result<Account, Error> {
        let keys = gate_recovery_keys(p, session, user_id, code).await?;
        Self::enroll_recovered(p, session, user_id, email, keys, device_name).await
    }

    /// New device: open the keys with a passkey's PRF output for the fixed salt
    /// ([`passkey_salt`](crate::wraps::passkey_salt)), then enroll this device as
    /// [`recover`](Account::recover) does. `handle`: what the account is kept under (the email
    /// typed, or the ticket handle), never anything the server sends. `no_passkey` when the
    /// account holds no passkey with this id; `passkey_failed` when its wrap does not open (wrong
    /// bytes, or a wrap that is not this user's and this credential's): nothing is enrolled.
    pub async fn recover_with_passkey(
        p: &Platform,
        session: &str,
        user_id: &str,
        handle: &str,
        credential_id: &str,
        prf: &[u8; 32],
        device_name: &str,
    ) -> Result<Account, Error> {
        let keys = passkey_keys(p, session, user_id, credential_id, prf).await?;
        Self::enroll_recovered(p, session, user_id, handle, keys, device_name).await
    }

    /// New device: open the keys with the Keeper's secret for the sign-in `id_token` proves
    /// (made for `one_time`'s nonce), then enroll this device as [`recover`](Account::recover)
    /// does. `keeper_url` comes from the app, never from the server. `keeper_off`,
    /// `keeper_not_set`, `keeper_refused` (the Keeper's 401), `keeper_failed` (anything else,
    /// including a secret that does not open this user's wrap): nothing is enrolled.
    #[allow(clippy::too_many_arguments)]
    pub async fn recover_with_keeper(
        p: &Platform,
        session: &str,
        user_id: &str,
        handle: &str,
        keeper_url: &str,
        id_token: &str,
        one_time: &OneTimeKey,
        device_name: &str,
    ) -> Result<Account, Error> {
        let keys = keeper_keys(p, session, user_id, keeper_url, id_token, one_time).await?;
        Self::enroll_recovered(p, session, user_id, handle, keys, device_name).await
    }

    /// Enroll this device with keys a recovery opened, the account kept under `handle`.
    async fn enroll_recovered(
        p: &Platform,
        session: &str,
        user_id: &str,
        handle: &str,
        keys: UserKeys,
        device_name: &str,
    ) -> Result<Account, Error> {
        let creds = gate_enroll(p, session, user_id, &keys, device_name).await?;
        Ok(Self::from_parts(
            p,
            account_key(handle),
            session.into(),
            keys,
            creds,
        ))
    }

    /// New device, step 1: ask an existing device to approve. Show `code` to the user: it is made
    /// on this device, from its own keys and a secret part, never taken from the server.
    pub async fn request_approval(
        p: &Platform,
        session: &str,
        device_name: &str,
    ) -> Result<Pending, Error> {
        gate_request_approval(p, session, device_name).await
    }

    /// New device, step 2: `None` until approved; then this device is enrolled. A root that does
    /// not open with this request's code gives the request up: every later call fails, and the
    /// person starts again with a new request.
    pub async fn complete_approval(
        p: &Platform,
        session: &str,
        user_id: &str,
        email: &str,
        pending: &Pending,
    ) -> Result<Option<Account>, Error> {
        let Some(keys) = gate_approved_keys(p, session, user_id, pending).await? else {
            return Ok(None);
        };
        let creds = gate_enroll(p, session, user_id, &keys, pending.name()).await?;
        Ok(Some(Self::from_parts(
            p,
            account_key(email),
            session.into(),
            keys,
            creds,
        )))
    }

    /// Approve a pending device after the user typed the code it shows.
    pub async fn approve_device(&self, pending_id: &str, typed_code: &str) -> Result<(), Error> {
        gate_approve(
            &self.platform,
            &self.session,
            &self.keys,
            &self.user_id,
            pending_id,
            typed_code,
        )
        .await
    }

    /// Devices waiting for approval: `{id, name, sign_pub, box_pub, code, created}` each.
    pub async fn pending_devices(&self) -> Result<Vec<Value>, Error> {
        let r = self
            .platform
            .gate("GET", "/pending", Some(&self.session), None)
            .await?;
        Ok(r["pending"].as_array().cloned().unwrap_or_default())
    }

    /// Replace the recovery code. Needs the password. When this returns, the old code no longer
    /// works; show the new one to the user once.
    pub async fn new_recovery_code(&self, password: &str) -> Result<RecoveryCode, Error> {
        gate_check_password(&self.platform, &self.email, password).await?;
        self.replace_recovery_code().await
    }

    /// [`new_recovery_code`](Account::new_recovery_code) for an account that signs in with
    /// tickets: a fresh ticket for this account takes the place of the password (SPEC §7 item
    /// 17). Its session is ended at once. A ticket answered for anyone else, or for an account
    /// without keys, is [`Error::WrongUser`].
    pub async fn new_recovery_code_with_ticket(&self, ticket: &str) -> Result<RecoveryCode, Error> {
        match redeem(&self.platform, &self.user_id, ticket).await? {
            Redeemed::Session(session) => end_session(&self.platform, &session).await,
            Redeemed::Enroll(_) => return Err(Error::WrongUser),
        }
        self.replace_recovery_code().await
    }

    async fn replace_recovery_code(&self) -> Result<RecoveryCode, Error> {
        let code = RecoveryCode::generate();
        let r = self
            .platform
            .gate("POST", "/recovery/new", Some(&self.session), None)
            .await?;
        let gate = Secret::from_b64(&s(&r, "recovery_gate_secret")?)?;
        let wrap = Wrap::Recovery {
            code: &code,
            gate_secret: &gate,
            user: &self.user_id,
        }
        .seal(&self.keys);
        let proof = Claim::sign(
            &self.keys.signing,
            KIND_RECOVERY,
            &RecoveryProof {
                user: self.user_id.clone(),
                wrap,
                ticket: s(&r, "ticket")?,
                ts: self.platform.now(),
            },
        );
        self.platform
            .gate(
                "PUT",
                "/recovery",
                Some(&self.session),
                Some(json!({ "proof": proof })),
            )
            .await?;
        Ok(code)
    }

    /// Seal a wrap of this account's keys and record it: `/wraps/new` gives a fresh gate half and
    /// its ticket, and the proof is signed by the user's key (SPEC §7 item 18). Returns the
    /// gate's answer.
    async fn add_wrap(
        &self,
        method: &str,
        path: &str,
        kind: &str,
        reference: &str,
        name: &str,
        wrap: impl FnOnce(&Secret) -> String,
    ) -> Result<Value, Error> {
        let r = self
            .platform
            .gate("POST", "/wraps/new", Some(&self.session), None)
            .await?;
        let gate = Secret::from_b64(&s(&r, "gate_secret")?)?;
        let proof = Claim::sign(
            &self.keys.signing,
            KIND_WRAP,
            &WrapProof {
                user: self.user_id.clone(),
                kind: kind.into(),
                r#ref: reference.into(),
                name: name.into(),
                wrap: wrap(&gate),
                ticket: s(&r, "ticket")?,
                ts: self.platform.now(),
            },
        );
        self.platform
            .gate(
                method,
                path,
                Some(&self.session),
                Some(json!({ "proof": proof })),
            )
            .await
    }

    /// Record a passkey as a way into this account's keys: a wrap opened by `prf`, the 32 bytes
    /// the passkey's PRF gave for the fixed salt, with the credential id bound in. Returns the
    /// credential id. `passkey_exists` when this account already records it (nothing changed).
    pub async fn add_passkey(
        &self,
        credential_id: &str,
        name: &str,
        prf: &[u8; 32],
    ) -> Result<String, Error> {
        let prf = prf_secret(prf);
        let r = self
            .add_wrap(
                "POST",
                "/passkeys",
                "passkey",
                credential_id,
                name,
                |gate| {
                    Wrap::Passkey {
                        prf: &prf,
                        gate_secret: gate,
                        user: &self.user_id,
                        credential: credential_id,
                    }
                    .seal(&self.keys)
                },
            )
            .await?;
        if r["id"].as_str() != Some(credential_id) {
            return Err(Error::Protocol(
                "the server recorded another passkey than the one sent".into(),
            ));
        }
        Ok(credential_id.into())
    }

    /// This account's passkeys: `{id, name, created, last_used}` each, oldest first.
    pub async fn list_passkeys(&self) -> Result<Vec<Value>, Error> {
        wraps::passkeys(&self.platform, &self.session).await
    }

    /// Stop recording a passkey (`no_such_passkey` if this account does not).
    pub async fn remove_passkey(&self, credential_id: &str) -> Result<(), Error> {
        self.platform
            .gate(
                "DELETE",
                &format!("/passkeys/{}", crate::platform::urlencode(credential_id)),
                Some(&self.session),
                None,
            )
            .await
            .map(|_| ())
    }

    /// Record (or replace) this account's Keeper wrap, opened by the Keeper's secret for the
    /// sign-in `id_token` proves; the token must carry `one_time`'s nonce. `keeper_url` comes
    /// from the app, never from the server. The platform is asked first, so with the Keeper off
    /// (`keeper_off`) no token is sent anywhere. `keeper_refused`, `keeper_failed` as for
    /// [`recover_with_keeper`](Account::recover_with_keeper).
    pub async fn set_keeper(
        &self,
        keeper_url: &str,
        id_token: &str,
        one_time: &OneTimeKey,
    ) -> Result<(), Error> {
        wraps::keeper_set(&self.platform, &self.session).await?;
        let secret = keeper_secret(&self.platform, keeper_url, id_token, one_time).await?;
        self.add_wrap("PUT", "/keeper", "keeper", "", "", |gate| {
            Wrap::Keeper {
                keeper_secret: &secret,
                gate_secret: gate,
                user: &self.user_id,
            }
            .seal(&self.keys)
        })
        .await
        .map(|_| ())
    }

    /// Remove this account's Keeper wrap (`keeper_not_set` if there is none).
    pub async fn remove_keeper(&self) -> Result<(), Error> {
        self.platform
            .gate("DELETE", "/keeper", Some(&self.session), None)
            .await
            .map(|_| ())
    }

    pub async fn sign_out(&self) -> Result<(), Error> {
        self.platform
            .gate("POST", "/logout", Some(&self.session), None)
            .await
            .map(|_| ())
    }

    pub fn keys(&self) -> &UserKeys {
        &self.keys
    }
}
