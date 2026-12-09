//! Signing up, in and out, and a new device's way in by recovery code or approval (`docs/db/SPEC.md`
//! §8): every auth call names the generation it was made in, and installs its account only if
//! no sign-out came since (`finish`).

use crate::error::{cancelled, gate_error, local, unconfirmed};
use crate::{Client, DbError, Enrolled, NewDevice, SignInOutcome, Source, User};
use haystash_sdk::account::{account_key, ticket_handle, Account, SignIn};
use haystash_sdk::{end_session, wraps, DeviceCreds, Error, Platform, Unconfirmed};
use serde_json::{json, Value};
use std::rc::Rc;

impl Client {
    /// An auth call made in `generation` may start: not refused, and no sign-out since. Returns
    /// the platform and this device's name.
    pub(crate) fn start(&self, generation: u32) -> Result<(Platform, String), DbError> {
        let i = self.inner.borrow();
        i.check()?;
        if i.generation != generation {
            return Err(cancelled());
        }
        Ok((i.platform.clone(), i.opts.device_name.clone()))
    }

    /// An auth call made in `generation` failed: after a sign-out that is only `cancelled`.
    pub(crate) fn failed(&self, generation: u32, e: DbError) -> DbError {
        if self.generation() == generation {
            e
        } else {
            cancelled()
        }
    }

    pub(crate) fn signed_in(&self) -> Result<Rc<Account>, DbError> {
        let i = self.inner.borrow();
        i.check()?;
        i.account
            .clone()
            .ok_or_else(|| local("not_signed_in", "sign in first"))
    }

    /// Install `account`, from a call made in `generation`, if it still may be. Otherwise report
    /// it as cancelled, ending its session only if this call created it.
    pub(crate) async fn finish(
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
    pub(crate) fn new_device(
        &self,
        generation: u32,
    ) -> Result<(Platform, String, NewDevice), DbError> {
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
