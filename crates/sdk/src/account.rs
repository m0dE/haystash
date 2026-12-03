//! A gate-only account: the custody protocol of `Session` against the Key Gate, without the
//! storage-node network (no home stream, no escape hatch). Haystash DB apps use it to hold the
//! user's keys for locked columns (`docs/db/SPEC.md` §7, §8).

use crate::session::{
    gate_approve, gate_approved_keys, gate_check_password, gate_enroll, gate_recovery_keys,
    gate_signup, gate_unlock, s, NewAccount,
};
use crate::{DeviceCreds, Error, Pending, Platform, Session};
use haystash_core::claim::Claim;
use haystash_core::crypto::Secret;
use haystash_core::custody::{RecoveryCode, RecoveryProof, UserKeys, Wrap, KIND_RECOVERY};
use serde_json::{json, Value};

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
        creds: DeviceCreds,
    ) -> Account {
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
            return Ok(SignIn::SignedIn {
                account: Box::new(account),
                recovery_code: Some(code),
            });
        }
        let (user, mut session) = (s(&r, "user_id")?, s(&r, "session")?);
        let mut tries = kept.into_iter().filter(|c| c.user_id == user).peekable();
        if tries.peek().is_none() {
            return Ok(SignIn::NewDevice {
                user_id: user,
                session,
            });
        }
        // Each record kept for this user, in order, until one unlocks. A refused unlock may
        // end the session, so the next record gets a sign-in of its own. A refused record is
        // left as it is: only the caller ever replaces stored factors.
        let mut first = true;
        while let Some(c) = tries.next() {
            if !first {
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
            }
            first = false;
            match gate_unlock(p, &session, &c, p.now()).await {
                Ok(keys) => {
                    return Ok(SignIn::SignedIn {
                        account: Box::new(Self::from_parts(p, email, session, keys, c)),
                        recovery_code: None,
                    })
                }
                Err(e @ Error::Api(..)) if tries.peek().is_some() => drop(e),
                Err(e) => return Err(e),
            }
        }
        unreachable!("the loop returns on the last record")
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
            email.trim().to_lowercase(),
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
        let creds = gate_enroll(p, session, user_id, &keys, device_name).await?;
        Ok(Self::from_parts(
            p,
            email.trim().to_lowercase(),
            session.into(),
            keys,
            creds,
        ))
    }

    /// New device, step 1: ask an existing device to approve. Show `code` to the user (made on
    /// this device: see [`Session::request_approval`]).
    pub async fn request_approval(
        p: &Platform,
        session: &str,
        device_name: &str,
    ) -> Result<Pending, Error> {
        Session::request_approval(p, session, device_name).await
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
            email.trim().to_lowercase(),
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
