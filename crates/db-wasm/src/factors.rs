//! The ways into an account's keys besides this device (`docs/db/SPEC.md` §8): the recovery
//! code, passkeys and the Keeper, for the signed-in account and for a new device.

use crate::error::{gate_error, keeper_unconfigured, local};
use crate::{Client, DbError, Enrolled, KnownPasskeys, PasskeyParams, Source};
use haystash_core::crypto;
use haystash_sdk::account::Account;
use haystash_sdk::wraps::{self, OneTimeKey};
use serde_json::{json, Value};
use std::rc::Rc;

/// What a new recovery code is authorised with.
enum Reauth {
    Password(String),
    /// A fresh ticket, for an account that signs in with tickets.
    Ticket(String),
}

impl Client {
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
            challenge: crypto::random::<32>(),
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
            crypto::wipe(&mut prf);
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
}
