//! The `#[wasm_bindgen]` face of [`crate::Client`]. JavaScript supplies `fetch` and a timer;
//! values cross as JSON strings. Errors are JavaScript `Error`s carrying `code` and `status`.

use crate::{Client, DbError, Enrolled, Options, SignInOutcome};
use futures::FutureExt;
use haystash_core::locked::ManifestState;
use haystash_sdk::transport::{Fut, Response, Transport};
use haystash_sdk::{DeviceCreds, Platform};
use js_sys::{Function, Promise, Reflect, Uint8Array};
use serde_json::{json, Value};
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, JsFuture};

#[wasm_bindgen(start)]
pub fn start() {
    haystash_core::hlc::TIME_SOURCE.with(|t| {
        let _ = t.set(|| js_sys::Date::now() as u64);
    });
}

/// `fetch(method, url, headersJson, body)` resolves to `{status, body: Uint8Array}`.
struct JsTransport {
    fetch: Function,
    sleep: Function,
}

impl Transport for JsTransport {
    fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<(String, String)>,
        body: Option<Vec<u8>>,
    ) -> Fut<Result<Response, String>> {
        let body = body
            .map(|b| JsValue::from(Uint8Array::from(&b[..])))
            .unwrap_or(JsValue::NULL);
        let h = serde_json::to_string(
            &headers
                .into_iter()
                .collect::<std::collections::BTreeMap<_, _>>(),
        )
        .expect("headers serialize");
        let args = js_sys::Array::of4(&method.into(), &url.into(), &h.into(), &body);
        let call = self.fetch.apply(&JsValue::NULL, &args);
        async move {
            let v = JsFuture::from(Promise::from(call.map_err(|_| "fetch failed")?))
                .await
                .map_err(|_| "fetch failed")?;
            let status = Reflect::get(&v, &"status".into())
                .ok()
                .and_then(|s| s.as_f64())
                .unwrap_or(0.0) as u16;
            let body = Reflect::get(&v, &"body".into())
                .map(|b| Uint8Array::new(&b).to_vec())
                .unwrap_or_default();
            Ok(Response { status, body })
        }
        .boxed_local()
    }
    fn sleep(&self, ms: u64) -> Fut<()> {
        let p = self
            .sleep
            .call1(&JsValue::NULL, &JsValue::from_f64(ms as f64));
        async move {
            if let Ok(p) = p {
                let _ = JsFuture::from(Promise::from(p)).await;
            }
        }
        .boxed_local()
    }
    fn now(&self) -> u64 {
        js_sys::Date::now() as u64
    }
}

fn err(e: DbError) -> JsValue {
    let x = js_sys::Error::new(&e.message);
    let _ = Reflect::set(&x, &"code".into(), &e.code.into());
    let _ = Reflect::set(&x, &"status".into(), &JsValue::from(e.status));
    x.into()
}

fn bad_input(what: &str) -> JsValue {
    err(DbError {
        code: "invalid_rows",
        message: format!("{what} must be JSON"),
        status: 0,
    })
}

fn parse(text: &str, what: &str) -> Result<Value, JsValue> {
    serde_json::from_str(text).map_err(|_| bad_input(what))
}

fn enrolled(e: Enrolled) -> Value {
    let unconfirmed = e
        .unconfirmed
        .map(|u| json!({ "code": u.code, "message": u.message, "status": u.status }));
    json!({ "user": e.user, "creds": e.creds, "recoveryCode": e.recovery_code, "cancelled": e.cancelled, "unconfirmed": unconfirmed, "replaces": e.replaces })
}

/// `kept`: an array of factor records, current first; one record; or "".
fn kept_factors(kept: &str) -> Vec<DeviceCreds> {
    serde_json::from_str(kept)
        .or_else(|_| serde_json::from_str::<DeviceCreds>(kept).map(|c| vec![c]))
        .unwrap_or_default()
}

/// A sign-in's outcome, with its `status`.
fn outcome(o: SignInOutcome) -> Value {
    match o {
        SignInOutcome::SignedIn(e) => {
            let mut v = enrolled(e);
            v["status"] = json!("signed_in");
            v
        }
        SignInOutcome::NewDevice {
            user,
            refused,
            has_passkey,
            has_keeper,
        } => {
            json!({ "status": "new_device", "user": user, "refused": refused, "hasPasskey": has_passkey, "hasKeeper": has_keeper })
        }
        SignInOutcome::Unconfirmed(e) => {
            let mut v = enrolled(e);
            v["status"] = json!("unconfirmed");
            v
        }
    }
}

/// A passkey's PRF output, as it crossed from JavaScript: exactly 32 bytes, copied out of the
/// array at once (JavaScript wipes its own copy after the call).
fn prf_bytes(prf: &Uint8Array) -> Result<[u8; 32], JsValue> {
    if prf.length() != 32 {
        return Err(err(DbError {
            code: "passkey_unsupported",
            message: "a passkey's PRF output must be exactly 32 bytes".into(),
            status: 0,
        }));
    }
    let mut out = [0u8; 32];
    prf.copy_to(&mut out);
    Ok(out)
}

fn wipe(bytes: &mut [u8; 32]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

/// The device client for one server. Every method that talks to the Key Gate returns a
/// Promise of a JSON string.
#[wasm_bindgen]
pub struct DbClient {
    c: Client,
}

/// A Promise of `call`'s value as a JSON string.
fn later(call: impl std::future::Future<Output = Result<Value, JsValue>> + 'static) -> Promise {
    future_to_promise(async move { Ok(JsValue::from_str(&call.await?.to_string())) })
}

macro_rules! promise {
    ($self:ident, |$c:ident| $body:expr) => {{
        let $c = $self.c.clone();
        future_to_promise(async move {
            let v: Value = $body;
            Ok(JsValue::from_str(&v.to_string()))
        })
    }};
}

#[wasm_bindgen]
impl DbClient {
    /// `state`: the stored manifest state JSON, or undefined if none was ever stored (present
    /// but empty or invalid is refused). `pins`: JSON array of "table.column". `keeper_url`:
    /// the app's `keeper.url` option (checked by JavaScript), or undefined.
    #[wasm_bindgen(constructor)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base: &str,
        fetch: Function,
        sleep: Function,
        state: Option<String>,
        gate_key: Option<String>,
        pins: &str,
        device_name: String,
        keeper_url: Option<String>,
    ) -> Result<DbClient, JsValue> {
        let state: ManifestState = match state {
            None => ManifestState::default(),
            Some(text) => {
                let state = serde_json::from_str(&text).map_err(|_| {
                    err(DbError {
                        code: "storage_unreadable",
                        message: "the stored list of locked columns is unreadable".into(),
                        status: 0,
                    })
                })?;
                crate::check_state(&state).map_err(err)?;
                state
            }
        };
        let pins: Vec<String> = serde_json::from_str(pins).map_err(|_| {
            err(DbError {
                code: "bad_pin",
                message: "pinned must be a list of \"table.column\"".into(),
                status: 0,
            })
        })?;
        crate::check_pins(&pins).map_err(err)?;
        let http: haystash_sdk::Http = Rc::new(JsTransport { fetch, sleep });
        Ok(DbClient {
            c: Client::new(
                Platform::new(base, http),
                state,
                Options {
                    gate_key,
                    pins,
                    device_name,
                    keeper_url,
                },
            ),
        })
    }

    /// Throws the error that stopped this client, if one did.
    pub fn check(&self) -> Result<(), JsValue> {
        self.c.check().map_err(err)
    }

    /// Check and use a `GET /v1/manifest` response. Returns the accepted version.
    #[wasm_bindgen(js_name = applyManifest)]
    pub fn apply_manifest(&self, json: &str) -> Result<f64, JsValue> {
        self.c.apply_manifest(json).map(|v| v as f64).map_err(err)
    }

    /// JSON to store, so the device rules hold after a reload. Store it only as the result of
    /// `mergeStored` with what is stored, under the same lock.
    #[wasm_bindgen(js_name = manifestState)]
    pub fn manifest_state(&self) -> String {
        serde_json::to_string(&self.c.manifest_state()).expect("state serializes")
    }

    /// Merge the stored manifest state (JSON, or undefined if none) into this client's:
    /// `{write, ahead}` (see `Client::merge_stored`).
    #[wasm_bindgen(js_name = mergeStored)]
    pub fn merge_stored(&self, stored: Option<String>) -> Result<String, JsValue> {
        let m = self.c.merge_stored(stored.as_deref()).map_err(err)?;
        Ok(serde_json::to_string(&m).expect("serializes"))
    }

    #[wasm_bindgen(js_name = manifestVersion)]
    pub fn manifest_version(&self) -> f64 {
        self.c.manifest_version() as f64
    }

    /// Does this `x-haystash-manifest` header name a newer manifest?
    #[wasm_bindgen(js_name = isStale)]
    pub fn is_stale(&self, header: &str) -> bool {
        self.c.is_stale(header)
    }

    /// Throws `locked_column` if any of `columns` (JSON array) is a manifest column of `table`.
    #[wasm_bindgen(js_name = checkColumns)]
    pub fn check_columns(&self, table: &str, columns: &str) -> Result<(), JsValue> {
        self.c.check().map_err(err)?;
        let cols: Vec<String> = serde_json::from_str(columns).map_err(|_| bad_input("columns"))?;
        self.c.check_columns(table, &cols).map_err(err)
    }

    /// Rows (JSON array) with every locked value replaced by a Device cell.
    #[wasm_bindgen(js_name = lockRows)]
    pub fn lock_rows(&self, table: &str, rows: &str) -> Result<String, JsValue> {
        self.c.check().map_err(err)?;
        let rows = parse(rows, "rows")?;
        Ok(self.c.lock_rows(table, &rows).map_err(err)?.to_string())
    }

    /// `{rows, settle: [{pk, set}], hidden}`: the rows opened; the body of the settle request,
    /// to post exactly as it is (each row's primary key as the server sent it, and its Device
    /// cells); and a key this client asked for on its own and removed from `rows`, or null.
    /// `select`: the app's own `select` for a read, or undefined for a write.
    #[wasm_bindgen(js_name = openRows)]
    pub fn open_rows(
        &self,
        table: &str,
        rows: &str,
        select: Option<String>,
    ) -> Result<String, JsValue> {
        self.c.check().map_err(err)?;
        let rows = parse(rows, "rows")?;
        let o = self
            .c
            .open_rows_selected(table, &rows, select.as_deref())
            .map_err(err)?;
        let settle: Vec<Value> = o
            .settle
            .into_iter()
            .map(|(pk, set)| crate::settle_entry(pk, set))
            .collect();
        Ok(json!({ "rows": o.rows, "settle": settle, "hidden": o.hidden }).to_string())
    }

    // ---- Offline tables (SPEC §8, "Offline tables"; see offline.rs) ----

    /// Open `user`'s local copy with its stored storage key, or a fresh one (`stored`
    /// undefined). Returns the key to store.
    #[wasm_bindgen(js_name = localOpen)]
    pub fn local_open(&self, user: &str, stored: Option<String>) -> Result<String, JsValue> {
        self.c.local_open(user, stored.as_deref()).map_err(err)
    }

    #[wasm_bindgen(js_name = localClose)]
    pub fn local_close(&self) {
        self.c.local_close()
    }

    #[wasm_bindgen(js_name = localUser)]
    pub fn local_user(&self) -> Option<String> {
        self.c.local_user()
    }

    #[wasm_bindgen(js_name = localKeysOpen)]
    pub fn local_keys_open(&self) -> bool {
        self.c.local_keys_open()
    }

    /// A record (`json`) sealed for `store` and `key`, as bytes to store.
    #[wasm_bindgen(js_name = localSeal)]
    pub fn local_seal(&self, store: &str, key: &str, json: &str) -> Result<Uint8Array, JsValue> {
        let sealed = self
            .c
            .local_seal(store, key, json.as_bytes())
            .map_err(err)?;
        Ok(Uint8Array::from(&sealed[..]))
    }

    /// The record a stored `sealed` holds; `storage_unreadable` if it does not open.
    #[wasm_bindgen(js_name = localUnseal)]
    pub fn local_unseal(
        &self,
        store: &str,
        key: &str,
        sealed: &Uint8Array,
    ) -> Result<String, JsValue> {
        let bytes = self
            .c
            .local_unseal(store, key, &sealed.to_vec())
            .map_err(err)?;
        String::from_utf8(bytes).map_err(|_| bad_input("a local record"))
    }

    /// While the keys are open, the `meta` record `box` to store; otherwise undefined.
    #[wasm_bindgen(js_name = localBoxRecord)]
    pub fn local_box_record(&self) -> Result<Option<Uint8Array>, JsValue> {
        let r = self.c.local_box_record().map_err(err)?;
        Ok(r.map(|b| Uint8Array::from(&b[..])))
    }

    #[wasm_bindgen(js_name = localUseBoxRecord)]
    pub fn local_use_box_record(&self, sealed: &Uint8Array) -> Result<(), JsValue> {
        self.c.local_use_box_record(&sealed.to_vec()).map_err(err)
    }

    /// JSON array of `table`'s manifest columns, in any state.
    #[wasm_bindgen(js_name = manifestColumns)]
    pub fn manifest_columns(&self, table: &str) -> String {
        json!(self.c.manifest_columns(table)).to_string()
    }

    /// JSON `[[column, state], …]` of `table`'s manifest columns.
    #[wasm_bindgen(js_name = manifestStates)]
    pub fn manifest_states(&self, table: &str) -> String {
        json!(self.c.manifest_states(table)).to_string()
    }

    /// JSON array of the indexes of `rows` (as the server sent them) that may not be stored
    /// (see `Client::local_check`).
    #[wasm_bindgen(js_name = localCheck)]
    pub fn local_check(&self, table: &str, rows: &str) -> Result<String, JsValue> {
        let rows = parse(rows, "rows")?;
        Ok(json!(self.c.local_check(table, &rows).map_err(err)?).to_string())
    }

    /// Rows written to the local copy, every locked value a cell (`k` or `o`).
    #[wasm_bindgen(js_name = lockLocal)]
    pub fn lock_local(&self, table: &str, rows: &str) -> Result<String, JsValue> {
        let rows = parse(rows, "rows")?;
        Ok(self.c.lock_local(table, &rows).map_err(err)?.to_string())
    }

    /// `{rows, settle}` for rows of the local copy (see `Client::open_local`).
    #[wasm_bindgen(js_name = openLocal)]
    pub fn open_local(&self, table: &str, rows: &str, settle: bool) -> Result<String, JsValue> {
        let rows = parse(rows, "rows")?;
        Ok(self
            .c
            .open_local(table, &rows, settle)
            .map_err(err)?
            .to_string())
    }

    /// Does a request on `table` need `GET /v1/schema` first (for its primary key)?
    #[wasm_bindgen(js_name = schemaWanted)]
    pub fn schema_wanted(&self, table: &str) -> bool {
        self.c.schema_wanted(table)
    }

    /// Use a `GET /v1/schema` response body.
    #[wasm_bindgen(js_name = useSchema)]
    pub fn use_schema(&self, json: &str) -> Result<(), JsValue> {
        self.c.use_schema(json).map_err(err)
    }

    /// The `select` to send for a read the app made with `select`.
    #[wasm_bindgen(js_name = readSelect)]
    pub fn read_select(&self, table: &str, select: &str) -> String {
        self.c.read_select(table, select)
    }

    /// `{id, email}` or null, as JSON.
    pub fn user(&self) -> String {
        json!(self.c.user()).to_string()
    }

    /// The bearer token for `/v1` requests, if signed in.
    pub fn session(&self) -> Option<String> {
        self.c.session()
    }

    /// The generation to pass to an auth call made now; a `signOut` changes it.
    pub fn generation(&self) -> u32 {
        self.c.generation()
    }

    /// `held`: JSON array of every user id this device holds factors for, or "".
    #[wasm_bindgen(js_name = signUp)]
    pub fn sign_up(
        &self,
        email: String,
        password: String,
        name: String,
        held: String,
        generation: u32,
    ) -> Promise {
        promise!(self, |c| {
            let held: Vec<String> = serde_json::from_str(&held).unwrap_or_default();
            enrolled(
                c.sign_up_holding(&email, &password, &name, &held, generation)
                    .await
                    .map_err(err)?,
            )
        })
    }

    /// `creds`: the device factors kept for this email (JSON): an array, current first, then
    /// the ones set aside, newest first; one record; or "". `held`: JSON array of every user id
    /// this device holds factors for, or "".
    #[wasm_bindgen(js_name = signIn)]
    pub fn sign_in(
        &self,
        email: String,
        password: String,
        creds: String,
        held: String,
        generation: u32,
    ) -> Promise {
        promise!(self, |c| {
            let held: Vec<String> = serde_json::from_str(&held).unwrap_or_default();
            outcome(
                c.sign_in_kept(&email, &password, kept_factors(&creds), &held, generation)
                    .await
                    .map_err(err)?,
            )
        })
    }

    /// Sign in with a ticket from the app's backend, for `user_id` (§8). `kept`: the factors
    /// kept for `id:<user_id>`, as for `signIn`; `held` as for `signIn`. The same outcomes.
    #[wasm_bindgen(js_name = signInWithTicket)]
    pub fn sign_in_with_ticket(
        &self,
        user_id: String,
        ticket: String,
        kept: String,
        held: String,
        generation: u32,
    ) -> Promise {
        promise!(self, |c| {
            let held: Vec<String> = serde_json::from_str(&held).unwrap_or_default();
            outcome(
                c.sign_in_ticket(&user_id, &ticket, kept_factors(&kept), &held, generation)
                    .await
                    .map_err(err)?,
            )
        })
    }

    /// Stay signed in: `creds` are this device's stored factors (JSON).
    pub fn resume(
        &self,
        email: String,
        session: String,
        creds: String,
        generation: u32,
    ) -> Promise {
        promise!(self, |c| {
            let creds: DeviceCreds = serde_json::from_str(&creds).map_err(|_| {
                err(DbError {
                    code: "session_refused",
                    message: "the stored device factors are unreadable".into(),
                    status: 0,
                })
            })?;
            enrolled(
                c.resume(&email, &session, creds, generation)
                    .await
                    .map_err(err)?,
            )
        })
    }

    pub fn recover(&self, code: String, generation: u32) -> Promise {
        promise!(self, |c| enrolled(
            c.recover(&code, generation).await.map_err(err)?
        ))
    }

    /// `{code, id}`: the code to show on this device, and the id to poll with.
    #[wasm_bindgen(js_name = requestApproval)]
    pub fn request_approval(&self, generation: u32) -> Promise {
        promise!(self, |c| {
            let (code, id) = c.request_approval(generation).await.map_err(err)?;
            json!({ "code": code, "id": id })
        })
    }

    /// null until approved, then `{user, creds}`. `generation`: that of `requestApproval`;
    /// `id`: what it returned.
    #[wasm_bindgen(js_name = pollApproval)]
    pub fn poll_approval(&self, generation: u32, id: u32) -> Promise {
        promise!(
            self,
            |c| match c.poll_approval(generation, id).await.map_err(err)? {
                Some(e) => enrolled(e),
                None => Value::Null,
            }
        )
    }

    /// New device: the credential ids of the account's passkeys (JSON array), for
    /// `allowCredentials`, as listed when the sign-in was answered (no request); `no_passkey`
    /// when it has none.
    #[wasm_bindgen(js_name = newDevicePasskeys)]
    pub fn new_device_passkeys(&self, generation: u32) -> Result<String, JsValue> {
        let ids = self.c.new_device_passkeys(generation).map_err(err)?;
        Ok(json!(ids).to_string())
    }

    /// The signed-in account's passkey credential ids this client knows (JSON array; empty
    /// until filled): what `addPasskey` excludes, with no request.
    #[wasm_bindgen(js_name = knownPasskeys)]
    pub fn known_passkeys(&self) -> String {
        json!(self.c.known_passkeys()).to_string()
    }

    /// Fill `knownPasskeys` for the signed-in account (in the background after a sign-in).
    #[wasm_bindgen(js_name = refreshPasskeys)]
    pub fn refresh_passkeys(&self) -> Promise {
        let call = self.c.refresh_passkeys();
        later(async move {
            call.await.map_err(err)?;
            Ok(json!(true))
        })
    }

    /// New device: enroll with a passkey. `prf`: the 32 bytes it gave for the fixed salt.
    #[wasm_bindgen(js_name = usePasskey)]
    pub fn use_passkey(&self, credential_id: String, prf: Uint8Array, generation: u32) -> Promise {
        let prf = prf_bytes(&prf);
        promise!(self, |c| {
            let mut prf = prf?;
            let r = c.use_passkey(&credential_id, &prf, generation).await;
            wipe(&mut prf);
            enrolled(r.map_err(err)?)
        })
    }

    /// New device: enroll with the Keeper, for an id token made with the last `keeperNonce`.
    #[wasm_bindgen(js_name = useKeeper)]
    pub fn use_keeper(&self, id_token: String, generation: u32) -> Promise {
        promise!(self, |c| enrolled(
            c.use_keeper(&id_token, generation).await.map_err(err)?
        ))
    }

    /// `{salt, challenge}`, each a `Uint8Array` of 32 bytes: the fixed PRF salt, and a fresh
    /// random challenge (checked by nobody).
    #[wasm_bindgen(js_name = passkeyParams)]
    pub fn passkey_params(&self) -> JsValue {
        let p = self.c.passkey_params();
        let o = js_sys::Object::new();
        let _ = Reflect::set(&o, &"salt".into(), &Uint8Array::from(&p.salt[..]));
        let _ = Reflect::set(&o, &"challenge".into(), &Uint8Array::from(&p.challenge[..]));
        o.into()
    }

    /// A fresh one-time key, held here for the next `setKeeper` or `useKeeper`: the nonce to
    /// pass to the Google or Apple sign-in.
    #[wasm_bindgen(js_name = keeperNonce)]
    pub fn keeper_nonce(&self) -> Result<String, JsValue> {
        self.c.keeper_nonce().map_err(err)
    }

    /// This and the next five use the session signed in now, when they are called.
    #[wasm_bindgen(js_name = addPasskey)]
    pub fn add_passkey(&self, credential_id: String, name: String, prf: Uint8Array) -> Promise {
        let call = prf_bytes(&prf).map(|mut prf| {
            let call = self.c.add_passkey(&credential_id, &name, &prf);
            wipe(&mut prf);
            call
        });
        later(async move { Ok(json!(call?.await.map_err(err)?)) })
    }

    #[wasm_bindgen(js_name = listPasskeys)]
    pub fn list_passkeys(&self) -> Promise {
        let call = self.c.list_passkeys();
        later(async move { Ok(json!(call.await.map_err(err)?)) })
    }

    #[wasm_bindgen(js_name = removePasskey)]
    pub fn remove_passkey(&self, id: String) -> Promise {
        let call = self.c.remove_passkey(&id);
        later(async move {
            call.await.map_err(err)?;
            Ok(json!(true))
        })
    }

    #[wasm_bindgen(js_name = setKeeper)]
    pub fn set_keeper(&self, id_token: String) -> Promise {
        let call = self.c.set_keeper(&id_token);
        later(async move {
            call.await.map_err(err)?;
            Ok(json!(true))
        })
    }

    #[wasm_bindgen(js_name = removeKeeper)]
    pub fn remove_keeper(&self) -> Promise {
        let call = self.c.remove_keeper();
        later(async move {
            call.await.map_err(err)?;
            Ok(json!(true))
        })
    }

    /// This and the next two use the session signed in now, when they are called.
    #[wasm_bindgen(js_name = approveDevice)]
    pub fn approve_device(&self, id: String, code: String) -> Promise {
        let call = self.c.approve_device(&id, &code);
        later(async move {
            call.await.map_err(err)?;
            Ok(json!(true))
        })
    }

    #[wasm_bindgen(js_name = pendingDevices)]
    pub fn pending_devices(&self) -> Promise {
        let call = self.c.pending_devices();
        later(async move { Ok(json!(call.await.map_err(err)?)) })
    }

    #[wasm_bindgen(js_name = newRecoveryCode)]
    pub fn new_recovery_code(&self, password: String) -> Promise {
        let call = self.c.new_recovery_code(&password);
        later(async move { Ok(json!(call.await.map_err(err)?)) })
    }

    /// A new recovery code, with a fresh ticket in place of the password.
    #[wasm_bindgen(js_name = newRecoveryCodeWithTicket)]
    pub fn new_recovery_code_with_ticket(&self, ticket: String) -> Promise {
        let call = self.c.new_recovery_code_with_ticket(&ticket);
        later(async move { Ok(json!(call.await.map_err(err)?)) })
    }

    /// The server answered 401 to a call made with `session`: if it is still this device's
    /// session, sign out here at once, with no request. Returns whether it was.
    #[wasm_bindgen(js_name = sessionEnded)]
    pub fn session_ended(&self, session: &str) -> bool {
        self.c.session_ended(session)
    }

    /// End a stored session at the gate that could not be deleted here, best effort.
    #[wasm_bindgen(js_name = endSession)]
    pub fn end_session(&self, session: String) -> Promise {
        let ending = self.c.end_stored_session(session);
        future_to_promise(async move {
            ending.await;
            Ok(JsValue::TRUE)
        })
    }

    /// Signs out before returning (see `Client::sign_out`); the Promise ends the gate sessions.
    #[wasm_bindgen(js_name = signOut)]
    pub fn sign_out(&self, cancel: bool) -> Promise {
        let ending = self.c.sign_out(cancel);
        future_to_promise(async move {
            ending.await.map_err(err)?;
            Ok(JsValue::TRUE)
        })
    }
}
