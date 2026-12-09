//! The custody protocol with the Key Gate (`docs/db/SPEC.md` §7, §8): sign-up, unlock,
//! recovery, enrolment and device approval. [`Account`](crate::Account) builds on it.

use crate::transport::Http;
use crate::Error;
use haystash_core::claim::Claim;
use haystash_core::crypto::{BoxKey, Secret, SigningKey};
use haystash_core::custody::{
    self, Approval, ApprovalSecret, DeviceProof, DirectoryEntry, RecoveryCode, UnlockProof,
    UserKeys, Wrap,
};
use haystash_core::encoding::{b64, unb64};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};

// ---- platform (Key Gate) client ----------------------------------------------------------

#[derive(Clone)]
pub struct Platform {
    pub base: String,
    http: Http,
}

impl Platform {
    pub fn new(base: &str, http: Http) -> Self {
        Platform {
            base: base.trim_end_matches('/').into(),
            http,
        }
    }
    /// The same transport for another server (the Keeper, SPEC §13).
    pub fn with_base(&self, base: &str) -> Self {
        Platform::new(base, self.http.clone())
    }
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value, Error> {
        let headers = session
            .map(|s| vec![("authorization".to_string(), format!("Bearer {s}"))])
            .unwrap_or_default();
        let r = self
            .http
            .request(
                method,
                &format!("{}{path}", self.base),
                headers,
                body.map(|b| serde_json::to_vec(&b).unwrap()),
            )
            .await
            .map_err(Error::Network)?;
        let v = r.json();
        if !r.ok() {
            return Err(Error::Api(
                r.status,
                v["error"].as_str().unwrap_or("request failed").into(),
                v["code"].as_str().map(String::from),
            ));
        }
        Ok(v)
    }
    pub async fn gate(
        &self,
        method: &str,
        path: &str,
        session: Option<&str>,
        body: Option<Value>,
    ) -> Result<Value, Error> {
        self.call(method, &format!("/gate/v1{path}"), session, body)
            .await
    }
    /// The transport's clock (ms since epoch).
    pub(crate) fn now(&self) -> u64 {
        self.http.now()
    }
    /// Wait on the transport's timer.
    pub(crate) async fn sleep(&self, ms: u64) {
        self.http.sleep(ms).await
    }
}

pub(crate) fn s(v: &Value, k: &str) -> Result<String, Error> {
    v[k].as_str()
        .map(String::from)
        .ok_or_else(|| Error::Protocol(format!("missing {k}")))
}

/// What a device stores about itself. Useless without the gate secret (P3).
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct DeviceCreds {
    pub user_id: String,
    pub device_id: String,
    pub device_secret: String,
    pub device_seed: String,
    /// Set by this device on the factors of a sign-up, claim or enrolment whose last step it
    /// could not confirm ([`Unconfirmed`]); cleared once they unlock, which proves the account
    /// was finished. Never taken from anything the server sends. A ticket sign-in may enrol
    /// again over factors that all carry it (SPEC §8).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unconfirmed: bool,
}

pub(crate) struct DeviceKeys {
    pub(crate) sign: SigningKey,
    pub(crate) boxk: BoxKey,
}

pub(crate) fn device_keys(seed: &Secret) -> DeviceKeys {
    DeviceKeys {
        sign: SigningKey::from_seed(&seed.derive("device/sign")),
        boxk: BoxKey::from_seed(&seed.derive("device/box")),
    }
}

/// A new device's request for approval (SPEC §8). `code` is what the device shows: the first
/// part computed from its own keys, then a secret part the server never sees.
pub struct Pending {
    pub id: String,
    pub code: String,
    seed: Secret,
    secret: ApprovalSecret,
    /// The name this device asked to be enrolled under.
    name: String,
    /// Set once a root that does not open with `secret` arrived: the request is given up.
    abandoned: AtomicBool,
}

/// What a request that was given up answers, every time.
const ABANDONED: &str = "this approval request received keys that do not open with the code this device shows, so it was given up: start again";

impl Pending {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }
    /// No approval requested yet (the slot holds only the sign-in context).
    pub fn placeholder() -> Self {
        Pending {
            id: String::new(),
            code: String::new(),
            seed: Secret::random(),
            secret: ApprovalSecret::random(),
            name: String::new(),
            abandoned: AtomicBool::new(false),
        }
    }
    /// Was this request given up, after a root that did not open with its code?
    pub fn abandoned(&self) -> bool {
        self.abandoned.load(Ordering::SeqCst)
    }
}

// ---- the custody protocol with the gate ------------------------------------------------------

/// A sign-up or claim whose `/signup/complete` could not be confirmed, even after retrying
/// (SPEC §7 item 10). The account may or may not be active. Keep `creds` as this device's
/// factors and show `code` once; then sign in (it was finished) or sign up again (it was not).
pub struct Unconfirmed {
    pub user_id: String,
    pub creds: DeviceCreds,
    pub code: RecoveryCode,
}

/// Never shows the factors or the code.
impl std::fmt::Debug for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unconfirmed")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

/// How many times `/signup/complete` is sent before the sign-up is reported unconfirmed, and
/// the wait before each repeat (times the attempt number).
const COMPLETE_ATTEMPTS: u64 = 3;
const COMPLETE_BACKOFF_MS: u64 = 250;

/// What signing up leaves a device with. Show `code` to the user once.
pub(crate) struct NewAccount {
    pub(crate) session: String,
    pub(crate) keys: UserKeys,
    pub(crate) creds: DeviceCreds,
    pub(crate) code: RecoveryCode,
}

/// The first device of a new account, made on this device: the user's keys, the device's own,
/// and the directory entry that names the account (SPEC §7 item 2).
pub(crate) struct FirstDevice {
    keys: UserKeys,
    seed: Secret,
    device_secret: Secret,
    entry: Claim,
}

impl FirstDevice {
    /// `email`: what the directory entry names the account as (an email, or `id:<user id>`).
    pub(crate) fn new(email: &str) -> FirstDevice {
        let keys = UserKeys::generate();
        let entry = Claim::sign(
            &keys.signing,
            custody::KIND_DIRECTORY,
            &DirectoryEntry {
                email: email.into(),
                sign_pub: keys.sign_public_b64(),
                box_pub: keys.box_public_b64(),
            },
        );
        FirstDevice {
            keys,
            seed: Secret::random(),
            device_secret: Secret::random(),
            entry,
        }
    }

    /// What `/signup` and `/enroll` both carry: `sign_pub`, `box_pub`, `entry` and `device`.
    pub(crate) fn body(&self, device_name: &str) -> Map<String, Value> {
        let dk = device_keys(&self.seed);
        obj(json!({
            "sign_pub": self.keys.sign_public_b64(),
            "box_pub": self.keys.box_public_b64(),
            "entry": self.entry,
            "device": { "name": device_name, "key": b64(dk.sign.public()) },
        }))
    }
}

/// Sign up (or claim an imported account) at the gate, enrolling this device. `email` is
/// already trimmed and lower-cased.
///
/// `held`: user ids this device already holds factors for. An answer naming one of them is
/// [`Error::SignUpRefused`], before anything is finished or stored. The rest is
/// [`gate_finish_first_device`].
pub(crate) async fn gate_signup(
    p: &Platform,
    email: &str,
    name: &str,
    password: &str,
    device_name: &str,
    held: &[String],
) -> Result<NewAccount, Error> {
    let first = FirstDevice::new(email);
    let mut body = first.body(device_name);
    body.insert("email".into(), json!(email));
    body.insert("name".into(), json!(name));
    body.insert("password".into(), json!(password));
    let r = p
        .gate("POST", "/signup", None, Some(Value::Object(body)))
        .await?;
    gate_finish_first_device(p, first, &r, held).await
}

/// Finish a new account from the gate's answer to `/signup` or `/enroll`: seal the device and
/// recovery wraps and send `/signup/complete`.
///
/// A `/signup/complete` whose answer is lost (or a 5xx) is sent again, identically: the gate
/// gives an identical repeat the same answer. If none is heard, the result is
/// [`Error::Unconfirmed`], carrying the device's factors and the recovery code. A refusal (4xx)
/// is returned as it is, unless an earlier attempt may have got through.
///
/// `held`: an answer naming one of these user ids is [`Error::SignUpRefused`], before anything
/// is finished or stored.
pub(crate) async fn gate_finish_first_device(
    p: &Platform,
    first: FirstDevice,
    r: &Value,
    held: &[String],
) -> Result<NewAccount, Error> {
    let finished = finish_first_device(p, first, r, held).await;
    // Any failure but an unconfirmed one leaves the account unfinished: end its session (a
    // repeat of an unconfirmed last step may still be on its way, so that one is left alone).
    if let (Err(e), Some(session)) = (&finished, r["session"].as_str()) {
        if !matches!(e, Error::Unconfirmed(_)) {
            end_session(p, session).await;
        }
    }
    finished
}

async fn finish_first_device(
    p: &Platform,
    first: FirstDevice,
    r: &Value,
    held: &[String],
) -> Result<NewAccount, Error> {
    let FirstDevice {
        keys,
        seed,
        device_secret,
        ..
    } = first;
    let (user, device, session) = (s(r, "user_id")?, s(r, "device_id")?, s(r, "session")?);
    if held.contains(&user) {
        return Err(Error::SignUpRefused);
    }
    let (dgs, rgs) = (
        Secret::from_b64(&s(r, "device_gate_secret")?)?,
        Secret::from_b64(&s(r, "recovery_gate_secret")?)?,
    );
    let code = RecoveryCode::generate();
    let device_wrap = Wrap::Device {
        device_secret: &device_secret,
        gate_secret: &dgs,
        user: &user,
        device: &device,
    }
    .seal(&keys);
    let recovery_wrap = Wrap::Recovery {
        code: &code,
        gate_secret: &rgs,
        user: &user,
    }
    .seal(&keys);
    let complete =
        json!({ "device_id": device, "device_wrap": device_wrap, "recovery_wrap": recovery_wrap });
    let creds = DeviceCreds {
        user_id: user.clone(),
        device_id: device,
        device_secret: device_secret.export_factor(),
        device_seed: seed.export_factor(),
        unconfirmed: false,
    };
    let mut attempt = 1;
    loop {
        let e = match p
            .gate(
                "POST",
                "/signup/complete",
                Some(&session),
                Some(complete.clone()),
            )
            .await
        {
            Ok(_) => break,
            Err(e) => e,
        };
        let unheard = matches!(e, Error::Network(_) | Error::Api(500..=599, _, _));
        if !unheard && attempt == 1 {
            return Err(e);
        }
        if !unheard || attempt == COMPLETE_ATTEMPTS {
            return Err(Error::Unconfirmed(Box::new(Unconfirmed {
                user_id: user,
                creds: DeviceCreds {
                    unconfirmed: true,
                    ..creds
                },
                code,
            })));
        }
        p.sleep(COMPLETE_BACKOFF_MS * attempt).await;
        attempt += 1;
    }
    Ok(NewAccount {
        session,
        keys,
        creds,
        code,
    })
}

/// Unlock with an enrolled device: the gate's factor plus the device's opens the user's keys.
pub(crate) async fn gate_unlock(
    p: &Platform,
    session: &str,
    creds: &DeviceCreds,
    now: u64,
) -> Result<UserKeys, Error> {
    let dk = device_keys(&Secret::from_b64(&creds.device_seed)?);
    let proof = Claim::sign(
        &dk.sign,
        custody::KIND_UNLOCK,
        &UnlockProof {
            user: creds.user_id.clone(),
            device: creds.device_id.clone(),
            ts: now,
        },
    );
    let r = p
        .gate(
            "POST",
            "/unlock",
            Some(session),
            Some(json!({ "device_id": creds.device_id, "proof": proof })),
        )
        .await?;
    let gate = Secret::from_b64(&s(&r, "gate_secret")?)?;
    let device_secret = Secret::from_b64(&creds.device_secret)?;
    Ok(Wrap::Device {
        device_secret: &device_secret,
        gate_secret: &gate,
        user: &creds.user_id,
        device: &creds.device_id,
    }
    .open(&s(&r, "wrap")?)?)
}

/// Open the user's keys with the recovery code and the gate's recovery factor.
pub(crate) async fn gate_recovery_keys(
    p: &Platform,
    session: &str,
    user_id: &str,
    code: &str,
) -> Result<UserKeys, Error> {
    let r = p.gate("POST", "/recover", Some(session), None).await?;
    let code = RecoveryCode::parse(code)?;
    let gate = Secret::from_b64(&s(&r, "recovery_gate_secret")?)?;
    Wrap::Recovery {
        code: &code,
        gate_secret: &gate,
        user: user_id,
    }
    .open(&s(&r, "recovery_wrap")?)
    .map_err(|_| Error::Protocol("that recovery code doesn't match this account".into()))
}

/// Enroll this device for a user whose keys it holds.
pub(crate) async fn gate_enroll(
    p: &Platform,
    session: &str,
    user_id: &str,
    keys: &UserKeys,
    name: &str,
) -> Result<DeviceCreds, Error> {
    let (seed, device_secret) = (Secret::random(), Secret::random());
    let dk = device_keys(&seed);
    let key = b64(dk.sign.public());
    let proof = Claim::sign(
        &keys.signing,
        custody::KIND_DEVICE,
        &DeviceProof {
            user: user_id.into(),
            device_key: key.clone(),
        },
    );
    let r = p
        .gate(
            "POST",
            "/devices",
            Some(session),
            Some(json!({ "name": name, "key": key, "proof": proof })),
        )
        .await?;
    let device = s(&r, "device_id")?;
    let gate = Secret::from_b64(&s(&r, "gate_secret")?)?;
    let wrap = Wrap::Device {
        device_secret: &device_secret,
        gate_secret: &gate,
        user: user_id,
        device: &device,
    }
    .seal(keys);
    p.gate(
        "PUT",
        &format!("/devices/{device}/wrap"),
        Some(session),
        Some(json!({ "wrap": wrap })),
    )
    .await?;
    Ok(DeviceCreds {
        user_id: user_id.into(),
        device_id: device,
        device_secret: device_secret.export_factor(),
        device_seed: seed.export_factor(),
        unconfirmed: false,
    })
}

/// The user's keys, once an existing device has approved this pending one; `None` until then.
/// Only a root sealed for `user_id`, this request and the secret part of its code opens; after
/// one that does not, the request is given up for good (SPEC §8).
pub(crate) async fn gate_approved_keys(
    p: &Platform,
    session: &str,
    user_id: &str,
    pending: &Pending,
) -> Result<Option<UserKeys>, Error> {
    if pending.abandoned() {
        return Err(Error::Protocol(ABANDONED.into()));
    }
    let r = p
        .gate(
            "GET",
            &format!("/pending/{}", pending.id),
            Some(session),
            None,
        )
        .await?;
    let Some(sealed) = r["sealed"].as_str() else {
        return Ok(None);
    };
    let context = custody::approval_context(&pending.id, user_id, &pending.secret);
    let opened = unb64(sealed).and_then(|raw| {
        UserKeys::open_sealed_root(&device_keys(&pending.seed).boxk, &raw, &context)
    });
    match opened {
        Ok(keys) => Ok(Some(keys)),
        Err(_) => {
            pending.abandoned.store(true, Ordering::SeqCst);
            Err(Error::Protocol(ABANDONED.into()))
        }
    }
}

/// From a device holding `keys` for `user_id`: approve a pending device after the user typed
/// the code it shows. The first part of the code must match the keys the server lists for the
/// request; the root is sealed with the second part, the user id and the request id bound in.
pub(crate) async fn gate_approve(
    p: &Platform,
    session: &str,
    keys: &UserKeys,
    user_id: &str,
    pending_id: &str,
    typed_code: &str,
) -> Result<(), Error> {
    let mismatch = || Error::Protocol("the codes don't match: don't approve this device".into());
    let (first, secret) = custody::split_approval_code(typed_code).map_err(|_| mismatch())?;
    let r = p.gate("GET", "/pending", Some(session), None).await?;
    let pd = r["pending"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|p| p["id"] == pending_id)
        .ok_or_else(|| Error::Protocol("no such pending device".into()))?;
    let (sp, bp) = (
        unb64(pd["sign_pub"].as_str().unwrap_or(""))?,
        s(pd, "box_pub")?,
    );
    // Recompute the code from the keys themselves; never trust the server's copy.
    if !custody::approval_code_matches(&sp, &unb64(&bp)?, &first) {
        return Err(mismatch());
    }
    let context = custody::approval_context(pending_id, user_id, &secret);
    let sealed = b64(&keys.seal_root_to(&unb64(&bp)?, &context)?);
    let proof = Claim::sign(
        &keys.signing,
        custody::KIND_APPROVE,
        &Approval {
            pending: pending_id.into(),
            box_pub: bp,
        },
    );
    p.gate(
        "POST",
        &format!("/pending/{pending_id}/approve"),
        Some(session),
        Some(json!({ "sealed": sealed, "proof": proof })),
    )
    .await?;
    Ok(())
}

/// End a session nobody will use, best effort.
pub(crate) async fn end_session(p: &Platform, session: &str) {
    let _ = p.gate("POST", "/logout", Some(session), None).await;
}

/// Check the account password with the gate (a sign-in whose session is ended at once).
pub(crate) async fn gate_check_password(
    p: &Platform,
    email: &str,
    password: &str,
) -> Result<(), Error> {
    let check = p
        .gate(
            "POST",
            "/login",
            None,
            Some(json!({ "email": email, "password": password })),
        )
        .await?;
    let _ = p
        .gate("POST", "/logout", Some(&s(&check, "session")?), None)
        .await;
    Ok(())
}

/// New device, step 1: ask an existing device to approve. Show `code` to the user: it is
/// computed here, from this device's own keys and a secret part, never taken from the
/// server. A request whose code, as the server computed it, is not this device's is refused.
pub(crate) async fn gate_request_approval(
    p: &Platform,
    session: &str,
    name: &str,
) -> Result<Pending, Error> {
    let seed = Secret::random();
    let dk = device_keys(&seed);
    let r = p.gate("POST", "/pending", Some(session), Some(json!({ "name": name, "sign_pub": b64(dk.sign.public()), "box_pub": b64(dk.boxk.public()) }))).await?;
    if !custody::approval_code_matches(dk.sign.public(), dk.boxk.public(), &s(&r, "code")?) {
        return Err(Error::Protocol(
            "the server answered with an approval request that is not this device's: start again"
                .into(),
        ));
    }
    let secret = ApprovalSecret::random();
    Ok(Pending {
        id: s(&r, "id")?,
        code: custody::full_approval_code(dk.sign.public(), dk.boxk.public(), &secret),
        seed,
        secret,
        name: name.into(),
        abandoned: AtomicBool::new(false),
    })
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap_or_default()
}

pub fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}
