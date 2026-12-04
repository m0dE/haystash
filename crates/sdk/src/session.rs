//! The client protocol: custody (M3), keyring and sharing (M4), spaces and rotation (M5),
//! key transparency (M7), grants, the verified access log, and the escape hatch.

use crate::net::Network;
use crate::transport::Http;
use crate::Error;
use haystash_core::claim::Claim;
use haystash_core::crypto::{self, BoxKey, Secret, SigningKey, VerifyKey};
use haystash_core::custody::{
    self, Approval, ApprovalSecret, DeviceProof, DirectoryEntry, RecoveryCode, RecoveryProof,
    UnlockProof, UserKeys, Wrap, KIND_RECOVERY,
};
use haystash_core::encoding::{b64, unb64};
use haystash_core::kt::{self, TreeHead};
use haystash_core::{Author, DocChange, HybridClock, Replica, StreamKeys};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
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

fn claim(v: &Value) -> Result<Claim, Error> {
    serde_json::from_value(v.clone()).map_err(|_| Error::Protocol("malformed claim".into()))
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

pub enum SignIn {
    Unlocked(Box<Session>),
    /// Password was right but this device isn't enrolled: use a recovery code or approval.
    NeedsDevice {
        user_id: String,
        session: String,
    },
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

#[derive(Serialize, Clone, Debug)]
pub struct KeyEntry {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub meta: Value,
}

// ---- the custody protocol with the gate, shared by `Session` and `Account` ---------------------

/// A sign-up or claim whose `/signup/complete` could not be confirmed, even after retrying
/// (SPEC §7 item 10). The account may or may not be active. Keep `creds` as this device's
/// factors and show `code` once; then sign in (it was finished) or sign up again (it was not).
pub struct Unconfirmed {
    pub user_id: String,
    pub creds: DeviceCreds,
    pub code: RecoveryCode,
    /// The failure of the last attempt: what `Session::signup` reports.
    pub(crate) cause: Error,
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
    pub(crate) user_id: String,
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
                cause: e,
            })));
        }
        p.sleep(COMPLETE_BACKOFF_MS * attempt).await;
        attempt += 1;
    }
    Ok(NewAccount {
        user_id: user,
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

pub struct Session {
    pub user_id: String,
    pub email: String,
    pub session: String,
    keys: UserKeys,
    pub creds: DeviceCreds,
    pub platform: Platform,
    pub net: Network,
    pub clock: HybridClock,
    pub home: Replica,
    streams: BTreeMap<String, Replica>,
    mail_cursor: i64,
    kt_last: Option<TreeHead>,
    gate_key: Option<VerifyKey>,
}

impl Session {
    fn new(
        user_id: String,
        email: String,
        session: String,
        keys: UserKeys,
        creds: DeviceCreds,
        platform: Platform,
        net: Network,
    ) -> Self {
        let tag: String = creds
            .device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        let home = Replica::new(keys.home_stream());
        Session {
            user_id,
            email,
            session,
            keys,
            creds,
            platform,
            net,
            clock: HybridClock::new(&tag).unwrap_or_else(|_| HybridClock::random()),
            home,
            streams: BTreeMap::new(),
            mail_cursor: 0,
            kt_last: None,
            gate_key: None,
        }
    }

    pub fn author(&self) -> Author<'_> {
        Author {
            key: &self.keys.signing,
        }
    }
    pub fn sign_key_id(&self) -> String {
        crypto::key_id(self.keys.signing.public())
    }
    pub fn box_public(&self) -> String {
        self.keys.box_public_b64()
    }

    // ---- custody ---------------------------------------------------------------------------

    pub async fn signup(
        p: &Platform,
        net: &Network,
        email: &str,
        name: &str,
        password: &str,
        device_name: &str,
    ) -> Result<(Session, RecoveryCode), Error> {
        let email = email.trim().to_lowercase();
        // This API has no unconfirmed outcome: it reports the last attempt's failure, as it
        // did before sign-up retried.
        let NewAccount {
            user_id: user,
            session,
            keys,
            creds,
            code,
        } = gate_signup(p, &email, name, password, device_name, &[])
            .await
            .map_err(|e| match e {
                Error::Unconfirmed(u) => u.cause,
                e => e,
            })?;
        let escape = if escape_allowed(p).await? {
            Some(store_escape(net, &keys, &code, password, &email).await?)
        } else {
            None
        };
        let mut me = Session::new(
            user,
            email.clone(),
            session,
            keys,
            creds,
            p.clone(),
            net.clone(),
        );
        me.home.change(
            &mut me.clock,
            None,
            vec![DocChange::set(
                "profile",
                "me",
                [("name".into(), json!(name)), ("email".into(), json!(email))],
            )],
        )?;
        if let Some(e) = &escape {
            me.remember_escape(e)?;
        }
        me.sync_home().await;
        Ok((me, code))
    }

    pub async fn sign_in(
        p: &Platform,
        net: &Network,
        email: &str,
        password: &str,
        creds: Option<DeviceCreds>,
    ) -> Result<SignIn, Error> {
        let email = email.trim().to_lowercase();
        let r = p
            .gate(
                "POST",
                "/login",
                None,
                Some(json!({ "email": email, "password": password })),
            )
            .await?;
        if r["claim_required"] == json!(true) {
            return Err(Error::Protocol(
                "this account was imported and must be claimed first: sign in with Account::sign_in"
                    .into(),
            ));
        }
        let (user, session) = (s(&r, "user_id")?, s(&r, "session")?);
        match creds.filter(|c| c.user_id == user) {
            Some(c) => Ok(SignIn::Unlocked(Box::new(
                Self::unlock(p, net, &email, session, c).await?,
            ))),
            None => Ok(SignIn::NeedsDevice {
                user_id: user,
                session,
            }),
        }
    }

    async fn unlock(
        p: &Platform,
        net: &Network,
        email: &str,
        session: String,
        creds: DeviceCreds,
    ) -> Result<Session, Error> {
        let keys = gate_unlock(p, &session, &creds, net.http().now()).await?;
        let mut me = Session::new(
            creds.user_id.clone(),
            email.into(),
            session,
            keys,
            creds,
            p.clone(),
            net.clone(),
        );
        me.sync_home().await;
        Ok(me)
    }

    pub async fn recover(
        p: &Platform,
        net: &Network,
        email: &str,
        user_id: &str,
        session: &str,
        code: &str,
        device_name: &str,
    ) -> Result<Session, Error> {
        let keys = gate_recovery_keys(p, session, user_id, code).await?;
        Self::enroll(p, net, email, user_id, session, keys, device_name).await
    }

    async fn enroll(
        p: &Platform,
        net: &Network,
        email: &str,
        user_id: &str,
        session: &str,
        keys: UserKeys,
        name: &str,
    ) -> Result<Session, Error> {
        let creds = gate_enroll(p, session, user_id, &keys, name).await?;
        let mut me = Session::new(
            user_id.into(),
            email.into(),
            session.into(),
            keys,
            creds,
            p.clone(),
            net.clone(),
        );
        me.sync_home().await;
        Ok(me)
    }

    /// New device, step 1: ask an existing device to approve. Show `code` to the user: it is
    /// computed here, from this device's own keys and a secret part, never taken from the
    /// server. A request whose code, as the server computed it, is not this device's is refused.
    pub async fn request_approval(
        p: &Platform,
        session: &str,
        name: &str,
    ) -> Result<Pending, Error> {
        let seed = Secret::random();
        let dk = device_keys(&seed);
        let r = p.gate("POST", "/pending", Some(session), Some(json!({ "name": name, "sign_pub": b64(dk.sign.public()), "box_pub": b64(dk.boxk.public()) }))).await?;
        if !custody::approval_code_matches(dk.sign.public(), dk.boxk.public(), &s(&r, "code")?) {
            return Err(Error::Protocol(
                "the server answered with an approval request that is not this device's: start again".into(),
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

    /// New device, step 2: once approved, open the sealed root and enroll.
    pub async fn complete_approval(
        p: &Platform,
        net: &Network,
        email: &str,
        user_id: &str,
        session: &str,
        pending: &Pending,
        name: &str,
    ) -> Result<Option<Session>, Error> {
        let Some(keys) = gate_approved_keys(p, session, user_id, pending).await? else {
            return Ok(None);
        };
        Ok(Some(
            Self::enroll(p, net, email, user_id, session, keys, name).await?,
        ))
    }

    /// Existing device: approve a pending device after the user typed the code it shows.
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

    // ---- replacing the recovery code ---------------------------------------------------------

    /// Replace a lost or exposed recovery code from a device that is still signed in. Needs the
    /// account password: it is checked with the gate, and it re-protects the escape hatch under
    /// the new code.
    ///
    /// When this returns, the old code no longer works with the gate. The escape-hatch copy
    /// stored under the old code is erased from the nodes too, when this account recorded where
    /// it is (every account created by this version does); `old_escape_removed` says whether
    /// that happened. Show the new code to the user once and ask them to store it safely.
    pub async fn replace_recovery_code(
        &mut self,
        password: &str,
    ) -> Result<NewRecoveryCode, Error> {
        // Re-check the password: a wrong one would silently break the escape hatch.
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
        // Store the new escape copy first: if that fails, nothing has changed yet.
        let escape = if escape_allowed(&self.platform).await? {
            Some(store_escape(&self.net, &self.keys, &code, password, &self.email).await?)
        } else {
            None
        };
        let proof = Claim::sign(
            &self.keys.signing,
            KIND_RECOVERY,
            &RecoveryProof {
                user: self.user_id.clone(),
                wrap,
                ticket: s(&r, "ticket")?,
                ts: self.net.http().now(),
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

        // From here on the new code is live, so never fail: the user must get it.
        self.sync_home().await; // another device may have moved the escape copy since
        let old = self
            .home
            .read_secret(ESCAPE_COL, ESCAPE_DOC)
            .map(StreamKeys::from_secret);
        // Local writes to our own home replica; they can't meaningfully fail.
        match &escape {
            Some(e) => {
                let _ = self.remember_escape(e);
            }
            None if old.is_some() => {
                let _ = self.home.change(
                    &mut self.clock,
                    None,
                    vec![DocChange::delete(ESCAPE_COL, ESCAPE_DOC)],
                );
            }
            None => {}
        }
        self.sync_home().await;
        let old_escape_removed = match old {
            Some(old) if escape.as_ref().is_none_or(|e| e.id != old.id) => {
                retire_escape(&self.net, old).await
            }
            _ => false,
        };
        Ok(NewRecoveryCode {
            code,
            old_escape_removed,
        })
    }

    /// Note, in the encrypted home stream, which stream holds this account's escape copy, so a
    /// later recovery-code replacement can erase it.
    fn remember_escape(&mut self, escape: &StreamKeys) -> Result<(), Error> {
        self.home.write_secret(
            &mut self.clock,
            None,
            ESCAPE_COL,
            ESCAPE_DOC,
            Map::new(),
            escape.secret(),
        )?;
        Ok(())
    }

    // ---- streams and the keyring ---------------------------------------------------------------

    pub async fn sync_home(&mut self) {
        self.net.sync(&mut self.home).await;
        self.home.observe_into(&mut self.clock);
    }

    pub fn remember(
        &mut self,
        keys: &StreamKeys,
        kind: &str,
        label: &str,
        meta: Value,
    ) -> Result<(), Error> {
        let fields: Map<String, Value> = [
            ("kind".to_string(), json!(kind)),
            ("label".to_string(), json!(label)),
            ("meta".to_string(), meta),
        ]
        .into_iter()
        .collect();
        self.home.write_secret(
            &mut self.clock,
            None,
            "keyring",
            &keys.id,
            fields,
            keys.secret(),
        )?;
        Ok(())
    }

    pub fn keyring(&self) -> Vec<KeyEntry> {
        keyring_of(&self.home)
    }

    /// Keys for a stream: from the keyring, or a child key inside an open replica.
    pub fn keys_for(&self, id: &str) -> Option<StreamKeys> {
        if let Some(s) = self.home.read_secret("keyring", id) {
            return Some(StreamKeys::from_secret(s));
        }
        for r in self.streams.values() {
            for (col, docs) in &r.store.cols {
                for (doc, st) in docs {
                    if st.visible().and_then(|d| d.get("stream").cloned()) == Some(json!(id)) {
                        return r.read_secret(col, doc).map(StreamKeys::from_secret);
                    }
                }
            }
        }
        None
    }

    /// Push and pull the keyring and every open stream (e.g. after coming back online).
    pub async fn sync_all(&mut self) -> usize {
        self.sync_home().await;
        let ids: Vec<String> = self.streams.keys().cloned().collect();
        for id in &ids {
            let _ = self.sync(id).await;
        }
        self.pending_total()
    }

    pub fn pending_total(&self) -> usize {
        self.home.pending_count()
            + self
                .streams
                .values()
                .map(|r| r.pending_count())
                .sum::<usize>()
    }

    pub fn adopt(&mut self, r: Replica) {
        self.streams.insert(r.id().to_string(), r);
    }

    pub fn replica(&mut self, id: &str) -> Result<&mut Replica, Error> {
        if !self.streams.contains_key(id) {
            let keys = self
                .keys_for(id)
                .ok_or_else(|| Error::Protocol("no key for that stream".into()))?;
            self.streams.insert(id.into(), Replica::new(keys));
        }
        Ok(self.streams.get_mut(id).unwrap())
    }

    pub async fn sync(
        &mut self,
        id: &str,
    ) -> Result<(crate::net::PushOutcome, crate::net::PullOutcome), Error> {
        let net = self.net.clone();
        self.replica(id)?;
        let r = self.streams.get_mut(id).unwrap();
        let out = net.sync(r).await;
        r.observe_into(&mut self.clock);
        self.forward_late_writes().await;
        Ok(out)
    }

    /// M5 completeness: a write can land in a stream after a rotator copied it, before the
    /// writer saw the rotation. Once this device holds the successor's keys, it re-applies its
    /// own such writes there. Idempotent; a no-op when there's nothing to carry.
    async fn forward_late_writes(&mut self) {
        let me = self.sign_key_id();
        let rotated: Vec<(String, String)> = self
            .streams
            .iter()
            .filter_map(|(id, r)| Some((id.clone(), r.rotated_to.clone()?)))
            .collect();
        for (old, next) in rotated {
            if self.keys_for(&next).is_none() || self.replica(&next).is_err() {
                continue; // not (yet) a member of the successor: nothing may be carried
            }
            let missing = |s: &Self| {
                s.streams[&old]
                    .store
                    .own_writes_missing_from(&s.streams[&next].store, &me)
            };
            let (d, f) = missing(self);
            if d.is_empty() && f.is_empty() {
                continue;
            }
            let net = self.net.clone();
            net.sync(self.streams.get_mut(&next).unwrap()).await; // compare against the latest state
            let (dels, sets) = missing(self);
            let author = Author {
                key: &self.keys.signing,
            };
            let new = self.streams.get_mut(&next).unwrap();
            for changes in [dels, sets].into_iter().filter(|c| !c.is_empty()) {
                let _ = new.change(&mut self.clock, Some(&author), changes);
            }
            net.push(new).await;
        }
    }

    /// Write as me (authorship signed inside the ciphertext).
    pub fn write(&mut self, id: &str, changes: Vec<DocChange>) -> Result<(), Error> {
        self.replica(id)?;
        let r = self.streams.get_mut(id).unwrap();
        r.change(
            &mut self.clock,
            Some(&Author {
                key: &self.keys.signing,
            }),
            changes,
        )?;
        Ok(())
    }

    // ---- spaces (M5) -------------------------------------------------------------------------

    pub async fn create_space(&mut self, name: &str) -> Result<String, Error> {
        let keys = StreamKeys::generate();
        let id = keys.id.clone();
        self.remember(&keys, "space", name, json!({ "space": id, "epoch": 0 }))?;
        self.adopt(Replica::new(keys));
        let name = self
            .home
            .store
            .get("profile", "me")
            .and_then(|p| p.get("name").cloned())
            .unwrap_or(json!(self.email));
        let me = json!({ "email": self.email, "name": name, "box_pub": self.box_public(), "sign_key": self.sign_key_id(), "role": "owner" });
        self.write(
            &id,
            vec![
                DocChange::set("meta", "space", obj(json!({ "name": name, "space": id }))),
                DocChange::set("members", &self.user_id.clone(), obj(me)),
            ],
        )?;
        self.sync(&id).await?;
        self.sync_home().await;
        Ok(id)
    }

    /// Latest-epoch index stream of each space in my keyring: (space id, index stream id, epoch, label).
    pub fn spaces(&self) -> Vec<(String, String, u64, String)> {
        let mut best: BTreeMap<String, (String, u64, String)> = BTreeMap::new();
        for k in self.keyring().into_iter().filter(|k| k.kind == "space") {
            let space = k.meta["space"].as_str().unwrap_or(&k.id).to_string();
            let epoch = k.meta["epoch"].as_u64().unwrap_or(0);
            if best.get(&space).is_none_or(|b| epoch > b.1) {
                best.insert(space, (k.id, epoch, k.label));
            }
        }
        best.into_iter()
            .map(|(s, (i, e, l))| (s, i, e, l))
            .collect()
    }

    pub fn space_index(&self, space: &str) -> Option<(String, u64)> {
        self.spaces()
            .into_iter()
            .find(|x| x.0 == space)
            .map(|x| (x.1, x.2))
    }

    /// A child stream (e.g. one case) whose key lives inside the space index (M4).
    pub async fn create_child(
        &mut self,
        index: &str,
        col: &str,
        doc: &str,
        fields: Map<String, Value>,
    ) -> Result<String, Error> {
        let keys = StreamKeys::generate();
        let id = keys.id.clone();
        let mut f = fields;
        f.insert("stream".into(), json!(id));
        self.replica(index)?;
        let r = self.streams.get_mut(index).unwrap();
        r.write_secret(
            &mut self.clock,
            Some(&Author {
                key: &self.keys.signing,
            }),
            col,
            doc,
            f,
            keys.secret(),
        )?;
        self.adopt(Replica::new(keys));
        self.sync(index).await?;
        Ok(id)
    }

    /// Give a member the space key. Their keys are checked with key transparency first.
    pub async fn add_member(
        &mut self,
        space: &str,
        email: &str,
        role: &str,
    ) -> Result<Value, Error> {
        let who = self.lookup(email).await?;
        let (index, epoch) = self
            .space_index(space)
            .ok_or_else(|| Error::Protocol("not in that space".into()))?;
        let uid = s(&who, "id")?;
        let entry = json!({ "email": who["email"], "name": who["name"], "box_pub": who["box_pub"], "sign_key": crypto::key_id(&unb64(who["sign_pub"].as_str().unwrap_or(""))?), "role": role });
        self.write(&index, vec![DocChange::set("members", &uid, obj(entry))])?;
        self.sync(&index).await?;
        let keys = self.keys_for(&index).unwrap();
        let label = self
            .replica(&index)?
            .store
            .get("meta", "space")
            .and_then(|m| m.get("name").and_then(|n| n.as_str().map(String::from)))
            .unwrap_or_default();
        self.share(
            &uid,
            &s(&who, "box_pub")?,
            &keys,
            "space",
            &label,
            json!({ "space": space, "epoch": epoch }),
        )
        .await?;
        Ok(who)
    }

    /// Remove members: new secrets for the index and every child stream (M5).
    pub async fn remove_members(
        &mut self,
        space: &str,
        removed: &[String],
    ) -> Result<String, Error> {
        let (index, epoch) = self
            .space_index(space)
            .ok_or_else(|| Error::Protocol("not in that space".into()))?;
        self.sync(&index).await?;
        let snapshot = self.replica(&index)?.store.clone();
        let mut changes = vec![];
        for (col, docs) in &snapshot.cols {
            for (doc, st) in docs {
                let Some(old) = st
                    .visible()
                    .and_then(|d| d.get("stream").and_then(|v| v.as_str().map(String::from)))
                else {
                    continue;
                };
                if self.keys_for(&old).is_none() {
                    continue;
                }
                self.sync(&old).await?;
                let fresh_keys = StreamKeys::generate();
                let mut fresh = Replica::new(fresh_keys.clone());
                let author = Author {
                    key: &self.keys.signing,
                };
                fresh.copy_from(
                    &mut self.clock,
                    Some(&author),
                    self.streams.get(&old).unwrap(),
                )?;
                self.net.push(&mut fresh).await;
                let mut oldr = self.streams.remove(&old).unwrap();
                oldr.rotate(&mut self.clock, Some(&author), &fresh_keys.id)?;
                self.net.push(&mut oldr).await;
                self.streams.insert(old.clone(), oldr);
                changes.push((col.clone(), doc.clone(), fresh_keys.id.clone(), fresh_keys));
                self.adopt(fresh);
            }
        }
        let new_index = StreamKeys::generate();
        let mut fresh = Replica::new(new_index.clone());
        let author = Author {
            key: &self.keys.signing,
        };
        fresh.copy_from(
            &mut self.clock,
            Some(&author),
            self.streams.get(&index).unwrap(),
        )?;
        for (col, doc, sid, keys) in &changes {
            fresh.write_secret(
                &mut self.clock,
                Some(&author),
                col,
                doc,
                obj(json!({ "stream": sid })),
                keys.secret(),
            )?;
        }
        let mut edits: Vec<DocChange> = removed
            .iter()
            .map(|u| DocChange::delete("members", u))
            .collect();
        edits.push(DocChange::set(
            "meta",
            "space",
            obj(json!({ "epoch": epoch + 1 })),
        ));
        fresh.change(&mut self.clock, Some(&author), edits)?;
        self.net.push(&mut fresh).await;
        let mut oldr = self.streams.remove(&index).unwrap();
        oldr.rotate(&mut self.clock, Some(&author), &new_index.id)?;
        self.net.push(&mut oldr).await;
        self.streams.insert(index, oldr);
        let label = fresh
            .store
            .get("meta", "space")
            .and_then(|m| m.get("name").and_then(|n| n.as_str().map(String::from)))
            .unwrap_or_default();
        let members: Vec<(String, Value)> = fresh
            .store
            .list("members")
            .into_iter()
            .filter_map(|m| Some((m.get("id")?.as_str()?.to_string(), Value::Object(m))))
            .collect();
        self.adopt(fresh);
        self.remember(
            &new_index,
            "space",
            &label,
            json!({ "space": space, "epoch": epoch + 1 }),
        )?;
        self.sync_home().await;
        for (uid, m) in members {
            if uid != self.user_id && !removed.contains(&uid) {
                if let Some(bp) = m["box_pub"].as_str() {
                    self.share(
                        &uid,
                        bp,
                        &new_index,
                        "space",
                        &label,
                        json!({ "space": space, "epoch": epoch + 1 }),
                    )
                    .await?;
                }
            }
        }
        Ok(new_index.id)
    }

    // ---- sharing (M4), grants, log -----------------------------------------------------------

    pub async fn share(
        &self,
        to_user: &str,
        box_pub: &str,
        keys: &StreamKeys,
        kind: &str,
        label: &str,
        meta: Value,
    ) -> Result<(), Error> {
        let info = serde_json::to_vec(
            &json!({ "kind": kind, "label": label, "meta": meta, "from": self.user_id }),
        )
        .unwrap();
        let sealed = crypto::seal_secret_with(
            &unb64(box_pub)?,
            keys.secret(),
            &info,
            &format!("share|{to_user}"),
        )?;
        self.platform
            .gate(
                "POST",
                "/mailbox",
                Some(&self.session),
                Some(json!({ "to": to_user, "kind": "key", "blob": b64(&sealed) })),
            )
            .await?;
        Ok(())
    }

    /// Open new key shares from my mailbox and add them to my keyring.
    pub async fn receive(&mut self) -> Result<usize, Error> {
        let r = self
            .platform
            .gate(
                "GET",
                &format!("/mailbox?since={}", self.mail_cursor),
                Some(&self.session),
                None,
            )
            .await?;
        let mut got = 0;
        for m in r["messages"].as_array().into_iter().flatten() {
            self.mail_cursor = self.mail_cursor.max(m["seq"].as_i64().unwrap_or(0));
            let Ok(sealed) = unb64(m["blob"].as_str().unwrap_or("")) else {
                continue;
            };
            let Ok((secret, info)) = crypto::open_secret_with(
                &self.keys.boxk,
                &sealed,
                &format!("share|{}", self.user_id),
            ) else {
                continue;
            };
            let info: Value = serde_json::from_slice(&info).unwrap_or_default();
            let keys = StreamKeys::from_secret(secret);
            if self.home.read_secret("keyring", &keys.id).is_none() {
                self.remember(
                    &keys,
                    info["kind"].as_str().unwrap_or("stream"),
                    info["label"].as_str().unwrap_or(""),
                    info["meta"].clone(),
                )?;
                got += 1;
            }
        }
        if got > 0 {
            self.sync_home().await;
        }
        Ok(got)
    }

    /// Consent grant: a named platform service may read one stream until it expires.
    pub async fn grant(
        &mut self,
        service: &str,
        stream: &str,
        label: &str,
        minutes: u64,
    ) -> Result<String, Error> {
        let info = self.platform.gate("GET", "/info", None, None).await?;
        let svc = unb64(
            info["services"][service]
                .as_str()
                .ok_or_else(|| Error::Protocol("unknown service".into()))?,
        )?;
        let keys = self
            .keys_for(stream)
            .ok_or_else(|| Error::Protocol("no key for that stream".into()))?;
        let sealed = crypto::seal_secret(&svc, keys.secret(), &format!("grant|{stream}"))?;
        let r = self.platform.gate("POST", "/grants", Some(&self.session), Some(json!({ "grantee": service, "label": label, "stream": stream, "sealed": b64(&sealed), "minutes": minutes }))).await?;
        s(&r, "id")
    }

    pub async fn revoke_grant(&self, id: &str) -> Result<(), Error> {
        self.platform
            .gate(
                "DELETE",
                &format!("/grants/{id}"),
                Some(&self.session),
                None,
            )
            .await
            .map(|_| ())
    }

    /// My access log, re-hashed and checked against the gate's signed head.
    pub async fn access_log(&mut self) -> Result<Vec<Value>, Error> {
        let r = self
            .platform
            .gate("GET", "/events", Some(&self.session), None)
            .await?;
        let gate = self.gate_key().await?;
        let events = r["events"].as_array().cloned().unwrap_or_default();
        let rows: Vec<(String, String, u64, String)> = events
            .iter()
            .map(|e| {
                (
                    e["kind"].as_str().unwrap_or("").into(),
                    e["detail_raw"].as_str().unwrap_or("").into(),
                    e["at"].as_u64().unwrap_or(0),
                    e["hash"].as_str().unwrap_or("").into(),
                )
            })
            .collect();
        custody::verify_log(&self.user_id, &rows, &claim(&r["head"])?, &gate)?;
        Ok(events)
    }

    // ---- key transparency (M7, P6) -------------------------------------------------------------

    async fn gate_key(&mut self) -> Result<VerifyKey, Error> {
        if let Some(k) = &self.gate_key {
            return Ok(k.clone());
        }
        let info = self.platform.gate("GET", "/info", None, None).await?;
        let k = VerifyKey::from_bytes(&unb64(&s(&info, "gate_key")?)?)?;
        self.gate_key = Some(k.clone());
        Ok(k)
    }

    /// Directory lookup. Accepts keys only if: self-signed; in the log (inclusion); the log
    /// extends what I saw before; and a majority of witnesses cosigned a consistent head.
    pub async fn lookup(&mut self, email: &str) -> Result<Value, Error> {
        let fail = |m: &str| Error::Protocol(format!("key transparency check failed: {m}"));
        let v = self
            .platform
            .gate(
                "GET",
                &format!("/directory?email={}", urlencode(email)),
                Some(&self.session),
                None,
            )
            .await?;
        let entry = claim(&v["entry"])?;
        let sign_key = VerifyKey::from_bytes(&unb64(v["sign_pub"].as_str().unwrap_or(""))?)?;
        let e: DirectoryEntry = entry
            .open(custody::KIND_DIRECTORY, &sign_key)
            .map_err(|_| fail("directory entry is not self-signed by these keys"))?;
        if e.email != v["email"].as_str().unwrap_or("")
            || e.sign_pub != v["sign_pub"].as_str().unwrap_or("")
            || e.box_pub != v["box_pub"].as_str().unwrap_or("")
        {
            return Err(fail("directory entry does not match"));
        }
        let gate = self.gate_key().await?;
        let head = kt::open_head(&claim(&v["kt"]["sth"])?, &gate)
            .map_err(|_| fail("tree head not signed by this platform's log key"))?;
        let proof: Vec<String> =
            serde_json::from_value(v["kt"]["inclusion"].clone()).unwrap_or_default();
        if !kt::includes(
            &head,
            &kt::leaf(&s(&v, "id")?, &entry),
            v["kt"]["index"].as_u64().unwrap_or(u64::MAX),
            &proof,
        ) {
            return Err(fail("these keys are not in the platform's key log"));
        }
        if let Some(prev) = self.kt_last.clone() {
            if !self.consistent(&prev, &head).await? {
                return Err(fail(
                    "the key log is not consistent with what this device saw before",
                ));
            }
        }
        let need = self.net.nodes.len() / 2 + 1;
        for attempt in 0..20 {
            let mut ok = 0;
            for i in 0..self.net.nodes.len() {
                let Some(w) = self.net.witness(i, &gate.id()).await else {
                    continue;
                };
                if w["fork"].is_object() {
                    return Err(fail(
                        "a witness caught this platform showing conflicting key logs",
                    ));
                }
                let (Ok(sth), Ok(cosig)) = (claim(&w["sth"]), claim(&w["cosig"])) else {
                    continue;
                };
                let (Ok(wh), Ok(c)) = (
                    kt::open_head(&sth, &gate),
                    cosig.open::<kt::Cosigned>(kt::KIND_COSIG, &self.net.nodes[i].key),
                ) else {
                    continue;
                };
                if c.log != gate.id() || c.size != wh.size || c.root != wh.root {
                    continue;
                }
                let consistent = if wh.size <= head.size {
                    self.consistent(&wh, &head).await?
                } else {
                    self.consistent(&head, &wh).await?
                };
                ok += consistent as usize;
            }
            if ok >= need {
                if self.kt_last.as_ref().is_none_or(|p| p.size < head.size) {
                    self.kt_last = Some(head);
                }
                return Ok(v);
            }
            if attempt < 19 {
                self.net.sleep(150).await;
            }
        }
        Err(fail(
            "not enough independent witnesses confirmed the key log",
        ))
    }

    async fn consistent(&self, a: &TreeHead, b: &TreeHead) -> Result<bool, Error> {
        if a.size >= b.size || a.size == 0 {
            return Ok(kt::consistent(a, b, &[]));
        }
        let r = self
            .platform
            .gate(
                "GET",
                &format!("/kt/consistency?from={}&to={}", a.size, b.size),
                None,
                None,
            )
            .await?;
        Ok(kt::consistent(
            a,
            b,
            &serde_json::from_value::<Vec<String>>(r["proof"].clone()).unwrap_or_default(),
        ))
    }
}

fn keyring_of(home: &Replica) -> Vec<KeyEntry> {
    home.store
        .list("keyring")
        .into_iter()
        .filter_map(|d| {
            Some(KeyEntry {
                id: d.get("id")?.as_str()?.into(),
                kind: d.get("kind")?.as_str()?.into(),
                label: d.get("label")?.as_str()?.into(),
                meta: d.get("meta").cloned().unwrap_or_default(),
            })
        })
        .collect()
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

// ---- escape hatch (M3, third wrap) ----------------------------------------------------------

/// Where the home stream records which stream holds the account's escape copy.
const ESCAPE_COL: &str = "custody";
const ESCAPE_DOC: &str = "escape";

/// A replacement recovery code (see `Session::replace_recovery_code`).
pub struct NewRecoveryCode {
    pub code: RecoveryCode,
    /// True if the escape copy stored under the old code was found and erased from the nodes.
    pub old_escape_removed: bool,
}

async fn escape_allowed(p: &Platform) -> Result<bool, Error> {
    Ok(
        p.gate("GET", "/info", None, None).await?["allow_escape_hatch"]
            .as_bool()
            .unwrap_or(true),
    )
}

/// Erase an escape copy: overwrite the wrap, then compact the stream so the nodes delete the
/// op that held it (a snapshot replaces exactly the ops it covers).
async fn retire_escape(net: &Network, keys: StreamKeys) -> bool {
    let mut r = Replica::new(keys);
    net.pull(&mut r).await;
    let mut clock = HybridClock::random();
    r.observe_into(&mut clock);
    let erased = r
        .change(
            &mut clock,
            None,
            vec![DocChange::set(
                "escape",
                "root",
                [("wrap".into(), Value::Null)],
            )],
        )
        .and_then(|_| r.snapshot(&mut clock, None));
    erased.is_ok() && net.push(&mut r).await.still_pending == 0
}

/// Store the escape wrap on the nodes; returns the stream that holds it.
async fn store_escape(
    net: &Network,
    keys: &UserKeys,
    code: &RecoveryCode,
    password: &str,
    email: &str,
) -> Result<StreamKeys, Error> {
    let pf = custody::password_factor(password, email)?;
    let wrap = Wrap::Escape {
        code,
        password_factor: &pf,
        email,
    }
    .seal(keys);
    let stream = custody::escape_stream(code, email);
    let mut r = Replica::new(stream.clone());
    r.change(
        &mut HybridClock::random(),
        None,
        vec![DocChange::set(
            "escape",
            "root",
            [("wrap".into(), json!(wrap))],
        )],
    )?;
    if net.push(&mut r).await.still_pending > 0 {
        return Err(Error::Network(
            "could not store the escape hatch on enough nodes".into(),
        ));
    }
    Ok(stream)
}

/// Read access with no platform at all: recovery code + password, straight from the nodes.
pub struct Escaped {
    pub home: Replica,
    pub streams: BTreeMap<String, Replica>,
    pub net: Network,
}

impl Escaped {
    pub async fn unlock(
        net: &Network,
        email: &str,
        password: &str,
        code: &str,
    ) -> Result<Escaped, Error> {
        let code = RecoveryCode::parse(code)?;
        let email = email.trim().to_lowercase();
        let mut r = Replica::new(custody::escape_stream(&code, &email));
        net.pull(&mut r).await;
        let wrap = r
            .store
            .get("escape", "root")
            .and_then(|d| d.get("wrap").and_then(|w| w.as_str().map(String::from)))
            .ok_or_else(|| {
                Error::Protocol("no escape hatch for that email and recovery code".into())
            })?;
        let pf = custody::password_factor(password, &email)?;
        let keys = Wrap::Escape {
            code: &code,
            password_factor: &pf,
            email: &email,
        }
        .open(&wrap)
        .map_err(|_| Error::Protocol("password or recovery code is incorrect".into()))?;
        let mut home = Replica::new(keys.home_stream());
        net.pull(&mut home).await;
        Ok(Escaped {
            home,
            streams: BTreeMap::new(),
            net: net.clone(),
        })
    }

    pub fn keyring(&self) -> Vec<KeyEntry> {
        keyring_of(&self.home)
    }

    /// Open a stream from the keyring or as a child of an already-open stream.
    pub async fn open(&mut self, id: &str) -> Option<&Replica> {
        if !self.streams.contains_key(id) {
            let secret = self.home.read_secret("keyring", id).or_else(|| {
                self.streams.values().find_map(|r| {
                    r.store.cols.iter().find_map(|(col, docs)| {
                        docs.iter()
                            .find(|(_, st)| {
                                st.visible().and_then(|d| d.get("stream").cloned())
                                    == Some(json!(id))
                            })
                            .and_then(|(doc, _)| r.read_secret(col, doc))
                    })
                })
            })?;
            let mut r = Replica::new(StreamKeys::from_secret(secret));
            self.net.pull(&mut r).await;
            self.streams.insert(id.into(), r);
        }
        self.streams.get(id)
    }
}
