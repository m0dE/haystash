//! More ways into an account's keys than the recovery code (SPEC §7 items 18 and 19, §8, §13):
//! a passkey's PRF output, and the Keeper's secret for a Google or Apple sign-in. The
//! [`Account`](crate::Account) methods that add and use them live in `account.rs`; this module
//! holds what they share and what a new device asks before it holds any key.
//!
//! Nothing here keeps a PRF output, a Keeper secret or an id token, and none of them appears in
//! an error.

use crate::session::s;
use crate::{Error, Platform};
use haystash_core::crypto::{self, BoxKey, Secret};
use haystash_core::custody::{UserKeys, Wrap};
use haystash_core::encoding::{b64, unb64};
use serde_json::{json, Value};

/// The context the Keeper seals its secret under (SPEC §13).
const KEEPER_CONTEXT: &str = "haystash-keeper-secret:v1";
/// What the nonce of a one-time key is hashed under (SPEC §13).
const NONCE_DOMAIN: &[u8] = b"haystash-keeper-nonce:v1";
/// What the passkey PRF salt is hashed from (SPEC §8).
const PRF_SALT_LABEL: &[u8] = b"haystash-passkey-prf:v1";

/// The fixed salt every passkey is asked to evaluate its PRF at: `SHA-256("haystash-passkey-prf:v1")`.
pub fn passkey_salt() -> [u8; 32] {
    crypto::sha256(PRF_SALT_LABEL)
}

/// A PRF output as a [`Secret`]; the bytes copied on the way are wiped.
pub(crate) fn prf_secret(prf: &[u8; 32]) -> Secret {
    let mut text = b64(prf).into_bytes();
    let secret = Secret::from_b64(std::str::from_utf8(&text).expect("base64 is ASCII"))
        .expect("32 bytes in base64 decode");
    text.fill(0);
    std::hint::black_box(&text);
    secret
}

/// A failure found on this device, with its code (SPEC §8).
pub(crate) fn coded(code: &'static str, message: &str) -> Error {
    Error::Coded(code, message.into())
}

/// A box key pair made for one Keeper sign-in (SPEC §13): the id token must carry its
/// [`nonce`](OneTimeKey::nonce), and the Keeper seals its answer to it, so a token that is merely
/// copied opens nothing without this key. (It does not stop a backend that runs the Google or
/// Apple sign-in itself: that one can make its own key and nonce, SPEC §7 item 19.)
pub struct OneTimeKey(BoxKey);

impl OneTimeKey {
    pub fn generate() -> OneTimeKey {
        OneTimeKey(BoxKey::generate())
    }

    /// The public key the Keeper seals to.
    pub fn public(&self) -> &[u8] {
        self.0.public()
    }

    /// `base64url(SHA-256("haystash-keeper-nonce:v1" || public))`: what the app passes to its
    /// Google or Apple sign-in as the nonce.
    pub fn nonce(&self) -> String {
        b64(&crypto::sha256(&[NONCE_DOMAIN, self.public()].concat()))
    }
}

/// `POST {keeper_url}/v1/secret`: the Keeper's secret for the person `id_token` names, opened
/// with `one_time`. The Keeper's 401 is `keeper_refused`; anything else that goes wrong is
/// `keeper_failed`.
pub(crate) async fn keeper_secret(
    p: &Platform,
    keeper_url: &str,
    id_token: &str,
    one_time: &OneTimeKey,
) -> Result<Secret, Error> {
    let keeper = p.with_base(keeper_url);
    let r = keeper
        .call(
            "POST",
            "/v1/secret",
            None,
            Some(json!({ "id_token": id_token, "key": b64(one_time.public()) })),
        )
        .await
        .map_err(|e| match e.status() {
            Some(401) => coded("keeper_refused", "the Keeper did not accept the id token"),
            _ => coded(
                "keeper_failed",
                "the Keeper could not be asked for its secret",
            ),
        })?;
    let sealed = r["sealed"]
        .as_str()
        .and_then(|v| unb64(v).ok())
        .ok_or_else(|| coded("keeper_failed", "the Keeper's answer is malformed"))?;
    crypto::open_secret(&one_time.0, &sealed, KEEPER_CONTEXT)
        .map_err(|_| coded("keeper_failed", "the Keeper's answer does not open"))
}

/// `GET /passkeys` with any live session of the account (a new device's too): `{id, name,
/// created, last_used}` each, oldest first. The ids only narrow which passkey a browser offers.
pub async fn passkeys(p: &Platform, session: &str) -> Result<Vec<Value>, Error> {
    let r = p.gate("GET", "/passkeys", Some(session), None).await?;
    Ok(r["passkeys"].as_array().cloned().unwrap_or_default())
}

/// `GET /keeper` with any live session: is a Keeper wrap set? `keeper_off` when the platform has
/// the Keeper turned off.
pub async fn keeper_set(p: &Platform, session: &str) -> Result<bool, Error> {
    let r = p.gate("GET", "/keeper", Some(session), None).await?;
    r["set"]
        .as_bool()
        .ok_or_else(|| Error::Protocol("missing set".into()))
}

/// `{gate_secret, wrap}` from a `/passkeys/open` or `/keeper/open` answer.
pub(crate) fn opened(r: &Value) -> Result<(Secret, String), Error> {
    Ok((Secret::from_b64(&s(r, "gate_secret")?)?, s(r, "wrap")?))
}

/// Open the user's keys with a passkey (`/passkeys/open`). An id the gate does not hold for this
/// account is `no_passkey`; a wrap that does not open with `prf` for this user and credential
/// (another account's, or wrong bytes) is `passkey_failed`.
pub(crate) async fn passkey_keys(
    p: &Platform,
    session: &str,
    user_id: &str,
    credential_id: &str,
    prf: &[u8; 32],
) -> Result<UserKeys, Error> {
    let r = p
        .gate(
            "POST",
            "/passkeys/open",
            Some(session),
            Some(json!({ "id": credential_id })),
        )
        .await
        .map_err(|e| match e.code() {
            Some("no_such_passkey") => coded("no_passkey", "this account has no such passkey"),
            _ => e,
        })?;
    let (gate, wrap) = opened(&r)?;
    Wrap::Passkey {
        prf: &prf_secret(prf),
        gate_secret: &gate,
        user: user_id,
        credential: credential_id,
    }
    .open(&wrap)
    .map_err(|_| {
        coded(
            "passkey_failed",
            "the passkey answered, but what it gave does not open this account's keys",
        )
    })
}

/// Open the user's keys with the Keeper (`/keeper/open`, then the Keeper itself, so no id token
/// is sent when the platform has the Keeper off or the account has no Keeper wrap). A wrap that
/// does not open with the Keeper's secret for this user (another sign-in, another account's
/// wrap) is `keeper_failed`.
pub(crate) async fn keeper_keys(
    p: &Platform,
    session: &str,
    user_id: &str,
    keeper_url: &str,
    id_token: &str,
    one_time: &OneTimeKey,
) -> Result<UserKeys, Error> {
    let r = p.gate("POST", "/keeper/open", Some(session), None).await?;
    let (gate, wrap) = opened(&r)?;
    let secret = keeper_secret(p, keeper_url, id_token, one_time).await?;
    Wrap::Keeper {
        keeper_secret: &secret,
        gate_secret: &gate,
        user: user_id,
    }
    .open(&wrap)
    .map_err(|_| {
        coded(
            "keeper_failed",
            "the Keeper's secret for this sign-in does not open this account's keys",
        )
    })
}
