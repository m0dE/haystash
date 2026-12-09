//! The errors this client returns: each with a stable `code` the app can branch on (SPEC §8).

use haystash_core::locked::ManifestError;
use haystash_sdk::Error;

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

pub(crate) fn cancelled() -> DbError {
    local(
        "cancelled",
        "another sign-in, sign-up or sign-out on this device started meanwhile",
    )
}

/// A sign-up or claim whose last step could not be confirmed (SPEC §7 item 10).
pub(crate) fn unconfirmed() -> DbError {
    local(
        "unconfirmed",
        "the server did not confirm the new account: show the recovery code now (it cannot be shown again), then sign in with the same email and password; if that sign-in is refused, sign up again",
    )
}

pub(crate) fn keeper_unconfigured() -> DbError {
    local(
        "keeper_unconfigured",
        "this client has no Keeper: pass createClient(url, { keeper: { url } })",
    )
}

pub(crate) fn local(code: &'static str, message: impl Into<String>) -> DbError {
    DbError {
        code,
        message: message.into(),
        status: 0,
    }
}

/// One code per device rule (§3.1, L5).
pub(crate) fn manifest_error(e: ManifestError) -> DbError {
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
pub(crate) fn gate_error(e: Error, other: &'static str) -> DbError {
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
