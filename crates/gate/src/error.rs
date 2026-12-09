//! The gate's HTTP errors: a status and a sentence, plus a stable `code` for the few a client
//! must tell apart (SPEC §7 item 12).

use crate::custody;
use crate::store::{DbError, DbErrorKind};
use crate::wraps;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

pub type ApiResult<T> = Result<T, ApiError>;

/// The sentence of every error a client must tell apart, with its stable `code` (SPEC §7 item
/// 12). The code is found from the status and the sentence, so `ApiError` keeps the same two
/// fields for every app that builds one. Every other error carries no code: in particular none
/// of the answers that must not show whether an email exists (§7 items 2 to 4) gains one.
/// Every sentence here is a constant used where the error is raised, so the two cannot drift.
pub(crate) const SESSION_EXPIRED: &str = "session expired";
pub(crate) const EMAIL_TAKEN: &str = "an account with this email already exists";
pub(crate) const UNLOCK_REVOKED: &str = "unlock refused: device revoked";
pub(crate) const UNLOCK_INCOMPLETE: &str = "unlock refused: device setup incomplete";
pub(crate) const PASSWORD_SIGNIN_OFF: &str =
    "sign-in with a password is turned off on this platform";
pub(crate) const DEVICE_REQUIRED: &str = "finish signing in on this device first";
pub(crate) const GATE_UNAVAILABLE: &str =
    "the Key Gate is busy or cannot reach its database; try again shortly";
/// Postgres cannot store NUL characters in text, and no field of the gate needs one.
pub(crate) const NUL_REFUSED: &str = "text must not contain NUL characters";

const CODES: [(StatusCode, &str, &str); 12] = [
    (
        StatusCode::SERVICE_UNAVAILABLE,
        GATE_UNAVAILABLE,
        "gate_unavailable",
    ),
    (StatusCode::UNAUTHORIZED, SESSION_EXPIRED, "session_expired"),
    (StatusCode::CONFLICT, EMAIL_TAKEN, "email_taken"),
    (StatusCode::FORBIDDEN, UNLOCK_REVOKED, "device_revoked"),
    (
        StatusCode::FORBIDDEN,
        UNLOCK_INCOMPLETE,
        "device_incomplete",
    ),
    (
        StatusCode::FORBIDDEN,
        PASSWORD_SIGNIN_OFF,
        "password_signin_off",
    ),
    (StatusCode::FORBIDDEN, DEVICE_REQUIRED, "device_required"),
    (
        StatusCode::CONFLICT,
        wraps::PASSKEY_EXISTS,
        "passkey_exists",
    ),
    (
        StatusCode::BAD_REQUEST,
        wraps::TOO_MANY_PASSKEYS,
        "too_many_passkeys",
    ),
    (
        StatusCode::NOT_FOUND,
        wraps::NO_SUCH_PASSKEY,
        "no_such_passkey",
    ),
    (StatusCode::FORBIDDEN, wraps::KEEPER_OFF, "keeper_off"),
    (
        StatusCode::NOT_FOUND,
        wraps::KEEPER_NOT_SET,
        "keeper_not_set",
    ),
];

/// One session, one device (SPEC §7 item 11): a session that belongs to a device cannot unlock
/// another one or enrol a new one.
pub(crate) const OTHER_DEVICE: &str = "this sign-in belongs to another device; sign in again";

/// The sentence for an unlock refused by `custody::decide_unlock` for `reason`.
pub(crate) fn unlock_refusal(reason: &str) -> String {
    match reason {
        custody::DEVICE_REVOKED => UNLOCK_REVOKED.to_string(),
        custody::DEVICE_INCOMPLETE => UNLOCK_INCOMPLETE.to_string(),
        other => format!("unlock refused: {other}"),
    }
}

impl ApiError {
    /// The stable code a client branches on, for the few errors that have one.
    pub fn code(&self) -> Option<&'static str> {
        CODES
            .iter()
            .find(|(status, sentence, _)| *status == self.0 && *sentence == self.1)
            .map(|(_, _, code)| *code)
    }

    /// The response body: the sentence, and the code when there is one.
    fn body(&self) -> Value {
        match self.code() {
            Some(code) => json!({ "error": self.1, "code": code }),
            None => json!({ "error": self.1 }),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = self.body();
        (self.0, Json(body)).into_response()
    }
}

impl From<DbError> for ApiError {
    fn from(e: DbError) -> Self {
        match e.kind() {
            DbErrorKind::Unavailable => unavailable(),
            DbErrorKind::Integrity => {
                internal("the Key Gate refused a record that was changed outside it")
            }
            DbErrorKind::Database => internal(format!("database: {e}")),
        }
    }
}

impl From<tokio_postgres::Error> for ApiError {
    fn from(e: tokio_postgres::Error) -> Self {
        DbError::from(e).into()
    }
}

pub fn bad(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.into())
}

pub fn unauthorized(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::UNAUTHORIZED, m.into())
}

pub fn forbidden(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::FORBIDDEN, m.into())
}

pub fn not_found(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, m.into())
}

pub(crate) fn conflict(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::CONFLICT, m.into())
}

pub(crate) fn too_many(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::TOO_MANY_REQUESTS, m.into())
}

pub(crate) fn internal(m: impl Into<String>) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, m.into())
}

/// `503 gate_unavailable`.
pub(crate) fn unavailable() -> ApiError {
    ApiError(StatusCode::SERVICE_UNAVAILABLE, GATE_UNAVAILABLE.into())
}

/// A request that needed a session and carried no bearer token.
pub(crate) fn sign_in_required() -> ApiError {
    unauthorized("sign in required")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every entry of `CODES`: its error, raised as the gate raises it, carries the code and the
    /// unchanged sentence; no two entries share a code or a (status, sentence).
    #[test]
    fn every_code_in_the_table_reaches_the_body() {
        // How the gate raises each of them: the constants at the raising sites, and the unlock
        // refusals from `custody`'s own reasons.
        let raised = [
            unauthorized(SESSION_EXPIRED),
            conflict(EMAIL_TAKEN),
            forbidden(unlock_refusal(custody::DEVICE_REVOKED)),
            forbidden(unlock_refusal(custody::DEVICE_INCOMPLETE)),
            forbidden(PASSWORD_SIGNIN_OFF),
            forbidden(DEVICE_REQUIRED),
            conflict(wraps::PASSKEY_EXISTS),
            bad(wraps::TOO_MANY_PASSKEYS),
            not_found(wraps::NO_SUCH_PASSKEY),
            forbidden(wraps::KEEPER_OFF),
            not_found(wraps::KEEPER_NOT_SET),
            ApiError::from(DbError::new(DbErrorKind::Unavailable, "busy")),
        ];
        assert_eq!(raised.len(), CODES.len());
        for (status, sentence, code) in CODES {
            let e = raised
                .iter()
                .find(|e| e.0 == status && e.1 == sentence)
                .unwrap_or_else(|| panic!("no raising site for {code}"));
            assert_eq!(e.code(), Some(code));
            assert_eq!(e.body(), json!({ "error": sentence, "code": code }));
            assert_eq!(CODES.iter().filter(|c| c.2 == code).count(), 1, "{code}");
            assert_eq!(
                CODES
                    .iter()
                    .filter(|c| c.0 == status && c.1 == sentence)
                    .count(),
                1,
                "{code}"
            );
        }
        // The same sentence under another status, and every other error, has no code.
        assert_eq!(forbidden(SESSION_EXPIRED).code(), None);
        assert_eq!(forbidden(unlock_refusal("rate limited")).code(), None);
        assert_eq!(forbidden(OTHER_DEVICE).code(), None);
        assert_eq!(
            unauthorized("invalid email or password").body(),
            json!({ "error": "invalid email or password" })
        );
    }
}
