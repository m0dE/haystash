//! Refusals. Every refusal has a stable `code` (what rule) and a `reason` (which case), and
//! travels as JSON `{code, reason, head?}`. The `not-head` refusal carries the relay's member
//! head so the device can fetch, re-sign on top and retry.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use haystash_space::ids::EntryId;
use serde::{Deserialize, Serialize};

/// Stable refusal codes.
pub mod codes {
    /// A signature or key that did not verify (or a claim that could not be parsed).
    pub const BAD_SIGNATURE: &str = "bad-signature";
    /// Stamped more than 5 minutes ahead of the relay's clock.
    pub const TOO_FAR_AHEAD: &str = "too-far-ahead";
    pub const WRONG_SPACE: &str = "wrong-space";
    /// Not a member, revoked, retired, not a listed sender, ... (the reason says which).
    pub const NOT_AUTHORISED: &str = "not-authorised";
    /// A device's own chain does not link, or the place is already filled.
    pub const CHAIN: &str = "chain";
    /// A change's predecessor (or a snapshot's chunk) is missing here.
    pub const GAP: &str = "gap";
    pub const QUOTA: &str = "quota";
    pub const INVALID: &str = "invalid";
    /// A member entry whose `prev` is not this relay's member head.
    pub const NOT_HEAD: &str = "not-head";
    /// This relay copies member entries from a peer; push them to the space's member relay.
    pub const NOT_MEMBER_RELAY: &str = "not-member-relay";
    /// Segment bytes whose SHA-256 is not the manifest's segment hash.
    pub const BAD_HASH: &str = "bad-hash";
    /// A space head older than the one held.
    pub const STALE_HEAD: &str = "stale-head";
    /// No session, an expired session, or a caller of the wrong kind.
    pub const UNAUTHENTICATED: &str = "unauthenticated";
    pub const NOT_FOUND: &str = "not-found";
    pub const TOO_LARGE: &str = "too-large";
    pub const INTERNAL: &str = "internal";
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: String,
    pub reason: String,
    /// For `not-head`: the member head this relay holds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<EntryId>,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

#[derive(Debug, Clone)]
pub struct RelayError {
    pub status: u16,
    pub refusal: Refusal,
}

pub type RResult<T> = Result<T, RelayError>;

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.refusal, self.status)
    }
}

impl std::error::Error for RelayError {}

impl RelayError {
    pub fn new(status: u16, code: &str, reason: impl Into<String>) -> Self {
        RelayError {
            status,
            refusal: Refusal {
                code: code.into(),
                reason: reason.into(),
                head: None,
            },
        }
    }
    pub fn not_head(head: EntryId) -> Self {
        let mut e = Self::new(
            409,
            codes::NOT_HEAD,
            "prev is not the newest member entry here: fetch, re-sign on top, retry",
        );
        e.refusal.head = Some(head);
        e
    }
    pub fn unauthenticated(reason: impl Into<String>) -> Self {
        Self::new(401, codes::UNAUTHENTICATED, reason)
    }
    pub fn not_found(what: impl Into<String>) -> Self {
        Self::new(404, codes::NOT_FOUND, what)
    }
    pub fn invalid(reason: impl Into<String>) -> Self {
        Self::new(400, codes::INVALID, reason)
    }
    pub fn internal(reason: impl std::fmt::Display) -> Self {
        Self::new(500, codes::INTERNAL, reason.to_string())
    }
    pub fn code(&self) -> &str {
        &self.refusal.code
    }
}

impl From<haystash_space::Error> for RelayError {
    fn from(e: haystash_space::Error) -> Self {
        use haystash_space::Error as E;
        match e {
            E::Core(c) => Self::new(400, codes::BAD_SIGNATURE, c.to_string()),
            E::TooFarAhead => Self::new(400, codes::TOO_FAR_AHEAD, "stamped too far in the future"),
            E::WrongSpace => Self::new(400, codes::WRONG_SPACE, "wrong space"),
            E::NotAuthorised(m) => Self::new(403, codes::NOT_AUTHORISED, m),
            E::Chain(m) => Self::new(409, codes::CHAIN, m),
            E::Gap => Self::new(409, codes::GAP, "gap in a device's chain"),
            E::Quota(m) => Self::new(429, codes::QUOTA, m),
            E::NoKey => Self::invalid("no key for this epoch"),
            E::Invalid(m) => Self::invalid(m),
            E::Json(j) => Self::invalid(format!("json: {j}")),
            E::Store(s) => Self::internal(s),
        }
    }
}

impl From<haystash_core::Error> for RelayError {
    fn from(e: haystash_core::Error) -> Self {
        haystash_space::Error::Core(e).into()
    }
}

impl From<haystash_pieces::Error> for RelayError {
    fn from(e: haystash_pieces::Error) -> Self {
        use haystash_pieces::Error as E;
        match e {
            E::Core(c) => c.into(),
            E::Check(m) => Self::new(400, codes::BAD_SIGNATURE, m),
            other => Self::invalid(other.to_string()),
        }
    }
}

impl From<rusqlite::Error> for RelayError {
    fn from(e: rusqlite::Error) -> Self {
        Self::internal(format!("store: {e}"))
    }
}

impl From<std::io::Error> for RelayError {
    fn from(e: std::io::Error) -> Self {
        Self::internal(format!("io: {e}"))
    }
}

impl From<serde_json::Error> for RelayError {
    fn from(e: serde_json::Error) -> Self {
        Self::invalid(format!("json: {e}"))
    }
}

impl IntoResponse for RelayError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, axum::Json(self.refusal)).into_response()
    }
}
