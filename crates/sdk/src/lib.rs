//! # haystash-sdk
//!
//! The one implementation of the Haystash client protocol with the Key Gate. Native apps call it
//! directly; browsers call the very same code compiled to WebAssembly (`crates/db-wasm`). Only
//! the transport differs. See `docs/db/SPEC.md` §7 and §8 for the rules it follows.

pub mod account;
mod platform;
pub mod session;
pub mod transport;
pub mod wraps;

pub use account::Account;
pub use platform::Platform;
pub use session::{end_session, DeviceCreds, Pending, Unconfirmed};
pub use transport::{Http, Response, Transport};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("network: {0}")]
    Network(String),
    /// An error answer: the HTTP status, the server's sentence, and the stable code it carries
    /// where a client must tell cases apart (the Key Gate's `code`, SPEC §7 item 12).
    #[error("{1} (HTTP {0})")]
    Api(u16, String, Option<String>),
    #[error("{0}")]
    Protocol(String),
    #[error(transparent)]
    Core(#[from] haystash_core::Error),
    /// A sign-up or claim whose last step could not be confirmed (SPEC §7 item 10). The
    /// device keeps what it carries; the person then signs in, or signs up again.
    #[error("the sign-up could not be confirmed: sign in to finish it, or sign up again")]
    Unconfirmed(Box<Unconfirmed>),
    /// The server asked a device that holds factors for this email to claim (create) the
    /// account again. Refused: a claim would replace those factors on the server's word alone
    /// (SPEC §8).
    #[error("the server asks to create this account again, but this device already holds its factors: refused")]
    ClaimRefused,
    /// A sign-up (or claim) answered with a user id this device already holds factors for:
    /// refused before the sign-up is finished, so nothing is stored (SPEC §8).
    #[error("the server answered the sign-up with an account this device already holds: refused")]
    SignUpRefused,
    /// A ticket (or the enrolment it led to) was answered for another user than the one the app
    /// signed in: refused, and any session that came with it ended (SPEC §8, code `wrong_user`).
    #[error("the server answered the ticket for another user than the one signing in: refused")]
    WrongUser,
    /// A failure found on this device that the app tells apart by its code (SPEC §8):
    /// `no_passkey`, `passkey_failed`, `keeper_refused`, `keeper_failed`.
    #[error("{1}")]
    Coded(&'static str, String),
}

impl Error {
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Api(s, _, _) => Some(*s),
            _ => None,
        }
    }

    /// The server's stable code for this error, if it gave one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Api(_, _, code) => code.as_deref(),
            Error::WrongUser => Some("wrong_user"),
            Error::Coded(code, _) => Some(code),
            _ => None,
        }
    }
}
