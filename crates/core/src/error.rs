//! The core's one error type. Messages say what was wrong, never a value or a key.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Input that is malformed or breaks a rule (a bad encoding, a value a cell cannot hold).
    #[error("invalid input: {0}")]
    Invalid(String),
    /// A signature, a decryption or a key that did not check out.
    #[error("cryptographic check failed: {0}")]
    Crypto(&'static str),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// `Err(Error::Invalid(msg))`.
pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(msg.into()))
}
