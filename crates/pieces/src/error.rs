//! The crate's error type. Messages say what was wrong, never a value or a key.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Input that is malformed or breaks a rule.
    #[error("invalid: {0}")]
    Invalid(String),
    /// A signature, a hash or a proof that did not check out.
    #[error("check failed: {0}")]
    Check(&'static str),
    /// Fewer usable pieces than the code needs.
    #[error("not enough pieces: have {have} usable, need {need}")]
    NotEnoughPieces { have: usize, need: usize },
    #[error(transparent)]
    Core(#[from] haystash_core::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(msg.into()))
}
