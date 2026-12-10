//! The crate's one error type. Each variant names a rule, so a relay can answer with it and a
//! test can match on it. Messages never carry a secret or a payload.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A signature, a decryption or a key that did not check out (from `haystash-core`).
    #[error(transparent)]
    Core(#[from] haystash_core::Error),
    /// Stamped more than [`crate::hlc::MAX_AHEAD_MS`] ahead of the receiver's clock (G7).
    #[error("stamped too far in the future")]
    TooFarAhead,
    /// The object is for another space.
    #[error("wrong space")]
    WrongSpace,
    /// The signer is not (or no longer, or not yet) a member, or not a listed sender.
    #[error("not authorised: {0}")]
    NotAuthorised(&'static str),
    /// A device's own chain is broken: wrong `prev`, wrong `seq`, or a clock that did not rise.
    #[error("chain: {0}")]
    Chain(&'static str),
    /// The previous change of this device is not known yet; fetch it first.
    #[error("gap in a device's chain")]
    Gap,
    /// Over a sender's quota or a size limit.
    #[error("over quota: {0}")]
    Quota(&'static str),
    /// No key for this epoch on this device (a removed member, or a secret not yet received).
    #[error("no key for this epoch")]
    NoKey,
    /// Malformed input or a broken rule not covered above.
    #[error("invalid: {0}")]
    Invalid(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("store: {0}")]
    Store(String),
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(msg.into()))
}
