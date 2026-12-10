//! Errors of the device runtime.

use haystash_relay::ClientError;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    /// A protocol rule of the space crate refused something.
    #[error("space: {0}")]
    Space(#[from] haystash_space::Error),
    /// A relay refused, or could not be reached.
    #[error("relay: {0}")]
    Relay(#[from] ClientError),
    #[error("core: {0}")]
    Core(#[from] haystash_core::Error),
    #[error("pieces: {0}")]
    Pieces(#[from] haystash_pieces::Error),
    /// The platform's gate refused the gate factor: the device (or space) is frozen.
    #[error("frozen: the platform's gate refuses to unlock this device")]
    Frozen,
    /// The gate (or escrow) refused for another reason, or could not be reached.
    #[error("gate: {0}")]
    Gate(String),
    /// The recovery escrow is still waiting out its announced delay.
    #[error("recovery is announced but the waiting time has not passed (releases at {0} ms)")]
    Waiting(u64),
    /// A typed approval code does not match the joining device's keys.
    #[error("the approval code does not match the device asking to join")]
    WrongCode,
    /// The joining device has not been approved yet.
    #[error("not approved yet")]
    NotApproved,
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid: {0}")]
    Invalid(String),
    /// No relay could be reached.
    #[error("offline: no relay reachable")]
    Offline,
    #[error("cold tier: {0}")]
    Cold(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, DeviceError>;

pub(crate) fn invalid<T>(s: impl Into<String>) -> Result<T> {
    Err(DeviceError::Invalid(s.into()))
}
