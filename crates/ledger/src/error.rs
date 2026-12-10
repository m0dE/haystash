//! The one error type of this crate.

use thiserror::Error;

/// Everything that can go wrong in the ledger. Every operation is all-or-nothing: when an
/// error is returned, no state has changed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LedgerError {
    #[error("arithmetic overflow")]
    Overflow,
    #[error("amount must not be negative: {0}")]
    Negative(String),
    #[error("division by zero")]
    DivisionByZero,
    #[error("invalid parameter: {0}")]
    InvalidParams(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("unknown platform: {0}")]
    UnknownPlatform(String),
    #[error("unknown credit lot: {0}")]
    UnknownLot(u64),
    #[error("missing tier price for region {region}, tier {tier}")]
    MissingTierPrice { region: String, tier: String },
    #[error("entry does not balance: postings sum to {0} micro-dollars")]
    Unbalanced(i64),
    #[error("account {0} would go negative")]
    WouldGoNegative(String),
    #[error("price list rule broken: {0}")]
    PriceRule(String),
    #[error("refund refused: {0}")]
    Refund(String),
    #[error("evidence already used: {0}")]
    EvidenceReused(String),
    #[error("epoch {0} already settled")]
    AlreadySettled(u64),
    #[error("report is inconsistent: {0}")]
    BadReport(String),
    #[error("bond rule broken: {0}")]
    Bond(String),
}

pub type Result<T> = std::result::Result<T, LedgerError>;
