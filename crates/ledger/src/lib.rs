//! Credits, metering, prices, netting and payouts for the Haystash Network, in dollars.
//!
//! This crate is the dollar side of design 02 (Phases 2 and 3): pure, deterministic
//! arithmetic with no I/O, no clock of its own (every time is passed in) and no floating
//! point. Money is integer micro-dollars ([`money::Usd`]); one credit is one cent.
//!
//! | Module | What it holds |
//! |---|---|
//! | [`money`] | `Usd`, `Qty`, `Bps`, `Ratio` and the one rounding rule |
//! | [`ids`] | Ids, `Timestamp`, `Tier`, `PartyId` |
//! | [`params`] | Every placeholder value, in one place |
//! | [`pricing`] | The platform price list, quarterly schedule, one-year locks |
//! | [`quality`] | Quality score from audit pass rate and uptime |
//! | [`market`] | Weekly tier prices: posted mode, clearing auction, mode selection |
//! | [`usage`] | Usage, work and audit records; tier prices; metering check |
//! | [`settlement`] | Epoch settlement, netting, the report and its totals |
//! | [`commitment`] | Merkle root over payouts, proofs |
//! | [`recount`] | Independent recount of a report |
//! | [`bonds`] | Bond sizes and penalties from evidence |
//! | [`ledger`] | Append-only journal, accounts, credits, debt, bonds |
//! | [`invoice`] | Platform invoice and CSV, operator statement |
//! | [`gate`] | The Phase 3 gate check |

pub mod bonds;
pub mod commitment;
pub mod error;
pub mod gate;
pub mod ids;
pub mod invoice;
pub mod ledger;
pub mod market;
pub mod money;
pub mod params;
pub mod pricing;
pub mod quality;
pub mod recount;
pub mod settlement;
pub mod usage;

pub use error::{LedgerError, Result};
pub use ids::{
    CoordinatorId, EvidenceId, GroupId, NodeId, OperatorId, PartyId, PlatformId, Region, SpaceId,
    Tier, Timestamp,
};
pub use money::{Bps, Qty, Ratio, Rounding, Usd};
pub use params::Params;
