//! # haystash-sim
//!
//! Durability and availability simulator for the Haystash Network (design 01 §6).
//!
//! | Module | For |
//! |---|---|
//! | [`math`] | exact binomial and Poisson-binomial math; every §6 table |
//! | [`sim`] | event simulation using the real placement and repair rules of `haystash-pieces` |
//! | [`scenario`] | named scenarios with plain-language verdicts |
//! | [`report`] | the markdown report of the default scenarios |

pub mod math;
pub mod report;
pub mod rng;
pub mod scenario;
pub mod sim;
