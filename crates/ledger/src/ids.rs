//! Identifiers, time and tiers. Identifiers are opaque strings chosen by the caller (the
//! coordinator uses its own ids, for example hex of a key hash); the ledger only compares them.

use serde::{Deserialize, Serialize};
use std::fmt;

macro_rules! string_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new(s: impl Into<String>) -> Self {
                Self(s.into())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self(s.to_string())
            }
        }
    };
}

string_id!(
    /// A platform: a SaaS company that buys credits (D1).
    PlatformId
);
string_id!(
    /// A staked operator: relay, anchor or repairer (D1).
    OperatorId
);
string_id!(
    /// A coordinator (D1).
    CoordinatorId
);
string_id!(
    /// A space: one customer's data (D1).
    SpaceId
);
string_id!(
    /// A light node, as registered by its coordinator.
    NodeId
);
string_id!(
    /// A region, for example `eu-west`.
    Region
);
string_id!(
    /// An ownership group. Operators in the same group are not independent of each other
    /// (D6: one operator must not pose as several).
    GroupId
);
string_id!(
    /// The id of signed evidence held outside the ledger (design 01 fault evidence).
    EvidenceId
);

/// Seconds since the Unix epoch. The ledger has no clock: every time is passed in.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Timestamp(pub u64);

/// Seconds in a day.
pub const DAY_SECS: u64 = 86_400;

impl Timestamp {
    pub fn plus_days(self, days: u64) -> Timestamp {
        Timestamp(self.0.saturating_add(days.saturating_mul(DAY_SECS)))
    }
    /// Whole days from `earlier` to `self`, 0 if `earlier` is later.
    pub fn days_since(self, earlier: Timestamp) -> u64 {
        self.0.saturating_sub(earlier.0) / DAY_SECS
    }
}

/// The four tiers of D7.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    /// Hot storage, per GB-month held.
    Hot,
    /// Cold storage (pieces), per GB-month held.
    Cold,
    /// Relay traffic, per GB carried.
    Relay,
    /// Repair, per GB rebuilt.
    Repair,
}

impl Tier {
    pub const ALL: [Tier; 4] = [Tier::Hot, Tier::Cold, Tier::Relay, Tier::Repair];
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Hot => "hot",
            Tier::Cold => "cold",
            Tier::Relay => "relay",
            Tier::Repair => "repair",
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Anyone who can hold a balance with the ledger other than the protocol itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "role", content = "id")]
pub enum PartyId {
    Platform(PlatformId),
    Operator(OperatorId),
    Coordinator(CoordinatorId),
}

impl PartyId {
    pub fn operator(s: &str) -> PartyId {
        PartyId::Operator(OperatorId::new(s))
    }
    pub fn coordinator(s: &str) -> PartyId {
        PartyId::Coordinator(CoordinatorId::new(s))
    }
    pub fn platform(s: &str) -> PartyId {
        PartyId::Platform(PlatformId::new(s))
    }
    pub fn tag(&self) -> u8 {
        match self {
            PartyId::Platform(_) => 1,
            PartyId::Operator(_) => 2,
            PartyId::Coordinator(_) => 3,
        }
    }
    pub fn id_str(&self) -> &str {
        match self {
            PartyId::Platform(p) => p.as_str(),
            PartyId::Operator(o) => o.as_str(),
            PartyId::Coordinator(c) => c.as_str(),
        }
    }
}

impl fmt::Display for PartyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PartyId::Platform(p) => write!(f, "platform:{p}"),
            PartyId::Operator(o) => write!(f, "operator:{o}"),
            PartyId::Coordinator(c) => write!(f, "coordinator:{c}"),
        }
    }
}
