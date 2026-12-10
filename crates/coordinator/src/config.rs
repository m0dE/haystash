//! Coordinator settings. Defaults are the design's numbers; tests shorten timeouts.

use haystash_ledger::market::Band;
use haystash_ledger::pricing::PriceList;
use haystash_ledger::{Tier, Usd};
use haystash_pieces::audit::AuditParams;
use haystash_pieces::placement::SpreadParams;
use serde::{Deserialize, Serialize};

pub const DAY_MS: u64 = 86_400_000;
/// A month is 30 days for metering (as in the ledger).
pub const MONTH_MS: u64 = 30 * DAY_MS;

/// Floor and ceiling per tier, and what anchors ask, all in dollars per whole unit
/// (GB-month for hot and cold, GB for relay and repair).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TierBands {
    pub hot: Band,
    pub cold: Band,
    pub relay: Band,
    pub repair: Band,
    /// The ask every anchor operator posts (operators do not post their own asks yet).
    pub anchor_ask: Usd,
}

impl TierBands {
    pub fn get(&self, t: Tier) -> Band {
        match t {
            Tier::Hot => self.hot,
            Tier::Cold => self.cold,
            Tier::Relay => self.relay,
            Tier::Repair => self.repair,
        }
    }
}

impl Default for TierBands {
    /// Placeholders: cold $0.002–$0.02 per GB-month, hot $0.005–$0.05, relay and repair
    /// $0.002–$0.02 per GB.
    fn default() -> Self {
        let band = |f: i64, c: i64| Band {
            floor: Usd::micros(f),
            ceiling: Usd::micros(c),
        };
        TierBands {
            hot: band(5_000, 50_000),
            cold: band(2_000, 20_000),
            relay: band(2_000, 20_000),
            repair: band(2_000, 20_000),
            anchor_ask: Usd::micros(2_000),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CoordinatorConfig {
    /// The coordinator's id in the ledger (coordination pay) and, as an operator, for relay
    /// and repair work it does itself.
    pub coordinator_id: String,
    /// The region this coordinator serves (one cell per region in this prototype).
    pub region: String,
    pub epoch_ms: u64,
    /// Start of epoch 0. `None`: the first open's clock, rounded down to an epoch boundary.
    pub genesis_ms: Option<u64>,
    pub spread: SpreadParams,
    pub audit: AuditParams,
    /// A light node is lost after this long without contact (design: 7 days).
    pub light_loss_ms: u64,
    /// An anchor is lost after this long without contact (design: 24 hours).
    pub anchor_loss_ms: u64,
    /// How long the coordinator waits on an anchor (audits, stores, fetches).
    pub anchor_timeout_ms: u64,
    pub bands: TierBands,
    /// The public price list from genesis.
    pub price_list: PriceList,
    /// Days a platform has to pay (ledger payment terms).
    pub payment_terms_days: u64,
    /// Admin public key (hybrid signing key bytes). Admin routes are refused without one.
    pub admin_key: Option<Vec<u8>>,
    /// Fixed coordinator identity seed (tests). Otherwise `<data>/coordinator.key`.
    pub key_seed: Option<[u8; 32]>,
    /// Rollout: slots open at most before one full audit cycle has passed (D3 revision during
    /// the build: 4 of 15, was 6).
    pub rollout_hold_slots: u16,
    /// How far a signed request's clock may be from the coordinator's, either way. Requests
    /// are also refused if their nonce was seen within this window (replay).
    #[serde(default = "default_request_window_ms")]
    pub request_window_ms: u64,
}

fn default_request_window_ms() -> u64 {
    haystash_node::auth::FRESHNESS_MS
}

impl Default for CoordinatorConfig {
    fn default() -> Self {
        CoordinatorConfig {
            coordinator_id: "coordinator-1".into(),
            region: "eu".into(),
            epoch_ms: DAY_MS,
            genesis_ms: None,
            spread: SpreadParams::default(),
            audit: AuditParams::default(),
            light_loss_ms: 7 * DAY_MS,
            anchor_loss_ms: DAY_MS,
            anchor_timeout_ms: AuditParams::default().anchor_deadline_ms,
            bands: TierBands::default(),
            price_list: PriceList::default(),
            payment_terms_days: 30,
            admin_key: None,
            key_seed: None,
            rollout_hold_slots: 4,
            request_window_ms: default_request_window_ms(),
        }
    }
}
