//! # haystash-space: one customer's data as a space (design 01 §3, §4)
//!
//! Pure protocol logic, no networking. Three parties use three separate parts:
//!
//! - **Relay** (holds no secret): [`chain::resolve`] the member chain into a [`MemberView`],
//!   then [`relay_view`] admits member entries, changes, deliveries (with quotas) and connection
//!   answers. It stores what it admits in a [`store::LocalStore`] and runs [`sync`].
//! - **Member device** (holds the space secrets): [`member::Device`] creates the space, signs
//!   member entries, writes and opens changes, opens deliveries, seals segments and snapshots;
//!   [`order::Replica`] turns opened changes into state with the default per-field
//!   last-writer-wins [`records::RecordStore`].
//! - **Sender** (holds only the space's public box key): [`sender::Sender`] seals and signs
//!   deliveries.
//!
//! Shared formats and checks: [`ids`], [`hlc`], [`change`], [`inbox`], [`segment`],
//! [`snapshot`]. Every signed object is a `haystash_core::Claim`; every primitive comes from
//! `haystash_core::crypto`.

pub mod chain;
pub mod change;
pub mod error;
pub mod hlc;
pub mod ids;
pub mod inbox;
pub mod member;
pub mod order;
pub mod records;
pub mod relay_view;
pub mod secrets;
pub mod segment;
pub mod sender;
pub mod snapshot;
pub mod store;
pub mod sync;

pub use chain::{resolve, Genesis, MemberView};
pub use error::{Error, Result};
pub use hlc::{Clock, Hlc, MAX_AHEAD_MS};
pub use ids::{ChangeId, DeliveryId, DeviceId, EntryId, Hash32, SegmentId, SenderId, SpaceId};
pub use member::{Device, DeviceKeys};
pub use order::Replica;
pub use sender::Sender;
