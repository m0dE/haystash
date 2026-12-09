//! Offline tables (`docs/db/SPEC.md` §6.4): turning a table offline and back ([`offline`]), the
//! change feed `GET /v1/changes/{table}` and its sealed cursor ([`feed`]), operation ids for
//! outbox writes ([`ops`]), and the hourly maintenance of tombstones and recorded operations
//! ([`maintenance`]). Schema `haystash_sync` is set up in [`setup`]. The ping stream is in
//! [`crate::stream`].
//!
//! Row-level security stays the only access rule: the feed runs as `hs_user` with `hs.uid` set,
//! like `GET /v1/rows`, over the table and `haystash_sync.tombstones`.

mod feed;
mod maintenance;
mod offline;
mod ops;
mod setup;

pub(crate) use feed::{changes, reachable_offline, session_user};
pub(crate) use maintenance::{lag, maintenance};
pub use maintenance::{maintain, Maintained};
pub(crate) use offline::{build_sync_index, SYNC_INDEX_MISSING};
pub use offline::{set_offline, set_offline_locked, sync_index_name, Offline};
pub(crate) use ops::{fingerprint, op_id, record, recorded, replay, row_gone, Op};
pub use ops::{OP_HEADER, REPLAYED_HEADER};
pub(crate) use setup::{bootstrap, bump, forget};

use haystash_core::crypto;
use std::time::Duration;

/// The hidden column that records the transaction that last wrote a row (§6.4.1).
pub const XID_COLUMN: &str = "_hs_xid";
/// Items per page of `/v1/changes`: default and most (§6.4.3).
pub const DEFAULT_PAGE: i64 = 500;
pub const MAX_PAGE: i64 = 1000;
/// About how many bytes of rows one page carries (§6.4.3).
pub const PAGE_BYTES: usize = 4 << 20;
/// Recorded operations are kept this long (§6.4.4).
pub const APPLIED_RETENTION: Duration = Duration::from_secs(30 * 24 * 3600);

/// Offline tables' share of the server state.
pub struct SyncState {
    /// Seals cursors (§6.4.3); derived from the server's own secret.
    cursor_key: [u8; 32],
    /// Open ping streams (§6.4.5).
    pub hub: crate::stream::Hub,
    /// Tests of a restore: the `system_identifier` the server sees instead of the real one.
    #[cfg(feature = "test-hooks")]
    pub fake_system_identifier: std::sync::Mutex<Option<String>>,
}

impl SyncState {
    pub(crate) fn new(master_key: &[u8; 32]) -> SyncState {
        SyncState {
            cursor_key: crypto::hkdf32(master_key, "haystash-db/sync-cursor/v1"),
            hub: crate::stream::Hub::default(),
            #[cfg(feature = "test-hooks")]
            fake_system_identifier: std::sync::Mutex::new(None),
        }
    }
}
