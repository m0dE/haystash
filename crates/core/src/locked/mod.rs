//! Locked columns (`docs/db/SPEC.md` §2 and §3): the cell format and its cryptography
//! (`cell`), whole rows (`row`), the manifest of locked columns, the rules a device applies
//! to a manifest (L5) and the rules the Key Gate applies when it makes a new one (L9)
//! (`manifest`). No I/O.
//!
//! Errors never carry a value or a key, only table and column names.

mod cell;
mod manifest;
mod row;

pub use cell::{
    cell_digest, encrypt, form, open, seal_for, seal_for_self, waiting, CellCtx, Origin,
    CHECK_LOCKED, CHECK_LOCKED_OFFLINE, CHECK_LOCKING, CHECK_LOCKING_OFFLINE, MAX_VALUE_BYTES,
};
pub use manifest::{
    advance, skip, ManifestBody, ManifestColumn, ManifestError, ManifestState, KIND_MANIFEST,
    MAX_SKIP,
};
pub use row::{lock_row, lock_row_with, open_row};

/// What the tests of all three modules share.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::{CellCtx, ManifestBody, ManifestColumn};
    use crate::crypto::SigningKey;
    use crate::custody::UserKeys;
    use crate::encoding::b64;
    use serde_json::{Map, Value};
    use std::sync::OnceLock;

    pub const CTX: CellCtx<'static> = CellCtx {
        project: "p_TESTPROJECT0000",
        table: "notes",
        column: "body",
        owner: "u1",
    };

    /// Two users. Key generation is slow, so it happens once per test binary.
    pub fn users() -> &'static (UserKeys, UserKeys) {
        static U: OnceLock<(UserKeys, UserKeys)> = OnceLock::new();
        U.get_or_init(|| (UserKeys::generate(), UserKeys::generate()))
    }

    pub struct Gate {
        pub key: SigningKey,
        pub public: String,
    }

    /// Two gate keys, made once per test binary.
    pub fn gate() -> &'static (Gate, Gate) {
        static G: OnceLock<(Gate, Gate)> = OnceLock::new();
        G.get_or_init(|| {
            let mk = || {
                let key = SigningKey::generate();
                let public = b64(key.public());
                Gate { key, public }
            };
            (mk(), mk())
        })
    }

    pub fn col(table: &str, column: &str, ty: &str, state: &str) -> ManifestColumn {
        ManifestColumn {
            table: table.into(),
            column: column.into(),
            logical_type: ty.into(),
            state: state.into(),
            since: 0,
        }
    }

    pub fn row(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    pub fn body(project: &str, version: u64, columns: Vec<ManifestColumn>) -> ManifestBody {
        ManifestBody {
            project: project.into(),
            version,
            at: 1000 + version,
            columns,
        }
    }

    pub fn notes_manifest() -> ManifestBody {
        body(
            CTX.project,
            4,
            vec![
                col("notes", "body", "text", "locked"),
                col("notes", "old", "text", "dropped"),
                col("notes", "score", "integer", "locking"),
                col("other", "title", "text", "locked"),
            ],
        )
    }
}
