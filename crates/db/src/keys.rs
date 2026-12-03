//! The service key (`docs/db/SPEC.md` §6.1, §6.3): `GET /admin/keys` and
//! `POST /admin/keys/rotate`. Only the key's SHA-256 is stored, in `service.key.hash`.

use crate::auth::ServiceKey;
use crate::error::ApiError;
use crate::AppState;
use serde_json::{json, Value};

/// `{suffix, created}` of the current key.
pub fn describe(st: &AppState) -> Value {
    let k = st.service_key.read().unwrap();
    json!({ "suffix": k.suffix, "created": k.created })
}

/// Make a new key, store its hash (written with `write_secret`, mode 0600), and make it the only
/// one: the old key stops working at once. Returns `{key, created}`; the key is shown only here.
/// If the record cannot be written, the old key stays in force.
pub fn rotate(st: &AppState) -> Result<Value, ApiError> {
    let (key, record) = ServiceKey::generate();
    let mut current = st.service_key.write().unwrap();
    record
        .save(&st.cfg.data_dir.join("service.key.hash"))
        .map_err(|e| ApiError::internal(format!("cannot store the new service key: {e}")))?;
    let created = record.created;
    *current = record;
    drop(current);
    tracing::info!("the service key was rotated");
    Ok(json!({ "key": key, "created": created }))
}
