//! The service key (`docs/db/SPEC.md` §6.1, §6.3): `GET /admin/keys` and
//! `POST /admin/keys/rotate`. Only the key's SHA-256 is stored: in `service.key.hash`, or in
//! `hs_gate.service_key` for a hosted project.

use crate::auth::ServiceKey;
use crate::error::ApiError;
use crate::AppState;
use serde_json::{json, Value};

/// `{suffix, created}` of the current key.
pub fn describe(st: &AppState) -> Value {
    let k = st.service_key.read().unwrap();
    json!({ "suffix": k.suffix, "created": k.created })
}

/// Make a new key, store its record (`service.key.hash`, mode 0600, or `hs_gate.service_key` in
/// hosted mode), and make it the only one: the old key stops working at once. Returns `{key,
/// created}`; the key is shown only here. If the record cannot be stored, the old key stays in
/// force. Rotations take turns, so the stored record is always the one in force.
pub async fn rotate(st: &AppState) -> Result<Value, ApiError> {
    let _turn = st.key_rotation.lock().await;
    let (key, record) = ServiceKey::generate();
    st.key_store
        .save(&st.admin_pool, &record)
        .await
        .map_err(|e| ApiError::internal(format!("cannot store the new service key: {e}")))?;
    let created = record.created;
    *st.service_key.write().unwrap() = record;
    tracing::info!("the service key was rotated");
    Ok(json!({ "key": key, "created": created }))
}
