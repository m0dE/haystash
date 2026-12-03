//! Who is calling (`docs/db/SPEC.md` §6.1) and the service key.

use crate::error::ApiError;
use crate::AppState;
use axum::http::{HeaderMap, StatusCode};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::AccountState;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The caller of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// A signed-in user with an active account: their id.
    User(String),
    /// The developer's backend, holding the service key.
    Service,
    /// No credentials.
    Anon,
}

/// What is stored about the service key: its SHA-256, never the key (§6.1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceKey {
    /// base64url SHA-256 of the key text.
    pub sha256: String,
    /// The key's last four characters, so an operator can tell keys apart.
    pub suffix: String,
    /// ms since epoch.
    pub created: u64,
}

impl ServiceKey {
    /// A new key, `hsk_<43 base64url chars>`, and its record. The key is returned once.
    pub fn generate() -> (String, ServiceKey) {
        let key = format!("hsk_{}", b64(&crypto::random::<32>()));
        let record = ServiceKey {
            sha256: b64(&crypto::sha256(key.as_bytes())),
            suffix: key[key.len() - 4..].to_string(),
            created: now_ms(),
        };
        (key, record)
    }

    pub fn matches(&self, given: &str) -> bool {
        let well_formed = given.len() == 47
            && given.starts_with("hsk_")
            && unb64(&given[4..]).is_ok_and(|k| k.len() == 32);
        let Ok(stored) = unb64(&self.sha256) else {
            return false;
        };
        well_formed && crypto::ct_eq(&crypto::sha256(given.as_bytes()), &stored)
    }

    pub fn load(path: &Path) -> anyhow::Result<Option<ServiceKey>> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                crate::config::restrict_file(path)?;
                Ok(Some(serde_json::from_str(&text).map_err(|e| {
                    anyhow::anyhow!("{} is not a service key record: {e}", path.display())
                })?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(anyhow::Error::new(e).context(format!("cannot read {}", path.display()))),
        }
    }

    /// Write the record (mode 0600), replacing any previous one.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        crate::config::write_secret(path, serde_json::to_string(self)?.as_bytes())
    }
}

/// Resolve the caller from the request headers. A session wins over a service key, so a
/// browser can never be given more than its user's rights. A session must belong to an active
/// account: suspended, deleted and pending (mid-signup or mid-claim) accounts are refused.
pub fn caller(st: &AppState, headers: &HeaderMap) -> Result<Caller, ApiError> {
    if headers.contains_key("authorization") {
        let session = st.gate.session(headers).map_err(|e| match e.0 {
            StatusCode::FORBIDDEN => ApiError::forbidden("account_not_active", e.1),
            _ => ApiError::unauthorized("sign in again: the session is not valid"),
        })?;
        return match st.gate.account_state(&session.user) {
            AccountState::Active => Ok(Caller::User(session.user)),
            _ => Err(ApiError::forbidden(
                "account_not_active",
                "this account is not active",
            )),
        };
    }
    if let Some(key) = headers.get("apikey") {
        let ok = key
            .to_str()
            .is_ok_and(|k| st.service_key.read().unwrap().matches(k));
        return if ok {
            Ok(Caller::Service)
        } else {
            Err(ApiError::unauthorized("the service key is not valid"))
        };
    }
    Ok(Caller::Anon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_key_shape_and_check() {
        let (key, rec) = ServiceKey::generate();
        assert!(key.starts_with("hsk_"));
        assert_eq!(key.len(), 4 + 43);
        assert!(rec.matches(&key));
        assert!(!rec.sha256.contains(&key[4..]));
        assert_eq!(rec.suffix, key[key.len() - 4..]);
        let (other, _) = ServiceKey::generate();
        assert!(!rec.matches(&other));
        assert!(!rec.matches(""));
        assert!(!rec.matches(&key[..46]));
    }
}
