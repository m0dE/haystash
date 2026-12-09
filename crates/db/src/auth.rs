//! Who is calling (`docs/db/SPEC.md` §6.1), the service key, and the sign-in tickets the
//! service key mints (§7 item 17).

use crate::data::read_json;
use crate::error::{respond, ApiError};
use crate::AppState;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use haystash_core::crypto;
use haystash_core::encoding::{b64, unb64};
use haystash_core::hlc::now_ms;
use haystash_gate::{AccountState, MintError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

/// Where the service key's record is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStore {
    /// `service.key.hash` in the data directory (self-hosted).
    File(PathBuf),
    /// Table `hs_gate.service_key` in the project's database, next to the Key Gate's tables
    /// (hosted: a compartment has no data directory). One row; the API roles have no access to
    /// schema `hs_gate`.
    Postgres,
}

/// The table holding the hosted service key record; made on first use.
const KEY_TABLE: &str = "CREATE TABLE IF NOT EXISTS hs_gate.service_key (
    id smallint PRIMARY KEY CHECK (id = 1),
    record jsonb NOT NULL)";

/// A connection on which table `hs_gate.service_key` exists.
async fn key_table(pool: &deadpool_postgres::Pool) -> anyhow::Result<deadpool_postgres::Object> {
    let c = pool.get().await?;
    c.batch_execute(KEY_TABLE).await?;
    Ok(c)
}

impl KeyStore {
    /// The stored record, or a new key and its record (stored) when there is none. The key is
    /// returned only when it was made here.
    pub async fn load_or_create(
        &self,
        pool: &deadpool_postgres::Pool,
    ) -> anyhow::Result<(ServiceKey, Option<String>)> {
        match self {
            KeyStore::File(path) => match ServiceKey::load(path)? {
                Some(record) => Ok((record, None)),
                None => {
                    let (key, record) = ServiceKey::generate();
                    record.save(path)?;
                    Ok((record, Some(key)))
                }
            },
            KeyStore::Postgres => {
                let c = key_table(pool).await?;
                let (key, record) = ServiceKey::generate();
                let made = c
                    .execute(
                        "INSERT INTO hs_gate.service_key (id, record) VALUES (1, $1)
                         ON CONFLICT (id) DO NOTHING",
                        &[&serde_json::to_value(&record)?],
                    )
                    .await?
                    == 1;
                if made {
                    return Ok((record, Some(key)));
                }
                let stored: Value = c
                    .query_one("SELECT record FROM hs_gate.service_key WHERE id = 1", &[])
                    .await?
                    .get(0);
                let record = serde_json::from_value(stored).map_err(|_| {
                    anyhow::anyhow!("hs_gate.service_key holds a damaged service key record")
                })?;
                Ok((record, None))
            }
        }
    }

    /// Replace the stored record.
    pub async fn save(
        &self,
        pool: &deadpool_postgres::Pool,
        record: &ServiceKey,
    ) -> anyhow::Result<()> {
        match self {
            KeyStore::File(path) => record.save(path),
            KeyStore::Postgres => {
                let c = key_table(pool).await?;
                c.execute(
                    "INSERT INTO hs_gate.service_key (id, record) VALUES (1, $1)
                     ON CONFLICT (id) DO UPDATE SET record = EXCLUDED.record",
                    &[&serde_json::to_value(record)?],
                )
                .await?;
                Ok(())
            }
        }
    }
}

/// Resolve the caller from the request headers. A session wins over a service key, so a
/// browser can never be given more than its user's rights. A session must belong to an active
/// account: suspended, deleted and pending (mid-signup or mid-claim) accounts are refused.
pub async fn caller(st: &AppState, headers: &HeaderMap) -> Result<Caller, ApiError> {
    if headers.contains_key("authorization") {
        let session = st.gate.session(headers).await.map_err(|e| match e.0 {
            StatusCode::FORBIDDEN => ApiError::forbidden("account_not_active", e.1),
            // The gate could not tell (its database is busy or out of reach): not a reason to
            // sign in again.
            StatusCode::SERVICE_UNAVAILABLE => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "gate_unavailable",
                "the Key Gate is busy or cannot reach its database; try again shortly",
            ),
            // A row the gate refused (`haystash_gate` integrity checks) is not the caller's
            // session being wrong either.
            StatusCode::INTERNAL_SERVER_ERROR => ApiError::internal(e.1),
            _ => ApiError::unauthorized("sign in again: the session is not valid"),
        })?;
        return match st.gate.account_state(&session.user).await {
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

/// `/v1/auth/…`, under `/v1`'s per-address limits.
pub fn router(st: Arc<AppState>) -> Router {
    Router::new()
        .route("/auth/ticket", post(mint_ticket))
        .with_state(st)
}

/// `POST /v1/auth/ticket {id, email?, name?}` (§7 item 17), service key only: `201 {ticket,
/// expires_in}`. The ticket is in the answer and nowhere else: never logged, never in an error.
async fn mint_ticket(State(st): State<Arc<AppState>>, req: Request) -> Response {
    respond(mint(&st, req).await)
}

async fn mint(st: &AppState, req: Request) -> Result<Response, ApiError> {
    let (parts, body) = req.into_parts();
    if caller(st, &parts.headers).await? != Caller::Service {
        return Err(ApiError::forbidden(
            "service_key_required",
            "only the app's backend, with the service key, mints sign-in tickets",
        ));
    }
    let (id, email, name) = ticket_body(read_json(body).await?)?;
    let minted = st
        .gate
        .mint_ticket(&id, email.as_deref(), name.as_deref())
        .await;
    match minted {
        Ok(t) => Ok((
            StatusCode::CREATED,
            Json(json!({ "ticket": t.ticket, "expires_in": t.expires_in })),
        )
            .into_response()),
        Err(MintError::InvalidId) => Err(ApiError::bad(
            "invalid_id",
            "id must be 1 to 64 characters from A-Z, a-z, 0-9, _ and -",
        )),
        Err(MintError::Suspended) => Err(ApiError::forbidden(
            "user_suspended",
            "this user is suspended",
        )),
        Err(MintError::Deleted) => Err(ApiError::conflict(
            "user_deleted",
            "this user was deleted; ids are not reused",
        )),
        Err(e @ MintError::Internal) => Err(ApiError::internal(e)),
    }
}

/// `{id, email?, name?}`: strings, `email` and `name` absent or null when not given, nothing
/// else.
fn ticket_body(body: Value) -> Result<(String, Option<String>, Option<String>), ApiError> {
    let invalid = || {
        ApiError::bad(
            "invalid_body",
            "send {id, email?, name?} with string values",
        )
    };
    let Value::Object(mut o) = body else {
        return Err(invalid());
    };
    let mut take = |k: &str| match o.remove(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(invalid()),
    };
    let (id, email, name) = (take("id")?, take("email")?, take("name")?);
    match id {
        Some(id) if o.is_empty() => Ok((id, email, name)),
        _ => Err(invalid()),
    }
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

    #[test]
    fn a_ticket_body_is_an_id_and_optional_email_and_name() {
        let ok = |v: Value| ticket_body(v).unwrap();
        assert_eq!(ok(json!({"id": "u1"})), ("u1".into(), None, None));
        assert_eq!(
            ok(json!({"id": "u1", "email": "a@b.c", "name": null})),
            ("u1".into(), Some("a@b.c".into()), None)
        );
        for bad in [
            json!([]),
            json!("u1"),
            json!({}),
            json!({"id": null}),
            json!({"id": 7}),
            json!({"id": "u1", "email": 1}),
            json!({"id": "u1", "name": {}}),
            json!({"id": "u1", "password": "x"}),
        ] {
            assert_eq!(
                ticket_body(bad.clone()).unwrap_err().code,
                "invalid_body",
                "{bad}"
            );
        }
    }
}
