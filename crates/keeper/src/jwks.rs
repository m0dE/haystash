//! Issuer keys (§13): fetched from the issuer's `jwks_uri` (https, or http on this machine),
//! kept for an hour, and fetched again for an unknown key id at most once a minute. A fetch
//! that failed is not tried again for a minute either. 5 s timeout, no redirects, 256 KB at
//! most.

use crate::jwt::{Jwk, PublicKey};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};

const KEEP: Duration = Duration::from_secs(3600);
const REFETCH_EVERY: Duration = Duration::from_secs(60);
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_JWKS: usize = 256 * 1024;

pub enum Lookup {
    Found(PublicKey),
    /// No key with this id at the issuer (as last fetched).
    Unknown,
    /// The issuer's keys could not be fetched, and none fresh are held.
    Unavailable,
}

#[derive(Default)]
struct Held {
    keys: HashMap<String, PublicKey>,
    fetched: Option<Instant>,
    last_unknown_refetch: Option<Instant>,
    last_failure: Option<Instant>,
}

/// One issuer's keys. Requests for the same issuer wait for one fetch rather than each making
/// their own.
#[derive(Default)]
pub struct Cache {
    held: tokio::sync::Mutex<Held>,
}

fn within(t: Option<Instant>, now: Instant, d: Duration) -> bool {
    t.is_some_and(|t| now.saturating_duration_since(t) < d)
}

impl Cache {
    pub async fn key(&self, http: &reqwest::Client, jwks_uri: &str, kid: &str) -> Lookup {
        let mut held = self.held.lock().await;
        let now = Instant::now();
        if !within(held.fetched, now, KEEP) {
            if within(held.last_failure, now, REFETCH_EVERY) {
                return Lookup::Unavailable;
            }
            if !held.refresh(http, jwks_uri, now).await {
                return Lookup::Unavailable;
            }
        } else if !held.keys.contains_key(kid)
            && !within(held.last_unknown_refetch, now, REFETCH_EVERY)
        {
            held.last_unknown_refetch = Some(now);
            held.refresh(http, jwks_uri, now).await;
        }
        match held.keys.get(kid) {
            Some(k) => Lookup::Found(k.clone()),
            None => Lookup::Unknown,
        }
    }
}

impl Held {
    async fn refresh(&mut self, http: &reqwest::Client, jwks_uri: &str, now: Instant) -> bool {
        match fetch(http, jwks_uri).await {
            Ok(keys) => {
                self.keys = keys;
                self.fetched = Some(now);
                true
            }
            Err(e) => {
                tracing::warn!("issuer keys from {jwks_uri}: {e}");
                self.last_failure = Some(now);
                false
            }
        }
    }
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<serde_json::Value>,
}

/// The usable signing keys by id. Keys this service cannot use are skipped; a key id given
/// twice is dropped (which key it means is unclear).
async fn fetch(
    http: &reqwest::Client,
    jwks_uri: &str,
) -> Result<HashMap<String, PublicKey>, String> {
    crate::config::check_jwks_uri(jwks_uri)?;
    let mut res = http
        .get(jwks_uri)
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !res.status().is_success() {
        return Err(format!("status {}", res.status()));
    }
    if res.content_length().is_some_and(|n| n > MAX_JWKS as u64) {
        return Err("more than 256 KB".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| e.without_url().to_string())? {
        if body.len() + chunk.len() > MAX_JWKS {
            return Err("more than 256 KB".into());
        }
        body.extend_from_slice(&chunk);
    }
    let jwks: Jwks = serde_json::from_slice(&body).map_err(|e| format!("not a JWKS: {e}"))?;
    let mut keys = HashMap::new();
    let mut twice = Vec::new();
    for v in jwks.keys {
        let Ok(jwk) = serde_json::from_value::<Jwk>(v) else {
            continue;
        };
        let (Some(kid), Some(key)) = (jwk.kid.clone(), jwk.public_key()) else {
            continue;
        };
        if keys.insert(kid.clone(), key).is_some() {
            twice.push(kid);
        }
    }
    for kid in twice {
        keys.remove(&kid);
    }
    Ok(keys)
}
