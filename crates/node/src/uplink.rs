//! The node's outbound link to its coordinator: info, registration and the poll. Light nodes
//! do everything through this link; anchors use it to register and to signal status.

use crate::auth::{sign_request, AUTH_HEADER};
use crate::wire::*;
use haystash_core::crypto::SigningKey;
use serde::de::DeserializeOwned;
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("{status}: {message}")]
    Status { status: u16, message: String },
}

/// Turn a non-success response into [`LinkError::Status`], else parse JSON.
pub async fn parse<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T, LinkError> {
    let status = resp.status();
    if !status.is_success() {
        let message = resp
            .json::<ErrorBody>()
            .await
            .map(|e| e.error)
            .unwrap_or_else(|_| status.to_string());
        return Err(LinkError::Status {
            status: status.as_u16(),
            message,
        });
    }
    Ok(resp.json().await?)
}

#[derive(Clone)]
pub struct Uplink {
    base: String,
    http: reqwest::Client,
    /// Key id of the coordinator: the recipient every signed request names. Learned from the
    /// first `info` (or set with [`Uplink::set_coordinator`] after the caller checked it).
    coordinator: Arc<Mutex<Option<String>>>,
}

impl Uplink {
    pub fn new(base: impl Into<String>) -> Uplink {
        Uplink {
            base: base.into().trim_end_matches('/').to_string(),
            http: haystash_core::tls::http_client_builder()
                .timeout(std::time::Duration::from_secs(30))
                // Polls are minutes apart in practice: no idle connections to go stale.
                .pool_max_idle_per_host(0)
                .build()
                .expect("http client"),
            coordinator: Arc::new(Mutex::new(None)),
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// Name the coordinator (its key id) that signed requests are addressed to.
    pub fn set_coordinator(&self, key_id: impl Into<String>) {
        *self.coordinator.lock().unwrap_or_else(|e| e.into_inner()) = Some(key_id.into());
    }

    /// The coordinator's key id, asking `info` the first time.
    async fn recipient(&self) -> Result<String, LinkError> {
        let known = self
            .coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        match known {
            Some(c) => Ok(c),
            None => Ok(self.info().await?.coordinator),
        }
    }

    async fn post_signed<T: DeserializeOwned>(
        &self,
        key: &SigningKey,
        path: &str,
        body: Vec<u8>,
        now_ms: u64,
    ) -> Result<T, LinkError> {
        let to = self.recipient().await?;
        let auth = sign_request(key, &to, "POST", path, &body, now_ms);
        parse(
            self.http
                .post(format!("{}{}", self.base, path))
                .header(AUTH_HEADER, auth)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await?,
        )
        .await
    }

    pub async fn info(&self) -> Result<CoordinatorInfo, LinkError> {
        let info: CoordinatorInfo = parse(
            self.http
                .get(format!("{}{}", self.base, routes::COORD_INFO))
                .send()
                .await?,
        )
        .await?;
        let mut c = self.coordinator.lock().unwrap_or_else(|e| e.into_inner());
        if c.is_none() {
            *c = Some(info.coordinator.clone());
        }
        Ok(info)
    }

    /// Register, signed by the node's own key, so nobody else can register it or change the
    /// address the coordinator reaches it at.
    pub async fn register(
        &self,
        key: &SigningKey,
        req: &RegisterRequest,
        now_ms: u64,
    ) -> Result<RegisterReply, LinkError> {
        let body = serde_json::to_vec(req).expect("register request serializes");
        self.post_signed(key, routes::COORD_REGISTER, body, now_ms)
            .await
    }

    /// Post status and results; get the next work.
    pub async fn poll(
        &self,
        key: &SigningKey,
        req: &PollRequest,
        now_ms: u64,
    ) -> Result<Work, LinkError> {
        let body = serde_json::to_vec(req).expect("poll serializes");
        self.post_signed(key, routes::COORD_POLL, body, now_ms)
            .await
    }
}
