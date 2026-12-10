//! The node's outbound link to its coordinator: info, registration and the poll. Light nodes
//! do everything through this link; anchors use it to register and to signal status.

use crate::auth::{sign_request, AUTH_HEADER};
use crate::wire::*;
use haystash_core::crypto::SigningKey;
use serde::de::DeserializeOwned;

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
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn info(&self) -> Result<CoordinatorInfo, LinkError> {
        parse(
            self.http
                .get(format!("{}{}", self.base, routes::COORD_INFO))
                .send()
                .await?,
        )
        .await
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<RegisterReply, LinkError> {
        parse(
            self.http
                .post(format!("{}{}", self.base, routes::COORD_REGISTER))
                .json(req)
                .send()
                .await?,
        )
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
        let auth = sign_request(key, "POST", routes::COORD_POLL, &body, now_ms);
        parse(
            self.http
                .post(format!("{}{}", self.base, routes::COORD_POLL))
                .header(AUTH_HEADER, auth)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await?,
        )
        .await
    }
}
