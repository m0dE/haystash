//! Talking to the store.

use crate::{Error, Result};
use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_log::api::*;
use haystash_log::auth::{sign_request, AUTH_HEADER};
use haystash_log::H32;
use serde::de::DeserializeOwned;
use std::time::Duration;

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub(crate) struct Http {
    client: reqwest::Client,
    pub url: String,
}

impl Http {
    pub fn new(url: &str) -> Http {
        // A store that goes silent is a store that cannot be reached. The longest it may
        // rightly stay quiet is a read that waits for news, 30 seconds.
        let client = haystash_core::tls::http_client_builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(45))
            .build()
            .expect("an HTTP client (TLS backend)");
        Http {
            client,
            url: url.trim_end_matches('/').to_string(),
        }
    }

    /// A reply, or why not. A network failure or a 5xx is [`Error::Offline`]: nothing is known
    /// about what the store did, and asking again is always safe.
    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let r = req
            .send()
            .await
            .map_err(|e| Error::Offline(e.to_string()))?;
        let status = r.status();
        if status.is_success() {
            return Ok(r);
        }
        let reply: Option<ErrorReply> = r.json().await.ok();
        let (code, message) = match reply {
            Some(e) => (e.error, e.message),
            None => (status.as_u16().to_string(), status.to_string()),
        };
        if status.is_server_error() {
            return Err(Error::Offline(message));
        }
        Err(Error::Refused { code, message })
    }

    async fn json<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> Result<T> {
        self.send(req)
            .await?
            .json()
            .await
            .map_err(|e| Error::Offline(e.to_string()))
    }

    fn signed(
        &self,
        method: reqwest::Method,
        key: &SigningKey,
        store: &str,
        path: &str,
        body: Vec<u8>,
    ) -> reqwest::RequestBuilder {
        let auth = sign_request(key, store, method.as_str(), path, &body, now_ms());
        self.client
            .request(method, format!("{}{path}", self.url))
            .header(AUTH_HEADER, auth)
            .body(body)
    }

    pub async fn info(&self) -> Result<Info> {
        self.json(self.client.get(format!("{}/v1/info", self.url)))
            .await
    }

    pub async fn create(&self, genesis: &Claim, token: Option<&str>) -> Result<Claim> {
        let mut req = self
            .client
            .post(format!("{}/v1/logs", self.url))
            .json(genesis);
        if let Some(t) = token {
            req = req.header(CREATE_HEADER, t);
        }
        Ok(self.json::<AppendReply>(req).await?.receipt)
    }

    pub async fn append(&self, log: &H32, entry: &Claim) -> Result<Claim> {
        let req = self
            .client
            .post(format!("{}/v1/logs/{log}/entries", self.url))
            .json(entry);
        Ok(self.json::<AppendReply>(req).await?.receipt)
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        key: &SigningKey,
        store: &str,
        path: &str,
    ) -> Result<T> {
        self.json(self.signed(reqwest::Method::GET, key, store, path, Vec::new()))
            .await
    }

    pub async fn trim(
        &self,
        key: &SigningKey,
        store: &str,
        log: &H32,
        up_to: u64,
    ) -> Result<Status> {
        let body = serde_json::to_vec(&TrimRequest { up_to }).expect("serializes");
        let path = format!("/v1/logs/{log}/trim");
        self.json(self.signed(reqwest::Method::POST, key, store, &path, body))
            .await
    }

    pub async fn put_blob(
        &self,
        key: &SigningKey,
        store: &str,
        log: &H32,
        id: &H32,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let path = format!("/v1/logs/{log}/blobs/{id}");
        self.send(self.signed(reqwest::Method::PUT, key, store, &path, bytes))
            .await
            .map(|_| ())
    }

    pub async fn get_blob(
        &self,
        key: &SigningKey,
        store: &str,
        log: &H32,
        id: &H32,
    ) -> Result<Vec<u8>> {
        let path = format!("/v1/logs/{log}/blobs/{id}");
        let r = self
            .send(self.signed(reqwest::Method::GET, key, store, &path, Vec::new()))
            .await?;
        Ok(r.bytes()
            .await
            .map_err(|e| Error::Offline(e.to_string()))?
            .to_vec())
    }

    pub async fn delete_blob(
        &self,
        key: &SigningKey,
        store: &str,
        log: &H32,
        id: &H32,
    ) -> Result<()> {
        let path = format!("/v1/logs/{log}/blobs/{id}");
        self.send(self.signed(reqwest::Method::DELETE, key, store, &path, Vec::new()))
            .await
            .map(|_| ())
    }
}
