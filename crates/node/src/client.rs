//! Typed client for the anchor API (used by the coordinator and by restoring clients).
//!
//! The anchor's order routes (store, audit, delete) take only requests signed by its
//! coordinator and addressed to that anchor ([`AnchorClient::with_auth`]). Reading a piece and
//! the status need no signature.

use crate::auth::{sign_request, AUTH_HEADER};
use crate::clock::SharedClock;
use crate::uplink::{parse, LinkError};
use crate::wire::*;
use haystash_core::crypto::SigningKey;
use haystash_core::Claim;
use haystash_pieces::H32;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;

/// Who signs order requests to an anchor: the coordinator's key, its clock, and the node id the
/// requests are addressed to.
struct OrderSigner {
    key: SigningKey,
    clock: SharedClock,
    node: String,
}

#[derive(Clone)]
pub struct AnchorClient {
    base: String,
    http: reqwest::Client,
    signer: Option<Arc<OrderSigner>>,
}

impl AnchorClient {
    pub fn new(base: impl Into<String>) -> AnchorClient {
        AnchorClient::with_timeout(base, Duration::from_secs(30))
    }

    pub fn with_timeout(base: impl Into<String>, timeout: Duration) -> AnchorClient {
        AnchorClient {
            base: base.into().trim_end_matches('/').to_string(),
            http: haystash_core::tls::http_client_builder()
                .timeout(timeout)
                .build()
                .expect("http client"),
            signer: None,
        }
    }

    /// Share one connection pool across many anchors.
    pub fn with_http(base: impl Into<String>, http: reqwest::Client) -> AnchorClient {
        AnchorClient {
            base: base.into().trim_end_matches('/').to_string(),
            http,
            signer: None,
        }
    }

    /// Sign `store`, `audit` and `delete` requests with the coordinator's key, addressed to
    /// anchor `node`, stamped with `clock`. Anchors refuse those routes without it.
    pub fn with_auth(mut self, key: SigningKey, clock: SharedClock, node: &str) -> AnchorClient {
        self.signer = Some(Arc::new(OrderSigner {
            key,
            clock,
            node: node.into(),
        }));
        self
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, LinkError> {
        let bytes = serde_json::to_vec(body).expect("request serializes");
        let mut rb = self
            .http
            .post(format!("{}{}", self.base, path))
            .header("content-type", "application/json");
        if let Some(s) = &self.signer {
            rb = rb.header(
                AUTH_HEADER,
                sign_request(&s.key, &s.node, "POST", path, &bytes, s.clock.now_ms()),
            );
        }
        parse(rb.body(bytes).send().await?).await
    }

    pub async fn store(&self, sp: &StorePiece) -> Result<StoreReply, LinkError> {
        self.post(routes::ANCHOR_PIECES, sp).await
    }

    /// The piece bytes. The caller checks them against the piece root.
    pub async fn get_piece(&self, blind: &H32, index: u16) -> Result<Vec<u8>, LinkError> {
        let r: PieceReply = parse(
            self.http
                .get(format!(
                    "{}{}/{}/{index}",
                    self.base,
                    routes::ANCHOR_PIECES,
                    blind.to_b64()
                ))
                .send()
                .await?,
        )
        .await?;
        Ok(r.piece.bytes.0)
    }

    pub async fn audit(&self, order: &Claim) -> Result<Claim, LinkError> {
        let r: AuditReply = self
            .post(
                routes::ANCHOR_AUDIT,
                &AuditRequest {
                    order: order.clone(),
                },
            )
            .await?;
        Ok(r.answer)
    }

    pub async fn delete(&self, order: &Claim) -> Result<Claim, LinkError> {
        let r: DeleteReply = self
            .post(
                routes::ANCHOR_DELETE,
                &DeleteRequest {
                    order: order.clone(),
                },
            )
            .await?;
        Ok(r.receipt)
    }

    pub async fn status(&self) -> Result<NodeStatusReport, LinkError> {
        parse(
            self.http
                .get(format!("{}{}", self.base, routes::ANCHOR_STATUS))
                .send()
                .await?,
        )
        .await
    }
}
