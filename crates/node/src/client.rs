//! Typed client for the anchor API (used by the coordinator and by restoring clients).

use crate::uplink::{parse, LinkError};
use crate::wire::*;
use haystash_core::Claim;
use haystash_pieces::H32;
use std::time::Duration;

#[derive(Clone)]
pub struct AnchorClient {
    base: String,
    http: reqwest::Client,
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
        }
    }

    /// Share one connection pool across many anchors.
    pub fn with_http(base: impl Into<String>, http: reqwest::Client) -> AnchorClient {
        AnchorClient {
            base: base.into().trim_end_matches('/').to_string(),
            http,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub async fn store(&self, sp: &StorePiece) -> Result<StoreReply, LinkError> {
        parse(
            self.http
                .post(format!("{}{}", self.base, routes::ANCHOR_PIECES))
                .json(sp)
                .send()
                .await?,
        )
        .await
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
        let r: AuditReply = parse(
            self.http
                .post(format!("{}{}", self.base, routes::ANCHOR_AUDIT))
                .json(&AuditRequest {
                    order: order.clone(),
                })
                .send()
                .await?,
        )
        .await?;
        Ok(r.answer)
    }

    pub async fn delete(&self, order: &Claim) -> Result<Claim, LinkError> {
        let r: DeleteReply = parse(
            self.http
                .post(format!("{}{}", self.base, routes::ANCHOR_DELETE))
                .json(&DeleteRequest {
                    order: order.clone(),
                })
                .send()
                .await?,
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
