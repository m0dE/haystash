//! Typed client for the coordinator API, with the device-side helpers: build a submit request
//! from sealed bytes, and fetch a segment back from any `k` pieces.

use crate::types::*;
use haystash_core::crypto::{SigningKey, VerifyKey};
use haystash_core::Claim;
use haystash_ledger::PartyId;
use haystash_node::auth::{sign_request, AUTH_HEADER};
use haystash_node::client::AnchorClient;
use haystash_node::clock::SharedClock;
use haystash_node::uplink::{parse, LinkError};
use haystash_node::wire::{routes, CoordinatorInfo};
use haystash_pieces::coding::{rebuild, Code};
use haystash_pieces::manifest::{Manifest, ManifestInput};
use haystash_pieces::registry::NodeKind;
use haystash_pieces::{Bytes, H32};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error(transparent)]
    Link(#[from] LinkError),
    #[error("pieces: {0}")]
    Pieces(#[from] haystash_pieces::Error),
    #[error("{0}")]
    Invalid(String),
}

impl From<reqwest::Error> for ClientError {
    fn from(e: reqwest::Error) -> Self {
        ClientError::Link(LinkError::Http(e))
    }
}

impl ClientError {
    /// The HTTP status, if the server answered with an error.
    pub fn status(&self) -> Option<u16> {
        match self {
            ClientError::Link(LinkError::Status { status, .. }) => Some(*status),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, ClientError>;

/// Options for [`CoordinatorClient::fetch_segment`].
#[derive(Clone)]
pub struct FetchOptions {
    /// A platform grant naming the reader's key (a device that did not sign the manifest).
    pub grant: Option<Claim>,
    /// The member key the manifest must be signed by. `None`: trust the key the coordinator
    /// returns (only the member-signed segment hash then protects the bytes).
    pub trusted_member: Option<VerifyKey>,
    /// Stop waiting for relayed light-node pieces after this long.
    pub timeout: Duration,
    /// Do not use these nodes (tests: fetch from a chosen subset).
    pub exclude: Vec<String>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        FetchOptions {
            grant: None,
            trusted_member: None,
            timeout: Duration::from_secs(10),
            exclude: vec![],
        }
    }
}

/// Build a submit request: cut the sealed bytes, make and sign the manifest with the member
/// key (`input.placed_epoch` must be the coordinator's current epoch).
pub fn prepare_submit(
    member: &SigningKey,
    grant: Claim,
    sealed: &[u8],
    input: ManifestInput,
    residency: Residency,
) -> Result<SubmitRequest> {
    let (m, _) = Manifest::prepare(sealed, Code::DEFAULT, input)?;
    Ok(SubmitRequest {
        grant,
        manifest: m.sign(member),
        member_key: Bytes(member.public().to_vec()),
        sealed: Bytes(sealed.to_vec()),
        residency,
    })
}

#[derive(Clone)]
pub struct CoordinatorClient {
    base: String,
    http: reqwest::Client,
    /// Stamps signed requests (must be within the coordinator's freshness window).
    clock: SharedClock,
    /// The coordinator's key id, which every signed request is addressed to. Learned from
    /// `info` on first use, or pinned with [`CoordinatorClient::with_coordinator`].
    coordinator: Arc<Mutex<Option<String>>>,
}

impl CoordinatorClient {
    pub fn new(base: impl Into<String>) -> CoordinatorClient {
        CoordinatorClient {
            base: base.into().trim_end_matches('/').to_string(),
            http: haystash_core::tls::http_client_builder()
                .timeout(Duration::from_secs(60))
                .build()
                .expect("http client"),
            clock: haystash_node::clock::system(),
            coordinator: Arc::new(Mutex::new(None)),
        }
    }

    /// Stamp signed requests with this clock instead of the system clock (tests that drive
    /// the coordinator with a `ManualClock`).
    pub fn with_clock(mut self, clock: SharedClock) -> CoordinatorClient {
        self.clock = clock;
        self
    }

    /// Address signed requests to this coordinator key id instead of asking `info`.
    pub fn with_coordinator(self, key_id: impl Into<String>) -> CoordinatorClient {
        *self.coordinator.lock().unwrap_or_else(|e| e.into_inner()) = Some(key_id.into());
        self
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    async fn recipient(&self) -> Result<String> {
        let known = self
            .coordinator
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(k) = known {
            return Ok(k);
        }
        let id = self.info().await?.coordinator;
        *self.coordinator.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.clone());
        Ok(id)
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Ok(parse(self.http.get(format!("{}{path}", self.base)).send().await?).await?)
    }

    async fn post_signed<B: Serialize, T: DeserializeOwned>(
        &self,
        key: &SigningKey,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let bytes = serde_json::to_vec(body).map_err(|e| ClientError::Invalid(e.to_string()))?;
        let to = self.recipient().await?;
        let auth = sign_request(key, &to, "POST", path, &bytes, self.clock.now_ms());
        Ok(parse(
            self.http
                .post(format!("{}{path}", self.base))
                .header(AUTH_HEADER, auth)
                .header("content-type", "application/json")
                .body(bytes)
                .send()
                .await?,
        )
        .await?)
    }

    pub async fn info(&self) -> Result<CoordinatorInfo> {
        self.get(routes::COORD_INFO).await
    }

    // ---- Admin ---------------------------------------------------------------------------------

    pub async fn add_group(&self, admin: &SigningKey, g: &AddGroup) -> Result<()> {
        let _: serde_json::Value = self.post_signed(admin, "/v1/admin/groups", g).await?;
        Ok(())
    }

    pub async fn mark_group_lost(&self, admin: &SigningKey, group: &str) -> Result<GroupLostReply> {
        self.post_signed(
            admin,
            "/v1/admin/groups/lost",
            &GroupLost {
                group: group.into(),
            },
        )
        .await
    }

    pub async fn set_rollout(&self, admin: &SigningKey, r: &SetRollout) -> Result<RolloutState> {
        self.post_signed(admin, "/v1/admin/rollout", r).await
    }

    pub async fn admin_tick(&self, admin: &SigningKey) -> Result<TickReport> {
        self.post_signed(admin, "/v1/admin/tick", &serde_json::json!({}))
            .await
    }

    // ---- Segments ------------------------------------------------------------------------------

    /// Submit a sealed segment, signed by the member key the manifest is signed with.
    pub async fn submit_segment(
        &self,
        member: &SigningKey,
        req: &SubmitRequest,
    ) -> Result<SubmitReply> {
        self.post_signed(member, "/v1/segments", req).await
    }

    pub async fn status(&self, blind: &H32) -> Result<SegmentStatus> {
        self.get(&format!("/v1/segments/{}/status", blind.to_b64()))
            .await
    }

    pub async fn locate(
        &self,
        reader: &SigningKey,
        blind: &H32,
        grant: Option<Claim>,
    ) -> Result<Located> {
        self.post_signed(
            reader,
            &format!("/v1/segments/{}/locate", blind.to_b64()),
            &ReadRequest {
                reader_key: Bytes(reader.public().to_vec()),
                grant,
            },
        )
        .await
    }

    /// A light-held piece through the coordinator. `None`: asked of the node, try again later.
    pub async fn relay(
        &self,
        reader: &SigningKey,
        blind: &H32,
        index: u16,
        grant: Option<Claim>,
    ) -> Result<Option<Vec<u8>>> {
        let r: RelayReply = self
            .post_signed(
                reader,
                "/v1/relay",
                &RelayRequest {
                    read: ReadRequest {
                        reader_key: Bytes(reader.public().to_vec()),
                        grant,
                    },
                    blind_id: *blind,
                    index,
                },
            )
            .await?;
        Ok(r.bytes.map(|b| b.0))
    }

    /// Restore a segment: locate it, check the member-signed manifest, gather any `k` pieces
    /// (anchors directly, light nodes relayed through the coordinator), check each against its
    /// root and rebuild. The result is checked against the member-signed segment hash.
    pub async fn fetch_segment(
        &self,
        reader: &SigningKey,
        blind: &H32,
        opts: &FetchOptions,
    ) -> Result<Vec<u8>> {
        let loc = self.locate(reader, blind, opts.grant.clone()).await?;
        let member = match &opts.trusted_member {
            Some(k) => k.clone(),
            None => VerifyKey::from_bytes(&loc.member_key.0)
                .map_err(|_| ClientError::Invalid("bad member key".into()))?,
        };
        let m = Manifest::open(&loc.manifest, &member)?;
        if loc.state.segment_hash != m.segment_hash || loc.state.size != m.size {
            return Err(ClientError::Invalid(
                "segment state does not match the member-signed manifest".into(),
            ));
        }
        let layout = loc.state.layout();
        let k = layout.code.k as usize;
        let usable: Vec<&HolderInfo> = loc
            .holders
            .iter()
            .filter(|h| h.state.piece_state().is_healthy() && !opts.exclude.contains(&h.node))
            .collect();
        let mut got: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
        let anchors = futures::future::join_all(
            usable
                .iter()
                .filter(|h| h.kind == NodeKind::Anchor && h.url.is_some())
                .map(|h| {
                    let c = AnchorClient::with_http(h.url.clone().unwrap(), self.http.clone());
                    let idx = h.index;
                    async move { (idx, c.get_piece(blind, idx).await.ok()) }
                }),
        )
        .await;
        for (i, b) in anchors {
            if let Some(b) = b {
                if layout.check_piece(i, &b) {
                    got.insert(i, b);
                }
            }
        }
        let deadline = Instant::now() + opts.timeout;
        while got.len() < k {
            for h in usable.iter().filter(|h| h.kind == NodeKind::Light) {
                if got.len() >= k || got.contains_key(&h.index) {
                    continue;
                }
                if let Ok(Some(b)) = self.relay(reader, blind, h.index, opts.grant.clone()).await {
                    if layout.check_piece(h.index, &b) {
                        got.insert(h.index, b);
                    }
                }
            }
            if got.len() >= k || Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let refs: Vec<(u16, &[u8])> = got.iter().map(|(i, b)| (*i, b.as_slice())).collect();
        Ok(rebuild(&layout, &refs)?.segment)
    }

    pub async fn delete(&self, member: &SigningKey, d: &DeleteSubmit) -> Result<DeletionStatus> {
        self.post_signed(member, "/v1/delete", d).await
    }

    pub async fn deletion(&self, request: &H32) -> Result<DeletionStatus> {
        self.get(&format!("/v1/deletions/{}", request.to_b64()))
            .await
    }

    // ---- Registry, audits, money ---------------------------------------------------------------

    pub async fn nodes(&self) -> Result<Vec<NodeInfo>> {
        self.get("/v1/nodes").await
    }

    pub async fn epoch_list(&self, epoch: u64) -> Result<EpochList> {
        self.get(&format!("/v1/epochs/{epoch}/list")).await
    }

    pub async fn faults(&self, node: Option<&str>) -> Result<Vec<FaultRecord>> {
        match node {
            Some(n) => self.get(&format!("/v1/faults?node={n}")).await,
            None => self.get("/v1/faults").await,
        }
    }

    pub async fn settlement(&self, epoch: u64) -> Result<SettlementRecord> {
        self.get(&format!("/v1/settlements/{epoch}")).await
    }

    pub async fn payout_proof(&self, epoch: u64, party: &PartyId) -> Result<PayoutProofReply> {
        let role = match party {
            PartyId::Operator(_) => "operator",
            PartyId::Coordinator(_) => "coordinator",
            PartyId::Platform(_) => "platform",
        };
        self.get(&format!(
            "/v1/settlements/{epoch}/proof/{role}:{}",
            party.id_str()
        ))
        .await
    }

    pub async fn rollout(&self) -> Result<Option<RolloutState>> {
        self.get("/v1/release").await
    }

    pub async fn version_readiness(&self, version: &str) -> Result<VersionReadiness> {
        self.get(&format!("/v1/versions/{version}")).await
    }

    pub fn grant_for(
        platform_key: &SigningKey,
        platform: &str,
        billing_id: &str,
        space: &str,
        member: &SigningKey,
        site: Option<String>,
    ) -> Claim {
        BillingGrant {
            platform: platform.into(),
            billing_id: billing_id.into(),
            space: space.into(),
            member: haystash_core::crypto::key_id(member.public()),
            site,
        }
        .sign(platform_key)
    }
}
