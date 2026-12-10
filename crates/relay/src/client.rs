//! Typed client for every route. [`RelayClient`] makes public calls and logs in;
//! [`SpaceSession`] is a logged-in device or sender in one space. [`SpaceSession::sync_round`]
//! drives `haystash_space::sync::{heads, plan, apply}` against a relay in one call.
//!
//! Device sync round:
//! ```ignore
//! let relay = RelayClient::new(url);
//! let s = relay.login(&space, &device, now).await?;            // challenge + signed answer
//! let round = s.sync_round(&mut store, inbox_cursor, now).await?;
//! // round.applied.view: the member view (device.absorb it); round.applied.new_changes: open
//! // them; round.applied.new_deliveries: open, write changes, then s.ack(&device.ack(..)).
//! inbox_cursor = round.inbox_cursor;
//! ```
//! Sender delivery:
//! ```ignore
//! let view = relay.view(&space).await?;   // genesis checked against `space`, every signature
//! let claim = sender.deliver_in(&view, DeliveryId::random(), "kind", payload, now)?;
//! // Never seal to `relay.space_box(..)` unchecked: a relay could answer with its own key.
//! // `relay.verified_space_box(&space)` gives the same as `view` in `BoxOut` form.
//! let s = relay.login(&space, &sender, now).await?;
//! let out = s.deliver(&claim).await?;   // out.receipt: verify with verify_receipt
//! ```

use crate::error::Refusal;
use crate::wire::*;
use haystash_core::crypto::SigningKey;
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_space::ids::{EntryId, SegmentId, SpaceId};
use haystash_space::member::Device;
use haystash_space::store::LocalStore;
use haystash_space::sync::{self, Applied, Batch, Heads, Ingress, Limits};
use haystash_space::{resolve, Genesis, MemberView, Sender};
use serde::de::DeserializeOwned;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The relay refused, with its code and reason.
    #[error("refused ({status}): {refusal}")]
    Refused { status: u16, refusal: Refusal },
    #[error("transport: {0}")]
    Transport(String),
    /// A local check on what the relay sent failed.
    #[error(transparent)]
    Space(#[from] haystash_space::Error),
}

impl ClientError {
    /// The refusal code, if the relay refused.
    pub fn code(&self) -> Option<&str> {
        match self {
            ClientError::Refused { refusal, .. } => Some(&refusal.code),
            _ => None,
        }
    }
    pub fn refusal(&self) -> Option<&Refusal> {
        match self {
            ClientError::Refused { refusal, .. } => Some(refusal),
            _ => None,
        }
    }
    /// For a `not-head` refusal: the relay's member head.
    pub fn not_head(&self) -> Option<EntryId> {
        self.refusal().and_then(|r| r.head)
    }
}

pub type CResult<T> = Result<T, ClientError>;

/// Who can answer a relay's challenge: a member device or a sender.
pub trait Authenticate {
    fn answer(&self, space: &SpaceId, challenge: &[u8], now: u64) -> Claim;
}

impl Authenticate for Device {
    fn answer(&self, _space: &SpaceId, challenge: &[u8], now: u64) -> Claim {
        self.auth(challenge, now)
    }
}

impl Authenticate for Sender {
    fn answer(&self, space: &SpaceId, challenge: &[u8], now: u64) -> Claim {
        self.auth(space, challenge, now)
    }
}

#[derive(Clone)]
pub struct RelayClient {
    http: reqwest::Client,
    base: String,
}

impl RelayClient {
    /// `base`: for example `http://127.0.0.1:7410` (no trailing slash needed).
    pub fn new(base: &str) -> Self {
        RelayClient {
            http: haystash_core::tls::http_client(),
            base: base.trim_end_matches('/').to_string(),
        }
    }
    pub fn base(&self) -> &str {
        &self.base
    }

    async fn send<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> CResult<T> {
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        if !status.is_success() {
            let refusal = serde_json::from_slice(&bytes).unwrap_or_else(|_| Refusal {
                code: "http".into(),
                reason: String::from_utf8_lossy(&bytes).chars().take(300).collect(),
                head: None,
            });
            return Err(ClientError::Refused {
                status: status.as_u16(),
                refusal,
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| ClientError::Transport(format!("decode: {e}")))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }

    fn space_url(&self, space: &SpaceId, rest: &str) -> String {
        format!("{}/v1/spaces/{}/{}", self.base, space, rest)
    }

    async fn get<T: DeserializeOwned>(&self, url: String, session: Option<&str>) -> CResult<T> {
        let mut req = self.http.get(url);
        if let Some(s) = session {
            req = req.header(SESSION_HEADER, s);
        }
        self.send(req).await
    }

    async fn post<B: Serialize, T: DeserializeOwned>(
        &self,
        url: String,
        session: Option<&str>,
        body: &B,
    ) -> CResult<T> {
        let mut req = self.http.post(url).json(body);
        if let Some(s) = session {
            req = req.header(SESSION_HEADER, s);
        }
        self.send(req).await
    }

    // ---- public --------------------------------------------------------------------------------

    pub async fn info(&self) -> CResult<RelayInfo> {
        self.get(self.url("/v1/relay"), None).await
    }

    pub async fn publish_genesis(&self, g: &Genesis) -> CResult<Outcome> {
        let (_, body) = g.verify()?;
        let out: OutcomeOut = self
            .post(self.space_url(&body.space, "genesis"), None, g)
            .await?;
        Ok(out.outcome)
    }

    pub async fn genesis(&self, space: &SpaceId) -> CResult<Genesis> {
        self.get(self.space_url(space, "genesis"), None).await
    }

    pub async fn members(&self, space: &SpaceId) -> CResult<MembersOut> {
        self.get(self.space_url(space, "members"), None).await
    }

    /// Fetch genesis and the member entries and resolve them locally (checks every signature).
    pub async fn view(&self, space: &SpaceId) -> CResult<MemberView> {
        let m = self.members(space).await?;
        let (_, g) = m.genesis.verify()?;
        if g.space != *space {
            return Err(haystash_space::Error::WrongSpace.into());
        }
        Ok(resolve(&m.genesis, &m.entries)?)
    }

    /// The space's current public box key as the relay states it. Unchecked: a relay could
    /// answer with a key of its own and read what is sealed to it. Senders use
    /// [`RelayClient::verified_space_box`] (or [`RelayClient::view`] and `Sender::deliver_in`).
    pub async fn space_box(&self, space: &SpaceId) -> CResult<BoxOut> {
        self.get(self.space_url(space, "box"), None).await
    }

    /// The current box key as the member line publishes it: genesis checked against `space`,
    /// every member entry's signature checked ([`RelayClient::view`]). A relay can still show an
    /// old line (withholding), but it cannot substitute a key.
    pub async fn verified_space_box(&self, space: &SpaceId) -> CResult<BoxOut> {
        let v = self.view(space).await?;
        Ok(BoxOut {
            space: v.space.clone(),
            epoch: v.epoch,
            space_box: v.current_box().to_vec(),
        })
    }

    /// Challenge, signed answer, session.
    pub async fn login(
        &self,
        space: &SpaceId,
        who: &impl Authenticate,
        now: u64,
    ) -> CResult<SpaceSession> {
        let ch: ChallengeOut = self
            .post(self.space_url(space, "challenge"), None, &())
            .await?;
        let challenge = unb64(&ch.challenge).map_err(haystash_space::Error::from)?;
        let answer = who.answer(space, &challenge, now);
        let s: SessionOut = self
            .post(
                self.space_url(space, "session"),
                None,
                &SessionIn { answer },
            )
            .await?;
        Ok(SpaceSession {
            client: self.clone(),
            space: space.clone(),
            session: s.session,
            caller: s.caller,
            expires_ms: s.expires_ms,
        })
    }

    /// Relay to relay: send a signed copy (normally done by the relay's replicator).
    pub async fn replicate(&self, input: &ReplicateIn) -> CResult<ReplicateOut> {
        self.post(self.url("/v1/replicate"), None, input).await
    }

    /// Read the meter with an operator key the relay was configured with.
    pub async fn meter(
        &self,
        operator: &SigningKey,
        relay_id: &str,
        space: Option<&SpaceId>,
        now: u64,
    ) -> CResult<MeterOut> {
        let auth = Claim::sign(
            operator,
            KIND_OPERATOR,
            &OperatorAuthBody {
                relay: relay_id.into(),
                at_ms: now,
            },
        );
        let header = b64(&serde_json::to_vec(&auth).expect("claims serialize"));
        let mut url = self.url("/v1/meter");
        if let Some(s) = space {
            url = format!("{url}?space={s}");
        }
        self.send(self.http.get(url).header(OPERATOR_HEADER, header))
            .await
    }
}

/// A logged-in device or sender in one space. When a call answers `unauthenticated` (session
/// expired or relay restarted), log in again.
#[derive(Clone)]
pub struct SpaceSession {
    client: RelayClient,
    pub space: SpaceId,
    pub session: String,
    pub caller: Caller,
    pub expires_ms: u64,
}

/// What one [`SpaceSession::sync_round`] did.
pub struct SyncRound {
    /// What came from the relay, applied to the local store (`sync::apply`, `Replicated`).
    pub applied: Applied,
    /// The relay's answer to what was pushed (if anything was).
    pub pushed: Option<PushOut>,
    /// Store it; pass it to the next round.
    pub inbox_cursor: u64,
    /// The relay had more than one answer carries: run another round.
    pub more: bool,
}

impl std::fmt::Debug for SpaceSession {
    /// The session id is a bearer secret: not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpaceSession")
            .field("relay", &self.client.base)
            .field("space", &self.space)
            .field("caller", &self.caller)
            .field("expires_ms", &self.expires_ms)
            .finish()
    }
}

impl SpaceSession {
    fn s(&self) -> Option<&str> {
        Some(&self.session)
    }
    fn url(&self, rest: &str) -> String {
        self.client.space_url(&self.space, rest)
    }

    /// `hello{heads}`: the relay's heads and what this side lacks.
    pub async fn hello(&self, heads: &Heads) -> CResult<HelloOut> {
        self.client.post(self.url("hello"), self.s(), heads).await
    }

    /// Push a batch (member entries then changes; deliveries are ignored).
    pub async fn push(&self, batch: &Batch) -> CResult<PushOut> {
        self.client.post(self.url("push"), self.s(), batch).await
    }

    pub async fn push_changes(&self, changes: &[Claim]) -> CResult<PushOut> {
        self.push(&Batch {
            changes: changes.to_vec(),
            ..Default::default()
        })
        .await
    }

    /// Push member entries, in line order. Errors with the first refusal (for `not-head`,
    /// [`ClientError::not_head`] gives the relay's head: fetch, re-sign on top, retry).
    pub async fn push_members(&self, entries: &[Claim]) -> CResult<PushOut> {
        let out = self
            .push(&Batch {
                member_entries: entries.to_vec(),
                ..Default::default()
            })
            .await?;
        if let Some(r) = out.refused().next() {
            return Err(ClientError::Refused {
                status: 409,
                refusal: r.refusal.clone().expect("refused items carry a refusal"),
            });
        }
        Ok(out)
    }

    /// Push one change; errors with its refusal. Returns the receipt.
    pub async fn push_change(&self, change: &Claim) -> CResult<Claim> {
        let out = self.push_changes(std::slice::from_ref(change)).await?;
        if let Some(r) = out.refused().next() {
            return Err(ClientError::Refused {
                status: 409,
                refusal: r.refusal.clone().expect("refused items carry a refusal"),
            });
        }
        Ok(out.receipt.expect("a held change gets a receipt"))
    }

    /// Changes after a cursor, in this relay's arrival order.
    pub async fn pull(&self, after: u64, limit: usize) -> CResult<PullOut> {
        self.client
            .get(
                format!("{}?after={after}&limit={limit}", self.url("changes")),
                self.s(),
            )
            .await
    }

    /// Long-poll for changes after `after` (and deliveries after `inbox_after`).
    pub async fn wait(
        &self,
        after: u64,
        inbox_after: Option<u64>,
        timeout_ms: u64,
    ) -> CResult<PullOut> {
        let mut url = format!("{}?after={after}&timeout_ms={timeout_ms}", self.url("wait"));
        if let Some(i) = inbox_after {
            url = format!("{url}&inbox_after={i}");
        }
        self.client.get(url, self.s()).await
    }

    /// Post a delivery (senders).
    pub async fn deliver(&self, delivery: &Claim) -> CResult<DeliveryOut> {
        self.client
            .post(
                self.url("inbox"),
                self.s(),
                &ClaimIn {
                    claim: delivery.clone(),
                },
            )
            .await
    }

    pub async fn inbox(&self, after: u64, limit: usize) -> CResult<InboxOut> {
        self.client
            .get(
                format!("{}?after={after}&limit={limit}", self.url("inbox")),
                self.s(),
            )
            .await
    }

    /// Send a member's ack (`Device::ack`).
    pub async fn ack(&self, ack: &Claim) -> CResult<AckOut> {
        self.client
            .post(self.url("inbox/ack"), self.s(), &AckIn { ack: ack.clone() })
            .await
    }

    /// The relay's heads (compare with `sync::behind`), the space head, and a signed copy.
    pub async fn heads(&self) -> CResult<HeadsOut> {
        self.client.get(self.url("heads"), self.s()).await
    }

    pub async fn put_segment(&self, bytes: &[u8], manifest: &Claim) -> CResult<Outcome> {
        let out: OutcomeOut = self
            .client
            .post(
                self.url("segments"),
                self.s(),
                &SegmentIn {
                    bytes: bytes.to_vec(),
                    manifest: manifest.clone(),
                },
            )
            .await?;
        Ok(out.outcome)
    }

    pub async fn segment(&self, id: &SegmentId) -> CResult<SegmentOut> {
        self.client
            .get(self.url(&format!("segments/{}", id.to_b64())), self.s())
            .await
    }

    pub async fn segments(&self) -> CResult<Vec<SegmentMeta>> {
        let out: SegmentsOut = self.client.get(self.url("segments"), self.s()).await?;
        Ok(out.segments)
    }

    async fn put_claim(&self, rest: &str, claim: &Claim) -> CResult<Outcome> {
        let out: OutcomeOut = self
            .client
            .post(
                self.url(rest),
                self.s(),
                &ClaimIn {
                    claim: claim.clone(),
                },
            )
            .await?;
        Ok(out.outcome)
    }

    async fn get_claim(&self, rest: &str) -> CResult<Option<Claim>> {
        let out: ClaimOut = self.client.get(self.url(rest), self.s()).await?;
        Ok(out.claim)
    }

    pub async fn put_snapshot_head(&self, claim: &Claim) -> CResult<Outcome> {
        self.put_claim("snapshot-head", claim).await
    }
    /// The newest snapshot head held.
    pub async fn snapshot_head(&self) -> CResult<Option<Claim>> {
        self.get_claim("snapshot-head").await
    }
    pub async fn put_space_head(&self, claim: &Claim) -> CResult<Outcome> {
        self.put_claim("space-head", claim).await
    }
    pub async fn space_head(&self) -> CResult<Option<Claim>> {
        self.get_claim("space-head").await
    }

    /// Send a member-signed `gc` record.
    pub async fn gc(&self, claim: &Claim) -> CResult<GcOut> {
        self.client
            .post(
                self.url("gc"),
                self.s(),
                &ClaimIn {
                    claim: claim.clone(),
                },
            )
            .await
    }

    /// One sync round with the relay (design 01 §4.1), using the space crate's state machine:
    /// `hello` with this store's heads, `apply` what came back (as `Replicated`: the relay
    /// already checked it), then push what the relay lacks (`plan` against its heads).
    /// The device's own new changes must already be in `store` (`put_change`).
    pub async fn sync_round<S: LocalStore>(
        &self,
        store: &mut S,
        inbox_cursor: u64,
        now: u64,
    ) -> CResult<SyncRound> {
        let mine = sync::heads(store, inbox_cursor)?;
        let hello = self.hello(&mine).await?;
        let applied = sync::apply(store, &hello.batch, Ingress::Replicated, inbox_cursor, now)?;
        let inbox_cursor = applied.inbox_cursor;
        let mut out = sync::plan(store, &hello.have, Limits::default())?;
        out.deliveries.clear();
        out.genesis = None;
        let pushed = if out.is_empty() {
            None
        } else {
            Some(self.push(&out).await?)
        };
        Ok(SyncRound {
            applied,
            pushed,
            inbox_cursor,
            more: hello.more,
        })
    }
}
