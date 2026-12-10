//! HTTP routes (axum). Each handler checks who is calling, then runs the rule in
//! [`crate::relay::Relay`] on a blocking thread (signature checks and SQLite are synchronous).
//! See `API.md` for the list.

use crate::error::{RResult, RelayError};
use crate::relay::Relay;
use crate::wire::*;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use haystash_space::ids::{Hash32, SpaceId};
use haystash_space::sync::{Batch, Heads};
use haystash_space::Genesis;
use serde::Deserialize;
use std::future::Future;

async fn blocking<T: Send + 'static>(
    r: &Relay,
    f: impl FnOnce(&Relay) -> RResult<T> + Send + 'static,
) -> RResult<T> {
    let r = r.clone();
    tokio::task::spawn_blocking(move || f(&r))
        .await
        .map_err(RelayError::internal)?
}

fn space_of(s: &str) -> RResult<SpaceId> {
    if crate::relay::valid_space_id(s) {
        Ok(SpaceId(s.to_string()))
    } else {
        Err(RelayError::invalid("not a space id"))
    }
}

fn session(h: &HeaderMap) -> Option<String> {
    h.get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    after: u64,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    200
}

#[derive(Deserialize)]
struct WaitQ {
    #[serde(default)]
    after: u64,
    inbox_after: Option<u64>,
    #[serde(default = "default_wait")]
    timeout_ms: u64,
}

fn default_wait() -> u64 {
    25_000
}

#[derive(Deserialize)]
struct MeterQ {
    space: Option<String>,
}

type R<T> = RResult<Json<T>>;

/// The router, with the body cap from the config.
pub fn router(relay: Relay) -> Router {
    let max = relay.config().max_body;
    Router::new()
        .route("/v1/relay", get(info))
        .route("/v1/replicate", post(replicate))
        .route("/v1/meter", get(meter))
        .route(
            "/v1/spaces/:space/genesis",
            get(get_genesis).post(post_genesis),
        )
        .route("/v1/spaces/:space/members", get(members))
        .route("/v1/spaces/:space/box", get(space_box))
        .route("/v1/spaces/:space/challenge", post(challenge))
        .route("/v1/spaces/:space/session", post(open_session))
        .route("/v1/spaces/:space/hello", post(hello))
        .route("/v1/spaces/:space/push", post(push))
        .route("/v1/spaces/:space/changes", get(pull))
        .route("/v1/spaces/:space/wait", get(wait))
        .route("/v1/spaces/:space/inbox", get(inbox).post(deliver))
        .route("/v1/spaces/:space/inbox/ack", post(ack))
        .route("/v1/spaces/:space/heads", get(heads))
        .route(
            "/v1/spaces/:space/segments",
            get(segments).post(put_segment),
        )
        .route("/v1/spaces/:space/segments/:id", get(segment))
        .route(
            "/v1/spaces/:space/snapshot-head",
            get(snapshot_head).post(put_snapshot_head),
        )
        .route(
            "/v1/spaces/:space/space-head",
            get(space_head).post(put_space_head),
        )
        .route("/v1/spaces/:space/gc", post(gc))
        .layer(DefaultBodyLimit::max(max))
        .with_state(relay)
}

/// Serve on a bound listener until `shutdown` resolves.
pub async fn serve(
    relay: Relay,
    listener: tokio::net::TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router(relay))
        .with_graceful_shutdown(shutdown)
        .await
}

async fn info(State(r): State<Relay>) -> Json<RelayInfo> {
    Json(r.info())
}

async fn post_genesis(
    State(r): State<Relay>,
    Path(space): Path<String>,
    Json(g): Json<Genesis>,
) -> R<OutcomeOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.publish_genesis(&space, &g))
        .await
        .map(|outcome| Json(OutcomeOut { outcome }))
}

async fn get_genesis(State(r): State<Relay>, Path(space): Path<String>) -> R<Genesis> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.genesis(&space)).await.map(Json)
}

async fn members(State(r): State<Relay>, Path(space): Path<String>) -> R<MembersOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.members(&space)).await.map(Json)
}

async fn space_box(State(r): State<Relay>, Path(space): Path<String>) -> R<BoxOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.space_box(&space)).await.map(Json)
}

async fn challenge(State(r): State<Relay>, Path(space): Path<String>) -> R<ChallengeOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.challenge(&space)).await.map(Json)
}

async fn open_session(
    State(r): State<Relay>,
    Path(space): Path<String>,
    Json(b): Json<SessionIn>,
) -> R<SessionOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| r.open_session(&space, &b.answer))
        .await
        .map(Json)
}

async fn hello(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(heads): Json<Heads>,
) -> R<HelloOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.hello(&space, &heads)
    })
    .await
    .map(Json)
}

async fn push(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(b): Json<Batch>,
) -> R<PushOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.push(&space, &b)
    })
    .await
    .map(Json)
}

async fn pull(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Query(q): Query<Page>,
) -> R<PullOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.pull(&space, q.after, q.limit)
    })
    .await
    .map(Json)
}

async fn wait(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Query(q): Query<WaitQ>,
) -> R<PullOut> {
    let space = space_of(&space)?;
    let s = space.clone();
    blocking(&r, move |r| r.require_device(&s, session(&h).as_deref())).await?;
    r.wait(&space, q.after, q.inbox_after, q.timeout_ms)
        .await
        .map(Json)
}

async fn deliver(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(b): Json<ClaimIn>,
) -> R<DeliveryOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        let sender = r.require_sender(&space, session(&h).as_deref())?;
        if b.claim.signer != sender.as_str() {
            return Err(RelayError::new(
                403,
                crate::error::codes::NOT_AUTHORISED,
                "a sender posts only its own deliveries",
            ));
        }
        r.deliver(&space, &b.claim)
    })
    .await
    .map(Json)
}

async fn inbox(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Query(q): Query<Page>,
) -> R<InboxOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.inbox(&space, q.after, q.limit)
    })
    .await
    .map(Json)
}

async fn ack(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(b): Json<AckIn>,
) -> R<AckOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.ack(&space, &b.ack)
    })
    .await
    .map(Json)
}

async fn heads(State(r): State<Relay>, Path(space): Path<String>, h: HeaderMap) -> R<HeadsOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.heads(&space)
    })
    .await
    .map(Json)
}

async fn put_segment(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(b): Json<SegmentIn>,
) -> R<OutcomeOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.put_segment(&space, &b.bytes, &b.manifest)
    })
    .await
    .map(|outcome| Json(OutcomeOut { outcome }))
}

async fn segments(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
) -> R<SegmentsOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.segments(&space)
    })
    .await
    .map(Json)
}

async fn segment(
    State(r): State<Relay>,
    Path((space, id)): Path<(String, String)>,
    h: HeaderMap,
) -> R<SegmentOut> {
    let space = space_of(&space)?;
    let id = Hash32::from_b64(&id).map_err(RelayError::from)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.segment(&space, &id)
    })
    .await
    .map(Json)
}

macro_rules! claim_routes {
    ($get:ident, $put:ident, $read:ident, $write:ident) => {
        async fn $get(
            State(r): State<Relay>,
            Path(space): Path<String>,
            h: HeaderMap,
        ) -> R<ClaimOut> {
            let space = space_of(&space)?;
            blocking(&r, move |r| {
                r.require_device(&space, session(&h).as_deref())?;
                r.$read(&space)
            })
            .await
            .map(Json)
        }
        async fn $put(
            State(r): State<Relay>,
            Path(space): Path<String>,
            h: HeaderMap,
            Json(b): Json<ClaimIn>,
        ) -> R<OutcomeOut> {
            let space = space_of(&space)?;
            blocking(&r, move |r| {
                r.require_device(&space, session(&h).as_deref())?;
                r.$write(&space, &b.claim)
            })
            .await
            .map(|outcome| Json(OutcomeOut { outcome }))
        }
    };
}

claim_routes!(
    snapshot_head,
    put_snapshot_head,
    snapshot_head,
    put_snapshot_head
);
claim_routes!(space_head, put_space_head, space_head, put_space_head);

async fn gc(
    State(r): State<Relay>,
    Path(space): Path<String>,
    h: HeaderMap,
    Json(b): Json<ClaimIn>,
) -> R<GcOut> {
    let space = space_of(&space)?;
    blocking(&r, move |r| {
        r.require_device(&space, session(&h).as_deref())?;
        r.gc(&space, &b.claim)
    })
    .await
    .map(Json)
}

async fn replicate(State(r): State<Relay>, Json(b): Json<ReplicateIn>) -> R<ReplicateOut> {
    r.learn_peer(&b.claim.signer).await;
    blocking(&r, move |r| r.receive_replica(&b)).await.map(Json)
}

async fn meter(State(r): State<Relay>, h: HeaderMap, Query(q): Query<MeterQ>) -> R<MeterOut> {
    let auth = h
        .get(OPERATOR_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| RelayError::unauthenticated("operator request missing"))?;
    let claim: Claim = serde_json::from_slice(&unb64(auth)?)?;
    let space = q.space.as_deref().map(space_of).transpose()?;
    blocking(&r, move |r| r.meter(&claim, space.as_ref()))
        .await
        .map(Json)
}
