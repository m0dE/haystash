//! HTTP routes (listed in `API.md`).

use crate::coordinator::{Coordinator, Signed};
use crate::error::{Error, Result};
use crate::types::*;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, Method, Uri};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::crypto::VerifyKey;
use haystash_ledger::PartyId;
use haystash_node::auth::{parse_header, AUTH_HEADER};
use haystash_node::wire::*;
use haystash_pieces::H32;
use serde::de::DeserializeOwned;
use serde::Deserialize;

type S = State<Coordinator>;

/// Read the auth header. Every handler that takes a `Signed` then calls `Signed::verify` with
/// the key its route requires (member, node, platform or admin), which also checks freshness,
/// the recipient and replay.
fn signed(
    c: &Coordinator,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
) -> Result<Signed> {
    let v = headers
        .get(AUTH_HEADER)
        .ok_or_else(|| Error::Unauthorized("missing x-haystash-auth".into()))?
        .to_str()
        .map_err(|_| Error::Unauthorized("bad auth header".into()))?;
    let claim = parse_header(v).map_err(Error::Unauthorized)?;
    Ok(c.signed(claim, method.as_str(), uri.path(), body.to_vec()))
}

fn json<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(|e| Error::BadRequest(format!("bad body: {e}")))
}

fn admin(c: &Coordinator, s: &Signed) -> Result<()> {
    let k = c
        .config()
        .admin_key
        .as_ref()
        .ok_or_else(|| Error::Forbidden("no admin key configured".into()))?;
    s.verify(&VerifyKey::from_bytes(k)?)
}

fn blind(s: &str) -> Result<H32> {
    H32::from_b64(s).map_err(|_| Error::BadRequest("bad blind id".into()))
}

/// `operator:ID`, `coordinator:ID` or `platform:ID`.
pub fn parse_party(s: &str) -> Result<PartyId> {
    match s.split_once(':') {
        Some(("operator", id)) => Ok(PartyId::operator(id)),
        Some(("coordinator", id)) => Ok(PartyId::coordinator(id)),
        Some(("platform", id)) => Ok(PartyId::platform(id)),
        _ => Err(Error::BadRequest("party is role:id".into())),
    }
}

async fn info(State(c): S) -> Json<CoordinatorInfo> {
    Json(c.info())
}

async fn register(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<RegisterReply>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let r: RegisterRequest = json(&body)?;
    Ok(Json(c.register(&s, &r)?))
}

async fn poll(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Work>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let req: PollRequest = json(&body)?;
    let c2 = c.clone();
    tokio::task::spawn_blocking(move || c2.poll(&s, req))
        .await
        .map_err(|e| Error::Internal(e.to_string()))?
        .map(Json)
}

async fn nodes(State(c): S) -> Result<Json<Vec<NodeInfo>>> {
    Ok(Json(c.nodes()?))
}

async fn epoch_list(State(c): S, Path(e): Path<u64>) -> Result<Json<EpochList>> {
    Ok(Json(c.epoch_list(e)?))
}

async fn submit(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<SubmitReply>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let req: SubmitRequest = json(&body)?;
    Ok(Json(c.submit(&s, req).await?))
}

async fn status(State(c): S, Path(b): Path<String>) -> Result<Json<SegmentStatus>> {
    Ok(Json(c.segment_status_public(&blind(&b)?)?))
}

async fn locate(
    State(c): S,
    Path(b): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<Located>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let r: ReadRequest = json(&body)?;
    Ok(Json(c.locate(&s, &blind(&b)?, &r)?))
}

async fn relay(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<RelayReply>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let r: RelayRequest = json(&body)?;
    Ok(Json(c.relay(&s, &r)?))
}

async fn delete(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<DeletionStatus>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    let r: DeleteSubmit = json(&body)?;
    Ok(Json(c.delete(&s, r).await?))
}

async fn deletion(State(c): S, Path(r): Path<String>) -> Result<Json<DeletionStatus>> {
    Ok(Json(c.deletion_status(&blind(&r)?)?))
}

#[derive(Deserialize)]
struct FaultQuery {
    node: Option<String>,
}

async fn faults(State(c): S, Query(q): Query<FaultQuery>) -> Result<Json<Vec<FaultRecord>>> {
    Ok(Json(c.faults(q.node.as_deref())?))
}

async fn settlement(State(c): S, Path(e): Path<u64>) -> Result<Json<SettlementRecord>> {
    Ok(Json(c.settlement(e)?))
}

async fn proof(
    State(c): S,
    Path((e, party)): Path<(u64, String)>,
) -> Result<Json<PayoutProofReply>> {
    Ok(Json(c.payout_proof(e, &parse_party(&party)?)?))
}

async fn rollout(State(c): S) -> Result<Json<Option<RolloutState>>> {
    Ok(Json(c.rollout()?))
}

async fn versions(State(c): S, Path(v): Path<String>) -> Result<Json<VersionReadiness>> {
    Ok(Json(c.version_readiness(&v)?))
}

async fn add_group(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    admin(&c, &s)?;
    c.add_group(&json(&body)?)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn group_lost(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<GroupLostReply>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    admin(&c, &s)?;
    let g: GroupLost = json(&body)?;
    Ok(Json(GroupLostReply {
        nodes: c.mark_group_lost(&g.group)?,
    }))
}

async fn set_rollout(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<RolloutState>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    admin(&c, &s)?;
    Ok(Json(c.set_rollout(&json(&body)?)?))
}

async fn tick(
    State(c): S,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<TickReport>> {
    let s = signed(&c, &headers, &method, &uri, &body)?;
    admin(&c, &s)?;
    Ok(Json(c.tick().await?))
}

pub fn router(c: Coordinator) -> Router {
    Router::new()
        .route(routes::COORD_INFO, get(info))
        .route(routes::COORD_REGISTER, post(register))
        .route(routes::COORD_POLL, post(poll))
        .route("/v1/nodes", get(nodes))
        .route("/v1/epochs/:epoch/list", get(epoch_list))
        .route("/v1/segments", post(submit))
        .route("/v1/segments/:blind/status", get(status))
        .route("/v1/segments/:blind/locate", post(locate))
        .route("/v1/relay", post(relay))
        .route("/v1/delete", post(delete))
        .route("/v1/deletions/:request", get(deletion))
        .route("/v1/faults", get(faults))
        .route("/v1/settlements/:epoch", get(settlement))
        .route("/v1/settlements/:epoch/proof/:party", get(proof))
        .route("/v1/release", get(rollout))
        .route("/v1/versions/:version", get(versions))
        .route("/v1/admin/groups", post(add_group))
        .route("/v1/admin/groups/lost", post(group_lost))
        .route("/v1/admin/rollout", post(set_rollout))
        .route("/v1/admin/tick", post(tick))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .with_state(c)
}

/// Serve until `shutdown` resolves; open connections are closed gracefully.
pub async fn serve(
    c: Coordinator,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router(c))
        .with_graceful_shutdown(shutdown)
        .await
}
