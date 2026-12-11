//! The store's routes (`haystash_log::api` lists them).

use crate::store::{Need, Refusal, Store};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use haystash_core::Claim;
use haystash_log::api::*;
use haystash_log::auth::AUTH_HEADER;
use haystash_log::H32;
use serde::Deserialize;
use std::future::Future;
use std::sync::Arc;

type S = State<Arc<Store>>;

pub fn router(store: Arc<Store>) -> Router {
    // No body is read past what its route can take: an entry everywhere but on the blob route.
    let (entry, blob) = (
        store.config().max_entry_bytes,
        store.config().max_blob_bytes,
    );
    let blobs = put(put_blob).get(get_blob).delete(delete_blob);
    Router::new()
        .route("/v1/info", get(info))
        .route("/v1/logs", post(create))
        .route("/v1/logs/:log", get(status))
        .route("/v1/logs/:log/entries", post(append).get(read))
        .route("/v1/logs/:log/control", get(control))
        .route("/v1/logs/:log/trim", post(trim))
        .layer(DefaultBodyLimit::max(entry))
        .route(
            "/v1/logs/:log/blobs/:id",
            blobs.layer(DefaultBodyLimit::max(blob)),
        )
        .with_state(store)
}

/// Serve until `stop` completes; then finish the requests in flight and close.
pub async fn serve(
    store: Arc<Store>,
    listener: tokio::net::TcpListener,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router(store))
        .with_graceful_shutdown(stop)
        .await
}

fn refuse(r: Refusal) -> Response {
    if let Refusal::Storage(e) = &r {
        tracing::warn!("storage: {e}");
    }
    let status = StatusCode::from_u16(r.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = ErrorReply {
        error: r.code().into(),
        message: r.to_string(),
    };
    (status, Json(body)).into_response()
}

async fn run<T: IntoResponse>(f: impl Future<Output = Result<T, Refusal>>) -> Response {
    match f.await {
        Ok(t) => t.into_response(),
        Err(r) => refuse(r),
    }
}

fn id(s: &str) -> Result<H32, Refusal> {
    H32::from_b64(s).map_err(|_| Refusal::Bad("not an id".into()))
}
fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}
fn path(uri: &Uri) -> &str {
    uri.path_and_query().map_or(uri.path(), |p| p.as_str())
}
fn claim(body: &[u8]) -> Result<Claim, Refusal> {
    serde_json::from_slice(body).map_err(|_| Refusal::Bad("the body is not an entry".into()))
}

async fn info(State(s): S) -> Json<Info> {
    Json(Info {
        key: s.public_key().to_vec(),
        max_entry_bytes: s.config().max_entry_bytes,
        max_blob_bytes: s.config().max_blob_bytes,
    })
}

async fn create(State(s): S, headers: HeaderMap, body: Bytes) -> Response {
    run(async {
        let receipt = s
            .create(claim(&body)?, header(&headers, CREATE_HEADER))
            .await?;
        Ok(Json(AppendReply { receipt }))
    })
    .await
}

async fn append(State(s): S, Path(log): Path<String>, body: Bytes) -> Response {
    run(async {
        let receipt = s.append(&id(&log)?, claim(&body)?).await?;
        Ok(Json(AppendReply { receipt }))
    })
    .await
}

async fn status(State(s): S, Path(log): Path<String>, uri: Uri, headers: HeaderMap) -> Response {
    run(async {
        let log = id(&log)?;
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "GET", path(&uri), b"", Need::Listed)
            .await?;
        Ok(Json(s.status(&log).await?))
    })
    .await
}

#[derive(Deserialize)]
struct ReadQuery {
    #[serde(default)]
    after: u64,
    #[serde(default)]
    limit: u64,
    #[serde(default)]
    wait_ms: u64,
}

async fn read(
    State(s): S,
    Path(log): Path<String>,
    Query(q): Query<ReadQuery>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    run(async {
        let log = id(&log)?;
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "GET", path(&uri), b"", Need::Read)
            .await?;
        let limit = if q.limit == 0 { u64::MAX } else { q.limit };
        let (records, status) = s.read(&log, q.after, limit, q.wait_ms).await?;
        Ok(Json(ReadReply { records, status }))
    })
    .await
}

async fn control(State(s): S, Path(log): Path<String>, uri: Uri, headers: HeaderMap) -> Response {
    run(async {
        let log = id(&log)?;
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "GET", path(&uri), b"", Need::Listed)
            .await?;
        let (records, status) = s.control(&log).await?;
        Ok(Json(ReadReply { records, status }))
    })
    .await
}

async fn trim(
    State(s): S,
    Path(log): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(async {
        let log = id(&log)?;
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "POST", path(&uri), &body, Need::Write)
            .await?;
        let req: TrimRequest =
            serde_json::from_slice(&body).map_err(|_| Refusal::Bad("bad trim request".into()))?;
        Ok(Json(s.trim(&log, req.up_to).await?))
    })
    .await
}

async fn put_blob(
    State(s): S,
    Path((log, blob)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    run(async {
        let (log, blob) = (id(&log)?, id(&blob)?);
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "PUT", path(&uri), &body, Need::Write)
            .await?;
        s.put_blob(&log, &blob, body.to_vec()).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

async fn get_blob(
    State(s): S,
    Path((log, blob)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    run(async {
        let (log, blob) = (id(&log)?, id(&blob)?);
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "GET", path(&uri), b"", Need::Read)
            .await?;
        match s.get_blob(&log, &blob).await? {
            Some(bytes) => Ok(bytes.into_response()),
            None => Ok(StatusCode::NOT_FOUND.into_response()),
        }
    })
    .await
}

async fn delete_blob(
    State(s): S,
    Path((log, blob)): Path<(String, String)>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    run(async {
        let (log, blob) = (id(&log)?, id(&blob)?);
        let auth = header(&headers, AUTH_HEADER);
        s.authorize(&log, auth, "DELETE", path(&uri), b"", Need::Write)
            .await?;
        s.delete_blob(&log, &blob).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
