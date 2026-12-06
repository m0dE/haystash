//! # haystash-node
//!
//! A storage node. It enforces exactly one data rule — **Rule N** (`core::stream::check_op`):
//! store an op iff it is a claim signed by the stream's own key — and answers with claims of
//! its own: receipts, storage statements and key-log cosignatures. It never sees plaintext.
//! Operational limits (rate, quota, timeouts, TLS) protect availability, not confidentiality.

pub mod store;
pub mod tls;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::audit::{issue_receipts, ReceiptProof, Statement, KIND_STATEMENT};
use haystash_core::crypto::{self, SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::kt::{self, WitnessDecision};
use haystash_core::stream::{check_op, check_read, valid_stream_id, OpBody};
use haystash_core::{hlc::now_ms, Claim};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use store::{Inserted, Store};
use tokio::sync::{broadcast, oneshot};

pub const MAX_OPS_PER_PUSH: usize = 1000;

#[derive(Clone, Debug)]
pub struct Limits {
    pub rate_per_sec: f64,
    pub burst: f64,
    pub max_stream_bytes: i64,
    /// Use `x-forwarded-for` for the client IP (only behind a trusted proxy).
    pub trust_forwarded: bool,
    /// Client IPs the rate limit doesn't apply to (the operator's own app servers or load
    /// generators). Quotas and every verification rule still apply.
    pub exempt: Vec<IpAddr>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            rate_per_sec: 100.0,
            burst: 300.0,
            max_stream_bytes: 512 << 20,
            trust_forwarded: false,
            exempt: vec![],
        }
    }
}

impl Limits {
    pub fn unlimited() -> Self {
        Limits {
            rate_per_sec: 1e9,
            burst: 1e9,
            max_stream_bytes: i64::MAX,
            trust_forwarded: false,
            exempt: vec![],
        }
    }
}

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub name: String,
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    /// Identity seed (or created on first boot and kept in the database).
    pub seed: Option<[u8; 32]>,
    /// Peer URLs to replicate from.
    pub peers: Vec<String>,
    pub cluster_token: Option<String>,
    /// The registry: key ids of every node (including this one). Placement is a pure
    /// function of it, so it is configuration, never discovered at runtime.
    pub registry: Vec<String>,
    pub replicas: usize,
    pub epoch_seed: String,
    pub gossip_interval: Duration,
    pub limits: Limits,
    pub tls: Option<(PathBuf, PathBuf)>,
    /// Simulated one-way network delay added to every request (for geo-distribution tests).
    pub simulate_latency: Duration,
}

impl NodeConfig {
    pub fn new(name: &str, data_dir: impl Into<PathBuf>, listen: SocketAddr) -> Self {
        NodeConfig {
            name: name.into(),
            data_dir: data_dir.into(),
            listen,
            seed: None,
            peers: vec![],
            cluster_token: None,
            registry: vec![],
            replicas: usize::MAX,
            epoch_seed: String::new(),
            gossip_interval: Duration::from_millis(250),
            limits: Limits::default(),
            tls: None,
            simulate_latency: Duration::ZERO,
        }
    }
}

pub fn node_key(seed: &[u8; 32]) -> SigningKey {
    SigningKey::from_seed(seed)
}

#[derive(Default)]
pub struct Metrics {
    pub accepted: AtomicU64,
    pub duplicate: AtomicU64,
    pub rejected: AtomicU64,
    pub replicated: AtomicU64,
    pub auth_failures: AtomicU64,
    pub rate_limited: AtomicU64,
    pub quota_refused: AtomicU64,
    pub statements: AtomicU64,
    pub cosignatures: AtomicU64,
    pub forks: AtomicU64,
}

type Batch = Vec<(Claim, OpBody)>;

struct WriteReq {
    stream: String,
    pubkey: Vec<u8>,
    ops: Batch,
    /// Every op id the response vouches for (new + already stored). Empty = no receipt wanted.
    receipt_for: Vec<String>,
    reply: oneshot::Sender<WriteReply>,
}

/// The writer thread's answer: what was inserted, and the receipt proof covering it.
type WriteReply = Result<(Vec<Inserted>, Option<ReceiptProof>), String>;

struct Node {
    cfg: NodeConfig,
    key: SigningKey,
    id: String,
    writer: std::sync::mpsc::Sender<WriteReq>,
    /// Read connections (WAL allows concurrent readers). Used only from blocking threads.
    readers: Vec<Mutex<Store>>,
    next_reader: std::sync::atomic::AtomicUsize,
    keys: Mutex<HashMap<String, VerifyKey>>,
    notify: broadcast::Sender<String>,
    metrics: Metrics,
    stopped: AtomicBool,
    ckpt_stop: Arc<AtomicBool>,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    /// Group commits (one transaction + one receipt signature each).
    commits: Arc<AtomicU64>,
    started: Instant,
    /// Store totals are table scans: computed at most every few seconds, however often asked.
    store_stats: tokio::sync::Mutex<Option<(Instant, Value)>>,
}

type S = State<Arc<Node>>;

/// Blocking work (database reads, hybrid signatures) runs off the async threads, but in a
/// bounded number of slots (2 per core): under overload, requests wait their turn cheaply instead
/// of becoming hundreds of OS threads fighting over the CPU.
static SLOTS: std::sync::LazyLock<tokio::sync::Semaphore> = std::sync::LazyLock::new(|| {
    tokio::sync::Semaphore::new(
        2 * std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4),
    )
});

async fn cpu<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let _slot = SLOTS.acquire().await.expect("semaphore open");
    tokio::task::spawn_blocking(f).await.expect("cpu task")
}

/// Run a database read off the async threads, on one of the reader connections.
async fn db<T: Send + 'static>(
    n: &Arc<Node>,
    f: impl FnOnce(&Store) -> rusqlite::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let n = n.clone();
    cpu(move || {
        let i = n.next_reader.fetch_add(1, Ordering::Relaxed) % n.readers.len();
        f(&n.readers[i].lock().unwrap())
    })
    .await
    .map_err(internal)
}

pub struct NodeHandle {
    pub addr: SocketAddr,
    pub id: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    node: Arc<Node>,
}

impl NodeHandle {
    /// Abrupt stop (a crash): the listener closes and surviving connections are refused.
    pub fn stop(&mut self) {
        self.node.stopped.store(true, Ordering::SeqCst);
        self.node.ckpt_stop.store(true, Ordering::SeqCst);
        self.tasks.drain(..).for_each(|t| t.abort());
    }
    pub fn metrics(&self) -> &Metrics {
        &self.node.metrics
    }
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn bad(m: impl ToString) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, m.to_string())
}
fn internal(m: impl ToString) -> ApiError {
    ApiError(StatusCode::INTERNAL_SERVER_ERROR, m.to_string())
}

type R<T> = Result<Json<T>, ApiError>;

pub async fn start(cfg: NodeConfig) -> std::io::Result<NodeHandle> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let path = cfg.data_dir.join("node.db");
    let err = std::io::Error::other;
    let mut writer_db = Store::open(&path).map_err(err)?;
    let key = node_key(&writer_db.node_seed(cfg.seed).map_err(err)?);
    let (wtx, wrx) = std::sync::mpsc::channel::<WriteReq>();
    // Checkpoints happen here, in the background: never inside a commit a client is waiting on.
    let ckpt = Store::open(&path).map_err(err)?;
    let ckpt_stop = Arc::new(AtomicBool::new(false));
    let stop2 = ckpt_stop.clone();
    std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            let _ = ckpt.checkpoint();
        }
    });
    // Group commit: one transaction and ONE receipt signature (a Merkle root) per batch.
    let signer = key.clone();
    let commits = Arc::new(AtomicU64::new(0));
    let commits2 = commits.clone();
    std::thread::spawn(move || {
        while let Ok(first) = wrx.recv() {
            let mut batch = vec![first];
            batch.extend(std::iter::from_fn(|| wrx.try_recv().ok()).take(255));
            commits2.fetch_add(1, Ordering::Relaxed);
            let items: Vec<_> = batch
                .iter()
                .map(|r| (r.stream.clone(), r.pubkey.clone(), r.ops.clone()))
                .collect();
            match writer_db.insert_batch(&items) {
                Ok(all) => {
                    let wanted: Vec<usize> = (0..batch.len())
                        .filter(|&i| !batch[i].receipt_for.is_empty())
                        .collect();
                    let leaves: Vec<(String, Vec<String>)> = wanted
                        .iter()
                        .map(|&i| (batch[i].stream.clone(), batch[i].receipt_for.clone()))
                        .collect();
                    let mut proofs = issue_receipts(&signer, &leaves, now_ms()).into_iter();
                    for (i, (r, ins)) in batch.into_iter().zip(all).enumerate() {
                        let proof = if wanted.contains(&i) {
                            proofs.next()
                        } else {
                            None
                        };
                        let _ = r.reply.send(Ok((ins, proof)));
                    }
                }
                Err(e) => batch
                    .into_iter()
                    .for_each(|r| drop(r.reply.send(Err(e.to_string())))),
            }
        }
    });
    let node = Arc::new(Node {
        id: crypto::key_id(key.public()),
        key,
        writer: wtx,
        readers: (0..4)
            .map(|_| Store::open(&path).map(Mutex::new))
            .collect::<Result<_, _>>()
            .map_err(err)?,
        next_reader: Default::default(),
        keys: Mutex::new(HashMap::new()),
        notify: broadcast::channel(8192).0,
        metrics: Metrics::default(),
        stopped: AtomicBool::new(false),
        ckpt_stop,
        buckets: Mutex::new(HashMap::new()),
        commits,
        started: Instant::now(),
        store_stats: tokio::sync::Mutex::new(None),
        cfg: cfg.clone(),
    });
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    let addr = listener.local_addr()?;
    let app = router(node.clone());
    let server = match &cfg.tls {
        None => tokio::spawn(async move {
            drop(
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await,
            )
        }),
        Some((cert, key)) => tokio::spawn(serve_tls(listener, tls_acceptor(cert, key)?, app)),
    };
    let mut tasks = vec![server];
    for peer in cfg
        .peers
        .iter()
        .map(|p| p.trim_end_matches('/').to_string())
        .filter(|p| !p.ends_with(&addr.to_string()))
    {
        tasks.push(tokio::spawn(gossip(node.clone(), peer)));
    }
    Ok(NodeHandle {
        addr,
        id: node.id.clone(),
        tasks,
        node,
    })
}

fn tls_acceptor(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> std::io::Result<tokio_rustls::TlsAcceptor> {
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(
        tls_server_config(cert, key)?,
    )))
}

/// The node's TLS server settings (`--tls-cert`/`--tls-key`): TLS 1.3 and 1.2 over rustls with
/// aws-lc-rs, which offers and prefers the hybrid post-quantum key exchange X25519MLKEM768
/// (classical X25519 and the NIST curves after it, for clients that lack it).
pub fn tls_server_config(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> std::io::Result<rustls::ServerConfig> {
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert)?))
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(key)?))?
        .ok_or_else(|| std::io::Error::other("no private key"))?;
    let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(std::io::Error::other)?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(std::io::Error::other)?;
    c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(c)
}

async fn serve_tls(
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    app: Router,
) {
    use tower::Service;
    loop {
        let Ok((tcp, remote)) = listener.accept().await else {
            continue;
        };
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let Ok(Ok(tls)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
            else {
                return;
            };
            let svc = hyper::service::service_fn(
                move |mut req: hyper::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo(remote));
                    app.clone().call(req.map(axum::body::Body::new))
                },
            );
            let _ =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection_with_upgrades(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
        });
    }
}

fn router(node: Arc<Node>) -> Router {
    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(tower_http::cors::Any)
        .allow_methods(tower_http::cors::Any)
        .allow_headers(tower_http::cors::Any);
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/stats", get(stats))
        .route("/metrics", get(metrics))
        .route("/v1/streams/:sid/ops", post(push).get(pull))
        .route("/v1/streams/:sid/head", get(head))
        .route("/v1/streams/:sid/has/:op", get(has))
        .route("/v1/streams/:sid/shards", post(put_shards))
        .route("/v1/streams/:sid/shards/:archive", get(get_shards))
        .route("/v1/witness", post(witness_submit))
        .route("/v1/witness/:log", get(witness_get))
        .route("/v1/subscribe", get(subscribe))
        .route("/v1/replicate", get(replicate))
        .layer(DefaultBodyLimit::max(32 << 20))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .layer(axum::middleware::from_fn_with_state(node.clone(), guard))
        .layer(cors)
        .with_state(node)
}

/// Crash simulation and per-IP rate limit (peers with the cluster token are exempt).
async fn guard(State(n): S, req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if n.stopped.load(Ordering::SeqCst) {
        let mut r =
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "node is offline".into()).into_response();
        r.headers_mut()
            .insert("connection", "close".parse().unwrap());
        return r;
    }
    if !n.cfg.simulate_latency.is_zero() {
        tokio::time::sleep(n.cfg.simulate_latency * 2).await; // request + response travel
    }
    let peer = n.cfg.cluster_token.as_ref().is_some_and(|t| {
        req.headers()
            .get("x-cluster-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|g| crypto::ct_eq(g.as_bytes(), t.as_bytes()))
    });
    if !peer {
        let forwarded = n
            .cfg
            .limits
            .trust_forwarded
            .then(|| {
                req.headers()
                    .get("x-forwarded-for")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.split(',').next()?.trim().parse().ok())
            })
            .flatten();
        let ip = forwarded
            .or_else(|| {
                req.extensions()
                    .get::<ConnectInfo<SocketAddr>>()
                    .map(|c| c.0.ip())
            })
            .unwrap_or(IpAddr::from([0u8; 4]));
        let (now, l) = (Instant::now(), &n.cfg.limits);
        if l.exempt.contains(&ip) {
            return next.run(req).await;
        }
        let mut b = n.buckets.lock().unwrap();
        if b.len() > 100_000 {
            b.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(60));
        }
        let e = b.entry(ip).or_insert((l.burst, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * l.rate_per_sec).min(l.burst);
        e.1 = now;
        if e.0 < 1.0 {
            n.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
            return ApiError(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".into())
                .into_response();
        }
        e.0 -= 1.0;
    }
    next.run(req).await
}

async fn health(State(n): S) -> Json<Value> {
    Json(json!({ "ok": true, "node": n.id, "key": b64(n.key.public()), "name": n.cfg.name }))
}

/// The same numbers as /v1/stats, in the Prometheus text format.
async fn metrics(state: S) -> Result<Response, ApiError> {
    let Json(v) = stats(state).await?;
    let mut out = String::new();
    let mut put = |name: &str, kind: &str, help: &str, value: &Value| {
        if let Some(x) = value.as_f64() {
            out.push_str(&format!("# HELP haystash_node_{name} {help}\n# TYPE haystash_node_{name} {kind}\nhaystash_node_{name} {x}\n"));
        }
    };
    put(
        "uptime_seconds",
        "gauge",
        "Seconds since the node started.",
        &v["uptime_s"],
    );
    put(
        "store_streams",
        "gauge",
        "Streams stored.",
        &v["store"]["streams"],
    );
    put("store_ops", "gauge", "Ops stored.", &v["store"]["ops"]);
    put(
        "store_bytes",
        "gauge",
        "Ciphertext bytes stored.",
        &v["store"]["bytes"],
    );
    put(
        "store_shards",
        "gauge",
        "Archive shards stored.",
        &v["store"]["shards"],
    );
    for (key, help) in [
        (
            "commits",
            "Group commits (one transaction and one receipt signature each).",
        ),
        ("accepted", "Ops accepted from clients."),
        ("duplicate", "Ops received that were already stored."),
        (
            "rejected",
            "Ops rejected by Rule N (bad signature or wrong stream key).",
        ),
        ("replicated", "Ops pulled from peers."),
        (
            "auth_failures",
            "Reads refused for lack of a valid read claim.",
        ),
        ("rate_limited", "Requests refused by the per-IP rate limit."),
        ("quota_refused", "Writes refused by the per-stream quota."),
        ("statements", "Storage statements signed."),
        ("cosignatures", "Key-log tree heads cosigned."),
        ("forks", "Key-log forks detected."),
    ] {
        put(&format!("{key}_total"), "counter", help, &v[key]);
    }
    Ok((
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        out,
    )
        .into_response())
}

async fn stats(State(n): S) -> R<Value> {
    let s = {
        let mut cache = n.store_stats.lock().await;
        match &*cache {
            Some((at, v)) if at.elapsed() < Duration::from_secs(5) => v.clone(),
            _ => {
                let v = json!(db(&n, |d| d.stats()).await?);
                *cache = Some((Instant::now(), v.clone()));
                v
            }
        }
    };
    let m = &n.metrics;
    let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
    Ok(Json(
        json!({ "node": n.id, "name": n.cfg.name, "version": env!("CARGO_PKG_VERSION"), "uptime_s": n.started.elapsed().as_secs(),
        "commits": l(&n.commits), "store": s, "accepted": l(&m.accepted), "duplicate": l(&m.duplicate), "rejected": l(&m.rejected), "replicated": l(&m.replicated),
        "auth_failures": l(&m.auth_failures), "rate_limited": l(&m.rate_limited), "quota_refused": l(&m.quota_refused), "statements": l(&m.statements), "cosignatures": l(&m.cosignatures), "forks": l(&m.forks) }),
    ))
}

/// The stream's key: as claimed (first write) or as stored. A stream id *is* its key's id.
async fn stream_key(
    n: &Arc<Node>,
    sid: &str,
    claimed: Option<&[u8]>,
) -> Result<Option<VerifyKey>, ApiError> {
    if let Some(k) = n.keys.lock().unwrap().get(sid) {
        return match claimed {
            Some(c) if c != k.public() => Err(bad("stream key mismatch")),
            _ => Ok(Some(k.clone())),
        };
    }
    let sid2 = sid.to_string();
    let Some(pk) = db(n, move |d| d.stream_key(&sid2))
        .await?
        .or(claimed.map(<[u8]>::to_vec))
    else {
        return Ok(None);
    };
    let vk = VerifyKey::from_bytes(&pk).map_err(bad)?;
    if haystash_core::stream::stream_id_of(&vk.id()) != sid || claimed.is_some_and(|c| c != pk) {
        return Err(bad("stream id does not match key"));
    }
    n.keys.lock().unwrap().insert(sid.into(), vk.clone());
    Ok(Some(vk))
}

fn assigned_here(n: &Node, stream: &str) -> bool {
    let reg = &n.cfg.registry;
    reg.is_empty()
        || haystash_core::placement::place(stream, reg, n.cfg.replicas, &n.cfg.epoch_seed)
            .into_iter()
            .any(|i| reg[i] == n.id)
}

struct Ingested {
    receipt: Option<ReceiptProof>,
    rejected: usize,
    new: usize,
}

/// Rule N, applied to a batch: verify (in parallel), then commit (grouped). `receipt`: whether
/// the caller wants a signed receipt (clients do; gossip doesn't).
async fn ingest(
    n: &Arc<Node>,
    sid: &str,
    pubkey: &[u8],
    ops: Vec<Claim>,
    receipt: bool,
) -> Result<Ingested, ApiError> {
    let vk = stream_key(n, sid, Some(pubkey)).await?.expect("claimed");
    let ids: Vec<String> = ops.iter().map(Claim::id).collect();
    let (sid2, ids2) = (sid.to_string(), ids.clone());
    let known = db(n, move |d| d.known_sigs(&sid2, &ids2)).await?;
    let (mut stored, mut fresh) = (vec![], vec![]);
    for ((op, id), sig) in ops.into_iter().zip(ids).zip(known) {
        // Signatures are deterministic: an identical signature is an exact replay of a verified op.
        if sig.as_deref() == Some(op.sig.as_str()) {
            stored.push(id);
        } else {
            fresh.push(op);
        }
    }
    n.metrics
        .duplicate
        .fetch_add(stored.len() as u64, Ordering::Relaxed);
    let checked = futures::future::join_all(fresh.chunks(32).map(|c| {
        let (c, vk) = (c.to_vec(), vk.clone());
        cpu(move || {
            c.into_iter()
                .filter_map(|op| check_op(&op, &vk).ok().map(|b| (op, b)))
                .collect::<Batch>()
        })
    }))
    .await;
    let good: Batch = checked.into_iter().flatten().collect();
    let rejected = fresh.len() - good.len();
    n.metrics
        .rejected
        .fetch_add(rejected as u64, Ordering::Relaxed);
    if !good.is_empty() {
        let incoming: i64 = good.iter().map(|(_, b)| b.ct.len() as i64).sum();
        let sid2 = sid.to_string();
        if db(n, move |d| d.stream_bytes(&sid2)).await? + incoming > n.cfg.limits.max_stream_bytes {
            n.metrics
                .quota_refused
                .fetch_add(good.len() as u64, Ordering::Relaxed);
            return Err(ApiError(
                StatusCode::INSUFFICIENT_STORAGE,
                "storage quota exceeded".into(),
            ));
        }
    }
    if good.is_empty() && (stored.is_empty() || !receipt) {
        return Ok(Ingested {
            receipt: None,
            rejected,
            new: 0,
        });
    }
    stored.extend(good.iter().map(|(c, _)| c.id()));
    let (tx, rx) = oneshot::channel();
    let receipt_for = if receipt { stored } else { vec![] };
    n.writer
        .send(WriteReq {
            stream: sid.into(),
            pubkey: pubkey.to_vec(),
            ops: good,
            receipt_for,
            reply: tx,
        })
        .map_err(internal)?;
    let (ins, proof) = rx.await.map_err(internal)?.map_err(internal)?;
    let new = ins.iter().filter(|i| i.new).count();
    n.metrics.accepted.fetch_add(new as u64, Ordering::Relaxed);
    if new > 0 {
        let _ = n.notify.send(sid.into());
    }
    Ok(Ingested {
        receipt: proof,
        rejected,
        new,
    })
}

#[derive(Deserialize)]
struct PushBody {
    key: String,
    ops: Vec<Claim>,
}

async fn push(State(n): S, Path(sid): Path<String>, Json(b): Json<PushBody>) -> R<Value> {
    if !valid_stream_id(&sid) || b.ops.len() > MAX_OPS_PER_PUSH {
        return Err(bad("bad push"));
    }
    let res = ingest(&n, &sid, &unb64(&b.key).map_err(bad)?, b.ops, true).await?;
    let receipts: Vec<ReceiptProof> = res.receipt.into_iter().collect();
    Ok(Json(
        json!({ "receipts": receipts, "rejected": res.rejected }),
    ))
}

/// Reads require a `read` claim by the stream key. Unknown streams have nothing to protect.
async fn authorize(n: &Arc<Node>, h: &HeaderMap, sid: &str, scope: &str) -> Result<bool, ApiError> {
    let Some(vk) = stream_key(n, sid, None).await? else {
        return Ok(false);
    };
    let header = h
        .get("x-haystash-auth")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (header, sid2, scope2) = (header.to_string(), sid.to_string(), scope.to_string());
    cpu(move || check_read(&header, &vk, &sid2, &scope2, now_ms()))
        .await
        .map_err(|e| {
            n.metrics.auth_failures.fetch_add(1, Ordering::Relaxed);
            ApiError(StatusCode::UNAUTHORIZED, e.to_string())
        })?;
    Ok(true)
}

#[derive(Deserialize)]
struct Since {
    #[serde(default)]
    since: i64,
    limit: Option<i64>,
    /// Instead of paging from `since`: just the newest `tail` ops (oldest first).
    tail: Option<i64>,
}

async fn pull(
    State(n): S,
    Path(sid): Path<String>,
    h: HeaderMap,
    Query(q): Query<Since>,
) -> R<Value> {
    if !authorize(&n, &h, &sid, "read").await? {
        return Ok(Json(json!({ "ops": [], "cursor": q.since, "more": false })));
    }
    let limit = q.limit.unwrap_or(2000).clamp(1, 5000);
    let rows = match q.tail {
        Some(t) => db(&n, move |d| d.tail(&sid, t.clamp(1, 5000))).await?,
        None => db(&n, move |d| d.read(&sid, q.since, limit)).await?,
    };
    let cursor = rows.last().map(|r| r.0).unwrap_or(q.since);
    let ops: Vec<Value> = rows
        .iter()
        .map(|(_, c)| serde_json::from_str(c).unwrap_or_default())
        .collect();
    Ok(Json(
        json!({ "ops": ops, "cursor": cursor, "more": ops.len() as i64 == limit }),
    ))
}

async fn head(State(n): S, Path(sid): Path<String>, h: HeaderMap) -> R<Value> {
    let head = if authorize(&n, &h, &sid, "read").await? {
        db(&n, move |d| d.head(&sid)).await?
    } else {
        json!({ "count": 0, "digest": "" })
    };
    Ok(Json(json!({ "head": head })))
}

/// A signed storage statement (M8): present, or absent with the compacting snapshot.
async fn has(State(n): S, Path((sid, op)): Path<(String, String)>, h: HeaderMap) -> R<Claim> {
    authorize(&n, &h, &sid, "read").await?;
    let (sid2, op2) = (sid.clone(), op.clone());
    let (present, covered) = db(&n, move |d| d.lookup(&sid2, &op2)).await?;
    n.metrics.statements.fetch_add(1, Ordering::Relaxed);
    let covered_by = covered.and_then(|c| serde_json::from_str(&c).ok());
    Ok(Json(Claim::sign(
        &n.key,
        KIND_STATEMENT,
        &Statement {
            stream: sid,
            op,
            present,
            covered_by,
            at: now_ms(),
        },
    )))
}

#[derive(Deserialize)]
struct ShardBody {
    key: String,
    shards: Vec<Claim>,
}

async fn put_shards(State(n): S, Path(sid): Path<String>, Json(b): Json<ShardBody>) -> R<Value> {
    let pk = unb64(&b.key).map_err(bad)?;
    let vk = stream_key(&n, &sid, Some(&pk)).await?.expect("claimed");
    let mut rows = vec![];
    for c in b.shards.iter().take(64) {
        let s = haystash_core::shards::check_shard(c, &vk).map_err(bad)?;
        rows.push((s.archive, s.index, serde_json::to_string(c).unwrap()));
    }
    db(&n, move |d| {
        rows.iter()
            .try_for_each(|(a, i, c)| d.put_shard(&sid, &pk, a, *i, c))
    })
    .await?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_shards(
    State(n): S,
    Path((sid, archive)): Path<(String, String)>,
    h: HeaderMap,
) -> R<Value> {
    let rows = if authorize(&n, &h, &sid, "read").await? {
        db(&n, move |d| d.shards(&sid, &archive)).await?
    } else {
        vec![]
    };
    let shards: Vec<Value> = rows
        .iter()
        .filter_map(|c| serde_json::from_str(c).ok())
        .collect();
    Ok(Json(json!({ "shards": shards })))
}

#[derive(Deserialize)]
struct WitnessBody {
    /// The log's public key (its id names the log).
    key: String,
    sth: Claim,
    #[serde(default)]
    proof: Vec<String>,
}

/// Key-transparency witness: follow `kt::witness_decide`, the one rule (P6).
async fn witness_submit(State(n): S, Json(b): Json<WitnessBody>) -> R<Value> {
    let log = VerifyKey::from_bytes(&unb64(&b.key).map_err(bad)?).map_err(bad)?;
    let head = kt::open_head(&b.sth, &log).map_err(bad)?;
    let (key, id) = (n.key.clone(), log.id());
    let n2 = n.clone();
    db(&n, move |d| {
        let prev = d.witness(&id)?;
        if prev.as_ref().is_some_and(|p| p.1.is_some()) {
            return Ok(Err(ApiError(StatusCode::CONFLICT, "this log was caught forking".into())));
        }
        let last = prev.as_ref().and_then(|p| serde_json::from_str::<Claim>(&p.0).ok()).and_then(|c| kt::open_head(&c, &log).ok());
        Ok(match kt::witness_decide(last.as_ref(), &head, &b.proof) {
            WitnessDecision::Cosign => {
                d.set_witness(&id, &serde_json::to_string(&b.sth).unwrap())?;
                n2.metrics.cosignatures.fetch_add(1, Ordering::Relaxed);
                Ok(Json(json!({ "cosig": Claim::sign(&key, kt::KIND_COSIG, &kt::Cosigned { log: id, size: head.size, root: head.root }) })))
            }
            WitnessDecision::Fork => {
                d.set_fork(&id, &json!({ "seen": prev.map(|p| p.0), "presented": b.sth }).to_string())?;
                n2.metrics.forks.fetch_add(1, Ordering::Relaxed);
                Err(ApiError(StatusCode::CONFLICT, "tree head conflicts with one this witness already cosigned".into()))
            }
            WitnessDecision::Reject => Err(bad("consistency proof required")),
        })
    })
    .await?
}

async fn witness_get(State(n): S, Path(log): Path<String>) -> R<Value> {
    let log2 = log.clone();
    let Some((sth, fork)) = db(&n, move |d| d.witness(&log2)).await? else {
        return Ok(Json(json!({ "sth": null })));
    };
    let claim: Claim = serde_json::from_str(&sth).map_err(internal)?;
    let body: kt::TreeHead =
        serde_json::from_slice(&unb64(&claim.body).map_err(internal)?).map_err(internal)?;
    let cosig = Claim::sign(
        &n.key,
        kt::KIND_COSIG,
        &kt::Cosigned {
            log,
            size: body.size,
            root: body.root,
        },
    );
    Ok(Json(
        json!({ "sth": claim, "cosig": cosig, "fork": fork.and_then(|f| serde_json::from_str::<Value>(&f).ok()) }),
    ))
}

// ---- realtime: content-free "stream changed" pings ---------------------------------------------

async fn subscribe(State(n): S, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(4 << 20)
        .on_upgrade(move |sock| session(n, sock))
}

/// Client sends `{"sub": ["<stream>:<read claim, scope subscribe>", ...]}`.
async fn session(n: Arc<Node>, mut sock: WebSocket) {
    let mut rx = n.notify.subscribe();
    let mut subs: HashSet<String> = HashSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = tick.tick() => if n.stopped.load(Ordering::SeqCst) { break },
            m = sock.recv() => match m {
                Some(Ok(Message::Text(t))) => {
                    let v: Value = serde_json::from_str(&t).unwrap_or_default();
                    for s in v["sub"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).take(1000) {
                        let Some((sid, auth)) = s.split_once(':') else { continue };
                        if let Ok(Some(vk)) = stream_key(&n, sid, None).await {
                            let (a, s2) = (auth.to_string(), sid.to_string());
                            if cpu(move || check_read(&a, &vk, &s2, "subscribe", now_ms())).await.is_ok() { subs.insert(sid.into()); }
                        }
                    }
                    if sock.send(Message::Text(json!({ "ok": subs.len() }).to_string())).await.is_err() { break }
                }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
            e = rx.recv() => match e {
                Ok(s) if subs.contains(&s) => if sock.send(Message::Text(json!({ "s": s }).to_string())).await.is_err() { break },
                Err(broadcast::error::RecvError::Lagged(_)) => if sock.send(Message::Text(json!({ "resync": true }).to_string())).await.is_err() { break },
                Err(broadcast::error::RecvError::Closed) => break,
                _ => {}
            }
        }
    }
}

// ---- peer replication: set union, every op re-verified ---------------------------------------

async fn replicate(State(n): S, h: HeaderMap, Query(q): Query<Since>) -> R<Value> {
    let token = h
        .get("x-cluster-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if n.cfg
        .cluster_token
        .as_ref()
        .is_some_and(|t| !crypto::ct_eq(token.as_bytes(), t.as_bytes()))
    {
        return Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "bad cluster token".into(),
        ));
    }
    let (rows, keys) = db(&n, move |d| {
        d.replicate(q.since, q.limit.unwrap_or(1000).clamp(1, 5000))
    })
    .await?;
    let cursor = rows.last().map(|r| r.0).unwrap_or(q.since);
    let ops: Vec<Value> = rows
        .iter()
        .map(|(_, _, c)| serde_json::from_str(c).unwrap_or_default())
        .collect();
    let keys: BTreeMap<String, String> = keys.into_iter().map(|(s, k)| (s, b64(&k))).collect();
    Ok(Json(json!({ "ops": ops, "keys": keys, "cursor": cursor })))
}

/// Pull from one peer forever. A peer can withhold, but cannot inject: every op passes Rule N.
async fn gossip(n: Arc<Node>, peer: String) {
    let http = tls::http_client_builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let key = format!("gossip:{peer}");
    let k2 = key.clone();
    let mut cursor: i64 = db(&n, move |d| d.meta(&k2))
        .await
        .ok()
        .flatten()
        .and_then(|v| String::from_utf8(v).ok()?.parse().ok())
        .unwrap_or(0);
    loop {
        let mut req = http.get(format!("{peer}/v1/replicate?since={cursor}&limit=1000"));
        if let Some(t) = &n.cfg.cluster_token {
            req = req.header("x-cluster-token", t);
        }
        let mut more = false;
        if let Ok(v) = async { req.send().await?.error_for_status()?.json::<Value>().await }.await {
            let keys: BTreeMap<String, String> =
                serde_json::from_value(v["keys"].clone()).unwrap_or_default();
            let ops: Vec<Claim> = serde_json::from_value(v["ops"].clone()).unwrap_or_default();
            more = ops.len() == 1000;
            let mut by_stream: BTreeMap<String, Vec<Claim>> = BTreeMap::new();
            for op in ops {
                if let Ok(b) = serde_json::from_slice::<Value>(&unb64(&op.body).unwrap_or_default())
                {
                    by_stream
                        .entry(b["stream"].as_str().unwrap_or("").into())
                        .or_default()
                        .push(op);
                }
            }
            for (sid, ops) in by_stream.into_iter().filter(|(s, _)| assigned_here(&n, s)) {
                if let Some(k) = keys.get(&sid).and_then(|k| unb64(k).ok()) {
                    if let Ok(r) = ingest(&n, &sid, &k, ops, false).await {
                        n.metrics
                            .replicated
                            .fetch_add(r.new as u64, Ordering::Relaxed);
                    }
                }
            }
            let next = v["cursor"].as_i64().unwrap_or(cursor);
            if next != cursor {
                cursor = next;
                let (k2, c) = (key.clone(), cursor.to_string());
                let _ = db(&n, move |d| d.set_meta(&k2, c.as_bytes())).await;
            }
        }
        if !more {
            tokio::time::sleep(n.cfg.gossip_interval).await;
        }
    }
}

/// Raw rows from a node's database file (breach simulation).
pub fn dump_db(dir: &std::path::Path, limit: i64) -> Result<(store::Stats, Vec<Value>), String> {
    let s = Store::open(&dir.join("node.db")).map_err(|e| e.to_string())?;
    Ok((
        s.stats().map_err(|e| e.to_string())?,
        s.dump(limit).map_err(|e| e.to_string())?,
    ))
}
