//! The front desk: the app on a property's PC.
//!
//! It runs a `haystash-device` node in-process (data in `<data>/device`), serves the device's
//! local API on 127.0.0.1 and talks to it **over HTTP with the token**, like any app would. The
//! token stays in this process: the page's JavaScript only talks to the front desk's `/api/...`
//! routes.
//!
//! Start-up: an existing device opens (unlocking through the platform's gate); else with
//! `join_from` it joins through another front desk (invite, approval code); else it is the
//! property's first device: it asks the platform for the enrolment details, creates the space,
//! lists the booking fetcher as a sender (kind `booking`) and registers the space.
//!
//! Bookings: every inbox item of kind `booking` becomes a record `bookings/<ref>`. Both the
//! `inbox` event and a scan of `_inbox` at start lead here; a booking that already exists is left
//! alone, and the create writes only the booking's own fields (never room, notes or status), so
//! a second device that handles the same item late overwrites nothing.
//!
//! Routes of the page (`/api/...`): `GET /api/state`, `GET /api/bookings?q=`, `POST
//! /api/bookings/{ref}/{assign|note|checkin|checkout}`, `POST /api/walkins`, `GET /api/status`,
//! `POST /api/sync`, `GET /api/members`, `GET /api/invite`, `POST /api/members/approve`, `GET
//! /api/platform`. `GET /` is the page.

use crate::util::{self, parse_date, seg};
use crate::KIND_BOOKING;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::encoding::unb64;
use haystash_device::{api, ColdStore, CoordinatorCold, DeviceNode, Joining, NodeConfig};
use haystash_relay::clock::Clock;
use haystash_space::inbox::Quota;
use haystash_space::SpaceId;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;

const PAGE: &str = include_str!("frontdesk.html");
pub const BOOKINGS: &str = "bookings";

#[derive(Clone)]
pub struct FrontdeskConfig {
    /// Data directory (the device lives in `<data>/device`).
    pub data: PathBuf,
    /// The page's address (127.0.0.1; port 0 = random).
    pub listen: SocketAddr,
    /// The platform's base URL.
    pub platform: String,
    pub property: String,
    /// Join through this other front desk (its base URL) if there is no device yet.
    pub join_from: Option<String>,
    /// When joining: wait for staff to approve by hand on the other front desk (the page shows
    /// the request and the code) instead of sending them there automatically.
    pub manual_approval: bool,
    /// Port of the device's local API on 127.0.0.1 (0 = random).
    pub device_port: u16,
    /// Long-poll of the device's sync loop (real time).
    pub long_poll_ms: u64,
    pub clock: Arc<dyn Clock>,
}

impl FrontdeskConfig {
    pub fn new(data: &Path, platform: &str, property: &str, clock: Arc<dyn Clock>) -> Self {
        FrontdeskConfig {
            data: data.to_path_buf(),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            platform: platform.trim_end_matches('/').to_string(),
            property: property.to_string(),
            join_from: None,
            manual_approval: false,
            device_port: 0,
            long_poll_ms: 10_000,
            clock,
        }
    }
}

/// Where the front desk is in its start-up.
#[derive(Clone, Debug)]
enum Phase {
    Starting,
    Joining { request: String, code: String },
    Ready { api: String, token: String },
    Failed(String),
}

#[derive(Clone)]
pub struct Frontdesk {
    inner: Arc<Inner>,
}

struct Inner {
    cfg: FrontdeskConfig,
    url: String,
    http: reqwest::Client,
    phase: Mutex<Phase>,
    node: Mutex<Option<DeviceNode>>,
    /// The device's cold tier (the coordinator, with the platform's grant desk).
    cold: Mutex<Option<Arc<CoordinatorCold>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

fn http_client() -> reqwest::Client {
    haystash_core::tls::http_client_builder()
        .timeout(Duration::from_secs(40))
        .build()
        .expect("http client")
}

fn fail(s: StatusCode, msg: impl Into<String>) -> Response {
    (s, Json(json!({"error": msg.into()}))).into_response()
}

/// An HTTP answer as `(status, JSON body)`.
type Answer = (StatusCode, Value);

fn answer(a: Answer) -> Response {
    (a.0, Json(a.1)).into_response()
}

async fn read_answer(r: reqwest::Result<reqwest::Response>) -> Answer {
    match r {
        Ok(r) => {
            let s = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let v = r.json::<Value>().await.unwrap_or(Value::Null);
            (s, v)
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            json!({"error": format!("not reachable: {e}")}),
        ),
    }
}

impl Frontdesk {
    /// Serve the page at once and start the device in the background (see the module doc).
    /// [`Frontdesk::wait_ready`] waits for the device.
    pub async fn launch(cfg: FrontdeskConfig) -> anyhow::Result<Frontdesk> {
        haystash_core::tls::install_provider();
        if !cfg.listen.ip().is_loopback() {
            anyhow::bail!("the front desk serves on a loopback address only");
        }
        std::fs::create_dir_all(cfg.data.join("device"))?;
        let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
        let url = format!("http://{}", listener.local_addr()?);
        let fd = Frontdesk {
            inner: Arc::new(Inner {
                cfg,
                url,
                http: http_client(),
                phase: Mutex::new(Phase::Starting),
                node: Mutex::new(None),
                cold: Mutex::new(None),
                tasks: Mutex::new(vec![]),
            }),
        };
        let app = fd.router();
        fd.keep(tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        }));
        let me = fd.clone();
        fd.keep(tokio::spawn(async move {
            if let Err(e) = me.start_device().await {
                tracing::warn!("front desk: {e}");
                *me.inner.phase.lock().unwrap() = Phase::Failed(e.to_string());
            }
        }));
        Ok(fd)
    }

    /// The page's URL.
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// The device's local API URL, once ready.
    pub fn device_api(&self) -> Option<String> {
        match &*self.inner.phase.lock().unwrap() {
            Phase::Ready { api, .. } => Some(api.clone()),
            _ => None,
        }
    }

    /// The device node, once ready (for tests and embedding).
    pub fn node(&self) -> Option<DeviceNode> {
        self.inner.node.lock().unwrap().clone()
    }

    /// Wait until the device is running (or start-up failed).
    pub async fn wait_ready(&self, timeout: Duration) -> anyhow::Result<()> {
        let end = tokio::time::Instant::now() + timeout;
        loop {
            match self.inner.phase.lock().unwrap().clone() {
                Phase::Ready { .. } => return Ok(()),
                Phase::Failed(e) => anyhow::bail!("front desk start-up failed: {e}"),
                _ => {}
            }
            if tokio::time::Instant::now() > end {
                anyhow::bail!("front desk not ready after {timeout:?}");
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Stop the page, the device's API and sync, and the inbox loop. The data stays.
    pub fn stop(&self) {
        if let Some(n) = self.inner.node.lock().unwrap().take() {
            n.shutdown();
        }
        for t in self.inner.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
    }

    fn keep(&self, t: JoinHandle<()>) {
        self.inner.tasks.lock().unwrap().push(t);
    }

    fn cfg(&self) -> &FrontdeskConfig {
        &self.inner.cfg
    }

    fn dev_dir(&self) -> PathBuf {
        self.cfg().data.join("device")
    }

    fn enrolled_marker(&self) -> PathBuf {
        self.cfg().data.join("enrolled")
    }

    // ---- start-up -----------------------------------------------------------------------------

    async fn start_device(&self) -> anyhow::Result<()> {
        let dir = self.dev_dir();
        let clock = self.cfg().clock.clone();
        let node = if dir.join(haystash_device::node::CONFIG_FILE).exists() {
            match DeviceNode::open(&dir, clock.clone(), self.cold_for(&dir)).await {
                Ok(n) => n,
                Err(e) if e.to_string().contains("waiting for approval") => {
                    let j = Joining::resume(&dir, clock.clone()).await?;
                    self.finish_join(j).await?
                }
                Err(e) => return Err(e.into()),
            }
        } else if let Some(from) = self.cfg().join_from.clone() {
            self.join(&from).await?
        } else {
            self.create_first().await?
        };
        self.attach_cold(&node);
        if !self.enrolled_marker().exists() {
            self.register_space(node.space()).await?;
        }
        let addr = SocketAddr::from(([127, 0, 0, 1], self.cfg().device_port));
        let (bound, task) = api::serve(node.clone(), addr).await?;
        self.keep(task);
        let token = api::token(node.dir())?;
        self.keep(node.spawn_sync());
        *self.inner.node.lock().unwrap() = Some(node);
        *self.inner.phase.lock().unwrap() = Phase::Ready {
            api: format!("http://{bound}"),
            token,
        };
        let me = self.clone();
        self.keep(tokio::spawn(async move { me.inbox_loop().await }));
        tracing::info!("front desk ready at {}", self.url());
        Ok(())
    }

    fn cold_for(&self, dir: &Path) -> Option<Arc<dyn ColdStore>> {
        let cfg = NodeConfig::load(dir).ok()?;
        let c = CoordinatorCold::from_config(&cfg, self.cfg().clock.clone())?;
        *self.inner.cold.lock().unwrap() = Some(c.clone());
        Some(c as Arc<dyn ColdStore>)
    }

    fn attach_cold(&self, node: &DeviceNode) {
        if let Some(c) = self.inner.cold.lock().unwrap().as_ref() {
            if let Err(e) = c.attach(node) {
                tracing::warn!("cold tier: {e}");
            }
        }
    }

    fn cold_from(&self, cfg: &NodeConfig) -> Option<Arc<CoordinatorCold>> {
        let c = CoordinatorCold::from_config(cfg, self.cfg().clock.clone());
        *self.inner.cold.lock().unwrap() = c.clone();
        c
    }

    /// The property's first device: create the space and list the fetcher.
    async fn create_first(&self) -> anyhow::Result<DeviceNode> {
        let (node, cold) = create_first_device(
            &self.inner.http,
            &self.cfg().platform,
            &self.cfg().property,
            &self.dev_dir(),
            self.cfg().clock.clone(),
            self.cfg().long_poll_ms,
        )
        .await?;
        *self.inner.cold.lock().unwrap() = cold;
        Ok(node)
    }

    /// Tell the platform which space is this property's (first registration wins).
    async fn register_space(&self, space: &SpaceId) -> anyhow::Result<()> {
        register_space(
            &self.inner.http,
            &self.cfg().platform,
            &self.cfg().property,
            space,
        )
        .await?;
        std::fs::write(self.enrolled_marker(), space.to_string())?;
        Ok(())
    }

    /// Join through another front desk.
    async fn join(&self, from: &str) -> anyhow::Result<DeviceNode> {
        let from = from.trim_end_matches('/');
        let inv = get_json(&self.inner.http, &format!("{from}/api/invite")).await?;
        let space = SpaceId(
            inv["space"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("the other front desk sent no space"))?
                .to_string(),
        );
        let cfg = node_config(&inv, self.cfg().long_poll_ms);
        let j = Joining::start(&self.dev_dir(), cfg, &space, self.cfg().clock.clone()).await?;
        let request = j.request().to_text();
        let code = j.approval_code();
        *self.inner.phase.lock().unwrap() = Phase::Joining {
            request: request.clone(),
            code: code.clone(),
        };
        if !self.cfg().manual_approval {
            // Automation standing in for staff typing the code on the other front desk.
            post_json(
                &self.inner.http,
                &format!("{from}/api/members/approve"),
                &json!({"request": request, "code": code}),
            )
            .await?;
        }
        self.finish_join(j).await
    }

    async fn finish_join(&self, j: Joining) -> anyhow::Result<DeviceNode> {
        if !matches!(&*self.inner.phase.lock().unwrap(), Phase::Joining { .. }) {
            *self.inner.phase.lock().unwrap() = Phase::Joining {
                request: j.request().to_text(),
                code: j.approval_code(),
            };
        }
        loop {
            if j.is_approved().await.unwrap_or(false) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let cfg = NodeConfig::load(j.dir())?;
        let cold = self.cold_from(&cfg);
        if let Some(c) = &cold {
            c.attach_joining(&j)?;
        }
        Ok(j.finish(cold.map(|c| c as Arc<dyn ColdStore>)).await?)
    }

    // ---- the device's local API ---------------------------------------------------------------

    fn api(&self) -> Option<(String, String)> {
        match &*self.inner.phase.lock().unwrap() {
            Phase::Ready { api, token } => Some((api.clone(), token.clone())),
            _ => None,
        }
    }

    /// Call the device's local API with the token.
    async fn dev(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Answer {
        let Some((base, token)) = self.api() else {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "the device is not running yet"}),
            );
        };
        let method_writes = method != reqwest::Method::GET && method != reqwest::Method::HEAD;
        let mut rq = self
            .inner
            .http
            .request(method, format!("{base}{path}"))
            .bearer_auth(token);
        // The device's local API takes writes only as JSON (even with no body); this process
        // never forwards the browser's Origin header.
        if let Some(b) = body {
            rq = rq.json(&b);
        } else if method_writes {
            rq = rq
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body("{}");
        }
        read_answer(rq.send().await).await
    }

    async fn dev_get(&self, path: &str) -> Answer {
        self.dev(reqwest::Method::GET, path, None).await
    }

    async fn dev_patch(&self, path: &str, body: Value) -> Answer {
        self.dev(reqwest::Method::PATCH, path, Some(body)).await
    }

    // ---- inbox to bookings --------------------------------------------------------------------

    async fn inbox_loop(&self) {
        // Items that arrived while this front desk was not running.
        let (s, v) = self
            .dev_get(&format!("/v1/records/{}", seg(haystash_device::INBOX)))
            .await;
        if s.is_success() {
            for r in v["records"].as_array().cloned().unwrap_or_default() {
                let f = &r["fields"];
                if f["kind"] == KIND_BOOKING && f["handled"] != true {
                    self.take_booking(r["id"].as_str().unwrap_or(""), &f["payload"])
                        .await;
                }
            }
        }
        // Then live: the device's event stream.
        let mut after = 0u64;
        loop {
            let (s, v) = self
                .dev_get(&format!("/v1/events?after={after}&timeout_ms=10000"))
                .await;
            if !s.is_success() {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            for e in v["events"].as_array().cloned().unwrap_or_default() {
                let ev = &e["event"];
                if ev["type"] == "inbox" && ev["kind"] == KIND_BOOKING {
                    self.take_booking(ev["key"].as_str().unwrap_or(""), &ev["payload"])
                        .await;
                }
            }
            after = v["next"].as_u64().unwrap_or(after);
        }
    }

    /// One booking delivery into `bookings/<ref>` (once), then mark the inbox item handled.
    async fn take_booking(&self, key: &str, payload: &Value) {
        let Some(r) = payload["ref"].as_str().filter(|r| !r.is_empty()) else {
            tracing::warn!("inbox item {key}: a booking without a reference, left as it is");
            return;
        };
        let path = format!("/v1/records/{BOOKINGS}/{}", seg(r));
        let (s, _) = self.dev_get(&path).await;
        if s == StatusCode::NOT_FOUND {
            let mut f = Map::new();
            f.insert("ref".into(), json!(r));
            for k in ["property", "room_type", "from", "to", "guest", "channel"] {
                f.insert(k.into(), payload[k].clone());
            }
            f.insert("source".into(), json!("channel"));
            f.insert("booked_ms".into(), payload["booked_ms"].clone());
            let (s, v) = self.dev_patch(&path, Value::Object(f)).await;
            if !s.is_success() {
                tracing::warn!("booking {r}: could not be stored: {}", v["error"]);
                return;
            }
            tracing::info!("booking {r} stored");
        } else if !s.is_success() {
            return;
        }
        let _ = self
            .dev_patch(
                &format!("/v1/records/{}/{}", seg(haystash_device::INBOX), seg(key)),
                json!({"handled": true}),
            )
            .await;
    }

    /// Report the open part to the platform: room status and walk-ins (room type and dates).
    async fn report_open(&self, rooms: Value, walk_ins: Value) -> Answer {
        let url = format!(
            "{}/open/{}/rooms",
            self.cfg().platform,
            seg(&self.cfg().property)
        );
        read_answer(
            self.inner
                .http
                .post(url)
                .json(&json!({"rooms": rooms, "walk_ins": walk_ins}))
                .send()
                .await,
        )
        .await
    }

    // ---- the page's routes --------------------------------------------------------------------

    fn router(&self) -> Router {
        Router::new()
            .route("/", get(r_page))
            .route("/api/state", get(r_state))
            .route("/api/status", get(r_status))
            .route("/api/sync", post(r_sync))
            .route("/api/bookings", get(r_bookings))
            .route("/api/bookings/:r/:action", post(r_booking_action))
            .route("/api/walkins", post(r_walkin))
            .route("/api/members", get(r_members))
            .route("/api/invite", get(r_invite))
            .route("/api/members/approve", post(r_approve))
            .route("/api/platform", get(r_platform))
            .with_state(self.clone())
    }
}

async fn r_page() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html(PAGE),
    )
        .into_response()
}

async fn r_state(State(f): State<Frontdesk>) -> Json<Value> {
    let phase = f.inner.phase.lock().unwrap().clone();
    let (phase, extra) = match phase {
        Phase::Starting => ("starting", json!(null)),
        Phase::Joining { request, code } => ("joining", json!({"request": request, "code": code})),
        Phase::Ready { .. } => ("ready", json!(null)),
        Phase::Failed(e) => ("failed", json!({"error": e})),
    };
    Json(json!({
        "property": f.cfg().property,
        "platform": f.cfg().platform,
        "phase": phase,
        "joining": extra,
    }))
}

async fn r_status(State(f): State<Frontdesk>) -> Response {
    answer(f.dev_get("/v1/status").await)
}

async fn r_sync(State(f): State<Frontdesk>) -> Response {
    answer(f.dev(reqwest::Method::POST, "/v1/sync", None).await)
}

async fn r_bookings(
    State(f): State<Frontdesk>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let (s, v) = f.dev_get(&format!("/v1/records/{BOOKINGS}")).await;
    if !s.is_success() {
        return answer((s, v));
    }
    let needle = q
        .get("q")
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let mut out: Vec<Value> = v["records"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            let mut b = r["fields"].clone();
            if b.get("ref").is_none() {
                b["ref"] = r["id"].clone();
            }
            b
        })
        .filter(|b| needle.is_empty() || b.to_string().to_lowercase().contains(&needle))
        .collect();
    out.sort_by(|a, b| {
        let k = |v: &Value| {
            (
                v["from"].as_str().unwrap_or("").to_string(),
                v["ref"].to_string(),
            )
        };
        k(a).cmp(&k(b))
    });
    Json(json!({"bookings": out})).into_response()
}

async fn r_booking_action(
    State(f): State<Frontdesk>,
    AxPath((r, action)): AxPath<(String, String)>,
    Json(body): Json<Value>,
) -> Response {
    let path = format!("/v1/records/{BOOKINGS}/{}", seg(&r));
    let (s, cur) = f.dev_get(&path).await;
    if !s.is_success() {
        return answer((s, cur));
    }
    let cur = &cur["fields"];
    let room = body["room"]
        .as_str()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .or_else(|| cur["room"].as_str().map(String::from));
    let (patch, report) = match action.as_str() {
        "assign" => {
            let Some(room) = body["room"]
                .as_str()
                .map(str::trim)
                .filter(|x| !x.is_empty())
            else {
                return fail(StatusCode::BAD_REQUEST, "give a room");
            };
            (
                json!({"room": room, "status": "room assigned"}),
                Some((room.to_string(), "reserved")),
            )
        }
        "note" => (json!({"notes": body["notes"].as_str().unwrap_or("")}), None),
        "checkin" => {
            let Some(room) = room else {
                return fail(StatusCode::BAD_REQUEST, "assign a room first");
            };
            (
                json!({"status": "checked in", "room": room}),
                Some((room, "occupied")),
            )
        }
        "checkout" => match room {
            Some(room) => (json!({"status": "checked out"}), Some((room, "to clean"))),
            None => (json!({"status": "checked out"}), None),
        },
        _ => return fail(StatusCode::NOT_FOUND, "unknown action"),
    };
    let (s, v) = f.dev_patch(&path, patch).await;
    if !s.is_success() {
        return answer((s, v));
    }
    let platform = match report {
        Some((room, status)) => {
            let (s, v) = f
                .report_open(json!([{"room": room, "status": status}]), json!([]))
                .await;
            if s.is_success() {
                json!("told: room status")
            } else {
                json!(format!(
                    "not told ({}): {}",
                    s.as_u16(),
                    v["error"].as_str().unwrap_or("")
                ))
            }
        }
        None => json!("nothing to tell"),
    };
    Json(json!({"ok": true, "platform": platform})).into_response()
}

async fn r_walkin(State(f): State<Frontdesk>, Json(b): Json<Value>) -> Response {
    let room_type = b["room_type"].as_str().unwrap_or("").trim().to_string();
    let (from, to) = (
        b["from"].as_str().unwrap_or("").to_string(),
        b["to"].as_str().unwrap_or("").to_string(),
    );
    if room_type.is_empty() || parse_date(&from).is_none() || parse_date(&to).is_none() {
        return fail(
            StatusCode::BAD_REQUEST,
            "give room type, arrival and departure (YYYY-MM-DD)",
        );
    }
    // The platform takes the room first (availability), with dates and room type only.
    let (s, v) = f
        .report_open(
            json!([]),
            json!([{"room_type": room_type, "from": from, "to": to}]),
        )
        .await;
    if !s.is_success() {
        return answer((s, v));
    }
    let r = util::new_ref("WI");
    let mut fields = json!({
        "ref": r, "property": f.cfg().property, "room_type": room_type, "from": from, "to": to,
        "guest": b["guest"].clone(), "source": "walk-in",
        "platform_ref": v["walk_ins"][0].clone(),
    });
    if let Some(room) = b["room"].as_str().filter(|x| !x.trim().is_empty()) {
        fields["room"] = json!(room.trim());
    }
    let (s, v) = f
        .dev_patch(&format!("/v1/records/{BOOKINGS}/{}", seg(&r)), fields)
        .await;
    if !s.is_success() {
        return answer((s, v));
    }
    Json(json!({"ok": true, "ref": r})).into_response()
}

async fn r_members(State(f): State<Frontdesk>) -> Response {
    answer(f.dev_get("/v1/members").await)
}

/// What a new device needs to join: the device's invite plus the cold tier's coordinator and
/// the platform (from the device's own configuration).
async fn r_invite(State(f): State<Frontdesk>) -> Response {
    let (s, mut v) = f
        .dev(reqwest::Method::POST, "/v1/members/invite", None)
        .await;
    if !s.is_success() {
        return answer((s, v));
    }
    if let Some(n) = f.node() {
        let c = n.config();
        v["coordinator"] = json!(c.coordinator);
        v["platform"] = json!(c.platform);
        // The gate and escrow take enrolments only with their tokens. In a real app the new
        // PC would get them from the platform after its staff sign in; the demo has no sign-in
        // and passes them along with the invite (127.0.0.1 only).
        v["enroll_token"] = json!(c.enroll_token);
        v["escrow_enroll_token"] = json!(c.escrow_enroll_token);
    }
    Json(v).into_response()
}

async fn r_approve(State(f): State<Frontdesk>, Json(b): Json<Value>) -> Response {
    answer(
        f.dev(
            reqwest::Method::POST,
            "/v1/members/approve",
            Some(json!({"request": b["request"], "code": b["code"]})),
        )
        .await,
    )
}

/// What the platform's server holds about this property, fetched live.
async fn r_platform(
    State(f): State<Frontdesk>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let mut url = format!("{}/about/{}", f.cfg().platform, seg(&f.cfg().property));
    if let Some(from) = q.get("from").filter(|d| parse_date(d).is_some()) {
        url += &format!("?from={from}");
    }
    answer(read_answer(f.inner.http.get(url).send().await).await)
}

// ---- shared with `testing` ------------------------------------------------------------------------

async fn get_json(http: &reqwest::Client, url: &str) -> anyhow::Result<Value> {
    let r = http.get(url).send().await?;
    let s = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if !s.is_success() {
        anyhow::bail!("{url}: {s} {}", v["error"].as_str().unwrap_or(""));
    }
    Ok(v)
}

async fn post_json(http: &reqwest::Client, url: &str, body: &Value) -> anyhow::Result<Value> {
    let r = http.post(url).json(body).send().await?;
    let s = r.status();
    let v: Value = r.json().await.unwrap_or(Value::Null);
    if !s.is_success() {
        anyhow::bail!("{url}: {s} {}", v["error"].as_str().unwrap_or(""));
    }
    Ok(v)
}

/// A device configuration from the platform's enrolment answer (or an invite).
fn node_config(e: &Value, long_poll_ms: u64) -> NodeConfig {
    let strs = |v: &Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    let s = |v: &Value| v.as_str().map(String::from);
    NodeConfig {
        relays: strs(&e["relays"]),
        gate: s(&e["gate"]).unwrap_or_default(),
        escrow: s(&e["escrow"]),
        enroll_token: s(&e["enroll_token"]),
        escrow_enroll_token: s(&e["escrow_enroll_token"]),
        coordinator: s(&e["coordinator"]),
        platform: s(&e["platform"]),
        long_poll_ms,
        ..NodeConfig::default()
    }
}

/// A property's first device in `dir`: ask the platform for the enrolment details, create the
/// space (cold tier through the coordinator, attached), list the booking fetcher as a sender of
/// kind `booking`. Does not register the space with the platform ([`register_space`]).
pub async fn create_first_device(
    http: &reqwest::Client,
    platform: &str,
    property: &str,
    dir: &Path,
    clock: Arc<dyn Clock>,
    long_poll_ms: u64,
) -> anyhow::Result<(DeviceNode, Option<Arc<CoordinatorCold>>)> {
    let platform = platform.trim_end_matches('/');
    let e = get_json(http, &format!("{platform}/enrol/{}", seg(property))).await?;
    let cfg = node_config(&e, long_poll_ms);
    let cold = CoordinatorCold::from_config(&cfg, clock.clone());
    std::fs::create_dir_all(dir)?;
    let node = DeviceNode::create(
        dir,
        cfg,
        clock,
        cold.clone().map(|c| c as Arc<dyn ColdStore>),
    )
    .await?;
    if let Some(c) = &cold {
        c.attach(&node)?;
    }
    let sender_pub = unb64(e["sender_pub"].as_str().unwrap_or_default())?;
    node.add_sender(&sender_pub, &[KIND_BOOKING.to_string()], Quota::default())
        .await?;
    tracing::info!("created the space of {property}: {}", node.space());
    Ok((node, cold))
}

/// Register `space` as `property`'s with the platform (retried briefly; a conflict is final).
pub async fn register_space(
    http: &reqwest::Client,
    platform: &str,
    property: &str,
    space: &SpaceId,
) -> anyhow::Result<()> {
    let url = format!("{}/enrol/{}", platform.trim_end_matches('/'), seg(property));
    let mut last = None;
    for _ in 0..20 {
        match post_json(http, &url, &json!({"space": space.to_string()})).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                let conflict = e.to_string().contains("409");
                last = Some(e);
                if conflict {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("could not register the space")))
}

/// An HTTP client for the demo (rustls with the process-wide provider).
pub fn client() -> reqwest::Client {
    http_client()
}
