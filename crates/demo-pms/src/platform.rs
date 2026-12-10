//! The platform: the hotel software company's backend.
//!
//! Routes (JSON):
//!
//! | Route | What |
//! |---|---|
//! | `GET /` | What this is and where things are. |
//! | `POST /mock/channel/book` | A booking site books: `{property, room_type, from, to, guest}`. The booking fetcher takes it (below). |
//! | `GET /availability/{property}?from=YYYY-MM-DD&nights=N` | What the channel manager sees: per room type, total, price, rooms left per night. |
//! | `GET /about/{property}` | Everything the platform holds about a property: availability, room status, stays (reference, room type, dates, relay receipt), emails sent. |
//! | `GET /enrol/{property}` | What a property's first device needs: relays, coordinator, gate, escrow, platform, the fetcher's sender key, kinds. |
//! | `POST /enrol/{property}` `{space}` | Register the property's space once the fetcher is listed in it. First registration wins. |
//! | `POST /open/{property}/rooms` | The open part from the property: `{rooms: [{room, status}], walk_ins: [{room_type, from, to}]}`. |
//! | `POST /admin/freeze`, `/admin/unfreeze` | `{property or space, device?}`, header `x-admin-token`. |
//! | `/gate/v1/...` | The gate half (`GateService`, mode Gate). |
//! | `/cold/v1/...` | The grant desk for the cold tier (`GrantDesk`). |
//!
//! The booking fetcher reads a booking once, takes the room in the availability database
//! (refusing double-booking), seals the guest details to the property's space and posts them to
//! the inbox through the first relay that accepts, records the confirmation email in a mock
//! outbox and keeps the relay's receipt. It keeps nothing readable: the guest details exist only
//! in the request being handled, and no log line or error carries them.

use crate::avail::{Avail, AvailError, Stay};
use crate::util::{self, day_of_ms, fmt_date, parse_date};
use crate::{KIND_BOOKING, SAMPLE_PROPERTY};
use axum::body::Bytes;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_core::crypto::SigningKey;
use haystash_core::encoding::b64;
use haystash_device::gate::{GateService, Mode};
use haystash_device::GrantDesk;
use haystash_relay::clock::Clock;
use haystash_relay::RelayClient;
use haystash_space::{DeliveryId, Sender, SenderId, SpaceId};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub struct PlatformConfig {
    /// Data directory: `availability.sqlite`, `gate.sqlite`, `cold-index.sqlite`,
    /// `sender.key`, `admin.token`, `platform.log`.
    pub data: PathBuf,
    /// Relay base URLs, in the order the fetcher tries them.
    pub relays: Vec<String>,
    pub coordinator: String,
    /// The recovery escrow (not run by the platform), handed to devices at enrolment.
    pub escrow: Option<String>,
    /// The platform's id at the coordinator, and its vouching key (signs billing grants).
    pub platform_id: String,
    pub platform_key: SigningKey,
    /// Token for `/admin/*`; made and written to `<data>/admin.token` if `None`.
    pub admin_token: Option<String>,
    /// Token the mounted gate requires to enrol a device (the gate takes no enrolment without
    /// one); made and written to `<data>/enroll.token` if `None`. Handed to devices at
    /// enrolment, which the platform's own sign-in would guard (not built in the demo).
    pub enroll_token: Option<String>,
    /// The escrow's enrolment token, handed to devices at enrolment with the escrow's address.
    pub escrow_enroll_token: Option<String>,
    pub clock: Arc<dyn Clock>,
}

#[derive(Clone)]
pub struct Platform {
    inner: Arc<Inner>,
}

struct Inner {
    url: String,
    relays: Vec<String>,
    coordinator: String,
    escrow: Option<String>,
    enroll_token: String,
    escrow_enroll_token: Option<String>,
    clock: Arc<dyn Clock>,
    avail: Avail,
    sender: Sender,
    gate: GateService,
    desk: GrantDesk,
    admin_token: String,
    log: Mutex<std::fs::File>,
}

/// A random token kept in `path`, made on first use.
fn token_file(path: &std::path::Path) -> anyhow::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(t) if !t.trim().is_empty() => Ok(t.trim().to_string()),
        _ => {
            let t = b64(&haystash_core::crypto::random::<24>());
            util::write_private(path, t.as_bytes())?;
            Ok(t)
        }
    }
}

/// An error answer `{error}`; messages never carry guest details.
fn fail(s: StatusCode, msg: impl Into<String>) -> Response {
    (s, Json(json!({"error": msg.into()}))).into_response()
}

fn avail_fail(e: AvailError) -> Response {
    let s = match &e {
        AvailError::UnknownProperty | AvailError::UnknownRoomType(_) => StatusCode::NOT_FOUND,
        AvailError::BadDates(_) => StatusCode::BAD_REQUEST,
        AvailError::Full { .. } => StatusCode::CONFLICT,
        AvailError::Db(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    fail(s, e.to_string())
}

impl Platform {
    /// Build the platform; `url` is its own base URL (devices reach the gate and the grant desk
    /// there).
    pub fn new(cfg: PlatformConfig, url: &str) -> anyhow::Result<Platform> {
        haystash_core::tls::install_provider();
        std::fs::create_dir_all(&cfg.data)?;
        let avail = Avail::open(Some(&cfg.data.join("availability.sqlite")))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        avail.seed_sample().map_err(|e| anyhow::anyhow!("{e}"))?;
        let sender = Sender::from_seed(&util::seed_file(&cfg.data.join("sender.key"))?);
        let enroll_token = match cfg.enroll_token.clone() {
            Some(t) => t,
            None => token_file(&cfg.data.join("enroll.token"))?,
        };
        let gate = GateService::new(
            Mode::Gate,
            cfg.clock.clone(),
            Some(&cfg.data.join("gate.sqlite")),
        )?
        .with_tokens(Some(enroll_token.clone()), None);
        let desk = GrantDesk::new(
            &cfg.platform_id,
            cfg.platform_key.clone(),
            cfg.relays.clone(),
            &cfg.coordinator,
            cfg.clock.clone(),
            Some(&cfg.data.join("cold-index.sqlite")),
        )?;
        let admin_token = match cfg.admin_token {
            Some(t) => t,
            None => token_file(&cfg.data.join("admin.token"))?,
        };
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(cfg.data.join("platform.log"))?;
        Ok(Platform {
            inner: Arc::new(Inner {
                url: url.trim_end_matches('/').to_string(),
                relays: cfg.relays,
                coordinator: cfg.coordinator,
                escrow: cfg.escrow,
                enroll_token,
                escrow_enroll_token: cfg.escrow_enroll_token,
                clock: cfg.clock,
                avail,
                sender,
                gate,
                desk,
                admin_token,
                log: Mutex::new(log),
            }),
        })
    }

    /// Bind `addr` (127.0.0.1, port 0 = random), build and serve. Returns the platform, its URL
    /// and the server task.
    pub async fn serve(
        cfg: PlatformConfig,
        addr: SocketAddr,
    ) -> anyhow::Result<(Platform, String, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(addr).await?;
        let url = format!("http://{}", listener.local_addr()?);
        let p = Platform::new(cfg, &url)?;
        let app = p.router();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        p.log(&format!("platform listening on {url}"));
        Ok((p, url, task))
    }

    pub fn url(&self) -> &str {
        &self.inner.url
    }

    pub fn avail(&self) -> &Avail {
        &self.inner.avail
    }

    pub fn admin_token(&self) -> &str {
        &self.inner.admin_token
    }

    pub fn gate(&self) -> &GateService {
        &self.inner.gate
    }

    /// The booking fetcher's signing public key (what members list as a sender).
    pub fn sender_pub(&self) -> Vec<u8> {
        self.inner.sender.public().to_vec()
    }

    fn now(&self) -> u64 {
        self.inner.clock.now_ms()
    }

    /// One line to `platform.log` and to tracing. Callers pass property, room type, dates,
    /// outcome and relay position only.
    fn log(&self, line: &str) {
        tracing::info!("{line}");
        let mut f = self.inner.log.lock().unwrap();
        let _ = writeln!(f, "{} {line}", self.now());
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/", get(r_index))
            .route("/mock/channel/book", post(r_book))
            .route("/availability/:property", get(r_availability))
            .route("/about/:property", get(r_about))
            .route("/enrol/:property", get(r_enrol_info).post(r_enrol))
            .route("/open/:property/rooms", post(r_open))
            .route("/admin/freeze", post(r_freeze))
            .route("/admin/unfreeze", post(r_unfreeze))
            .with_state(self.clone())
            .merge(self.inner.gate.clone().router())
            .merge(self.inner.desk.clone().router())
    }

    /// Seal `payload` to the space and post it to the inbox through the first relay that takes
    /// it. Returns `(relay, position, receipt JSON)`.
    async fn deliver(
        &self,
        space: &SpaceId,
        payload: &[u8],
    ) -> Option<(String, Option<u64>, Value)> {
        let id = DeliveryId::random();
        for url in &self.inner.relays {
            let now = self.now();
            let c = RelayClient::new(url);
            let attempt = async {
                // Seal to the box key the member line publishes (checked against the space id
                // and every signature), not to a key a relay hands over unchecked.
                let view = c.view(space).await?;
                let claim = self
                    .inner
                    .sender
                    .deliver_in(&view, id, KIND_BOOKING, payload, now)?;
                let s = c.login(space, &self.inner.sender, now).await?;
                Ok::<_, anyhow::Error>(s.deliver(&claim).await?)
            };
            match attempt.await {
                Ok(out) => {
                    let receipt = serde_json::to_value(&out.receipt).unwrap_or(Value::Null);
                    return Some((url.clone(), out.position, receipt));
                }
                Err(e) => {
                    // The error comes from the relay or the network, never from the payload.
                    self.log(&format!("relay {url} refused or unreachable: {e}"));
                }
            }
        }
        None
    }

    /// Is the fetcher listed (not removed) for `booking` in `space`, as a relay shows it?
    async fn fetcher_listed(&self, space: &SpaceId) -> Result<bool, String> {
        let me = SenderId::of_key(self.inner.sender.public());
        let mut last = String::from("no relay configured");
        for url in &self.inner.relays {
            match RelayClient::new(url).view(space).await {
                Ok(v) => {
                    return Ok(v.senders.get(&me).is_some_and(|s| {
                        s.removed_at.is_none() && s.kinds.iter().any(|k| k == KIND_BOOKING)
                    }))
                }
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }
}

async fn r_index(State(p): State<Platform>) -> Json<Value> {
    Json(json!({
        "what": "haystash demo PMS platform (prototype, local only)",
        "sample_property": SAMPLE_PROPERTY,
        "book": format!("POST {}/mock/channel/book", p.url()),
        "availability": format!("GET {}/availability/{SAMPLE_PROPERTY}", p.url()),
        "about": format!("GET {}/about/{SAMPLE_PROPERTY}", p.url()),
    }))
}

#[derive(Deserialize)]
struct BookIn {
    property: String,
    room_type: String,
    from: String,
    to: String,
    /// Guest details: name, email, phone, notes. Passed through sealed, never stored.
    guest: Value,
}

#[allow(clippy::result_large_err)]
fn parse_stay(room_type: &str, from: &str, to: &str) -> Result<Stay, Response> {
    let (Some(f), Some(t)) = (parse_date(from), parse_date(to)) else {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "dates must be YYYY-MM-DD (from: arrival, to: departure)",
        ));
    };
    let s = Stay {
        room_type: room_type.to_string(),
        from: f,
        to: t,
    };
    Avail::check_stay(&s).map_err(avail_fail)?;
    Ok(s)
}

async fn r_book(State(p): State<Platform>, body: Bytes) -> Response {
    // Parsed by hand: a JSON error message from a framework could quote the guest's details.
    let Ok(b) = serde_json::from_slice::<BookIn>(&body) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "the booking could not be read: send {property, room_type, from, to, guest}",
        );
    };
    drop(body);
    if !b.guest.is_object() {
        return fail(StatusCode::BAD_REQUEST, "guest must be an object");
    }
    let stay = match parse_stay(&b.room_type, &b.from, &b.to) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let what = format!(
        "booking {} {} {}..{}",
        b.property,
        stay.room_type,
        fmt_date(stay.from),
        fmt_date(stay.to)
    );
    if p.avail().property_name(&b.property).is_none() {
        return fail(StatusCode::NOT_FOUND, "no such property");
    }
    let Some(space) = p.avail().space_of(&b.property) else {
        p.log(&format!("{what}: refused, property not enrolled"));
        return fail(
            StatusCode::CONFLICT,
            "this property has not enrolled a device yet: start its front desk first",
        );
    };
    // 1. Availability, atomically (double-booking refused).
    if let Err(e) = p.avail().reserve(&b.property, std::slice::from_ref(&stay)) {
        p.log(&format!("{what}: refused, {e}"));
        return avail_fail(e);
    }
    // 2. Seal and queue the guest details.
    let reference = util::new_ref("BK");
    let now = p.now();
    let payload = json!({
        "v": 1,
        "ref": reference,
        "property": b.property,
        "room_type": stay.room_type,
        "from": fmt_date(stay.from),
        "to": fmt_date(stay.to),
        "guest": b.guest,
        "channel": "mock channel manager",
        "booked_ms": now,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    drop(payload);
    drop(b.guest);
    let space = SpaceId(space);
    let delivered = p.deliver(&space, &bytes).await;
    drop(bytes);
    let Some((relay, position, receipt)) = delivered else {
        let _ = p.avail().release(&b.property, &stay);
        p.log(&format!(
            "{what}: no relay accepted the sealed booking, availability rolled back"
        ));
        return fail(
            StatusCode::BAD_GATEWAY,
            "no relay accepted the booking; availability was not changed",
        );
    };
    // 3. Keep the reference, dates and receipt; 4. the confirmation email (mock outbox).
    if let Err(e) = p.avail().record_stay(
        &reference,
        &b.property,
        &stay,
        "channel",
        now,
        Some(&relay),
        position,
        Some(&receipt),
    ) {
        p.log(&format!("{what}: queued but not recorded: {e}"));
    }
    let _ = p.avail().outbox_add(&reference, now);
    p.log(&format!(
        "{what}: ok, ref {reference}, queued at {relay} position {}, confirmation email sent",
        position
            .map(|x| x.to_string())
            .unwrap_or_else(|| "-".into())
    ));
    Json(json!({
        "ref": reference,
        "property": b.property,
        "room_type": stay.room_type,
        "from": fmt_date(stay.from),
        "to": fmt_date(stay.to),
        "relay": relay,
        "position": position,
        "email": "sent",
    }))
    .into_response()
}

async fn r_availability(
    State(p): State<Platform>,
    AxPath(property): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let from = match q.get("from") {
        Some(f) => match parse_date(f) {
            Some(d) => d,
            None => return fail(StatusCode::BAD_REQUEST, "from must be YYYY-MM-DD"),
        },
        None => day_of_ms(p.now()),
    };
    let nights = q
        .get("nights")
        .and_then(|n| n.parse::<i64>().ok())
        .unwrap_or(14)
        .clamp(1, 62);
    match p.avail().availability(&property, from, nights) {
        Ok(v) => Json(v).into_response(),
        Err(e) => avail_fail(e),
    }
}

async fn r_about(
    State(p): State<Platform>,
    AxPath(property): AxPath<String>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let stays = match p.avail().stays(&property) {
        Ok(s) => s,
        Err(e) => return avail_fail(e),
    };
    let from = q
        .get("from")
        .and_then(|f| parse_date(f))
        .or_else(|| stays.first().and_then(|s| parse_date(&s.from)))
        .unwrap_or_else(|| day_of_ms(p.now()));
    let availability = match p.avail().availability(&property, from, 14) {
        Ok(v) => v,
        Err(e) => return avail_fail(e),
    };
    let (emails, last) = p.avail().outbox(&property).unwrap_or((0, None));
    Json(json!({
        "property": property,
        "space": p.avail().space_of(&property),
        "availability": availability,
        "rooms": p.avail().room_statuses(&property).unwrap_or_default(),
        "stays": stays,
        "emails_sent": emails,
        "last_email_ms": last,
        "guest_details": "none: the platform never stores them",
    }))
    .into_response()
}

async fn r_enrol_info(State(p): State<Platform>, AxPath(property): AxPath<String>) -> Response {
    let Some(name) = p.avail().property_name(&property) else {
        return fail(StatusCode::NOT_FOUND, "no such property");
    };
    Json(json!({
        "property": property,
        "name": name,
        "relays": p.inner.relays,
        "coordinator": p.inner.coordinator,
        "gate": p.url(),
        "escrow": p.inner.escrow,
        "enroll_token": p.inner.enroll_token,
        "escrow_enroll_token": p.inner.escrow_enroll_token,
        "platform": p.url(),
        "sender_pub": b64(&p.sender_pub()),
        "kinds": [KIND_BOOKING],
        "space": p.avail().space_of(&property),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EnrolIn {
    space: String,
}

async fn r_enrol(
    State(p): State<Platform>,
    AxPath(property): AxPath<String>,
    Json(e): Json<EnrolIn>,
) -> Response {
    if p.avail().property_name(&property).is_none() {
        return fail(StatusCode::NOT_FOUND, "no such property");
    }
    if let Some(have) = p.avail().space_of(&property) {
        if have == e.space {
            return Json(json!({"property": property, "space": have, "enrolled": true}))
                .into_response();
        }
        return fail(
            StatusCode::CONFLICT,
            "this property is already enrolled with another space",
        );
    }
    let space = SpaceId(e.space.clone());
    match p.fetcher_listed(&space).await {
        Ok(true) => {}
        Ok(false) => {
            return fail(
                StatusCode::FORBIDDEN,
                "the booking fetcher is not listed as a sender (kind booking) in that space",
            )
        }
        Err(err) => {
            return fail(
                StatusCode::BAD_GATEWAY,
                format!("could not read the space's member list from a relay: {err}"),
            )
        }
    }
    match p.avail().set_space(&property, &e.space, p.now()) {
        Ok(true) => {
            p.log(&format!("enrol {property}: space {}", e.space));
            Json(json!({"property": property, "space": e.space, "enrolled": true})).into_response()
        }
        Ok(false) => fail(
            StatusCode::CONFLICT,
            "this property is already enrolled with another space",
        ),
        Err(err) => avail_fail(err),
    }
}

#[derive(Deserialize)]
struct RoomIn {
    room: String,
    status: String,
}

#[derive(Deserialize)]
struct WalkInIn {
    room_type: String,
    from: String,
    to: String,
}

#[derive(Deserialize)]
struct OpenIn {
    #[serde(default)]
    rooms: Vec<RoomIn>,
    #[serde(default)]
    walk_ins: Vec<WalkInIn>,
}

async fn r_open(
    State(p): State<Platform>,
    AxPath(property): AxPath<String>,
    body: Bytes,
) -> Response {
    let Ok(o) = serde_json::from_slice::<OpenIn>(&body) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "send {rooms: [{room, status}], walk_ins: [{room_type, from, to}]}",
        );
    };
    if p.avail().property_name(&property).is_none() {
        return fail(StatusCode::NOT_FOUND, "no such property");
    }
    let mut stays = vec![];
    for w in &o.walk_ins {
        match parse_stay(&w.room_type, &w.from, &w.to) {
            Ok(s) => stays.push(s),
            Err(r) => return r,
        }
    }
    if !stays.is_empty() {
        if let Err(e) = p.avail().reserve(&property, &stays) {
            p.log(&format!("open {property}: walk-in refused, {e}"));
            return avail_fail(e);
        }
    }
    let now = p.now();
    let mut refs = vec![];
    for s in &stays {
        let r = util::new_ref("WI");
        let _ = p
            .avail()
            .record_stay(&r, &property, s, "walk-in", now, None, None, None);
        p.log(&format!(
            "open {property}: walk-in {} {}..{} ok, ref {r}",
            s.room_type,
            fmt_date(s.from),
            fmt_date(s.to)
        ));
        refs.push(r);
    }
    for r in &o.rooms {
        if r.room.len() > 32 || r.status.len() > 32 {
            return fail(StatusCode::BAD_REQUEST, "room and status are short labels");
        }
        if let Err(e) = p
            .avail()
            .set_room_status(&property, &r.room, &r.status, now)
        {
            return avail_fail(e);
        }
        p.log(&format!("open {property}: room {} {}", r.room, r.status));
    }
    Json(json!({"ok": true, "walk_ins": refs})).into_response()
}

#[derive(Deserialize)]
struct FreezeIn {
    #[serde(default)]
    property: Option<String>,
    #[serde(default)]
    space: Option<String>,
    #[serde(default)]
    device: Option<String>,
}

async fn freeze(p: Platform, headers: HeaderMap, f: FreezeIn, on: bool) -> Response {
    let got = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !haystash_core::crypto::ct_eq(got.as_bytes(), p.admin_token().as_bytes()) {
        return fail(StatusCode::FORBIDDEN, "missing or wrong x-admin-token");
    }
    let space = match (&f.space, &f.property) {
        (Some(s), _) => s.clone(),
        (None, Some(prop)) => match p.avail().space_of(prop) {
            Some(s) => s,
            None => return fail(StatusCode::NOT_FOUND, "that property has no space yet"),
        },
        (None, None) => return fail(StatusCode::BAD_REQUEST, "give property or space"),
    };
    let r = if on {
        p.gate().freeze(&space, f.device.as_deref())
    } else {
        p.gate().unfreeze(&space, f.device.as_deref())
    };
    if let Err(e) = r {
        return fail(StatusCode::BAD_REQUEST, e.reason);
    }
    p.log(&format!(
        "{} space {space} device {}",
        if on { "freeze" } else { "unfreeze" },
        f.device.as_deref().unwrap_or("(all)")
    ));
    Json(json!({"space": space, "device": f.device, "frozen": on})).into_response()
}

async fn r_freeze(
    State(p): State<Platform>,
    headers: HeaderMap,
    Json(f): Json<FreezeIn>,
) -> Response {
    freeze(p, headers, f, true).await
}

async fn r_unfreeze(
    State(p): State<Platform>,
    headers: HeaderMap,
    Json(f): Json<FreezeIn>,
) -> Response {
    freeze(p, headers, f, false).await
}
