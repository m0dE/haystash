//! The cold tier through a coordinator (design 01 §3.8, §5.4–§5.7; D3): [`CoordinatorCold`]
//! implements [`ColdStore`] with `haystash_coordinator::client`, and [`GrantDesk`] is the small
//! platform-side service that hands out billing grants and keeps the space's segment index.
//!
//! **Who signs what.** The coordinator takes a segment only from a member key that also signed
//! the manifest, and only with a *billing grant* signed by a platform it knows, naming that key
//! (`types::BillingGrant`). So the device signs the submit with its own device key, and gets its
//! grant from the platform backend: at enrolment, and again whenever the coordinator refuses it.
//! The platform checks, before signing, that the key is an active device of the space on the
//! space's relays and that the request is signed by that key ([`GrantDesk::issue`]).
//!
//! **Where the segment list lives.** The coordinator finds a segment by its blind id
//! (`hash(segment id)`) but cannot list a space's segments, and a wiped device has nothing.
//! Choice: the list is kept twice. The device keeps its own index (`cold-index.json` in its
//! directory: segment, blind id, member-signed manifest per space); and after each submit it
//! reports the blind id to the platform's [`GrantDesk`], which checks with the coordinator that
//! the segment exists and is billed to this platform for this space, then records it. A
//! restoring device (or a recovery kit, with the platform's help) asks the desk for the list and
//! the coordinator (`locate`) for each manifest. The platform learns only blind ids, which the
//! coordinator already knows with the billing id; it can withhold the list (D0 allows a party to
//! withhold), not read anything.
//!
//! **Reading.** `fetch_segment` uses the coordinator client's restore (anchors directly, light
//! nodes through the coordinator, every piece checked against its root, the result against the
//! member-signed segment hash), then compares the result with the manifest the caller checked
//! against the member line.

use crate::clock::Clock;
use crate::cold::{manifest_body, ColdStore};
use crate::error::{DeviceError, Result};
use crate::node::{DeviceNode, Joining};
use async_trait::async_trait;
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use haystash_coordinator::client::{CoordinatorClient, FetchOptions};
use haystash_coordinator::types::{BillingGrant, DeleteSubmit, Residency, SubmitRequest};
use haystash_core::crypto::{key_id, sha256, SigningKey, VerifyKey};
use haystash_core::encoding::{b64, unb64};
use haystash_core::Claim;
use haystash_pieces::{Bytes, Manifest, H32};
use haystash_relay::RelayClient;
use haystash_space::{DeviceId, SpaceId};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The device's own index of what it handed to the cold tier.
pub const INDEX_FILE: &str = "cold-index.json";
/// Kind of the claim a device signs to ask the platform for a grant.
pub const KIND_GRANT_REQUEST: &str = "cold-grant-request";
/// A grant request must be this fresh (by the desk's clock).
pub const GRANT_REQUEST_WINDOW_MS: u64 = 5 * 60_000;

/// The device's clock as the coordinator client's (signed requests carry a time the coordinator
/// checks against its own clock).
struct CoordClock(Arc<dyn Clock>);

impl haystash_coordinator::Clock for CoordClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
}

fn coordinator_client(url: &str, clock: &Arc<dyn Clock>) -> CoordinatorClient {
    CoordinatorClient::new(url).with_clock(Arc::new(CoordClock(clock.clone())))
}

fn cold_err(e: impl std::fmt::Display) -> DeviceError {
    DeviceError::Cold(e.to_string())
}

/// Body of a `cold-grant-request` claim, signed by the device key asking.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GrantRequestBody {
    pub space: String,
    pub at_ms: u64,
}

/// `POST /cold/v1/grant`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GrantIn {
    pub space: String,
    /// The device's signing public key (base64url).
    pub member_key: String,
    /// `cold-grant-request` claim signed by that key.
    pub proof: Claim,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct GrantOut {
    pub grant: Claim,
}

/// `POST /cold/v1/index`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IndexIn {
    pub space: String,
    pub blind_id: H32,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct IndexFile {
    /// space → segment id (b64) → entry.
    spaces: BTreeMap<String, BTreeMap<String, IndexEntry>>,
    /// Blind ids not yet reported to the platform's desk: (space, blind).
    unreported: Vec<(String, H32)>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct IndexEntry {
    blind_id: H32,
    manifest: Claim,
}

struct Reader {
    key: SigningKey,
    grant: Option<Claim>,
}

/// [`ColdStore`] through a coordinator. Give it the device key with [`CoordinatorCold::attach`]
/// (or a reader key and grant with [`CoordinatorCold::set_reader`]) before use.
pub struct CoordinatorCold {
    client: CoordinatorClient,
    platform: Option<String>,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
    reader: Mutex<Option<Reader>>,
    index_path: Mutex<Option<PathBuf>>,
    index: Mutex<IndexFile>,
    /// How long a restore waits for light-node pieces relayed through the coordinator.
    pub fetch_timeout: Duration,
}

impl CoordinatorCold {
    /// `coordinator`: its base URL. `platform`: the platform backend's base URL (the
    /// [`GrantDesk`] routes), where grants come from and where the segment list is kept.
    pub fn new(coordinator: &str, platform: Option<&str>, clock: Arc<dyn Clock>) -> Self {
        CoordinatorCold {
            client: coordinator_client(coordinator, &clock),
            platform: platform.map(|p| p.trim_end_matches('/').to_string()),
            http: haystash_core::tls::http_client_builder()
                .timeout(Duration::from_secs(30))
                .build()
                .expect("http client"),
            clock,
            reader: Mutex::new(None),
            index_path: Mutex::new(None),
            index: Mutex::new(IndexFile::default()),
            fetch_timeout: Duration::from_secs(15),
        }
    }

    /// From a device configuration: `Some` when it names a coordinator.
    pub fn from_config(cfg: &crate::NodeConfig, clock: Arc<dyn Clock>) -> Option<Arc<Self>> {
        cfg.coordinator
            .as_deref()
            .map(|c| Arc::new(Self::new(c, cfg.platform.as_deref(), clock)))
    }

    pub fn client(&self) -> &CoordinatorClient {
        &self.client
    }

    /// Use this device's key (it signs submits and reads) and keep the index in its directory.
    pub fn attach(&self, node: &DeviceNode) -> Result<()> {
        self.use_key(node.member_key(), Some(node.dir()))
    }

    /// The same for a device still joining (needed by `finish_with(.., RestoreFrom::Cold)`).
    pub fn attach_joining(&self, j: &Joining) -> Result<()> {
        self.use_key(j.member_key(), Some(j.dir()))
    }

    fn use_key(&self, key: SigningKey, dir: Option<&Path>) -> Result<()> {
        {
            let mut r = self.reader.lock().unwrap();
            let keep = r
                .as_ref()
                .filter(|r| r.key.public() == key.public())
                .and_then(|r| r.grant.clone());
            *r = Some(Reader { key, grant: keep });
        }
        if let Some(dir) = dir {
            let p = dir.join(INDEX_FILE);
            if let Ok(b) = std::fs::read(&p) {
                let loaded: IndexFile = serde_json::from_slice(&b)?;
                let mut idx = self.index.lock().unwrap();
                for (s, m) in loaded.spaces {
                    idx.spaces.entry(s).or_default().extend(m);
                }
                idx.unreported.extend(loaded.unreported);
            }
            *self.index_path.lock().unwrap() = Some(p);
        }
        Ok(())
    }

    /// Read (and write) with any key the platform granted for the space: a recovery kit's
    /// reader, a support tool. No index file.
    pub fn set_reader(&self, key: SigningKey, grant: Option<Claim>) {
        *self.reader.lock().unwrap() = Some(Reader { key, grant });
    }

    /// Use this grant (signed by the platform for this device's key).
    pub fn set_grant(&self, grant: Claim) -> Result<()> {
        let mut r = self.reader.lock().unwrap();
        let r = r
            .as_mut()
            .ok_or_else(|| cold_err("no key yet: attach the device first"))?;
        r.grant = Some(grant);
        Ok(())
    }

    pub fn grant(&self) -> Option<Claim> {
        self.reader.lock().unwrap().as_ref()?.grant.clone()
    }

    fn key(&self) -> Result<SigningKey> {
        self.reader
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.key.clone())
            .ok_or_else(|| cold_err("no key yet: attach the device first"))
    }

    /// The grant for `space`: the one held, else a new one from the platform.
    pub async fn ensure_grant(&self, space: &str) -> Result<Claim> {
        if let Some(g) = self.grant() {
            return Ok(g);
        }
        self.fetch_grant(space).await
    }

    /// Ask the platform's desk for a grant for this key (at enrolment, or after a refusal).
    pub async fn fetch_grant(&self, space: &str) -> Result<Claim> {
        let platform = self
            .platform
            .clone()
            .ok_or_else(|| cold_err("no grant and no platform to ask for one"))?;
        let key = self.key()?;
        let proof = Claim::sign(
            &key,
            KIND_GRANT_REQUEST,
            &GrantRequestBody {
                space: space.into(),
                at_ms: self.clock.now_ms(),
            },
        );
        let body = GrantIn {
            space: space.into(),
            member_key: b64(key.public()),
            proof,
        };
        let r = self
            .http
            .post(format!("{platform}/cold/v1/grant"))
            .json(&body)
            .send()
            .await
            .map_err(cold_err)?;
        if !r.status().is_success() {
            let s = r.status();
            let t = r.text().await.unwrap_or_default();
            return Err(cold_err(format!("platform refused a grant ({s}): {t}")));
        }
        let out: GrantOut = r.json().await.map_err(cold_err)?;
        self.set_grant(out.grant.clone())?;
        Ok(out.grant)
    }

    fn save_index(&self) {
        let path = self.index_path.lock().unwrap().clone();
        if let Some(p) = path {
            let bytes = serde_json::to_vec(&*self.index.lock().unwrap()).unwrap_or_default();
            let _ = crate::vault::write_private(&p, &bytes);
        }
    }

    async fn report(&self, space: &str, blind: &H32) -> Result<()> {
        let Some(platform) = &self.platform else {
            return Ok(());
        };
        let r = self
            .http
            .post(format!("{platform}/cold/v1/index"))
            .json(&IndexIn {
                space: space.into(),
                blind_id: *blind,
            })
            .send()
            .await
            .map_err(cold_err)?;
        if !r.status().is_success() {
            return Err(cold_err(format!("platform index refused ({})", r.status())));
        }
        Ok(())
    }

    /// Report what the platform has not heard of yet (after an outage).
    async fn report_pending(&self) {
        let pending = std::mem::take(&mut self.index.lock().unwrap().unreported);
        let mut left = vec![];
        for (s, b) in pending {
            if self.report(&s, &b).await.is_err() {
                left.push((s, b));
            }
        }
        self.index.lock().unwrap().unreported.extend(left);
        self.save_index();
    }

    /// Blind ids of a space's segments as the platform's desk lists them.
    pub async fn listed(&self, space: &str) -> Result<Vec<H32>> {
        let Some(platform) = &self.platform else {
            return Ok(vec![]);
        };
        let r = self
            .http
            .get(format!("{platform}/cold/v1/index/{space}"))
            .send()
            .await
            .map_err(cold_err)?;
        if !r.status().is_success() {
            return Err(cold_err(format!("platform index ({})", r.status())));
        }
        r.json().await.map_err(cold_err)
    }

    /// The segment's blind id for every segment this store has handed over for `space`.
    pub fn known(&self, space: &str) -> Vec<H32> {
        self.index
            .lock()
            .unwrap()
            .spaces
            .get(space)
            .map(|m| m.values().map(|e| e.blind_id).collect())
            .unwrap_or_default()
    }

    async fn submit(&self, req: &SubmitRequest, key: &SigningKey) -> Result<()> {
        self.client
            .submit_segment(key, req)
            .await
            .map(|_| ())
            .map_err(cold_err)
    }
}

#[async_trait]
impl ColdStore for CoordinatorCold {
    async fn placement_epoch(&self) -> Result<u64> {
        Ok(self.client.info().await.map_err(cold_err)?.epoch)
    }

    async fn store_segment(&self, space: &str, sealed: &[u8], manifest: &Claim) -> Result<()> {
        let body = manifest_body(manifest)?;
        if body.space != space {
            return Err(cold_err("manifest is for another space"));
        }
        let key = self.key()?;
        let grant = self.ensure_grant(space).await?;
        let mut req = SubmitRequest {
            grant,
            manifest: manifest.clone(),
            member_key: Bytes(key.public().to_vec()),
            sealed: Bytes(sealed.to_vec()),
            residency: Residency::default(),
        };
        if let Err(e) = self.submit(&req, &key).await {
            // A refused grant (another key's, or revoked by the platform): ask once more.
            if self.platform.is_none() {
                return Err(e);
            }
            req.grant = self.fetch_grant(space).await?;
            self.submit(&req, &key).await?;
        }
        let blind = body.blind_id();
        {
            let mut idx = self.index.lock().unwrap();
            idx.spaces.entry(space.into()).or_default().insert(
                body.segment.to_b64(),
                IndexEntry {
                    blind_id: blind,
                    manifest: manifest.clone(),
                },
            );
            idx.unreported.push((space.into(), blind));
        }
        self.report_pending().await;
        Ok(())
    }

    async fn manifests(&self, space: &str) -> Result<Vec<Claim>> {
        self.report_pending().await;
        let mut out: BTreeMap<String, Claim> = self
            .index
            .lock()
            .unwrap()
            .spaces
            .get(space)
            .map(|m| {
                m.values()
                    .map(|e| (e.blind_id.to_b64(), e.manifest.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let listed = self.listed(space).await?;
        if listed.iter().any(|b| !out.contains_key(&b.to_b64())) {
            let key = self.key()?;
            let grant = self.ensure_grant(space).await.ok();
            for b in listed {
                if out.contains_key(&b.to_b64()) {
                    continue;
                }
                match self.client.locate(&key, &b, grant.clone()).await {
                    Ok(loc) => {
                        out.insert(b.to_b64(), loc.manifest);
                    }
                    // Deleted since it was listed (gc): nothing to restore from it.
                    Err(e) if e.status() == Some(404) => {}
                    Err(e) => return Err(cold_err(e)),
                }
            }
        }
        Ok(out.into_values().collect())
    }

    async fn fetch_segment(&self, manifest: &Manifest) -> Result<Vec<u8>> {
        let key = self.key()?;
        let grant = self.ensure_grant(&manifest.space).await.ok();
        let opts = FetchOptions {
            grant,
            timeout: self.fetch_timeout,
            ..FetchOptions::default()
        };
        let bytes = self
            .client
            .fetch_segment(&key, &manifest.blind_id(), &opts)
            .await
            .map_err(cold_err)?;
        if H32(sha256(&bytes)) != manifest.segment_hash || bytes.len() as u64 != manifest.size {
            return Err(cold_err("rebuilt segment does not match the manifest"));
        }
        Ok(bytes)
    }

    async fn delete_segment(&self, space: &str, segment: &H32, gc: &Claim) -> Result<()> {
        if gc.kind != haystash_space::snapshot::KIND_GC {
            return Err(cold_err("not a gc claim"));
        }
        let key = self.key()?;
        let grant = self.ensure_grant(space).await.ok();
        self.client
            .delete(
                &key,
                &DeleteSubmit {
                    request: gc.clone(),
                    member_key: Bytes(key.public().to_vec()),
                    grant,
                },
            )
            .await
            .map_err(cold_err)?;
        if let Some(m) = self.index.lock().unwrap().spaces.get_mut(space) {
            m.remove(&segment.to_b64());
        }
        self.save_index();
        Ok(())
    }
}

// ---- the platform's side ------------------------------------------------------------------------

/// The platform backend's half of the cold tier: signs billing grants for active member devices
/// and keeps each space's list of blind ids. It reads the member list from the space's relays
/// (public route) and segment status from the coordinator; it never sees a segment's bytes.
#[derive(Clone)]
pub struct GrantDesk {
    inner: Arc<DeskInner>,
}

struct DeskInner {
    platform: String,
    key: SigningKey,
    relays: Vec<String>,
    coordinator: CoordinatorClient,
    clock: Arc<dyn Clock>,
    db: Mutex<Connection>,
}

/// A refusal: `{error}` with a status.
#[derive(Debug)]
pub struct DeskError(pub StatusCode, pub String);

impl IntoResponse for DeskError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({"error": self.1}))).into_response()
    }
}

fn refuse<T>(s: StatusCode, m: impl Into<String>) -> std::result::Result<T, DeskError> {
    Err(DeskError(s, m.into()))
}

impl GrantDesk {
    /// `platform`: the platform's id at the coordinator; `key`: its vouching key (the one the
    /// coordinator knows for that platform). The index is kept in the SQLite file at `path`
    /// (in memory if `None`).
    pub fn new(
        platform: &str,
        key: SigningKey,
        relays: Vec<String>,
        coordinator: &str,
        clock: Arc<dyn Clock>,
        path: Option<&Path>,
    ) -> Result<Self> {
        let conn = match path {
            Some(p) => Connection::open(p),
            None => Connection::open_in_memory(),
        }
        .map_err(cold_err)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cold_index (space TEXT NOT NULL, blind TEXT NOT NULL,
                at_ms INTEGER NOT NULL, PRIMARY KEY (space, blind));",
        )
        .map_err(cold_err)?;
        Ok(GrantDesk {
            inner: Arc::new(DeskInner {
                platform: platform.into(),
                key,
                relays,
                coordinator: coordinator_client(coordinator, &clock),
                clock,
                db: Mutex::new(conn),
            }),
        })
    }

    pub fn platform(&self) -> &str {
        &self.inner.platform
    }

    /// A grant for `member` (a device key id) on `space`, billed as `platform/space`. The
    /// space's own site is its id, so its own light nodes (if any) never hold its pieces.
    pub fn grant_for_key_id(&self, space: &str, member: &str) -> Claim {
        BillingGrant {
            platform: self.inner.platform.clone(),
            billing_id: space.into(),
            space: space.into(),
            member: member.into(),
            site: Some(space.into()),
        }
        .sign(&self.inner.key)
    }

    /// Check a grant request and sign the grant: the proof is signed by `member_key`, is for
    /// this space and fresh, and the key is an active device of the space on its relays.
    pub async fn issue(&self, g: &GrantIn) -> std::result::Result<Claim, DeskError> {
        let pubk = unb64(&g.member_key)
            .map_err(|_| DeskError(StatusCode::BAD_REQUEST, "member_key".into()))?;
        let vk = VerifyKey::from_bytes(&pubk)
            .map_err(|_| DeskError(StatusCode::BAD_REQUEST, "member_key".into()))?;
        let body: GrantRequestBody = g
            .proof
            .open(KIND_GRANT_REQUEST, &vk)
            .map_err(|_| DeskError(StatusCode::FORBIDDEN, "proof not signed by that key".into()))?;
        let now = self.inner.clock.now_ms();
        if body.space != g.space || body.at_ms.abs_diff(now) > GRANT_REQUEST_WINDOW_MS {
            return refuse(StatusCode::FORBIDDEN, "stale or misdirected request");
        }
        let space = SpaceId(g.space.clone());
        let mut view = None;
        for r in &self.inner.relays {
            if let Ok(v) = RelayClient::new(r).view(&space).await {
                view = Some(v);
                break;
            }
        }
        let Some(view) = view else {
            return refuse(StatusCode::SERVICE_UNAVAILABLE, "no relay reachable");
        };
        let id = DeviceId::of_key(&pubk);
        match view.device(&id) {
            Some(d) if d.is_active() && d.key.public() == pubk.as_slice() => {}
            _ => return refuse(StatusCode::FORBIDDEN, "not an active device of this space"),
        }
        Ok(self.grant_for_key_id(&g.space, &key_id(&pubk)))
    }

    /// Record a segment in a space's list, once the coordinator confirms it holds it for this
    /// platform (the platform's own key may locate only segments billed to it) and its signed
    /// manifest names this space.
    pub async fn record(&self, i: &IndexIn) -> std::result::Result<(), DeskError> {
        let loc = self
            .inner
            .coordinator
            .locate(&self.inner.key, &i.blind_id, None)
            .await
            .map_err(|e| DeskError(StatusCode::FORBIDDEN, e.to_string()))?;
        let m = manifest_body(&loc.manifest)
            .map_err(|e| DeskError(StatusCode::BAD_REQUEST, e.to_string()))?;
        if m.space != i.space || m.blind_id() != i.blind_id {
            return refuse(StatusCode::FORBIDDEN, "not this space's segment");
        }
        self.inner
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO cold_index (space, blind, at_ms) VALUES (?1, ?2, ?3)",
                params![
                    i.space,
                    i.blind_id.to_b64(),
                    self.inner.clock.now_ms() as i64
                ],
            )
            .map_err(|e| DeskError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok(())
    }

    /// A space's blind ids.
    pub fn list(&self, space: &str) -> Vec<H32> {
        let db = self.inner.db.lock().unwrap();
        let Ok(mut st) = db.prepare("SELECT blind FROM cold_index WHERE space = ?1 ORDER BY at_ms")
        else {
            return vec![];
        };
        st.query_map(params![space], |r| r.get::<_, String>(0))
            .map(|rows| {
                rows.flatten()
                    .filter_map(|b| H32::from_b64(&b).ok())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `POST /cold/v1/grant`, `POST /cold/v1/index`, `GET /cold/v1/index/{space}`.
    pub fn router(self) -> Router {
        Router::new()
            .route("/cold/v1/grant", post(r_grant))
            .route("/cold/v1/index", post(r_index))
            .route("/cold/v1/index/:space", get(r_list))
            .with_state(self)
    }
}

async fn r_grant(
    State(d): State<GrantDesk>,
    Json(g): Json<GrantIn>,
) -> std::result::Result<Json<GrantOut>, DeskError> {
    Ok(Json(GrantOut {
        grant: d.issue(&g).await?,
    }))
}

async fn r_index(
    State(d): State<GrantDesk>,
    Json(i): Json<IndexIn>,
) -> std::result::Result<Json<serde_json::Value>, DeskError> {
    d.record(&i).await?;
    Ok(Json(serde_json::json!({"recorded": true})))
}

async fn r_list(State(d): State<GrantDesk>, AxPath(space): AxPath<String>) -> Json<Vec<H32>> {
    Json(d.list(&space))
}
