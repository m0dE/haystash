//! The coordinator: registry, intake and placement, light-node work queues, restore and relay,
//! deletion. Epoch work (audits, losses, repair, metering) is in `tick.rs`.
//!
//! It only ever handles sealed bytes, piece roots and blind ids (D0). State is SQLite plus two
//! file directories: `outbox/` (pieces waiting for a light node to pull them) and `cache/`
//! (pieces pulled from light nodes for a restore or a repair).

use crate::config::CoordinatorConfig;
use crate::error::{bad, Error, Result};
use crate::types::*;
use haystash_core::crypto::{key_id, SigningKey, VerifyKey};
use haystash_core::encoding::unb64;
use haystash_core::Claim;
use haystash_ledger::ledger::Ledger;
use haystash_ledger::pricing::{PriceBook, PriceSchedule};
use haystash_ledger::{Params, PlatformId, Timestamp};
use haystash_node::auth::{verify_request, ReplayGuard};
use haystash_node::client::AnchorClient;
use haystash_node::clock::SharedClock;
use haystash_node::core::load_or_create_identity;
use haystash_node::wire::*;
use haystash_pieces::coding::{cut, Code};
use haystash_pieces::deletion::{missing_receipts, open_receipt, DeletionReceipt};
use haystash_pieces::hash::{claim_hash, dhash, sha256};
use haystash_pieces::manifest::Manifest;
use haystash_pieces::placement::{
    check_caps, place, Placement, PlacementRequest, UnderSpreadPolicy,
};
use haystash_pieces::recut::SegmentState;
use haystash_pieces::registry::{
    verify_node, ListEntry, NodeKind, NodeList, NodeRecord, NodeStatus, DEFAULT_RELEASE_SLOTS,
};
use haystash_pieces::repair::{classify, RepairParams};
use haystash_pieces::{Bytes, PieceDescriptor, H32};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SCHEMA: &str = "
PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS groups (id TEXT PRIMARY KEY, kind TEXT NOT NULL, key BLOB NOT NULL,
  opened_ms INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS nodes (id TEXT PRIMARY KEY, record TEXT NOT NULL, key BLOB NOT NULL,
  kind TEXT NOT NULL, grp TEXT NOT NULL, url TEXT, status TEXT NOT NULL,
  since_epoch INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL, full INTEGER NOT NULL DEFAULT 0,
  report TEXT, missed_since_ms INTEGER);
CREATE TABLE IF NOT EXISTS lists (epoch INTEGER PRIMARY KEY, list TEXT NOT NULL, head TEXT NOT NULL,
  beacon_claim TEXT NOT NULL, beacon TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS segments (id TEXT PRIMARY KEY, blind TEXT NOT NULL UNIQUE,
  space TEXT NOT NULL, platform TEXT NOT NULL, billing TEXT NOT NULL, member_key BLOB NOT NULL,
  manifest TEXT NOT NULL, state TEXT NOT NULL, req TEXT NOT NULL, placement TEXT NOT NULL,
  created_epoch INTEGER NOT NULL, last_repair_epoch INTEGER NOT NULL DEFAULT -1,
  deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS pieces (segment TEXT NOT NULL, idx INTEGER NOT NULL, node TEXT,
  state TEXT NOT NULL, PRIMARY KEY (segment, idx));
CREATE TABLE IF NOT EXISTS outbox (node TEXT NOT NULL, segment TEXT NOT NULL, idx INTEGER NOT NULL,
  order_claim TEXT NOT NULL, PRIMARY KEY (node, segment, idx));
CREATE TABLE IF NOT EXISTS challenges (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
  node TEXT NOT NULL, segment TEXT NOT NULL, idx INTEGER NOT NULL, challenge TEXT NOT NULL,
  order_claim TEXT NOT NULL, issued_ms INTEGER NOT NULL, outcome TEXT);
CREATE TABLE IF NOT EXISTS faults (id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER NOT NULL,
  node TEXT NOT NULL, blind TEXT NOT NULL, idx INTEGER NOT NULL, provable INTEGER NOT NULL,
  evidence TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fetches (blind TEXT NOT NULL, idx INTEGER NOT NULL, node TEXT NOT NULL,
  epoch INTEGER NOT NULL, PRIMARY KEY (blind, idx));
CREATE TABLE IF NOT EXISTS cache (blind TEXT NOT NULL, idx INTEGER NOT NULL, epoch INTEGER NOT NULL,
  PRIMARY KEY (blind, idx));
CREATE TABLE IF NOT EXISTS deletions (request TEXT PRIMARY KEY, claim TEXT NOT NULL,
  segments TEXT NOT NULL, expected TEXT NOT NULL, created_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS deletion_tasks (request TEXT NOT NULL, node TEXT NOT NULL,
  order_claim TEXT NOT NULL, receipt TEXT, PRIMARY KEY (request, node));
CREATE TABLE IF NOT EXISTS recuts (segment TEXT NOT NULL, seq INTEGER NOT NULL, signed TEXT NOT NULL,
  PRIMARY KEY (segment, seq));
CREATE TABLE IF NOT EXISTS traffic (epoch INTEGER NOT NULL, space TEXT NOT NULL,
  kind TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY (epoch, space, kind));
CREATE TABLE IF NOT EXISTS settlements (epoch INTEGER PRIMARY KEY, record TEXT NOT NULL);
";

/// A signed request as received: the auth header's claim and the raw body, not yet checked.
/// Build it with [`Coordinator::signed`]; [`Signed::verify`] checks the signature against the
/// key the route requires, the route, the body, that it is addressed to this coordinator, that
/// its clock is within the freshness window, and that it was not seen before.
pub struct Signed {
    pub claim: Claim,
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    to: String,
    now_ms: u64,
    guard: Arc<ReplayGuard>,
    /// Set once the request passed: a second `verify` of the same request (by another check in
    /// the same handler) must not count as a replay.
    accepted: std::sync::atomic::AtomicBool,
}

impl Signed {
    pub fn signer(&self) -> &str {
        &self.claim.signer
    }
    pub fn verify(&self, key: &VerifyKey) -> Result<()> {
        use std::sync::atomic::Ordering;
        let a = verify_request(
            &self.claim,
            key,
            &self.to,
            &self.method,
            &self.path,
            &self.body,
        )
        .map_err(Error::Unauthorized)?;
        if self.accepted.load(Ordering::SeqCst) {
            return Ok(());
        }
        self.guard
            .check(&self.claim.signer, &a, self.now_ms)
            .map_err(Error::Unauthorized)?;
        self.accepted.store(true, Ordering::SeqCst);
        Ok(())
    }
}

pub(crate) struct NodeRow {
    pub id: String,
    pub record: NodeRecord,
    pub key: Vec<u8>,
    pub kind: NodeKind,
    pub group: String,
    pub url: Option<String>,
    pub status: String,
    pub since_epoch: u64,
    pub last_seen_ms: u64,
    pub full: bool,
    pub report: Option<NodeStatusReport>,
    /// Since when the node has left audits unanswered (timed out or refused) without passing
    /// one. Cleared by a passed audit.
    pub missed_since_ms: Option<u64>,
}

impl NodeRow {
    pub fn vk(&self) -> Result<VerifyKey> {
        Ok(VerifyKey::from_bytes(&self.key)?)
    }
    pub fn lost(&self) -> bool {
        self.status == "lost"
    }
}

pub(crate) struct SegRow {
    pub id: H32,
    pub blind: H32,
    pub space: String,
    pub platform: String,
    pub billing: String,
    pub member_key: Vec<u8>,
    pub manifest: Claim,
    pub state: SegmentState,
    pub req: PlacementRequest,
    pub placement: Placement,
    pub last_repair_epoch: i64,
    pub deleted: bool,
}

impl SegRow {
    pub fn descriptor(&self, index: u16) -> Option<PieceDescriptor> {
        Some(PieceDescriptor {
            blind_id: self.blind,
            index,
            root: *self.state.roots.get(index as usize)?,
            piece_size: self.state.piece_size,
        })
    }
    /// The ledger's space id: billing ids are unique per platform only.
    pub fn space_key(&self) -> String {
        format!("{}/{}", self.platform, self.billing)
    }
}

pub(crate) fn kind_str(k: NodeKind) -> &'static str {
    match k {
        NodeKind::Light => "light",
        NodeKind::Anchor => "anchor",
        NodeKind::Relay => "relay",
    }
}

fn parse_kind(s: &str) -> NodeKind {
    match s {
        "light" => NodeKind::Light,
        "relay" => NodeKind::Relay,
        _ => NodeKind::Anchor,
    }
}

pub(crate) fn h(s: &str) -> Result<H32> {
    H32::from_b64(s).map_err(|_| Error::Internal("bad hash in store".into()))
}

pub(crate) struct Inner {
    pub cfg: CoordinatorConfig,
    pub dir: PathBuf,
    pub key: SigningKey,
    pub vk: VerifyKey,
    pub clock: SharedClock,
    pub db: Mutex<Connection>,
    pub http: reqwest::Client,
    pub genesis_ms: u64,
    pub ledger: Mutex<Ledger>,
    pub book: PriceBook,
    pub tick_lock: tokio::sync::Mutex<()>,
    /// Signed requests seen within the freshness window (replay protection).
    pub guard: Arc<ReplayGuard>,
}

/// The coordinator. Cheap to clone; all clones share state.
#[derive(Clone)]
pub struct Coordinator {
    pub(crate) inner: Arc<Inner>,
}

impl Coordinator {
    /// Open (or create) a coordinator in `dir`. State survives a restart.
    pub fn open(dir: &Path, cfg: CoordinatorConfig, clock: SharedClock) -> Result<Coordinator> {
        std::fs::create_dir_all(dir.join("outbox"))?;
        std::fs::create_dir_all(dir.join("cache"))?;
        let key = match cfg.key_seed {
            Some(s) => SigningKey::from_seed(&s),
            None => load_or_create_identity(&dir.join("coordinator.key"))?,
        };
        let vk = VerifyKey::from_bytes(key.public())?;
        let db = Connection::open(dir.join("coordinator.sqlite"))?;
        db.execute_batch(SCHEMA)?;
        // Databases made before `missed_since_ms` existed: add it (fails harmlessly if there).
        let _ = db.execute("ALTER TABLE nodes ADD COLUMN missed_since_ms INTEGER", []);
        let now = clock.now_ms();
        let genesis_ms = match meta_get(&db, "genesis_ms")? {
            Some(g) => g
                .parse()
                .map_err(|_| Error::Internal("bad genesis".into()))?,
            None => {
                let g = cfg.genesis_ms.unwrap_or(now - now % cfg.epoch_ms.max(1));
                meta_set(&db, "genesis_ms", &g.to_string())?;
                g
            }
        };
        let ledger = replay_ledger(&db, &cfg)?;
        let book = PriceBook::new(PriceSchedule::new(
            cfg.price_list.clone(),
            Timestamp(genesis_ms / 1000),
        )?);
        let http = haystash_core::tls::http_client_builder()
            .timeout(Duration::from_millis(cfg.anchor_timeout_ms))
            .build()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let guard = Arc::new(ReplayGuard::new(cfg.request_window_ms));
        let c = Coordinator {
            inner: Arc::new(Inner {
                cfg,
                dir: dir.into(),
                key,
                vk,
                clock,
                db: Mutex::new(db),
                http,
                genesis_ms,
                ledger: Mutex::new(ledger),
                book,
                tick_lock: tokio::sync::Mutex::new(()),
                guard,
            }),
        };
        let has_last = meta_get(&c.db(), "last_epoch")?.is_some();
        if !has_last {
            let e = c.epoch();
            c.publish_list(e)?;
            meta_set(&c.db(), "last_epoch", &e.to_string())?;
        }
        Ok(c)
    }

    pub(crate) fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.inner.db.lock().unwrap()
    }

    /// A signed request as received, to be checked by [`Signed::verify`] against the key the
    /// route requires. It must be addressed to this coordinator's key id.
    pub fn signed(&self, claim: Claim, method: &str, path: &str, body: Vec<u8>) -> Signed {
        Signed {
            claim,
            method: method.into(),
            path: path.into(),
            body,
            to: self.key_id(),
            now_ms: self.now_ms(),
            guard: self.inner.guard.clone(),
            accepted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// A client for anchor `node` at `url`, its order requests signed by this coordinator.
    pub(crate) fn anchor(&self, url: &str, node: &str) -> AnchorClient {
        AnchorClient::with_http(url, self.inner.http.clone()).with_auth(
            self.inner.key.clone(),
            self.inner.clock.clone(),
            node,
        )
    }
    pub fn config(&self) -> &CoordinatorConfig {
        &self.inner.cfg
    }
    pub fn key_id(&self) -> String {
        self.inner.vk.id()
    }
    pub fn public_key(&self) -> &[u8] {
        self.inner.key.public()
    }
    pub fn now_ms(&self) -> u64 {
        self.inner.clock.now_ms()
    }
    pub fn epoch_of(&self, ms: u64) -> u64 {
        ms.saturating_sub(self.inner.genesis_ms) / self.inner.cfg.epoch_ms.max(1)
    }
    /// The current epoch by the clock.
    pub fn epoch(&self) -> u64 {
        self.epoch_of(self.now_ms())
    }
    pub fn epoch_start_ms(&self, e: u64) -> u64 {
        self.inner.genesis_ms + e * self.inner.cfg.epoch_ms
    }
    /// The last epoch whose list was published (advanced by `tick`).
    pub fn published_epoch(&self) -> u64 {
        meta_get(&self.db(), "last_epoch")
            .ok()
            .flatten()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }

    pub fn info(&self) -> CoordinatorInfo {
        CoordinatorInfo {
            coordinator: self.key_id(),
            public_key: Bytes(self.public_key().to_vec()),
            coordinator_id: self.inner.cfg.coordinator_id.clone(),
            region: self.inner.cfg.region.clone(),
            epoch: self.published_epoch(),
            epoch_ms: self.inner.cfg.epoch_ms,
            genesis_ms: self.inner.genesis_ms,
            release_slots: DEFAULT_RELEASE_SLOTS,
        }
    }

    pub fn cell(&self) -> String {
        format!("{}-0", self.inner.cfg.region)
    }

    pub(crate) fn path_outbox(&self, seg: &H32, idx: u16) -> PathBuf {
        self.inner
            .dir
            .join("outbox")
            .join(format!("{}.{idx}", seg.to_b64()))
    }
    pub(crate) fn path_cache(&self, blind: &H32, idx: u16) -> PathBuf {
        self.inner
            .dir
            .join("cache")
            .join(format!("{}.{idx}", blind.to_b64()))
    }

    /// A copy of the ledger (credits, debt, settled charges).
    pub fn ledger(&self) -> Ledger {
        self.inner.ledger.lock().unwrap().clone()
    }

    // ---- Groups and nodes ------------------------------------------------------------------

    /// Register a platform or operator and the key that vouches for its nodes. Platforms get a
    /// ledger account.
    pub fn add_group(&self, g: &AddGroup) -> Result<()> {
        VerifyKey::from_bytes(&g.key.0).map_err(|_| Error::BadRequest("bad group key".into()))?;
        let kind = match g.kind {
            GroupKind::Platform => "platform",
            GroupKind::Operator => "operator",
        };
        let now = self.now_ms();
        self.db().execute(
            "INSERT INTO groups (id, kind, key, opened_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET kind = ?2, key = ?3",
            params![g.id, kind, g.key.0, now as i64],
        )?;
        if g.kind == GroupKind::Platform {
            let mut l = self.inner.ledger.lock().unwrap();
            let p = PlatformId::new(&g.id);
            if l.platform(&p).is_none() {
                l.open_platform(p, Timestamp(now / 1000), self.inner.cfg.payment_terms_days)?;
            }
        }
        Ok(())
    }

    pub(crate) fn group_key(&self, id: &str, kind: &str) -> Result<VerifyKey> {
        let k: Option<Vec<u8>> = self
            .db()
            .query_row(
                "SELECT key FROM groups WHERE id = ?1 AND kind = ?2",
                params![id, kind],
                |r| r.get(0),
            )
            .optional()?;
        let k = k.ok_or_else(|| Error::Forbidden(format!("unknown {kind} {id}")))?;
        Ok(VerifyKey::from_bytes(&k)?)
    }

    /// Admit a node: its own signed record plus a vouch from its platform (light) or operator
    /// (anchor). It enters the list of the next epoch.
    ///
    /// The request must be signed by the node's own key (the one in its record): the address
    /// (`url`) is covered by no other signature, and whoever could change it would receive the
    /// node's orders and serve its readers.
    pub fn register(&self, s: &Signed, req: &RegisterRequest) -> Result<RegisterReply> {
        if req.record.body.len() > 64 * 1024 {
            return bad("node record too large");
        }
        if let Some(u) = &req.url {
            check_anchor_url(u)?;
        }
        let body = unb64(&req.record.body).map_err(|_| Error::BadRequest("bad record".into()))?;
        let unverified: NodeRecord =
            serde_json::from_slice(&body).map_err(|_| Error::BadRequest("bad record".into()))?;
        let (gkind, group) = match unverified.kind {
            NodeKind::Light => ("platform", unverified.platform.clone()),
            NodeKind::Anchor => ("operator", unverified.operator.clone()),
            NodeKind::Relay => return bad("relays do not hold cold pieces"),
        };
        let group = group.ok_or_else(|| Error::BadRequest("record names no group".into()))?;
        let voucher = self.group_key(&group, gkind)?;
        let rec = verify_node(&req.record, &req.vouch, &voucher, DEFAULT_RELEASE_SLOTS)
            .map_err(|e| Error::Forbidden(format!("node not admitted: {e}")))?;
        s.verify(&VerifyKey::from_bytes(&rec.sign_key.0)?)?;
        if rec.kind == NodeKind::Anchor && req.url.is_none() {
            return bad("an anchor must give its URL");
        }
        if rec.kind == NodeKind::Light && req.url.is_some() {
            return bad("a light node has no listening address");
        }
        let next = self.epoch() + 1;
        let db = self.db();
        let since: Option<i64> = db
            .query_row(
                "SELECT since_epoch FROM nodes WHERE id = ?1",
                params![rec.node],
                |r| r.get(0),
            )
            .optional()?;
        let since = since.map(|s| s as u64).unwrap_or(next);
        db.execute(
            "INSERT INTO nodes (id, record, key, kind, grp, url, status, since_epoch, last_seen_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', ?7, ?8)
             ON CONFLICT(id) DO UPDATE SET record = ?2, url = ?6, last_seen_ms = ?8,
               status = CASE WHEN status = 'lost' THEN 'lost' ELSE 'active' END",
            params![
                rec.node,
                serde_json::to_string(&rec)?,
                rec.sign_key.0,
                kind_str(rec.kind),
                group,
                req.url,
                since as i64,
                self.now_ms() as i64
            ],
        )?;
        Ok(RegisterReply {
            node: rec.node,
            active_from_epoch: since,
        })
    }

    fn row_to_node(r: &rusqlite::Row) -> rusqlite::Result<NodeRow> {
        let record: String = r.get(1)?;
        let report: Option<String> = r.get(10)?;
        Ok(NodeRow {
            id: r.get(0)?,
            record: serde_json::from_str(&record).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, e.into())
            })?,
            key: r.get(2)?,
            kind: parse_kind(&r.get::<_, String>(3)?),
            group: r.get(4)?,
            url: r.get(5)?,
            status: r.get(6)?,
            since_epoch: r.get::<_, i64>(7)? as u64,
            last_seen_ms: r.get::<_, i64>(8)? as u64,
            full: r.get::<_, i64>(9)? != 0,
            report: report.and_then(|s| serde_json::from_str(&s).ok()),
            missed_since_ms: r.get::<_, Option<i64>>(11)?.map(|v| v as u64),
        })
    }

    const NODE_COLS: &'static str =
        "id, record, key, kind, grp, url, status, since_epoch, last_seen_ms, full, report,
         missed_since_ms";

    pub(crate) fn node(&self, id: &str) -> Result<Option<NodeRow>> {
        Ok(self
            .db()
            .query_row(
                &format!("SELECT {} FROM nodes WHERE id = ?1", Self::NODE_COLS),
                params![id],
                Self::row_to_node,
            )
            .optional()?)
    }

    pub(crate) fn all_nodes(&self) -> Result<Vec<NodeRow>> {
        let db = self.db();
        let mut st = db.prepare(&format!(
            "SELECT {} FROM nodes ORDER BY id",
            Self::NODE_COLS
        ))?;
        let v = st
            .query_map([], Self::row_to_node)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub fn nodes(&self) -> Result<Vec<NodeInfo>> {
        let counts: BTreeMap<String, u64> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT node, COUNT(*) FROM pieces WHERE node IS NOT NULL
                 AND state IN ('ok','offline','pending') GROUP BY node",
            )?;
            let v = st
                .query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
                })?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            v
        };
        Ok(self
            .all_nodes()?
            .into_iter()
            .map(|n| NodeInfo {
                pieces: counts.get(&n.id).copied().unwrap_or(0),
                version: n.report.as_ref().map(|r| r.version.clone()),
                node: n.id,
                kind: n.kind,
                group: n.group,
                url: n.url,
                status: n.status,
                since_epoch: n.since_epoch,
                last_seen_ms: n.last_seen_ms,
                full: n.full,
            })
            .collect())
    }

    /// Mark one node lost now (and every piece it holds).
    pub(crate) fn mark_lost(&self, id: &str) -> Result<()> {
        let db = self.db();
        db.execute(
            "UPDATE nodes SET status = 'lost' WHERE id = ?1",
            params![id],
        )?;
        db.execute(
            "UPDATE pieces SET state = 'lost' WHERE node = ?1 AND state IN ('ok','offline','pending')",
            params![id],
        )?;
        let segs: Vec<(String, i64)> = {
            let mut st = db.prepare("SELECT segment, idx FROM outbox WHERE node = ?1")?;
            let v = st
                .query_map(params![id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        for (s, i) in segs {
            if let Ok(s) = h(&s) {
                let _ = std::fs::remove_file(self.path_outbox(&s, i as u16));
            }
        }
        db.execute("DELETE FROM outbox WHERE node = ?1", params![id])?;
        db.execute("DELETE FROM fetches WHERE node = ?1", params![id])?;
        Ok(())
    }

    /// Admin: a whole platform or operator is gone. Every node of the group is marked lost at
    /// once, so repair starts at the next tick instead of after each node's timeout.
    pub fn mark_group_lost(&self, group: &str) -> Result<Vec<String>> {
        let ids: Vec<String> = {
            let db = self.db();
            let mut st = db.prepare("SELECT id FROM nodes WHERE grp = ?1 AND status != 'lost'")?;
            let v = st
                .query_map(params![group], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            v
        };
        for id in &ids {
            self.mark_lost(id)?;
        }
        Ok(ids)
    }

    // ---- Node lists and the beacon -----------------------------------------------------------

    /// Build, sign and store the node list and beacon of `epoch`.
    pub(crate) fn publish_list(&self, epoch: u64) -> Result<()> {
        let mut entries = Vec::new();
        for n in self.all_nodes()? {
            if n.since_epoch > epoch {
                continue;
            }
            let status = if n.lost() {
                NodeStatus::Lost
            } else if n.status == "draining" {
                NodeStatus::Draining
            } else if n.full {
                NodeStatus::Full
            } else {
                NodeStatus::Active
            };
            entries.push(ListEntry::from_record(&n.record, status, n.since_epoch)?);
        }
        let list = NodeList::new(self.cell(), self.inner.cfg.region.clone(), epoch, entries)?;
        let head = list.sign_head(&self.inner.key);
        let beacon_claim = Claim::sign(
            &self.inner.key,
            KIND_EPOCH_BEACON,
            &BeaconBody {
                epoch,
                cell: self.cell(),
                list_root: list.root(),
            },
        );
        let beacon = beacon_of(&beacon_claim);
        self.db().execute(
            "INSERT OR REPLACE INTO lists (epoch, list, head, beacon_claim, beacon)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                epoch as i64,
                serde_json::to_string(&list)?,
                serde_json::to_string(&head)?,
                serde_json::to_string(&beacon_claim)?,
                beacon.to_b64()
            ],
        )?;
        Ok(())
    }

    /// The published list of `epoch`.
    pub fn epoch_list(&self, epoch: u64) -> Result<EpochList> {
        let row: Option<(String, String, String, String)> = self
            .db()
            .query_row(
                "SELECT list, head, beacon_claim, beacon FROM lists WHERE epoch = ?1",
                params![epoch as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let (l, hd, bc, b) = row.ok_or_else(|| Error::NotFound(format!("no list for {epoch}")))?;
        Ok(EpochList {
            list: serde_json::from_str(&l)?,
            head: serde_json::from_str(&hd)?,
            beacon_claim: serde_json::from_str(&bc)?,
            beacon: h(&b)?,
        })
    }

    pub(crate) fn list_and_beacon(&self, epoch: u64) -> Result<(NodeList, H32)> {
        let e = self.epoch_list(epoch)?;
        Ok((e.list, e.beacon))
    }

    // ---- Segments ----------------------------------------------------------------------------

    fn row_to_seg(r: &rusqlite::Row) -> rusqlite::Result<(Vec<String>, Vec<u8>, i64, i64)> {
        Ok((
            (0..9)
                .map(|i| r.get::<_, String>(i))
                .collect::<rusqlite::Result<Vec<_>>>()?,
            r.get(9)?,
            r.get(10)?,
            r.get(11)?,
        ))
    }

    fn seg_from(raw: (Vec<String>, Vec<u8>, i64, i64)) -> Result<SegRow> {
        let (s, member_key, last_repair_epoch, deleted) = raw;
        Ok(SegRow {
            id: h(&s[0])?,
            blind: h(&s[1])?,
            space: s[2].clone(),
            platform: s[3].clone(),
            billing: s[4].clone(),
            manifest: serde_json::from_str(&s[5])?,
            state: serde_json::from_str(&s[6])?,
            req: serde_json::from_str(&s[7])?,
            placement: serde_json::from_str(&s[8])?,
            member_key,
            last_repair_epoch,
            deleted: deleted != 0,
        })
    }

    const SEG_COLS: &'static str = "id, blind, space, platform, billing, manifest, state, req,
        placement, member_key, last_repair_epoch, deleted";

    pub(crate) fn seg_by_blind(&self, blind: &H32) -> Result<SegRow> {
        let raw = self
            .db()
            .query_row(
                &format!("SELECT {} FROM segments WHERE blind = ?1", Self::SEG_COLS),
                params![blind.to_b64()],
                Self::row_to_seg,
            )
            .optional()?
            .ok_or_else(|| Error::NotFound("no such segment".into()))?;
        Self::seg_from(raw)
    }

    pub(crate) fn seg_by_id(&self, id: &H32) -> Result<Option<SegRow>> {
        let raw = self
            .db()
            .query_row(
                &format!("SELECT {} FROM segments WHERE id = ?1", Self::SEG_COLS),
                params![id.to_b64()],
                Self::row_to_seg,
            )
            .optional()?;
        raw.map(Self::seg_from).transpose()
    }

    pub(crate) fn live_segments(&self) -> Result<Vec<SegRow>> {
        let raws = {
            let db = self.db();
            let mut st = db.prepare(&format!(
                "SELECT {} FROM segments WHERE deleted = 0 ORDER BY id",
                Self::SEG_COLS
            ))?;
            let v = st
                .query_map([], Self::row_to_seg)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        raws.into_iter().map(Self::seg_from).collect()
    }

    /// `(index, node, state)` of every piece of a segment, by index.
    pub(crate) fn piece_rows(&self, seg: &H32) -> Result<Vec<(u16, Option<String>, SlotState)>> {
        let db = self.db();
        let mut st =
            db.prepare("SELECT idx, node, state FROM pieces WHERE segment = ?1 ORDER BY idx")?;
        let v = st
            .query_map(params![seg.to_b64()], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u16,
                    r.get::<_, Option<String>>(1)?,
                    SlotState::parse(&r.get::<_, String>(2)?),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(v)
    }

    pub(crate) fn set_piece(
        &self,
        seg: &H32,
        idx: u16,
        node: Option<&str>,
        state: SlotState,
    ) -> Result<()> {
        self.db().execute(
            "INSERT OR REPLACE INTO pieces (segment, idx, node, state) VALUES (?1, ?2, ?3, ?4)",
            params![seg.to_b64(), idx as i64, node, state.as_str()],
        )?;
        Ok(())
    }

    /// Set a piece's state only if `node` still holds it and its state is one of `from`.
    pub(crate) fn update_piece_state(
        &self,
        seg: &H32,
        idx: u16,
        node: &str,
        from: &[SlotState],
        to: SlotState,
    ) -> Result<()> {
        let cur: Option<(Option<String>, String)> = self
            .db()
            .query_row(
                "SELECT node, state FROM pieces WHERE segment = ?1 AND idx = ?2",
                params![seg.to_b64(), idx as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((Some(n), s)) = cur {
            if n == node && from.contains(&SlotState::parse(&s)) {
                self.set_piece(seg, idx, Some(node), to)?;
            }
        }
        Ok(())
    }

    pub(crate) fn add_traffic(
        &self,
        epoch: u64,
        space: &str,
        kind: &str,
        bytes: u64,
    ) -> Result<()> {
        self.db().execute(
            "INSERT INTO traffic (epoch, space, kind, bytes) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(epoch, space, kind) DO UPDATE SET bytes = bytes + ?4",
            params![epoch as i64, space, kind, bytes as i64],
        )?;
        Ok(())
    }

    /// Check a platform-signed billing grant.
    pub(crate) fn open_grant(&self, grant: &Claim) -> Result<BillingGrant> {
        let body = unb64(&grant.body).map_err(|_| Error::BadRequest("bad grant".into()))?;
        let g: BillingGrant =
            serde_json::from_slice(&body).map_err(|_| Error::BadRequest("bad grant".into()))?;
        let pk = self.group_key(&g.platform, "platform")?;
        grant
            .open(KIND_BILLING_GRANT, &pk)
            .map_err(|e| Error::Forbidden(format!("grant not signed by the platform: {e}")))
    }

    /// Sign a store order for one piece.
    pub(crate) fn store_order(
        &self,
        node: &str,
        piece: PieceDescriptor,
        placed_epoch: u64,
        recut: Option<H32>,
    ) -> Claim {
        Claim::sign(
            &self.inner.key,
            KIND_STORE_ORDER,
            &StoreOrder {
                node: node.into(),
                piece,
                placed_epoch,
                recut,
            },
        )
    }

    /// Send pieces to their holders: anchors directly (concurrently), light nodes through the
    /// outbox. `pieces` is `(index, node entry, bytes)`.
    pub(crate) async fn distribute(
        &self,
        seg: &SegRow,
        placed_epoch: u64,
        recut: Option<H32>,
        pieces: Vec<(u16, ListEntry, Vec<u8>)>,
    ) -> Result<()> {
        let mut anchor_jobs = Vec::new();
        for (idx, entry, bytes) in pieces {
            let desc = seg
                .descriptor(idx)
                .ok_or_else(|| Error::Internal("index out of range".into()))?;
            let order = self.store_order(&entry.node, desc, placed_epoch, recut);
            match entry.kind {
                NodeKind::Light => {
                    std::fs::write(self.path_outbox(&seg.id, idx), &bytes)?;
                    self.db().execute(
                        "INSERT OR REPLACE INTO outbox (node, segment, idx, order_claim)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![
                            entry.node,
                            seg.id.to_b64(),
                            idx as i64,
                            serde_json::to_string(&order)?
                        ],
                    )?;
                    self.set_piece(&seg.id, idx, Some(&entry.node), SlotState::Pending)?;
                }
                _ => {
                    let client = self
                        .node(&entry.node)?
                        .and_then(|n| n.url)
                        .map(|u| self.anchor(&u, &entry.node));
                    self.set_piece(&seg.id, idx, Some(&entry.node), SlotState::Pending)?;
                    anchor_jobs.push((idx, entry.node.clone(), client, order, bytes));
                }
            }
        }
        let results = futures::future::join_all(anchor_jobs.into_iter().map(
            |(idx, node, client, order, bytes)| async move {
                let ok = match client {
                    Some(c) => matches!(
                        c.store(&StorePiece {
                            order,
                            bytes: Bytes(bytes),
                        })
                        .await,
                        Ok(StoreReply {
                            outcome: StoreOutcome::Stored,
                            ..
                        })
                    ),
                    None => false,
                };
                (idx, node, ok)
            },
        ))
        .await;
        for (idx, node, ok) in results {
            if ok {
                self.set_piece(&seg.id, idx, Some(&node), SlotState::Ok)?;
            } else {
                tracing::warn!(%node, idx, "anchor did not take a piece");
                self.set_piece(&seg.id, idx, None, SlotState::Unplaced)?;
            }
        }
        Ok(())
    }

    /// Segment intake (design 01 §3.8, §5.4): check the grant, the member-signed manifest and
    /// the bytes, place the pieces under the spread rule, and send them out.
    pub async fn submit(&self, s: &Signed, req: SubmitRequest) -> Result<SubmitReply> {
        let member = VerifyKey::from_bytes(&req.member_key.0)
            .map_err(|_| Error::BadRequest("bad member key".into()))?;
        s.verify(&member)?;
        let grant = self.open_grant(&req.grant)?;
        if grant.member != member.id() {
            return Err(Error::Forbidden(
                "the grant is for another member key".into(),
            ));
        }
        let standing = self.inner.ledger.lock().unwrap().standing(
            &PlatformId::new(&grant.platform),
            Timestamp(self.now_ms() / 1000),
        )?;
        if !standing.writes_allowed {
            return Err(Error::Forbidden(
                "platform account is overdue: writes are stopped".into(),
            ));
        }
        let sealed = &req.sealed.0;
        if sealed.len() > MAX_SEGMENT_BYTES {
            return bad(format!(
                "segment too large: at most {MAX_SEGMENT_BYTES} bytes"
            ));
        }
        let m = Manifest::open(&req.manifest, &member)
            .map_err(|e| Error::BadRequest(format!("manifest refused: {e}")))?;
        if m.space != grant.space {
            return Err(Error::Forbidden("the grant is for another space".into()));
        }
        // Only the decided code (D3: 10 of 30). Any other is refused before cutting: a 1-of-256
        // code would make the coordinator write 256 copies of the whole segment.
        if (Code { k: m.k, n: m.n }) != Code::DEFAULT {
            return bad("only the 10-of-30 code is accepted");
        }
        if sha256(sealed) != m.segment || sealed.len() as u64 != m.size {
            return bad("manifest does not match the sealed bytes");
        }
        let c = cut(sealed, Code { k: m.k, n: m.n })?;
        if c.layout.roots != m.piece_roots || c.layout.piece_size != m.piece_size {
            return bad("manifest piece roots are not the cut of these bytes");
        }
        if self.seg_by_id(&m.segment)?.is_some() {
            let seg = self.seg_by_id(&m.segment)?.expect("just found");
            return Ok(SubmitReply {
                segment: seg.id,
                blind_id: seg.blind,
                placed_epoch: m.placed_epoch,
                placement: seg.placement.clone(),
                status: self.segment_status(&seg.blind)?,
            });
        }
        let cur = self.published_epoch();
        if m.placed_epoch > cur || m.placed_epoch + 1 < cur {
            return bad(format!(
                "placed_epoch {} is not the current epoch {cur}",
                m.placed_epoch
            ));
        }
        let (list, beacon) = self.list_and_beacon(m.placed_epoch)?;
        let preq = PlacementRequest {
            blind: m.blind_id(),
            piece_size: m.piece_size,
            own_site: grant.site.clone(),
            region: Some(
                req.residency
                    .region
                    .clone()
                    .unwrap_or_else(|| self.inner.cfg.region.clone()),
            ),
            anchors_only: req.residency.anchors_only,
            policy: UnderSpreadPolicy::FillEvenly,
        };
        let all: Vec<u16> = (0..m.n).collect();
        let placement = place(
            &list,
            &beacon,
            &preq,
            &self.inner.cfg.spread,
            m.n,
            &[],
            &all,
        );
        let state = SegmentState::from_manifest(&m);
        {
            let db = self.db();
            db.execute(
                "INSERT INTO segments (id, blind, space, platform, billing, member_key, manifest,
                   state, req, placement, created_epoch)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    m.segment.to_b64(),
                    m.blind_id().to_b64(),
                    m.space,
                    grant.platform,
                    grant.billing_id,
                    member.public(),
                    serde_json::to_string(&req.manifest)?,
                    serde_json::to_string(&state)?,
                    serde_json::to_string(&preq)?,
                    serde_json::to_string(&placement)?,
                    cur as i64
                ],
            )?;
            for i in 0..m.n {
                db.execute(
                    "INSERT OR REPLACE INTO pieces (segment, idx, node, state)
                     VALUES (?1, ?2, NULL, 'unplaced')",
                    params![m.segment.to_b64(), i as i64],
                )?;
            }
        }
        let seg = self
            .seg_by_id(&m.segment)?
            .ok_or_else(|| Error::Internal("segment vanished".into()))?;
        let jobs: Vec<(u16, ListEntry, Vec<u8>)> = placement
            .assignments
            .iter()
            .filter_map(|a| {
                list.get(&a.node)
                    .map(|e| (a.index, e.clone(), c.pieces[a.index as usize].clone()))
            })
            .collect();
        self.distribute(&seg, m.placed_epoch, None, jobs).await?;
        if placement.is_under_spread() {
            tracing::info!(segment = %seg.blind, caps = ?placement.unmet_caps(), "segment stored under-spread");
        }
        Ok(SubmitReply {
            segment: seg.id,
            blind_id: seg.blind,
            placed_epoch: m.placed_epoch,
            placement,
            status: self.segment_status(&seg.blind)?,
        })
    }

    /// Health, holders and spread of a segment.
    pub fn segment_status(&self, blind: &H32) -> Result<SegmentStatus> {
        let seg = self.seg_by_blind(blind)?;
        let rows = self.piece_rows(&seg.id)?;
        let mut states =
            vec![haystash_pieces::repair::PieceState::Unplaced; seg.state.code.n as usize];
        let mut pieces = Vec::new();
        let list = self
            .list_and_beacon(self.published_epoch())
            .ok()
            .map(|x| x.0);
        let mut holders: Vec<ListEntry> = Vec::new();
        for (idx, node, st) in &rows {
            if let Some(s) = states.get_mut(*idx as usize) {
                *s = st.piece_state();
            }
            let kind = match node {
                Some(n) => self.node(n)?.map(|r| r.kind),
                None => None,
            };
            if st.piece_state().is_healthy() {
                if let (Some(l), Some(n)) = (&list, node) {
                    if let Some(e) = l.get(n) {
                        holders.push(e.clone());
                    }
                }
            }
            pieces.push(PieceInfo {
                index: *idx,
                node: node.clone(),
                kind,
                state: *st,
            });
        }
        let health = classify(
            seg.state.code,
            &states,
            &RepairParams::for_code(seg.state.code),
        );
        let refs: Vec<&ListEntry> = holders.iter().collect();
        Ok(SegmentStatus {
            segment: seg.id,
            blind_id: seg.blind,
            platform: seg.platform.clone(),
            billing_id: seg.billing.clone(),
            pieces,
            health,
            under_spread: seg.placement.is_under_spread(),
            unmet_caps: seg.placement.unmet_caps().into_iter().collect(),
            unsatisfiable: seg.placement.unsatisfiable.clone(),
            breaches: check_caps(&refs, &self.inner.cfg.spread),
            recuts: seg.state.seq,
            deleted: seg.deleted,
        })
    }

    /// What anyone holding a blind id may see (the unauthenticated status route): holders,
    /// health and spread, which anyone can recompute from the public lists anyway. The segment
    /// id is left out (zero): from it a node could compute the padding of a small segment's
    /// data pieces and pass audits while storing nothing, and it links the piece to the
    /// manifest. The platform and billing id are left out (empty): they would link a holder's
    /// blind id to a customer. The submit reply and `locate` carry the full facts.
    pub fn segment_status_public(&self, blind: &H32) -> Result<SegmentStatus> {
        let mut st = self.segment_status(blind)?;
        st.segment = H32([0; 32]);
        st.platform = String::new();
        st.billing_id = String::new();
        Ok(st)
    }

    /// Every live segment's blind id.
    pub fn segments(&self) -> Result<Vec<H32>> {
        Ok(self.live_segments()?.into_iter().map(|s| s.blind).collect())
    }

    // ---- Light-node polls ---------------------------------------------------------------------

    /// A node's poll: take its status and results, hand it its work.
    pub fn poll(&self, s: &Signed, req: PollRequest) -> Result<Work> {
        let node = self
            .node(s.signer())?
            .ok_or_else(|| Error::Unauthorized("unknown node".into()))?;
        let vk = node.vk()?;
        s.verify(&vk)?;
        if req.status.node != node.id {
            return bad("status is for another node");
        }
        check_status_report(&req.status)?;
        let now = self.now_ms();
        self.db().execute(
            "UPDATE nodes SET last_seen_ms = ?2, report = ?3, full = ?4 WHERE id = ?1",
            params![
                node.id,
                now as i64,
                serde_json::to_string(&req.status)?,
                (req.status.full || req.status.traffic_exhausted) as i64
            ],
        )?;
        if node.lost() {
            return Ok(Work::default());
        }
        self.take_results(&node, &vk, req.results)?;
        self.work_for(&node)
    }

    fn take_results(&self, node: &NodeRow, vk: &VerifyKey, r: WorkResults) -> Result<()> {
        for st in r.stored {
            let Ok(seg) = self.seg_by_blind(&st.blind_id) else {
                continue;
            };
            let had: Option<i64> = self
                .db()
                .query_row(
                    "SELECT 1 FROM outbox WHERE node = ?1 AND segment = ?2 AND idx = ?3",
                    params![node.id, seg.id.to_b64(), st.index as i64],
                    |r| r.get(0),
                )
                .optional()?;
            if had.is_none() {
                continue;
            }
            let to = if st.outcome == StoreOutcome::Stored {
                SlotState::Ok
            } else {
                tracing::info!(node = %node.id, index = st.index, "light node refused a piece: {:?}", st.outcome);
                SlotState::Unplaced
            };
            if to == SlotState::Ok {
                self.update_piece_state(&seg.id, st.index, &node.id, &[SlotState::Pending], to)?;
            } else {
                self.set_piece(&seg.id, st.index, None, SlotState::Unplaced)?;
            }
            self.db().execute(
                "DELETE FROM outbox WHERE node = ?1 AND segment = ?2 AND idx = ?3",
                params![node.id, seg.id.to_b64(), st.index as i64],
            )?;
            let _ = std::fs::remove_file(self.path_outbox(&seg.id, st.index));
        }
        for a in r.answers {
            self.record_answer(&a.challenge.to_b64(), &node.id, vk, a.answer.as_ref())?;
        }
        for p in r.pieces {
            let Some(bytes) = p.bytes else {
                self.db().execute(
                    "DELETE FROM fetches WHERE blind = ?1 AND idx = ?2 AND node = ?3",
                    params![p.blind_id.to_b64(), p.index as i64, node.id],
                )?;
                continue;
            };
            let Ok(seg) = self.seg_by_blind(&p.blind_id) else {
                continue;
            };
            if seg.descriptor(p.index).is_some_and(|d| d.matches(&bytes.0)) {
                self.put_cache(&p.blind_id, p.index, &bytes.0)?;
            }
            self.db().execute(
                "DELETE FROM fetches WHERE blind = ?1 AND idx = ?2",
                params![p.blind_id.to_b64(), p.index as i64],
            )?;
        }
        for rc in r.receipts {
            self.take_receipt(&node.id, vk, &rc)?;
        }
        Ok(())
    }

    pub(crate) fn put_cache(&self, blind: &H32, idx: u16, bytes: &[u8]) -> Result<()> {
        std::fs::write(self.path_cache(blind, idx), bytes)?;
        let epoch = self.published_epoch();
        self.db().execute(
            "INSERT OR REPLACE INTO cache (blind, idx, epoch) VALUES (?1, ?2, ?3)",
            params![blind.to_b64(), idx as i64, epoch as i64],
        )?;
        Ok(())
    }

    pub(crate) fn get_cache(&self, blind: &H32, idx: u16) -> Option<Vec<u8>> {
        std::fs::read(self.path_cache(blind, idx)).ok()
    }

    fn work_for(&self, node: &NodeRow) -> Result<Work> {
        let mut w = Work {
            rollout: self.rollout()?.map(|r| Rollout {
                version: r.version,
                open_slots: r.open_slots,
                slots: r.slots,
            }),
            ..Default::default()
        };
        let db = self.db();
        let mut st = db.prepare(
            "SELECT segment, idx, order_claim FROM outbox WHERE node = ?1 ORDER BY segment, idx LIMIT 16",
        )?;
        let rows = st
            .query_map(params![node.id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (seg, idx, order) in rows {
            let seg = h(&seg)?;
            if let Ok(bytes) = std::fs::read(self.path_outbox(&seg, idx as u16)) {
                w.stores.push(StorePiece {
                    order: serde_json::from_str(&order)?,
                    bytes: Bytes(bytes),
                });
            }
        }
        let mut st =
            db.prepare("SELECT order_claim FROM challenges WHERE node = ?1 AND outcome IS NULL")?;
        for o in st.query_map(params![node.id], |r| r.get::<_, String>(0))? {
            w.audits.push(serde_json::from_str(&o?)?);
        }
        let mut st = db.prepare("SELECT blind, idx FROM fetches WHERE node = ?1")?;
        for f in st.query_map(params![node.id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let (b, i) = f?;
            w.fetches.push(FetchTask {
                blind_id: h(&b)?,
                index: i as u16,
            });
        }
        let mut st = db.prepare(
            "SELECT order_claim FROM deletion_tasks WHERE node = ?1 AND receipt IS NULL",
        )?;
        for o in st.query_map(params![node.id], |r| r.get::<_, String>(0))? {
            w.deletes.push(serde_json::from_str(&o?)?);
        }
        Ok(w)
    }

    // ---- Restore ------------------------------------------------------------------------------

    /// Who may read a segment: its member key, its billing platform, or a key the platform
    /// granted for the same space (design: membership itself is the space crate's).
    fn authorize_reader(&self, s: &Signed, seg: &SegRow, r: &ReadRequest) -> Result<()> {
        let reader = VerifyKey::from_bytes(&r.reader_key.0)
            .map_err(|_| Error::BadRequest("bad reader key".into()))?;
        s.verify(&reader)?;
        if reader.id() == key_id(&seg.member_key) {
            return Ok(());
        }
        if self
            .group_key(&seg.platform, "platform")
            .is_ok_and(|p| p.id() == reader.id())
        {
            return Ok(());
        }
        if let Some(g) = &r.grant {
            let g = self.open_grant(g)?;
            if g.platform == seg.platform && g.space == seg.space && g.member == reader.id() {
                return Ok(());
            }
        }
        Err(Error::Forbidden("no right to read this segment".into()))
    }

    /// Where a segment's pieces are, with the manifest to check them against.
    pub fn locate(&self, s: &Signed, blind: &H32, r: &ReadRequest) -> Result<Located> {
        let seg = self.seg_by_blind(blind)?;
        if seg.deleted {
            return Err(Error::NotFound("segment deleted".into()));
        }
        self.authorize_reader(s, &seg, r)?;
        let mut holders = Vec::new();
        for (index, node, state) in self.piece_rows(&seg.id)? {
            let Some(n) = node else { continue };
            let Some(row) = self.node(&n)? else { continue };
            holders.push(HolderInfo {
                index,
                node: n,
                kind: row.kind,
                url: row.url,
                state,
            });
        }
        Ok(Located {
            segment: seg.id,
            blind_id: seg.blind,
            manifest: seg.manifest.clone(),
            member_key: Bytes(seg.member_key.clone()),
            state: seg.state.clone(),
            holders,
            health: self.segment_status(blind)?.health,
        })
    }

    /// A piece held by a light node, relayed through the coordinator: served from the cache if
    /// it is here, else asked of the node at its next poll (`bytes: None`).
    pub fn relay(&self, s: &Signed, r: &RelayRequest) -> Result<RelayReply> {
        let seg = self.seg_by_blind(&r.blind_id)?;
        if seg.deleted {
            return Err(Error::NotFound("segment deleted".into()));
        }
        self.authorize_reader(s, &seg, &r.read)?;
        if let Some(b) = self.get_cache(&r.blind_id, r.index) {
            self.add_traffic(
                self.published_epoch(),
                &seg.space_key(),
                "relay",
                b.len() as u64,
            )?;
            return Ok(RelayReply {
                bytes: Some(Bytes(b)),
            });
        }
        let row = self
            .piece_rows(&seg.id)?
            .into_iter()
            .find(|x| x.0 == r.index)
            .ok_or_else(|| Error::NotFound("no such piece".into()))?;
        let node = row
            .1
            .and_then(|n| self.node(&n).ok().flatten())
            .ok_or_else(|| Error::NotFound("piece has no holder".into()))?;
        if node.kind != NodeKind::Light || node.lost() || !row.2.piece_state().is_healthy() {
            return Err(Error::NotFound(
                "not a light-held piece (fetch anchors directly)".into(),
            ));
        }
        self.request_fetch(&r.blind_id, r.index, &node.id)?;
        Ok(RelayReply { bytes: None })
    }

    pub(crate) fn request_fetch(&self, blind: &H32, idx: u16, node: &str) -> Result<()> {
        let epoch = self.published_epoch();
        self.db().execute(
            "INSERT OR IGNORE INTO fetches (blind, idx, node, epoch) VALUES (?1, ?2, ?3, ?4)",
            params![blind.to_b64(), idx as i64, node, epoch as i64],
        )?;
        Ok(())
    }

    // ---- Deletion -----------------------------------------------------------------------------

    /// Delete on a member-signed `delete` or `gc` claim: every holder gets a coordinator order
    /// carrying the member's claim and returns a signed receipt (design 01 §7.4).
    pub async fn delete(&self, s: &Signed, d: DeleteSubmit) -> Result<DeletionStatus> {
        let member = VerifyKey::from_bytes(&d.member_key.0)
            .map_err(|_| Error::BadRequest("bad member key".into()))?;
        s.verify(&member)?;
        let kind = d.request.kind.clone();
        if kind != KIND_DELETE && kind != KIND_GC {
            return bad("request must be a delete or gc claim");
        }
        let body: DeleteBody = d
            .request
            .open(&kind, &member)
            .map_err(|e| Error::Forbidden(format!("request not signed by the member: {e}")))?;
        let mut segs = Vec::new();
        if kind == KIND_GC {
            for id in &body.segments {
                if let Some(sg) = self.seg_by_id(id)? {
                    segs.push(sg);
                }
            }
        } else {
            segs = self
                .live_segments()?
                .into_iter()
                .filter(|sg| sg.space == body.space)
                .collect();
        }
        let grant = d.grant.as_ref().map(|g| self.open_grant(g)).transpose()?;
        for sg in &segs {
            let by_member = key_id(&sg.member_key) == member.id();
            let by_grant = grant.as_ref().is_some_and(|g| {
                g.platform == sg.platform && g.space == sg.space && g.member == member.id()
            });
            if sg.space != body.space || !(by_member || by_grant) {
                return Err(Error::Forbidden("no right to delete this segment".into()));
            }
        }
        let req_hash = claim_hash(&d.request);
        let mut by_node: BTreeMap<String, BTreeSet<H32>> = BTreeMap::new();
        let mut expected = Vec::new();
        for sg in &segs {
            for (idx, node, st) in self.piece_rows(&sg.id)? {
                if let Some(n) = node {
                    if st != SlotState::Unplaced {
                        by_node.entry(n.clone()).or_default().insert(sg.blind);
                        if !expected.contains(&(n.clone(), sg.blind)) {
                            expected.push((n, sg.blind));
                        }
                    }
                }
                let _ = std::fs::remove_file(self.path_outbox(&sg.id, idx));
                let _ = std::fs::remove_file(self.path_cache(&sg.blind, idx));
            }
            let db = self.db();
            db.execute(
                "UPDATE segments SET deleted = 1 WHERE id = ?1",
                params![sg.id.to_b64()],
            )?;
            db.execute(
                "DELETE FROM outbox WHERE segment = ?1",
                params![sg.id.to_b64()],
            )?;
            db.execute(
                "DELETE FROM fetches WHERE blind = ?1",
                params![sg.blind.to_b64()],
            )?;
            db.execute(
                "DELETE FROM cache WHERE blind = ?1",
                params![sg.blind.to_b64()],
            )?;
            db.execute(
                "UPDATE challenges SET outcome = 'cancelled' WHERE segment = ?1 AND outcome IS NULL",
                params![sg.id.to_b64()],
            )?;
        }
        self.db().execute(
            "INSERT OR IGNORE INTO deletions (request, claim, segments, expected, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                req_hash.to_b64(),
                serde_json::to_string(&d.request)?,
                serde_json::to_string(&segs.iter().map(|s| s.id).collect::<Vec<_>>())?,
                serde_json::to_string(&expected)?,
                self.now_ms() as i64
            ],
        )?;
        for (node, blinds) in by_node {
            let order = Claim::sign(
                &self.inner.key,
                KIND_DELETE_ORDER,
                &DeleteOrder {
                    node: node.clone(),
                    request: d.request.clone(),
                    member_key: d.member_key.clone(),
                    blind_ids: blinds.into_iter().collect(),
                },
            );
            self.db().execute(
                "INSERT OR IGNORE INTO deletion_tasks (request, node, order_claim) VALUES (?1, ?2, ?3)",
                params![req_hash.to_b64(), node, serde_json::to_string(&order)?],
            )?;
        }
        self.send_deletions_to_anchors().await?;
        self.deletion_status(&req_hash)
    }

    /// Send open deletion orders to anchors (light nodes take theirs when they poll).
    pub(crate) async fn send_deletions_to_anchors(&self) -> Result<()> {
        let tasks: Vec<(String, String)> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT t.node, t.order_claim FROM deletion_tasks t JOIN nodes n ON n.id = t.node
                 WHERE t.receipt IS NULL AND n.kind = 'anchor' AND n.status != 'lost'",
            )?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v
        };
        for (node, order) in tasks {
            let Some(row) = self.node(&node)? else {
                continue;
            };
            let Some(url) = &row.url else { continue };
            let order: Claim = serde_json::from_str(&order)?;
            match self.anchor(url, &node).delete(&order).await {
                Ok(rc) => self.take_receipt(&node, &row.vk()?, &rc)?,
                Err(e) => tracing::info!(%node, "deletion order not delivered: {e}"),
            }
        }
        Ok(())
    }

    fn take_receipt(&self, node: &str, vk: &VerifyKey, rc: &Claim) -> Result<()> {
        let Ok(body) = unb64(&rc.body) else {
            return Ok(());
        };
        let Ok(r) = serde_json::from_slice::<DeletionReceipt>(&body) else {
            return Ok(());
        };
        let claim: Option<String> = self
            .db()
            .query_row(
                "SELECT claim FROM deletions WHERE request = ?1",
                params![r.request.to_b64()],
                |x| x.get(0),
            )
            .optional()?;
        let Some(claim) = claim else { return Ok(()) };
        let request: Claim = serde_json::from_str(&claim)?;
        if open_receipt(rc, vk, &request).is_ok() {
            self.db().execute(
                "UPDATE deletion_tasks SET receipt = ?3 WHERE request = ?1 AND node = ?2",
                params![r.request.to_b64(), node, serde_json::to_string(rc)?],
            )?;
        }
        Ok(())
    }

    /// Receipts collected for a deletion request, and the holders that have not answered.
    pub fn deletion_status(&self, request: &H32) -> Result<DeletionStatus> {
        let row: Option<(String, String)> = self
            .db()
            .query_row(
                "SELECT segments, expected FROM deletions WHERE request = ?1",
                params![request.to_b64()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (segments, expected) = row.ok_or_else(|| Error::NotFound("no such deletion".into()))?;
        let expected: Vec<(String, H32)> = serde_json::from_str(&expected)?;
        let receipts: Vec<Claim> = {
            let db = self.db();
            let mut st = db.prepare(
                "SELECT receipt FROM deletion_tasks WHERE request = ?1 AND receipt IS NOT NULL",
            )?;
            let v = st
                .query_map(params![request.to_b64()], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            v.iter()
                .map(|s| serde_json::from_str(s))
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let parsed: Vec<DeletionReceipt> = receipts
            .iter()
            .filter_map(|c| unb64(&c.body).ok())
            .filter_map(|b| serde_json::from_slice(&b).ok())
            .collect();
        Ok(DeletionStatus {
            request: *request,
            segments: serde_json::from_str(&segments)?,
            missing: missing_receipts(&expected, &parsed),
            receipts,
        })
    }

    // ---- Faults, settlements, releases ---------------------------------------------------------

    pub fn faults(&self, node: Option<&str>) -> Result<Vec<FaultRecord>> {
        let db = self.db();
        let mut st = db.prepare(
            "SELECT epoch, node, blind, idx, provable, evidence FROM faults
             WHERE (?1 IS NULL OR node = ?1) ORDER BY id",
        )?;
        let v = st
            .query_map(params![node], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v.into_iter()
            .map(|(e, n, b, i, p, ev)| {
                Ok(FaultRecord {
                    epoch: e as u64,
                    node: n,
                    blind_id: h(&b)?,
                    index: i as u16,
                    provable: p != 0,
                    evidence: serde_json::from_str(&ev)?,
                })
            })
            .collect()
    }

    pub fn settlement(&self, epoch: u64) -> Result<SettlementRecord> {
        let r: Option<String> = self
            .db()
            .query_row(
                "SELECT record FROM settlements WHERE epoch = ?1",
                params![epoch as i64],
                |r| r.get(0),
            )
            .optional()?;
        Ok(serde_json::from_str(&r.ok_or_else(|| {
            Error::NotFound(format!("epoch {epoch} not settled"))
        })?)?)
    }

    /// The payout line of `party` in an epoch's report, with its Merkle proof.
    pub fn payout_proof(
        &self,
        epoch: u64,
        party: &haystash_ledger::PartyId,
    ) -> Result<PayoutProofReply> {
        use haystash_ledger::settlement::Payee;
        let rec = self.settlement(epoch)?;
        let payee = Payee::Party(party.clone());
        let idx = rec
            .report
            .payouts
            .iter()
            .position(|l| l.payee == payee)
            .ok_or_else(|| Error::NotFound("no payout line for this party".into()))?;
        let proof = haystash_ledger::commitment::prove(epoch, &rec.report.payouts, idx)
            .ok_or_else(|| Error::Internal("no proof".into()))?;
        Ok(PayoutProofReply {
            epoch,
            line: rec.report.payouts[idx].clone(),
            proof,
            payout_root: rec.report.payout_root,
            commitment: rec.report.commitment,
        })
    }

    pub fn rollout(&self) -> Result<Option<RolloutState>> {
        Ok(meta_get(&self.db(), "rollout")?
            .map(|s| serde_json::from_str(&s))
            .transpose()?)
    }

    /// Open release slots for a version (D9, D3 revision: at most `rollout_hold_slots` of 15
    /// until one full audit cycle has passed with no failed audit on a node of that version).
    pub fn set_rollout(&self, r: &SetRollout) -> Result<RolloutState> {
        let cur = self.published_epoch();
        let prev = self.rollout()?.filter(|p| p.version == r.version);
        let started = prev.as_ref().map(|p| p.started_epoch).unwrap_or(cur);
        if r.open_slots > DEFAULT_RELEASE_SLOTS {
            return bad("more slots than exist");
        }
        if r.open_slots > self.inner.cfg.rollout_hold_slots {
            if cur <= started {
                return Err(Error::Forbidden(format!(
                    "rollout holds at {} slots until one full audit cycle has passed",
                    self.inner.cfg.rollout_hold_slots
                )));
            }
            let failed: i64 = {
                let db = self.db();
                let ids: Vec<String> = {
                    let mut st = db.prepare("SELECT id, report FROM nodes")?;
                    let v = st
                        .query_map([], |x| {
                            Ok((x.get::<_, String>(0)?, x.get::<_, Option<String>>(1)?))
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    v.into_iter()
                        .filter(|(_, rep)| {
                            rep.as_deref()
                                .and_then(|s| serde_json::from_str::<NodeStatusReport>(s).ok())
                                .is_some_and(|rep| rep.version == r.version)
                        })
                        .map(|x| x.0)
                        .collect()
                };
                let mut n = 0;
                for id in ids {
                    n += db.query_row(
                        "SELECT COUNT(*) FROM challenges WHERE node = ?1 AND epoch >= ?2 AND outcome = 'fail'",
                        params![id, started as i64],
                        |x| x.get::<_, i64>(0),
                    )?;
                }
                n
            };
            if failed > 0 {
                return Err(Error::Forbidden(
                    "nodes on this version failed audits: rollout stays held".into(),
                ));
            }
        }
        let st = RolloutState {
            version: r.version.clone(),
            open_slots: r.open_slots,
            slots: DEFAULT_RELEASE_SLOTS,
            started_epoch: started,
        };
        meta_set(&self.db(), "rollout", &serde_json::to_string(&st)?)?;
        Ok(st)
    }

    /// How ready the network is for `version`: nodes signalling it, and light-held pieces on
    /// such nodes (D9: changes to pieces or audits wait for these).
    pub fn version_readiness(&self, version: &str) -> Result<VersionReadiness> {
        let nodes = self.all_nodes()?;
        let mut out = VersionReadiness {
            version: version.into(),
            nodes: 0,
            nodes_ready: 0,
            light_pieces: 0,
            light_pieces_ready: 0,
        };
        let counts: BTreeMap<String, u64> = self
            .nodes()?
            .into_iter()
            .map(|n| (n.node, n.pieces))
            .collect();
        for n in nodes.iter().filter(|n| !n.lost()) {
            let ready = n
                .report
                .as_ref()
                .is_some_and(|r| r.ready_versions.iter().any(|v| v == version));
            out.nodes += 1;
            out.nodes_ready += ready as u64;
            if n.kind == NodeKind::Light {
                let p = counts.get(&n.id).copied().unwrap_or(0);
                out.light_pieces += p;
                if ready {
                    out.light_pieces_ready += p;
                }
            }
        }
        Ok(out)
    }
}

/// The ledger is not stored: it is rebuilt on open from what the coordinator did to it, in
/// order: platform accounts opened (with their time), then every stored settlement report
/// booked at its epoch's end. (`Ledger`'s maps have enum keys, which JSON cannot hold.)
fn replay_ledger(db: &Connection, cfg: &CoordinatorConfig) -> Result<Ledger> {
    let mut l = Ledger::new(Params::default())?;
    let mut st = db.prepare(
        "SELECT id, opened_ms FROM groups WHERE kind = 'platform' ORDER BY opened_ms, id",
    )?;
    let platforms = st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (p, at) in platforms {
        l.open_platform(
            PlatformId::new(&p),
            Timestamp(at as u64 / 1000),
            cfg.payment_terms_days,
        )?;
    }
    let mut st = db.prepare("SELECT record FROM settlements ORDER BY epoch")?;
    let recs = st
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for r in recs {
        let rec: SettlementRecord = serde_json::from_str(&r)?;
        l.apply_settlement(&rec.report, rec.report.epoch.end)?;
    }
    Ok(l)
}

/// The beacon of an epoch: a hash of the coordinator's deterministic signature over the list
/// root, so anyone holding the claim can check it and nobody can predict it before the list
/// closes (Phase 2: Haystash-signed, design 01 §5.4).
pub fn beacon_of(claim: &Claim) -> H32 {
    dhash("haystash-beacon:v1", &[claim.sig.as_bytes()])
}

/// Largest sealed segment accepted. Segments are 1–4 MB (D2); twice that leaves room for a
/// large snapshot chunk, and keeps the cost of cutting one bounded.
pub const MAX_SEGMENT_BYTES: usize = 8 * 1024 * 1024;

/// An anchor's address: plain http(s), short, no user info.
fn check_anchor_url(u: &str) -> Result<()> {
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"));
    match rest {
        Some(r) if u.len() <= 512 && !r.is_empty() && !r.contains('@') && !r.contains(' ') => {
            Ok(())
        }
        _ => bad("an anchor URL is http(s)://host[:port][/path], at most 512 characters"),
    }
}

/// What a node may say about itself is stored per node: keep it small.
pub(crate) fn check_status_report(r: &NodeStatusReport) -> Result<()> {
    let short = |s: &str| s.len() <= 64;
    if !short(&r.version)
        || r.ready_versions.len() > 16
        || !r.ready_versions.iter().all(|v| short(v))
    {
        return bad(
            "status report too large (version at most 64 bytes, at most 16 ready versions)",
        );
    }
    Ok(())
}

pub(crate) fn meta_get(db: &Connection, k: &str) -> Result<Option<String>> {
    Ok(db
        .query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0))
        .optional()?)
}

pub(crate) fn meta_set(db: &Connection, k: &str, v: &str) -> Result<()> {
    db.execute(
        "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = ?2",
        params![k, v],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use haystash_node::clock::ManualClock;

    #[test]
    fn beacon_is_reproducible_and_bound_to_the_list() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = CoordinatorConfig {
            genesis_ms: Some(0),
            ..CoordinatorConfig::default()
        };
        let c = Coordinator::open(dir.path(), cfg, ManualClock::new(0)).unwrap();
        let e = c.epoch_list(0).unwrap();
        let vk = VerifyKey::from_bytes(c.public_key()).unwrap();
        let b: BeaconBody = e.beacon_claim.open(KIND_EPOCH_BEACON, &vk).unwrap();
        assert_eq!(b.list_root, e.list.root());
        assert_eq!(beacon_of(&e.beacon_claim), e.beacon);
        e.list.verify(&e.head, &vk).unwrap();
        // Publishing the same list again gives the same beacon (deterministic signature).
        c.publish_list(0).unwrap();
        assert_eq!(c.epoch_list(0).unwrap().beacon, e.beacon);
    }
}
