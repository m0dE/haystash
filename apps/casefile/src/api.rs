//! Casefile's own backend API. It manages *membership metadata* — who belongs to which
//! workspace — but never holds a key. Anything that needs keys (sharing a workspace key with
//! a new member, rotating keys after a removal) is done by members' devices; the server only
//! records what needs doing.

use crate::AppState;
use axum::body::Bytes;
use axum::extract::ws::{Message as AxMsg, WebSocketUpgrade};
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures::{SinkExt, StreamExt};
use haystash_core::encoding::unb64;
use haystash_core::hlc::now_ms;
use haystash_core::{crypto, Replica, StreamKeys};
use haystash_gate::{bad, forbidden, not_found, ApiError, ApiResult};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

type S = State<Arc<AppState>>;

pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS workspaces(id TEXT PRIMARY KEY, name TEXT NOT NULL, created_by TEXT NOT NULL, created INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS rotation_claims(workspace TEXT PRIMARY KEY, user_id TEXT NOT NULL, at INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS members(workspace TEXT NOT NULL, user_id TEXT NOT NULL, role TEXT NOT NULL, status TEXT NOT NULL,
           added INTEGER NOT NULL, removed_at INTEGER, rotation_pending INTEGER NOT NULL DEFAULT 0, added_by TEXT NOT NULL DEFAULT '', PRIMARY KEY(workspace, user_id));",
    )
}

pub fn router(state: Arc<AppState>, root: &std::path::Path) -> Router {
    let api = Router::new()
        .route("/api/config", get(config))
        .route("/api/workspaces", get(my_workspaces).post(create_workspace))
        .route("/api/workspaces/:id/members", post(add_member))
        .route("/api/workspaces/:id/members/:uid", delete(remove_member))
        .route("/api/workspaces/:id/members/:uid/shared", post(mark_shared))
        .route("/api/workspaces/:id/rotated", post(mark_rotated))
        .route("/api/workspaces/:id/rotation/claim", post(claim_rotation))
        .route("/api/admin/workspaces", get(admin_workspaces))
        .route("/api/admin/workspaces/:id/members", post(admin_add_member))
        .route(
            "/api/admin/workspaces/:id/members/:uid",
            delete(admin_remove_member),
        )
        .route(
            "/api/admin/workspaces/:id/members/:uid/role",
            post(admin_set_role),
        )
        .route("/api/admin/users/:id/offboard", post(admin_offboard))
        .route("/api/admin/support/:grant", get(support_view))
        .route("/api/dev/demo", get(dev_demo))
        .route("/api/dev/admin", get(dev_admin))
        .route("/api/dev/nodes", get(dev_nodes))
        .route("/api/dev/nodes/:i/:action", post(dev_node_action))
        .route("/api/dev/breach", get(dev_breach))
        .route("/api/dev/audits", get(dev_audits))
        .route("/api/dev/nodes/:i/cheat", post(dev_node_cheat))
        .route("/api/dev/breach/search", post(dev_breach_search))
        .route("/nodes/:i/v1/subscribe", get(ws_proxy))
        .route("/nodes/:i/*rest", axum::routing::any(node_proxy))
        .with_state(state.clone())
        .nest("/gate/v1", state.gate.clone().router());
    // The monorepo's web surfaces, served from one origin: the site, docs and demos at /, the todo
    // example at /todo/, the browser SDK at /sdk/, and this demo app at /casefile/.
    use tower_http::services::{ServeDir, ServeFile};
    let casefile = root.join("apps/casefile/web");
    let site = root.join("apps/site");
    api.route_service(
        "/casefile/admin",
        ServeFile::new(casefile.join("admin.html")),
    )
    .route(
        "/admin",
        get(|| async { axum::response::Redirect::permanent("/casefile/admin") }),
    )
    .nest_service(
        "/casefile",
        ServeDir::new(&casefile).not_found_service(ServeFile::new(casefile.join("index.html"))),
    )
    .nest_service("/todo", ServeDir::new(root.join("apps/todo")))
    .nest_service("/sdk", ServeDir::new(root.join("packages/haystash-js")))
    .route_service("/docs", ServeFile::new(site.join("docs.html")))
    .route_service("/demos", ServeFile::new(site.join("demos.html")))
    // For AI agents: /llms.txt indexes Markdown copies of the pages (scripts/agent-docs.mjs);
    // /llms-full.txt is the conventional name for the whole docs in one file.
    .route_service("/llms-full.txt", ServeFile::new(site.join("docs.md")))
    .route_service("/network", ServeFile::new(site.join("network.html")))
    .fallback_service(ServeDir::new(site))
    .layer(axum::middleware::map_response(utf8_text))
}

/// Static files are UTF-8, but ServeDir labels `.md` and `.txt` without a charset, and a client
/// that defaults text to Latin-1 (some agents and scripts do) would garble the typography.
async fn utf8_text(mut res: axum::response::Response) -> axum::response::Response {
    use axum::http::header::{HeaderValue, CONTENT_TYPE};
    let t = res
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    if let Some(t) = t.filter(|t| t.starts_with("text/") && !t.contains("charset")) {
        if let Ok(v) = HeaderValue::from_str(&format!("{t}; charset=utf-8")) {
            res.headers_mut().insert(CONTENT_TYPE, v);
        }
    }
    res
}

async fn config(State(st): S) -> Json<Value> {
    // Devnet: browsers reach the nodes through this server's /nodes/<i> proxy. Hosted: they
    // talk to the nodes directly at their public URLs. Either way the keys nodes must sign
    // with are pinned in the registry, so no proxy or DNS can impersonate a node.
    let mut registry = st.registry.clone();
    let hosted = st.devnet.is_none();
    if !hosted {
        for (i, n) in registry["nodes"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .enumerate()
        {
            n["url"] = json!(format!("/nodes/{i}"));
        }
    }
    Json(json!({ "registry": registry, "demo": st.demo, "hosted": hosted, "app": "Casefile" }))
}

// ---- membership ---------------------------------------------------------------------

fn role_of(db: &Connection, ws: &str, user: &str) -> rusqlite::Result<Option<(String, String)>> {
    db.query_row(
        "SELECT role, status FROM members WHERE workspace=?1 AND user_id=?2",
        params![ws, user],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn members_json(st: &AppState, db: &Connection, ws: &str) -> rusqlite::Result<Vec<Value>> {
    let mut q = db.prepare("SELECT user_id, role, status, added, removed_at, rotation_pending FROM members WHERE workspace=?1 ORDER BY added")?;
    let rows = q.query_map(params![ws], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, Option<i64>>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    let mut out = vec![];
    for row in rows {
        let (uid, role, status, added, removed_at, pending) = row?;
        let (name, email) = st.gate.user_name(&uid).unwrap_or_default();
        let account = st.gate.user_status(&uid).unwrap_or_default();
        out.push(json!({ "user_id": uid, "name": name, "email": email, "role": role, "status": status, "account": account, "added": added, "removed_at": removed_at, "rotation_pending": pending == 1 }));
    }
    Ok(out)
}

fn workspace_json(st: &AppState, db: &Connection, ws: &str) -> ApiResult<Value> {
    let (name, created): (String, i64) = db
        .query_row(
            "SELECT name, created FROM workspaces WHERE id=?1",
            params![ws],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| not_found("no such workspace"))?;
    let members = members_json(st, db, ws)?;
    let pending_removals: Vec<&Value> = members
        .iter()
        .filter(|m| m["rotation_pending"] == true)
        .map(|m| &m["user_id"])
        .collect();
    let pending_shares: Vec<&Value> = members
        .iter()
        .filter(|m| m["status"] == "invited" && m["account"] == "active")
        .map(|m| &m["user_id"])
        .collect();
    Ok(
        json!({ "id": ws, "name": name, "created": created, "members": members, "pending_removals": pending_removals, "pending_shares": pending_shares }),
    )
}

async fn my_workspaces(State(st): S, h: HeaderMap) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    let db = st.db.lock().unwrap();
    let mut q = db.prepare("SELECT workspace, role, status FROM members WHERE user_id=?1 AND status IN ('active','invited')")?;
    let rows = q
        .query_map(params![s.user], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = vec![];
    for (ws, role, status) in rows {
        let mut w = workspace_json(&st, &db, &ws)?;
        w["role"] = json!(role);
        w["my_status"] = json!(status);
        out.push(w);
    }
    Ok(Json(json!({ "workspaces": out })))
}

#[derive(Deserialize)]
struct CreateWs {
    id: String,
    name: String,
}

async fn create_workspace(
    State(st): S,
    h: HeaderMap,
    Json(r): Json<CreateWs>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    let name = r.name.trim();
    if !haystash_core::stream::valid_stream_id(&r.id) || name.is_empty() || name.len() > 80 {
        return Err(bad("workspace name must be 1-80 characters"));
    }
    let db = st.db.lock().unwrap();
    let now = now_ms() as i64;
    db.execute(
        "INSERT INTO workspaces(id, name, created_by, created) VALUES(?1, ?2, ?3, ?4)",
        params![r.id, name, s.user, now],
    )
    .map_err(|_| bad("workspace already exists"))?;
    db.execute("INSERT INTO members(workspace, user_id, role, status, added, added_by) VALUES(?1, ?2, 'owner', 'active', ?3, ?2)", params![r.id, s.user, now])?;
    Ok(Json(workspace_json(&st, &db, &r.id)?))
}

#[derive(Deserialize)]
struct AddMember {
    email: String,
    #[serde(default = "default_role")]
    role: String,
}

fn default_role() -> String {
    "member".into()
}

fn valid_role(r: &str) -> bool {
    matches!(r, "owner" | "admin" | "member")
}

fn add_member_inner(
    st: &AppState,
    ws: &str,
    email: &str,
    role: &str,
    by: &str,
) -> ApiResult<Value> {
    if !valid_role(role) {
        return Err(bad("role must be owner, admin or member"));
    }
    let uid = st.gate.find_user(email).ok_or_else(|| {
        not_found("no active account with that email — invite them to the platform first")
    })?;
    let db = st.db.lock().unwrap();
    db.query_row("SELECT 1 FROM workspaces WHERE id=?1", params![ws], |_| {
        Ok(())
    })
    .optional()?
    .ok_or_else(|| not_found("no such workspace"))?;
    match role_of(&db, ws, &uid)? {
        Some((_, s)) if s == "active" || s == "invited" => return Err(bad("already a member")),
        Some(_) => {
            db.execute("UPDATE members SET role=?3, status='invited', removed_at=NULL, rotation_pending=0, added=?4, added_by=?5 WHERE workspace=?1 AND user_id=?2", params![ws, uid, role, now_ms() as i64, by])?;
        }
        None => {
            db.execute("INSERT INTO members(workspace, user_id, role, status, added, added_by) VALUES(?1, ?2, ?3, 'invited', ?4, ?5)", params![ws, uid, role, now_ms() as i64, by])?;
        }
    }
    workspace_json(st, &db, ws)
}

fn require_manager(db: &Connection, ws: &str, user: &str) -> ApiResult<()> {
    match role_of(db, ws, user)? {
        Some((r, s)) if s == "active" && (r == "owner" || r == "admin") => Ok(()),
        _ => Err(forbidden(
            "only workspace owners and admins can manage members",
        )),
    }
}

async fn add_member(
    State(st): S,
    h: HeaderMap,
    Path(ws): Path<String>,
    Json(r): Json<AddMember>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    require_manager(&st.db.lock().unwrap(), &ws, &s.user)?;
    Ok(Json(add_member_inner(
        &st, &ws, &r.email, &r.role, &s.user,
    )?))
}

fn remove_member_inner(st: &AppState, ws: &str, uid: &str) -> ApiResult<Value> {
    let db = st.db.lock().unwrap();
    let (role, status) = role_of(&db, ws, uid)?.ok_or_else(|| not_found("not a member"))?;
    if status == "removed" {
        return Err(bad("already removed"));
    }
    if role == "owner" {
        let owners: i64 = db.query_row(
            "SELECT COUNT(*) FROM members WHERE workspace=?1 AND role='owner' AND status='active'",
            params![ws],
            |r| r.get(0),
        )?;
        if owners <= 1 {
            return Err(bad(
                "a workspace needs at least one owner; make someone else owner first",
            ));
        }
    }
    // Invited members never received a key, so no rotation is needed for them.
    let pending = (status == "active") as i64;
    db.execute("UPDATE members SET status='removed', removed_at=?3, rotation_pending=?4 WHERE workspace=?1 AND user_id=?2", params![ws, uid, now_ms() as i64, pending])?;
    workspace_json(st, &db, ws)
}

async fn remove_member(
    State(st): S,
    h: HeaderMap,
    Path((ws, uid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    require_manager(&st.db.lock().unwrap(), &ws, &s.user)?;
    Ok(Json(remove_member_inner(&st, &ws, &uid)?))
}

async fn mark_shared(
    State(st): S,
    h: HeaderMap,
    Path((ws, uid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    let db = st.db.lock().unwrap();
    require_manager(&db, &ws, &s.user)?;
    db.execute(
        "UPDATE members SET status='active' WHERE workspace=?1 AND user_id=?2 AND status='invited'",
        params![ws, uid],
    )?;
    Ok(Json(workspace_json(&st, &db, &ws)?))
}

#[derive(Deserialize)]
struct Rotated {
    user_ids: Vec<String>,
}

/// Exactly one manager rotates at a time: concurrent rotations would fork the key epoch.
async fn claim_rotation(
    State(st): S,
    h: HeaderMap,
    Path(ws): Path<String>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    let db = st.db.lock().unwrap();
    require_manager(&db, &ws, &s.user)?;
    let now = now_ms() as i64;
    let n = db.execute(
        "INSERT INTO rotation_claims(workspace, user_id, at) VALUES(?1, ?2, ?3) ON CONFLICT(workspace) DO UPDATE SET user_id=?2, at=?3 WHERE rotation_claims.at < ?4 OR rotation_claims.user_id=?2",
        params![ws, s.user, now, now - 60_000],
    )?;
    Ok(Json(json!({ "granted": n == 1 })))
}

async fn mark_rotated(
    State(st): S,
    h: HeaderMap,
    Path(ws): Path<String>,
    Json(r): Json<Rotated>,
) -> ApiResult<Json<Value>> {
    let s = st.gate.session(&h)?;
    let db = st.db.lock().unwrap();
    require_manager(&db, &ws, &s.user)?;
    for u in r.user_ids {
        db.execute("UPDATE members SET rotation_pending=0 WHERE workspace=?1 AND user_id=?2 AND status='removed'", params![ws, u])?;
    }
    db.execute(
        "DELETE FROM rotation_claims WHERE workspace=?1",
        params![ws],
    )?;
    Ok(Json(workspace_json(&st, &db, &ws)?))
}

// ---- platform admin --------------------------------------------------------------------

async fn admin_workspaces(State(st): S, h: HeaderMap) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    let db = st.db.lock().unwrap();
    let ids: Vec<String> = db
        .prepare("SELECT id FROM workspaces ORDER BY created")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut out = vec![];
    for id in ids {
        out.push(workspace_json(&st, &db, &id)?);
    }
    Ok(Json(json!({ "workspaces": out })))
}

async fn admin_add_member(
    State(st): S,
    h: HeaderMap,
    Path(ws): Path<String>,
    Json(r): Json<AddMember>,
) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    Ok(Json(add_member_inner(
        &st, &ws, &r.email, &r.role, "platform",
    )?))
}

async fn admin_remove_member(
    State(st): S,
    h: HeaderMap,
    Path((ws, uid)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    Ok(Json(remove_member_inner(&st, &ws, &uid)?))
}

#[derive(Deserialize)]
struct RoleReq {
    role: String,
}

async fn admin_set_role(
    State(st): S,
    h: HeaderMap,
    Path((ws, uid)): Path<(String, String)>,
    Json(r): Json<RoleReq>,
) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    if !valid_role(&r.role) {
        return Err(bad("role must be owner, admin or member"));
    }
    let db = st.db.lock().unwrap();
    let (old, status) = role_of(&db, &ws, &uid)?.ok_or_else(|| not_found("not a member"))?;
    if status == "removed" {
        return Err(bad("member was removed"));
    }
    if old == "owner" && r.role != "owner" {
        let owners: i64 = db.query_row(
            "SELECT COUNT(*) FROM members WHERE workspace=?1 AND role='owner' AND status='active'",
            params![ws],
            |r| r.get(0),
        )?;
        if owners <= 1 {
            return Err(bad("a workspace needs at least one owner"));
        }
    }
    db.execute(
        "UPDATE members SET role=?3 WHERE workspace=?1 AND user_id=?2",
        params![ws, uid, r.role],
    )?;
    Ok(Json(workspace_json(&st, &db, &ws)?))
}

/// Remove a user from every workspace (used when the platform deletes or offboards them).
async fn admin_offboard(
    State(st): S,
    h: HeaderMap,
    Path(uid): Path<String>,
) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    let db = st.db.lock().unwrap();
    let n = db.execute("UPDATE members SET rotation_pending = (status='active'), status='removed', removed_at=?2 WHERE user_id=?1 AND status!='removed'", params![uid, now_ms() as i64])?;
    Ok(Json(json!({ "ok": true, "workspaces": n })))
}

/// Support access with consent: open a user's grant with the support service key, read
/// exactly that one stream from the network, and return it. Every use lands in the user's log.
async fn support_view(
    State(st): S,
    h: HeaderMap,
    Path(grant): Path<String>,
) -> ApiResult<Json<Value>> {
    st.gate.require_admin(&h)?;
    let g = st.gate.active_grant(&grant)?;
    let sealed = unb64(&g.sealed).map_err(|_| bad("corrupt grant"))?;
    let secret = crypto::open_secret(&st.support, &sealed, &format!("grant|{}", g.stream))
        .map_err(|_| bad("grant cannot be opened by the support service"))?;
    let keys = StreamKeys::from_secret(secret);
    if keys.id != g.stream {
        return Err(bad("grant key does not match its stream"));
    }
    let mut r = Replica::new(keys);
    let pulled = st.net.pull(&mut r).await;
    let cols: serde_json::Map<String, Value> = r
        .store
        .cols
        .keys()
        .map(|c| (c.clone(), json!(r.store.list(c))))
        .collect();
    let (name, email) = st.gate.user_name(&g.user).unwrap_or_default();
    Ok(Json(
        json!({ "grant": g.id, "label": g.label, "user": { "id": g.user, "name": name, "email": email }, "expires": g.expires, "nodes_answered": pulled.nodes_ok, "data": cols }),
    ))
}

// ---- dev / demo -----------------------------------------------------------------------------

/// Node control exists only for the local devnet. On a hosted network the platform has no
/// access to the nodes, by design.
fn devnet(st: &AppState) -> ApiResult<&tokio::sync::Mutex<crate::devnet::Devnet>> {
    st.devnet.as_ref().ok_or_else(|| {
        ApiError(
            StatusCode::CONFLICT,
            "This is a hosted network of independent nodes. The platform can't crash, edit or read them; only their operators can.".into(),
        )
    })
}

fn require_demo(st: &AppState) -> ApiResult<()> {
    if st.demo {
        Ok(())
    } else {
        Err(not_found("not available"))
    }
}

async fn dev_demo(State(st): S) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let accounts: Value = std::fs::read_to_string(st.data_dir.join("demo.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(json!([]));
    Ok(Json(json!({ "accounts": accounts })))
}

/// The admin token, so the demo console signs itself in. Kept apart from the demo accounts:
/// a hosted deployment can then open the user app to everyone and keep the console private.
async fn dev_admin(State(st): S) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    Ok(Json(json!({ "admin_token": st.admin_token })))
}

async fn dev_nodes(State(st): S) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let local = match &st.devnet {
        Some(d) => Some(d.lock().await),
        None => None,
    };
    let mut out = vec![];
    for (i, url) in st.node_urls.iter().enumerate() {
        let online = local.as_ref().is_none_or(|net| net.online(i));
        let stats = if online {
            let mut got = None;
            for _ in 0..2 {
                // A pooled connection may still point at a crashed instance (503 + close): retry once.
                if let Ok(r) = st.http.get(format!("{url}/v1/stats")).send().await {
                    if r.status().is_success() {
                        got = r.json::<Value>().await.ok();
                        break;
                    }
                }
            }
            got
        } else {
            None
        };
        let online = online && stats.is_some();
        out.push(json!({ "index": i, "name": format!("node-{}", i + 1), "url": url, "online": online, "stats": stats }));
    }
    Ok(Json(
        json!({ "nodes": out, "quorum": st.net.quorum(), "replicas": st.net.replicas, "hosted": local.is_none() }),
    ))
}

async fn dev_audits(State(st): S) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let mut rep = st.prober.report();
    rep["node_ids"] = json!(st.net.ids());
    Ok(Json(rep))
}

/// Demo: make a node silently drop data it acknowledged (as a cheating operator would),
/// so the platform's prober catches it with verifiable evidence.
async fn dev_node_cheat(State(st): S, Path(i): Path<usize>) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    devnet(&st)?;
    let db = rusqlite::Connection::open(st.data_dir.join(format!("node-{}/node.db", i + 1)))
        .map_err(|e| bad(e.to_string()))?;
    let mut dropped = 0;
    for (stream, op) in st.prober.acknowledged_by(i) {
        dropped += db
            .execute(
                "DELETE FROM ops WHERE stream=?1 AND id=?2",
                rusqlite::params![stream, op],
            )
            .map_err(|e| bad(e.to_string()))?;
    }
    Ok(Json(
        json!({ "ok": true, "node": st.net.ids()[i], "dropped": dropped }),
    ))
}

async fn dev_node_action(
    State(st): S,
    Path((i, action)): Path<(usize, String)>,
) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let mut net = devnet(&st)?.lock().await;
    match action.as_str() {
        "stop" => net.stop(i),
        "start" => net.start(i).await.map_err(|e| bad(e.to_string()))?,
        _ => return Err(bad("action must be stop or start")),
    }
    Ok(Json(json!({ "ok": true, "online": net.online(i) })))
}

fn trunc(s: &str, n: usize) -> String {
    if s.len() > n {
        format!("{}…", &s[..n])
    } else {
        s.to_string()
    }
}

/// What an attacker who stole every disk would get.
async fn dev_breach(State(st): S) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let mut nodes = vec![];
    // On a hosted network the node disks belong to their operators; only ours is scanned here.
    for i in 0..st.devnet.as_ref().map_or(0, |_| st.node_urls.len()) {
        let dir = st.data_dir.join(format!("node-{}", i + 1));
        let (stats, rows) = haystash_node::dump_db(&dir, 12).map_err(bad)?;
        let rows: Vec<Value> = rows
            .into_iter()
            .map(|mut r| {
                for f in ["body", "sig"] {
                    if let Some(v) = r["row"][f].as_str() {
                        r["row"][f] = json!(trunc(v, 160));
                    }
                }
                r
            })
            .collect();
        nodes.push(json!({ "name": format!("node-{}", i + 1), "stats": stats, "rows": rows }));
    }
    let gate =
        rusqlite::Connection::open(st.data_dir.join("gate.db")).map_err(|e| bad(e.to_string()))?;
    let users: Vec<Value> = gate
        .prepare("SELECT email, status, substr(recovery_wrap,1,48), hex(substr(recovery_secret,1,24)) FROM users LIMIT 8")?
        .query_map([], |r| Ok(json!({ "email": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "recovery_wrap": r.get::<_, Option<String>>(2)?, "recovery_share_encrypted": r.get::<_, Option<String>>(3)? })))?
        .collect::<rusqlite::Result<_>>()?;
    let devices: Vec<Value> = gate
        .prepare("SELECT name, status, substr(wrap,1,48), hex(substr(secret,1,24)) FROM devices LIMIT 8")?
        .query_map([], |r| Ok(json!({ "device": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "wrapped_root": r.get::<_, Option<String>>(2)?, "gate_share_encrypted": r.get::<_, Option<String>>(3)? })))?
        .collect::<rusqlite::Result<_>>()?;
    let mail: Vec<Value> = gate
        .prepare("SELECT kind, substr(blob,1,64) FROM mailbox ORDER BY seq DESC LIMIT 4")?
        .query_map([], |r| {
            Ok(json!({ "kind": r.get::<_, String>(0)?, "sealed": r.get::<_, String>(1)? }))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Json(
        json!({ "nodes": nodes, "hosted": st.devnet.is_none(), "gate": { "users": users, "devices": devices, "mailbox": mail } }),
    ))
}

#[derive(Deserialize)]
struct SearchReq {
    needle: String,
}

/// Grep every byte the platform and the nodes hold on disk for a piece of plaintext.
async fn dev_breach_search(State(st): S, Json(r): Json<SearchReq>) -> ApiResult<Json<Value>> {
    require_demo(&st)?;
    let needle = r.needle.trim().to_lowercase();
    if needle.len() < 4 {
        return Err(bad("search for at least 4 characters"));
    }
    let mut files = vec![];
    let mut total = 0usize;
    let mut scanned = 0u64;
    let mut stack = vec![st.data_dir.clone()];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir)
            .map_err(|e| bad(e.to_string()))?
            .flatten()
        {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let name = p
                .strip_prefix(&st.data_dir)
                .unwrap_or(&p)
                .display()
                .to_string();
            if name == "demo.json" {
                continue; // demo credentials file, not part of any server's data
            }
            let Ok(bytes) = std::fs::read(&p) else {
                continue;
            };
            scanned += bytes.len() as u64;
            let lower = bytes.to_ascii_lowercase();
            let n = lower
                .windows(needle.len())
                .filter(|w| *w == needle.as_bytes())
                .count();
            total += n;
            files.push(json!({ "file": name, "bytes": bytes.len(), "matches": n }));
        }
    }
    files.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    Ok(Json(
        json!({ "needle": r.needle, "matches": total, "bytes_scanned": scanned, "files": files }),
    ))
}

// ---- node proxy (lets one public port reach every devnet node) ----------------------------

async fn node_proxy(
    State(st): S,
    Path((i, rest)): Path<(usize, String)>,
    axum::extract::ConnectInfo(client): axum::extract::ConnectInfo<std::net::SocketAddr>,
    method: Method,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
    body: Bytes,
) -> Response {
    let Some(base) = st.node_urls.get(i) else {
        return ApiError(StatusCode::NOT_FOUND, "no such node".into()).into_response();
    };
    let url = match q {
        Some(q) => format!("{base}/{rest}?{q}"),
        None => format!("{base}/{rest}"),
    };
    let build = || {
        let mut req = st
            .http
            .request(method.clone(), &url)
            .body(body.clone())
            .header("x-forwarded-for", client.ip().to_string());
        for h in ["content-type", "x-haystash-auth"] {
            if let Some(v) = headers.get(h) {
                req = req.header(h, v);
            }
        }
        req
    };
    let mut res = build().send().await;
    if matches!(&res, Ok(r) if r.status() == StatusCode::SERVICE_UNAVAILABLE) {
        // Stale keep-alive connection to a crashed instance; the node may be back already.
        res = build().send().await;
    }
    match res {
        Ok(resp) => {
            let status = resp.status();
            let ct = resp.headers().get("content-type").cloned();
            let bytes = resp.bytes().await.unwrap_or_default();
            let mut r = (status, bytes).into_response();
            if let Some(ct) = ct {
                r.headers_mut().insert("content-type", ct);
            }
            r
        }
        Err(_) => ApiError(
            StatusCode::BAD_GATEWAY,
            format!("node-{} is offline", i + 1),
        )
        .into_response(),
    }
}

async fn ws_proxy(State(st): S, Path(i): Path<usize>, ws: WebSocketUpgrade) -> Response {
    let Some(base) = st.node_urls.get(i).cloned() else {
        return ApiError(StatusCode::NOT_FOUND, "no such node".into()).into_response();
    };
    let target = format!("{}/v1/subscribe", base.replacen("http", "ws", 1));
    let Ok((upstream, _)) = tokio_tungstenite::connect_async(&target).await else {
        return ApiError(
            StatusCode::BAD_GATEWAY,
            format!("node-{} is offline", i + 1),
        )
        .into_response();
    };
    ws.on_upgrade(move |client| async move {
        use tokio_tungstenite::tungstenite::Message as TMsg;
        let (mut up_tx, mut up_rx) = upstream.split();
        let (mut cl_tx, mut cl_rx) = client.split();
        loop {
            tokio::select! {
                m = cl_rx.next() => match m {
                    Some(Ok(AxMsg::Text(t))) => { if up_tx.send(TMsg::Text(t)).await.is_err() { break } }
                    Some(Ok(AxMsg::Ping(_))) | Some(Ok(AxMsg::Pong(_))) | Some(Ok(AxMsg::Binary(_))) => {}
                    _ => break,
                },
                m = up_rx.next() => match m {
                    Some(Ok(TMsg::Text(t))) => { if cl_tx.send(AxMsg::Text(t)).await.is_err() { break } }
                    Some(Ok(TMsg::Ping(_))) | Some(Ok(TMsg::Pong(_))) | Some(Ok(TMsg::Binary(_))) | Some(Ok(TMsg::Frame(_))) => {}
                    _ => break,
                },
            }
        }
        let _ = cl_tx.send(AxMsg::Close(None)).await;
    })
}
