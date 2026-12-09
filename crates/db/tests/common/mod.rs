//! Test harness: a fresh database on the `scripts/pg-dev.sh` cluster (never any other Postgres)
//! and a fresh data directory per server, both removed afterwards, also on panic.
#![allow(dead_code)]

use haystash_core::crypto;
use haystash_core::custody::RecoveryCode;
use haystash_core::encoding::base32;
use haystash_core::locked::{lock_row, ManifestBody, ManifestColumn};
use haystash_db::catalog::LockState;
use haystash_db::schema::put_lock_constraint;
use haystash_db::{
    advance_manifest, create_table, rebuild_policies, Access, AppState, ColumnSpec, Config, Running,
};
use haystash_sdk::transport::native::Native;
use haystash_sdk::{Account, Platform};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub const PW: &str = "a long enough password";
/// The password behind `IMPORTED_HASH`.
pub const IMPORTED_PW: &str = "the imported password";
/// bcrypt (cost 4) of `IMPORTED_PW`, as another system would have stored it.
pub const IMPORTED_HASH: &str = "$2b$04$vZtATkZEmxM6xJEuqJMz0.SFZ9L1rzM4ezPZZONDfWdQNVlTNlcu2";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The pg-dev cluster's URL (port 54329), with the database name replaced.
fn url_for(db: &str) -> String {
    let out = Command::new(repo().join("scripts/pg-dev.sh"))
        .arg("url")
        .output()
        .expect("scripts/pg-dev.sh url");
    let url = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(
        url.contains(":54329/"),
        "tests only use the pg-dev cluster on port 54329"
    );
    let (base, _) = url.rsplit_once('/').unwrap();
    format!("{base}/{db}")
}

/// The same database URL connecting as `user`.
pub fn url_as(url: &str, user: &str) -> String {
    url.replacen("://haystash@", &format!("://{user}@"), 1)
}

/// Run `sql` as the cluster's superuser in the cluster's own database; it must succeed.
pub fn psql(sql: &str) {
    if let Err(e) = psql_in("haystash", sql) {
        panic!("psql failed: {e}");
    }
}

/// `CREATE DATABASE hs_test_<random>`, dropped (with its connections) when this is dropped.
pub struct TestDb {
    pub name: String,
    pub url: String,
}

impl TestDb {
    pub fn create() -> TestDb {
        Self::create_owned_by(None)
    }

    /// A database owned by `owner` (a role on the cluster), connected to as that role.
    pub fn create_owned_by(owner: Option<&TestRole>) -> TestDb {
        let name = format!("hs_test_{}", base32(&crypto::random::<10>()).to_lowercase());
        match owner {
            None => psql(&format!("CREATE DATABASE {name}")),
            Some(r) => psql(&format!("CREATE DATABASE {name} OWNER {}", r.name)),
        }
        let url = url_for(&name);
        TestDb {
            url: owner.map_or(url.clone(), |r| url_as(&url, &r.name)),
            name,
        }
    }
}

/// A role on the dev cluster, `hs_test_role_<random>`, dropped when this is dropped. Declare it
/// before anything that uses it, so it is dropped after them.
pub struct TestRole {
    pub name: String,
}

impl TestRole {
    /// `attributes`: e.g. `"LOGIN CREATEROLE"` or `"NOLOGIN"`.
    pub fn create(attributes: &str) -> TestRole {
        let name = format!(
            "hs_test_role_{}",
            base32(&crypto::random::<8>()).to_lowercase()
        );
        psql(&format!("CREATE ROLE {name} {attributes}"));
        TestRole { name }
    }
}

impl Drop for TestRole {
    fn drop(&mut self) {
        psql(&format!("DROP ROLE IF EXISTS {}", self.name));
    }
}

impl Drop for TestDb {
    /// Drops the database, then the API roles its server made (`hs_user_<id>`, `hs_anon_<id>`):
    /// roles belong to the cluster and would outlive it.
    fn drop(&mut self) {
        let project = Command::new("psql")
            .arg(url_for(&self.name))
            .args([
                "-qAtc",
                "SELECT value #>> '{}' FROM haystash.meta WHERE key = 'project_id'",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        psql(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.name
        ));
        if let Some(roles) = project
            .as_deref()
            .and_then(|p| haystash_db::pg::ApiRoles::for_project(p).ok())
        {
            let drop = format!("DROP ROLE IF EXISTS {}, {}", roles.user, roles.anon);
            let _ = psql_in("haystash", &drop);
        }
    }
}

/// Run `sql` as the cluster's superuser in database `db`; its output, or the error text.
pub fn psql_in(db: &str, sql: &str) -> Result<String, String> {
    let out = Command::new("psql")
        .arg(url_for(db))
        .args(["-v", "ON_ERROR_STOP=1", "-qAtc", sql])
        .output()
        .expect("psql");
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).to_string())
    }
}

pub fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hs-db-test-{}",
        base32(&crypto::random::<8>()).to_lowercase()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A response: its status, headers and JSON body (`null` when empty, a string when not JSON).
pub struct Response {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Value,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
    pub fn rows(&self) -> &Vec<Value> {
        self.body["rows"]
            .as_array()
            .unwrap_or_else(|| panic!("no rows in {} {}", self.status, self.body))
    }
    pub fn code(&self) -> &str {
        self.body["error"].as_str().unwrap_or("")
    }
}

/// A running server on a random port against its own database and data directory.
pub struct Server {
    pub run: Option<Running>,
    pub dir: PathBuf,
    pub http: reqwest::Client,
    pub platform: Platform,
    pub base: String,
    pub admin_token: String,
    pub service_key: String,
    pub db: TestDb,
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.run.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The test configuration: `db`, data directory `dir`, a free port, and `origins`.
pub fn config(db: &TestDb, dir: &Path, origins: &[&str]) -> Config {
    let mut cfg = Config::new(db.url.clone());
    cfg.data_dir = dir.to_path_buf();
    cfg.port = 0;
    cfg.origins = origins.iter().map(|s| s.to_string()).collect();
    cfg
}

pub async fn start() -> Server {
    start_with(&[]).await
}

pub async fn start_with(origins: &[&str]) -> Server {
    start_configured(TestDb::create(), |c| {
        c.origins = origins.iter().map(|s| s.to_string()).collect()
    })
    .await
}

/// A server on `db`, with the test configuration adjusted by `adjust`.
pub async fn start_configured(db: TestDb, adjust: impl FnOnce(&mut Config)) -> Server {
    let dir = temp_dir();
    let mut cfg = config(&db, &dir, &[]);
    adjust(&mut cfg);
    let run = match haystash_db::start(cfg).await {
        Ok(run) => run,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            panic!("server starts: {e:#}");
        }
    };
    run.state.gate.set_failure_floor_ms(0);
    let service_key = run
        .service_key
        .clone()
        .expect("first start makes a service key");
    Server {
        base: run.base_url.clone(),
        admin_token: run.admin_token.clone(),
        platform: platform(&run.base_url),
        http: haystash_db::tls::http_client(),
        run: Some(run),
        dir,
        service_key,
        db,
    }
}

/// The SDK's view of the server at `base`.
pub fn platform(base: &str) -> Platform {
    Platform::new(base, Native::new(std::time::Duration::from_secs(30)))
}

pub async fn send(rb: reqwest::RequestBuilder) -> Response {
    let r = rb.send().await.expect("request");
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    let text = r.text().await.unwrap();
    let body = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Response {
        status,
        headers,
        body,
    }
}

/// Who a request is sent as.
#[derive(Clone, Copy)]
pub enum As<'a> {
    Anon,
    User(&'a Account),
    Service,
}

impl Server {
    pub fn st(&self) -> &Arc<AppState> {
        &self.run.as_ref().unwrap().state
    }

    pub fn manifest(&self) -> ManifestBody {
        self.st().manifest_body().expect("a manifest")
    }

    pub async fn sign_up(&self, email: &str) -> (Account, RecoveryCode) {
        Account::sign_up(&self.platform, email, "Test", PW, "test device")
            .await
            .expect("sign up")
    }

    /// A request to `path`, with no credentials.
    fn request(&self, method: &str, path: &str) -> reqwest::RequestBuilder {
        self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        )
    }

    pub fn req(&self, method: &str, path: &str, who: As) -> reqwest::RequestBuilder {
        let rb = self.request(method, path);
        match who {
            As::Anon => rb,
            As::User(a) => rb.bearer_auth(&a.session),
            As::Service => rb.header("apikey", &self.service_key),
        }
    }

    pub async fn get(&self, path: &str, who: As<'_>) -> Response {
        send(self.req("GET", path, who)).await
    }

    /// A write carrying the current manifest version, as a client that is up to date sends it.
    pub async fn write(
        &self,
        method: &str,
        path: &str,
        who: As<'_>,
        body: Option<Value>,
    ) -> Response {
        let mut rb = self.req(method, path, who).header(
            "x-haystash-manifest",
            self.st().manifest_version().to_string(),
        );
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        send(rb).await
    }

    /// A row as `user` would insert it: locked values encrypted on the device (§3.2).
    pub fn lock(&self, user: &Account, table: &str, row: Value) -> Value {
        let mut row: Map<String, Value> = row.as_object().unwrap().clone();
        lock_row(
            user.keys(),
            &self.manifest(),
            table,
            &user.user_id,
            &mut row,
        )
        .unwrap();
        Value::Object(row)
    }

    /// A superuser connection to the test database, for checks under the API.
    pub async fn pg(&self) -> tokio_postgres::Client {
        let (client, conn) = tokio_postgres::connect(&self.db.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
    }

    /// `notes`: owner access; `title text`, `n integer`, and `body` locked (logical type text).
    pub async fn notes(&self) {
        create_table(
            self.st(),
            "notes",
            Access::Owner,
            &[
                col("title", "text"),
                col("n", "integer"),
                ColumnSpec {
                    locked: true,
                    ..col("body", "text")
                },
            ],
            false,
        )
        .await
        .unwrap();
    }

    /// `letters`: owner access, `body` in state `locking` (logical type text), made the way a
    /// lock's first step makes it (§5): constraint and policies in one transaction, then the
    /// manifest.
    pub async fn letters_locking(&self) {
        create_table(
            self.st(),
            "letters",
            Access::Owner,
            &[col("body", "text")],
            false,
        )
        .await
        .unwrap();
        let mut conn = self.st().pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        put_lock_constraint(&tx, "letters", "body", "text", LockState::Locking)
            .await
            .unwrap();
        rebuild_policies(&tx, &self.st().roles, None, "letters")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        advance_manifest(
            self.st(),
            &[manifest_column("letters", "body", "text", "locking")],
        )
        .await
        .unwrap();
    }

    /// An admin API call with the admin token.
    pub async fn admin(&self, method: &str, path: &str, body: Option<Value>) -> Response {
        let mut rb = self
            .request(method, path)
            .header("x-admin-token", &self.admin_token);
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        send(rb).await
    }

    /// Import one user with `IMPORTED_HASH` as their password hash.
    pub async fn import_user(&self, id: &str, email: &str) {
        let r = self
            .admin(
                "POST",
                "/admin/import/users",
                Some(json!([{ "id": id, "email": email, "password_hash": IMPORTED_HASH }])),
            )
            .await;
        assert_eq!(r.body["imported"], 1, "{}", r.body);
    }

    /// Claim an imported account (§7.4): sign up with its email and imported password.
    pub async fn claim(&self, email: &str) -> Account {
        Account::sign_up(&self.platform, email, "Claimed", IMPORTED_PW, "test device")
            .await
            .expect("claim")
            .0
    }

    /// Stop the server and start a new one on the same database and data directory, as a
    /// restart (or a crash and restart) would.
    pub async fn restart(&mut self) {
        let cfg = self.stop().await;
        self.resume(cfg).await;
    }

    /// Stop the server (the database and data directory stay); its configuration, for
    /// [`Server::resume`].
    pub async fn stop(&mut self) -> Config {
        let run = self.run.take().expect("running");
        let cfg = run.state.cfg.clone();
        run.stop().await;
        cfg
    }

    /// Start a stopped server again with `cfg`.
    pub async fn resume(&mut self, cfg: Config) {
        let run = haystash_db::start(cfg).await.expect("server restarts");
        run.state.gate.set_failure_floor_ms(0);
        self.base = run.base_url.clone();
        self.platform = platform(&run.base_url);
        self.run = Some(run);
    }

    /// The lock state of `table.column` as the admin API reports it (`null` when unlocked).
    pub async fn lock_of(&self, table: &str, column: &str) -> Value {
        let t = self
            .admin("GET", &format!("/admin/tables/{table}"), None)
            .await;
        assert_eq!(t.status, 200, "{}", t.body);
        t.body["columns"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == column)
            .unwrap_or_else(|| panic!("no column {column} in {}", t.body))["lock"]
            .clone()
    }

    /// The stored cells of `table.column`, by owner, ordered by `id`.
    pub async fn cells(&self, table: &str, column: &str) -> Vec<(String, Option<String>)> {
        self.pg()
            .await
            .query(
                &format!("SELECT owner, {column}::text FROM {table} ORDER BY id"),
                &[],
            )
            .await
            .unwrap()
            .iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    }

    /// `POST path {}` with the admin token.
    pub async fn admin_post(&self, path: &str) -> Response {
        self.admin("POST", path, Some(json!({}))).await
    }
}

pub fn col(name: &str, ty: &str) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        ty: ty.into(),
        nullable: true,
        locked: false,
        primary_key: false,
    }
}

/// [`col`], locked.
pub fn locked_col(name: &str, ty: &str) -> ColumnSpec {
    ColumnSpec {
        locked: true,
        ..col(name, ty)
    }
}

impl Server {
    /// Make table `name` with `columns` (and the server's own `id`, `owner` and `created_at`),
    /// as `POST /admin/tables` would.
    pub async fn table(&self, name: &str, access: Access, columns: &[ColumnSpec]) {
        create_table(self.st(), name, access, columns, false)
            .await
            .unwrap();
    }

    /// Run `sql` on the test database as the cluster's superuser.
    pub async fn sql(&self, sql: &str) {
        self.pg().await.batch_execute(sql).await.unwrap();
    }
}

/// A manifest entry for `table.column` (its `since` is set when the manifest advances).
pub fn manifest_column(table: &str, column: &str, logical: &str, state: &str) -> ManifestColumn {
    ManifestColumn {
        table: table.into(),
        column: column.into(),
        logical_type: logical.into(),
        state: state.into(),
        since: 0,
    }
}
