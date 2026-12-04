//! Tests only (feature `test-util`): a Key Gate on a fresh database of the development Postgres
//! (`scripts/pg-dev.sh`, port 54329), dropped with its connections when the [`TestDb`] is.
//!
//! `HAYSTASH_TEST_DATABASE_URL` points it at another cluster; without it, only the pg-dev
//! cluster is ever used.

use crate::{store, Gate, GateConfig, GateOptions};
use haystash_core::crypto;
use haystash_core::encoding::base32;
use std::path::Path;
use std::sync::Arc;

/// The admin token of every gate [`TestDb::config`] makes.
pub const ADMIN_TOKEN: &str = "test-admin-token";

/// The development cluster's URL, ending in `/<database>`.
pub fn dev_url() -> String {
    if let Ok(url) = std::env::var("HAYSTASH_TEST_DATABASE_URL") {
        return url;
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/pg-dev.sh");
    let out = std::process::Command::new(&script)
        .arg("url")
        .output()
        .expect("scripts/pg-dev.sh url");
    let url = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(
        url.contains(":54329/"),
        "tests only use the pg-dev cluster on port 54329 (start it with scripts/pg-dev.sh start)"
    );
    url
}

fn with_database(url: &str, db: &str) -> String {
    let (base, _) = url.rsplit_once('/').expect("a URL with a database name");
    format!("{base}/{db}")
}

/// Run `sql` on the cluster's own database, on a thread of its own (callable from `Drop`).
fn on_cluster(sql: String) {
    let url = dev_url();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
                .await
                .expect("connect to the test cluster");
            tokio::spawn(conn);
            client.batch_execute(&sql).await
        })
    })
    .join()
    .expect("cluster statement")
    .expect("cluster statement");
}

/// A database `hs_gate_test_<random>` on the test cluster, dropped (with its connections) when
/// this is dropped. Every configuration it makes shares one manifest anchor (in memory), as a
/// server's restarts share its data directory.
pub struct TestDb {
    pub name: String,
    pub url: String,
    pub anchor: Arc<crate::anchor::MemoryAnchor>,
}

impl TestDb {
    pub fn create() -> TestDb {
        let name = format!(
            "hs_gate_test_{}",
            base32(&crypto::random::<10>()).to_lowercase()
        );
        on_cluster(format!("CREATE DATABASE {name}"));
        TestDb {
            url: with_database(&dev_url(), &name),
            name,
            anchor: Arc::new(crate::anchor::MemoryAnchor::default()),
        }
    }

    /// A new pool on this database.
    pub fn pool(&self) -> deadpool_postgres::Pool {
        store::plain_pool(&self.url, 4).expect("pool")
    }

    /// A gate configuration on this database: a fresh pool, schema `hs_gate`, a random master
    /// key, admin token [`ADMIN_TOKEN`], no services or witnesses, no rate limit, this
    /// database's manifest anchor.
    pub fn config(&self) -> GateConfig {
        GateConfig {
            pool: self.pool(),
            schema: store::DEFAULT_SCHEMA.into(),
            master_key: crypto::random::<32>(),
            admin_token: ADMIN_TOKEN.into(),
            services: vec![],
            witnesses: vec![],
            rate_per_sec: 0.0,
            trust_forwarded: false,
            max_deletes_ceiling: 20,
            manifest_anchor: self.anchor.clone(),
        }
    }

    /// A plain connection to this database with `search_path` set to `hs_gate`, for tests that
    /// look at or change rows directly.
    pub async fn client(&self) -> tokio_postgres::Client {
        let (client, conn) = tokio_postgres::connect(&self.url, tokio_postgres::NoTls)
            .await
            .expect("connect to the test database");
        tokio::spawn(conn);
        client
            .batch_execute("SET search_path TO hs_gate")
            .await
            .unwrap();
        client
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        on_cluster(format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name));
    }
}

/// A gate opened with `opts` on a fresh test database ([`TestDb::config`]).
pub async fn test_gate(opts: GateOptions) -> (Arc<Gate>, TestDb) {
    let db = TestDb::create();
    let gate = Gate::open_with(db.config(), opts).await.expect("open the gate");
    (gate, db)
}

/// A password hash as `gate` stores it in `table` (`users` or `imports`) for `id`: sealed under
/// its master key. For tests that write rows directly.
pub fn sealed_pw(gate: &Gate, table: &str, id: &str, pw: &str) -> String {
    gate.seal_pw(table, id, pw)
}
