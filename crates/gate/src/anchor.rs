//! The manifest's rollback anchor: the newest manifest version the gate signed, and the hash of
//! that claim, kept outside the project's Postgres database.
//!
//! Every manifest version the gate ever signed is validly signed, so someone with SQL access
//! could delete the newest rows of `hs_gate.manifest` (and a column's `hs_lock_` constraint) and
//! the server would treat a locked column as open again. The anchor stops that: the gate stores
//! it after every new version (before the caller is answered) and refuses to start, or to serve
//! or extend the manifest, while the newest stored version is behind it.
//!
//! A self-hosted server keeps it as a file in its data directory ([`FileAnchor`],
//! `manifest.anchor`), which is backed up and restored with Postgres. A host keeps it wherever
//! it keeps what must survive the project's database (Haystash Cloud: its control database),
//! by implementing [`ManifestAnchor`].

use anyhow::{bail, Context};
use std::path::PathBuf;
use std::sync::Mutex;

/// Where the newest manifest version and its claim's hash are kept, outside the project's
/// database. `load` is `None` before the first manifest. `store` must be durable when it
/// returns: the gate answers the caller only after it does.
#[async_trait::async_trait]
pub trait ManifestAnchor: Send + Sync {
    async fn load(&self) -> anyhow::Result<Option<(u64, String)>>;
    async fn store(&self, version: u64, hash: &str) -> anyhow::Result<()>;
}

/// The anchor as a file (`<data dir>/manifest.anchor`, mode 0600), replaced whole on every
/// store (written beside it, synced, renamed over it).
pub struct FileAnchor {
    path: PathBuf,
}

impl FileAnchor {
    pub fn new(path: impl Into<PathBuf>) -> FileAnchor {
        FileAnchor { path: path.into() }
    }
}

const FILE_HEADER: &str = "haystash-manifest-anchor v1";

#[async_trait::async_trait]
impl ManifestAnchor for FileAnchor {
    async fn load(&self) -> anyhow::Result<Option<(u64, String)>> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(e).with_context(|| format!("cannot read {}", path.display()))
                }
            };
            let mut lines = text.lines();
            let damaged = || {
                anyhow::anyhow!(
                    "{} is damaged; restore it from the backup it was taken with",
                    path.display()
                )
            };
            if lines.next() != Some(FILE_HEADER) {
                return Err(damaged());
            }
            let mut parts = lines.next().ok_or_else(damaged)?.split(' ');
            let version = parts
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .ok_or_else(damaged)?;
            let hash = parts.next().filter(|h| !h.is_empty()).ok_or_else(damaged)?;
            Ok(Some((version, hash.to_string())))
        })
        .await?
    }

    async fn store(&self, version: u64, hash: &str) -> anyhow::Result<()> {
        if hash.contains(char::is_whitespace) || hash.is_empty() {
            bail!("a manifest anchor hash has no spaces");
        }
        let path = self.path.clone();
        let text = format!("{FILE_HEADER}\n{version} {hash}\n");
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            use std::io::Write;
            let tmp = path.with_extension("anchor.new");
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(&tmp)
                .with_context(|| format!("cannot write {}", tmp.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            drop(f);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::rename(&tmp, &path)
                .with_context(|| format!("cannot replace {}", path.display()))?;
            if let Some(dir) = path.parent() {
                if let Ok(d) = std::fs::File::open(dir) {
                    let _ = d.sync_all();
                }
            }
            Ok(())
        })
        .await?
    }
}

/// The anchor in memory: for tests, and for a gate whose manifest nobody else could roll back.
#[derive(Default)]
pub struct MemoryAnchor(Mutex<Option<(u64, String)>>);

#[async_trait::async_trait]
impl ManifestAnchor for MemoryAnchor {
    async fn load(&self) -> anyhow::Result<Option<(u64, String)>> {
        Ok(self.0.lock().unwrap().clone())
    }

    async fn store(&self, version: u64, hash: &str) -> anyhow::Result<()> {
        *self.0.lock().unwrap() = Some((version, hash.to_string()));
        Ok(())
    }
}
