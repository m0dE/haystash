//! Where a device keeps its keys and its position: one opaque blob, supplied by the app.
//!
//! The blob holds the device's secret keys. An app that wants them in the operating system's
//! key store, or behind a PIN, does that in its own [`Vault`].

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub trait Vault: Send + Sync {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>>;
    /// Replace the blob. Must be all or nothing: a crash leaves the old blob or the new one.
    fn save(&self, bytes: &[u8]) -> std::io::Result<()>;
}

/// A file readable by its owner only, replaced by rename. For examples and tests.
pub struct FileVault(pub PathBuf);

impl Vault for FileVault {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.0) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn save(&self, bytes: &[u8]) -> std::io::Result<()> {
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let temp = self.0.with_extension("tmp");
        let mut open = std::fs::OpenOptions::new();
        open.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        let mut f = open.open(&temp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&temp, &self.0)
    }
}

/// In memory. Clones share the blob, so a test can drop a device and open it again.
#[derive(Clone, Default)]
pub struct MemVault(pub Arc<Mutex<Option<Vec<u8>>>>);

impl Vault for MemVault {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save(&self, bytes: &[u8]) -> std::io::Result<()> {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
}
