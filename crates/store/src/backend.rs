//! Where the store keeps its objects: a folder, a bucket or memory.
//!
//! Four operations are all the store needs. `put_if_absent` is the one that matters: it either
//! creates the object or reports that it exists, atomically, so two writers can never both
//! claim the same position of a log. Folders do it with a hard link, buckets with a
//! conditional write.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Clone)]
pub enum Backend {
    Folder(Arc<PathBuf>),
    Memory(Memory),
    S3(Arc<crate::s3::S3>),
    Faulty(Faulty),
}

/// Objects in memory, for tests. Clones share the objects.
#[derive(Clone, Default)]
pub struct Memory(pub Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl Memory {
    /// A separate copy of every object: a second store with the same past.
    pub fn fork(&self) -> Memory {
        Memory(Arc::new(Mutex::new(self.0.lock().unwrap().clone())))
    }
}

/// A backend that fails on purpose, for tests: operation number `fail_at` (counting from 1)
/// returns an error, either before it takes effect or after.
#[derive(Clone)]
pub struct Faulty {
    pub inner: Arc<Backend>,
    pub countdown: Arc<AtomicI64>,
    pub after_effect: bool,
}

impl Faulty {
    pub fn new(inner: Backend, fail_at: i64, after_effect: bool) -> Self {
        Faulty {
            inner: Arc::new(inner),
            countdown: Arc::new(AtomicI64::new(fail_at)),
            after_effect,
        }
    }
    /// True if this operation is the one that fails.
    fn fails(&self) -> bool {
        self.countdown.fetch_sub(1, Ordering::SeqCst) == 1
    }
}

const INJECTED: &str = "injected failure";

impl Backend {
    pub fn folder(dir: impl Into<PathBuf>) -> Backend {
        Backend::Folder(Arc::new(dir.into()))
    }
    pub fn memory() -> Backend {
        Backend::Memory(Memory::default())
    }

    /// Create `key` with `bytes`. `Ok(false)` if it already exists (nothing is written).
    pub async fn put_if_absent(&self, key: &str, bytes: Vec<u8>) -> Result<bool> {
        match self {
            Backend::Folder(dir) => {
                let path = dir.join(key);
                blocking(move || folder_put(&path, &bytes, false)).await
            }
            Backend::Memory(m) => {
                let mut map = m.0.lock().unwrap();
                if map.contains_key(key) {
                    return Ok(false);
                }
                map.insert(key.into(), bytes);
                Ok(true)
            }
            Backend::S3(s3) => s3.put(key, bytes, true).await,
            Backend::Faulty(f) => {
                let fails = f.fails();
                if fails && !f.after_effect {
                    return Err(INJECTED.into());
                }
                let r = Box::pin(f.inner.put_if_absent(key, bytes)).await;
                if fails {
                    return Err(INJECTED.into());
                }
                r
            }
        }
    }

    /// Write `key`, replacing what is there.
    pub async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        match self {
            Backend::Folder(dir) => {
                let path = dir.join(key);
                blocking(move || folder_put(&path, &bytes, true).map(|_| ())).await
            }
            Backend::Memory(m) => {
                m.0.lock().unwrap().insert(key.into(), bytes);
                Ok(())
            }
            Backend::S3(s3) => s3.put(key, bytes, false).await.map(|_| ()),
            Backend::Faulty(f) => {
                let fails = f.fails();
                if fails && !f.after_effect {
                    return Err(INJECTED.into());
                }
                let r = Box::pin(f.inner.put(key, bytes)).await;
                if fails {
                    return Err(INJECTED.into());
                }
                r
            }
        }
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self {
            Backend::Folder(dir) => {
                let path = dir.join(key);
                blocking(move || match std::fs::read(&path) {
                    Ok(b) => Ok(Some(b)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(e.to_string()),
                })
                .await
            }
            Backend::Memory(m) => Ok(m.0.lock().unwrap().get(key).cloned()),
            Backend::S3(s3) => s3.get(key).await,
            Backend::Faulty(f) => {
                if f.fails() {
                    return Err(INJECTED.into());
                }
                Box::pin(f.inner.get(key)).await
            }
        }
    }

    /// Delete `key`. Deleting what is not there is not an error.
    pub async fn delete(&self, key: &str) -> Result<()> {
        match self {
            Backend::Folder(dir) => {
                let path = dir.join(key);
                blocking(move || match std::fs::remove_file(&path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e.to_string()),
                })
                .await
            }
            Backend::Memory(m) => {
                m.0.lock().unwrap().remove(key);
                Ok(())
            }
            Backend::S3(s3) => s3.delete(key).await,
            Backend::Faulty(f) => {
                let fails = f.fails();
                if fails && !f.after_effect {
                    return Err(INJECTED.into());
                }
                let r = Box::pin(f.inner.delete(key)).await;
                if fails {
                    return Err(INJECTED.into());
                }
                r
            }
        }
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| e.to_string())?
}

static TEMP: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` to a temporary file beside `path`, flush it to disk, then give it its name:
/// by a hard link when it must not replace anything (the link fails if the name exists), by a
/// rename when it may. Either way a reader sees the whole object or none of it.
fn folder_put(path: &Path, bytes: &[u8], replace: bool) -> Result<bool> {
    let dir = path.parent().ok_or("a key needs a folder")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let temp = dir.join(format!(
        ".tmp-{}-{}",
        std::process::id(),
        TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut f = std::fs::File::create(&temp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(e.to_string());
    }
    let named = if replace {
        std::fs::rename(&temp, path).map(|_| true)
    } else {
        let r = std::fs::hard_link(&temp, path);
        let _ = std::fs::remove_file(&temp);
        match r {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    };
    let created = named.map_err(|e| e.to_string())?;
    // The name itself must survive a power cut.
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(created)
}
