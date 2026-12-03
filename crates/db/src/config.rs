//! Configuration (`docs/db/SPEC.md` §1) and the secret files in the data directory.

use anyhow::{bail, Context};
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Config {
    /// Postgres connection string. Its role owns the database and can create roles.
    pub database_url: String,
    /// Holds `gate.db`, `gate.master.key`, `admin.token`, `service.key.hash`.
    pub data_dir: PathBuf,
    /// Listen address.
    pub bind: String,
    /// Listen port (0 picks a free one).
    pub port: u16,
    /// Browser origins allowed to call `/v1` and `/gate` (CORS). `*` allows any.
    pub origins: Vec<String>,
    /// Where `apps/` and `packages/` are found for static files.
    pub web_dir: PathBuf,
    /// Behind a reverse proxy that sets `x-forwarded-for`: per-address limits use that header
    /// (`HAYSTASH_TRUST_PROXY=1`). Off by default.
    pub trust_proxy: bool,
}

/// Never prints the database password.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &redact_url(&self.database_url))
            .field("data_dir", &self.data_dir)
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("origins", &self.origins)
            .field("web_dir", &self.web_dir)
            .field("trust_proxy", &self.trust_proxy)
            .finish()
    }
}

/// A connection string with any password replaced by `***`, in URL form
/// (`postgres://user:pw@host`) and key-value form (`password=pw`, also as a URL query).
///
/// tokio-postgres takes a URL's user-info up to its first `@`, so a password may hold `/` or
/// `?`. Redaction runs from the first `:` of the user-info to that `@`, or to a later `@` that
/// still comes before the end of the host, so an unescaped `@` in a password is hidden too.
pub fn redact_url(url: &str) -> String {
    let mut out = url.to_string();
    let prefix = ["postgres://", "postgresql://"]
        .into_iter()
        .find(|p| url.starts_with(p));
    if let Some(prefix) = prefix {
        let base = prefix.len();
        let rest = &url[base..];
        if let Some(first_at) = rest.find('@') {
            let after = &rest[first_at + 1..];
            let host_end = after.find(['/', '?']).unwrap_or(after.len());
            let end = after[..host_end]
                .rfind('@')
                .map_or(first_at, |i| first_at + 1 + i);
            if let Some(colon) = rest[..first_at].find(':') {
                out.replace_range(base + colon + 1..base + end, "***");
            }
        }
    }
    let kv = regex::Regex::new(r"(?i)(password\s*=\s*)('(?:[^'\\]|\\.)*'|[^\s&]*)")
        .expect("valid regex");
    kv.replace_all(&out, "${1}***").into_owned()
}

/// Flags and environment variables, flag first: `--database-url`/`DATABASE_URL` and so on.
const SETTINGS: [(&str, &str); 7] = [
    ("--database-url", "DATABASE_URL"),
    ("--data-dir", "HAYSTASH_DATA_DIR"),
    ("--port", "PORT"),
    ("--bind", "HAYSTASH_BIND"),
    ("--origins", "HAYSTASH_ORIGINS"),
    ("--web-dir", "HAYSTASH_WEB_DIR"),
    ("--trust-proxy", "HAYSTASH_TRUST_PROXY"),
];

impl Config {
    /// Defaults for everything but the database (§1).
    pub fn new(database_url: impl Into<String>) -> Config {
        Config {
            database_url: database_url.into(),
            data_dir: PathBuf::from(".haystash-db"),
            bind: "127.0.0.1".into(),
            port: 7400,
            origins: Vec::new(),
            web_dir: default_web_dir(),
            trust_proxy: false,
        }
    }

    /// From command-line flags (`--name value` or `--name=value`), then the environment.
    pub fn from_args_and_env(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Config> {
        let mut flags: Vec<(String, String)> = Vec::new();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let (name, value) = match arg.split_once('=') {
                Some((n, v)) => (n.to_string(), v.to_string()),
                None => {
                    let v = args
                        .next()
                        .with_context(|| format!("{arg} needs a value"))?;
                    (arg, v)
                }
            };
            if !SETTINGS.iter().any(|(f, _)| *f == name) {
                bail!(
                    "unknown option {name}; options: {}",
                    SETTINGS.map(|(f, _)| f).join(", ")
                );
            }
            flags.push((name, value));
        }
        let get = |flag: &str, var: &str| {
            flags
                .iter()
                .rev()
                .find(|(n, _)| n == flag)
                .map(|(_, v)| v.clone())
                .or_else(|| env(var))
                .filter(|v| !v.is_empty())
        };
        let url = get("--database-url", "DATABASE_URL")
            .context("DATABASE_URL is required (a Postgres 14+ connection string)")?;
        let mut cfg = Config::new(url);
        if let Some(d) = get("--data-dir", "HAYSTASH_DATA_DIR") {
            cfg.data_dir = d.into();
        }
        if let Some(p) = get("--port", "PORT") {
            cfg.port = p
                .parse()
                .with_context(|| format!("PORT {p:?} is not a port"))?;
        }
        if let Some(b) = get("--bind", "HAYSTASH_BIND") {
            cfg.bind = b;
        }
        if let Some(o) = get("--origins", "HAYSTASH_ORIGINS") {
            cfg.origins = o
                .split(',')
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(w) = get("--web-dir", "HAYSTASH_WEB_DIR") {
            cfg.web_dir = w.into();
        }
        if let Some(t) = get("--trust-proxy", "HAYSTASH_TRUST_PROXY") {
            cfg.trust_proxy = match t.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => bail!("HAYSTASH_TRUST_PROXY {t:?} must be 1 or 0"),
            };
        }
        Ok(cfg)
    }

    pub fn from_env() -> anyhow::Result<Config> {
        Self::from_args_and_env(std::env::args().skip(1), |k| std::env::var(k).ok())
    }
}

/// The repository root this binary was built from, if it is still there; else the current
/// directory.
fn default_web_dir() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if root.join("apps").is_dir() {
        root.canonicalize().unwrap_or(root)
    } else {
        PathBuf::from(".")
    }
}

/// Create the data directory with mode 0700 (§1).
pub fn create_data_dir(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("cannot create the data directory {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write a secret file readable by its owner only (0600), replacing any previous content.
pub fn write_secret(path: &Path, content: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(content)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

/// Make `path` readable by its owner only (0600), creating it empty if it does not exist.
pub fn restrict_file(path: &Path) -> anyhow::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        opts.open(path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    opts.open(path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    Ok(())
}

/// Read a secret file, or create it with `make()` (mode 0600). Returns the content and whether
/// it was created now.
pub fn load_or_create(
    path: &Path,
    make: impl FnOnce() -> String,
) -> anyhow::Result<(String, bool)> {
    match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => {
            // A file restored or copied with wider permissions is tightened again.
            restrict_file(path)?;
            Ok((s.trim().to_string(), false))
        }
        Ok(_) => bail!("{} is empty; restore it or remove it", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let s = make();
            write_secret(path, s.as_bytes())?;
            Ok((s, true))
        }
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn defaults_follow_the_spec() {
        let c = Config::from_args_and_env(args(&[]), env(&[("DATABASE_URL", "postgres://x/y")]))
            .unwrap();
        assert_eq!(c.database_url, "postgres://x/y");
        assert_eq!(c.data_dir, PathBuf::from(".haystash-db"));
        assert_eq!(c.port, 7400);
        assert_eq!(c.bind, "127.0.0.1");
        assert!(c.origins.is_empty());
    }

    #[test]
    fn flags_override_the_environment() {
        let c = Config::from_args_and_env(
            args(&[
                "--port",
                "9000",
                "--origins=https://a.example, https://b.example/",
            ]),
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("PORT", "8000"),
                ("HAYSTASH_BIND", "0.0.0.0"),
                ("HAYSTASH_DATA_DIR", "/tmp/d"),
                ("HAYSTASH_WEB_DIR", "/srv/web"),
            ]),
        )
        .unwrap();
        assert_eq!(c.port, 9000);
        assert_eq!(c.bind, "0.0.0.0");
        assert_eq!(c.data_dir, PathBuf::from("/tmp/d"));
        assert_eq!(c.web_dir, PathBuf::from("/srv/web"));
        assert_eq!(c.origins, vec!["https://a.example", "https://b.example"]);
    }

    #[test]
    fn database_url_is_required_and_bad_input_is_refused() {
        assert!(Config::from_args_and_env(args(&[]), env(&[])).is_err());
        let e = env(&[("DATABASE_URL", "postgres://x/y")]);
        assert!(Config::from_args_and_env(args(&["--port", "many"]), &e).is_err());
        assert!(Config::from_args_and_env(args(&["--colour", "red"]), &e).is_err());
        assert!(Config::from_args_and_env(args(&["--port"]), &e).is_err());
    }

    #[test]
    fn the_database_password_is_never_printed() {
        for (url, shown) in [
            (
                "postgres://u:s3cret@h:5432/db",
                "postgres://u:***@h:5432/db",
            ),
            (
                "postgres://u:s3cret@h/db?sslmode=require",
                "postgres://u:***@h/db?sslmode=require",
            ),
            (
                "postgres://u@h/db?password=s3cret&x=1",
                "postgres://u@h/db?password=***&x=1",
            ),
            (
                "host=h user=u password=s3cret dbname=d",
                "host=h user=u password=*** dbname=d",
            ),
            (
                "host=h password='s3 cret' dbname=d",
                "host=h password=*** dbname=d",
            ),
            ("postgres://u@h/db", "postgres://u@h/db"),
            // A password holding '/', '?' or '@' is redacted whole.
            (
                "postgres://u:s3/cr?et@h:5432/db",
                "postgres://u:***@h:5432/db",
            ),
            (
                "postgresql://u:s?3cret@h/db?sslmode=require",
                "postgresql://u:***@h/db?sslmode=require",
            ),
            ("postgres://u:s3@cret@h/db", "postgres://u:***@h/db"),
            (
                "postgres://u:s3cret@h/db?application_name=a@b",
                "postgres://u:***@h/db?application_name=a@b",
            ),
            (
                "postgres://u@h:5432/db?application_name=a@b",
                "postgres://u@h:5432/db?application_name=a@b",
            ),
            // Key/value and query forms, any case, quoted with escapes.
            (
                "postgres://h/db?sslmode=require&PASSWORD=s3cret",
                "postgres://h/db?sslmode=require&PASSWORD=***",
            ),
            (
                "host=h password = 's3\\' cret' dbname=d",
                "host=h password = *** dbname=d",
            ),
        ] {
            assert_eq!(redact_url(url), shown);
        }
        let c = Config::new("postgres://u:s3cret@h/db");
        let debug = format!("{c:?}");
        assert!(
            !debug.contains("s3cret") && debug.contains("u:***@h"),
            "{debug}"
        );
    }

    #[test]
    fn trust_proxy_is_off_unless_set() {
        let e = |v: &'static str| {
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("HAYSTASH_TRUST_PROXY", v),
            ])
        };
        assert!(!Config::new("x").trust_proxy);
        assert!(
            Config::from_args_and_env(args(&[]), e("1"))
                .unwrap()
                .trust_proxy
        );
        assert!(
            !Config::from_args_and_env(args(&[]), e("0"))
                .unwrap()
                .trust_proxy
        );
        assert!(Config::from_args_and_env(args(&[]), e("maybe")).is_err());
    }

    #[test]
    fn secrets_are_owner_only() {
        let dir = std::env::temp_dir().join(format!(
            "hs-db-config-{}",
            haystash_core::encoding::b64(&haystash_core::crypto::random::<6>())
        ));
        create_data_dir(&dir).unwrap();
        let path = dir.join("admin.token");
        let (a, created) = load_or_create(&path, || "first".into()).unwrap();
        assert_eq!((a.as_str(), created), ("first", true));
        let (b, created) = load_or_create(&path, || "second".into()).unwrap();
        assert_eq!((b.as_str(), created), ("first", false));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&dir), 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
