//! Configuration (`docs/db/SPEC.md` §1) and the secret files in the data directory.

use anyhow::{bail, Context};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone)]
pub struct Config {
    /// Postgres connection string. Its role owns the database and can create roles.
    pub database_url: String,
    /// Holds `gate.master.key`, `admin.token`, `service.key.hash` (and, after the upgrade from a
    /// release that kept the Key Gate in SQLite, `gate.db.migrated`).
    pub data_dir: PathBuf,
    /// Listen address.
    pub bind: String,
    /// Listen port (0 picks a free one).
    pub port: u16,
    /// Browser origins allowed to call `/v1` and `/gate` (CORS). `*` allows any.
    pub origins: Vec<String>,
    /// Where `apps/` and `packages/` are found for static files.
    pub web_dir: PathBuf,
    /// Serve the example app at `/journal/` (`HAYSTASH_EXAMPLES=1`). Off by default: it shares
    /// the console's origin.
    pub examples: bool,
    /// Behind a reverse proxy that sets `x-forwarded-for`: per-address limits use that header
    /// (`HAYSTASH_TRUST_PROXY=1`). Off by default.
    pub trust_proxy: bool,
    /// Requests per second each client address may send to `/v1` and to the Key Gate, bursts
    /// of twice that (`HAYSTASH_RATE_PER_SEC`, 1 to 10000). `None`: 50 for `/v1` and 20 for the
    /// Key Gate.
    pub rate_per_sec: Option<f64>,
    /// Sign-ups one client address may start per hour at the Key Gate
    /// (`HAYSTASH_SIGNUPS_PER_HOUR`, 1 to 100000): 100.
    pub signups_per_hour: f64,
    /// Sign-up and sign-in with a password at the Key Gate (`HAYSTASH_PASSWORD_SIGNIN`, `on` or
    /// `off`): on. Off when the app has its own sign-in and uses tickets (§7 item 17).
    pub password_signin: bool,
    /// The Key Gate's Keeper wrap routes (`HAYSTASH_KEEPER`, `on` or `off`): off. Off, every
    /// `/gate/v1/keeper` route answers `403 keeper_off` (§7 item 19, §13).
    pub keeper: bool,
    /// How often the sealer runs while a column is `locking` (§5): 60 s. Tests shorten it.
    pub sealer_interval: Duration,
    /// How long startup waits for Postgres to accept connections (§1): 60 s.
    pub startup_wait: Duration,
    /// How long the row counts of one admin response may take in all before they are shown as
    /// `null` (§6.3): 10 s. Tests shorten it.
    pub admin_count_budget: Duration,
    /// Serve the console at `/console/` (`HAYSTASH_CONSOLE`, `1` or `0`): on. Off, `/console/`
    /// (and `/`, which leads there) answer 404; the admin API stays.
    pub console: bool,
    /// The most any `/v1` statement may run, below the per-caller timeouts (§4.1). Set for a
    /// hosted project from its settings; `None` (self-hosted): those timeouts only.
    pub statement_timeout: Option<Duration>,
    /// How long tombstones of offline tables are kept (`HAYSTASH_TOMBSTONE_DAYS`, 1 to 3650):
    /// 30 days (§6.4.3).
    pub tombstone_retention: Duration,
    /// How often an open ping stream gets a keep-alive comment (§6.4.5): 25 s. Tests shorten it.
    pub stream_keepalive: Duration,
    /// How often an open ping stream checks its session again (§6.4.5): 60 s. Tests shorten it.
    pub stream_recheck: Duration,
}

/// Never prints the database URL, only what `describe_database` allows.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field(
                "database",
                &describe_database(&self.database_url).unwrap_or_else(|| "(not shown)".into()),
            )
            .field("data_dir", &self.data_dir)
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("origins", &self.origins)
            .field("web_dir", &self.web_dir)
            .field("examples", &self.examples)
            .field("trust_proxy", &self.trust_proxy)
            .field("rate_per_sec", &self.rate_per_sec)
            .field("signups_per_hour", &self.signups_per_hour)
            .field("password_signin", &self.password_signin)
            .field("keeper", &self.keeper)
            .field("sealer_interval", &self.sealer_interval)
            .field("startup_wait", &self.startup_wait)
            .field("admin_count_budget", &self.admin_count_budget)
            .field("console", &self.console)
            .field("statement_timeout", &self.statement_timeout)
            .field("tombstone_retention", &self.tombstone_retention)
            .field("stream_keepalive", &self.stream_keepalive)
            .field("stream_recheck", &self.stream_recheck)
            .finish()
    }
}

/// What may be printed about the database: user, host, port and database name, as
/// tokio-postgres parses `url`, never the string itself. `None` when it does not parse, or when
/// a URL is ambiguous enough that one of those fields might be part of a password (more than
/// one `@`, or URL syntax inside a parsed field).
pub fn describe_database(url: &str) -> Option<String> {
    use tokio_postgres::config::Host;
    // `sslmode` and `sslrootcert` are taken out first, as for connecting (`tls::split`).
    let (_, url) = crate::tls::split(url).ok()?;
    let url = url.as_str();
    let cfg: tokio_postgres::Config = url.parse().ok()?;
    let is_url = crate::tls::is_url(url);
    let hosts: Vec<String> = cfg
        .get_hosts()
        .iter()
        .map(|h| match h {
            Host::Tcp(h) => h.clone(),
            #[cfg(unix)]
            Host::Unix(p) => p.display().to_string(),
        })
        .collect();
    if is_url {
        let suspect = |v: &str| v.contains(['@', '/', '?', '=', '#']);
        let tcp_hosts = cfg.get_hosts().iter().filter_map(|h| match h {
            Host::Tcp(h) => Some(h.as_str()),
            #[cfg(unix)]
            Host::Unix(_) => None,
        });
        if url.matches('@').count() > 1
            || cfg
                .get_password()
                .is_some_and(|p| p.iter().any(|b| b"/?#=@".contains(b)))
            || cfg.get_user().is_some_and(suspect)
            || cfg.get_dbname().is_some_and(suspect)
            || tcp_hosts.clone().any(suspect)
        {
            return None;
        }
    }
    let mut parts = Vec::new();
    if let Some(u) = cfg.get_user() {
        parts.push(format!("user {u}"));
    }
    if !hosts.is_empty() {
        parts.push(format!("host {}", hosts.join(",")));
    }
    if !cfg.get_ports().is_empty() {
        let ports: Vec<String> = cfg.get_ports().iter().map(u16::to_string).collect();
        parts.push(format!("port {}", ports.join(",")));
    }
    if let Some(d) = cfg.get_dbname() {
        parts.push(format!("database {d}"));
    }
    Some(parts.join(", "))
}

/// The values `HAYSTASH_RATE_PER_SEC` accepts: the limit can be raised, not switched off.
const RATE_PER_SEC: RangeInclusive<f64> = 1.0..=10_000.0;

/// The values `HAYSTASH_SIGNUPS_PER_HOUR` accepts (§1).
const SIGNUPS_PER_HOUR: RangeInclusive<f64> = 1.0..=100_000.0;

/// The values `HAYSTASH_TOMBSTONE_DAYS` accepts (§6.4.3).
const TOMBSTONE_DAYS: RangeInclusive<u64> = 1..=3650;

const DAY: Duration = Duration::from_secs(24 * 3600);

/// Flags and environment variables, flag first: `--database-url`/`DATABASE_URL` and so on.
const SETTINGS: [(&str, &str); 14] = [
    ("--database-url", "DATABASE_URL"),
    ("--data-dir", "HAYSTASH_DATA_DIR"),
    ("--port", "PORT"),
    ("--bind", "HAYSTASH_BIND"),
    ("--origins", "HAYSTASH_ORIGINS"),
    ("--web-dir", "HAYSTASH_WEB_DIR"),
    ("--examples", "HAYSTASH_EXAMPLES"),
    ("--trust-proxy", "HAYSTASH_TRUST_PROXY"),
    ("--rate-per-sec", "HAYSTASH_RATE_PER_SEC"),
    ("--signups-per-hour", "HAYSTASH_SIGNUPS_PER_HOUR"),
    ("--password-signin", "HAYSTASH_PASSWORD_SIGNIN"),
    ("--keeper", "HAYSTASH_KEEPER"),
    ("--console", "HAYSTASH_CONSOLE"),
    ("--tombstone-days", "HAYSTASH_TOMBSTONE_DAYS"),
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
            examples: false,
            trust_proxy: false,
            rate_per_sec: None,
            signups_per_hour: haystash_gate::SIGNUPS_PER_HOUR,
            password_signin: true,
            keeper: false,
            sealer_interval: Duration::from_secs(60),
            startup_wait: Duration::from_secs(60),
            admin_count_budget: Duration::from_secs(10),
            console: true,
            statement_timeout: None,
            tombstone_retention: DAY * 30,
            stream_keepalive: Duration::from_secs(25),
            stream_recheck: Duration::from_secs(60),
        }
    }

    /// From command-line flags (`--name value` or `--name=value`), then the environment.
    pub fn from_args_and_env(
        args: impl IntoIterator<Item = String>,
        env: impl Fn(&str) -> Option<String>,
    ) -> anyhow::Result<Config> {
        let flags = parse_flags(args)?;
        // The last flag given wins over earlier ones and over the variable; empty is unset.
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
            .context("DATABASE_URL is required (a Postgres 15+ connection string)")?;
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
            cfg.trust_proxy = switch("HAYSTASH_TRUST_PROXY", &t)?;
        }
        if let Some(c) = get("--console", "HAYSTASH_CONSOLE") {
            cfg.console = switch("HAYSTASH_CONSOLE", &c)?;
        }
        if let Some(e) = get("--examples", "HAYSTASH_EXAMPLES") {
            cfg.examples = switch("HAYSTASH_EXAMPLES", &e)?;
        }
        if let Some(r) = get("--rate-per-sec", "HAYSTASH_RATE_PER_SEC") {
            let rate = within(&r, RATE_PER_SEC).with_context(|| {
                format!(
                    "HAYSTASH_RATE_PER_SEC {r:?} must be a number from 1 to 10000 (requests per \
                     second per client address)"
                )
            })?;
            cfg.rate_per_sec = Some(rate);
        }
        if let Some(n) = get("--signups-per-hour", "HAYSTASH_SIGNUPS_PER_HOUR") {
            cfg.signups_per_hour = within(&n, SIGNUPS_PER_HOUR).with_context(|| {
                format!(
                    "HAYSTASH_SIGNUPS_PER_HOUR {n:?} must be a number from 1 to 100000 (sign-ups \
                     one client address may start per hour)"
                )
            })?;
        }
        if let Some(p) = get("--password-signin", "HAYSTASH_PASSWORD_SIGNIN") {
            cfg.password_signin = on_off(
                "HAYSTASH_PASSWORD_SIGNIN",
                &p,
                "off when the app signs its users in itself and uses tickets",
            )?;
        }
        if let Some(k) = get("--keeper", "HAYSTASH_KEEPER") {
            cfg.keeper = on_off(
                "HAYSTASH_KEEPER",
                &k,
                "on lets accounts keep a way into their keys with a Keeper",
            )?;
        }
        if let Some(d) = get("--tombstone-days", "HAYSTASH_TOMBSTONE_DAYS") {
            let days: u64 = within(&d, TOMBSTONE_DAYS).with_context(|| {
                format!(
                    "HAYSTASH_TOMBSTONE_DAYS {d:?} must be a whole number of days from 1 to \
                     3650 (how long deletions of offline tables are kept for devices)"
                )
            })?;
            cfg.tombstone_retention = DAY * days as u32;
        }
        Ok(cfg)
    }

    pub fn from_env() -> anyhow::Result<Config> {
        Self::from_args_and_env(std::env::args().skip(1), |k| std::env::var(k).ok())
    }
}

/// The command-line flags as `(name, value)`, in order: `--name value` or `--name=value`, each
/// name one of `SETTINGS`.
fn parse_flags(args: impl IntoIterator<Item = String>) -> anyhow::Result<Vec<(String, String)>> {
    let mut flags = Vec::new();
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
    Ok(flags)
}

/// `value` as a number within `range`, if it is one.
fn within<T: FromStr + PartialOrd>(value: &str, range: RangeInclusive<T>) -> Option<T> {
    value.parse::<T>().ok().filter(|v| range.contains(v))
}

/// An on/off setting: `1`, `true`, `yes`, `on` or `0`, `false`, `no`, `off`.
fn switch(name: &str, value: &str) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("{name} {value:?} must be 1 or 0"),
    }
}

/// A setting that is exactly `on` or `off` (in any case); `hint` says what it is for.
fn on_off(name: &str, value: &str, hint: &str) -> anyhow::Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => bail!("{name} {value:?} must be on or off ({hint})"),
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
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).with_context(
            || {
                format!(
                    "cannot set the permissions of the data directory {}",
                    dir.display()
                )
            },
        )?;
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
    f.write_all(content)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("cannot write {}", tmp.display()))?;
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
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot set the permissions of {}", path.display()))?;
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
    fn only_parsed_fields_of_the_database_url_are_printed() {
        for (url, shown) in [
            (
                "postgres://u:s3cret@h:5432/db",
                Some("user u, host h, port 5432, database db"),
            ),
            (
                "postgres://u@h/db?password=s3cret&sslmode=require",
                Some("user u, host h, port 5432, database db"),
            ),
            (
                "host=h user=u password='s3 cret' dbname=d",
                Some("user u, host h, database d"),
            ),
            ("postgres://u:s3/cr?et@h/db", None),
            ("postgres://h:5432/db?password=s@cret", None),
            ("postgres://u:p@s/s@h/db", None),
            ("postgres://u:s3@cret@h/db", None),
            ("not a url at all = =", None),
        ] {
            let got = describe_database(url);
            assert_eq!(got.as_deref(), shown, "{url}");
            for secret in ["s3cret", "cret", "s3 cret", "p@s/s", "s/s"] {
                assert!(!got.clone().unwrap_or_default().contains(secret), "{url}");
            }
        }
        let c = Config::new("postgres://u:s3cret@h/db");
        let debug = format!("{c:?}");
        assert!(
            !debug.contains("s3cret") && debug.contains("user u, host h, port 5432, database db"),
            "{debug}"
        );
        let c = Config::new("postgres://h:5432/db?password=s@cret");
        let debug = format!("{c:?}");
        assert!(
            !debug.contains("cret") && debug.contains("(not shown)"),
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
    fn the_example_app_is_off_unless_asked_for() {
        let e =
            |v: &'static str| env(&[("DATABASE_URL", "postgres://x/y"), ("HAYSTASH_EXAMPLES", v)]);
        assert!(!Config::new("x").examples);
        let only_url = env(&[("DATABASE_URL", "postgres://x/y")]);
        assert!(
            !Config::from_args_and_env(args(&[]), only_url)
                .unwrap()
                .examples
        );
        assert!(
            Config::from_args_and_env(args(&[]), e("1"))
                .unwrap()
                .examples
        );
        assert!(
            !Config::from_args_and_env(args(&[]), e("0"))
                .unwrap()
                .examples
        );
        assert!(
            Config::from_args_and_env(args(&["--examples", "1"]), e("0"))
                .unwrap()
                .examples
        );
        assert!(Config::from_args_and_env(args(&[]), e("sure")).is_err());
    }

    #[test]
    fn the_console_is_on_unless_switched_off() {
        let e =
            |v: &'static str| env(&[("DATABASE_URL", "postgres://x/y"), ("HAYSTASH_CONSOLE", v)]);
        assert!(Config::new("x").console);
        assert!(Config::from_args_and_env(args(&[]), e("")).unwrap().console);
        assert!(
            !Config::from_args_and_env(args(&[]), e("0"))
                .unwrap()
                .console
        );
        assert!(
            Config::from_args_and_env(args(&["--console=1"]), e("0"))
                .unwrap()
                .console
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

    #[test]
    fn the_rate_limit_is_the_default_unless_set_from_1_to_10000() {
        let e = |v: &'static str| {
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("HAYSTASH_RATE_PER_SEC", v),
            ])
        };
        assert_eq!(Config::new("x").rate_per_sec, None);
        let c = Config::from_args_and_env(args(&[]), e("500")).unwrap();
        assert_eq!(c.rate_per_sec, Some(500.0));
        let c = Config::from_args_and_env(args(&["--rate-per-sec", "2.5"]), e("500")).unwrap();
        assert_eq!(c.rate_per_sec, Some(2.5));
        for ok in ["1", "10000"] {
            assert!(Config::from_args_and_env(args(&[]), e(ok)).is_ok(), "{ok}");
        }
        for bad in ["0", "-1", "NaN", "inf", "lots", "0.5", "10000.5", "1e9"] {
            let err = Config::from_args_and_env(args(&[]), e(bad)).unwrap_err();
            assert!(format!("{err}").contains("1 to 10000"), "{bad}: {err}");
        }
    }

    #[test]
    fn sign_ups_per_hour_are_100_unless_set_from_1_to_100000() {
        let e = |v: &'static str| {
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("HAYSTASH_SIGNUPS_PER_HOUR", v),
            ])
        };
        assert_eq!(Config::new("x").signups_per_hour, 100.0);
        let c = Config::from_args_and_env(args(&[]), e("5000")).unwrap();
        assert_eq!(c.signups_per_hour, 5000.0);
        let c = Config::from_args_and_env(args(&["--signups-per-hour", "7"]), e("5000")).unwrap();
        assert_eq!(c.signups_per_hour, 7.0);
        for ok in ["1", "100000"] {
            assert!(Config::from_args_and_env(args(&[]), e(ok)).is_ok(), "{ok}");
        }
        for bad in ["0", "-1", "NaN", "inf", "many", "0.5", "100001", "1e9"] {
            let err = Config::from_args_and_env(args(&[]), e(bad)).unwrap_err();
            assert!(format!("{err}").contains("1 to 100000"), "{bad}: {err}");
        }
    }

    #[test]
    fn password_signin_is_on_unless_set_to_off() {
        let e = |v: &'static str| {
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("HAYSTASH_PASSWORD_SIGNIN", v),
            ])
        };
        let signin = |a: &[&str], v| {
            Config::from_args_and_env(args(a), e(v))
                .unwrap()
                .password_signin
        };
        assert!(Config::new("x").password_signin);
        assert!(signin(&[], ""));
        assert!(signin(&[], "on"));
        assert!(!signin(&[], "off"));
        assert!(!signin(&[], "OFF"));
        assert!(!signin(&["--password-signin", "off"], "on"));
        assert!(signin(&["--password-signin=on"], "off"));
        for bad in ["1", "0", "true", "no", "of", "maybe"] {
            let err = Config::from_args_and_env(args(&[]), e(bad)).unwrap_err();
            assert!(
                format!("{err}").contains("must be on or off"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn tombstones_are_kept_30_days_unless_set_from_1_to_3650() {
        let e = |v: &'static str| {
            env(&[
                ("DATABASE_URL", "postgres://x/y"),
                ("HAYSTASH_TOMBSTONE_DAYS", v),
            ])
        };
        let days = |d: u64| Duration::from_secs(d * 24 * 3600);
        assert_eq!(Config::new("x").tombstone_retention, days(30));
        let c = Config::from_args_and_env(args(&[]), e("7")).unwrap();
        assert_eq!(c.tombstone_retention, days(7));
        let c = Config::from_args_and_env(args(&["--tombstone-days=3650"]), e("7")).unwrap();
        assert_eq!(c.tombstone_retention, days(3650));
        for bad in ["0", "3651", "1.5", "-1", "week"] {
            let err = Config::from_args_and_env(args(&[]), e(bad)).unwrap_err();
            assert!(format!("{err}").contains("1 to 3650"), "{bad}: {err}");
        }
    }

    #[test]
    fn keeper_is_off_unless_set_to_on() {
        let e =
            |v: &'static str| env(&[("DATABASE_URL", "postgres://x/y"), ("HAYSTASH_KEEPER", v)]);
        let keeper = |a: &[&str], v| Config::from_args_and_env(args(a), e(v)).unwrap().keeper;
        assert!(!Config::new("x").keeper);
        assert!(!keeper(&[], ""));
        assert!(!keeper(&[], "off"));
        assert!(keeper(&[], "on"));
        assert!(keeper(&[], "ON"));
        assert!(keeper(&["--keeper", "on"], "off"));
        assert!(!keeper(&["--keeper=off"], "on"));
        for bad in ["1", "0", "true", "yes", "of", "maybe"] {
            let err = Config::from_args_and_env(args(&[]), e(bad)).unwrap_err();
            assert!(
                format!("{err}").contains("HAYSTASH_KEEPER")
                    && format!("{err}").contains("must be on or off"),
                "{bad}: {err}"
            );
        }
    }
}
