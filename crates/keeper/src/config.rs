//! Settings (`docs/db/SPEC.md` §13): `KEEPER_PORT`, `KEEPER_BIND`, `KEEPER_MASTER_KEY_FILE`,
//! `KEEPER_ISSUERS`, `KEEPER_ORIGINS`, `KEEPER_TRUST_PROXY`; the issuer presets and the rules
//! for a set of issuer entries; the master key file.

use crate::Issuer;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 7500;
pub const DEFAULT_BIND: &str = "127.0.0.1";

/// Google: accepts both spellings of its `iss`; `K` is derived with `https://accounts.google.com`.
pub fn google(app: &str, audiences: Vec<String>) -> Issuer {
    Issuer {
        app: app.into(),
        issuer: vec![
            "https://accounts.google.com".into(),
            "accounts.google.com".into(),
        ],
        jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".into(),
        audiences,
    }
}

pub fn apple(app: &str, audiences: Vec<String>) -> Issuer {
    Issuer {
        app: app.into(),
        issuer: vec!["https://appleid.apple.com".into()],
        jwks_uri: "https://appleid.apple.com/auth/keys".into(),
        audiences,
    }
}

/// The process settings, read from the environment by `Settings::from_lookup(env)`.
#[derive(Debug)]
pub struct Settings {
    pub bind: IpAddr,
    pub port: u16,
    pub master_key_file: PathBuf,
    pub issuers: Vec<Issuer>,
    pub origins: Vec<String>,
    pub trust_proxy: bool,
}

impl Settings {
    pub fn from_env() -> Result<Settings, String> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// `get` returns a setting's value by name (the environment, or a test's map).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Settings, String> {
        let set = |name: &str| get(name).filter(|v| !v.trim().is_empty());
        let port = match set("KEEPER_PORT") {
            Some(p) => p
                .trim()
                .parse()
                .map_err(|_| format!("KEEPER_PORT: not a port number: {p}"))?,
            None => DEFAULT_PORT,
        };
        let bind_text = set("KEEPER_BIND").unwrap_or_else(|| DEFAULT_BIND.into());
        let bind = bind_text
            .trim()
            .parse()
            .map_err(|_| format!("KEEPER_BIND: not an IP address: {bind_text}"))?;
        let master_key_file = set("KEEPER_MASTER_KEY_FILE")
            .ok_or(
                "KEEPER_MASTER_KEY_FILE is required: the file holding the master key (made at \
                 first start)",
            )?
            .into();
        let issuers = parse_issuers(&set("KEEPER_ISSUERS").ok_or(
            "KEEPER_ISSUERS is required, e.g. [{\"app\": \"notes\", \"preset\": \"google\", \
             \"audiences\": [\"<client id>\"]}]",
        )?)?;
        let origins = parse_origins(&set("KEEPER_ORIGINS").unwrap_or_default());
        let trust_proxy = match set("KEEPER_TRUST_PROXY") {
            None => false,
            Some(v) => match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                _ => return Err(format!("KEEPER_TRUST_PROXY {v:?} must be 1 or 0")),
            },
        };
        Ok(Settings {
            bind,
            port,
            master_key_file,
            issuers,
            origins,
            trust_proxy,
        })
    }
}

/// `KEEPER_ORIGINS`: comma-separated browser origins; `*` allows any.
pub fn parse_origins(s: &str) -> Vec<String> {
    s.split(',')
        .map(|o| o.trim().trim_end_matches('/').to_string())
        .filter(|o| !o.is_empty())
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    app: String,
    preset: Option<String>,
    issuer: Option<String>,
    jwks_uri: Option<String>,
    audiences: Vec<String>,
}

/// `KEEPER_ISSUERS`: `[{"app", "preset": "google" | "apple", "audiences": [...]}]` or
/// `[{"app", "issuer", "jwks_uri", "audiences"}]`. A custom entry has one issuer string, the
/// only `iss` it accepts. The entries must pass `check_issuers`.
pub fn parse_issuers(json: &str) -> Result<Vec<Issuer>, String> {
    let entries: Vec<Entry> =
        serde_json::from_str(json).map_err(|e| format!("KEEPER_ISSUERS: {e}"))?;
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        out.push(match (e.preset.as_deref(), e.issuer, e.jwks_uri) {
            (Some("google"), None, None) => google(&e.app, e.audiences),
            (Some("apple"), None, None) => apple(&e.app, e.audiences),
            (Some(p), None, None) => {
                return Err(format!(
                    "KEEPER_ISSUERS: unknown preset {p:?} (google or apple)"
                ))
            }
            (Some(_), _, _) => {
                return Err(
                    "KEEPER_ISSUERS: a preset takes only app and audiences, not issuer or \
                     jwks_uri"
                        .into(),
                )
            }
            (None, Some(issuer), Some(jwks_uri)) => Issuer {
                app: e.app,
                issuer: vec![issuer],
                jwks_uri,
                audiences: e.audiences,
            },
            (None, _, _) => {
                return Err(
                    "KEEPER_ISSUERS: each entry needs a preset, or both issuer and jwks_uri".into(),
                )
            }
        });
    }
    check_issuers(&out).map_err(|e| format!("KEEPER_ISSUERS: {e}"))?;
    Ok(out)
}

/// `app`: `[a-z0-9-]{1,32}`.
fn valid_app(app: &str) -> bool {
    (1..=32).contains(&app.len())
        && app
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The rules for a set of issuer entries (§13), checked at start (`router` panics, the binary
/// refuses to start):
/// - at least one entry; each with a valid `app`, at least one non-empty `issuer` (the first
///   is the canonical one `K` is derived with), non-empty audiences, an allowed `jwks_uri`;
/// - entries that accept a common `iss` are entries of one issuer: they must agree on the
///   canonical issuer and `jwks_uri`, have different `app`s, and share no audience. So a
///   token's `iss` and `aud` can never pick an entry by configuration order.
pub fn check_issuers(issuers: &[Issuer]) -> Result<(), String> {
    if issuers.is_empty() {
        return Err("at least one issuer is required".into());
    }
    for (i, a) in issuers.iter().enumerate() {
        if !valid_app(&a.app) {
            return Err(format!(
                "app {:?} must be 1 to 32 characters of a-z, 0-9 and -",
                a.app
            ));
        }
        if a.issuer.is_empty() || a.issuer.iter().any(|s| s.trim().is_empty()) {
            return Err(format!("app {}: issuer must not be empty", a.app));
        }
        if a.audiences.is_empty() || a.audiences.iter().any(|s| s.trim().is_empty()) {
            return Err(format!("app {}: audiences must not be empty", a.app));
        }
        check_jwks_uri(&a.jwks_uri).map_err(|e| format!("app {}: {e}", a.app))?;
        for b in &issuers[..i] {
            if !a.issuer.iter().any(|s| b.issuer.contains(s)) {
                continue;
            }
            let iss = &a.issuer[0];
            if a.issuer[0] != b.issuer[0] || a.jwks_uri != b.jwks_uri {
                return Err(format!(
                    "apps {} and {} accept the same iss but differ in issuer or jwks_uri",
                    b.app, a.app
                ));
            }
            if a.app == b.app {
                return Err(format!("app {} is configured twice for {iss}", a.app));
            }
            if let Some(aud) = a.audiences.iter().find(|x| b.audiences.contains(x)) {
                return Err(format!(
                    "audience {aud:?} of {iss} is in two entries (apps {} and {})",
                    b.app, a.app
                ));
            }
        }
    }
    Ok(())
}

/// An issuer's keys are fetched only over `https://`; plain `http://` only from this machine
/// (`127.0.0.1` or `localhost`), for a local test issuer.
pub fn check_jwks_uri(uri: &str) -> Result<(), String> {
    let url = reqwest::Url::parse(uri).map_err(|_| format!("jwks_uri is not a URL: {uri}"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost"));
    match url.scheme() {
        "https" if url.host_str().is_some() => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(format!(
            "jwks_uri must be https:// (plain http only for 127.0.0.1 or localhost): {uri}"
        )),
    }
}

/// The master key: 32 bytes in `path`. Made (32 random bytes, mode 600) if nothing is at
/// `path`; refused if `path` is a symlink or not a regular file, if the file holds anything but
/// 32 bytes, or if anyone but its owner may read or write it (permissions looser than 600).
///
/// The checks are made on the file actually opened: `path` is examined without following a
/// symlink, opened, and the open file must be that same regular file (device and inode), so a
/// symlink swapped in between is refused. Size and permissions are read from the open file.
pub fn load_or_create_master(path: &Path) -> Result<[u8; 32], String> {
    let shown = path.display();
    let fail = |e: &dyn std::fmt::Display| format!("master key file {shown}: {e}");
    let at_path = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return create_master(path),
        Err(e) => return Err(fail(&e)),
    };
    if !at_path.file_type().is_file() {
        return Err(fail(
            &"not a regular file (a symlink or directory is refused)",
        ));
    }
    let mut file = std::fs::File::open(path).map_err(|e| fail(&e))?;
    let meta = file.metadata().map_err(|e| fail(&e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.dev(), meta.ino()) != (at_path.dev(), at_path.ino()) {
            return Err(fail(&"changed while it was being opened"));
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(fail(&format!(
                "permissions {mode:o} are looser than 600; run: chmod 600 {shown}"
            )));
        }
    }
    if !meta.file_type().is_file() {
        return Err(fail(&"not a regular file"));
    }
    if meta.len() != 32 {
        return Err(fail(&format!(
            "must hold exactly 32 bytes, holds {}",
            meta.len()
        )));
    }
    let mut key = [0u8; 32];
    let mut rest = Vec::new();
    file.read_exact(&mut key)
        .and_then(|_| file.read_to_end(&mut rest))
        .map_err(|e| fail(&e))?;
    if !rest.is_empty() {
        haystash_core::crypto::wipe(&mut key);
        return Err(fail(&"must hold exactly 32 bytes"));
    }
    Ok(key)
}

/// `create_new` (`O_CREAT | O_EXCL`) never follows a symlink: a dangling one is refused.
fn create_master(path: &Path) -> Result<[u8; 32], String> {
    let shown = path.display();
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("master key file {shown}: cannot create: {e}"))?;
    let key = haystash_core::crypto::random::<32>();
    file.write_all(&key)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("master key file {shown}: cannot write: {e}"))?;
    tracing::info!("made a new master key in {shown}");
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn settings(vars: &[(&str, &str)]) -> Result<Settings, String> {
        let m: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Settings::from_lookup(|k| m.get(k).cloned())
    }

    const GOOGLE: &str = r#"[{"app": "notes", "preset": "google", "audiences": ["web-client"]}]"#;

    #[test]
    fn presets_and_defaults() {
        let s = settings(&[
            ("KEEPER_MASTER_KEY_FILE", "/tmp/k"),
            (
                "KEEPER_ISSUERS",
                r#"[{"app": "notes", "preset": "google", "audiences": ["g"]}, {"app": "notes", "preset": "apple", "audiences": ["a"]}]"#,
            ),
            ("KEEPER_ORIGINS", "https://app.test/, https://b.test"),
        ])
        .unwrap();
        assert_eq!(s.port, 7500);
        assert_eq!(s.bind.to_string(), "127.0.0.1");
        assert_eq!(s.origins, ["https://app.test", "https://b.test"]);
        assert_eq!(
            s.issuers[0].issuer,
            ["https://accounts.google.com", "accounts.google.com"]
        );
        assert_eq!(
            s.issuers[0].jwks_uri,
            "https://www.googleapis.com/oauth2/v3/certs"
        );
        assert_eq!(s.issuers[0].audiences, ["g"]);
        assert_eq!(
            (s.issuers[0].app.as_str(), s.issuers[1].app.as_str()),
            ("notes", "notes")
        );
        assert!(!s.trust_proxy);
        assert_eq!(s.issuers[1].issuer, ["https://appleid.apple.com"]);
        assert_eq!(s.issuers[1].jwks_uri, "https://appleid.apple.com/auth/keys");

        let s = settings(&[
            ("KEEPER_MASTER_KEY_FILE", "/tmp/k"),
            ("KEEPER_ISSUERS", GOOGLE),
            ("KEEPER_PORT", "8123"),
            ("KEEPER_BIND", "0.0.0.0"),
        ])
        .unwrap();
        assert_eq!((s.port, s.bind.to_string().as_str()), (8123, "0.0.0.0"));
        assert!(s.origins.is_empty());

        let proxy = |v: &str| {
            settings(&[
                ("KEEPER_MASTER_KEY_FILE", "/tmp/k"),
                ("KEEPER_ISSUERS", GOOGLE),
                ("KEEPER_TRUST_PROXY", v),
            ])
            .map(|s| s.trust_proxy)
        };
        assert_eq!(proxy("1"), Ok(true));
        assert_eq!(proxy("0"), Ok(false));
        assert!(proxy("maybe").is_err());
    }

    #[test]
    fn custom_issuers_and_their_jwks_uri() {
        let ok = |uri: &str| {
            parse_issuers(&format!(
                r#"[{{"app": "a", "issuer": "https://id.test", "jwks_uri": "{uri}", "audiences": ["x"]}}]"#
            ))
        };
        assert_eq!(
            ok("https://id.test/keys").unwrap()[0].issuer,
            ["https://id.test"]
        );
        assert!(ok("http://127.0.0.1:9000/keys").is_ok());
        assert!(ok("http://localhost:9000/keys").is_ok());
        for refused in [
            "http://id.test/keys",
            "http://127.0.0.2/keys",
            "http://localhost.evil.test/keys",
            "ftp://id.test/keys",
            "not a url",
        ] {
            assert!(ok(refused).is_err(), "{refused}");
        }
        assert!(
            parse_issuers(
                r#"[{"app": "a", "issuer": ["https://a.test", "a.test"], "jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
            )
            .is_err(),
            "a custom entry has exactly one issuer string"
        );
    }

    #[test]
    fn missing_or_malformed_issuers_are_refused() {
        let err = settings(&[("KEEPER_MASTER_KEY_FILE", "/tmp/k")]).unwrap_err();
        assert!(err.contains("KEEPER_ISSUERS is required"), "{err}");
        let err = settings(&[("KEEPER_ISSUERS", GOOGLE)]).unwrap_err();
        assert!(err.contains("KEEPER_MASTER_KEY_FILE"), "{err}");
        for bad in [
            "",
            "[]",
            "{}",
            r#"[{"preset": "google", "audiences": ["x"]}]"#,
            r#"[{"app": "", "preset": "google", "audiences": ["x"]}]"#,
            r#"[{"app": "Notes", "preset": "google", "audiences": ["x"]}]"#,
            r#"[{"app": "no_tes", "preset": "google", "audiences": ["x"]}]"#,
            r#"[{"app": "a23456789012345678901234567890123", "preset": "google", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "preset": "google"}]"#,
            r#"[{"app": "a", "preset": "google", "audiences": []}]"#,
            r#"[{"app": "a", "preset": "google", "audiences": [""]}]"#,
            r#"[{"app": "a", "preset": "facebook", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "preset": "google", "jwks_uri": "https://x.test", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "issuer": "https://a.test", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "issuer": "", "jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
            r#"[{"app": "a", "preset": "google", "audience": ["x"], "audiences": ["x"]}]"#,
            // One app twice for one issuer.
            r#"[{"app": "a", "preset": "google", "audiences": ["x"]}, {"app": "a", "preset": "google", "audiences": ["y"]}]"#,
            // A custom entry that accepts Google's iss with another canonical issuer.
            r#"[{"app": "a", "preset": "google", "audiences": ["x"]}, {"app": "b", "issuer": "accounts.google.com", "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs", "audiences": ["y"]}]"#,
        ] {
            assert!(parse_issuers(bad).is_err(), "{bad}");
        }
        let err = settings(&[
            ("KEEPER_MASTER_KEY_FILE", "/tmp/k"),
            ("KEEPER_ISSUERS", GOOGLE),
            ("KEEPER_PORT", "70000"),
        ])
        .unwrap_err();
        assert!(err.contains("KEEPER_PORT"), "{err}");
    }

    #[test]
    fn overlapping_audiences_refuse_to_start() {
        let two = |a: &str, b: &str| {
            format!(
                r#"[{{"app": "notes", "preset": "google", "audiences": [{a}]}},
                    {{"app": "todo", "preset": "google", "audiences": [{b}]}}]"#
            )
        };
        assert!(parse_issuers(&two(r#""web-1", "ios-1""#, r#""web-2""#)).is_ok());
        let err = parse_issuers(&two(r#""web-1", "ios-1""#, r#""web-2", "ios-1""#)).unwrap_err();
        assert!(err.contains("\"ios-1\""), "{err}");
        assert!(err.contains("two entries"), "{err}");
        // The same client id under two different issuers is two different audiences.
        assert!(parse_issuers(
            r#"[{"app": "notes", "preset": "google", "audiences": ["x"]},
                {"app": "notes", "preset": "apple", "audiences": ["x"]}]"#
        )
        .is_ok());
    }

    /// A fresh directory under the system temp directory, removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> TempDir {
            let p = std::env::temp_dir().join(format!(
                "haystash-keeper-{name}-{}-{}",
                std::process::id(),
                haystash_core::encoding::b64(&haystash_core::crypto::random::<6>())
            ));
            std::fs::create_dir(&p).unwrap();
            TempDir(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_master_key_file_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("master");
        let path = dir.0.join("master.key");

        let made = load_or_create_master(&path).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), made);
        assert_eq!(load_or_create_master(&path).unwrap(), made, "read back");

        let set_mode =
            |m: u32| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        for loose in [0o644, 0o640, 0o604, 0o660, 0o700] {
            set_mode(loose);
            let err = load_or_create_master(&path).unwrap_err();
            assert!(err.contains("looser than 600"), "{loose:o}: {err}");
        }
        set_mode(0o400);
        assert_eq!(
            load_or_create_master(&path).unwrap(),
            made,
            "stricter is fine"
        );

        set_mode(0o600);
        for len in [0, 31, 33, 64] {
            std::fs::write(&path, vec![1u8; len]).unwrap();
            let err = load_or_create_master(&path).unwrap_err();
            assert!(err.contains("32 bytes"), "{len}: {err}");
        }

        let not_a_file = dir.0.join("sub");
        std::fs::create_dir(&not_a_file).unwrap();
        assert!(load_or_create_master(&not_a_file).is_err());

        // A symlink to a good key file is refused, and so is a dangling one (never created
        // through).
        std::fs::write(&path, made).unwrap();
        assert_eq!(load_or_create_master(&path).unwrap(), made);
        let link = dir.0.join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let err = load_or_create_master(&link).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        let dangling = dir.0.join("dangling.key");
        let target = dir.0.join("would-be-made.key");
        std::os::unix::fs::symlink(&target, &dangling).unwrap();
        assert!(load_or_create_master(&dangling).is_err());
        assert!(!target.exists(), "nothing made through a symlink");
        assert!(
            load_or_create_master(&dir.0.join("missing/dir/master.key")).is_err(),
            "no parent directory"
        );
    }
}
