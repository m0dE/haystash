//! Settings (`docs/db/SPEC.md` §13): `KEEPER_PORT`, `KEEPER_BIND`, `KEEPER_MASTER_KEY_FILE`,
//! `KEEPER_ISSUERS`, `KEEPER_ORIGINS`; the issuer presets; the master key file.

use crate::Issuer;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

pub const DEFAULT_PORT: u16 = 7500;
pub const DEFAULT_BIND: &str = "127.0.0.1";

/// Google: both spellings of its issuer; `K` is derived with the first.
pub fn google(audiences: Vec<String>) -> Issuer {
    Issuer {
        issuer: vec![
            "https://accounts.google.com".into(),
            "accounts.google.com".into(),
        ],
        jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".into(),
        audiences,
    }
}

pub fn apple(audiences: Vec<String>) -> Issuer {
    Issuer {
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
            "KEEPER_ISSUERS is required, e.g. [{\"preset\": \"google\", \"audiences\": \
             [\"<client id>\"]}]",
        )?)?;
        let origins = parse_origins(&set("KEEPER_ORIGINS").unwrap_or_default());
        Ok(Settings {
            bind,
            port,
            master_key_file,
            issuers,
            origins,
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
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    preset: Option<String>,
    issuer: Option<OneOrMany>,
    jwks_uri: Option<String>,
    audiences: Vec<String>,
}

/// `KEEPER_ISSUERS`: `[{"preset": "google" | "apple", "audiences": [...]}]` or
/// `[{"issuer", "jwks_uri", "audiences"}]` (`issuer` one value or a list of accepted spellings).
pub fn parse_issuers(json: &str) -> Result<Vec<Issuer>, String> {
    let entries: Vec<Entry> =
        serde_json::from_str(json).map_err(|e| format!("KEEPER_ISSUERS: {e}"))?;
    if entries.is_empty() {
        return Err("KEEPER_ISSUERS: at least one issuer is required".into());
    }
    let mut out: Vec<Issuer> = Vec::new();
    for e in entries {
        if e.audiences.is_empty() || e.audiences.iter().any(|a| a.trim().is_empty()) {
            return Err("KEEPER_ISSUERS: every issuer needs non-empty audiences".into());
        }
        let issuer = match (e.preset.as_deref(), e.issuer, e.jwks_uri) {
            (Some("google"), None, None) => google(e.audiences),
            (Some("apple"), None, None) => apple(e.audiences),
            (Some(p), None, None) => {
                return Err(format!(
                    "KEEPER_ISSUERS: unknown preset {p:?} (google or apple)"
                ))
            }
            (Some(_), _, _) => {
                return Err(
                    "KEEPER_ISSUERS: a preset takes only audiences, not issuer or jwks_uri".into(),
                )
            }
            (None, Some(iss), Some(jwks_uri)) => {
                let issuer = match iss {
                    OneOrMany::One(s) => vec![s],
                    OneOrMany::Many(v) => v,
                };
                if issuer.is_empty() || issuer.iter().any(|s| s.trim().is_empty()) {
                    return Err("KEEPER_ISSUERS: issuer must not be empty".into());
                }
                check_jwks_uri(&jwks_uri).map_err(|e| format!("KEEPER_ISSUERS: {e}"))?;
                Issuer {
                    issuer,
                    jwks_uri,
                    audiences: e.audiences,
                }
            }
            (None, _, _) => {
                return Err(
                    "KEEPER_ISSUERS: each entry needs a preset, or both issuer and jwks_uri".into(),
                )
            }
        };
        if let Some(dup) = issuer
            .issuer
            .iter()
            .find(|i| out.iter().any(|o| o.issuer.contains(i)))
        {
            return Err(format!(
                "KEEPER_ISSUERS: issuer {dup:?} is configured twice"
            ));
        }
        out.push(issuer);
    }
    Ok(out)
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

/// The master key: 32 bytes in `path`. Made (32 random bytes, mode 600) if the file is absent;
/// refused if it is not a regular file, holds anything but 32 bytes, or is readable or writable
/// by anyone but its owner (permissions looser than 600).
pub fn load_or_create_master(path: &Path) -> Result<[u8; 32], String> {
    let shown = path.display();
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return create_master(path),
        Err(e) => return Err(format!("master key file {shown}: {e}")),
    };
    if !meta.file_type().is_file() {
        return Err(format!("master key file {shown}: not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o177 != 0 {
            return Err(format!(
                "master key file {shown}: permissions {mode:o} are looser than 600; \
                 run: chmod 600 {shown}"
            ));
        }
    }
    if meta.len() != 32 {
        return Err(format!(
            "master key file {shown}: must hold exactly 32 bytes, holds {}",
            meta.len()
        ));
    }
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("master key file {shown}: {e}"))?;
    let mut key = [0u8; 32];
    let mut rest = Vec::new();
    file.read_exact(&mut key)
        .and_then(|_| file.read_to_end(&mut rest))
        .map_err(|e| format!("master key file {shown}: {e}"))?;
    if !rest.is_empty() {
        crate::wipe(&mut key);
        return Err(format!(
            "master key file {shown}: must hold exactly 32 bytes"
        ));
    }
    Ok(key)
}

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

    const GOOGLE: &str = r#"[{"preset": "google", "audiences": ["web-client"]}]"#;

    #[test]
    fn presets_and_defaults() {
        let s = settings(&[
            ("KEEPER_MASTER_KEY_FILE", "/tmp/k"),
            (
                "KEEPER_ISSUERS",
                r#"[{"preset": "google", "audiences": ["g"]}, {"preset": "apple", "audiences": ["a"]}]"#,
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
    }

    #[test]
    fn custom_issuers_and_their_jwks_uri() {
        let ok = |uri: &str| {
            parse_issuers(&format!(
                r#"[{{"issuer": "https://id.test", "jwks_uri": "{uri}", "audiences": ["x"]}}]"#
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
        let many = parse_issuers(
            r#"[{"issuer": ["https://a.test", "a.test"], "jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
        )
        .unwrap();
        assert_eq!(many[0].issuer, ["https://a.test", "a.test"]);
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
            r#"[{"preset": "google"}]"#,
            r#"[{"preset": "google", "audiences": []}]"#,
            r#"[{"preset": "google", "audiences": [""]}]"#,
            r#"[{"preset": "facebook", "audiences": ["x"]}]"#,
            r#"[{"preset": "google", "jwks_uri": "https://x.test", "audiences": ["x"]}]"#,
            r#"[{"issuer": "https://a.test", "audiences": ["x"]}]"#,
            r#"[{"jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
            r#"[{"issuer": [], "jwks_uri": "https://a.test/k", "audiences": ["x"]}]"#,
            r#"[{"preset": "google", "audience": ["x"], "audiences": ["x"]}]"#,
            r#"[{"preset": "google", "audiences": ["x"]}, {"preset": "google", "audiences": ["y"]}]"#,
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
        let link = dir.0.join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(
            load_or_create_master(&link).is_err(),
            "a symlink is refused"
        );
        assert!(
            load_or_create_master(&dir.0.join("missing/dir/master.key")).is_err(),
            "no parent directory"
        );
    }
}
