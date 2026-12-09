//! TLS to Postgres (`docs/db/SPEC.md` §1): `sslmode=require` or `verify-full` in `DATABASE_URL`
//! makes every connection use TLS (rustls), checking the server's certificate and host name
//! against the system's trusted roots. `disable`, `allow`, `prefer` or no `sslmode` keep a plain
//! connection, for a Postgres on the same machine.
//!
//! tokio-postgres itself knows only `disable`/`prefer`/`require` and no `sslrootcert`, so both
//! are taken out of the string here before it is parsed:
//!
//! - `require`, `verify-ca` and `verify-full` all verify the certificate chain *and* the host
//!   name (stricter than libpq's `require`, which checks nothing);
//! - `sslrootcert=<file>` (PEM) replaces the system's roots, for a database with its own CA;
//! - the system's roots are `SSL_CERT_FILE`, else the usual bundle paths; when none is found,
//!   Mozilla's root list compiled into the binary is used.
//!
//! The rustls provider is aws-lc-rs, which offers and prefers the hybrid post-quantum key
//! exchange X25519MLKEM768 (classical X25519 after it, for a Postgres that lacks it).

use anyhow::{bail, Context};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

/// The post-quantum HTTPS client helpers, for this crate's users (see `haystash_gate::tls`).
pub use haystash_gate::tls::{http_client, http_client_builder, install_provider};

/// How the server talks to Postgres.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// No TLS (`sslmode` absent, `disable`, `allow` or `prefer`).
    Plain,
    /// TLS with the certificate checked against these roots (`None`: the system's).
    Verified { root_file: Option<PathBuf> },
}

/// Bundle files of the common Linux distributions and macOS, in the order tried.
const BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/usr/local/etc/openssl/cert.pem",
];

/// The fixed message for a connection string that cannot be used: the string itself is never
/// echoed, as it may hold a password.
fn refused(what: &str) -> anyhow::Error {
    anyhow::anyhow!("DATABASE_URL {what} (its text is not shown, as it may hold a password)")
}

fn not_valid() -> anyhow::Error {
    refused("is not a valid Postgres connection string")
}

/// Whether `url` is in URL form (`postgres://…`) rather than libpq's `key=value` form.
pub(crate) fn is_url(url: &str) -> bool {
    url.starts_with("postgres://") || url.starts_with("postgresql://")
}

/// The two TLS settings of a connection string, as written.
#[derive(Default)]
struct TlsSettings {
    sslmode: Option<String>,
    sslrootcert: Option<String>,
}

/// Split `sslmode` and `sslrootcert` out of a connection string (URL or `key=value` form).
/// Returns the TLS mode and the string without those two settings, for tokio-postgres.
pub fn split(url: &str) -> anyhow::Result<(Mode, String)> {
    let (settings, rest) = if is_url(url) {
        split_url(url)?
    } else {
        split_keywords(url)?
    };
    let mode = match settings.sslmode.as_deref() {
        None | Some("disable") | Some("allow") | Some("prefer") => {
            if settings.sslrootcert.is_some() {
                bail!(refused(
                    "has sslrootcert without sslmode=require, verify-ca or verify-full"
                ));
            }
            Mode::Plain
        }
        Some("require") | Some("verify-ca") | Some("verify-full") => Mode::Verified {
            root_file: settings.sslrootcert.map(PathBuf::from),
        },
        Some(_) => bail!(refused(
            "has an sslmode the server does not support (use disable, allow, prefer, require, \
             verify-ca or verify-full)"
        )),
    };
    Ok((mode, rest))
}

/// The TLS settings of a URL's query, and the URL without them.
fn split_url(url: &str) -> anyhow::Result<(TlsSettings, String)> {
    let mut settings = TlsSettings::default();
    let Some((base, query)) = url.split_once('?') else {
        return Ok((settings, url.to_string()));
    };
    let mut kept = Vec::new();
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match k {
            "sslmode" => settings.sslmode = Some(percent_decode(v)?),
            "sslrootcert" => settings.sslrootcert = Some(percent_decode(v)?),
            _ => kept.push(pair),
        }
    }
    let rest = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept.join("&"))
    };
    Ok((settings, rest))
}

/// The TLS settings of a `key=value` string, and the string without them (every value quoted).
fn split_keywords(s: &str) -> anyhow::Result<(TlsSettings, String)> {
    let mut settings = TlsSettings::default();
    let mut out = String::new();
    for (k, v) in key_values(s)? {
        match k.as_str() {
            "sslmode" => settings.sslmode = Some(v),
            "sslrootcert" => settings.sslrootcert = Some(v),
            _ => {
                let quoted = v.replace('\\', "\\\\").replace('\'', "\\'");
                out.push_str(&format!("{k}='{quoted}' "));
            }
        }
    }
    Ok((settings, out.trim_end().to_string()))
}

fn percent_decode(s: &str) -> anyhow::Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok())
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(not_valid)?;
            out.push(hex);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| not_valid())
}

/// The `key=value` pairs of a libpq keyword string (values optionally single-quoted, with `\`
/// escapes), in order.
fn key_values(s: &str) -> anyhow::Result<Vec<(String, String)>> {
    let bad = not_valid;
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    loop {
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        if it.peek().is_none() {
            return Ok(out);
        }
        let mut key = String::new();
        while let Some(&c) = it.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            it.next();
        }
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        if it.next() != Some('=') || key.is_empty() {
            return Err(bad());
        }
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        let mut value = String::new();
        if it.peek() == Some(&'\'') {
            it.next();
            loop {
                match it.next().ok_or_else(bad)? {
                    '\'' => break,
                    '\\' => value.push(it.next().ok_or_else(bad)?),
                    c => value.push(c),
                }
            }
        } else {
            while let Some(&c) = it.peek() {
                if c.is_whitespace() {
                    break;
                }
                if c == '\\' {
                    it.next();
                    value.push(it.next().ok_or_else(bad)?);
                    continue;
                }
                value.push(c);
                it.next();
            }
        }
        out.push((key, value));
    }
}

/// The roots to check Postgres's certificate against, and where they came from (for the log).
fn roots(root_file: Option<&Path>) -> anyhow::Result<(RootCertStore, String)> {
    let mut store = RootCertStore::empty();
    let file = match root_file {
        Some(f) => Some(f.to_path_buf()),
        None => std::env::var_os("SSL_CERT_FILE")
            .map(PathBuf::from)
            .or_else(|| BUNDLES.iter().map(PathBuf::from).find(|p| p.is_file())),
    };
    if let Some(f) = file {
        let pem = std::fs::read(&f)
            .with_context(|| format!("cannot read the root certificates in {}", f.display()))?;
        let certs: Vec<_> = rustls_pemfile::certs(&mut pem.as_slice())
            .collect::<Result<_, _>>()
            .with_context(|| format!("{} is not a PEM certificate file", f.display()))?;
        let (added, _) = store.add_parsable_certificates(certs);
        if added == 0 {
            bail!("{} holds no usable root certificate", f.display());
        }
        return Ok((store, f.display().to_string()));
    }
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok((
        store,
        "the bundled Mozilla root list (no system bundle found)".into(),
    ))
}

/// A tokio-postgres TLS connector over rustls.
#[derive(Clone)]
pub struct MakeRustls {
    config: Arc<ClientConfig>,
}

impl MakeRustls {
    /// A connector checking certificates against the roots `root_file` names, or the system's.
    /// Returns where the roots came from, for the startup log.
    pub fn new(root_file: Option<&Path>) -> anyhow::Result<(MakeRustls, String)> {
        let (roots, source) = roots(root_file)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("cannot set up TLS")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok((
            MakeRustls {
                config: Arc::new(config),
            },
            source,
        ))
    }
}

impl<S> MakeTlsConnect<S> for MakeRustls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> io::Result<RustlsConnect> {
        let name = ServerName::try_from(domain.to_string())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(RustlsConnect {
            config: self.config.clone(),
            name,
        })
    }
}

pub struct RustlsConnect {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = RustlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<RustlsStream<S>>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let s = tokio_rustls::TlsConnector::from(self.config)
                .connect(self.name, stream)
                .await?;
            Ok(RustlsStream(s))
        })
    }
}

pub struct RustlsStream<S>(tokio_rustls::client::TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RustlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RustlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for RustlsStream<S> {
    /// No channel binding: SCRAM still authenticates, without the `-PLUS` variant.
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_tls_prefers_post_quantum_key_exchange() {
        let (tls, _) = MakeRustls::new(None).unwrap();
        let groups: Vec<_> = tls
            .config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups.first(), Some(&rustls::NamedGroup::X25519MLKEM768));
        // Classical X25519 is still offered, after it, for a Postgres without ML-KEM.
        assert!(groups.contains(&rustls::NamedGroup::X25519));
    }

    fn mode(url: &str) -> Mode {
        split(url).unwrap().0
    }

    #[test]
    fn sslmode_chooses_tls_and_is_taken_out_of_the_string() {
        assert_eq!(mode("postgres://u:p@h/db"), Mode::Plain);
        assert_eq!(mode("postgres://u:p@h/db?sslmode=disable"), Mode::Plain);
        assert_eq!(mode("postgres://u:p@h/db?sslmode=prefer"), Mode::Plain);
        let verified = Mode::Verified { root_file: None };
        assert_eq!(mode("postgres://u:p@h/db?sslmode=require"), verified);
        assert_eq!(mode("postgresql://u:p@h/db?sslmode=verify-full"), verified);
        assert_eq!(mode("host=h user=u sslmode=verify-full"), verified);
        assert_eq!(
            mode("postgres://u:p@h/db?sslmode=verify-full&sslrootcert=%2Fetc%2Fca.pem"),
            Mode::Verified {
                root_file: Some("/etc/ca.pem".into())
            }
        );
        assert_eq!(
            mode("host=h sslmode = require sslrootcert='/a b/ca.pem'"),
            Mode::Verified {
                root_file: Some("/a b/ca.pem".into())
            }
        );

        let (_, rest) =
            split("postgres://u:p@h:5432/db?application_name=x&sslmode=verify-full").unwrap();
        assert_eq!(rest, "postgres://u:p@h:5432/db?application_name=x");
        let (_, rest) = split("postgres://u:p@h/db?sslmode=require").unwrap();
        assert_eq!(rest, "postgres://u:p@h/db");
        let (_, rest) = split("host=h password='a b\\'c' sslmode=require").unwrap();
        let cfg: tokio_postgres::Config = rest.parse().unwrap();
        assert_eq!(cfg.get_password(), Some(&b"a b'c"[..]));
        assert_eq!(cfg.get_hosts().len(), 1);
    }

    #[test]
    fn unsupported_modes_are_refused_without_echoing_the_string() {
        for url in [
            "postgres://u:s3cret@h/db?sslmode=bogus",
            "host=h password=s3cret sslmode=bogus",
            "postgres://u:s3cret@h/db?sslrootcert=/x.pem",
            "host=h password='s3cret",
            "postgres://u:s3cret@h/db?sslmode=%zz",
        ] {
            let e = format!("{:#}", split(url).unwrap_err());
            assert!(e.starts_with("DATABASE_URL "), "{e}");
            assert!(!e.contains("s3cret"), "{e}");
        }
    }

    #[test]
    fn a_bad_sslmode_is_told_every_accepted_value() {
        let e = format!(
            "{:#}",
            split("postgres://u@h/db?sslmode=bogus").unwrap_err()
        );
        for mode in [
            "disable",
            "allow",
            "prefer",
            "require",
            "verify-ca",
            "verify-full",
        ] {
            assert!(e.contains(mode), "{mode}: {e}");
        }
        let e = format!(
            "{:#}",
            split("postgres://u@h/db?sslrootcert=/x.pem").unwrap_err()
        );
        for mode in ["require", "verify-ca", "verify-full"] {
            assert!(e.contains(mode), "{mode}: {e}");
        }
    }

    #[test]
    fn roots_come_from_a_named_file_or_the_system() {
        let (_, source) = MakeRustls::new(None).unwrap();
        assert!(!source.is_empty());
        let missing = MakeRustls::new(Some(Path::new("/nonexistent/ca.pem")))
            .err()
            .unwrap();
        assert!(format!("{missing:#}").contains("/nonexistent/ca.pem"));
    }
}
