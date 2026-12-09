//! TLS offers and prefers the hybrid post-quantum key exchange X25519MLKEM768, checked with real
//! handshakes (`docs/QUANTUM.md`).
//!
//! - The connector the server uses for Postgres (`haystash_db::tls::MakeRustls`) completes a
//!   handshake with a server that offers only X25519MLKEM768.
//! - A client that offers only X25519MLKEM768 completes a handshake with a server built on the
//!   workspace's provider (aws-lc-rs), and both ends report that group.
//! - The process-wide provider for outgoing HTTPS prefers it.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::NamedGroup;
use std::sync::Arc;
use tokio_postgres::tls::{MakeTlsConnect, TlsConnect};

/// A self-signed certificate for `localhost`: its DER, its key and its PEM.
fn localhost_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()).into();
    (ck.cert.der().clone(), key, ck.cert.pem())
}

/// `pem` in a file of its own (for `sslrootcert`), removed when this is dropped.
struct PemFile(std::path::PathBuf);

impl PemFile {
    fn new(pem: &str) -> PemFile {
        let dir = std::env::temp_dir().join(format!(
            "haystash-pq-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cert.pem");
        std::fs::write(&path, pem).unwrap();
        PemFile(path)
    }
}

impl Drop for PemFile {
    fn drop(&mut self) {
        if let Some(dir) = self.0.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The aws-lc-rs provider offering X25519MLKEM768 only.
fn only_pq() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    })
}

fn server_config(
    provider: Arc<rustls::crypto::CryptoProvider>,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> rustls::ServerConfig {
    rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap()
}

#[test]
fn https_client_helper_prefers_x25519mlkem768() {
    haystash_db::tls::install_provider();
    let p = rustls::crypto::CryptoProvider::get_default().unwrap();
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    // Older servers still get classical X25519.
    assert!(p.kx_groups.iter().any(|g| g.name() == NamedGroup::X25519));
}

/// The Postgres connector against a server that offers only X25519MLKEM768: the handshake must
/// succeed, so the connector offers it.
#[tokio::test]
async fn postgres_connector_handshake_negotiates_x25519mlkem768() {
    let (cert, key, pem) = localhost_cert();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(only_pq(), cert, key)));
    let pem = PemFile::new(&pem);
    let (mut make, _) = haystash_db::tls::MakeRustls::new(Some(&pem.0)).unwrap();
    let connect = <haystash_db::tls::MakeRustls as MakeTlsConnect<tokio::io::DuplexStream>>::make_tls_connect(
        &mut make,
        "localhost",
    )
    .unwrap();

    let (c, s) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move { acceptor.accept(s).await.unwrap() });
    // Kept open until the server has read the client's last flight.
    let _client = connect.connect(c).await.unwrap();
    let server = server.await.unwrap();
    let group = server.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(group.name(), NamedGroup::X25519MLKEM768);
}

/// A real handshake, the client offering only X25519MLKEM768, against a server on the
/// workspace's provider: it must succeed and both ends must report that group.
#[tokio::test]
async fn pq_only_client_handshake_negotiates_x25519mlkem768() {
    let (cert, key, _) = localhost_cert();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config(
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        cert.clone(),
        key,
    )));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(only_pq())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));

    let (c, s) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move { acceptor.accept(s).await.unwrap() });
    let client = connector
        .connect(ServerName::try_from("localhost").unwrap(), c)
        .await
        .unwrap();
    let server = server.await.unwrap();

    let client_group = client.get_ref().1.negotiated_key_exchange_group().unwrap();
    let server_group = server.get_ref().1.negotiated_key_exchange_group().unwrap();
    assert_eq!(client_group.name(), NamedGroup::X25519MLKEM768);
    assert_eq!(server_group.name(), NamedGroup::X25519MLKEM768);
}
