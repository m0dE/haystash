//! The node's TLS server offers and prefers the hybrid post-quantum key exchange X25519MLKEM768.

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::NamedGroup;
use std::sync::Arc;

/// A self-signed certificate for `localhost`, written as PEM files the node reads.
fn cert_files() -> (
    std::path::PathBuf,
    std::path::PathBuf,
    CertificateDer<'static>,
) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "haystash-pq-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.key_pair.serialize_pem()).unwrap();
    (cert, key, ck.cert.der().clone())
}

#[test]
fn node_tls_server_prefers_x25519mlkem768() {
    let (cert, key, _) = cert_files();
    let config = haystash_node::tls_server_config(&cert, &key).unwrap();
    let groups: Vec<_> = config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    // Older clients still get classical X25519.
    assert!(groups.contains(&NamedGroup::X25519));
}

#[test]
fn https_client_helper_prefers_x25519mlkem768() {
    haystash_node::tls::install_provider();
    let p = rustls::crypto::CryptoProvider::get_default().unwrap();
    assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}

/// A real handshake against the node's server settings, the client offering only
/// X25519MLKEM768: it must succeed and both ends must report that group.
#[tokio::test]
async fn node_tls_handshake_negotiates_x25519mlkem768() {
    let (cert, key, der) = cert_files();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        haystash_node::tls_server_config(&cert, &key).unwrap(),
    ));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let only_pq = rustls::crypto::CryptoProvider {
        kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
        ..rustls::crypto::aws_lc_rs::default_provider()
    };
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(only_pq))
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
