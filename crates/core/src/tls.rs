//! Post-quantum TLS for outgoing HTTPS (reqwest): the one copy the native crates share (relay,
//! node, coordinator, device, test network, hotel example). Behind the `tls` feature: the core
//! also compiles to WebAssembly, which has no use for it.
//!
//! reqwest 0.12 has no aws-lc-rs feature, so the workspace builds it `-no-provider`: it takes the
//! process's default rustls provider, and panics if there is none. [`install_provider`] makes that
//! aws-lc-rs, which offers and prefers the hybrid post-quantum group X25519MLKEM768 (with classical
//! X25519 after it, for servers that lack it). ring's TLS provider is not compiled in, so nothing
//! falls back to classical-only key exchange. Build every HTTP client with [`http_client_builder`]
//! or [`http_client`].

/// Installs aws-lc-rs as the process's rustls provider (the first call; later calls change
/// nothing) and checks that the installed provider prefers X25519MLKEM768.
pub fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let preferred = rustls::crypto::CryptoProvider::get_default()
        .and_then(|p| p.kx_groups.first())
        .map(|g| g.name());
    assert_eq!(
        preferred,
        Some(rustls::NamedGroup::X25519MLKEM768),
        "the process's TLS provider must prefer X25519MLKEM768"
    );
}

/// `reqwest::Client::builder()`, after [`install_provider`].
pub fn http_client_builder() -> reqwest::ClientBuilder {
    install_provider();
    reqwest::Client::builder()
}

/// `reqwest::Client::new()`, after [`install_provider`].
pub fn http_client() -> reqwest::Client {
    http_client_builder()
        .build()
        .expect("an HTTP client (TLS backend)")
}
