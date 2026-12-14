//! The one way this crate builds a `ureq` HTTP client: an [`ureq::Agent`] pinned to rustls' `ring`
//! crypto provider.
//!
//! The whole tree uses ONE rustls crypto provider, `ring` (see the `ureq` and `rustls` entries in
//! `Cargo.toml`). ureq 3.6 made its `rustls` feature pull in `aws-lc-rs` instead, so this crate
//! enables only `rustls-no-provider` and hands ureq the provider here. Without it, ureq falls back to
//! the process-default provider, and none is installed, so the first HTTPS request would panic.
//! Every `ureq` call goes through [`agent`]; never `ureq::get`/`ureq::post` directly.

use std::sync::Arc;

/// A `ureq` agent whose TLS uses rustls with the `ring` provider and the bundled webpki roots.
///
/// Per-request settings (timeouts, redirects, proxy) still go on the request with `.config()`; they
/// keep this agent's TLS configuration.
pub fn agent() -> ureq::Agent {
    // rustls 0.23.48 deprecated the ring provider because ring has no post-quantum key exchange. This
    // build keeps ring on purpose (one provider across the whole tree), so the use is allowed here.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .build()
        .new_agent()
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::net::TcpListener;

    /// An HTTPS request through [`super::agent`] reaches the TLS handshake and fails cleanly. ureq
    /// builds the rustls client config only once the TCP connection is up, and with no provider
    /// configured (a bare `ureq::get`) that build panics. The local server accepts, reads, and closes
    /// without TLS, so the result must be an `Err`, never a panic.
    #[test]
    fn https_request_uses_ring_without_panicking() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a local port");
        let port = listener.local_addr().expect("local addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
            }
        });
        // No proxy: a proxy from the environment would fail the request before it reaches the
        // listener, and `join()` would then wait forever on `accept()`.
        let result = super::agent()
            .get(&format!("https://127.0.0.1:{port}/"))
            .config()
            .proxy(None)
            .build()
            .call();
        assert!(
            result.is_err(),
            "a non-TLS peer cannot complete a handshake"
        );
        server.join().expect("server thread");
    }
}
