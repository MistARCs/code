//! TLS for all connections, with one certificate policy: rustls with the `ring`
//! provider and the system root store.

use std::sync::{Arc, Once, OnceLock};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

pub use tokio_rustls::client::TlsStream;

/// Installs the rustls `ring` crypto provider process-wide, once. reqwest (in
/// the built-in HTTP connectors) uses rustls without a bundled provider, so one
/// must be set before any TLS client is built.
pub fn ensure_crypto() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // ring has no post-quantum key exchange yet; acceptable here and keeps
        // the static musl build free of a C crypto library (aws-lc-rs)
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

/// A TLS connector trusting the system root certificates.
pub fn connector() -> Result<TlsConnector> {
    Ok(TlsConnector::from(client_config()?))
}

/// The one TLS client configuration (rustls + ring, system root store), built
/// once and shared by every connection — also by HTTP clients
/// (`reqwest::ClientBuilder::use_preconfigured_tls`), so there is a single
/// certificate policy.
pub fn client_config() -> Result<Arc<rustls::ClientConfig>> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(cfg) = CONFIG.get() {
        return Ok(cfg.clone());
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        bail!("no system root certificates found (install the ca-certificates package)");
    }
    #[allow(deprecated)] // ring has no post-quantum KEX yet; see ensure_crypto
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .context("TLS configuration failed")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// Runs a TLS handshake over an existing connection, verifying `server_name`.
pub async fn upgrade<S>(stream: S, server_name: &str) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server = rustls::pki_types::ServerName::try_from(server_name.to_string()).context("invalid TLS server name")?;
    connector()?.connect(server, stream).await.context("TLS handshake failed")
}
