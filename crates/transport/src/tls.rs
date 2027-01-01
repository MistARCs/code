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
    match connector()?.connect(server, stream).await {
        Ok(s) => Ok(s),
        Err(e) => match certificate_hint(&e) {
            Some(hint) => Err(anyhow::Error::new(e).context(format!("TLS handshake with {server_name} failed ({hint})"))),
            None => Err(anyhow::Error::new(e).context("TLS handshake failed")),
        },
    }
}

/// A plain explanation when `err`, or one of its causes, is a server
/// certificate that was refused. MistARCs trusts only what the system trust
/// store trusts: publicly valid chains, plus any CA the user added there.
pub fn certificate_hint(err: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    use rustls::CertificateError as C;
    let mut cur = Some(err);
    while let Some(e) = cur {
        if let Some(rustls::Error::InvalidCertificate(c)) = e.downcast_ref::<rustls::Error>() {
            return Some(match c {
                C::UnknownIssuer | C::BadSignature => {
                    "the server certificate is not from a publicly trusted authority, e.g. self-signed or from a private CA; \
                     give the server a publicly valid certificate chain (Let's Encrypt is free) or add your CA to this system's trust store"
                }
                C::NotValidForName | C::NotValidForNameContext { .. } => {
                    "the server certificate is for another name; check the host name in the account, otherwise this is not the server you expect"
                }
                C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. } => {
                    "the server certificate has expired or is not valid yet; renew it on the server, or check this computer's clock"
                }
                C::Revoked => "the server certificate was revoked by its issuer",
                _ => "the server certificate was refused; MistARCs accepts only publicly valid certificate chains or a CA in this system's trust store",
            });
        }
        // io::Error's source() skips the error it wraps: step into that one
        cur = match e.downcast_ref::<std::io::Error>().and_then(|io| io.get_ref()) {
            Some(inner) => Some(inner as &(dyn std::error::Error + 'static)),
            None => e.source(),
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapped(c: rustls::CertificateError) -> anyhow::Error {
        // nested the way HTTP connections report it: an io::Error inside another
        let io = std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::InvalidCertificate(c));
        let outer = std::io::Error::other(io);
        anyhow::Error::new(outer).context("connecting").context("node test")
    }

    #[test]
    fn a_refused_certificate_gets_a_plain_reason() {
        let self_signed = wrapped(rustls::CertificateError::UnknownIssuer);
        assert!(certificate_hint(self_signed.as_ref()).unwrap().contains("Let's Encrypt"));
        let other_name = wrapped(rustls::CertificateError::NotValidForName);
        assert!(certificate_hint(other_name.as_ref()).unwrap().contains("another name"));
        let expired = wrapped(rustls::CertificateError::Expired);
        assert!(certificate_hint(expired.as_ref()).unwrap().contains("expired"));
    }

    #[test]
    fn other_errors_get_no_certificate_hint() {
        let refused = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)).context("connecting");
        assert!(certificate_hint(refused.as_ref()).is_none());
        let alert = anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::InvalidData, rustls::Error::HandshakeNotComplete));
        assert!(certificate_hint(alert.as_ref()).is_none());
    }
}
