//! Optional SOCKS5 proxy (e.g. Tor) for the backends.
//!
//! - IMAP and SFTP: we build the TCP connection ourselves ([`dial`]).
//! - Telegram and the HTTP-based OpenDAL backends (S3, WebDAV, OneDrive,
//!   Google Drive, Dropbox): we hand them our own reqwest client with the proxy
//!   ([`ProxyConfig::reqwest_proxy`]). OpenDAL's own `proxy` option refuses
//!   SOCKS, so we replace its HTTP transport instead.
//! - FTP is the exception: OpenDAL speaks FTP over its own TCP library, which
//!   we cannot route, so FTP nodes connect directly (and are warned about).
//!
//! The proxy resolves host names (`socks5h`), so there is no local DNS leak.
//! With stream isolation every node sends its own SOCKS username (the node
//! tag), which makes Tor use a separate circuit per node.

use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use tokio::io::{self, AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_socks::tcp::Socks5Stream;

#[derive(Clone, Debug, Default)]
pub struct ProxyConfig {
    /// SOCKS5 proxy address, e.g. "127.0.0.1:9050" (Tor). None = direct.
    pub socks5: Option<String>,
    /// Use a separate circuit per node (SOCKS username = node tag), so no
    /// single exit node sees all of a user's storage connections at once.
    pub stream_isolation: bool,
}

impl ProxyConfig {
    pub fn enabled(&self) -> bool {
        self.socks5.is_some()
    }

    /// `socks5h://addr` (host resolved by the proxy — no local DNS leak),
    /// for HTTP clients such as reqwest. None when no proxy is set.
    pub fn socks_url(&self) -> Option<String> {
        self.socks5.as_ref().map(|a| format!("socks5h://{a}"))
    }

    /// The proxy for a reqwest client of the node with `tag`: SOCKS5 with remote
    /// DNS, and with stream isolation the node tag as SOCKS username (Tor then
    /// uses a separate circuit per node). None when no proxy is set.
    pub fn reqwest_proxy(&self, tag: &str) -> Result<Option<reqwest::Proxy>> {
        let Some(url) = self.socks_url() else { return Ok(None) };
        let mut p = reqwest::Proxy::all(&url).context("invalid SOCKS proxy URL")?;
        if self.stream_isolation {
            p = p.basic_auth(tag, "x");
        }
        Ok(Some(p))
    }
}

/// A TCP stream that is either direct or tunneled through a SOCKS5 proxy.
pub enum Stream {
    Plain(TcpStream),
    Socks(Box<Socks5Stream<TcpStream>>),
}

impl std::fmt::Debug for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stream::Plain(_) => f.write_str("Stream::Plain"),
            Stream::Socks(_) => f.write_str("Stream::Socks"),
        }
    }
}

/// Opens a TCP connection to `host:port`, directly or through the proxy.
/// With a proxy the hostname is resolved by the proxy (no local DNS lookup).
pub async fn dial(proxy: &ProxyConfig, host: &str, port: u16, isolation_tag: &str) -> Result<Stream> {
    match &proxy.socks5 {
        None => Ok(Stream::Plain(
            TcpStream::connect((host, port)).await.with_context(|| format!("cannot connect to {host}:{port}"))?,
        )),
        Some(addr) => {
            let s = if proxy.stream_isolation {
                Socks5Stream::connect_with_password(addr.as_str(), (host, port), isolation_tag, "x")
                    .await
                    .with_context(|| format!("SOCKS5 connect to {host}:{port} via {addr} failed"))?
            } else {
                Socks5Stream::connect(addr.as_str(), (host, port))
                    .await
                    .with_context(|| format!("SOCKS5 connect to {host}:{port} via {addr} failed"))?
            };
            Ok(Stream::Socks(Box::new(s)))
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Socks(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Socks(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Socks(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Socks(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}
