//! The MistARCs transport layer: the only code that opens network connections.
//!
//! - [`proxy`]: direct connections or a SOCKS5 proxy such as Tor, with names
//!   resolved by the proxy and per-node stream isolation.
//! - [`tls`]: TLS on top of such a connection, with one certificate policy for
//!   everybody (rustls + ring, system root store).
//!
//! Built-in connectors and plugins both get their connections from here, so the
//! routing rules (Tor, isolation, no fallback) are enforced in one place.

pub mod proxy;
pub mod tls;

pub use proxy::{ProxyConfig, Stream, dial};
