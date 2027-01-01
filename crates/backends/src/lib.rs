//! What the host and the CLI need around storage connectors. The connectors
//! themselves are all plugins (`plugins/storage-*`, loaded by
//! `mistarcs-plugin-host`); the program contains none.
//!
//! Here: connector options and `env:` resolution, node fingerprints (with
//! the identifying options of the kinds that used to be built in, which their
//! plugins keep), storage classes, jurisdiction detection, the tuning wrapper
//! (concurrency, throttling) and the proxy configuration.

use std::collections::BTreeMap;

use anyhow::{Context, Result};

pub mod jurisdiction;
pub mod provider;
pub mod secrets;
/// The transport layer's proxy module (moved to `mistarcs-transport`).
pub use mistarcs_transport::proxy;
pub mod transformed;
pub mod tuned;

pub use proxy::ProxyConfig;

/// Connector options as read from the configuration (key -> value).
pub type Options = BTreeMap<String, String>;

/// How suitable a node kind is for production use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageClass {
    /// Built for storage at scale: S3, FTP/SFTP, WebDAV, local disks / NAS.
    Professional,
    /// Consumer cloud drives: rate limits, quotas, terms of use for personal use.
    Consumer,
    /// Services not meant for file storage (mail, messengers): may break or
    /// violate terms of use. Useful for demos and resilience tests.
    Experimental,
}

impl StorageClass {
    /// Parses "professional" / "consumer" / "experimental".
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "professional" => Some(Self::Professional),
            "consumer" => Some(Self::Consumer),
            "experimental" => Some(Self::Experimental),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Professional => "professional",
            Self::Consumer => "consumer",
            Self::Experimental => "experimental",
        }
    }
}

/// Parses sizes like "512MB", "2GB", "1.5GiB", "2T" or plain bytes (KB/MB/GB/TB = 1024-based).
pub fn parse_size(s: &str) -> Result<u64> {
    let t = s.trim().to_ascii_lowercase();
    let split = t.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let num: f64 = num.parse().map_err(|_| anyhow::anyhow!("invalid size '{s}'"))?;
    let mult: f64 = match unit.trim() {
        "" | "b" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => anyhow::bail!("unknown size unit '{other}' in '{s}'"),
    };
    Ok((num * mult) as u64)
}

pub fn storage_class(kind: &str) -> StorageClass {
    match kind {
        "local" | "s3" | "ftp" | "sftp" | "webdav" => StorageClass::Professional,
        "onedrive" | "gdrive" | "dropbox" | "imap" => StorageClass::Consumer,
        _ => StorageClass::Experimental,
    }
}

/// The kinds that used to be built into the program. Their plugins keep the
/// built-in fingerprints (see [`fingerprint`]), so existing nodes and
/// manifests stay valid.
pub const FORMER_BUILTIN_KINDS: &[&str] = &["local", "s3", "ftp", "sftp", "webdav", "onedrive", "gdrive", "dropbox", "imap", "telegram"];

/// Resolves `env:NAME` values from environment variables, so secrets do not
/// have to be written into the configuration file.
pub fn resolve_options(opts: &Options) -> Result<Options> {
    opts.iter()
        .map(|(k, v)| {
            let value = match v.strip_prefix("env:") {
                Some(var) => secrets::var(var).with_context(|| format!("option '{k}': variable {var} is not set (environment or env file)"))?,
                None => v.clone(),
            };
            Ok((k.clone(), value))
        })
        .collect()
}

/// Options that identify a storage location without being secret. Used for
/// node fingerprints, so manifests can find a node again after renaming.
fn identity_options(kind: &str) -> &'static [&'static str] {
    match kind {
        "local" => &["path"],
        "s3" => &["endpoint", "region", "bucket", "root"],
        "ftp" => &["endpoint", "user", "root"],
        "sftp" => &["host", "port", "user", "root"],
        "webdav" => &["endpoint", "username", "root"],
        "onedrive" | "dropbox" => &["client_id", "root"],
        "gdrive" => &["client_id", "drive_id", "root"],
        "imap" => &["host", "port", "user", "folder"],
        "telegram" => &["api_url", "chat_id"],
        _ => &[],
    }
}

/// Fingerprint of a node: hash over kind and identifying options. Values
/// given as `env:VAR` are resolved if possible. Contains no credentials.
pub fn fingerprint(kind: &str, opts: &Options) -> String {
    fingerprint_with(kind, opts, identity_options(kind))
}

/// Fingerprint over `kind` and the given identifying options; for plugins,
/// whose identifying options come from their manifest.
pub fn fingerprint_with(kind: &str, opts: &Options, identity: &[&str]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"MistARCs node fingerprint v1\0");
    h.update(kind.as_bytes());
    for key in identity {
        if let Some(v) = opts.get(*key) {
            let value = v.strip_prefix("env:").and_then(secrets::var).unwrap_or_else(|| v.clone());
            h.update(b"\0");
            h.update(key.as_bytes());
            h.update(b"=");
            h.update(value.trim().trim_end_matches('/').as_bytes());
        }
    }
    h.finalize().to_hex()[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_stable() {
        // the fingerprints of existing nodes must never change
        let opts: Options = [("path".to_string(), "/srv/a/".to_string())].into();
        assert_eq!(fingerprint("local", &opts), fingerprint("local", &[("path".to_string(), "/srv/a".to_string())].into()));
        let s3: Options = [("bucket", "b"), ("region", "eu-central-1"), ("endpoint", "https://s3.example"), ("secret_access_key", "x")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let mut other = s3.clone();
        other.insert("secret_access_key".into(), "y".into());
        assert_eq!(fingerprint("s3", &s3), fingerprint("s3", &other), "secrets are not part of the fingerprint");
        assert_eq!(fingerprint("s3", &s3), "d1c0046d87f5b407", "fingerprint of an existing node changed");
    }
}
