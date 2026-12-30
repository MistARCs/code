//! The storage connector interface.
//!
//! A backend is anything that can store, return and delete opaque blobs:
//! object storage, FTP, cloud drives, mailboxes, messengers, ...
//! The engine never interprets backend specifics; it only keeps the
//! `locator` a backend returns from `put` and hands it back later.

use anyhow::{Result, bail};
use async_trait::async_trait;
use bytes::Bytes;

#[derive(Debug, Clone)]
pub struct Capabilities {
    /// Largest object (fragment incl. header) the backend can store and return.
    pub max_object_size: Option<u64>,
    /// Whether `list` is supported.
    pub can_list: bool,
    /// Recommended number of parallel requests against this backend.
    pub max_concurrency: usize,
    /// `delete_many` deletes many objects with few requests: worth batches.
    pub batch_delete: bool,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self { max_object_size: None, can_list: true, max_concurrency: 4, batch_delete: false }
    }
}

/// What storing an object gave back: its locator, and optionally a hint the
/// backend can use later to find it without a lookup (e.g. a cloud file id).
/// The hint is kept in the catalog next to the locator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub locator: String,
    pub hint: Option<String>,
}

/// A stored object to delete: its locator and the hint from storing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub locator: String,
    pub hint: Option<String>,
}

impl Target {
    pub fn new(locator: impl Into<String>, hint: Option<String>) -> Self {
        Self { locator: locator.into(), hint }
    }
}

#[async_trait]
pub trait Backend: Send + Sync {
    /// Short connector type name, e.g. "s3" or "imap".
    fn kind(&self) -> &'static str;

    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// Stores `data` under the suggested `key` (a GUID) and returns a locator
    /// that identifies the object for later calls. Most backends simply return
    /// the key; others (e.g. messengers) return their own message/file ids.
    async fn put(&self, key: &str, data: Bytes) -> Result<String>;

    async fn get(&self, locator: &str) -> Result<Bytes>;

    /// `Ok(false)` means the backend answered and the object is gone.
    /// `Err` means the backend could not be asked (unreachable, auth, ...).
    async fn exists(&self, locator: &str) -> Result<bool>;

    async fn delete(&self, locator: &str) -> Result<()>;

    /// Like `put`, also returns a hint for later calls (default: none).
    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<Stored> {
        Ok(Stored { locator: self.put(key, data).await?, hint: None })
    }

    /// Like `get`, with the hint from storing (default: ignored).
    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        let _ = hint;
        self.get(locator).await
    }

    /// Like `exists`, with the hint from storing (default: ignored).
    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        let _ = hint;
        self.exists(locator).await
    }

    /// Like `delete`, with the hint from storing (default: ignored).
    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        let _ = hint;
        self.delete(locator).await
    }

    /// Deletes several objects; by default one after the other. Backends
    /// whose service deletes many with one request override this. Returns
    /// the locators that could not be deleted, with the reason.
    async fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        delete_each(self, targets).await
    }

    /// Lists locators of all fragments stored by MistARCs on this backend.
    async fn list(&self) -> Result<Vec<String>> {
        bail!("{} does not support listing", self.kind())
    }

    /// The container layer, if this backend is one (privacy mode).
    fn as_container(&self) -> Option<&crate::container::ContainerBackend> {
        None
    }
}

/// `delete_hinted` for every target, one after the other; the failed ones with the reason.
pub async fn delete_each<B: Backend + ?Sized>(backend: &B, targets: &[Target]) -> Vec<(String, String)> {
    let mut failed = Vec::new();
    for t in targets {
        if let Err(e) = backend.delete_hinted(&t.locator, t.hint.as_deref()).await {
            failed.push((t.locator.clone(), format!("{e:#}")));
        }
    }
    failed
}

/// Reads the answer of a plugin's `delete_many`: one `locator<TAB>reason` line per failure.
pub fn parse_delete_failures(out: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(out)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| match l.split_once('\t') {
            Some((loc, why)) => (loc.to_string(), why.to_string()),
            None => (l.to_string(), "not deleted".to_string()),
        })
        .collect()
}
