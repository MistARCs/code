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

/// How much space a storage has (bytes); `None` where the storage does not
/// say. Not every storage knows: S3, FTP or a messenger report nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Quota {
    pub total: Option<u64>,
    pub used: Option<u64>,
    pub free: Option<u64>,
    /// No limit to run into (pay per use, or a messenger without one).
    #[serde(default)]
    pub unlimited: bool,
}

impl Quota {
    /// Free space: as reported, or total minus used (none if unlimited).
    pub fn free_bytes(&self) -> Option<u64> {
        if self.unlimited {
            return None;
        }
        self.free.or_else(|| Some(self.total?.saturating_sub(self.used?)))
    }

    /// Whether the storage tells how much room is left (or has no limit).
    pub fn known(&self) -> bool {
        self.unlimited || self.free_bytes().is_some()
    }

    /// Used space: as reported, or total minus free.
    pub fn used_bytes(&self) -> Option<u64> {
        self.used.or_else(|| Some(self.total?.saturating_sub(self.free?)))
    }

    /// Share in use (0..1), if total and used (or free) are known.
    pub fn used_share(&self) -> Option<f64> {
        if self.unlimited {
            return Some(0.0);
        }
        let total = self.total.filter(|t| *t > 0)?;
        Some((self.used_bytes()? as f64 / total as f64).min(1.0))
    }
}

/// The space an object of `n` bytes takes on a storage: about
/// `n * ratio + per_object` (base64 in a mail: ratio 1.37).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Overhead {
    pub ratio: f64,
    pub per_object: u64,
}

impl Default for Overhead {
    fn default() -> Self {
        Self { ratio: 1.0, per_object: 0 }
    }
}

impl Overhead {
    /// The space `objects` objects of together `bytes` bytes take.
    pub fn stored(&self, bytes: u64, objects: u64) -> u64 {
        (bytes as f64 * self.ratio.max(1.0)).ceil() as u64 + objects.saturating_mul(self.per_object)
    }
}

/// A storage has no room left (quota exceeded, disk full): the object was not
/// stored, and another storage may take it. Found anywhere in an error's
/// chain with [`is_full`].
#[derive(Debug)]
pub struct StorageFull(pub String);

impl std::fmt::Display for StorageFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} (storage full)", self.0)
    }
}

impl std::error::Error for StorageFull {}

/// Whether an error says that the storage is full.
pub fn is_full(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<StorageFull>().is_some())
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

    /// How many stores the engine may hand over at once, if more than
    /// `max_concurrency`: a container packs the fragments that arrive
    /// together, so it needs several of them in flight even when the
    /// storage itself takes one upload at a time.
    fn write_concurrency(&self) -> Option<usize> {
        None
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

    /// How much space the storage has; `None` if it does not say.
    async fn quota(&self) -> Result<Option<Quota>> {
        Ok(None)
    }

    /// How much more space an object takes there than its bytes.
    async fn overhead(&self) -> Overhead {
        Overhead::default()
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

#[cfg(test)]
mod overhead_tests {
    use super::*;

    #[test]
    fn overhead_counts_what_objects_take() {
        assert_eq!(Overhead::default().stored(1000, 3), 1000);
        let mail = Overhead { ratio: 1.5, per_object: 100 };
        assert_eq!(mail.stored(1000, 3), 1800);
    }
}
