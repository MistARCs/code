//! The space of a storage as the host completes it:
//! - a storage in a directory of this computer (`local`): a WASM plugin cannot
//!   ask the file system, so the host answers for the drive the granted
//!   directory lies on, unless the plugin reports a quota itself;
//! - the node option `size`: how much MistARCs may store there. It caps what
//!   the storage reports and gives a size to storages that report none
//!   (S3, FTP).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::backend::{Capabilities, Stored, Target};
use mistarcs_core::{Backend, Quota};

pub(crate) struct Space {
    inner: Arc<dyn Backend>,
    dir: Option<PathBuf>,
    size: Option<u64>,
}

impl Space {
    pub(crate) fn new(inner: Arc<dyn Backend>, dir: Option<PathBuf>, size: Option<u64>) -> Self {
        Self { inner, dir, size }
    }
}

/// The reported space limited to `size`. What counts against the size is
/// what MistARCs keeps there: an unlimited storage (S3) counts it under our
/// prefix; for any other the engine adds it up from the catalog (the use the
/// storage reports is the whole account or drive). The free space stays at
/// most what the storage says.
pub(crate) fn cap(q: Option<Quota>, size: u64) -> Quota {
    let q = q.unwrap_or_default();
    if q.unlimited {
        let free = q.used.map(|u| size.saturating_sub(u));
        return Quota { total: Some(size), used: q.used, free, unlimited: false };
    }
    Quota { total: Some(size), used: None, free: q.free_bytes().map(|f| f.min(size)), unlimited: false }
}

/// Total and free space of the drive (mount point) `dir` lies on.
pub(crate) fn disk_space(dir: &Path) -> Option<Quota> {
    let path = std::fs::canonicalize(dir).ok()?;
    // Windows: \\?\C:\... -> C:\...
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_string();
    let lower = |s: &str| if cfg!(windows) { s.to_lowercase() } else { s.to_string() };
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    let disk = disks
        .iter()
        .filter(|d| lower(&text).starts_with(&lower(&d.mount_point().to_string_lossy())))
        .max_by_key(|d| d.mount_point().as_os_str().len())?;
    let (total, free) = (disk.total_space(), disk.available_space());
    Some(Quota { total: Some(total), used: Some(total.saturating_sub(free)), free: Some(free), unlimited: false })
}

#[async_trait]
impl Backend for Space {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        self.inner.put(key, data).await
    }
    async fn get(&self, locator: &str) -> Result<Bytes> {
        self.inner.get(locator).await
    }
    async fn exists(&self, locator: &str) -> Result<bool> {
        self.inner.exists(locator).await
    }
    async fn delete(&self, locator: &str) -> Result<()> {
        self.inner.delete(locator).await
    }
    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<Stored> {
        self.inner.put_hinted(key, data).await
    }
    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        self.inner.get_hinted(locator, hint).await
    }
    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        self.inner.exists_hinted(locator, hint).await
    }
    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        self.inner.delete_hinted(locator, hint).await
    }
    async fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        self.inner.delete_many(targets).await
    }
    async fn list(&self) -> Result<Vec<String>> {
        self.inner.list().await
    }
    async fn overhead(&self) -> mistarcs_core::Overhead {
        self.inner.overhead().await
    }

    async fn quota(&self) -> Result<Option<Quota>> {
        let mut q = self.inner.quota().await?;
        if q.is_none()
            && let Some(dir) = self.dir.clone()
        {
            q = tokio::task::spawn_blocking(move || disk_space(&dir)).await.ok().flatten();
        }
        Ok(match self.size {
            Some(size) => Some(cap(q, size)),
            None => q,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_caps_what_the_storage_reports() {
        // S3: used counted under our prefix, no limit
        let s3 = Quota { used: Some(300), unlimited: true, ..Quota::default() };
        assert_eq!(cap(Some(s3), 1000), Quota { total: Some(1000), used: Some(300), free: Some(700), unlimited: false });
        // FTP: nothing reported (the engine counts the catalog)
        assert_eq!(cap(None, 1000), Quota { total: Some(1000), used: None, free: None, unlimited: false });
        // a drive with less free than the size allows
        let disk = Quota { total: Some(10_000), used: Some(9_600), free: Some(400), unlimited: false };
        assert_eq!(cap(Some(disk), 1000), Quota { total: Some(1000), used: None, free: Some(400), unlimited: false });
        // a cloud account with plenty left: only the size limits
        let cloud = Quota { total: Some(10_000), used: Some(900), free: None, unlimited: false };
        assert_eq!(cap(Some(cloud), 1000).free, Some(1000));
    }

    #[test]
    fn the_drive_of_a_directory_has_space() {
        let q = disk_space(&std::env::temp_dir()).expect("the temp directory lies on a drive");
        let (total, free) = (q.total.unwrap(), q.free.unwrap());
        assert!(total > 0 && free <= total, "{q:?}");
        assert!(q.used_share().is_some_and(|s| (0.0..=1.0).contains(&s)));
    }
}
