//! Free space for storages that keep files in a directory of this computer
//! (`local`): a WASM plugin cannot ask the file system, so the host answers
//! for the drive the granted directory lies on, unless the plugin reports a
//! quota itself.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::backend::{Capabilities, Stored, Target};
use mistarcs_core::{Backend, Quota};

pub(crate) struct DiskQuota {
    inner: Arc<dyn Backend>,
    dir: PathBuf,
}

impl DiskQuota {
    pub(crate) fn new(inner: Arc<dyn Backend>, dir: PathBuf) -> Self {
        Self { inner, dir }
    }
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
    Some(Quota { total: Some(disk.total_space()), used: None, free: Some(disk.available_space()) })
}

#[async_trait]
impl Backend for DiskQuota {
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
    async fn quota(&self) -> Result<Option<Quota>> {
        if let Some(q) = self.inner.quota().await? {
            return Ok(Some(q));
        }
        let dir = self.dir.clone();
        Ok(tokio::task::spawn_blocking(move || disk_space(&dir)).await.ok().flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_drive_of_a_directory_has_space() {
        let q = disk_space(&std::env::temp_dir()).expect("the temp directory lies on a drive");
        let (total, free) = (q.total.unwrap(), q.free.unwrap());
        assert!(total > 0 && free <= total, "{q:?}");
        assert!(q.used_share().is_some_and(|s| (0.0..=1.0).contains(&s)));
    }
}
