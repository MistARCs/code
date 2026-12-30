//! Wrapper that applies node options common to all kinds:
//! a stream limit override and an optional artificial bandwidth limit.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::{Backend, Capabilities};

pub struct Tuned {
    inner: Arc<dyn Backend>,
    max_concurrency: Option<usize>,
    throttle_bytes_per_sec: Option<u64>,
    /// the user's limit per stored object (`max_file_size`); the smaller of it
    /// and the storage's own limit counts
    max_object_size: Option<u64>,
}

impl Tuned {
    pub fn new(inner: Arc<dyn Backend>, max_concurrency: Option<usize>, throttle_kbps: Option<u64>, max_object_size: Option<u64>) -> Self {
        Self { inner, max_concurrency, throttle_bytes_per_sec: throttle_kbps.map(|k| (k * 1024).max(1)), max_object_size }
    }

    /// Sleeps so that the transfer of `len` bytes took at least `len / rate`.
    async fn throttle(&self, len: usize, started: Instant) {
        if let Some(rate) = self.throttle_bytes_per_sec {
            let target = Duration::from_secs_f64(len as f64 / rate as f64);
            if let Some(rest) = target.checked_sub(started.elapsed()) {
                tokio::time::sleep(rest).await;
            }
        }
    }
}

#[async_trait]
impl Backend for Tuned {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn capabilities(&self) -> Capabilities {
        let mut c = self.inner.capabilities();
        if let Some(m) = self.max_concurrency {
            c.max_concurrency = m;
        }
        if let Some(cap) = self.max_object_size {
            c.max_object_size = Some(c.max_object_size.map_or(cap, |own| own.min(cap)));
        }
        c
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        if let Some(cap) = self.max_object_size {
            anyhow::ensure!(data.len() as u64 <= cap, "object of {} bytes is larger than max_file_size ({cap} bytes)", data.len());
        }
        let started = Instant::now();
        let len = data.len();
        let r = self.inner.put(key, data).await?;
        self.throttle(len, started).await;
        Ok(r)
    }

    async fn get(&self, locator: &str) -> Result<Bytes> {
        let started = Instant::now();
        let data = self.inner.get(locator).await?;
        self.throttle(data.len(), started).await;
        Ok(data)
    }

    async fn exists(&self, locator: &str) -> Result<bool> {
        self.inner.exists(locator).await
    }

    async fn delete(&self, locator: &str) -> Result<()> {
        self.inner.delete(locator).await
    }

    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<mistarcs_core::Stored> {
        if let Some(cap) = self.max_object_size {
            anyhow::ensure!(data.len() as u64 <= cap, "object of {} bytes is larger than max_file_size ({cap} bytes)", data.len());
        }
        let (len, started) = (data.len(), Instant::now());
        let r = self.inner.put_hinted(key, data).await?;
        self.throttle(len, started).await;
        Ok(r)
    }

    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        let started = Instant::now();
        let data = self.inner.get_hinted(locator, hint).await?;
        self.throttle(data.len(), started).await;
        Ok(data)
    }

    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        self.inner.exists_hinted(locator, hint).await
    }

    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        self.inner.delete_hinted(locator, hint).await
    }

    async fn delete_many(&self, targets: &[mistarcs_core::Target]) -> Vec<(String, String)> {
        self.inner.delete_many(targets).await
    }

    async fn list(&self) -> Result<Vec<String>> {
        self.inner.list().await
    }

    async fn quota(&self) -> Result<Option<mistarcs_core::Quota>> {
        self.inner.quota().await
    }

    async fn overhead(&self) -> mistarcs_core::Overhead {
        self.inner.overhead().await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use anyhow::Context;
    use async_trait::async_trait;

    use super::*;

    /// An in-memory connector with an optional own object size limit.
    struct Mem(Mutex<BTreeMap<String, Bytes>>, Option<u64>);

    #[async_trait]
    impl Backend for Mem {
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities { max_object_size: self.1, ..Default::default() }
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            self.0.lock().unwrap().insert(key.to_string(), data);
            Ok(key.to_string())
        }
        async fn get(&self, l: &str) -> Result<Bytes> {
            self.0.lock().unwrap().get(l).cloned().context("not found")
        }
        async fn exists(&self, l: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(l))
        }
        async fn delete(&self, l: &str) -> Result<()> {
            self.0.lock().unwrap().remove(l);
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>> {
            Ok(self.0.lock().unwrap().keys().cloned().collect())
        }
    }

    fn mem(own: Option<u64>) -> Arc<dyn Backend> {
        Arc::new(Mem(Mutex::new(BTreeMap::new()), own))
    }

    #[tokio::test]
    async fn max_file_size_caps_and_refuses() {
        // no own limit: the user's counts
        let t = Tuned::new(mem(None), None, None, Some(1000));
        assert_eq!(t.capabilities().max_object_size, Some(1000));
        // the smaller of both counts
        assert_eq!(Tuned::new(mem(Some(500)), None, None, Some(1000)).capabilities().max_object_size, Some(500));
        assert_eq!(Tuned::new(mem(Some(5000)), None, None, Some(1000)).capabilities().max_object_size, Some(1000));
        // objects above it are refused, smaller ones stored
        assert!(t.put("a", Bytes::from(vec![0u8; 1001])).await.is_err());
        assert_eq!(t.put("b", Bytes::from(vec![0u8; 1000])).await.unwrap(), "b");
        // without a cap nothing changes
        assert_eq!(Tuned::new(mem(Some(7)), None, None, None).capabilities().max_object_size, Some(7));
    }
}
