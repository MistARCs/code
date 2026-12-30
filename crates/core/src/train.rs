//! `node train`: how many parallel connections a storage really profits
//! from. Test objects the size of fragments are stored, read back and
//! deleted with 1, 2, 4, 8, ... connections at once; the run stops when the
//! throughput no longer grows clearly in either direction or the storage
//! reports errors (e.g. throttling). The answer, for uploads and downloads
//! each: the smallest number of connections that comes close to the best
//! throughput of that direction.

use std::sync::Arc;
use std::time::Duration;

// tokio's clock: the same as the system's in use, virtual (exact) in tests
use tokio::time::Instant;

use anyhow::{Result, ensure};
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use serde::Serialize;
use uuid::Uuid;

use crate::backend::{Backend, Target};
use crate::engine::{Progress, ProgressFn};

/// A level must beat the best one before it by this much to count as a gain.
const GAIN: f64 = 1.15;
/// The answer: the fewest connections within this share of the best
/// throughput (measurements vary by a few percent).
const NEAR_BEST: f64 = 0.9;

/// One measured number of connections.
#[derive(Debug, Clone, Serialize)]
pub struct Level {
    pub streams: usize,
    /// bytes per second, all connections together
    pub up_bps: f64,
    pub down_bps: f64,
    /// what went wrong at this level (the run stops there)
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrainReport {
    pub levels: Vec<Level>,
    /// the recommended number of connections for uploads and for downloads
    pub best_up: usize,
    pub best_down: usize,
}

/// The fewest connections within `NEAR_BEST` of the best value of `rate`.
fn fewest_near_best(ok: &[&Level], rate: impl Fn(&Level) -> f64) -> usize {
    let top = ok.iter().map(|l| rate(l)).fold(0.0, f64::max);
    ok.iter().find(|l| rate(l) >= top * NEAR_BEST).map(|l| l.streams).unwrap_or(1)
}

/// 1, 2, 4, ... up to `max` (and `max` itself).
pub fn levels(max: usize) -> Vec<usize> {
    let max = max.max(1);
    let mut out: Vec<usize> = std::iter::successors(Some(1usize), |n| Some(n * 2)).take_while(|n| *n < max).collect();
    out.push(max);
    out
}

/// Measures `backend` with every level until the throughput stops growing.
pub async fn train(backend: Arc<dyn Backend>, max: usize, object_size: usize, progress: Option<ProgressFn>) -> Result<TrainReport> {
    ensure!(object_size > 0, "the test object size must be above 0");
    let data = Bytes::from(crate::crypto::random_bytes_vec(object_size));
    let mut done: Vec<Level> = Vec::new();
    for streams in levels(max) {
        let level = measure(backend.clone(), streams, data.clone(), progress.clone()).await;
        let failed = level.error.is_some();
        let before = |rate: fn(&Level) -> f64| done.iter().filter(|l| l.error.is_none()).map(rate).fold(0.0, f64::max);
        let (up_before, down_before) = (before(|l| l.up_bps), before(|l| l.down_bps));
        // go on while either direction still grows clearly
        let gained = level.up_bps >= up_before * GAIN || level.down_bps >= down_before * GAIN;
        let first = done.is_empty();
        done.push(level);
        if failed || (!first && !gained) {
            break;
        }
    }
    let ok: Vec<&Level> = done.iter().filter(|l| l.error.is_none()).collect();
    ensure!(!ok.is_empty(), "{}", done.first().and_then(|l| l.error.clone()).unwrap_or_else(|| "no measurement".into()));
    let best_up = fewest_near_best(&ok, |l| l.up_bps);
    let best_down = fewest_near_best(&ok, |l| l.down_bps);
    Ok(TrainReport { levels: done, best_up, best_down })
}

/// Measures one number of connections only (`node train --test`).
pub async fn measure_level(backend: Arc<dyn Backend>, streams: usize, object_size: usize, progress: Option<ProgressFn>) -> Result<Level> {
    ensure!(object_size > 0, "the test object size must be above 0");
    let data = Bytes::from(crate::crypto::random_bytes_vec(object_size));
    Ok(measure(backend, streams.max(1), data, progress).await)
}

/// Stores, reads and deletes `3 x streams` (at least 4) test objects with
/// `streams` requests at a time.
async fn measure(backend: Arc<dyn Backend>, streams: usize, data: Bytes, progress: Option<ProgressFn>) -> Level {
    let count = (3 * streams).max(4);
    let bytes = (count * data.len()) as f64;
    let mut level = Level { streams, up_bps: 0.0, down_bps: 0.0, error: None };
    let tick = |what: &'static str, n: usize| {
        if let Some(p) = &progress {
            p(Progress::Task { what, done: n as u32, total: count as u32 });
        }
    };

    // store
    let started = Instant::now();
    tick("train: upload", 0);
    let stored: Vec<Result<String>> = stream::iter(0..count)
        .map(|_| {
            let (b, d) = (backend.clone(), data.clone());
            async move { b.put(&format!("train-{}", Uuid::new_v4()), d).await }
        })
        .buffer_unordered(streams)
        .enumerate()
        .map(|(i, r)| {
            tick("train: upload", i + 1);
            r
        })
        .collect()
        .await;
    level.up_bps = bytes / secs(started.elapsed());
    let locators: Vec<String> = stored.iter().filter_map(|r| r.as_ref().ok().cloned()).collect();
    if let Some(Err(e)) = stored.into_iter().find(Result::is_err) {
        level.error = Some(format!("upload: {e:#}"));
    }

    // read back
    if level.error.is_none() {
        let started = Instant::now();
        tick("train: download", 0);
        let read: Vec<Result<usize>> = stream::iter(locators.clone())
            .map(|l| {
                let b = backend.clone();
                async move { b.get(&l).await.map(|d| d.len()) }
            })
            .buffer_unordered(streams)
            .enumerate()
            .map(|(i, r)| {
                tick("train: download", i + 1);
                r
            })
            .collect()
            .await;
        level.down_bps = bytes / secs(started.elapsed());
        match read.into_iter().find(|r| !matches!(r, Ok(n) if *n == data.len())) {
            Some(Err(e)) => level.error = Some(format!("download: {e:#}")),
            Some(Ok(n)) => level.error = Some(format!("download: {n} bytes instead of {}", data.len())),
            None => {}
        }
    }

    // always clean up what was stored: in one go where the storage can, then
    // whatever failed once more one by one (as every other deletion does)
    let targets: Vec<Target> = locators.into_iter().map(|l| Target::new(l, None)).collect();
    if !targets.is_empty() {
        let mut left = Vec::new();
        for (locator, batch_reason) in backend.delete_many(&targets).await {
            if let Err(e) = backend.delete(&locator).await {
                left.push((locator, format!("{e:#}"), batch_reason));
            }
        }
        if level.error.is_none()
            && let Some((_, reason, batch_reason)) = left.first()
        {
            let reason = if reason.is_empty() { batch_reason } else { reason };
            level.error = Some(format!(
                "{} could not be deleted: {reason} (orphans --delete removes them)",
                if left.len() == 1 { "1 test object".to_string() } else { format!("{} test objects", left.len()) }
            ));
        }
    }
    level
}

fn secs(d: Duration) -> f64 {
    d.as_secs_f64().max(0.001)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Capabilities;
    use anyhow::{Context, bail};
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Serves `limit` requests at once at a fixed speed per request; more
    /// requests at once wait (like a server that allows only so many).
    struct Limited {
        limit: tokio::sync::Semaphore,
        /// reads at once (may differ from writes)
        read_limit: tokio::sync::Semaphore,
        per_request: Duration,
        data: Mutex<HashMap<String, Bytes>>,
        refuse_above: Option<usize>,
        running: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Backend for Limited {
        fn kind(&self) -> &'static str {
            "limited"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            let _g = scopeguard(&self.running);
            if self.refuse_above.is_some_and(|m| now > m) {
                bail!("HTTP 429: too many requests");
            }
            let _p = self.limit.acquire().await?;
            tokio::time::sleep(self.per_request).await;
            self.data.lock().unwrap().insert(key.to_string(), data);
            Ok(key.to_string())
        }
        async fn get(&self, locator: &str) -> Result<Bytes> {
            let _p = self.read_limit.acquire().await?;
            tokio::time::sleep(self.per_request).await;
            self.data.lock().unwrap().get(locator).cloned().context("missing")
        }
        async fn exists(&self, locator: &str) -> Result<bool> {
            Ok(self.data.lock().unwrap().contains_key(locator))
        }
        async fn delete(&self, locator: &str) -> Result<()> {
            self.data.lock().unwrap().remove(locator);
            Ok(())
        }
    }

    struct Guard<'a>(&'a AtomicUsize);
    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    fn scopeguard(a: &AtomicUsize) -> Guard<'_> {
        Guard(a)
    }

    fn limited(limit: usize, refuse_above: Option<usize>) -> Arc<Limited> {
        limited_split(limit, limit, refuse_above)
    }

    fn limited_split(write: usize, read: usize, refuse_above: Option<usize>) -> Arc<Limited> {
        Arc::new(Limited {
            limit: tokio::sync::Semaphore::new(write),
            read_limit: tokio::sync::Semaphore::new(read),
            per_request: Duration::from_millis(40),
            data: Mutex::default(),
            refuse_above,
            running: AtomicUsize::new(0),
        })
    }

    #[test]
    fn level_steps() {
        assert_eq!(levels(16), [1, 2, 4, 8, 16]);
        assert_eq!(levels(6), [1, 2, 4, 6]);
        assert_eq!(levels(1), [1]);
        assert_eq!(levels(0), [1]);
    }

    #[tokio::test(start_paused = true)]
    async fn finds_where_more_connections_stop_helping() {
        // the server works on 4 requests at once: 8 brings nothing more
        let b = limited(4, None);
        let r = train(b.clone(), 16, 1024, None).await.unwrap();
        assert_eq!((r.best_up, r.best_down), (4, 4), "{r:?}");
        assert_eq!(r.levels.last().unwrap().streams, 8, "stops after the first level without a gain");
        assert!(b.data.lock().unwrap().is_empty(), "test objects are deleted");
    }

    #[tokio::test(start_paused = true)]
    async fn uploads_and_downloads_learn_their_own_number() {
        // writes: 2 at once, reads: 8 at once
        let b = limited_split(2, 8, None);
        let r = train(b.clone(), 16, 1024, None).await.unwrap();
        assert_eq!((r.best_up, r.best_down), (2, 8), "{r:?}");
        assert!(b.data.lock().unwrap().is_empty(), "test objects are deleted");
    }

    /// Batch deletion fails (as it did with Outlook); single deletions work,
    /// or fail with a reason of their own.
    struct BatchFails {
        inner: Arc<Limited>,
        single_fails: bool,
    }

    #[async_trait::async_trait]
    impl Backend for BatchFails {
        fn kind(&self) -> &'static str {
            "batch-fails"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities { batch_delete: true, ..Capabilities::default() }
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
            if self.single_fails {
                bail!("IMAP delete: NO mailbox busy");
            }
            self.inner.delete(locator).await
        }
        async fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
            targets.iter().map(|t| (t.locator.clone(), "IMAP search: BAD command".to_string())).collect()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn test_objects_are_deleted_one_by_one_when_the_batch_fails() {
        let inner = limited(4, None);
        let b = Arc::new(BatchFails { inner: inner.clone(), single_fails: false });
        let r = train(b, 4, 1024, None).await.unwrap();
        assert!(r.levels.iter().all(|l| l.error.is_none()), "{r:?}");
        assert!(inner.data.lock().unwrap().is_empty(), "deleted one by one");

        // single deletions fail too: the reason is shown, training stops there
        let inner = limited(4, None);
        let b = Arc::new(BatchFails { inner: inner.clone(), single_fails: true });
        // (already the first level fails, so training as a whole fails with it)
        let e = format!("{:#}", train(b, 4, 1024, None).await.unwrap_err());
        assert!(e.contains("could not be deleted") && e.contains("mailbox busy") && e.contains("orphans --delete"), "{e}");
    }

    #[tokio::test(start_paused = true)]
    async fn stops_at_throttling() {
        // more than 2 requests at once are refused (HTTP 429)
        let b = limited(16, Some(2));
        let r = train(b.clone(), 16, 1024, None).await.unwrap();
        assert_eq!((r.best_up, r.best_down), (2, 2), "{r:?}");
        assert!(r.levels.last().unwrap().error.as_deref().is_some_and(|e| e.contains("429")));
        assert!(b.data.lock().unwrap().is_empty(), "test objects are deleted after an error, too");
    }
}
