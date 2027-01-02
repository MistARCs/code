//! Containers (privacy mode): a storage keeps only objects of one size.
//!
//! [`ContainerBackend`] sits between the engine and a storage. Fragments
//! stored within a short time are packed into one container; a container is
//! written when it is full or when nothing more came for [`LINGER`], padded
//! with random bytes to exactly `capacity`. Fragments are encrypted and look
//! random already, so a container is random-looking bytes of a fixed size: a
//! storage sees neither file sizes nor where one fragment ends.
//!
//! A fragment's locator is `<container locator>@<offset>+<length>`; the
//! container's hint (e.g. a cloud file id) is the fragment's hint. Storing a
//! fragment returns only once its container is written, so the catalog never
//! points to data that is not stored yet, and a failed write fails the upload.
//!
//! Deleting a single fragment does nothing on the storage: in privacy mode
//! the data key lives only in the catalog, so a removed file is unreadable at
//! once. The container itself goes when no file refers to it any more (see
//! `Tree::queue_delete`). Locators without `@` (data from before containers)
//! are passed through unchanged.
//!
//! Filling: before an upload the engine may [`seed`](ContainerBackend::seed)
//! a container that is only partly used. The new fragments are then added to
//! it: when it is written, the old container is read, its live pieces (only
//! those the catalog still uses: removed files drop out) come first, the new
//! fragments follow, and the whole is written under a new name. The storage
//! never overwrites an object. [`take_rewrites`](ContainerBackend::take_rewrites)
//! tells the engine where the old pieces are now and which container to
//! delete once the catalog points to the new one. If the old container cannot
//! be read, the new fragments simply go into a new container.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::oneshot;

use crate::backend::{Backend, Capabilities, Stored, Target};

/// Size of every container (unless a storage demands smaller objects): 2 MiB
/// of fragment data plus 4 KiB for the fragments' headers and tags, so the
/// fragments of power-of-two segments fit exactly (k = 1: a 2 MiB segment per
/// container; k = 2: half of a 4 MiB one; k = 4: two quarters).
pub const DEFAULT_CAPACITY: usize = 2 * 1024 * 1024 + 4096;
/// How long an open container waits for more fragments before it is written.
pub const LINGER: Duration = Duration::from_millis(100);
/// Privacy mode: a container is written after a random wait of up to this.
pub const JITTER: Duration = Duration::from_millis(250);
/// Fragments a container accepts at once, however few uploads its storage
/// takes: enough to fill one, so a storage with one connection does not get
/// a container per fragment (each store returns only once its container is
/// written).
const FILL_WRITES: usize = 16;
/// Containers kept in memory for reading (neighbouring fragments of a file
/// often share one).
const CACHE: usize = 4;

/// The container part of a fragment locator, or `None` for a plain object.
pub fn container_of(locator: &str) -> Option<&str> {
    parse(locator).map(|(c, _, _)| c)
}

/// Container, offset and length of a fragment in a container.
pub fn parse_locator(locator: &str) -> Option<(&str, usize, usize)> {
    parse(locator)
}

/// `<container>@<offset>+<length>`
fn parse(locator: &str) -> Option<(&str, usize, usize)> {
    let (container, span) = locator.rsplit_once('@')?;
    let (offset, len) = span.split_once('+')?;
    Some((container, offset.parse().ok()?, len.parse().ok()?))
}

type Waiter = (usize, usize, oneshot::Sender<Result<Stored, String>>);

/// A container to fill: its locator, hint and the live pieces in it
/// (fragment locator, offset, length).
#[derive(Debug, Clone)]
pub struct Seed {
    pub container: String,
    pub hint: Option<String>,
    pub pieces: Vec<(String, usize, usize)>,
}

impl Seed {
    fn live(&self) -> usize {
        self.pieces.iter().map(|(_, _, len)| len).sum()
    }
}

/// A container that was filled: where its live pieces are now, and the old
/// container, to delete once nothing refers to it.
#[derive(Debug, Clone)]
pub struct Rewrite {
    /// (old fragment locator, new place)
    pub moved: Vec<(String, Stored)>,
    /// the old container (locator, hint)
    pub retired: (String, Option<String>),
}

struct Open {
    /// object key of the container
    key: String,
    /// counts open containers, so a late linger timer leaves a newer one alone
    generation: u64,
    buf: Vec<u8>,
    waiters: Vec<Waiter>,
    /// filling an existing container: its live pieces come first
    seed: Option<Seed>,
}

impl Open {
    /// bytes in use: the seed's live pieces and the new fragments
    fn used(&self) -> usize {
        self.seed.as_ref().map_or(0, Seed::live) + self.buf.len()
    }
}

struct State {
    open: Option<Open>,
    next_generation: u64,
    /// taken by the next container opened
    seed: Option<Seed>,
}

/// Packs fragments into containers of one size on the wrapped storage.
pub struct ContainerBackend {
    inner: Arc<dyn Backend>,
    capacity: usize,
    /// a random wait of up to this before a container is written, so the
    /// times of the writes do not follow a pattern
    jitter: Duration,
    state: Arc<Mutex<State>>,
    cache: Mutex<VecDeque<(String, Bytes)>>,
    rewrites: Arc<Mutex<Vec<Rewrite>>>,
    /// container uploads at once: as many as the storage takes
    uploads: Arc<tokio::sync::Semaphore>,
}

impl ContainerBackend {
    pub fn new(inner: Arc<dyn Backend>, capacity: usize) -> Self {
        let streams = inner.capabilities().max_concurrency.max(1);
        let capacity = match inner.capabilities().max_object_size {
            Some(max) => capacity.min(max as usize),
            None => capacity,
        };
        Self {
            inner,
            capacity,
            jitter: Duration::ZERO,
            state: Arc::new(Mutex::new(State { open: None, next_generation: 1, seed: None })),
            cache: Mutex::new(VecDeque::new()),
            rewrites: Arc::new(Mutex::new(Vec::new())),
            uploads: Arc::new(tokio::sync::Semaphore::new(streams)),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Waits a random time of up to `jitter` before every container write.
    pub fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    /// A random wait of up to `jitter`.
    async fn wait_random(jitter: Duration) {
        if jitter.is_zero() {
            return;
        }
        let r = u64::from_le_bytes(crate::crypto::random_bytes::<8>());
        tokio::time::sleep(Duration::from_millis(r % (jitter.as_millis() as u64 + 1))).await;
    }

    /// The next fragments go into this partly used container (see the module
    /// documentation). Ignored if its live pieces alone would not fit.
    pub fn seed(&self, seed: Seed) {
        if seed.live() < self.capacity {
            self.state.lock().unwrap_or_else(|e| e.into_inner()).seed = Some(seed);
        }
    }

    /// The containers filled so far (each reported once).
    pub fn take_rewrites(&self) -> Vec<Rewrite> {
        std::mem::take(&mut *self.rewrites.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Reads a whole container (defragmentation).
    pub async fn read_container(&self, container: &str, hint: Option<&str>) -> Result<Bytes> {
        self.inner.get_hinted(container, hint).await
    }

    /// Writes pieces as one new container (defragmentation): returns where
    /// the container is and the offset of every piece.
    pub async fn write_container(&self, pieces: &[Bytes]) -> Result<(Stored, Vec<usize>)> {
        let mut buf = Vec::with_capacity(self.capacity);
        let mut offsets = Vec::with_capacity(pieces.len());
        for p in pieces {
            offsets.push(buf.len());
            buf.extend_from_slice(p);
        }
        ensure!(buf.len() <= self.capacity, "pieces of {} bytes do not fit into a container of {}", buf.len(), self.capacity);
        pad(&mut buf, self.capacity)?;
        let stored = self.inner.put_hinted(&uuid::Uuid::new_v4().to_string(), Bytes::from(buf)).await?;
        Ok((stored, offsets))
    }

    /// Writes a closed container and tells every fragment in it where it is.
    /// A seeded container is read first and its live pieces come first.
    async fn seal(inner: Arc<dyn Backend>, capacity: usize, mut open: Open, rewrites: Arc<Mutex<Vec<Rewrite>>>, uploads: Arc<tokio::sync::Semaphore>) {
        // no more uploads at once than the storage takes
        let _permit = uploads.acquire_owned().await.ok();
        let mut prefix = Vec::new();
        let mut moved = Vec::new();
        let mut retired = None;
        if let Some(seed) = open.seed.take() {
            // the old pieces, if the container can be read and holds them
            if let Ok(old) = inner.get_hinted(&seed.container, seed.hint.as_deref()).await
                && seed.pieces.iter().all(|(_, off, len)| off.checked_add(*len).is_some_and(|end| end <= old.len()))
            {
                for (locator, off, len) in &seed.pieces {
                    moved.push((locator.clone(), prefix.len(), *len));
                    prefix.extend_from_slice(&old[*off..off + len]);
                }
                retired = Some((seed.container, seed.hint));
            }
        }
        let base = prefix.len();
        prefix.extend_from_slice(&open.buf);
        let mut buf = prefix;
        if let Err(e) = pad(&mut buf, capacity) {
            for (_, _, tx) in open.waiters {
                let _ = tx.send(Err(format!("{e:#}")));
            }
            return;
        }
        let result = inner.put_hinted(&open.key, Bytes::from(buf)).await;
        if let (Ok(s), Some(retired)) = (&result, retired) {
            let moved = moved
                .into_iter()
                .map(|(old, off, len)| (old, Stored { locator: format!("{}@{off}+{len}", s.locator), hint: s.hint.clone() }))
                .collect();
            rewrites.lock().unwrap_or_else(|e| e.into_inner()).push(Rewrite { moved, retired });
        }
        for (offset, len, tx) in open.waiters {
            let _ = tx.send(match &result {
                Ok(s) => Ok(Stored { locator: format!("{}@{}+{len}", s.locator, base + offset), hint: s.hint.clone() }),
                Err(e) => Err(format!("{e:#}")),
            });
        }
    }

    /// Takes the open container out of the state if it is still `generation`.
    fn take(state: &Mutex<State>, generation: Option<u64>) -> Option<Open> {
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        match (&s.open, generation) {
            (Some(o), Some(g)) if o.generation != g => None,
            (Some(_), _) => s.open.take(),
            (None, _) => None,
        }
    }

    fn cached(&self, container: &str) -> Option<Bytes> {
        // (a container is never changed in place: a cached copy stays right)
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.iter().find(|(k, _)| k == container).map(|(_, v)| v.clone())
    }

    fn remember(&self, container: &str, data: Bytes) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|(k, _)| k != container);
        cache.push_back((container.to_string(), data));
        while cache.len() > CACHE {
            cache.pop_front();
        }
    }
}

#[async_trait]
impl Backend for ContainerBackend {
    fn kind(&self) -> &'static str {
        self.inner.kind()
    }

    fn capabilities(&self) -> Capabilities {
        let mut c = self.inner.capabilities();
        c.max_object_size = Some(self.capacity as u64);
        c
    }

    fn write_concurrency(&self) -> Option<usize> {
        Some(self.inner.capabilities().max_concurrency.max(FILL_WRITES))
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        Ok(self.put_hinted(key, data).await?.locator)
    }

    async fn put_hinted(&self, _key: &str, data: Bytes) -> Result<Stored> {
        ensure!(data.len() <= self.capacity, "fragment of {} bytes does not fit into a container of {}", data.len(), self.capacity);
        let (tx, rx) = oneshot::channel();
        let (full, linger) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // no room: the open container goes as it is, a new one starts
            let full = match &s.open {
                Some(o) if o.used() + data.len() > self.capacity => s.open.take(),
                _ => None,
            };
            if s.open.is_none() {
                let generation = s.next_generation;
                s.next_generation += 1;
                // a seed is used only if this fragment fits next to its pieces
                let seed = match s.seed.take() {
                    Some(seed) if seed.live() + data.len() <= self.capacity => Some(seed),
                    other => {
                        s.seed = other;
                        None
                    }
                };
                s.open = Some(Open { key: uuid::Uuid::new_v4().to_string(), generation, buf: Vec::with_capacity(self.capacity), waiters: Vec::new(), seed });
            }
            let open = s.open.as_mut().expect("opened above");
            let offset = open.buf.len();
            open.buf.extend_from_slice(&data);
            open.waiters.push((offset, data.len(), tx));
            (full, open.generation)
        };
        if let Some(full) = full {
            let (inner, capacity, rewrites, jitter, uploads) = (self.inner.clone(), self.capacity, self.rewrites.clone(), self.jitter, self.uploads.clone());
            tokio::spawn(async move {
                Self::wait_random(jitter).await;
                Self::seal(inner, capacity, full, rewrites, uploads).await
            });
        }
        // nothing more within LINGER: written as it is
        let (inner, capacity, state, rewrites, jitter, uploads) = (self.inner.clone(), self.capacity, self.state.clone(), self.rewrites.clone(), self.jitter, self.uploads.clone());
        tokio::spawn(async move {
            tokio::time::sleep(LINGER).await;
            if let Some(open) = Self::take(&state, Some(linger)) {
                Self::wait_random(jitter).await;
                Self::seal(inner, capacity, open, rewrites, uploads).await;
            }
        });
        match rx.await {
            Ok(Ok(stored)) => Ok(stored),
            Ok(Err(e)) => bail!("container: {e}"),
            Err(_) => bail!("container: the write was abandoned"),
        }
    }

    async fn get(&self, locator: &str) -> Result<Bytes> {
        self.get_hinted(locator, None).await
    }

    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        let Some((container, offset, len)) = parse(locator) else {
            return self.inner.get_hinted(locator, hint).await;
        };
        let data = match self.cached(container) {
            Some(d) => d,
            None => {
                let d = self.inner.get_hinted(container, hint).await?;
                self.remember(container, d.clone());
                d
            }
        };
        let end = offset.checked_add(len).context("invalid fragment locator")?;
        ensure!(end <= data.len(), "container {container} is shorter than expected ({} bytes)", data.len());
        Ok(data.slice(offset..end))
    }

    async fn exists(&self, locator: &str) -> Result<bool> {
        self.exists_hinted(locator, None).await
    }

    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        match parse(locator) {
            Some((container, _, _)) => self.inner.exists_hinted(container, hint).await,
            None => self.inner.exists_hinted(locator, hint).await,
        }
    }

    async fn delete(&self, locator: &str) -> Result<()> {
        self.delete_hinted(locator, None).await
    }

    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        // a fragment inside a container: unreadable without its key already;
        // the container goes once nothing refers to it
        if parse(locator).is_some() {
            return Ok(());
        }
        self.inner.delete_hinted(locator, hint).await
    }

    async fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        let plain: Vec<Target> = targets.iter().filter(|t| parse(&t.locator).is_none()).cloned().collect();
        if plain.is_empty() {
            return Vec::new();
        }
        self.inner.delete_many(&plain).await
    }

    async fn list(&self) -> Result<Vec<String>> {
        self.inner.list().await
    }

    async fn quota(&self) -> Result<Option<crate::backend::Quota>> {
        self.inner.quota().await
    }

    async fn overhead(&self) -> crate::backend::Overhead {
        self.inner.overhead().await
    }

    fn as_container(&self) -> Option<&ContainerBackend> {
        Some(self)
    }
}

/// Fills `buf` with random bytes up to `capacity`.
fn pad(buf: &mut Vec<u8>, capacity: usize) -> Result<()> {
    let used = buf.len();
    buf.resize(capacity, 0);
    getrandom::fill(&mut buf[used..]).map_err(|e| anyhow::anyhow!("no random numbers for the container padding: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Mem {
        data: Mutex<HashMap<String, Bytes>>,
        puts: AtomicUsize,
    }

    #[async_trait]
    impl Backend for Mem {
        fn kind(&self) -> &'static str {
            "mem"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.data.lock().unwrap().insert(key.to_string(), data);
            Ok(key.to_string())
        }
        async fn get(&self, locator: &str) -> Result<Bytes> {
            self.data.lock().unwrap().get(locator).cloned().context("missing")
        }
        async fn exists(&self, locator: &str) -> Result<bool> {
            Ok(self.data.lock().unwrap().contains_key(locator))
        }
        async fn delete(&self, locator: &str) -> Result<()> {
            self.data.lock().unwrap().remove(locator);
            Ok(())
        }
        async fn list(&self) -> Result<Vec<String>> {
            Ok(self.data.lock().unwrap().keys().cloned().collect())
        }
    }

    fn blob(n: usize, seed: u8) -> Bytes {
        Bytes::from((0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect::<Vec<u8>>())
    }

    #[tokio::test(start_paused = true)]
    async fn with_jitter_containers_are_written_after_a_random_wait() {
        let mem = Arc::new(Mem::default());
        let c = Arc::new(ContainerBackend::new(mem.clone(), 1000).with_jitter(Duration::from_millis(250)));
        let started = tokio::time::Instant::now();
        let puts = (0..3u8).map(|i| {
            let c = c.clone();
            tokio::spawn(async move { c.put_hinted("ignored", blob(400, i)).await.unwrap() })
        });
        let stored: Vec<Stored> = futures::future::join_all(puts).await.into_iter().map(|r| r.unwrap()).collect();
        assert!(started.elapsed() <= LINGER + Duration::from_millis(250) + Duration::from_millis(5), "at most linger + jitter");
        for (i, s) in stored.iter().enumerate() {
            assert_eq!(c.get(&s.locator).await.unwrap(), blob(400, i as u8));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fragments_share_fixed_size_containers() {
        let mem = Arc::new(Mem::default());
        let c = Arc::new(ContainerBackend::new(mem.clone(), 1000));
        // three fragments at once: 400 + 400 fit, the third starts a second container
        let puts = (0..3u8).map(|i| {
            let c = c.clone();
            tokio::spawn(async move { c.put_hinted("ignored", blob(400, i)).await.unwrap() })
        });
        let stored: Vec<Stored> = futures::future::join_all(puts).await.into_iter().map(|r| r.unwrap()).collect();
        assert_eq!(mem.puts.load(Ordering::SeqCst), 2, "two containers");
        assert!(mem.data.lock().unwrap().values().all(|d| d.len() == 1000), "every object has the container size");
        let containers: std::collections::HashSet<&str> = stored.iter().map(|s| container_of(&s.locator).unwrap()).collect();
        assert_eq!(containers.len(), 2);
        for (i, s) in stored.iter().enumerate() {
            assert_eq!(c.get(&s.locator).await.unwrap(), blob(400, i as u8), "fragment {i} reads back");
            assert!(c.exists(&s.locator).await.unwrap());
        }
        // deleting a fragment leaves the container; deleting the container removes it
        c.delete(&stored[0].locator).await.unwrap();
        assert_eq!(mem.data.lock().unwrap().len(), 2);
        c.delete(container_of(&stored[2].locator).unwrap()).await.unwrap();
        assert_eq!(mem.data.lock().unwrap().len(), 1);
        assert!(!c.exists(&stored[2].locator).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lone_fragment_is_written_after_the_linger_time() {
        let mem = Arc::new(Mem::default());
        let c = ContainerBackend::new(mem.clone(), 1000);
        let s = c.put_hinted("k", blob(10, 7)).await.unwrap();
        assert_eq!(mem.puts.load(Ordering::SeqCst), 1);
        assert_eq!(c.get(&s.locator).await.unwrap(), blob(10, 7));
        // the padding is random, not zeros
        let raw = mem.data.lock().unwrap().values().next().unwrap().clone();
        assert!(raw[10..].iter().any(|b| *b != 0));
        assert!(c.put_hinted("k", blob(1001, 0)).await.is_err(), "too big for a container");
        // plain locators (data from before containers) pass through
        mem.put("plain", blob(5, 1)).await.unwrap();
        assert_eq!(c.get("plain").await.unwrap(), blob(5, 1));
        assert_eq!(container_of("plain"), None);
        assert_eq!(container_of("abc@10+20"), Some("abc"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_partly_used_container_is_filled_under_a_new_name() {
        let mem = Arc::new(Mem::default());
        let c = Arc::new(ContainerBackend::new(mem.clone(), 1000));
        // one container with two pieces; the second belongs to a removed file
        let (a, b) = tokio::join!(c.put_hinted("a", blob(300, 1)), c.put_hinted("b", blob(200, 2)));
        let (a, b) = (a.unwrap(), b.unwrap());
        let old = container_of(&a.locator).unwrap().to_string();
        assert_eq!(container_of(&b.locator), Some(old.as_str()));
        let (_, a_off, a_len) = parse(&a.locator).unwrap();

        // fill it: only the live piece (a) comes along, then the new fragment
        c.seed(Seed { container: old.clone(), hint: None, pieces: vec![(a.locator.clone(), a_off, a_len)] });
        let new_c = c.put_hinted("c", blob(400, 3)).await.unwrap();
        let rewrites = c.take_rewrites();
        assert_eq!(rewrites.len(), 1);
        let r = &rewrites[0];
        assert_eq!(r.retired.0, old, "the old container is to be deleted");
        assert_eq!(r.moved.len(), 1);
        let (moved_from, moved_to) = &r.moved[0];
        assert_eq!(moved_from, &a.locator);
        assert_eq!(container_of(&moved_to.locator), container_of(&new_c.locator), "a and c share the new container");
        assert_ne!(container_of(&new_c.locator), Some(old.as_str()), "never written in place");
        assert_eq!(c.get(&moved_to.locator).await.unwrap(), blob(300, 1));
        assert_eq!(c.get(&new_c.locator).await.unwrap(), blob(400, 3));
        assert_eq!(parse(&new_c.locator).unwrap().1, 300, "the new fragment follows the live piece; the removed one is gone");
        assert!(mem.data.lock().unwrap().values().all(|d| d.len() == 1000));
        assert!(c.take_rewrites().is_empty(), "reported once");

        // a seed whose container is gone: the fragment goes into a new container
        c.seed(Seed { container: "gone".into(), hint: None, pieces: vec![("gone@0+10".into(), 0, 10)] });
        let d = c.put_hinted("d", blob(50, 4)).await.unwrap();
        assert_eq!(parse(&d.locator).unwrap().1, 0);
        assert!(c.take_rewrites().is_empty());

        // defragmentation: pieces written as one container
        let (stored, offsets) = c.write_container(&[blob(10, 5), blob(20, 6)]).await.unwrap();
        assert_eq!(offsets, vec![0, 10]);
        assert_eq!(c.read_container(&stored.locator, None).await.unwrap().len(), 1000);
    }

    struct Failing;

    #[async_trait]
    impl Backend for Failing {
        fn kind(&self) -> &'static str {
            "failing"
        }
        fn capabilities(&self) -> Capabilities {
            Capabilities::default()
        }
        async fn put(&self, _key: &str, _data: Bytes) -> Result<String> {
            bail!("disk full")
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("not used")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            bail!("not used")
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            bail!("not used")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_container_write_fails_every_fragment_in_it() {
        let c = Arc::new(ContainerBackend::new(Arc::new(Failing), 1000));
        let a = tokio::spawn({
            let c = c.clone();
            async move { c.put_hinted("a", blob(100, 1)).await }
        });
        let b = c.put_hinted("b", blob(100, 2)).await;
        let a = a.await.unwrap();
        assert!(format!("{:#}", b.unwrap_err()).contains("disk full"));
        assert!(format!("{:#}", a.unwrap_err()).contains("disk full"));
    }
}
