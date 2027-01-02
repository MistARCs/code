//! The engine: splits files into segments, erasure codes them, distributes the
//! fragments across nodes and restores, checks, repairs and moves them.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use futures::future::join_all;
use futures::stream::{self, StreamExt};
use serde::Serialize;
use tokio::io::AsyncWrite;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::backend::{Backend, Stored, Target};
use crate::catalog::{Catalog, normalize_path};
use crate::codec::{encode_segment, restore_all_shards, validate_params};
use crate::download::{self, DownloadReport};
use crate::speed::{NodeSpeed, SpeedChart};
use crate::crypto::{Keys, SecretKey, TAG_LEN, WRAPPED_KEY_LEN, encrypt_segment, hex, random_key, unhex_key, wrap_dek};
use crate::format::{FragmentHeader, HEADER_LEN, build_fragment, payload as fragment_payload};
use crate::manifest::{FileManifest, SegmentInfo, ShardInfo};

const RETRIES: u32 = 3;
/// Most locators handed to a backend's batch deletion at once.
const DELETE_BATCH: usize = 100;
const MIN_SEGMENT_SIZE: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Nodes

/// A configured storage location: a backend, a stream limit and its measured speed.
pub struct Node {
    pub name: String,
    pub backend: Arc<dyn Backend>,
    pub streams: usize,
    limit: Semaphore,
    /// stores at once: `streams`, or more where the backend packs them
    /// (containers)
    pub writes: usize,
    write_limit: Semaphore,
    pub(crate) speed: std::sync::Mutex<NodeSpeed>,
}

impl Node {
    pub fn new(name: impl Into<String>, backend: Arc<dyn Backend>) -> Self {
        let streams = backend.capabilities().max_concurrency.max(1);
        let writes = backend.write_concurrency().unwrap_or(streams).max(streams);
        Self {
            name: name.into(),
            backend,
            streams,
            limit: Semaphore::new(streams),
            writes,
            write_limit: Semaphore::new(writes),
            speed: std::sync::Mutex::new(NodeSpeed::default()),
        }
    }

    pub(crate) fn speed_mut(&self) -> std::sync::MutexGuard<'_, NodeSpeed> {
        self.speed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Current download estimate in bytes per second.
    pub fn down_bps(&self) -> Option<f64> {
        self.speed_mut().down_bps
    }

    /// Current upload estimate in bytes per second (per stream).
    pub fn up_bps(&self) -> Option<f64> {
        self.speed_mut().up_bps
    }

    /// Stores an object; returns its locator and the backend's hint.
    pub async fn put(&self, key: &str, data: Bytes) -> Result<Stored> {
        let _permit = self.write_limit.acquire().await?;
        let len = data.len();
        let started = std::time::Instant::now();
        let r = with_retry(|| self.backend.put_hinted(key, data.clone())).await;
        match &r {
            Ok(_) => self.speed_mut().record_up(len, started.elapsed()),
            Err(_) => self.speed_mut().record_failure(),
        }
        r
    }

    pub async fn get(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        let _permit = self.limit.acquire().await?;
        with_retry(|| self.backend.get_hinted(locator, hint)).await
    }

    /// Single download attempt without retry, measured for the speed chart.
    /// Used by the download scheduler, which handles failures itself.
    pub async fn get_measured(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        let _permit = self.limit.acquire().await?;
        let started = std::time::Instant::now();
        let r = self.backend.get_hinted(locator, hint).await;
        match &r {
            Ok(d) => self.speed_mut().record_down(d.len(), started.elapsed()),
            Err(_) => self.speed_mut().record_failure(),
        }
        r
    }

    pub async fn exists(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        let _permit = self.limit.acquire().await?;
        with_retry(|| self.backend.exists_hinted(locator, hint)).await
    }

    pub async fn delete(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        let _permit = self.limit.acquire().await?;
        with_retry(|| self.backend.delete_hinted(locator, hint)).await
    }

    /// Deletes several objects with one connection (one request where the
    /// backend can); the failed ones get single retries. Returns the
    /// locators that still could not be deleted.
    pub async fn delete_many(&self, targets: &[Target]) -> Vec<String> {
        let Ok(_permit) = self.limit.acquire().await else { return targets.iter().map(|t| t.locator.clone()).collect() };
        let mut left = Vec::new();
        for (l, _) in self.backend.delete_many(targets).await {
            let hint = targets.iter().find(|t| t.locator == l).and_then(|t| t.hint.clone());
            if with_retry(|| self.backend.delete_hinted(&l, hint.as_deref())).await.is_err() {
                left.push(l);
            }
        }
        left
    }

    /// How much more space an object takes on the storage than its bytes.
    pub async fn overhead(&self) -> crate::backend::Overhead {
        self.backend.overhead().await
    }

    /// How much space the storage has (one request), if it says.
    pub async fn quota(&self) -> Result<Option<crate::backend::Quota>> {
        let _permit = self.limit.acquire().await?;
        self.backend.quota().await
    }

    /// All locators on this node, or `None` if the backend cannot list.
    pub async fn list(&self) -> Result<Option<Vec<String>>> {
        if !self.backend.capabilities().can_list {
            return Ok(None);
        }
        let _permit = self.limit.acquire().await?;
        with_retry(|| self.backend.list()).await.map(Some)
    }
}

async fn with_retry<T, F, Fut>(mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut attempt = 0;
    loop {
        match f().await {
            Ok(v) => return Ok(v),
            // a full storage stays full: no point asking again
            Err(e) if attempt + 1 >= RETRIES || crate::backend::is_full(&e) => return Err(e),
            Err(_) => {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(400 * u64::from(attempt))).await;
            }
        }
    }
}

pub(crate) type NodeMap = Arc<BTreeMap<String, Arc<Node>>>;

// ---------------------------------------------------------------------------
// Options, progress and reports

#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Upper bound for the plaintext size of one segment.
    pub segment_size: usize,
    /// RAM for segments in flight: a download's fragments and finished
    /// segments not yet written, an upload's encoded segments kept for the
    /// storages still to send them (bounds how far fast nodes may run ahead).
    pub ram_budget: usize,
    /// Files with at least this many segments start with a speed test.
    pub probe_min_segments: usize,
    /// Number of leading segments fetched from all nodes as speed test.
    pub probe_segments: usize,
    /// A node counts as slow if it is this many times slower than the
    /// k-th fastest node; slow nodes are only used when needed.
    pub slow_factor: f64,
    /// A fragment request near the write position is hedged (requested from
    /// an additional node) after this multiple of its expected duration.
    pub hedge_factor: f64,
    /// Minimum waiting time before a request is hedged.
    pub hedge_min: Duration,
    /// Privacy mode: the data key of a file is kept only in the catalog, not
    /// (wrapped) in its fragment headers, so removing a file from the catalog
    /// makes its fragments unreadable at once, also inside containers.
    pub keys_only_in_catalog: bool,
    /// Privacy mode: an upload sends its segments in a random order, so the
    /// order of the stored objects says nothing about the file.
    pub mix_order: bool,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            segment_size: 4 * 1024 * 1024,
            ram_budget: 512 * 1024 * 1024,
            probe_min_segments: 10,
            probe_segments: 1,
            slow_factor: 3.0,
            hedge_factor: 2.5,
            hedge_min: Duration::from_millis(1500),
            keys_only_in_catalog: false,
            mix_order: false,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Progress {
    /// An upload or download: segments done and the state of every storage,
    /// sent after every fragment (and every 200 ms while downloading).
    Transfer(TransferState),
    /// Any other long step: `what` names it with its unit, e.g. "check: fragment".
    Task { what: &'static str, done: u32, total: u32 },
}

/// What a live table shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferKind {
    Upload,
    Download,
    Delete,
}

/// One moment of an upload, download or deletion, for a live table.
#[derive(Debug, Clone, Serialize)]
pub struct TransferState {
    pub kind: TransferKind,
    /// segments finished (upload: all fragments stored; download: written);
    /// fragments handled (delete)
    pub done: u32,
    pub total: u32,
    /// bytes of the file finished so far
    pub file_bytes: u64,
    pub elapsed_ms: u64,
    pub nodes: Vec<(String, NodeTransfer)>,
}

/// One storage during an upload or download.
#[derive(Debug, Default, Clone, Serialize)]
pub struct NodeTransfer {
    pub fragments: usize,
    /// fragments it gets in total (upload; a download decides as it goes)
    pub planned: Option<usize>,
    pub bytes: u64,
    /// measured speed: bytes/s per stream (upload, download), fragments/s (delete)
    pub bps: Option<f64>,
    pub streams: usize,
    /// fragments that could not be deleted (delete)
    #[serde(default)]
    pub failed: usize,
    /// left out for now because it is too slow (download)
    pub slow: bool,
    /// ignored after repeated failures (download)
    pub dead: bool,
}

/// What an upload did on every storage.
#[derive(Debug, Default, Clone, Serialize)]
pub struct UploadReport {
    pub elapsed_ms: u128,
    pub nodes: BTreeMap<String, NodeTransfer>,
    /// storages that ran full during the upload, and where their fragments
    /// went instead (full, replacement)
    pub redirected: Vec<(String, String)>,
}

/// Live counters of one upload, shared by its segment tasks.
struct UploadLive {
    progress: Option<ProgressFn>,
    started: std::time::Instant,
    total: u32,
    segment_size: u64,
    file_size: u64,
    done: std::sync::atomic::AtomicU32,
    nodes: std::sync::Mutex<BTreeMap<String, NodeTransfer>>,
    /// time spent in this upload's requests per node (for its speed)
    busy: std::sync::Mutex<HashMap<String, Duration>>,
}

impl UploadLive {
    fn new(progress: Option<ProgressFn>, nodes: &[Arc<Node>], segments: u32, segment_size: u64, file_size: u64) -> Self {
        let mut map: BTreeMap<String, NodeTransfer> = BTreeMap::new();
        for n in nodes {
            let e = map.entry(n.name.clone()).or_insert_with(|| NodeTransfer { streams: n.streams, planned: Some(0), ..Default::default() });
            e.planned = e.planned.map(|p| p + segments as usize);
        }
        let live = Self {
            progress,
            started: std::time::Instant::now(),
            total: segments,
            segment_size,
            file_size,
            done: Default::default(),
            nodes: std::sync::Mutex::new(map),
            busy: Default::default(),
        };
        live.send();
        live
    }

    /// A fragment is stored; `took` is the time of its request. The speed
    /// shown is this upload's own: bytes per second of request time (per stream).
    fn fragment_stored(&self, node: &Node, len: usize, took: Duration) {
        {
            let busy = {
                let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
                let b = busy.entry(node.name.clone()).or_default();
                *b += took;
                *b
            };
            let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
            // a storage that took over from a full one is shown too
            let e = nodes.entry(node.name.clone()).or_insert_with(|| NodeTransfer { streams: node.streams, planned: Some(0), ..Default::default() });
            e.fragments += 1;
            e.bytes += len as u64;
            e.bps = Some(e.bytes as f64 / busy.as_secs_f64().max(0.001));
        }
        self.send();
    }

    fn segment_done(&self) {
        self.done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.send();
    }

    fn send(&self) {
        let Some(p) = &self.progress else { return };
        let done = self.done.load(std::sync::atomic::Ordering::Relaxed);
        let nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        p(Progress::Transfer(TransferState {
            kind: TransferKind::Upload,
            done,
            total: self.total,
            file_bytes: (u64::from(done) * self.segment_size).min(self.file_size),
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            nodes,
        }));
    }

    fn report(&self) -> UploadReport {
        UploadReport { elapsed_ms: self.started.elapsed().as_millis(), nodes: self.nodes.lock().unwrap_or_else(|e| e.into_inner()).clone(), redirected: Vec::new() }
    }
}

/// Counts finished items of a step and reports them.
#[derive(Clone)]
struct Ticker {
    f: Option<ProgressFn>,
    what: &'static str,
    total: u32,
    done: Arc<std::sync::atomic::AtomicU32>,
}

impl Ticker {
    fn new(f: Option<ProgressFn>, what: &'static str, total: usize) -> Self {
        let t = Self { f, what, total: total as u32, done: Arc::default() };
        if total > 0 {
            t.send(0);
        }
        t
    }

    fn tick(&self) {
        let done = self.done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        self.send(done);
    }

    fn send(&self, done: u32) {
        if let Some(f) = &self.f {
            f(Progress::Task { what: self.what, done, total: self.total });
        }
    }
}

pub type ProgressFn = Arc<dyn Fn(Progress) + Send + Sync>;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "state", content = "detail", rename_all = "snake_case")]
pub enum ShardState {
    Ok,
    Missing,
    Corrupt(String),
    Unreachable(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ShardProblem {
    pub segment: u32,
    pub shard: u16,
    pub node: String,
    pub state: ShardState,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    /// All n shards of every segment are present.
    Healthy,
    /// Some shards are missing, but every segment still has at least k.
    Degraded,
    /// At least one segment has fewer than k shards: data loss.
    Lost,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileHealth {
    pub path: String,
    pub status: HealthStatus,
    pub k: u16,
    pub n: u16,
    pub segments: usize,
    pub fragments: usize,
    /// Lowest number of intact shards over all segments.
    pub min_available: usize,
    pub problems: Vec<ShardProblem>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct OpReport {
    pub done: usize,
    pub failed: Vec<String>,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct NodeUsage {
    pub fragments: usize,
    pub bytes: u64,
    pub files: usize,
}

// ---------------------------------------------------------------------------
// Engine

pub struct Engine {
    nodes: NodeMap,
    pub catalog: Catalog,
    pub options: EngineOptions,
    progress: Option<ProgressFn>,
    keys: Option<Arc<Keys>>,
    /// nodes that did not answer during this engine's life (one command)
    unreachable: Arc<Unreachable>,
    /// storages that may take fragments when one runs full during an upload,
    /// in the order to try; None = every other storage
    spares: Option<Vec<String>>,
    /// who does the work on file plaintext (worker processes with locked
    /// memory); None = this process
    plain: Option<Arc<dyn crate::plain::PlainWork>>,
}

/// After this many requests that could not reach a node (each already
/// retried), the node counts as down for the rest of the command.
const DEAD_AFTER: u32 = 2;

/// Remembers nodes that cannot be reached, so the remaining fragments on
/// them are reported at once instead of asking a dead node again and again.
#[derive(Default)]
pub(crate) struct Unreachable {
    strikes: std::sync::Mutex<HashMap<String, (u32, String)>>,
    answered: std::sync::Mutex<HashSet<String>>,
}

impl Unreachable {
    fn strikes(&self) -> std::sync::MutexGuard<'_, HashMap<String, (u32, String)>> {
        self.strikes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Why the node counts as down, if it does.
    pub(crate) fn down(&self, node: &str) -> Option<String> {
        self.strikes().get(node).filter(|(n, _)| *n >= DEAD_AFTER).map(|(_, why)| why.clone())
    }

    pub(crate) fn failed(&self, node: &str, why: &str) {
        let mut m = self.strikes();
        let e = m.entry(node.to_string()).or_insert((0, why.to_string()));
        e.0 += 1;
    }

    /// Down from the start (known from an earlier command).
    fn mark_down(&self, node: &str, why: &str) {
        self.strikes().insert(node.to_string(), (DEAD_AFTER, why.to_string()));
    }

    /// The node answered: a single failure before was a hiccup.
    pub(crate) fn answered(&self, node: &str) {
        {
            let mut m = self.strikes();
            if m.get(node).is_some_and(|(n, _)| *n < DEAD_AFTER) {
                m.remove(node);
            }
        }
        self.answered.lock().unwrap_or_else(|e| e.into_inner()).insert(node.to_string());
    }
}

/// Objects on one node that no catalog entry refers to.
#[derive(Debug, Clone, Serialize)]
pub struct NodeOrphans {
    pub node: String,
    /// objects the node listed
    pub listed: usize,
    pub orphans: Vec<String>,
    /// why the node could not be checked
    pub error: Option<String>,
}

/// Which nodes were down and which answered during a command.
#[derive(Debug, Default, Clone)]
pub struct NodeStates {
    /// node and why it is down
    pub down: Vec<(String, String)>,
    pub answered: Vec<String>,
}

impl Engine {
    pub fn new(nodes: Vec<(String, Arc<dyn Backend>)>, catalog: Catalog, options: EngineOptions) -> Self {
        let map = nodes.into_iter().map(|(name, b)| (name.clone(), Arc::new(Node::new(name, b)))).collect();
        Self { nodes: Arc::new(map), catalog, options, progress: None, keys: None, unreachable: Arc::default(), spares: None, plain: None }
    }

    /// How many decoy containers an upload mixes in per storage (privacy
    /// mode with `settings chaff`): that share of the containers it fills.
    fn decoy_plan(&self, nodes: &[Arc<Node>], segments: u32, segment_size: usize, k: usize) -> Vec<(String, usize)> {
        let pct = self.catalog.tree().settings.chaff as usize;
        if pct == 0 {
            return Vec::new();
        }
        let per_node = segments as usize * (crate::codec::shard_len(segment_size + TAG_LEN, k) + HEADER_LEN);
        let mut out: Vec<(String, usize)> = Vec::new();
        for node in nodes {
            let Some(c) = node.backend.as_container() else { continue };
            if out.iter().any(|(n, _)| *n == node.name) {
                continue;
            }
            let containers = per_node.div_ceil(c.capacity()).max(1);
            out.push((node.name.clone(), (containers * pct).div_ceil(100)));
        }
        out
    }

    /// Keeps the decoy containers of each storage at `settings chaff` percent
    /// of its containers: the excess, chosen at random, is queued for
    /// deletion (all of them once chaff is 0). Returns how many were retired.
    fn trim_chaff(&mut self, nodes: &[Arc<Node>]) -> usize {
        let pct = self.catalog.tree().settings.chaff as usize;
        let mut retired = 0;
        let names: Vec<String> = self.catalog.tree().chaff().keys().filter(|n| pct == 0 || nodes.iter().any(|x| &x.name == *n)).cloned().collect();
        for name in names {
            let live = self.container_use(&name).len();
            let target = (live * pct).div_ceil(100);
            let mut have: Vec<String> = self.catalog.tree().chaff().get(&name).map(|c| c.keys().cloned().collect()).unwrap_or_default();
            if have.len() <= target {
                continue;
            }
            let _ = shuffle(&mut have);
            for container in have.into_iter().skip(target) {
                self.catalog.tree_mut().retire_chaff(&name, &container);
                retired += 1;
            }
        }
        retired
    }

    /// Storages that may take fragments when one runs full during an upload
    /// (in the order to try). Without it every other storage may.
    pub fn set_spares(&mut self, names: Vec<String>) {
        self.spares = Some(names);
    }

    /// Hands the work on file plaintext (reading, hashing, encrypting,
    /// decrypting, writing) to `p`, e.g. worker processes with locked memory:
    /// this process then never holds file plaintext.
    pub fn set_plain_work(&mut self, p: Arc<dyn crate::plain::PlainWork>) {
        self.plain = Some(p);
    }

    pub fn set_progress(&mut self, f: ProgressFn) {
        self.progress = Some(f);
    }

    /// Nodes known to be down: not asked during this command.
    pub fn set_down(&self, nodes: &[(String, String)]) {
        for (n, why) in nodes {
            self.unreachable.mark_down(n, why);
        }
    }

    /// Nodes found down, and nodes that answered, during this engine's life.
    pub fn node_states(&self) -> NodeStates {
        let mut down: Vec<(String, String)> = self.unreachable.strikes().iter().filter(|(_, (n, _))| *n >= DEAD_AFTER).map(|(k, (_, why))| (k.clone(), why.clone())).collect();
        down.sort();
        let mut answered: Vec<String> = self.unreachable.answered.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|n| !down.iter().any(|(d, _)| d == *n)).cloned().collect();
        answered.sort();
        NodeStates { down, answered }
    }

    /// Unlocked vault keys; required for writing, repairing and moving.
    pub fn set_keys(&mut self, keys: Arc<Keys>) {
        self.keys = Some(keys);
    }

    fn keys(&self) -> Result<Arc<Keys>> {
        self.keys.clone().context("the vault is locked")
    }

    /// The data key for the fragment headers: wrapped with the content key,
    /// or nothing in privacy mode (the key lives only in the catalog).
    fn wrapped_dek(&self, keys: &Keys, file_id: Uuid, dek: &SecretKey) -> Result<[u8; WRAPPED_KEY_LEN]> {
        if self.options.keys_only_in_catalog {
            return Ok([0; WRAPPED_KEY_LEN]);
        }
        wrap_dek(&keys.content, file_id, dek)
    }

    /// Context for rebuilding fragments of an existing file.
    fn file_ctx(&self, m: &FileManifest) -> Result<FileCtx> {
        let keys = self.keys()?;
        let dek = unhex_key(&m.dek).context("invalid data key in catalog")?;
        Ok(FileCtx {
            file_id: m.file_id,
            segment_count: m.segments.len() as u32,
            file_size: m.size,
            k: m.k as usize,
            n: m.n as usize,
            wrapped_dek: self.wrapped_dek(&keys, m.file_id, &dek)?,
            dek,
            header_key: keys.header.clone(),
        })
    }

    /// Loads persisted speed measurements into the nodes.
    pub fn load_speeds(&self, chart: &SpeedChart) {
        for (name, node) in self.nodes.iter() {
            if let Some(s) = chart.nodes.get(name) {
                *node.speed_mut() = s.clone();
            }
        }
    }

    /// Current speed measurements of all nodes (to persist them).
    pub fn speeds(&self) -> SpeedChart {
        SpeedChart { nodes: self.nodes.iter().map(|(n, node)| (n.clone(), node.speed_mut().clone())).collect() }
    }

    /// Handles of configured nodes (e.g. for the remote database).
    pub fn node_handles(&self, names: &[String]) -> Result<Vec<Arc<Node>>> {
        names.iter().map(|n| self.node(n)).collect()
    }

    /// Measured download capacity of a node (speed per stream x streams).
    pub fn capacity(&self, name: &str) -> Option<f64> {
        let node = self.nodes.get(name)?;
        node.down_bps().map(|b| b * node.streams as f64)
    }

    pub fn node_names(&self) -> Vec<String> {
        self.nodes.keys().cloned().collect()
    }

    fn node(&self, name: &str) -> Result<Arc<Node>> {
        self.nodes.get(name).cloned().with_context(|| format!("node '{name}' is not configured"))
    }

    /// How much more space an object takes on each named storage than its
    /// bytes (base64 in a mail, for example).
    pub async fn overheads(&self, names: &[String]) -> HashMap<String, crate::backend::Overhead> {
        join_all(names.iter().map(|name| async move {
            let o = match self.node(name) {
                Ok(node) => node.overhead().await,
                Err(_) => Default::default(),
            };
            (name.clone(), o)
        }))
        .await
        .into_iter()
        .collect()
    }

    /// The space of each named storage, asked in parallel; one that does not
    /// answer within `wait` reports an error. `Ok(None)`: it does not say.
    /// A storage with a `size` counts what the catalog keeps there (unless
    /// the storage counted it itself), as the space it takes on the storage.
    pub async fn quotas(&self, names: &[String], wait: Duration) -> Vec<(String, Result<Option<crate::backend::Quota>>)> {
        let usage = self.node_usage();
        join_all(names.iter().map(|name| {
            let (mut bytes, mut objects) = usage.get(name).map(|u| (u.bytes, u.fragments as u64)).unwrap_or((0, 0));
            // decoy and reserve containers take space too
            if let Some(c) = self.nodes.get(name).and_then(|n| n.backend.as_container()) {
                let tree = self.catalog.tree();
                let extra = tree.chaff().get(name).map_or(0, |d| d.len()) + tree.reserve().get(name).map_or(0, |d| d.len());
                bytes += (extra * c.capacity()) as u64;
                objects += extra as u64;
            }
            async move {
                let r = match self.node(name) {
                    Ok(node) => match tokio::time::timeout(wait, node.quota()).await {
                        Ok(r) => {
                            let ours = node.overhead().await.stored(bytes, objects);
                            r.map(|q| q.map(|q| with_catalog_use(q, ours)))
                        }
                        Err(_) => Err(anyhow::anyhow!("no answer within {} s", wait.as_secs())),
                    },
                    Err(e) => Err(e),
                };
                (name.clone(), r)
            }
        }))
        .await
    }

    /// The containers on `node` as the catalog sees them: per container its
    /// hint and the live pieces in it (fragment locator, offset, length).
    pub fn container_use(&self, node: &str) -> BTreeMap<String, ContainerUse> {
        let mut out: BTreeMap<String, ContainerUse> = BTreeMap::new();
        for m in self.catalog.tree().contents() {
            for sh in m.segments.iter().flat_map(|s| s.shards.iter()).filter(|sh| sh.node == node) {
                if let Some((container, offset, len)) = crate::container::parse_locator(&sh.locator) {
                    let e = out.entry(container.to_string()).or_default();
                    e.hint = sh.hint.clone();
                    e.pieces.push((sh.locator.clone(), offset, len));
                }
            }
        }
        for e in out.values_mut() {
            e.pieces.sort_by_key(|(_, offset, _)| *offset);
        }
        out
    }

    /// How full the containers of every node with containers are.
    pub fn container_stats(&self) -> BTreeMap<String, ContainerStats> {
        let mut out = BTreeMap::new();
        for (name, node) in self.nodes.iter() {
            let Some(cb) = node.backend.as_container() else { continue };
            let uses = self.container_use(name);
            if uses.is_empty() {
                continue;
            }
            let live_bytes = uses.values().map(|u| u.live() as u64).sum();
            out.insert(name.clone(), ContainerStats { containers: uses.len(), live_bytes, capacity: cb.capacity() as u64 });
        }
        out
    }

    /// Packs the live pieces of partly used containers into full ones, in a
    /// random order (on every node with containers, or only `only`); the
    /// catalog points to the new places and the old containers are queued
    /// for deletion. Nodes where packing would not save a container are left
    /// alone. The caller saves the catalog and works through the queue.
    pub async fn defrag(&mut self, only: Option<&str>) -> Result<Vec<DefragNode>> {
        // what to pack on every node, in a random order
        let mut plans = Vec::new();
        let names: Vec<String> = self.nodes.keys().filter(|n| only.is_none_or(|o| o == n.as_str())).cloned().collect();
        for name in names {
            let node = self.node(&name)?;
            let Some(cb) = node.backend.as_container() else { continue };
            let capacity = cb.capacity();
            let mut partial: Vec<(String, ContainerUse)> = self.container_use(&name).into_iter().filter(|(_, u)| u.live() < capacity).collect();
            let live: usize = partial.iter().map(|(_, u)| u.live()).sum();
            if partial.len() <= live.div_ceil(capacity.max(1)) {
                continue; // nothing to save
            }
            shuffle(&mut partial)?;
            plans.push((node, partial));
        }
        // all nodes at once, each container counted as it is read
        let ticker = Ticker::new(self.progress.clone(), "defrag: container", plans.iter().map(|(_, p)| p.len()).sum());
        let packed = join_all(plans.into_iter().map(|(node, partial)| {
            let ticker = ticker.clone();
            async move { defrag_node(&node, partial, &ticker).await }
        }))
        .await;
        let mut report = Vec::new();
        for result in packed {
            let (out, moved, retired) = result?;
            self.catalog.tree_mut().relocate(&out.node, &moved);
            for (container, hint) in retired {
                self.catalog.tree_mut().queue_object(&out.node, &container, hint);
            }
            report.push(out);
        }
        Ok(report)
    }

    /// Before an upload in containers: on every node, the fullest container
    /// the new fragments still fit into is filled instead of a new one.
    fn seed_containers(&self, nodes: &[Arc<Node>], size: u64, segment_size: usize, segment_count: u32, k: usize) {
        // the bytes one node gets: one fragment per segment
        let per_node: usize = (0..segment_count)
            .map(|i| {
                let (_, len) = segment_span(i, segment_size, size);
                crate::codec::shard_len(len + TAG_LEN, k) + HEADER_LEN
            })
            .sum();
        for node in nodes {
            let Some(cb) = node.backend.as_container() else { continue };
            if per_node >= cb.capacity() {
                continue; // fills containers of its own
            }
            let best = self
                .container_use(&node.name)
                .into_iter()
                .filter(|(_, u)| u.live() + per_node <= cb.capacity())
                .max_by_key(|(_, u)| u.live());
            if let Some((container, u)) = best {
                cb.seed(crate::container::Seed { container, hint: u.hint, pieces: u.pieces });
            }
        }
    }

    /// Takes in what filling containers did: the moved pieces get their new
    /// place in the catalog, the old containers are queued for deletion.
    /// Returns the number of old containers.
    fn apply_rewrites(&mut self, nodes: &[Arc<Node>]) -> usize {
        let mut retired = 0;
        for node in nodes {
            let Some(cb) = node.backend.as_container() else { continue };
            for r in cb.take_rewrites() {
                let moved: HashMap<String, (String, Option<String>)> = r.moved.into_iter().map(|(old, s)| (old, (s.locator, s.hint))).collect();
                self.catalog.tree_mut().relocate(&node.name, &moved);
                self.catalog.tree_mut().queue_object(&node.name, &r.retired.0, r.retired.1);
                retired += 1;
            }
        }
        retired
    }

    /// Largest segment that keeps every fragment within all nodes' object size limits.
    fn effective_segment_size(&self, nodes: &[Arc<Node>], k: usize) -> usize {
        let mut seg = self.options.segment_size;
        for node in nodes {
            if let Some(max) = node.backend.capabilities().max_object_size {
                let shard_max = (max as usize).saturating_sub(HEADER_LEN) & !1;
                // the encrypted segment is TAG_LEN bytes longer than the plaintext
                seg = seg.min((shard_max * k).saturating_sub(TAG_LEN));
            }
        }
        // a shrunk segment is rounded down to a power of two: then the file
        // hash is put together from segment pieces (plan read in parallel,
        // no second pass over a restored file, `get -o -` through a worker)
        if seg < self.options.segment_size && seg > 0 {
            seg = 1 << (usize::BITS - 1 - seg.leading_zeros());
        }
        seg.max(MIN_SEGMENT_SIZE)
    }

    // -- write ---------------------------------------------------------------

    /// Splits a local file and distributes it across `node_names`.
    /// `n` = number of nodes, any `k` of them are needed to read the file.
    pub async fn put_file(
        &mut self,
        local: &Path,
        vpath: &str,
        node_names: &[String],
        k: usize,
        overwrite: bool,
    ) -> Result<(FileManifest, UploadReport)> {
        let vpath = normalize_path(vpath);
        self.catalog.check_put(&vpath, overwrite)?;
        let n = node_names.len();
        validate_params(k, n)?;
        // a node may hold several of the n fragments (weighted placement), but
        // never more than n - k, or losing that one node would drop us below k
        let mut share: HashMap<&String, usize> = HashMap::new();
        for name in node_names {
            *share.entry(name).or_default() += 1;
        }
        if let Some((name, count)) = share.iter().find(|(_, c)| **c > n - k) {
            bail!("node '{name}' would hold {count} of {n} fragments; at most {} are safe (losing it must leave k={k})", n - k);
        }
        let nodes: Vec<Arc<Node>> = node_names.iter().map(|x| self.node(x)).collect::<Result<_>>()?;

        let mut segment_size = self.effective_segment_size(&nodes, k);
        if let Some(p) = &self.plain {
            // a segment must fit into a worker's arena
            segment_size = segment_size.min(p.max_segment()).max(MIN_SEGMENT_SIZE.min(p.max_segment()));
        }
        // kept open for the whole upload; on Windows nobody may write to it meanwhile
        let file = Arc::new(open_for_upload(local)?);
        let size = file.metadata()?.len();
        let segment_count = if size == 0 { 1 } else { size.div_ceil(segment_size as u64) };
        let segment_count = u32::try_from(segment_count).context("file too large for the segment size")?;
        let file_id = Uuid::new_v4();
        let dek = random_key();
        let keys = self.keys()?;
        let ctx = Arc::new(FileCtx {
            file_id,
            segment_count,
            file_size: size,
            k,
            n,
            wrapped_dek: self.wrapped_dek(&keys, file_id, &dek)?,
            dek: dek.clone(),
            header_key: keys.header.clone(),
        });

        // the work plan: one pass over the file for a checksum per segment
        // (and of the whole file); every queue checks what it reads against it
        let plan = match &self.plain {
            Some(p) => {
                let plan = plan_with(p.clone(), local.to_path_buf(), segment_size, segment_count).await?;
                ensure!(plan.size == size && plan.segment_hashes.len() == segment_count as usize, "the file changed while it was read");
                UploadPlan { segment_hashes: plan.segment_hashes.into_iter().map(blake3::Hash::from).collect(), file_hash: plan.file_hash }
            }
            None => {
                let file = file.clone();
                tokio::task::spawn_blocking(move || UploadPlan::make(&file, size, segment_size, segment_count)).await??
            }
        };
        let file_hash = plan.file_hash.clone();
        // containers (privacy mode): a small file fills a partly used container
        self.seed_containers(&nodes, size, segment_size, segment_count, k);
        let live = Arc::new(UploadLive::new(self.progress.clone(), &nodes, segment_count, segment_size as u64, size));
        let worker = self.plain.clone().map(|p| (p, local.to_path_buf()));
        let source = Arc::new(UploadSource::new(file, ctx.clone(), plan, segment_size, self.options.ram_budget, worker));

        // one queue per storage, in segment order: no storage waits for another;
        // the encoded segments are shared in RAM as long as the budget allows
        // privacy mode: the segments in a random order (the same on every
        // storage, so the encoded segments are still shared in RAM)
        let mut order: Vec<u32> = (0..segment_count).collect();
        if self.options.mix_order {
            shuffle(&mut order)?;
        }
        let mut jobs: Vec<(String, Job)> =
            order.iter().flat_map(|&seg| nodes.iter().enumerate().map(move |(i, node)| (node.name.clone(), Job::Fragment(seg, i)))).collect();
        // privacy mode: decoy containers mixed in at random places
        let decoys = self.decoy_plan(&nodes, segment_count, segment_size, k);
        for (name, count) in &decoys {
            for _ in 0..*count {
                let at = (u64::from_le_bytes(crate::crypto::random_bytes::<8>()) % (jobs.len() as u64 + 1)) as usize;
                jobs.insert(at, (name.clone(), Job::Chaff(name.clone())));
            }
        }
        let written_decoys: Arc<std::sync::Mutex<Vec<Decoy>>> = Arc::default();
        let failed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // a storage that runs full hands its fragments to another one
        let spares: Vec<Arc<Node>> = match &self.spares {
            Some(names) => names.iter().filter(|s| !node_names.contains(s)).filter_map(|s| self.nodes.get(s).cloned()).collect(),
            None => self.nodes.values().filter(|x| !node_names.contains(&x.name)).cloned().collect(),
        };
        let fallback = Arc::new(Fallback::new(&nodes, spares, n - k));
        let all_nodes = self.nodes.clone();
        // as many stores at once per storage as it takes (a container takes
        // more than its storage's connections, to fill it)
        let results: Vec<Result<Option<StoredFragment>>> = per_node_with(&self.nodes, jobs, |n| n.writes, |job| {
            let (source, live, failed, fallback, decoys, all_nodes) = (source.clone(), live.clone(), failed.clone(), fallback.clone(), written_decoys.clone(), all_nodes.clone());
            let nodes = &nodes;
            async move {
                if failed.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(None); // another fragment failed: the upload is rolled back anyway
                }
                let (seg, shard) = match job {
                    Job::Fragment(seg, shard) => (seg, shard),
                    Job::Chaff(name) => {
                        // a whole container of random bytes; a failed decoy fails nothing
                        if let Some(node) = all_nodes.get(&name)
                            && let Some(c) = node.backend.as_container()
                        {
                            let mut data = vec![0u8; c.capacity()];
                            getrandom::fill(&mut data).ok();
                            if let Ok(s) = node.put(&Uuid::new_v4().to_string(), Bytes::from(data)).await {
                                let container = crate::container::container_of(&s.locator).unwrap_or(&s.locator).to_string();
                                decoys.lock().unwrap_or_else(|e| e.into_inner()).push((name, container, s.hint));
                            }
                        }
                        return Ok(None);
                    }
                };
                let node = nodes[shard].clone();
                let r = store_placed(&fallback, &node, &source, &live, seg, shard).await;
                if r.is_err() {
                    failed.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                r.map(Some)
            }
        })
        .await;

        let mut stored = Vec::new();
        let mut failure: Option<anyhow::Error> = None;
        for r in results {
            match r {
                Ok(Some(f)) => stored.push(f),
                Ok(None) => {}
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        let decoys_written = std::mem::take(&mut *written_decoys.lock().unwrap_or_else(|e| e.into_inner()));
        if let Some(e) = failure {
            // roll back: remove everything that was already uploaded
            for (node, container, hint) in decoys_written {
                self.catalog.tree_mut().queue_object(&node, &container, hint);
            }
            delete_shards(&self.nodes, stored.into_iter().map(|f| f.info).collect(), None).await;
            return Err(e.context(format!("upload of {vpath} failed, uploaded fragments were removed")));
        }
        let mut segments: Vec<SegmentInfo> = (0..segment_count)
            .map(|index| SegmentInfo { index, len: 0, shard_len: 0, shards: Vec::with_capacity(n) })
            .collect();
        for f in stored {
            let s = &mut segments[f.segment as usize];
            s.len = f.segment_len as u32;
            s.shard_len = f.shard_len as u32;
            s.shards.push(f.info);
        }
        for s in &mut segments {
            s.shards.sort_by_key(|i| i.index);
        }
        // filled containers: the other files' pieces moved, the old containers go
        let retired = self.apply_rewrites(&nodes);

        let manifest = FileManifest {
            file_id,
            path: vpath.clone(),
            size,
            hash: file_hash,
            k: k as u16,
            n: n as u16,
            segment_size: segment_size as u32,
            dek: hex(dek.as_ref()),
            created_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            segments,
        };

        let replaced = self.catalog.put(manifest.clone())?;
        // the old content goes only if no other entry (a copy) still uses it,
        // through the deletion queue (containers only once nobody uses them)
        let old = replaced.filter(|u| u.orphaned).map(|u| u.manifest);
        if let Some(old) = &old {
            self.catalog.tree_mut().queue_delete(std::slice::from_ref(old));
        }
        for (node, container, hint) in decoys_written {
            self.catalog.tree_mut().add_chaff(&node, &container, hint);
        }
        let retired = retired + self.trim_chaff(&nodes);
        self.catalog.save()?;
        if old.is_some() || retired > 0 {
            self.purge(&HashSet::new(), None).await;
            self.catalog.save()?;
        }
        let mut report = live.report();
        report.redirected = fallback.moved();
        Ok((manifest, report))
    }

    // -- read ----------------------------------------------------------------

    /// Restores a file to a local path. Writes to `<out>.part` first and only
    /// renames after the complete file checksum matched.
    pub async fn get_file(&self, vpath: &str, out: &Path) -> Result<(FileManifest, DownloadReport)> {
        let m = self.lookup(vpath)?;
        let report = self.restore_to_file(&m, out).await?;
        Ok((m, report))
    }

    /// Streams a restored file into any writer (e.g. stdout).
    pub async fn get_to_writer<W: AsyncWrite + Unpin>(&self, vpath: &str, w: &mut W) -> Result<(FileManifest, DownloadReport)> {
        let m = self.lookup(vpath)?;
        let report = self.restore(&m, w).await?;
        Ok((m, report))
    }

    fn lookup(&self, vpath: &str) -> Result<FileManifest> {
        self.catalog.get(vpath).with_context(|| format!("{} not found", normalize_path(vpath)))
    }

    /// Restores a file described by a manifest (from the catalog or from a
    /// manifest file) to a local path, atomically via `<out>.part`.
    pub async fn restore_to_file(&self, m: &FileManifest, out: &Path) -> Result<DownloadReport> {
        let part = PathBuf::from(format!("{}.part", out.display()));
        let mut f = tokio::fs::File::create(&part)
            .await
            .with_context(|| format!("cannot create {}", part.display()))?;
        let result = match &self.plain {
            // workers decrypt and write every segment at its place
            Some(p) => {
                drop(f);
                self.restore_with(m, &mut tokio::io::sink(), Some((p.clone(), Some(part.clone())))).await
            }
            None => {
                let r = self.restore(m, &mut f).await;
                drop(f);
                r
            }
        };
        match result {
            Ok(r) => {
                tokio::fs::rename(&part, out).await.context("cannot move restored file into place")?;
                Ok(r)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&part).await;
                Err(e)
            }
        }
    }

    /// Restores a file described by a manifest into a writer using the
    /// dynamic download scheduler. Needs no vault: the manifest carries the
    /// data key. The complete-file checksum is verified at the end.
    pub async fn restore<W: AsyncWrite + Unpin>(&self, m: &FileManifest, w: &mut W) -> Result<DownloadReport> {
        self.restore_with(m, w, None).await
    }

    /// Restores a file to standard output. With workers one of them decrypts
    /// and writes it, segment by segment in order, so the plaintext never
    /// passes this process (when the file hash can be put together from the
    /// segments; otherwise this process does it, as without workers).
    pub async fn restore_to_stdout(&self, m: &FileManifest) -> Result<DownloadReport> {
        match &self.plain {
            Some(p) if download::segments_fit(m) => self.restore_with(m, &mut tokio::io::sink(), Some((p.clone(), None))).await,
            _ => self.restore(m, &mut tokio::io::stdout()).await,
        }
    }

    async fn restore_with<W: AsyncWrite + Unpin>(&self, m: &FileManifest, w: &mut W, plain: Option<(Arc<dyn crate::plain::PlainWork>, Option<PathBuf>)>) -> Result<DownloadReport> {
        // nodes known to be down are left out from the start
        let down: HashSet<String> = self.nodes.keys().filter(|n| self.unreachable.down(n).is_some()).cloned().collect();
        let r = download::run(self.nodes.clone(), m, &self.options, w, self.progress.clone(), &down, plain).await;
        if let Ok(report) = &r {
            for (name, nd) in &report.nodes {
                if nd.fragments > 0 {
                    self.unreachable.answered(name);
                } else if nd.dead && !down.contains(name) {
                    self.unreachable.mark_down(name, "did not answer during a download");
                }
            }
        }
        r
    }

    // -- check ---------------------------------------------------------------

    /// Checks presence (or with `deep`, integrity) of every fragment of a file.
    pub async fn check_file(&self, vpath: &str, deep: bool) -> Result<FileHealth> {
        let m = self.catalog.get(vpath).with_context(|| format!("{} not found", normalize_path(vpath)))?;
        let mut jobs = Vec::new();
        for seg in &m.segments {
            for sh in &seg.shards {
                jobs.push((seg.index, sh.clone()));
            }
        }
        let nodes = self.nodes.clone();
        let ticker = Ticker::new(self.progress.clone(), if deep { "check (deep): fragment" } else { "check: fragment" }, jobs.len());
        let jobs = jobs.into_iter().map(|(seg, sh)| (sh.node.clone(), (seg, sh))).collect();
        let results: Vec<(u32, ShardInfo, ShardState)> = per_node(&nodes, jobs, |(seg, sh)| {
            let (nodes, ticker, down) = (nodes.clone(), ticker.clone(), self.unreachable.clone());
            async move {
                let state = check_shard(&nodes, &sh, deep, &down).await;
                ticker.tick();
                (seg, sh, state)
            }
        })
        .await;

        Ok(file_health(&m, results))
    }

    /// Checks the presence of every fragment of many files with one listing
    /// per storage instead of one request per fragment. Storages that cannot
    /// list (e.g. Telegram) are asked fragment by fragment.
    pub async fn check_files_quick(&self, vpaths: &[String]) -> Result<Vec<FileHealth>> {
        let mut manifests = Vec::new();
        for p in vpaths {
            manifests.push(self.catalog.get(p).with_context(|| format!("{} not found", normalize_path(p)))?);
        }
        let used: BTreeMap<String, Arc<Node>> = manifests
            .iter()
            .flat_map(|m| m.segments.iter().flat_map(|s| s.shards.iter()))
            .filter_map(|sh| self.nodes.get(&sh.node).map(|n| (sh.node.clone(), n.clone())))
            .collect();

        let ticker = Ticker::new(self.progress.clone(), "check (quick): storage", used.len());
        type Listing = std::result::Result<Option<HashSet<String>>, String>;
        let listings: HashMap<String, Listing> = join_all(used.into_iter().map(|(name, node)| {
            let (ticker, down) = (ticker.clone(), self.unreachable.clone());
            async move {
                // a node that is down is not asked
                let r = match down.down(&name) {
                    Some(why) => Err(why),
                    None => {
                        let r = node.list().await.map(|o| o.map(|v| v.into_iter().collect())).map_err(|e| format!("{e:#}"));
                        match &r {
                            // a whole listing failed (retried): the node is down
                            Err(why) => down.mark_down(&name, why),
                            Ok(_) => down.answered(&name),
                        }
                        r
                    }
                };
                ticker.tick();
                (name, r)
            }
        }))
        .await
        .into_iter()
        .collect();

        // the listings answer most fragments; the rest is asked one by one
        let mut results: Vec<Vec<(u32, ShardInfo, ShardState)>> = vec![Vec::new(); manifests.len()];
        let mut single = Vec::new();
        for (i, m) in manifests.iter().enumerate() {
            for seg in &m.segments {
                for sh in &seg.shards {
                    match listings.get(&sh.node) {
                        Some(Ok(Some(set))) => {
                            // a fragment in a container is there if its container is
                            let object = crate::container::container_of(&sh.locator).unwrap_or(&sh.locator);
                            let state = if set.contains(object) { ShardState::Ok } else { ShardState::Missing };
                            results[i].push((seg.index, sh.clone(), state));
                        }
                        Some(Err(e)) => results[i].push((seg.index, sh.clone(), ShardState::Unreachable(e.clone()))),
                        Some(Ok(None)) | None => single.push((i, seg.index, sh.clone())),
                    }
                }
            }
        }
        let nodes = self.nodes.clone();
        let ticker = Ticker::new(self.progress.clone(), "check: fragment", single.len());
        let single = single.into_iter().map(|(i, seg, sh)| (sh.node.clone(), (i, seg, sh))).collect();
        let checked: Vec<(usize, u32, ShardInfo, ShardState)> = per_node(&nodes, single, |(i, seg, sh)| {
            let (nodes, ticker, down) = (nodes.clone(), ticker.clone(), self.unreachable.clone());
            async move {
                let state = check_shard(&nodes, &sh, false, &down).await;
                ticker.tick();
                (i, seg, sh, state)
            }
        })
        .await;
        for (i, seg, sh, state) in checked {
            results[i].push((seg, sh, state));
        }
        Ok(manifests.iter().zip(results).map(|(m, r)| file_health(m, r)).collect())
    }

    // -- repair --------------------------------------------------------------

    /// Recreates missing or corrupt fragments from the remaining ones.
    /// `replace` maps a dead node to the node that receives its fragments;
    /// fragments of nodes not in the map are rewritten to the same node.
    pub async fn repair_file(&mut self, vpath: &str, replace: &HashMap<String, String>, deep: bool) -> Result<OpReport> {
        let health = self.check_file(vpath, deep).await?;
        self.repair_checked(health, replace).await
    }

    /// Repairs what an earlier check found (e.g. `check_files_quick`).
    pub async fn repair_checked(&mut self, health: FileHealth, replace: &HashMap<String, String>) -> Result<OpReport> {
        let path = health.path.clone();
        let vpath = path.as_str();
        if health.problems.is_empty() {
            return Ok(OpReport::default());
        }
        ensure!(health.status != HealthStatus::Lost, "{}: too many fragments lost, the file cannot be repaired", health.path);

        let mut by_segment: BTreeMap<u32, Vec<ShardProblem>> = BTreeMap::new();
        for p in health.problems {
            by_segment.entry(p.segment).or_default().push(p);
        }
        self.apply_repairs(vpath, by_segment, replace).await
    }

    /// Rebuilds specific shards already known to be missing or corrupt (e.g.
    /// from a download's read-repair), without re-checking the whole file.
    pub async fn rebuild_shards(&mut self, vpath: &str, bad: &[(u32, u16)]) -> Result<OpReport> {
        let m = self.catalog.get(vpath).with_context(|| format!("{} not found", normalize_path(vpath)))?;
        let mut by_segment: BTreeMap<u32, Vec<ShardProblem>> = BTreeMap::new();
        for &(seg, shard) in bad {
            if let Some(node) =
                m.segments.get(seg as usize).and_then(|s| s.shards.iter().find(|sh| sh.index == shard)).map(|sh| sh.node.clone())
            {
                by_segment.entry(seg).or_default().push(ShardProblem { segment: seg, shard, node, state: ShardState::Missing });
            }
        }
        if by_segment.is_empty() {
            return Ok(OpReport::default());
        }
        self.apply_repairs(vpath, by_segment, &HashMap::new()).await
    }

    /// Heals a known set of problem shards (e.g. from a scan), including
    /// deleting corrupt leftovers, and updates the catalog.
    pub async fn heal(&mut self, vpath: &str, problems: Vec<ShardProblem>) -> Result<OpReport> {
        if problems.is_empty() {
            return Ok(OpReport::default());
        }
        let mut by_segment: BTreeMap<u32, Vec<ShardProblem>> = BTreeMap::new();
        for p in problems {
            by_segment.entry(p.segment).or_default().push(p);
        }
        self.apply_repairs(vpath, by_segment, &HashMap::new()).await
    }

    /// Rebuilds the given problem shards from the surviving fragments, uploads
    /// the replacements and updates the catalog.
    async fn apply_repairs(
        &mut self,
        vpath: &str,
        by_segment: BTreeMap<u32, Vec<ShardProblem>>,
        replace: &HashMap<String, String>,
    ) -> Result<OpReport> {
        let mut report = OpReport::default();
        let mut m = self.catalog.get(vpath).with_context(|| format!("{} not found", normalize_path(vpath)))?;
        let ctx = Arc::new(self.file_ctx(&m)?);
        let ticker = Ticker::new(self.progress.clone(), "repair: segment", by_segment.len());
        let replace = Arc::new(replace.clone());

        // segments are repaired in parallel; each node's stream limit still holds
        let jobs: Vec<_> = by_segment
            .into_iter()
            .map(|(seg_index, probs)| {
                let seg = m.segments[seg_index as usize].clone();
                let (nodes, ctx, replace, ticker) = (self.nodes.clone(), ctx.clone(), replace.clone(), ticker.clone());
                async move {
                    let r = repair_segment(nodes, ctx, seg_index, seg, probs, &replace).await;
                    ticker.tick();
                    (seg_index, r)
                }
            })
            .collect();
        let results: Vec<(u32, SegmentRepair)> = stream::iter(jobs).buffer_unordered(REPAIR_PARALLEL).collect().await;

        let mut old = Vec::new();
        for (seg_index, r) in results {
            for info in r.replaced {
                let shard = info.index as usize;
                old.push(std::mem::replace(&mut m.segments[seg_index as usize].shards[shard], info));
                report.done += 1;
            }
            report.failed.extend(r.failed);
        }

        self.catalog.update_content(m)?;
        // what was replaced goes (on storages still configured): a corrupt
        // fragment, or its container once nothing else lies in it
        let old: Vec<ShardInfo> = old.into_iter().filter(|sh| self.nodes.contains_key(&sh.node)).collect();
        self.catalog.tree_mut().queue_shards(&old);
        self.catalog.save()?;
        Ok(report)
    }

    // -- move ----------------------------------------------------------------

    /// Moves all fragments from node `from` to node `to`, optionally limited to
    /// files below `prefix`. If a fragment cannot be read from `from`, it is
    /// reconstructed from the other shards.
    pub async fn move_fragments(&mut self, from: &str, to: &str, prefix: &str, allow_colocate: bool) -> Result<OpReport> {
        ensure!(from != to, "source and target node are the same");
        let target = self.node(to)?;
        let source = self.nodes.get(from).cloned(); // may be removed from config already
        // one path per content: a copy shares the fragments
        let paths: Vec<String> = self.catalog.content_paths(prefix);
        let mut report = OpReport::default();
        let count = paths
            .iter()
            .filter_map(|p| self.catalog.get(p))
            .flat_map(|m| m.segments.into_iter().flat_map(|s| s.shards.into_iter()))
            .filter(|s| s.node == from)
            .count();
        let ticker = Ticker::new(self.progress.clone(), "move: fragment", count);

        for path in paths {
            let mut m = self.catalog.get(&path).expect("listed");
            let ctx = self.file_ctx(&m)?;
            let mut changed = false;
            let mut moved_away = Vec::new();

            for si in 0..m.segments.len() {
                let seg = m.segments[si].clone();
                for sh in seg.shards.iter().filter(|s| s.node == from) {
                    ticker.tick();
                    let label = format!("{path} segment {} shard {}", seg.index, sh.index);
                    if !allow_colocate && seg.shards.iter().any(|s| s.node == to) {
                        report.failed.push(format!("{label}: '{to}' already holds a shard of this segment"));
                        continue;
                    }
                    // 1) read the fragment directly, 2) otherwise rebuild it
                    let direct = match &source {
                        Some(src) => src
                            .get(&sh.locator, sh.hint.as_deref())
                            .await
                            .ok()
                            .filter(|d| blake3::hash(d).to_hex().as_str() == sh.hash),
                        None => None,
                    };
                    let (frag, hash) = match direct {
                        Some(d) => (d.to_vec(), sh.hash.clone()),
                        None => {
                            let skip = HashSet::from([sh.index]);
                            match fetch_slots(self.nodes.clone(), ctx.k, ctx.n, &seg, &skip).await {
                                Ok(slots) => {
                                    let (k, n) = (ctx.k, ctx.n);
                                    let all = tokio::task::spawn_blocking(move || restore_all_shards(&slots, k, n)).await??;
                                    make_fragment(&ctx, seg.index, seg.len as usize, sh.index as usize, &all[sh.index as usize])?
                                }
                                Err(e) => {
                                    report.failed.push(format!("{label}: {e:#}"));
                                    continue;
                                }
                            }
                        }
                    };
                    let stored = match target.put(&Uuid::new_v4().to_string(), Bytes::from(frag)).await {
                        Ok(s) => s,
                        Err(e) => {
                            report.failed.push(format!("{label}: upload to '{to}' failed: {e:#}"));
                            continue;
                        }
                    };
                    if !matches!(target.exists(&stored.locator, stored.hint.as_deref()).await, Ok(true)) {
                        report.failed.push(format!("{label}: fragment not visible on '{to}' after upload"));
                        continue;
                    }
                    m.segments[si].shards[sh.index as usize] =
                        ShardInfo { index: sh.index, node: to.to_string(), locator: stored.locator, hash, hint: stored.hint };
                    moved_away.push(sh.clone());
                    changed = true;
                    report.done += 1;
                }
            }
            if changed {
                self.catalog.update_content(m)?;
                // the old fragments go: on their own, or their containers
                // once nothing else lies in them (the deletion queue)
                if source.is_some() {
                    self.catalog.tree_mut().queue_shards(&moved_away);
                }
                self.catalog.save()?;
            }
        }
        Ok(report)
    }

    // -- misc ----------------------------------------------------------------

    /// Deletes a file; its fragments go too unless a copy still uses them.
    /// Fragments on nodes that do not answer stay in the deletion queue.
    /// Returns how many are still queued.
    pub async fn delete_file(&mut self, vpath: &str) -> Result<usize> {
        let u = self.catalog.unlink(vpath)?;
        if u.orphaned {
            self.catalog.tree_mut().queue_delete(std::slice::from_ref(&u.manifest));
        }
        self.catalog.save()?;
        let r = self.purge(&HashSet::new(), None).await;
        self.catalog.save()?;
        Ok(r.left)
    }

    /// Works through the deletion queue: deletes the queued fragments of every
    /// configured node except those in `skip` (e.g. nodes known to be down),
    /// or only of `only`, and takes each out of the queue once its node
    /// confirmed it. Changes the catalog in memory; the caller saves it.
    pub async fn purge(&mut self, skip: &HashSet<String>, only: Option<&str>) -> PurgeReport {
        let job = self.purge_job(skip, only, &HashSet::new());
        let skipped = job.skipped.clone();
        let outcome = job.run(self.progress.clone()).await;
        let mut report = self.apply_purge(&outcome);
        report.skipped = skipped;
        report
    }

    /// The work of [`Engine::purge`] without the catalog, to run elsewhere
    /// (e.g. in the background while the shell takes the next command):
    /// the queued fragments of the nodes not in `skip` (or only of `only`),
    /// leaving out those in `busy` (already being deleted by another job).
    pub fn purge_job(&self, skip: &HashSet<String>, only: Option<&str>, busy: &HashSet<(String, String)>) -> PurgeJob {
        let mut shards = Vec::new();
        let mut skipped = BTreeMap::new();
        for (node, queue) in self.catalog.tree().pending() {
            if only.is_some_and(|o| o != node) {
                continue;
            }
            if skip.contains(node) || !self.nodes.contains_key(node) {
                skipped.insert(node.clone(), queue.len());
                continue;
            }
            shards.extend(queue.iter().filter(|(locator, _)| !busy.contains(&(node.clone(), (*locator).clone()))).map(|(locator, p)| ShardInfo {
                index: 0,
                node: node.clone(),
                locator: locator.clone(),
                hash: String::new(),
                hint: p.hint.clone(),
            }));
        }
        PurgeJob { nodes: self.nodes.clone(), shards, skipped }
    }

    /// Takes what a [`PurgeJob`] deleted out of the queue (in memory; the
    /// caller saves the catalog).
    pub fn apply_purge(&mut self, outcome: &PurgeOutcome) -> PurgeReport {
        let mut by_node: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (node, locator) in &outcome.deleted {
            by_node.entry(node.as_str()).or_default().push(locator.clone());
        }
        for (node, locators) in by_node {
            self.catalog.tree_mut().strike_pending(node, &locators);
        }
        PurgeReport { delete: outcome.report.clone(), left: self.catalog.tree().pending_count(), skipped: BTreeMap::new() }
    }

    /// Deletes all fragments of a file without touching the catalog
    /// (best effort). Returns the number of failed deletions.
    pub async fn delete_fragments(&self, m: &FileManifest) -> usize {
        self.delete_contents(std::slice::from_ref(m)).await.failed
    }

    /// Deletes the fragments of several contents in one go (best effort),
    /// with a live state per node.
    pub async fn delete_contents(&self, contents: &[FileManifest]) -> DeleteReport {
        let shards: Vec<ShardInfo> = contents.iter().flat_map(|m| m.segments.iter().flat_map(|s| s.shards.clone())).collect();
        let live = DeleteLive::new(self.progress.clone(), &self.nodes, &shards);
        let failed = delete_shards(&self.nodes, shards, Some(&live)).await;
        live.report(failed)
    }

    /// Objects on the given nodes that no catalog entry refers to: each node
    /// is listed once. `keep` holds names that are not orphans even though the
    /// catalog does not know them (the wandering database's fragments).
    pub async fn orphans(&self, names: &[String], keep: &HashSet<String>) -> Vec<NodeOrphans> {
        let mut known: HashMap<&str, HashSet<&str>> = HashMap::new();
        for m in self.catalog.tree().contents() {
            for seg in &m.segments {
                for sh in &seg.shards {
                    let object = crate::container::container_of(&sh.locator).unwrap_or(&sh.locator);
                    known.entry(sh.node.as_str()).or_default().insert(object);
                }
            }
        }
        // decoy and reserve containers belong to the vault too
        for map in [self.catalog.tree().chaff(), self.catalog.tree().reserve()] {
            for (node, decoys) in map {
                known.entry(node.as_str()).or_default().extend(decoys.keys().map(String::as_str));
            }
        }
        let ticker = Ticker::new(self.progress.clone(), "orphans: storage", names.len());
        join_all(names.iter().map(|name| {
            let (ticker, node, known) = (ticker.clone(), self.nodes.get(name).cloned(), known.get(name.as_str()));
            async move {
                let mut out = NodeOrphans { node: name.clone(), listed: 0, orphans: Vec::new(), error: None };
                match node {
                    None => out.error = Some("not configured".into()),
                    Some(node) => match node.list().await {
                        Ok(Some(objects)) => {
                            out.listed = objects.len();
                            out.orphans = objects
                                .into_iter()
                                .filter(|o| !known.is_some_and(|k| k.contains(o.as_str())) && !keep.contains(o))
                                .collect();
                            out.orphans.sort();
                        }
                        Ok(None) => out.error = Some("this storage cannot list its objects".into()),
                        Err(e) => out.error = Some(format!("{e:#}")),
                    },
                }
                ticker.tick();
                out
            }
        }))
        .await
    }

    /// Deletes objects found by [`Engine::orphans`], with the live table.
    pub async fn delete_orphans(&self, found: &[NodeOrphans]) -> DeleteReport {
        let shards: Vec<ShardInfo> = found
            .iter()
            .flat_map(|f| {
                f.orphans.iter().map(|o| ShardInfo { index: 0, node: f.node.clone(), locator: o.clone(), hash: String::new(), hint: None })
            })
            .collect();
        let live = DeleteLive::new(self.progress.clone(), &self.nodes, &shards);
        let failed = delete_shards(&self.nodes, shards, Some(&live)).await;
        live.report(failed)
    }

    /// Fragment count and bytes per node according to the catalog.
    pub fn node_usage(&self) -> BTreeMap<String, NodeUsage> {
        let mut out: BTreeMap<String, NodeUsage> =
            self.nodes.keys().map(|k| (k.clone(), NodeUsage::default())).collect();
        for m in self.catalog.tree().contents() {
            let mut seen = HashSet::new();
            for seg in &m.segments {
                for sh in &seg.shards {
                    let u = out.entry(sh.node.clone()).or_default();
                    u.fragments += 1;
                    u.bytes += (HEADER_LEN + seg.shard_len as usize) as u64;
                    if seen.insert(sh.node.clone()) {
                        u.files += 1;
                    }
                }
            }
        }
        out
    }

    /// Writes, reads back and deletes a small test object on a node.
    pub async fn probe_node(&self, name: &str) -> Result<Duration> {
        probe(self.node(name)?.backend.as_ref()).await
    }
}

/// Writes, reads back and deletes a small test object on a backend.
pub async fn probe(backend: &dyn Backend) -> Result<Duration> {
    let started = std::time::Instant::now();
    let payload = Bytes::from(format!("mistarcs probe {}", Uuid::new_v4()));
    let loc = backend.put(&format!("probe-{}", Uuid::new_v4()), payload.clone()).await.context("write failed")?;
    let back = backend.get(&loc).await.context("read failed")?;
    ensure!(back == payload, "read back different data");
    backend.delete(&loc).await.context("delete failed")?;
    Ok(started.elapsed())
}

// ---------------------------------------------------------------------------
// helpers (free functions so futures do not borrow the engine)

/// Segments repaired at the same time.
const REPAIR_PARALLEL: usize = 8;

#[derive(Default)]
struct SegmentRepair {
    replaced: Vec<ShardInfo>,
    failed: Vec<String>,
}

/// Rebuilds the problem shards of one segment from the surviving fragments
/// and uploads them. Corrupt leftovers are deleted (best effort).
async fn repair_segment(
    nodes: NodeMap,
    ctx: Arc<FileCtx>,
    seg_index: u32,
    seg: SegmentInfo,
    probs: Vec<ShardProblem>,
    replace: &HashMap<String, String>,
) -> SegmentRepair {
    let mut out = SegmentRepair::default();
    let skip: HashSet<u16> = probs.iter().map(|p| p.shard).collect();
    let all = match fetch_slots(nodes.clone(), ctx.k, ctx.n, &seg, &skip).await {
        Ok(slots) => {
            let (k, n) = (ctx.k, ctx.n);
            match tokio::task::spawn_blocking(move || restore_all_shards(&slots, k, n)).await {
                Ok(Ok(all)) => all,
                Ok(Err(e)) => {
                    out.failed.push(format!("segment {seg_index}: {e:#}"));
                    return out;
                }
                Err(e) => {
                    out.failed.push(format!("segment {seg_index}: {e}"));
                    return out;
                }
            }
        }
        Err(e) => {
            out.failed.push(format!("segment {seg_index}: {e:#}"));
            return out;
        }
    };

    for p in probs {
        let target_name = replace.get(&p.node).cloned().unwrap_or_else(|| p.node.clone());
        if seg.shards.iter().any(|s| s.node == target_name && s.index != p.shard) {
            out.failed.push(format!(
                "segment {seg_index} shard {}: node '{target_name}' already holds another shard of this segment",
                p.shard
            ));
            continue;
        }
        let Some(target) = nodes.get(&target_name).cloned() else {
            out.failed.push(format!("segment {seg_index} shard {}: node '{target_name}' is not configured", p.shard));
            continue;
        };
        let (frag, hash) = match make_fragment(&ctx, seg_index, seg.len as usize, p.shard as usize, &all[p.shard as usize]) {
            Ok(f) => f,
            Err(e) => {
                out.failed.push(format!("segment {seg_index} shard {}: {e:#}", p.shard));
                continue;
            }
        };
        match target.put(&Uuid::new_v4().to_string(), Bytes::from(frag)).await {
            Ok(stored) => {
                let old = &seg.shards[p.shard as usize];
                // a corrupt fragment may still exist: remove it (best effort)
                if matches!(p.state, ShardState::Corrupt(_))
                    && let Some(n) = nodes.get(&old.node)
                {
                    let _ = n.delete(&old.locator, old.hint.as_deref()).await;
                }
                out.replaced.push(ShardInfo { index: p.shard, node: target_name, locator: stored.locator, hash, hint: stored.hint });
            }
            Err(e) => out.failed.push(format!("segment {seg_index} shard {} -> '{target_name}': {e:#}", p.shard)),
        }
    }
    out
}

struct FileCtx {
    file_id: Uuid,
    segment_count: u32,
    file_size: u64,
    k: usize,
    n: usize,
    dek: SecretKey,
    wrapped_dek: [u8; WRAPPED_KEY_LEN],
    header_key: SecretKey,
}

/// Builds a fragment object and returns it with its hex BLAKE3 hash.
fn make_fragment(ctx: &FileCtx, segment_index: u32, segment_len: usize, shard_index: usize, payload: &[u8]) -> Result<(Vec<u8>, String)> {
    let header = FragmentHeader {
        flags: 0,
        file_id: ctx.file_id,
        segment_index,
        segment_count: ctx.segment_count,
        shard_index: shard_index as u16,
        k: ctx.k as u16,
        n: ctx.n as u16,
        segment_len: segment_len as u32,
        shard_len: payload.len() as u32,
        file_size: ctx.file_size,
        payload_hash: *blake3::hash(payload).as_bytes(),
        wrapped_dek: ctx.wrapped_dek,
    };
    let frag = build_fragment(&ctx.header_key, &header, payload)?;
    let hash = blake3::hash(&frag).to_hex().to_string();
    Ok((frag, hash))
}

/// Opens the file to upload. On Windows nobody else may write to it while
/// it is open, and a file another program has open for writing is refused.
fn open_for_upload(path: &Path) -> Result<std::fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path).map_err(|e| {
            if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                anyhow::anyhow!("{} is open for writing in another program; close it and try again", path.display())
            } else {
                anyhow::Error::new(e).context(format!("cannot open {}", path.display()))
            }
        })
    }
    #[cfg(not(windows))]
    {
        std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))
    }
}

/// Reads exactly `buf.len()` bytes at `offset` (several readers at once).
fn read_at(file: &std::fs::File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_exact_at(buf, offset)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        let mut done = 0;
        while done < buf.len() {
            let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
            if n == 0 {
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            done += n;
        }
        Ok(())
    }
}

/// What an upload knows before it starts: a checksum per segment and of the
/// whole file, from one pass over the file.
struct UploadPlan {
    segment_hashes: Vec<blake3::Hash>,
    file_hash: String,
}

impl UploadPlan {
    fn make(file: &std::fs::File, size: u64, segment_size: usize, count: u32) -> Result<Self> {
        let mut whole = blake3::Hasher::new();
        let mut buf = vec![0u8; segment_size];
        let mut segment_hashes = Vec::with_capacity(count as usize);
        for index in 0..count {
            let (offset, len) = segment_span(index, segment_size, size);
            read_at(file, offset, &mut buf[..len]).context("read error")?;
            segment_hashes.push(blake3::hash(&buf[..len]));
            whole.update(&buf[..len]);
        }
        Ok(Self { segment_hashes, file_hash: whole.finalize().to_hex().to_string() })
    }
}

/// Offset and length of a segment in the file.
fn segment_span(index: u32, segment_size: usize, size: u64) -> (u64, usize) {
    let offset = u64::from(index) * segment_size as u64;
    (offset, size.saturating_sub(offset).min(segment_size as u64) as usize)
}

/// A segment encrypted and erasure coded: the payload of every shard.
struct Encoded {
    segment_len: usize,
    shards: Vec<Vec<u8>>,
}

impl Encoded {
    fn bytes(&self) -> usize {
        self.shards.iter().map(Vec::len).sum()
    }
}

/// The file being uploaded and the encoded segments the storage queues
/// share. A segment stays in RAM until every queue has sent its fragment of
/// it, as long as `budget` allows; beyond that the oldest are dropped, and a
/// queue that comes later reads and encodes its segment once more.
struct UploadSource {
    file: Arc<std::fs::File>,
    ctx: Arc<FileCtx>,
    plan: UploadPlan,
    segment_size: usize,
    budget: usize,
    /// the worker pool and the file's path, if workers do the plaintext work
    plain: Option<(Arc<dyn crate::plain::PlainWork>, PathBuf)>,
    cache: std::sync::Mutex<SourceCache>,
}

struct SourceCache {
    slots: BTreeMap<u32, CacheSlot>,
    bytes: usize,
    /// fragments of every segment not stored yet
    left: Vec<usize>,
}

struct CacheSlot {
    cell: Arc<tokio::sync::OnceCell<Arc<Encoded>>>,
    bytes: usize,
}

impl UploadSource {
    fn new(file: Arc<std::fs::File>, ctx: Arc<FileCtx>, plan: UploadPlan, segment_size: usize, budget: usize, plain: Option<(Arc<dyn crate::plain::PlainWork>, PathBuf)>) -> Self {
        let left = vec![ctx.n; ctx.segment_count as usize];
        Self { file, ctx, plan, segment_size, budget, plain, cache: std::sync::Mutex::new(SourceCache { slots: BTreeMap::new(), bytes: 0, left }) }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, SourceCache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The encoded segment: from RAM, or read, checked and encoded now. With
    /// workers the next segments are started too, one per free worker, so
    /// they work side by side instead of one after the other.
    async fn segment(self: &Arc<Self>, index: u32) -> Result<Arc<Encoded>> {
        self.read_ahead(index);
        self.fill(index).await
    }

    /// Starts encoding the segments after `index` in the background, as many
    /// as there are workers and the RAM budget allows.
    fn read_ahead(self: &Arc<Self>, index: u32) {
        let Some((p, _)) = &self.plain else { return };
        let lanes = p.lanes() as u32;
        if lanes <= 1 {
            return;
        }
        let per_segment = self.segment_size * self.ctx.n / self.ctx.k.max(1);
        let ahead: Vec<u32> = {
            let c = self.cache();
            let mut planned = c.bytes;
            let end = index.saturating_add(lanes).min(self.ctx.segment_count);
            ((index + 1)..end)
                .filter(|j| !c.slots.contains_key(j) && c.left[*j as usize] > 0)
                .take_while(|_| {
                    planned += per_segment;
                    planned <= self.budget
                })
                .collect()
        };
        for j in ahead {
            let me = self.clone();
            // an error shows when a storage asks for the segment itself
            tokio::spawn(async move {
                let _ = me.fill(j).await;
            });
        }
    }

    async fn fill(self: &Arc<Self>, index: u32) -> Result<Arc<Encoded>> {
        let cell = self.cache().slots.entry(index).or_insert_with(|| CacheSlot { cell: Arc::new(tokio::sync::OnceCell::new()), bytes: 0 }).cell.clone();
        let mut made = false;
        let encoded = cell
            .get_or_try_init(|| {
                made = true;
                let me = self.clone();
                async move { tokio::task::spawn_blocking(move || me.encode(index)).await?.map(Arc::new) }
            })
            .await?
            .clone();
        if made {
            let mut c = self.cache();
            if let Some(slot) = c.slots.get_mut(&index).filter(|s| Arc::ptr_eq(&s.cell, &cell)) {
                slot.bytes = encoded.bytes();
                c.bytes += encoded.bytes();
            }
            // over budget: drop the oldest segments (only slow queues still need them)
            while c.bytes > self.budget {
                let Some(old) = c.slots.iter().find(|(i, s)| **i != index && s.cell.initialized()).map(|(i, _)| *i) else { break };
                let gone = c.slots.remove(&old).map(|s| s.bytes).unwrap_or(0);
                c.bytes -= gone;
            }
        }
        Ok(encoded)
    }

    /// One fragment of a segment is stored; true when it was the last one.
    fn fragment_stored(&self, index: u32) -> bool {
        let mut c = self.cache();
        let left = &mut c.left[index as usize];
        *left = left.saturating_sub(1);
        if *left > 0 {
            return false;
        }
        if let Some(slot) = c.slots.remove(&index) {
            c.bytes -= slot.bytes;
        }
        true
    }

    /// Reads a segment, checks it against the plan, encrypts and encodes it
    /// (in a worker, if there are workers: only ciphertext comes back).
    fn encode(&self, index: u32) -> Result<Encoded> {
        let (offset, len) = segment_span(index, self.segment_size, self.ctx.file_size);
        if let Some((p, path)) = &self.plain {
            let c = &self.ctx;
            let job = crate::plain::EncodeJob {
                path: path.clone(),
                offset,
                len,
                hash: *self.plan.segment_hashes[index as usize].as_bytes(),
                dek: c.dek.clone(),
                file_id: c.file_id,
                index,
                count: c.segment_count,
                size: c.file_size,
                k: c.k,
                n: c.n,
            };
            return Ok(Encoded { segment_len: len, shards: p.encode(&job)? });
        }
        let mut data = vec![0u8; len];
        read_at(&self.file, offset, &mut data).context("read error")?;
        ensure!(blake3::hash(&data) == self.plan.segment_hashes[index as usize], "the file changed during the upload (segment {index})");
        let c = &self.ctx;
        // encrypt first, then erasure code: every fragment only holds ciphertext
        let ct = encrypt_segment(&c.dek, c.file_id, index, c.segment_count, c.file_size, &data)?;
        Ok(Encoded { segment_len: len, shards: encode_segment(&ct, c.k, c.n)? })
    }
}

/// The work plan through the plaintext workers: the file read in parts side
/// by side, one part per worker, when the file hash can be put together from
/// segment pieces; otherwise one worker reads it all.
async fn plan_with(p: Arc<dyn crate::plain::PlainWork>, path: PathBuf, segment_size: usize, segment_count: u32) -> Result<crate::plain::Plan> {
    let lanes = p.lanes().max(1) as u32;
    if lanes == 1 || segment_count < 2 * lanes || !crate::plain::pieces_fit(segment_size as u64) {
        return tokio::task::spawn_blocking(move || p.plan(&path, segment_size)).await?;
    }
    let per = segment_count.div_ceil(lanes);
    let mut parts = tokio::task::JoinSet::new();
    for (n, first) in (0..segment_count).step_by(per as usize).enumerate() {
        let (p, path) = (p.clone(), path.clone());
        parts.spawn_blocking(move || p.plan_part(&path, segment_size, first, per.min(segment_count - first)).map(|r| (n, r)));
    }
    let mut got = Vec::new();
    while let Some(part) = parts.join_next().await {
        got.push(part??);
    }
    got.sort_by_key(|(n, _)| *n);
    let sizes: HashSet<u64> = got.iter().map(|(_, (size, _))| *size).collect();
    ensure!(sizes.len() == 1, "the file changed while it was read");
    let size = got[0].1.0;
    Ok(crate::plain::plan_from_parts(size, got.into_iter().map(|(_, (_, part))| part).collect()))
}

/// A fragment stored on its node.
struct StoredFragment {
    segment: u32,
    segment_len: usize,
    shard_len: usize,
    info: ShardInfo,
}

/// A decoy container written by an upload: storage, container, hint.
type Decoy = (String, String, Option<String>);

/// One piece of work of an upload on a storage.
enum Job {
    /// fragment `shard` of segment `seg`
    Fragment(u32, usize),
    /// a decoy container on the named storage
    Chaff(String),
}

/// Where fragments go when a storage runs full during an upload: the spare
/// storages first, then the file's own ones, while no storage holds more than
/// n - k fragments of a segment (losing it must leave k).
struct Fallback {
    order: Vec<Arc<Node>>,
    cap: usize,
    state: std::sync::Mutex<FallbackState>,
}

struct FallbackState {
    full: HashSet<String>,
    /// shard -> the storage that takes it from now on
    redirect: HashMap<usize, Arc<Node>>,
    /// the storage of every shard, after redirects
    holder: Vec<String>,
    moved: Vec<(String, String)>,
}

impl Fallback {
    fn new(planned: &[Arc<Node>], spares: Vec<Arc<Node>>, cap: usize) -> Self {
        let mut order = spares;
        for p in planned {
            if !order.iter().any(|o| o.name == p.name) {
                order.push(p.clone());
            }
        }
        let holder = planned.iter().map(|p| p.name.clone()).collect();
        Self { order, cap, state: std::sync::Mutex::new(FallbackState { full: HashSet::new(), redirect: HashMap::new(), holder, moved: Vec::new() }) }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FallbackState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The storage for `shard`: the planned one, or the one that took over.
    fn node_for(&self, shard: usize, planned: &Arc<Node>) -> Arc<Node> {
        self.state().redirect.get(&shard).cloned().unwrap_or_else(|| planned.clone())
    }

    fn is_full(&self, name: &str) -> bool {
        self.state().full.contains(name)
    }

    /// `full` has no room for `shard`: the storage that takes it from now on,
    /// or None if no storage with room may take it.
    fn replace(&self, shard: usize, full: &Node) -> Option<Arc<Node>> {
        let mut s = self.state();
        s.full.insert(full.name.clone());
        if let Some(r) = s.redirect.get(&shard)
            && !s.full.contains(&r.name)
        {
            return Some(r.clone());
        }
        let pick = self
            .order
            .iter()
            .find(|c| !s.full.contains(&c.name) && s.holder.iter().enumerate().filter(|(i, h)| *i != shard && **h == c.name).count() < self.cap)?
            .clone();
        s.holder[shard] = pick.name.clone();
        s.redirect.insert(shard, pick.clone());
        let step = (full.name.clone(), pick.name.clone());
        if !s.moved.contains(&step) {
            s.moved.push(step);
        }
        Some(pick)
    }

    fn moved(&self) -> Vec<(String, String)> {
        self.state().moved.clone()
    }
}

/// Stores fragment `shard` of segment `seg` on its storage; when that one is
/// full, on the next one with room (see [`Fallback`]).
async fn store_placed(fb: &Fallback, planned: &Arc<Node>, source: &Arc<UploadSource>, live: &UploadLive, seg: u32, shard: usize) -> Result<StoredFragment> {
    let mut node = fb.node_for(shard, planned);
    loop {
        if fb.is_full(&node.name) {
            node = fb.replace(shard, &node).with_context(|| format!("segment {seg}: '{}' is full and no other storage may take its fragment", node.name))?;
        }
        match store_fragment(&node, source, live, seg, shard).await {
            Err(e) if crate::backend::is_full(&e) => match fb.replace(shard, &node) {
                Some(next) => node = next,
                None => return Err(e.context("no other storage has room for it")),
            },
            r => return r,
        }
    }
}

/// Builds fragment `shard` of segment `seg` and stores it on `node`.
async fn store_fragment(node: &Arc<Node>, source: &Arc<UploadSource>, live: &UploadLive, seg: u32, shard: usize) -> Result<StoredFragment> {
    let encoded = source.segment(seg).await?;
    let payload = &encoded.shards[shard];
    let (frag, hash) = make_fragment(&source.ctx, seg, encoded.segment_len, shard, payload)?;
    let (segment_len, shard_len) = (encoded.segment_len, payload.len());
    drop(encoded);
    let len = frag.len();
    let started = std::time::Instant::now();
    let stored = node
        .put(&Uuid::new_v4().to_string(), Bytes::from(frag))
        .await
        .with_context(|| format!("segment {seg}: upload to node '{}' failed", node.name))?;
    live.fragment_stored(node, len, started.elapsed());
    if source.fragment_stored(seg) {
        live.segment_done();
    }
    Ok(StoredFragment { segment: seg, segment_len, shard_len, info: ShardInfo { index: shard as u16, node: node.name.clone(), locator: stored.locator, hash, hint: stored.hint } })
}

/// Downloads one shard and checks it against the catalog hash, which pins
/// the exact fragment bytes. Returns its index and payload.
async fn fetch_shard(nodes: NodeMap, sh: ShardInfo) -> Result<(usize, Vec<u8>)> {
    let node = nodes.get(&sh.node).with_context(|| format!("node '{}' is not configured", sh.node))?;
    let data = node.get(&sh.locator, sh.hint.as_deref()).await.with_context(|| format!("node '{}'", sh.node))?;
    ensure!(blake3::hash(&data).to_hex().as_str() == sh.hash, "node '{}': fragment checksum mismatch", sh.node);
    Ok((sh.index as usize, fragment_payload(&data)?.to_vec()))
}

/// Collects at least `k` valid shards of a segment, data shards first.
async fn fetch_slots(
    nodes: NodeMap,
    k: usize,
    n: usize,
    seg: &SegmentInfo,
    skip: &HashSet<u16>,
) -> Result<Vec<Option<Vec<u8>>>> {
    let mut candidates: VecDeque<ShardInfo> = {
        let mut v: Vec<ShardInfo> = seg.shards.iter().filter(|s| !skip.contains(&s.index)).cloned().collect();
        v.sort_by_key(|s| s.index);
        v.into()
    };
    let mut slots: Vec<Option<Vec<u8>>> = vec![None; n];
    let mut have = 0;
    let mut errors = Vec::new();
    while have < k {
        if candidates.is_empty() {
            bail!(
                "segment {}: only {have} of {k} required fragments readable ({})",
                seg.index,
                errors.join("; ")
            );
        }
        let batch: Vec<ShardInfo> = (0..(k - have).min(candidates.len())).filter_map(|_| candidates.pop_front()).collect();
        let results = join_all(batch.into_iter().map(|sh| fetch_shard(nodes.clone(), sh))).await;
        for r in results {
            match r {
                Ok((i, payload)) => {
                    slots[i] = Some(payload);
                    have += 1;
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
    }
    Ok(slots)
}

/// Turns per-fragment states into the health of one file.
fn file_health(m: &FileManifest, results: Vec<(u32, ShardInfo, ShardState)>) -> FileHealth {
    let mut bad_per_segment: HashMap<u32, usize> = HashMap::new();
    let mut problems = Vec::new();
    for (seg, sh, state) in results {
        if state != ShardState::Ok {
            *bad_per_segment.entry(seg).or_default() += 1;
            problems.push(ShardProblem { segment: seg, shard: sh.index, node: sh.node, state });
        }
    }
    problems.sort_by_key(|p| (p.segment, p.shard));
    let n = m.n as usize;
    let min_available = n - bad_per_segment.values().copied().max().unwrap_or(0);
    let status = if min_available == n {
        HealthStatus::Healthy
    } else if min_available >= m.k as usize {
        HealthStatus::Degraded
    } else {
        HealthStatus::Lost
    };
    FileHealth {
        path: m.path.clone(),
        status,
        k: m.k,
        n: m.n,
        segments: m.segments.len(),
        fragments: m.fragment_count(),
        min_available,
        problems,
    }
}

/// Checks one fragment; a node that is down is not asked again.
async fn check_shard(nodes: &NodeMap, sh: &ShardInfo, deep: bool, down: &Unreachable) -> ShardState {
    if let Some(why) = down.down(&sh.node) {
        return ShardState::Unreachable(why);
    }
    let state = ask_shard(nodes, sh, deep).await;
    match &state {
        ShardState::Unreachable(why) => down.failed(&sh.node, why),
        _ => down.answered(&sh.node),
    }
    state
}

async fn ask_shard(nodes: &NodeMap, sh: &ShardInfo, deep: bool) -> ShardState {
    let Some(node) = nodes.get(&sh.node) else {
        return ShardState::Unreachable(format!("node '{}' is not configured", sh.node));
    };
    if !deep {
        return match node.exists(&sh.locator, sh.hint.as_deref()).await {
            Ok(true) => ShardState::Ok,
            Ok(false) => ShardState::Missing,
            Err(e) => ShardState::Unreachable(format!("{e:#}")),
        };
    }
    match node.get(&sh.locator, sh.hint.as_deref()).await {
        Ok(data) => {
            // the catalog hash pins the exact fragment bytes; no key needed
            if blake3::hash(&data).to_hex().as_str() != sh.hash {
                ShardState::Corrupt("checksum mismatch".into())
            } else {
                ShardState::Ok
            }
        }
        Err(e) => match node.exists(&sh.locator, sh.hint.as_deref()).await {
            Ok(false) => ShardState::Missing,
            _ => ShardState::Unreachable(format!("{e:#}")),
        },
    }
}

/// Deletes shards best effort. Returns the number of failed deletions.
async fn delete_shards(nodes: &NodeMap, shards: Vec<ShardInfo>, live: Option<&DeleteLive>) -> usize {
    delete_shards_detailed(nodes, shards, live).await.len()
}

/// Deletes shards best effort. Returns the ones that could not be deleted
/// (node, locator).
async fn delete_shards_detailed(nodes: &NodeMap, shards: Vec<ShardInfo>, live: Option<&DeleteLive>) -> Vec<(String, String)> {
    // per node, as many requests at once as it has streams; a node whose
    // plugin deletes in batches gets packages (at least one per stream),
    // every other one fragment at a time, so the progress counts each
    let mut by_node: BTreeMap<String, Vec<Target>> = BTreeMap::new();
    for sh in shards {
        by_node.entry(sh.node).or_default().push(Target::new(sh.locator, sh.hint));
    }
    let mut jobs = Vec::new();
    for (name, locators) in by_node {
        let node = nodes.get(&name);
        let streams = node.map(|n| n.streams).unwrap_or(1).max(1);
        let batches = node.is_some_and(|n| n.backend.capabilities().batch_delete);
        let size = if batches { locators.len().div_ceil(streams).clamp(1, DELETE_BATCH) } else { 1 };
        for chunk in locators.chunks(size) {
            jobs.push((name.clone(), (name.clone(), chunk.to_vec(), batches)));
        }
    }
    let failed: Vec<Vec<(String, String)>> = per_node(nodes, jobs, |(name, chunk, batches)| {
        let nodes = nodes.clone();
        async move {
            let left: Vec<String> = match nodes.get(&name) {
                Some(n) if batches => n.delete_many(&chunk).await,
                Some(n) => match n.delete(&chunk[0].locator, chunk[0].hint.as_deref()).await {
                    Ok(()) => Vec::new(),
                    Err(_) => vec![chunk[0].locator.clone()],
                },
                None => chunk.iter().map(|t| t.locator.clone()).collect(),
            };
            if let Some(l) = live {
                l.deleted(&name, chunk.len() - left.len(), left.len());
            }
            left.into_iter().map(|l| (name.clone(), l)).collect()
        }
    })
    .await;
    failed.into_iter().flatten().collect()
}

/// Queued fragments to delete, detached from the catalog (see
/// [`Engine::purge_job`]); `run` needs only the nodes.
pub struct PurgeJob {
    nodes: NodeMap,
    shards: Vec<ShardInfo>,
    /// queued fragments of nodes left out (down or not configured), per node
    pub skipped: BTreeMap<String, usize>,
}

impl PurgeJob {
    pub fn is_empty(&self) -> bool {
        self.shards.is_empty()
    }

    pub fn len(&self) -> usize {
        self.shards.len()
    }

    /// The fragments this job deletes (node, locator).
    pub fn targets(&self) -> Vec<(String, String)> {
        self.shards.iter().map(|s| (s.node.clone(), s.locator.clone())).collect()
    }

    /// Deletes the fragments; `progress` gets the live table (none in the
    /// background).
    pub async fn run(self, progress: Option<ProgressFn>) -> PurgeOutcome {
        let tried = self.targets();
        let live = DeleteLive::new(progress, &self.nodes, &self.shards);
        let failed = delete_shards_detailed(&self.nodes, self.shards, Some(&live)).await;
        let failed_set: HashSet<&(String, String)> = failed.iter().collect();
        let deleted = tried.iter().filter(|t| !failed_set.contains(t)).cloned().collect();
        PurgeOutcome { deleted, failed: failed.clone(), report: live.report(failed.len()) }
    }
}

/// What a [`PurgeJob`] did.
#[derive(Debug, Default, Clone)]
pub struct PurgeOutcome {
    /// deleted and confirmed: these leave the queue
    pub deleted: Vec<(String, String)>,
    /// not deleted: these stay queued
    pub failed: Vec<(String, String)>,
    pub report: DeleteReport,
}

/// A container as the catalog sees it.
#[derive(Debug, Default, Clone)]
pub struct ContainerUse {
    pub hint: Option<String>,
    /// live pieces: (fragment locator, offset, length)
    pub pieces: Vec<(String, usize, usize)>,
}

impl ContainerUse {
    pub fn live(&self) -> usize {
        self.pieces.iter().map(|(_, _, len)| len).sum()
    }
}

/// `defrag` is suggested when it saves at least this many containers on a node
pub const DEFRAG_MIN_SAVED: usize = 3;
/// ... and the containers are filled less than this.
pub const DEFRAG_MAX_FILL: f64 = 0.75;

/// How full the containers of one node are.
#[derive(Debug, Clone, Serialize)]
pub struct ContainerStats {
    pub containers: usize,
    pub live_bytes: u64,
    pub capacity: u64,
}

impl ContainerStats {
    /// containers the live pieces would need if packed
    pub fn needed(&self) -> usize {
        self.live_bytes.div_ceil(self.capacity.max(1)) as usize
    }

    pub fn saveable(&self) -> usize {
        self.containers.saturating_sub(self.needed())
    }

    /// share of the containers' space that live pieces use
    pub fn fill(&self) -> f64 {
        let total = self.containers as f64 * self.capacity as f64;
        if total == 0.0 { 1.0 } else { self.live_bytes as f64 / total }
    }

    pub fn suggests_defrag(&self) -> bool {
        self.saveable() >= DEFRAG_MIN_SAVED && self.fill() < DEFRAG_MAX_FILL
    }
}

/// What `defrag` did on one node.
#[derive(Debug, Default, Clone, Serialize)]
pub struct DefragNode {
    pub node: String,
    /// containers packed (read and replaced)
    pub before: usize,
    /// containers written instead
    pub after: usize,
    pub bytes_moved: u64,
    /// containers that could not be read (left as they are)
    pub unreadable: usize,
}

/// A node's partly used containers packed into as few as possible: the new
/// places of the pieces and the containers to delete.
type Packed = (DefragNode, HashMap<String, (String, Option<String>)>, Vec<(String, Option<String>)>);

async fn defrag_node(node: &Node, partial: Vec<(String, ContainerUse)>, ticker: &Ticker) -> Result<Packed> {
    let cb = node.backend.as_container().context("not a container storage")?;
    let capacity = cb.capacity();
    let mut out = DefragNode { node: node.name.clone(), ..Default::default() };
    let mut moved: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut retired = Vec::new();
    let mut batch: Vec<(String, Bytes)> = Vec::new();
    let mut batch_len = 0;
    for (container, u) in partial {
        let read = cb.read_container(&container, u.hint.as_deref()).await;
        ticker.tick();
        let Ok(data) = read else {
            out.unreadable += 1;
            continue;
        };
        let mut pieces = Vec::new();
        for (locator, offset, len) in &u.pieces {
            let Some(end) = offset.checked_add(*len).filter(|end| *end <= data.len()) else { continue };
            pieces.push((locator.clone(), data.slice(*offset..end)));
        }
        if pieces.len() != u.pieces.len() {
            out.unreadable += 1;
            continue; // shorter than the catalog says: leave it as it is
        }
        for (locator, piece) in pieces {
            if batch_len + piece.len() > capacity {
                write_batch(cb, &mut batch, &mut moved, &mut out).await?;
                batch_len = 0;
            }
            batch_len += piece.len();
            out.bytes_moved += piece.len() as u64;
            batch.push((locator, piece));
        }
        retired.push((container, u.hint));
        out.before += 1;
    }
    write_batch(cb, &mut batch, &mut moved, &mut out).await?;
    Ok((out, moved, retired))
}

/// Writes collected pieces as one new container and notes their new places.
async fn write_batch(
    cb: &crate::container::ContainerBackend,
    batch: &mut Vec<(String, Bytes)>,
    moved: &mut HashMap<String, (String, Option<String>)>,
    out: &mut DefragNode,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let pieces: Vec<Bytes> = batch.iter().map(|(_, b)| b.clone()).collect();
    let (stored, offsets) = cb.write_container(&pieces).await?;
    for ((locator, piece), offset) in batch.drain(..).zip(offsets) {
        moved.insert(locator, (format!("{}@{offset}+{}", stored.locator, piece.len()), stored.hint.clone()));
    }
    out.after += 1;
    Ok(())
}

/// Shuffles in place (Fisher-Yates with OS randomness): containers are packed
/// in a random order, so pieces of one file do not stay together.
fn shuffle<T>(items: &mut [T]) -> Result<()> {
    for i in (1..items.len()).rev() {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
        let j = (u64::from_le_bytes(b) % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
    Ok(())
}

/// What working through the deletion queue did.
#[derive(Debug, Default, Clone, Serialize)]
pub struct PurgeReport {
    pub delete: DeleteReport,
    /// fragments still queued afterwards (failed or skipped)
    pub left: usize,
    /// queued fragments of nodes left out (down or not configured), per node
    pub skipped: BTreeMap<String, usize>,
}

/// What a deletion did on every node.
#[derive(Debug, Default, Clone, Serialize)]
pub struct DeleteReport {
    pub elapsed_ms: u128,
    pub failed: usize,
    pub nodes: BTreeMap<String, NodeTransfer>,
}

/// Live counters of one deletion.
struct DeleteLive {
    progress: Option<ProgressFn>,
    started: std::time::Instant,
    total: u32,
    done: std::sync::atomic::AtomicU32,
    nodes: std::sync::Mutex<BTreeMap<String, NodeTransfer>>,
}

impl DeleteLive {
    fn new(progress: Option<ProgressFn>, nodes: &NodeMap, shards: &[ShardInfo]) -> Self {
        let mut map: BTreeMap<String, NodeTransfer> = BTreeMap::new();
        for sh in shards {
            let e = map.entry(sh.node.clone()).or_insert_with(|| NodeTransfer {
                planned: Some(0),
                streams: nodes.get(&sh.node).map(|n| n.streams).unwrap_or(1),
                ..Default::default()
            });
            e.planned = e.planned.map(|p| p + 1);
        }
        let live = Self {
            progress,
            started: std::time::Instant::now(),
            total: shards.len() as u32,
            done: Default::default(),
            nodes: std::sync::Mutex::new(map),
        };
        if live.total > 0 {
            live.send();
        }
        live
    }

    fn deleted(&self, node: &str, ok: usize, failed: usize) {
        {
            let secs = self.started.elapsed().as_secs_f64().max(0.001);
            let mut nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = nodes.get_mut(node) {
                e.fragments += ok;
                e.failed += failed;
                // fragments per second so far; stays put once the node is done
                e.bps = Some((e.fragments + e.failed) as f64 / secs);
            }
        }
        self.done.fetch_add((ok + failed) as u32, std::sync::atomic::Ordering::Relaxed);
        self.send();
    }

    fn send(&self) {
        let Some(p) = &self.progress else { return };
        let nodes = self.nodes.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        p(Progress::Transfer(TransferState {
            kind: TransferKind::Delete,
            done: self.done.load(std::sync::atomic::Ordering::Relaxed),
            total: self.total,
            file_bytes: 0,
            elapsed_ms: self.started.elapsed().as_millis() as u64,
            nodes,
        }));
    }

    fn report(&self, failed: usize) -> DeleteReport {
        DeleteReport { elapsed_ms: self.started.elapsed().as_millis(), failed, nodes: self.nodes.lock().unwrap_or_else(|e| e.into_inner()).clone() }
    }
}

/// Runs `op` for every item with one queue per node: all nodes at once, each
/// with as many requests in flight as its stream limit (`streams`). One
/// shared window would fill up with the jobs of the slowest node and hold
/// the others up.
async fn per_node<I, T, F, Fut>(nodes: &NodeMap, items: Vec<(String, I)>, op: F) -> Vec<T>
where
    F: Fn(I) -> Fut,
    Fut: Future<Output = T>,
{
    per_node_with(nodes, items, |n| n.streams, op).await
}

/// Like [`per_node`], with the number of items in flight per node from `width`.
async fn per_node_with<I, T, F, Fut>(nodes: &NodeMap, items: Vec<(String, I)>, width: impl Fn(&Node) -> usize, op: F) -> Vec<T>
where
    F: Fn(I) -> Fut,
    Fut: Future<Output = T>,
{
    let mut queues: BTreeMap<String, Vec<I>> = BTreeMap::new();
    for (node, item) in items {
        queues.entry(node).or_default().push(item);
    }
    let op = &op;
    let workers = queues.into_iter().map(|(name, items)| {
        let width = nodes.get(&name).map(|n| width(n)).unwrap_or(1).max(1);
        stream::iter(items).map(op).buffer_unordered(width).collect::<Vec<T>>()
    });
    join_all(workers).await.into_iter().flatten().collect()
}

/// A quota with a size but no reported use (the host's `size` cap, FTP): what
/// MistARCs keeps there is the use, and the free space is at most what is
/// left of the size. A storage reporting its total must report its use too
/// (or this takes MistARCs' share for it).
fn with_catalog_use(mut q: crate::backend::Quota, ours: u64) -> crate::backend::Quota {
    if let (Some(total), None) = (q.total, q.used) {
        q.used = Some(ours);
        let left = total.saturating_sub(ours);
        q.free = Some(q.free.map_or(left, |f| f.min(left)));
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::Instant;

    /// A backend that answers after a delay and notes when each delete finished.
    struct Delayed {
        delay: Duration,
        streams: usize,
        done: Arc<Mutex<Vec<Instant>>>,
    }

    #[async_trait::async_trait]
    impl Backend for Delayed {
        fn kind(&self) -> &'static str {
            "delayed"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: self.streams, batch_delete: false }
        }
        async fn put(&self, key: &str, _data: Bytes) -> Result<String> {
            Ok(key.to_string())
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("not stored")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            tokio::time::sleep(self.delay).await;
            Ok(true)
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            tokio::time::sleep(self.delay).await;
            self.done.lock().unwrap().push(Instant::now());
            Ok(())
        }
    }

    /// A backend that knows its space, or one that never answers.
    struct Sized(Option<crate::backend::Quota>, bool);

    #[async_trait::async_trait]
    impl Backend for Sized {
        fn kind(&self) -> &'static str {
            "sized"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: 1, batch_delete: false }
        }
        async fn put(&self, key: &str, _data: Bytes) -> Result<String> {
            Ok(key.to_string())
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("not stored")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            Ok(false)
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            Ok(())
        }
        async fn quota(&self) -> Result<Option<crate::backend::Quota>> {
            if self.1 {
                std::future::pending::<()>().await;
            }
            Ok(self.0)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn quotas_are_asked_at_once_and_a_silent_storage_times_out() {
        use crate::backend::Quota;
        let q = Quota { total: Some(1000), used: Some(950), free: None, unlimited: false };
        let nodes: Vec<(String, Arc<dyn Backend>)> = vec![
            ("full".into(), Arc::new(Sized(Some(q), false))),
            ("unknown".into(), Arc::new(Sized(None, false))),
            ("silent".into(), Arc::new(Sized(None, true))),
        ];
        let e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), EngineOptions::default());
        let names: Vec<String> = ["full", "unknown", "silent"].map(String::from).to_vec();
        let got: HashMap<String, Result<Option<Quota>>> = e.quotas(&names, Duration::from_secs(15)).await.into_iter().collect();
        let full = got["full"].as_ref().unwrap().unwrap();
        assert_eq!((full.free_bytes(), full.used_share()), (Some(50), Some(0.95)));
        assert!(got["unknown"].as_ref().unwrap().is_none());
        assert!(format!("{:#}", got["silent"].as_ref().unwrap_err()).contains("no answer"));
    }

    #[test]
    fn a_sized_storage_counts_what_the_catalog_keeps() {
        use crate::backend::Quota;
        let ftp = Quota { total: Some(1000), ..Quota::default() };
        assert_eq!(with_catalog_use(ftp, 300), Quota { total: Some(1000), used: Some(300), free: Some(700), unlimited: false });
        let disk = Quota { total: Some(1000), free: Some(100), ..Quota::default() };
        assert_eq!(with_catalog_use(disk, 300).free, Some(100));
        let reported = Quota { total: Some(1000), used: Some(10), free: Some(990), unlimited: false };
        assert_eq!(with_catalog_use(reported, 300), reported);
    }

    /// A backend with batch deletion that notes the size of every batch.
    struct Batching {
        streams: usize,
        batches: Arc<Mutex<Vec<usize>>>,
    }

    #[async_trait::async_trait]
    impl Backend for Batching {
        fn kind(&self) -> &'static str {
            "batching"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: self.streams, batch_delete: true }
        }
        async fn put(&self, key: &str, _data: Bytes) -> Result<String> {
            Ok(key.to_string())
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("not stored")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            Ok(true)
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            panic!("single delete although the backend deletes in batches")
        }
        async fn delete_many(&self, locators: &[Target]) -> Vec<(String, String)> {
            self.batches.lock().unwrap().push(locators.len());
            Vec::new()
        }
    }

    async fn batches_for(count: usize, streams: usize) -> Vec<usize> {
        let batches = Arc::new(Mutex::new(Vec::new()));
        let node = Node::new("b", Arc::new(Batching { streams, batches: batches.clone() }));
        let nodes: NodeMap = Arc::new(BTreeMap::from([("b".to_string(), Arc::new(node))]));
        let shards = (0..count).map(|i| ShardInfo { index: 0, node: "b".into(), locator: format!("l{i}"), hash: String::new(), hint: None }).collect();
        assert_eq!(delete_shards(&nodes, shards, None).await, 0);
        let mut b = batches.lock().unwrap().clone();
        b.sort_unstable_by(|x, y| y.cmp(x));
        b
    }

    #[tokio::test]
    async fn deletion_in_batches_per_node() {
        // one connection: batches of at most 100
        assert_eq!(batches_for(250, 1).await, [100, 100, 50]);
        // four connections: every connection gets a share
        assert_eq!(batches_for(10, 4).await, [3, 3, 3, 1]);
        assert_eq!(batches_for(1000, 4).await, [100; 10]);
    }

    /// Stores in memory, answers each put after a delay, notes when the last put ended.
    struct Store {
        delay: Duration,
        streams: usize,
        data: Mutex<HashMap<String, Bytes>>,
        last_put: Mutex<Option<Instant>>,
    }

    impl Store {
        fn new(delay_ms: u64, streams: usize) -> Arc<Self> {
            Arc::new(Self { delay: Duration::from_millis(delay_ms), streams, data: Mutex::default(), last_put: Mutex::default() })
        }
    }

    #[async_trait::async_trait]
    impl Backend for Store {
        fn kind(&self) -> &'static str {
            "store"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: true, max_concurrency: self.streams, batch_delete: false }
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            tokio::time::sleep(self.delay).await;
            self.data.lock().unwrap().insert(key.to_string(), data);
            *self.last_put.lock().unwrap() = Some(Instant::now());
            Ok(key.to_string())
        }
        async fn get(&self, locator: &str) -> Result<Bytes> {
            self.data.lock().unwrap().get(locator).cloned().context("not stored")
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

    fn engine_with(stores: &[(&str, Arc<Store>)], ram_budget: usize) -> Engine {
        let nodes = stores.iter().map(|(n, s)| (n.to_string(), s.clone() as Arc<dyn Backend>)).collect();
        let catalog = Catalog::memory(random_key(), Default::default());
        let options = EngineOptions { segment_size: 64 * 1024, ram_budget, probe_min_segments: 1000, ..Default::default() };
        let mut e = Engine::new(nodes, catalog, options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        e
    }

    fn temp_file(name: &str, len: usize) -> (PathBuf, Vec<u8>) {
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let path = std::env::temp_dir().join(format!("mistarcs-test-{name}-{}", Uuid::new_v4()));
        std::fs::write(&path, &data).unwrap();
        (path, data)
    }

    /// A storage that keeps what it gets in the order it got it.
    #[derive(Default)]
    struct Recorder(Mutex<Vec<Bytes>>);

    #[async_trait::async_trait]
    impl Backend for Recorder {
        fn kind(&self) -> &'static str {
            "recorder"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: 1, batch_delete: false }
        }
        async fn put(&self, _key: &str, data: Bytes) -> Result<String> {
            let mut v = self.0.lock().unwrap();
            v.push(data);
            Ok((v.len() - 1).to_string())
        }
        async fn get(&self, locator: &str) -> Result<Bytes> {
            let i: usize = locator.parse()?;
            self.0.lock().unwrap().get(i).cloned().context("not stored")
        }
        async fn exists(&self, locator: &str) -> Result<bool> {
            Ok(locator.parse::<usize>().is_ok_and(|i| i < self.0.lock().unwrap().len()))
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn with_mixed_order_segments_are_stored_in_a_random_order() {
        let recorders: Vec<Arc<Recorder>> = (0..2).map(|_| Arc::new(Recorder::default())).collect();
        let nodes: Vec<(String, Arc<dyn Backend>)> = recorders.iter().enumerate().map(|(i, r)| (format!("n{i}"), r.clone() as Arc<dyn Backend>)).collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, mix_order: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        let keys = Arc::new(Keys::from_master(random_key()));
        e.set_keys(keys.clone());
        let names: Vec<String> = vec!["n0".into(), "n1".into()];
        let (path, data) = temp_file("mixed", 24 * 64 * 1024);
        e.put_file(&path, "/m.bin", &names, 1, false).await.unwrap();
        // the segment of every stored object, in the order they arrived
        let order: Vec<u32> = recorders[0]
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|raw| crate::format::parse_fragment(&keys.header, raw).unwrap().0.segment_index)
            .collect();
        assert_eq!(order.len(), 24);
        assert_ne!(order, (0..24).collect::<Vec<u32>>(), "not in file order");
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/m.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }

    #[tokio::test]
    async fn segments_in_default_containers_stay_a_power_of_two() {
        use crate::container::{ContainerBackend, DEFAULT_CAPACITY};
        for (k, n, expected) in [(1usize, 2usize, 2 * 1024 * 1024u64), (2, 4, 4 * 1024 * 1024), (4, 6, 4 * 1024 * 1024)] {
            let stores: Vec<Arc<Store>> = (0..n).map(|_| Store::new(0, 4)).collect();
            let nodes: Vec<(String, Arc<dyn Backend>)> = stores
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, DEFAULT_CAPACITY)) as Arc<dyn Backend>))
                .collect();
            let options = EngineOptions { probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
            let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
            e.set_keys(Arc::new(Keys::from_master(random_key())));
            let names: Vec<String> = (0..n).map(|i| format!("n{i}")).collect();
            let (p, data) = temp_file("pow2", 9 * 1024 * 1024 + 123);
            e.put_file(&p, "/f", &names, k, false).await.unwrap();
            let m = e.catalog.get("/f").unwrap();
            assert_eq!(m.segments[0].len as u64, expected, "k = {k}");
            assert!(crate::download::segments_fit(&m), "k = {k}: the file hash comes from pieces");
            let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
            e.get_file("/f", &out).await.unwrap();
            assert_eq!(std::fs::read(&out).unwrap(), data);
            let _ = std::fs::remove_file(&out);
            // every container is written at full size
            assert!(stores[0].data.lock().unwrap().values().all(|d| d.len() == DEFAULT_CAPACITY));
        }
    }

    #[tokio::test]
    async fn decoy_containers_are_mixed_in_known_and_retired_when_chaff_is_off() {
        use crate::container::ContainerBackend;
        let stores: Vec<Arc<Store>> = (0..2).map(|_| Store::new(0, 4)).collect();
        let capacity = 256 * 1024;
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity)) as Arc<dyn Backend>))
            .collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        e.catalog.tree_mut().settings.chaff = 50;
        let names: Vec<String> = vec!["n0".into(), "n1".into()];

        let (pa, da) = temp_file("chaff-a", 16 * 64 * 1024);
        e.put_file(&pa, "/a", &names, 1, false).await.unwrap();
        let live = e.container_use("n0").len();
        let decoys = e.catalog.tree().chaff()["n0"].len();
        assert!(decoys >= 1 && decoys <= live.div_ceil(2), "{decoys} decoys for {live} containers");
        let objects = stores[0].data.lock().unwrap().clone();
        assert_eq!(objects.len(), live + decoys, "decoys lie on the storage next to the data");
        assert!(objects.values().all(|d| d.len() == capacity), "decoys have the container size");
        let names_all: Vec<String> = vec!["n0".into(), "n1".into()];
        assert!(e.orphans(&names_all, &HashSet::new()).await.iter().all(|o| o.orphans.is_empty()), "decoys are no orphans");

        // chaff off: the next upload retires them
        e.catalog.tree_mut().settings.chaff = 0;
        let (pb, db) = temp_file("chaff-b", 64 * 1024);
        e.put_file(&pb, "/b", &names, 1, false).await.unwrap();
        e.purge(&HashSet::new(), None).await;
        assert!(e.catalog.tree().chaff().is_empty());
        assert_eq!(stores[0].data.lock().unwrap().len(), e.container_use("n0").len(), "only data containers are left");
        for (path, data) in [("/a", &da), ("/b", &db)] {
            let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
            e.get_file(path, &out).await.unwrap();
            assert_eq!(&std::fs::read(&out).unwrap(), data);
        }
    }

    #[tokio::test]
    async fn plaintext_work_handed_out_gives_the_same_file_back() {
        let stores: Vec<Arc<Store>> = (0..3).map(|_| Store::new(0, 4)).collect();
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores.iter().enumerate().map(|(i, s)| (format!("n{i}"), s.clone() as Arc<dyn Backend>)).collect();
        // segments larger than the buffer are cut down to it
        let options = EngineOptions { segment_size: 256 * 1024, probe_min_segments: 1000, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        e.set_plain_work(Arc::new(crate::plain::InProcess { buffer: 64 * 1024 }));
        let names: Vec<String> = vec!["n0".into(), "n1".into(), "n2".into()];
        for size in [0usize, 1, 64 * 1024, 300 * 1024 + 17] {
            let (path, data) = temp_file(&format!("plain{size}"), size);
            let (m, _) = e.put_file(&path, &format!("/p{size}"), &names, 2, false).await.unwrap();
            assert!(m.segments.iter().all(|s| s.len as usize <= 64 * 1024), "segments fit the buffer");
            let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
            e.get_file(&format!("/p{size}"), &out).await.unwrap();
            assert_eq!(std::fs::read(&out).unwrap(), data, "{size} bytes back byte-identical");
            let _ = std::fs::remove_file(&out);
        }
    }

    #[tokio::test]
    async fn reserve_containers_are_never_removed_and_belong_to_the_vault() {
        use crate::container::ContainerBackend;
        let stores: Vec<Arc<Store>> = (0..2).map(|_| Store::new(0, 4)).collect();
        let capacity = 256 * 1024;
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity)) as Arc<dyn Backend>))
            .collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        // what a real database keeps there: objects this (decoy) catalog does not know
        let mut reserve = BTreeMap::new();
        for (i, s) in stores.iter().enumerate() {
            let name = format!("real-container-{i}");
            s.data.lock().unwrap().insert(name.clone(), Bytes::from(vec![0u8; capacity]));
            reserve.insert(format!("n{i}"), BTreeMap::from([(name, None)]));
        }
        e.catalog.tree_mut().set_reserve(reserve);
        let names: Vec<String> = vec!["n0".into(), "n1".into()];

        // an upload with decoy containers off trims decoy containers, never the reserve
        let (pa, da) = temp_file("reserve-a", 3 * 64 * 1024);
        e.put_file(&pa, "/a", &names, 1, false).await.unwrap();
        e.purge(&HashSet::new(), None).await;
        assert!(e.orphans(&names, &HashSet::new()).await.iter().all(|o| o.orphans.is_empty()), "reserve containers are known, not orphans");
        assert!(e.defrag(None).await.unwrap().is_empty(), "nothing to pack: reserve containers count as full");
        e.delete_file("/a").await.unwrap();
        e.purge(&HashSet::new(), None).await;
        for (i, s) in stores.iter().enumerate() {
            assert!(s.data.lock().unwrap().contains_key(&format!("real-container-{i}")), "the reserve is still on n{i}");
        }
        // and it counts as space the vault uses
        assert_eq!(e.catalog.tree().objects()["n0"].len(), 1);
        drop(da);
    }

    #[tokio::test]
    async fn a_storage_with_one_connection_still_gets_full_containers() {
        use crate::container::ContainerBackend;
        // one upload at a time and slow: a store returns only once its
        // container is written, so with one fragment in flight every
        // fragment used to get a container of its own
        let stores: Vec<Arc<Store>> = (0..2).map(|_| Store::new(150, 1)).collect();
        let capacity = 256 * 1024;
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity)) as Arc<dyn Backend>))
            .collect();
        let options = EngineOptions { segment_size: 32 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        let names: Vec<String> = vec!["n0".into(), "n1".into()];
        // 12 segments of 32 KiB: one fragment each per node, all fit into 2 containers
        let (path, data) = temp_file("one-stream", 12 * 32 * 1024);
        e.put_file(&path, "/f", &names, 1, false).await.unwrap();
        for s in &stores {
            let objects = s.data.lock().unwrap().len();
            assert!(objects <= 2, "{objects} containers for 12 fragments of 32 KiB on a storage with one connection");
        }
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/f", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }

    #[tokio::test]
    async fn moving_out_of_a_container_frees_it_once_nothing_lies_in_it() {
        use crate::container::ContainerBackend;
        let stores: Vec<Arc<Store>> = (0..3).map(|_| Store::new(0, 4)).collect();
        let capacity = 256 * 1024;
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity)) as Arc<dyn Backend>))
            .collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        let names: Vec<String> = vec!["n0".into(), "n1".into()];
        // two small files share one container on each storage
        let (pa, da) = temp_file("move-a", 60 * 1024);
        let (pb, db) = temp_file("move-b", 60 * 1024 + 7);
        e.put_file(&pa, "/a", &names, 1, false).await.unwrap();
        e.put_file(&pb, "/b", &names, 1, false).await.unwrap();
        e.purge(&HashSet::new(), None).await; // the container /b filled up is replaced
        assert_eq!(stores[0].data.lock().unwrap().len(), 1, "one shared container on n0");

        // /a moves away: /b still lies in the container, so it stays
        let r = e.move_fragments("n0", "n2", "/a", false).await.unwrap();
        assert!(r.failed.is_empty() && r.done > 0, "{r:?}");
        e.purge(&HashSet::new(), None).await;
        assert_eq!(stores[0].data.lock().unwrap().len(), 1, "the container still holds /b");

        // /b follows: now nothing lies in it and it goes
        e.move_fragments("n0", "n2", "/", false).await.unwrap();
        let left = e.purge(&HashSet::new(), None).await;
        assert_eq!(left.left, 0);
        assert!(stores[0].data.lock().unwrap().is_empty(), "the old container is gone");
        for (path, data) in [("/a", &da), ("/b", &db)] {
            let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
            e.get_file(path, &out).await.unwrap();
            assert_eq!(&std::fs::read(&out).unwrap(), data);
        }
    }

    #[tokio::test]
    async fn files_in_containers_round_trip_and_their_containers_go_with_them() {
        use crate::container::ContainerBackend;
        let stores: Vec<Arc<Store>> = (0..3).map(|_| Store::new(0, 4)).collect();
        let capacity = 256 * 1024;
        let wrapped: Vec<Arc<ContainerBackend>> = stores.iter().map(|s| Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity))).collect();
        let nodes: Vec<(String, Arc<dyn Backend>)> =
            wrapped.iter().enumerate().map(|(i, w)| (format!("n{i}"), w.clone() as Arc<dyn Backend>)).collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        let keys = Arc::new(Keys::from_master(random_key()));
        e.set_keys(keys.clone());
        let names: Vec<String> = (0..3).map(|i| format!("n{i}")).collect();

        let (path, data) = temp_file("containers", 5 * 64 * 1024 + 1000);
        let (m, _) = e.put_file(&path, "/c.bin", &names, 2, false).await.unwrap();
        // every object on a storage has the container size, and fragments share them
        for s in &stores {
            let objects = s.data.lock().unwrap();
            assert!(objects.values().all(|d| d.len() == capacity), "uniform size");
            assert!(objects.len() < m.segments.len(), "{} containers for {} segments", objects.len(), m.segments.len());
        }
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/c.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
        assert!(e.check_file("/c.bin", true).await.unwrap().problems.is_empty(), "deep check through containers");

        // the data key is not in the fragment headers (privacy mode)
        let sh = &m.segments[0].shards[0];
        let raw = wrapped[0].get(&sh.locator).await.unwrap();
        let (header, _) = crate::format::parse_fragment(&keys.header, &raw).unwrap();
        assert_eq!(header.wrapped_dek, [0; WRAPPED_KEY_LEN]);

        // deleting the file: its containers go, nothing is left
        assert_eq!(e.delete_file("/c.bin").await.unwrap(), 0);
        for s in &stores {
            assert!(s.data.lock().unwrap().is_empty(), "containers deleted");
        }
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    #[tokio::test]
    async fn small_files_fill_containers_and_defrag_packs_them() {
        use crate::container::ContainerBackend;
        let stores: Vec<Arc<Store>> = (0..2).map(|_| Store::new(0, 4)).collect();
        let capacity = 256 * 1024;
        let nodes: Vec<(String, Arc<dyn Backend>)> = stores
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("n{i}"), Arc::new(ContainerBackend::new(s.clone() as Arc<dyn Backend>, capacity)) as Arc<dyn Backend>))
            .collect();
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, keys_only_in_catalog: true, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        let names: Vec<String> = vec!["n0".into(), "n1".into()];

        // 16 files of ~60 KiB, one after the other: each fills the containers
        // there are (a full copy per node with k = 1, four fit into one)
        let mut files = Vec::new();
        for i in 0..16 {
            let (path, data) = temp_file(&format!("fill{i}"), 60 * 1024 + i * 10);
            e.put_file(&path, &format!("/f{i}"), &names, 1, false).await.unwrap();
            files.push((path, data));
        }
        for s in &stores {
            let objects = s.data.lock().unwrap();
            assert_eq!(objects.len(), 4, "16 files in 4 containers, not 16");
            assert!(objects.values().all(|d| d.len() == capacity));
        }
        let stats = e.container_stats();
        assert_eq!(stats["n0"].containers, 4);
        assert!(!stats["n0"].suggests_defrag(), "full containers: nothing to suggest");

        // remove three files of every container: four containers, each a quarter full
        for i in (0..16).filter(|i| i % 4 != 0) {
            e.delete_file(&format!("/f{i}")).await.unwrap();
        }
        let stats = e.container_stats();
        assert_eq!((stats["n0"].containers, stats["n0"].needed(), stats["n0"].saveable()), (4, 1, 3));
        assert!(stats["n0"].fill() < 0.3 && stats["n0"].suggests_defrag(), "{:?}", stats["n0"]);

        // defrag: one container per node, every file still readable, the old ones go;
        // both nodes at once, every container read is reported
        let ticks: Arc<Mutex<Vec<(u32, u32)>>> = Arc::default();
        let seen = ticks.clone();
        e.set_progress(Arc::new(move |p| {
            if let Progress::Task { what: "defrag: container", done, total } = p {
                seen.lock().unwrap().push((done, total));
            }
        }));
        let report = e.defrag(None).await.unwrap();
        let ticks = ticks.lock().unwrap().clone();
        assert_eq!(ticks.first(), Some(&(0, 8)), "8 containers to read on two nodes: {ticks:?}");
        assert_eq!(ticks.iter().map(|(d, _)| *d).max(), Some(8), "{ticks:?}");
        assert_eq!(report.len(), 2);
        assert!(report.iter().all(|r| r.before == 4 && r.after == 1 && r.unreadable == 0), "{report:?}");
        e.purge(&HashSet::new(), None).await;
        for s in &stores {
            assert_eq!(s.data.lock().unwrap().len(), 1, "one container left");
        }
        assert_eq!(e.container_stats()["n0"].containers, 1);
        for i in (0..16).filter(|i| i % 4 == 0) {
            let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
            e.get_file(&format!("/f{i}"), &out).await.unwrap();
            assert_eq!(std::fs::read(&out).unwrap(), files[i].1, "file {i} after defrag");
            let _ = std::fs::remove_file(&out);
        }
        assert!(e.defrag(None).await.unwrap().is_empty(), "nothing left to pack");
        for (path, _) in files {
            let _ = std::fs::remove_file(&path);
        }
    }

    #[tokio::test]
    async fn uploads_do_not_wait_for_the_slowest_storage() {
        let (slow, fast1, fast2) = (Store::new(15, 1), Store::new(0, 4), Store::new(0, 4));
        let mut e = engine_with(&[("slow", slow.clone()), ("fast1", fast1.clone()), ("fast2", fast2.clone())], 512 << 20);
        let (path, data) = temp_file("independent", 40 * 64 * 1024 - 1000);
        let started = Instant::now();
        let names: Vec<String> = ["slow", "fast1", "fast2"].iter().map(|s| s.to_string()).collect();
        let (m, report) = e.put_file(&path, "/f.bin", &names, 2, false).await.unwrap();
        let fast_end = fast1.last_put.lock().unwrap().unwrap().max(fast2.last_put.lock().unwrap().unwrap()) - started;
        let slow_end = slow.last_put.lock().unwrap().unwrap() - started;
        // 40 segments: the slow storage needs 40 x 15 ms one after the other;
        // segment by segment the fast ones finished only shortly before it
        assert!(fast_end * 3 < slow_end, "fast storages done after {fast_end:?}, slow after {slow_end:?}");
        assert_eq!(m.segments.len(), 40);
        assert!(m.segments.iter().all(|s| s.shards.len() == 3 && s.shards.iter().enumerate().all(|(i, sh)| sh.index as usize == i)));
        assert_eq!(report.nodes["slow"].fragments, 40);
        // and the file comes back bit-identical
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/f.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    /// Stores in memory and hands out a hint per object; notes the hints it gets back.
    struct Hinting {
        inner: Arc<Store>,
        seen: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Backend for Hinting {
        fn kind(&self) -> &'static str {
            "hinting"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            self.inner.capabilities()
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            self.inner.put(key, data).await
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("asked without the hint")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            bail!("asked without the hint")
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            bail!("asked without the hint")
        }
        async fn put_hinted(&self, key: &str, data: Bytes) -> Result<Stored> {
            Ok(Stored { locator: self.inner.put(key, data).await?, hint: Some(format!("id-{key}")) })
        }
        async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
            self.seen.lock().unwrap().push(format!("get {}", hint.context("no hint")?));
            self.inner.get(locator).await
        }
        async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
            self.seen.lock().unwrap().push(format!("exists {}", hint.context("no hint")?));
            self.inner.exists(locator).await
        }
        async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
            self.seen.lock().unwrap().push(format!("delete {}", hint.context("no hint")?));
            self.inner.delete(locator).await
        }
    }

    #[tokio::test]
    async fn hints_travel_with_the_fragments() {
        let h = Arc::new(Hinting { inner: Store::new(0, 2), seen: Mutex::default() });
        let nodes: Vec<(String, Arc<dyn Backend>)> =
            vec![("h".into(), h.clone()), ("a".into(), Store::new(0, 2) as Arc<dyn Backend>), ("b".into(), Store::new(0, 2) as Arc<dyn Backend>)];
        let catalog = Catalog::memory(random_key(), Default::default());
        let mut e = Engine::new(nodes, catalog, EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, ..Default::default() });
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        let (path, data) = temp_file("hints", 3 * 64 * 1024);
        let names: Vec<String> = ["h", "a", "b"].iter().map(|s| s.to_string()).collect();
        let (m, _) = e.put_file(&path, "/h.bin", &names, 2, false).await.unwrap();
        let on_h: Vec<&ShardInfo> = m.segments.iter().flat_map(|s| s.shards.iter()).filter(|sh| sh.node == "h").collect();
        assert_eq!(on_h.len(), 3);
        assert!(on_h.iter().all(|sh| sh.hint.as_deref() == Some(format!("id-{}", sh.locator).as_str())), "the hint is kept in the catalog");
        assert!(m.segments.iter().flat_map(|s| s.shards.iter()).filter(|sh| sh.node != "h").all(|sh| sh.hint.is_none()));
        // the catalog keeps the hint; health, download and delete hand it back
        assert!(e.check_file("/h.bin", false).await.unwrap().problems.is_empty());
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/h.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
        e.delete_file("/h.bin").await.unwrap();
        let seen = h.seen.lock().unwrap();
        for what in ["exists", "delete"] {
            assert_eq!(seen.iter().filter(|s| s.starts_with(what)).count(), 3, "{what}: {seen:?}");
        }
        assert!(seen.iter().all(|s| s.split(' ').nth(1).is_some_and(|h| h.starts_with("id-"))));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    #[tokio::test]
    async fn a_tiny_ram_budget_reads_segments_again() {
        let stores = [("a", Store::new(3, 1)), ("b", Store::new(0, 2)), ("c", Store::new(0, 2))];
        let mut e = engine_with(&stores, 1);
        let (path, data) = temp_file("budget", 10 * 64 * 1024 + 7);
        let names: Vec<String> = ["a", "b", "c"].iter().map(|s| s.to_string()).collect();
        e.put_file(&path, "/g.bin", &names, 2, false).await.unwrap();
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/g.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data, "segments encoded twice are identical");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn a_changed_file_is_noticed() {
        let (path, _) = temp_file("changed", 3 * 1000);
        let file = std::fs::File::open(&path).unwrap();
        let plan = UploadPlan::make(&file, 3000, 1000, 3).unwrap();
        drop(file);
        let mut changed = std::fs::read(&path).unwrap();
        changed[1500] ^= 0xff;
        std::fs::write(&path, &changed).unwrap();
        let ctx = Arc::new(FileCtx {
            file_id: Uuid::new_v4(),
            segment_count: 3,
            file_size: 3000,
            k: 1,
            n: 2,
            dek: random_key(),
            wrapped_dek: [0; WRAPPED_KEY_LEN],
            header_key: random_key(),
        });
        let source = UploadSource::new(Arc::new(std::fs::File::open(&path).unwrap()), ctx, plan, 1000, 1 << 20, None);
        assert!(source.encode(0).is_ok());
        assert!(format!("{:#}", source.encode(1).err().unwrap()).contains("changed during the upload"));
        drop(source);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn deletion_counts_every_fragment_of_single_deleting_nodes() {
        let done = Arc::new(Mutex::new(Vec::new()));
        let node = Node::new("one", Arc::new(Delayed { delay: Duration::from_millis(1), streams: 2, done: done.clone() }));
        let nodes: NodeMap = Arc::new(BTreeMap::from([("one".to_string(), Arc::new(node))]));
        let shards: Vec<ShardInfo> = (0..12).map(|i| ShardInfo { index: 0, node: "one".into(), locator: format!("l{i}"), hash: String::new(), hint: None }).collect();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let progress: ProgressFn = Arc::new(move |p| {
            if let Progress::Transfer(t) = p {
                s2.lock().unwrap().push(t.done);
            }
        });
        let live = DeleteLive::new(Some(progress), &nodes, &shards);
        assert_eq!(delete_shards(&nodes, shards, Some(&live)).await, 0);
        let r = live.report(0);
        assert_eq!((r.nodes["one"].fragments, r.nodes["one"].planned, r.nodes["one"].streams), (12, Some(12), 2));
        // no batch deletion: one update per fragment (plus the start), no jumps
        let seen = seen.lock().unwrap();
        assert_eq!(*seen, (0..=12).collect::<Vec<u32>>());
        assert_eq!(done.lock().unwrap().len(), 12);
    }

    /// A storage that takes `room` objects and then reports that it is full.
    struct Filling {
        inner: Arc<Store>,
        room: usize,
    }

    #[async_trait::async_trait]
    impl Backend for Filling {
        fn kind(&self) -> &'static str {
            "filling"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: true, max_concurrency: 1, batch_delete: false }
        }
        async fn put(&self, key: &str, data: Bytes) -> Result<String> {
            if self.inner.data.lock().unwrap().len() >= self.room {
                return Err(crate::backend::StorageFull("filling: no room left".into()).into());
            }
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
    }

    fn filling_engine() -> (Engine, Vec<Arc<Store>>) {
        let stores: Vec<Arc<Store>> = (0..4).map(|_| Store::new(0, 1)).collect();
        let mut nodes: Vec<(String, Arc<dyn Backend>)> = vec![("n0".into(), Arc::new(Filling { inner: stores[0].clone(), room: 2 }))];
        for (i, s) in stores.iter().enumerate().skip(1) {
            nodes.push((format!("n{i}"), s.clone() as Arc<dyn Backend>));
        }
        let options = EngineOptions { segment_size: 64 * 1024, probe_min_segments: 1000, ..Default::default() };
        let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
        e.set_keys(Arc::new(Keys::from_master(random_key())));
        (e, stores)
    }

    #[tokio::test]
    async fn a_storage_that_runs_full_hands_its_fragments_to_a_spare() {
        let (mut e, stores) = filling_engine();
        e.set_spares(vec!["n3".into()]);
        let names: Vec<String> = (0..3).map(|i| format!("n{i}")).collect();
        let (path, data) = temp_file("full-spare", 5 * 64 * 1024 + 10);
        let (m, report) = e.put_file(&path, "/f.bin", &names, 2, false).await.unwrap();
        assert_eq!(report.redirected, vec![("n0".to_string(), "n3".to_string())]);
        let on = |n: &str| m.segments.iter().flat_map(|s| &s.shards).filter(|sh| sh.node == n).count();
        assert_eq!(on("n0"), 2, "n0 took what fitted");
        assert_eq!(on("n3"), m.segments.len() - 2, "the spare took the rest of its shard");
        assert_eq!(stores[3].data.lock().unwrap().len(), m.segments.len() - 2);
        let out = std::env::temp_dir().join(format!("mistarcs-test-out-{}", Uuid::new_v4()));
        e.get_file("/f.bin", &out).await.unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }

    #[tokio::test]
    async fn without_a_storage_that_may_take_it_the_upload_is_rolled_back() {
        let (mut e, stores) = filling_engine();
        // no spares, and every other storage already holds n - k = 1 fragment of each segment
        e.set_spares(Vec::new());
        let names: Vec<String> = (0..3).map(|i| format!("n{i}")).collect();
        let (path, _) = temp_file("full-none", 5 * 64 * 1024 + 10);
        let err = e.put_file(&path, "/f.bin", &names, 2, false).await.unwrap_err();
        assert!(crate::backend::is_full(&err), "{err:#}");
        assert!(format!("{err:#}").contains("no other storage"), "{err:#}");
        assert!(stores.iter().all(|s| s.data.lock().unwrap().is_empty()), "everything uploaded was removed");
        assert!(!e.catalog.contains("/f.bin"));
    }

    /// A node that refuses every connection and counts how often it is asked.
    struct Refusing {
        asked: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Backend for Refusing {
        fn kind(&self) -> &'static str {
            "refusing"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: 2, batch_delete: false }
        }
        async fn put(&self, _key: &str, _data: Bytes) -> Result<String> {
            bail!("connection refused")
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            bail!("connection refused")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            bail!("connection refused")
        }
        async fn delete(&self, _locator: &str) -> Result<()> {
            bail!("connection refused")
        }
    }

    fn manifest_on(node: &str, path: &str, segments: u32) -> FileManifest {
        FileManifest {
            file_id: Uuid::new_v4(),
            path: path.into(),
            size: 1,
            hash: String::new(),
            k: 1,
            n: 1,
            segment_size: 1,
            dek: String::new(),
            created_unix: 1,
            segments: (0..segments)
                .map(|index| SegmentInfo {
                    index,
                    len: 1,
                    shard_len: 1,
                    shards: vec![ShardInfo { index: 0, node: node.into(), locator: format!("l{index}"), hash: String::new(), hint: None }],
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn a_dead_node_is_not_asked_again() {
        let dead = Arc::new(Refusing { asked: AtomicUsize::new(0) });
        let mut catalog = Catalog::memory(random_key(), Default::default());
        catalog.put(manifest_on("dead", "/a", 40)).unwrap();
        catalog.put(manifest_on("dead", "/b", 40)).unwrap();
        let e = Engine::new(vec![("dead".into(), dead.clone() as Arc<dyn Backend>)], catalog, EngineOptions::default());
        let a = e.check_file("/a", false).await.unwrap();
        assert_eq!(a.problems.len(), 40);
        assert!(a.problems.iter().all(|p| matches!(&p.state, ShardState::Unreachable(m) if m.contains("connection refused"))));
        let asked_a = dead.asked.load(std::sync::atomic::Ordering::SeqCst);
        // two failures (retried each) and the requests already in flight, not 40 x 3
        assert!(asked_a <= 3 * (DEAD_AFTER as usize + 2), "asked {asked_a} times");
        // the next file in the same command: not asked at all
        e.check_file("/b", false).await.unwrap();
        assert_eq!(dead.asked.load(std::sync::atomic::Ordering::SeqCst), asked_a);
        let states = e.node_states();
        assert_eq!(states.down.len(), 1);
        assert!(states.answered.is_empty());
        // known down from the start: never asked
        let fresh = Arc::new(Refusing { asked: AtomicUsize::new(0) });
        let mut catalog = Catalog::memory(random_key(), Default::default());
        catalog.put(manifest_on("dead", "/c", 10)).unwrap();
        let e = Engine::new(vec![("dead".into(), fresh.clone() as Arc<dyn Backend>)], catalog, EngineOptions::default());
        e.set_down(&[("dead".into(), "down since 21:03".into())]);
        let c = e.check_file("/c", false).await.unwrap();
        assert_eq!(fresh.asked.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(c.problems.iter().all(|p| matches!(&p.state, ShardState::Unreachable(m) if m.contains("21:03"))));
    }

    /// A node that can be switched off; records what it deleted.
    struct Switchable {
        off: std::sync::atomic::AtomicBool,
        deleted: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Backend for Switchable {
        fn kind(&self) -> &'static str {
            "switchable"
        }
        fn capabilities(&self) -> crate::backend::Capabilities {
            crate::backend::Capabilities { max_object_size: None, can_list: false, max_concurrency: 2, batch_delete: false }
        }
        async fn put(&self, _key: &str, _data: Bytes) -> Result<String> {
            bail!("not used")
        }
        async fn get(&self, _locator: &str) -> Result<Bytes> {
            bail!("not used")
        }
        async fn exists(&self, _locator: &str) -> Result<bool> {
            bail!("not used")
        }
        async fn delete(&self, locator: &str) -> Result<()> {
            if self.off.load(std::sync::atomic::Ordering::SeqCst) {
                bail!("connection refused");
            }
            self.deleted.lock().unwrap().push(locator.to_string());
            Ok(())
        }
    }

    #[tokio::test]
    async fn fragments_on_an_unreachable_node_stay_queued_until_it_answers() {
        let switch = |off: bool| Arc::new(Switchable { off: std::sync::atomic::AtomicBool::new(off), deleted: Mutex::default() });
        let (up, flaky) = (switch(false), switch(true));
        // one file with a fragment on each node in every segment
        let mut m = manifest_on("up", "/a", 3);
        for seg in &mut m.segments {
            seg.shards.push(ShardInfo { index: 1, node: "flaky".into(), locator: format!("f{}", seg.index), hash: String::new(), hint: Some("id".into()) });
        }
        let mut catalog = Catalog::memory(random_key(), Default::default());
        catalog.put(m).unwrap();
        // another file with fragments of its own (stored objects are never shared between files)
        let mut b = manifest_on("up", "/b", 2);
        for seg in &mut b.segments {
            seg.shards[0].locator = format!("b{}", seg.index);
        }
        catalog.put(b).unwrap();
        let nodes: Vec<(String, Arc<dyn Backend>)> = vec![("up".into(), up.clone()), ("flaky".into(), flaky.clone())];
        let mut e = Engine::new(nodes, catalog, EngineOptions::default());

        // the file is gone at once; what the unreachable node holds stays queued
        assert_eq!(e.delete_file("/a").await.unwrap(), 3);
        assert!(e.catalog.get("/a").is_none());
        assert_eq!(up.deleted.lock().unwrap().len(), 3);
        let q = e.catalog.tree().pending();
        assert_eq!(q.keys().collect::<Vec<_>>(), vec!["flaky"]);
        assert_eq!(q["flaky"]["f0"].hint.as_deref(), Some("id"), "the hint is kept for the later deletion");

        // known down: left out, not asked
        let r = e.purge(&HashSet::from(["flaky".to_string()]), None).await;
        assert_eq!((r.left, r.skipped.get("flaky").copied(), r.delete.failed), (3, Some(3), 0));

        // still unreachable: tried, still queued
        let r = e.purge(&HashSet::new(), None).await;
        assert_eq!((r.left, r.delete.failed), (3, 3));

        // it answers again: deleted and out of the queue
        flaky.off.store(false, std::sync::atomic::Ordering::SeqCst);
        let r = e.purge(&HashSet::new(), None).await;
        assert_eq!((r.left, r.delete.failed), (0, 0));
        let mut done = flaky.deleted.lock().unwrap().clone();
        done.sort();
        assert_eq!(done, vec!["f0", "f1", "f2"]);
        assert_eq!(e.catalog.tree().pending_count(), 0);
        assert!(e.catalog.get("/b").is_some(), "other files are untouched");

        // a node that is no longer configured: kept until it is dropped by hand
        e.catalog.tree_mut().queue_delete(&[manifest_on("gone", "/x", 2)]);
        let r = e.purge(&HashSet::new(), None).await;
        assert_eq!((r.left, r.skipped.get("gone").copied()), (2, Some(2)));
        assert_eq!(e.catalog.tree_mut().drop_pending("gone"), 2);
        assert_eq!(e.catalog.tree().pending_count(), 0);
    }

    #[tokio::test]
    async fn a_background_job_runs_while_the_catalog_moves_on() {
        let up = Arc::new(Switchable { off: std::sync::atomic::AtomicBool::new(false), deleted: Mutex::default() });
        let mut catalog = Catalog::memory(random_key(), Default::default());
        catalog.put(manifest_on("up", "/a", 2)).unwrap();
        let mut e = Engine::new(vec![("up".into(), up.clone() as Arc<dyn Backend>)], catalog, EngineOptions::default());
        // rm /a: queued, the job leaves with its fragments
        let a = e.catalog.unlink("/a").unwrap().manifest;
        e.catalog.tree_mut().queue_delete(&[a]);
        let job = e.purge_job(&HashSet::new(), None, &HashSet::new());
        let busy: HashSet<(String, String)> = job.targets().into_iter().collect();
        assert_eq!(busy.len(), 2);
        // meanwhile another rm queues more; a second job leaves out what the first one does
        let mut b = manifest_on("up", "/b", 2);
        for seg in &mut b.segments {
            seg.shards[0].locator = format!("b{}", seg.index);
        }
        e.catalog.tree_mut().queue_delete(&[b]);
        let second = e.purge_job(&HashSet::new(), None, &busy);
        assert_eq!(second.targets(), vec![("up".to_string(), "b0".to_string()), ("up".to_string(), "b1".to_string())]);
        // the first job finishes in the background; its result goes into the catalog as it is now
        let outcome = tokio::spawn(job.run(None)).await.unwrap();
        assert_eq!((outcome.deleted.len(), outcome.failed.len()), (2, 0));
        let r = e.apply_purge(&outcome);
        assert_eq!(r.left, 2, "the second rm's fragments are still queued");
        let r = e.apply_purge(&second.run(None).await);
        assert_eq!(r.left, 0);
        assert_eq!(up.deleted.lock().unwrap().len(), 4);
    }

    #[tokio::test]
    async fn a_slow_node_does_not_hold_up_the_others() {
        let slow_done = Arc::new(Mutex::new(Vec::new()));
        let fast_done = Arc::new(Mutex::new(Vec::new()));
        let mut map = BTreeMap::new();
        let slow = Delayed { delay: Duration::from_millis(10), streams: 1, done: slow_done.clone() };
        let fast = Delayed { delay: Duration::from_millis(1), streams: 4, done: fast_done.clone() };
        map.insert("slow".to_string(), Arc::new(Node::new("slow", Arc::new(slow))));
        map.insert("fast".to_string(), Arc::new(Node::new("fast", Arc::new(fast))));
        let nodes: NodeMap = Arc::new(map);
        // interleaved like the shards of a file: segment by segment
        let shards: Vec<ShardInfo> = (0..60)
            .flat_map(|i| {
                ["slow", "fast"].map(|n| ShardInfo { index: 0, node: n.to_string(), locator: format!("{n}-{i}"), hash: String::new(), hint: None })
            })
            .collect();
        let started = Instant::now();
        assert_eq!(delete_shards(&nodes, shards, None).await, 0);
        let fast_end = *fast_done.lock().unwrap().iter().max().unwrap() - started;
        let slow_end = *slow_done.lock().unwrap().iter().max().unwrap() - started;
        assert_eq!(fast_done.lock().unwrap().len(), 60);
        // the slow node needs 60 x 10 ms one after the other; the fast one is
        // done long before (a shared window made it wait almost to the end)
        assert!(slow_end >= Duration::from_millis(550), "{slow_end:?}");
        assert!(fast_end * 3 < slow_end, "fast node finished after {fast_end:?}, slow after {slow_end:?}");
    }
}
