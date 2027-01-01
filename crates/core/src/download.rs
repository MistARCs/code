//! Dynamic download scheduler.
//!
//! Goal: maximum total throughput. Every node works independently with as
//! many parallel streams as it accepts. A segment is finished as soon as any
//! `k` of its `n` fragments arrived; requests still running for it are
//! cancelled. Fast nodes therefore run ahead, slow nodes are skipped.
//!
//! Strategy:
//! 1. **Speed test**: files with at least `probe_min_segments` segments fetch
//!    the first `probe_segments` segments from *all* nodes and let every
//!    request finish, to measure each node.
//! 2. **Economy mode**: afterwards only `k` fragments per segment are
//!    requested. Nodes that are `slow_factor` times slower than the k-th
//!    fastest (measured as speed x streams) are left out while enough fast
//!    nodes are available.
//! 3. **Hedging**: if a request near the write position takes much longer than
//!    expected, one additional fragment is requested from another node; the
//!    first `k` to arrive win.
//! 4. **RAM window**: nodes may only run ahead as far as finished but not yet
//!    written segments fit into `ram_budget`.
//!
//! Small files without speed test use the persisted speed chart.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use serde::Serialize;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::MissedTickBehavior;

use crate::codec::decode_segment;
use crate::engine::{EngineOptions, NodeMap, NodeTransfer, Progress, ProgressFn, TransferKind, TransferState};
use crate::crypto::{SecretKey, TAG_LEN, decrypt_segment, unhex_key};
use crate::format::payload as fragment_payload;
use crate::manifest::{FileManifest, ShardInfo};

/// A node is ignored for the rest of a download after this many failures in a row.
const MAX_CONSECUTIVE_FAILURES: u32 = 3;

#[derive(Debug, Default, Clone, Serialize)]
pub struct NodeDownload {
    pub fragments: usize,
    pub bytes: u64,
    pub failed: usize,
    pub cancelled: usize,
    /// Measured download speed per stream (bytes/s), moving average.
    pub bps: Option<f64>,
    pub streams: usize,
    /// Left out (at least temporarily) because it was too slow.
    pub slow: bool,
    /// Ignored after repeated failures.
    pub dead: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct DownloadReport {
    pub segments: usize,
    pub speed_test: bool,
    /// Segments that may be in flight / buffered at the same time.
    pub window: usize,
    pub hedged: usize,
    pub elapsed_ms: u128,
    pub nodes: BTreeMap<String, NodeDownload>,
    /// Fragments found missing or corrupt during the download (segment, shard,
    /// node). Used by read-repair to heal exactly these without re-checking.
    pub bad: Vec<(u32, u16, String)>,
}

struct Inflight {
    task: u64,
    node: String,
    started: Instant,
    abort: AbortHandle,
    hedged: bool,
}

struct SegState {
    /// node name -> shard indexes stored there (normally exactly one)
    shards_of_node: HashMap<String, Vec<usize>>,
    slots: Vec<Option<Vec<u8>>>,
    delivered: usize,
    inflight: HashMap<usize, Inflight>,
    tried: HashSet<usize>,
    /// additional fragments requested by hedging
    extra: usize,
    done: bool,
    /// since when the segment needs more requests than are running
    starved_since: Option<Instant>,
    errors: Vec<String>,
}

struct NodeLive {
    streams: usize,
    inflight: usize,
    consecutive_failures: u32,
    dead: bool,
}

type TaskResult = (u64, usize, usize, String, Result<Bytes>);
/// A decoded segment: its plaintext (empty when a worker wrote it into the
/// file) and, from a worker, its piece of the file hash.
type Decoded = (usize, Result<(Vec<u8>, Option<[u8; 32]>)>);

struct Scheduler<'a> {
    nodes: NodeMap,
    dek: SecretKey,
    m: &'a FileManifest,
    opt: &'a EngineOptions,
    k: usize,
    n: usize,
    total: usize,
    window: usize,
    probe_until: usize,
    segs: Vec<SegState>,
    live: BTreeMap<String, NodeLive>,
    js: JoinSet<TaskResult>,
    next_task: u64,
    head: usize,
    ready: BTreeMap<usize, Vec<u8>>,
    report: DownloadReport,
    /// workers decrypt and write each segment at its place in this file, or
    /// (no file) one worker writes them in order to its standard output
    plain: Option<(std::sync::Arc<dyn crate::plain::PlainWork>, Option<std::path::PathBuf>)>,
    /// standard output through a worker: fragments of finished segments,
    /// decoded in order when the write position reaches them
    to_out: BTreeMap<usize, Vec<Option<Vec<u8>>>>,
    /// with workers: each segment's piece of the file hash
    pieces: BTreeMap<usize, [u8; 32]>,
    /// segments being decoded, several at once (one per worker)
    decoding: JoinSet<Decoded>,
}

/// Whether the file's hash can be put together from its segments' pieces.
pub(crate) fn segments_fit(m: &FileManifest) -> bool {
    let lengths: Vec<u64> = m.segments.iter().map(|s| s.len as u64).collect();
    crate::plain::lengths_fit(&lengths)
}

pub(crate) async fn run<W: AsyncWrite + Unpin>(
    nodes: NodeMap,
    m: &FileManifest,
    opt: &EngineOptions,
    w: &mut W,
    progress: Option<ProgressFn>,
    down: &std::collections::HashSet<String>,
    plain: Option<(std::sync::Arc<dyn crate::plain::PlainWork>, Option<std::path::PathBuf>)>,
) -> Result<DownloadReport> {
    let started = Instant::now();
    let mut s = Scheduler::new(nodes, m, opt, down)?;
    s.plain = plain;
    let mut hasher = blake3::Hasher::new();
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        // write finished segments in order
        loop {
            // to standard output through a worker: decoded here, in order
            if let Some(slots) = s.to_out.remove(&s.head) {
                let (p, job) = s.decode_job(s.head);
                let piece = tokio::task::spawn_blocking(move || p.decode_to(&job, slots)).await.context("decoder task failed")??;
                s.pieces.insert(s.head, piece);
                s.ready.insert(s.head, Vec::new());
            }
            let Some(data) = s.ready.remove(&s.head) else { break };
            // with workers the segment is in the file already
            if s.plain.is_none() {
                hasher.update(&data);
                w.write_all(&data).await?;
            }
            s.head += 1;
        }
        if let Some(p) = &progress {
            p(Progress::Transfer(s.live_state(started)));
        }
        if s.head >= s.total {
            break;
        }

        s.assign(false, None);
        if s.js.is_empty() && s.decoding.is_empty() && s.assign(true, None) == 0 {
            bail!(s.stuck_error());
        }

        tokio::select! {
            Some(joined) = s.js.join_next() => match joined {
                Ok(res) => s.handle(res).await?,
                Err(e) if e.is_cancelled() => {}
                Err(e) => bail!("download task failed: {e}"),
            },
            Some(joined) = s.decoding.join_next() => {
                let (seg, decoded) = joined.context("decoder task failed")?;
                let (data, piece) = decoded?;
                if let Some(piece) = piece {
                    s.pieces.insert(seg, piece);
                }
                s.ready.insert(seg, data);
            }
            _ = tick.tick() => s.on_tick(),
        }
    }

    s.js.abort_all();
    s.decoding.abort_all();
    w.flush().await?;
    let hash = match &s.plain {
        // put together from the segments' pieces: nobody reads the file again
        Some(_) if s.pieces_complete() => {
            let pieces: Vec<[u8; 32]> = s.pieces.values().copied().collect();
            crate::plain::file_hash_from(&pieces)
        }
        Some((p, Some(path))) => {
            let (p, path) = (p.clone(), path.clone());
            tokio::task::spawn_blocking(move || p.hash_file(&path)).await.context("checksum task failed")??
        }
        Some((_, None)) => bail!("the restored data cannot be checked: its segments do not make up the file hash"),
        None => hasher.finalize().to_hex().to_string(),
    };
    ensure!(hash == m.hash, "restored file checksum does not match");

    for (name, nd) in s.report.nodes.iter_mut() {
        nd.bps = s.nodes.get(name).and_then(|n| n.down_bps());
        nd.dead = s.live.get(name).is_some_and(|l| l.dead);
    }
    s.report.elapsed_ms = started.elapsed().as_millis();
    Ok(s.report)
}

impl<'a> Scheduler<'a> {
    /// The state of every node right now, for a live table.
    fn live_state(&self, started: Instant) -> TransferState {
        let seg = self.m.segment_size as u64;
        let nodes = self
            .report
            .nodes
            .iter()
            .map(|(name, nd)| {
                let live = self.live.get(name);
                let t = NodeTransfer {
                    fragments: nd.fragments,
                    planned: None,
                    bytes: nd.bytes,
                    bps: self.nodes.get(name).and_then(|n| n.down_bps()),
                    streams: nd.streams,
                    failed: 0,
                    slow: nd.slow,
                    dead: live.is_some_and(|l| l.dead),
                };
                (name.clone(), t)
            })
            .collect();
        TransferState {
            kind: TransferKind::Download,
            done: self.head as u32,
            total: self.total as u32,
            file_bytes: (self.head as u64 * seg).min(self.m.size),
            elapsed_ms: started.elapsed().as_millis() as u64,
            nodes,
        }
    }

    fn new(nodes: NodeMap, m: &'a FileManifest, opt: &'a EngineOptions, down: &std::collections::HashSet<String>) -> Result<Self> {
        let dek = unhex_key(&m.dek).context("invalid data key in catalog")?;
        let (k, n) = (m.k as usize, m.n as usize);
        let total = m.segments.len();
        let shard_len = m.segments.iter().map(|s| s.shard_len as usize).max().unwrap_or(1).max(1);
        let per_segment_ram = (m.segment_size as usize).max(1) + n * shard_len;
        let window = (opt.ram_budget / per_segment_ram).clamp(2, 4096).min(total.max(1));
        let probe_until = if total >= opt.probe_min_segments { opt.probe_segments.min(total) } else { 0 };

        let segs = m
            .segments
            .iter()
            .map(|s| {
                let mut shards_of_node: HashMap<String, Vec<usize>> = HashMap::new();
                for sh in &s.shards {
                    shards_of_node.entry(sh.node.clone()).or_default().push(sh.index as usize);
                }
                SegState {
                    shards_of_node,
                    slots: vec![None; n],
                    delivered: 0,
                    inflight: HashMap::new(),
                    tried: HashSet::new(),
                    extra: 0,
                    done: false,
                    starved_since: None,
                    errors: Vec::new(),
                }
            })
            .collect();

        let mut live = BTreeMap::new();
        let mut report = DownloadReport { segments: total, speed_test: probe_until > 0, window, ..Default::default() };
        for name in m.nodes() {
            let node = nodes.get(&name);
            let streams = node.map(|x| x.streams).unwrap_or(0);
            live.insert(name.clone(), NodeLive { streams, inflight: 0, consecutive_failures: 0, dead: node.is_none() || down.contains(&name) });
            report.nodes.insert(name, NodeDownload { streams, ..Default::default() });
        }

        Ok(Self {
            nodes,
            dek,
            m,
            opt,
            k,
            n,
            total,
            window,
            probe_until,
            segs,
            live,
            js: JoinSet::new(),
            next_task: 0,
            head: 0,
            ready: BTreeMap::new(),
            plain: None,
            pieces: BTreeMap::new(),
            decoding: JoinSet::new(),
            to_out: BTreeMap::new(),
            report,
        })
    }

    /// Download capacity of a node: measured speed per stream x streams.
    fn capacity(&self, name: &str) -> Option<f64> {
        let node = self.nodes.get(name)?;
        node.down_bps().map(|bps| bps * node.streams as f64)
    }

    /// Nodes fast enough to be used in economy mode.
    fn eligible(&mut self) -> HashSet<String> {
        let alive: Vec<String> = self.live.iter().filter(|(_, l)| !l.dead).map(|(n, _)| n.clone()).collect();
        let mut known: Vec<f64> = alive.iter().filter_map(|n| self.capacity(n)).collect();
        if known.len() < self.k {
            return alive.into_iter().collect();
        }
        known.sort_by(|a, b| b.total_cmp(a));
        let threshold = known[self.k - 1] / self.opt.slow_factor;
        let mut out = HashSet::new();
        for name in alive {
            match self.capacity(&name) {
                Some(c) if c < threshold => {
                    if let Some(nd) = self.report.nodes.get_mut(&name) {
                        nd.slow = true;
                    }
                }
                _ => {
                    out.insert(name);
                }
            }
        }
        out
    }

    /// Picks the next fragment request for a node: the unfinished segment in
    /// the window with the fewest delivered + running requests.
    fn pick(&self, name: &str, only: Option<usize>) -> Option<(usize, usize)> {
        let end = (self.head + self.window).min(self.total);
        let range = match only {
            Some(i) => i..i + 1,
            None => self.head..end,
        };
        let measured = self.live.keys().filter(|n| self.capacity(n).is_some()).count();
        let measuring: HashSet<&String> = if measured >= self.k {
            self.live.keys().filter(|n| self.capacity(n).is_none()).collect()
        } else {
            HashSet::new()
        };
        let mut best: Option<(usize, usize, usize)> = None; // (count, seg, shard)
        for seg in range {
            let s = &self.segs[seg];
            let probing = seg < self.probe_until;
            if s.done && !probing {
                continue;
            }
            let Some(shards) = s.shards_of_node.get(name) else { continue };
            let Some(&shard) = shards.iter().find(|i| !s.tried.contains(i)) else { continue };
            // requests to unmeasured nodes are extra measurements and do not
            // count towards k while enough measured nodes are available
            let count = s.delivered + s.inflight.values().filter(|f| !measuring.contains(&f.node)).count();
            let cap = if probing { self.n } else { self.k + s.extra };
            if count >= cap {
                continue;
            }
            if best.is_none_or(|(c, _, _)| count < c) {
                best = Some((count, seg, shard));
            }
        }
        best.map(|(_, seg, shard)| (seg, shard))
    }

    /// Fills free streams of all nodes. Returns the number of new requests.
    fn assign(&mut self, ignore_speed: bool, only: Option<usize>) -> usize {
        let eligible = if ignore_speed { None } else { Some(self.eligible()) };
        let mut order: Vec<String> = self.live.keys().cloned().collect();
        // unknown nodes first (to measure them), then fastest first
        order.sort_by(|a, b| {
            let (ca, cb) = (self.capacity(a), self.capacity(b));
            match (ca, cb) {
                (None, None) => a.cmp(b),
                (None, _) => std::cmp::Ordering::Less,
                (_, None) => std::cmp::Ordering::Greater,
                (Some(x), Some(y)) => y.total_cmp(&x),
            }
        });

        let mut count = 0;
        loop {
            let mut any = false;
            for name in &order {
                let l = &self.live[name];
                // an unmeasured node gets one request until its speed is known,
                // so a slow node cannot block several segments at once
                let streams = if self.capacity(name).is_none() { 1 } else { l.streams };
                if l.dead || l.inflight >= streams {
                    continue;
                }
                if let Some(e) = &eligible
                    && !e.contains(name)
                {
                    continue;
                }
                if let Some((seg, shard)) = self.pick(name, only) {
                    self.spawn(name, seg, shard);
                    any = true;
                    count += 1;
                }
            }
            if !any {
                break;
            }
        }
        count
    }

    fn spawn(&mut self, name: &str, seg: usize, shard: usize) {
        let node = self.nodes.get(name).expect("live node").clone();
        let locator = self.m.segments[seg].shards[shard].locator.clone();
        let hint = self.m.segments[seg].shards[shard].hint.clone();
        self.next_task += 1;
        let id = self.next_task;
        let node_name = name.to_string();
        let abort = self.js.spawn(async move {
            let r = node.get_measured(&locator, hint.as_deref()).await;
            (id, seg, shard, node_name, r)
        });
        let s = &mut self.segs[seg];
        s.tried.insert(shard);
        s.inflight.insert(shard, Inflight { task: id, node: name.to_string(), started: Instant::now(), abort, hedged: false });
        self.live.get_mut(name).expect("live node").inflight += 1;
    }

    async fn handle(&mut self, (id, seg, shard, name, result): TaskResult) -> Result<()> {
        // ignore results of requests that were cancelled meanwhile
        match self.segs[seg].inflight.get(&shard) {
            Some(f) if f.task == id => {}
            _ => return Ok(()),
        }
        self.segs[seg].inflight.remove(&shard);
        if let Some(l) = self.live.get_mut(&name) {
            l.inflight = l.inflight.saturating_sub(1);
        }

        let info = &self.m.segments[seg].shards[shard];
        let validated = result.and_then(|d| validate(&d, info).map(|p| (d.len(), p)));
        match validated {
            Ok((len, payload)) => {
                let l = self.live.get_mut(&name).expect("live node");
                l.consecutive_failures = 0;
                let nd = self.report.nodes.get_mut(&name).expect("node in report");
                nd.fragments += 1;
                nd.bytes += len as u64;
                let s = &mut self.segs[seg];
                if !s.done {
                    s.slots[shard] = Some(payload);
                    s.delivered += 1;
                    if s.delivered >= self.k {
                        self.finish(seg).await?;
                    }
                }
            }
            Err(e) => {
                let l = self.live.get_mut(&name).expect("live node");
                l.consecutive_failures += 1;
                if l.consecutive_failures >= MAX_CONSECUTIVE_FAILURES {
                    l.dead = true;
                }
                self.report.nodes.get_mut(&name).expect("node in report").failed += 1;
                self.report.bad.push((seg as u32, shard as u16, name.clone()));
                self.segs[seg].errors.push(format!("node '{name}': {e:#}"));
            }
        }
        Ok(())
    }

    /// Segment has k fragments: cancel the rest (except during the speed
    /// test) and decode it.
    async fn finish(&mut self, seg: usize) -> Result<()> {
        let probing = seg < self.probe_until;
        let s = &mut self.segs[seg];
        s.done = true;
        if !probing {
            let shard_len = self.m.segments[seg].shard_len as usize;
            for (_, f) in s.inflight.drain() {
                f.abort.abort();
                // the node did not finish in this time: that is an upper bound
                // of its speed. Record it if it is below the current estimate
                // (or there is none), so slow nodes are recognised even if
                // they never finish a request.
                if let Some(node) = self.nodes.get(&f.node) {
                    let elapsed = f.started.elapsed();
                    let bound = shard_len as f64 / elapsed.as_secs_f64().max(0.001);
                    if node.down_bps().is_none_or(|bps| bound < bps) {
                        node.speed_mut().record_down(shard_len, elapsed);
                    }
                }
                if let Some(l) = self.live.get_mut(&f.node) {
                    l.inflight = l.inflight.saturating_sub(1);
                }
                if let Some(nd) = self.report.nodes.get_mut(&f.node) {
                    nd.cancelled += 1;
                }
            }
        }
        let slots = std::mem::take(&mut s.slots);
        if matches!(&self.plain, Some((_, None))) {
            // standard output: written in order, when the write position is here
            self.to_out.insert(seg, slots);
            return Ok(());
        }
        // the erasure coded data is the encrypted segment (plaintext + tag)
        let (k, n, ct_len) = (self.k, self.n, self.m.segments[seg].len as usize + TAG_LEN);
        let (dek, file_id, count, size) = (self.dek.clone(), self.m.file_id, self.total as u32, self.m.size);
        let index = seg as u32;
        let decoded = match &self.plain {
            // decoded and decrypted in a worker, written at its place there
            Some(_) => {
                let (p, job) = self.decode_job(seg);
                tokio::task::spawn_blocking(move || p.decode_to(&job, slots).map(|piece| (Vec::new(), Some(piece))))
            }
            None => tokio::task::spawn_blocking(move || {
                let ct = decode_segment(&slots, k, n, ct_len)?;
                decrypt_segment(&dek, file_id, index, count, size, &ct).map(|data| (data, None))
            }),
        };
        // decoded while the next fragments arrive: the loop collects it
        self.decoding.spawn(async move { (seg, decoded.await.unwrap_or_else(|e| Err(anyhow::anyhow!("decoder task failed: {e}")))) });
        Ok(())
    }

    /// Whether the file hash can be put together from the segments' pieces:
    /// one from every segment, and every segment but the last of one size
    /// that fits (a power of two of at least 1 KiB).
    fn pieces_complete(&self) -> bool {
        self.pieces.len() == self.m.segments.len() && segments_fit(self.m)
    }

    /// The worker job for segment `seg` (only with workers).
    fn decode_job(&self, seg: usize) -> (std::sync::Arc<dyn crate::plain::PlainWork>, crate::plain::DecodeJob) {
        let (p, out) = self.plain.as_ref().expect("decode jobs only with workers");
        let job = crate::plain::DecodeJob {
            out: out.clone(),
            offset: self.m.segments[..seg].iter().map(|s| s.len as u64).sum(),
            ct_len: self.m.segments[seg].len as usize + TAG_LEN,
            k: self.k,
            n: self.n,
            dek: self.dek.clone(),
            file_id: self.m.file_id,
            index: seg as u32,
            count: self.total as u32,
            size: self.m.size,
        };
        (p.clone(), job)
    }

    /// Periodic check: hedge slow requests near the write position and help
    /// starving segments with otherwise excluded (slow) nodes.
    fn on_tick(&mut self) {
        let now = Instant::now();
        let near = (self.head + 2).min(self.total);
        // reference speed for unmeasured nodes: the k-th fastest measured node
        let reference_bps = {
            let mut v: Vec<f64> = self.live.keys().filter_map(|n| self.nodes.get(n).and_then(|x| x.down_bps())).collect();
            v.sort_by(|a, b| b.total_cmp(a));
            v.get(self.k.saturating_sub(1)).or(v.last()).copied()
        };
        for seg in self.head..near {
            let shard_len = self.m.segments[seg].shard_len as f64;
            let mut hedge = 0;
            {
                let s = &mut self.segs[seg];
                if s.done {
                    continue;
                }
                for f in s.inflight.values_mut() {
                    if f.hedged {
                        continue;
                    }
                    let expected = self
                        .nodes
                        .get(&f.node)
                        .and_then(|n| n.down_bps())
                        .or(reference_bps)
                        .map(|bps| Duration::from_secs_f64(shard_len / bps.max(1.0)));
                    let limit = match expected {
                        Some(e) => e.mul_f64(self.opt.hedge_factor).max(self.opt.hedge_min),
                        None => self.opt.hedge_min * 3,
                    };
                    if now.duration_since(f.started) > limit {
                        f.hedged = true;
                        hedge += 1;
                    }
                }
                s.extra += hedge;
            }
            self.report.hedged += hedge;

            // a segment that needs more requests than running for too long
            // may use slow nodes as well
            let s = &mut self.segs[seg];
            let needed = self.k + s.extra;
            let measured_inflight = s.inflight.values().filter(|f| self.nodes.get(&f.node).is_some_and(|n| n.down_bps().is_some())).count();
            if s.delivered + measured_inflight < needed {
                let since = *s.starved_since.get_or_insert(now);
                if now.duration_since(since) > self.opt.hedge_min {
                    self.assign(true, Some(seg));
                }
            } else {
                s.starved_since = None;
            }
        }
    }

    fn stuck_error(&self) -> String {
        for seg in self.head..self.total {
            let s = &self.segs[seg];
            if !s.done {
                return format!(
                    "segment {seg}: only {} of {} required fragments readable ({})",
                    s.delivered,
                    self.k,
                    if s.errors.is_empty() { "no reachable node left".to_string() } else { s.errors.join("; ") }
                );
            }
        }
        "download stalled".to_string()
    }
}

/// Checks a downloaded fragment against the catalog hash, which pins the
/// exact fragment bytes, and returns its payload.
fn validate(data: &[u8], info: &ShardInfo) -> Result<Vec<u8>> {
    ensure!(blake3::hash(data).to_hex().as_str() == info.hash, "fragment checksum mismatch");
    Ok(fragment_payload(data)?.to_vec())
}
