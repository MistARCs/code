//! Worker processes: the program started again as `mistarcs worker`, doing
//! the work on file plaintext in a locked arena (see ARCHITECTURE.md,
//! "Plaintext only in locked worker arenas"). The main process talks to a
//! worker over its stdin/stdout: length-prefixed messages, a version
//! handshake first, one job at a time.

use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Condvar, Mutex};

use anyhow::{Context, Result, bail, ensure};
use mistarcs_core::plain::{DecodeJob, EncodeJob, Plan, PlainWork, work};
use zeroize::Zeroizing;

/// Size of every worker's locked arena: a whole segment of plaintext fits,
/// and it stays within the usual limit of 8 MB locked memory per process.
pub(crate) const ARENA: usize = 6 * 1024 * 1024;
/// The protocol; worker and main process are the same program, but a worker
/// of another build is refused.
const VERSION: u32 = 1;
const MAGIC: &[u8; 4] = b"MSTW";
/// Largest message (fragments of a segment and their framing).
const MAX_MESSAGE: usize = 256 * 1024 * 1024;

const HELLO: u8 = 1;
const PLAN: u8 = 2;
const ENCODE: u8 = 3;
const DECODE: u8 = 4;
const HASH: u8 = 5;
const OK: u8 = 0;
const FAILED: u8 = 1;

// ---------------------------------------------------------------- encoding

#[derive(Default)]
struct Out(Zeroizing<Vec<u8>>);

impl Out {
    fn new(tag: u8) -> Self {
        let mut o = Self::default();
        o.0.push(tag);
        o
    }
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32).raw(v)
    }
    fn path(&mut self, p: &Path) -> &mut Self {
        self.bytes(p.to_string_lossy().as_bytes())
    }
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "worker message too short");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into()?)
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn string(&mut self) -> Result<String> {
        Ok(String::from_utf8(self.bytes()?.to_vec())?)
    }
    fn path(&mut self) -> Result<PathBuf> {
        Ok(PathBuf::from(self.string()?))
    }
}

fn send(w: &mut impl Write, msg: &[u8]) -> Result<()> {
    w.write_all(&(msg.len() as u32).to_le_bytes())?;
    w.write_all(msg)?;
    w.flush()?;
    Ok(())
}

fn receive(r: &mut impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    ensure!(len <= MAX_MESSAGE, "worker message of {len} bytes refused");
    let mut msg = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut msg)?;
    Ok(msg)
}

fn key(v: [u8; 32]) -> mistarcs_core::crypto::SecretKey {
    Zeroizing::new(v)
}

fn encode_job(j: &EncodeJob) -> Out {
    let mut o = Out::new(ENCODE);
    o.path(&j.path).u64(j.offset).u32(j.len as u32).raw(&j.hash).raw(j.dek.as_ref()).raw(j.file_id.as_bytes());
    o.u32(j.index).u32(j.count).u64(j.size).u32(j.k as u32).u32(j.n as u32);
    o
}

fn read_encode_job(i: &mut In) -> Result<EncodeJob> {
    Ok(EncodeJob {
        path: i.path()?,
        offset: i.u64()?,
        len: i.u32()? as usize,
        hash: i.array()?,
        dek: key(i.array()?),
        file_id: uuid::Uuid::from_bytes(i.array()?),
        index: i.u32()?,
        count: i.u32()?,
        size: i.u64()?,
        k: i.u32()? as usize,
        n: i.u32()? as usize,
    })
}

fn decode_job(j: &DecodeJob, slots: &[Option<Vec<u8>>]) -> Out {
    let mut o = Out::new(DECODE);
    o.path(&j.out).u64(j.offset).u32(j.ct_len as u32).u32(j.k as u32).u32(j.n as u32).raw(j.dek.as_ref()).raw(j.file_id.as_bytes());
    o.u32(j.index).u32(j.count).u64(j.size).u32(slots.len() as u32);
    for s in slots {
        match s {
            Some(b) => o.u8(1).bytes(b),
            None => o.u8(0),
        };
    }
    o
}

fn read_decode_job(i: &mut In) -> Result<(DecodeJob, Vec<Option<Vec<u8>>>)> {
    let job = DecodeJob {
        out: i.path()?,
        offset: i.u64()?,
        ct_len: i.u32()? as usize,
        k: i.u32()? as usize,
        n: i.u32()? as usize,
        dek: key(i.array()?),
        file_id: uuid::Uuid::from_bytes(i.array()?),
        index: i.u32()?,
        count: i.u32()?,
        size: i.u64()?,
    };
    let count = i.u32()? as usize;
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        slots.push(if i.u8()? == 1 { Some(i.bytes()?.to_vec()) } else { None });
    }
    Ok((job, slots))
}

// ------------------------------------------------------------------ worker

/// `mistarcs worker`: serves jobs on stdin/stdout until stdin closes.
pub(crate) fn serve() -> u8 {
    crate::memguard::harden_process();
    let mut arena = Zeroizing::new(vec![0u8; ARENA]);
    let locked = crate::memguard::lock_arena(arena.as_ptr(), arena.len());
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    loop {
        let msg = match receive(&mut input) {
            Ok(m) => m,
            Err(_) => return 0, // the main process is gone or done
        };
        let reply = match handle(&msg, &mut arena, locked) {
            Ok(o) => o,
            Err(e) => {
                let mut o = Out::new(FAILED);
                o.bytes(format!("{e:#}").as_bytes());
                o
            }
        };
        if send(&mut output, &reply.0).is_err() {
            return 0;
        }
    }
}

fn handle(msg: &[u8], arena: &mut [u8], locked: bool) -> Result<Out> {
    let mut i = In(msg);
    let mut o = Out::new(OK);
    match i.u8()? {
        HELLO => {
            ensure!(i.take(4)? == MAGIC, "not a MistARCs main process");
            ensure!(i.u32()? == VERSION, "another version of MistARCs");
            o.raw(MAGIC).u32(VERSION).u32(arena.len() as u32).u8(locked as u8);
        }
        PLAN => {
            let path = i.path()?;
            let plan = work::plan(&path, i.u32()? as usize, arena)?;
            o.u64(plan.size).bytes(plan.file_hash.as_bytes()).u32(plan.segment_hashes.len() as u32);
            for h in &plan.segment_hashes {
                o.raw(h);
            }
        }
        ENCODE => {
            let shards = work::encode(&read_encode_job(&mut i)?, arena)?;
            o.u32(shards.len() as u32);
            for s in &shards {
                o.bytes(s);
            }
        }
        DECODE => {
            let (job, slots) = read_decode_job(&mut i)?;
            work::decode_to(&job, &slots, arena)?;
        }
        HASH => {
            let hash = work::hash_file(&i.path()?, arena)?;
            o.bytes(hash.as_bytes());
        }
        t => bail!("unknown worker job {t}"),
    }
    Ok(o)
}

// -------------------------------------------------------------------- pool

struct Worker {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Worker {
    fn start(exe: &Path) -> Result<(Self, bool)> {
        let mut cmd = Command::new(exe);
        cmd.arg("worker").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        // nothing of the main process's environment (passwords for scripts)
        cmd.env_clear();
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        let mut child = cmd.spawn().with_context(|| format!("cannot start a worker ({})", exe.display()))?;
        let stdin = child.stdin.take().context("no worker stdin")?;
        let stdout = BufReader::new(child.stdout.take().context("no worker stdout")?);
        let mut w = Self { child, stdin, stdout };
        let mut hello = Out::new(HELLO);
        hello.raw(MAGIC).u32(VERSION);
        let reply = w.call(&hello.0)?;
        let mut i = In(&reply);
        ensure!(i.take(4)? == MAGIC && i.u32()? == VERSION, "the worker is another version of MistARCs");
        let _arena = i.u32()?;
        let locked = i.u8()? == 1;
        Ok((w, locked))
    }

    /// Sends a job and returns the payload of a successful answer.
    fn call(&mut self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        send(&mut self.stdin, msg)?;
        let mut reply = receive(&mut self.stdout)?;
        match reply.first() {
            Some(&OK) => {
                reply.remove(0);
                Ok(reply)
            }
            Some(&FAILED) => {
                let mut i = In(&reply[1..]);
                bail!("{}", i.string().unwrap_or_else(|_| "the worker failed".into()))
            }
            _ => bail!("the worker answered nonsense"),
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The workers of one run, started when the first job comes.
pub(crate) struct WorkerPool {
    exe: PathBuf,
    size: usize,
    state: Mutex<PoolState>,
    free: Condvar,
}

#[derive(Default)]
struct PoolState {
    idle: Vec<Worker>,
    started: usize,
}

/// A job could not even be handed to a worker (none starts): the engine's
/// error says so.
#[derive(Debug)]
pub(crate) struct NoWorker(String);

impl std::fmt::Display for NoWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no worker process: {}", self.0)
    }
}

impl std::error::Error for NoWorker {}

impl WorkerPool {
    pub(crate) fn new(size: usize) -> Result<Self> {
        let exe = std::env::current_exe().context("cannot find the program to start workers")?;
        Ok(Self { exe, size: size.max(1), state: Mutex::new(PoolState::default()), free: Condvar::new() })
    }

    /// Starts one worker now, so a broken setup shows before a transfer.
    pub(crate) fn check(&self) -> Result<bool> {
        let (w, locked) = Worker::start(&self.exe)?;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.started += 1;
        s.idle.push(w);
        Ok(locked)
    }

    fn take(&self) -> Result<Worker> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(w) = s.idle.pop() {
                return Ok(w);
            }
            if s.started < self.size {
                s.started += 1;
                drop(s);
                return match Worker::start(&self.exe) {
                    Ok((w, _)) => Ok(w),
                    Err(e) => {
                        self.state.lock().unwrap_or_else(|e| e.into_inner()).started -= 1;
                        Err(NoWorker(format!("{e:#}")).into())
                    }
                };
            }
            s = self.free.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn give_back(&self, w: Worker) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).idle.push(w);
        self.free.notify_one();
    }

    fn lost(&self) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).started -= 1;
        self.free.notify_one();
    }

    /// Runs a job on a free worker. A worker that dies is replaced and the
    /// job tried once more; an error the worker reports is the job's error.
    fn run(&self, msg: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        for attempt in 0..2 {
            let mut w = self.take()?;
            send(&mut w.stdin, msg).ok();
            match receive(&mut w.stdout) {
                Ok(mut reply) => {
                    self.give_back(w);
                    return match reply.first() {
                        Some(&OK) => {
                            reply.remove(0);
                            Ok(reply)
                        }
                        Some(&FAILED) => {
                            let mut i = In(&reply[1..]);
                            bail!("{}", i.string().unwrap_or_else(|_| "the worker failed".into()))
                        }
                        _ => bail!("a worker answered nonsense"),
                    };
                }
                Err(e) => {
                    drop(w);
                    self.lost();
                    if attempt == 1 {
                        bail!("a worker process ended unexpectedly: {e:#}");
                    }
                }
            }
        }
        unreachable!("the loop returns")
    }
}

impl PlainWork for WorkerPool {
    fn plan(&self, path: &Path, segment_size: usize) -> Result<Plan> {
        let mut o = Out::new(PLAN);
        o.path(path).u32(segment_size as u32);
        let reply = self.run(&o.0)?;
        let mut i = In(&reply);
        let size = i.u64()?;
        let file_hash = i.string()?;
        let count = i.u32()? as usize;
        let mut segment_hashes = Vec::with_capacity(count);
        for _ in 0..count {
            segment_hashes.push(i.array()?);
        }
        Ok(Plan { size, file_hash, segment_hashes })
    }

    fn encode(&self, job: &EncodeJob) -> Result<Vec<Vec<u8>>> {
        let reply = self.run(&encode_job(job).0)?;
        let mut i = In(&reply);
        let count = i.u32()? as usize;
        (0..count).map(|_| Ok(i.bytes()?.to_vec())).collect()
    }

    fn decode_to(&self, job: &DecodeJob, slots: Vec<Option<Vec<u8>>>) -> Result<()> {
        self.run(&decode_job(job, &slots).0).map(|_| ())
    }

    fn hash_file(&self, path: &Path) -> Result<String> {
        let mut o = Out::new(HASH);
        o.path(path);
        let reply = self.run(&o.0)?;
        In(&reply).string()
    }

    fn max_segment(&self) -> usize {
        ARENA
    }
}

/// How many workers: available cores minus one, at least 2, at most 4.
pub(crate) fn default_count() -> usize {
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    cores.saturating_sub(1).clamp(2, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_round_trip_through_the_wire_format() {
        let enc = EncodeJob {
            path: PathBuf::from("/data/a file.bin"),
            offset: 1 << 33,
            len: 4096,
            hash: [7; 32],
            dek: key([9; 32]),
            file_id: uuid::Uuid::new_v4(),
            index: 3,
            count: 10,
            size: 123_456_789,
            k: 4,
            n: 7,
        };
        let o = encode_job(&enc);
        let mut i = In(&o.0[1..]);
        let back = read_encode_job(&mut i).unwrap();
        assert_eq!((back.path, back.offset, back.len, back.hash, back.index, back.count, back.size, back.k, back.n), (enc.path.clone(), enc.offset, enc.len, enc.hash, 3, 10, enc.size, 4, 7));
        assert_eq!(back.dek.as_ref(), enc.dek.as_ref());
        assert_eq!(back.file_id, enc.file_id);

        let dec = DecodeJob { out: PathBuf::from("out.part"), offset: 42, ct_len: 100, k: 2, n: 3, dek: key([1; 32]), file_id: enc.file_id, index: 0, count: 1, size: 84 };
        let slots = vec![Some(vec![1, 2, 3]), None, Some(vec![])];
        let o = decode_job(&dec, &slots);
        let (back, back_slots) = read_decode_job(&mut In(&o.0[1..])).unwrap();
        assert_eq!((back.out, back.offset, back.ct_len, back.k, back.n), (dec.out, 42, 100, 2, 3));
        assert_eq!(back_slots, slots);
        // truncated messages are refused, not read past the end
        assert!(read_decode_job(&mut In(&o.0[1..o.0.len() - 1])).is_err());
    }

    #[test]
    fn a_worker_refuses_another_version() {
        let mut arena = vec![0u8; 1024];
        let mut hello = Out::new(HELLO);
        hello.raw(MAGIC).u32(VERSION + 1);
        assert!(handle(&hello.0, &mut arena, true).is_err());
        let mut hello = Out::new(HELLO);
        hello.raw(MAGIC).u32(VERSION);
        assert!(handle(&hello.0, &mut arena, true).is_ok());
    }

    /// The real program next to the test binary (cargo builds it for the
    /// integration tests).
    fn program() -> PathBuf {
        if let Some(exe) = option_env!("CARGO_BIN_EXE_mistarcs") {
            return PathBuf::from(exe);
        }
        let name = format!("mistarcs{}", std::env::consts::EXE_SUFFIX);
        let me = std::env::current_exe().unwrap();
        let exe = me.ancestors().skip(1).map(|d| d.join(&name)).find(|p| p.is_file());
        exe.unwrap_or_else(|| panic!("the program next to {} is missing: run `cargo test -p mistarcs`, which builds it", me.display()))
    }

    fn pool(size: usize) -> WorkerPool {
        WorkerPool { exe: program(), size, state: Mutex::new(PoolState::default()), free: Condvar::new() }
    }

    fn temp_file(name: &str, len: usize) -> (PathBuf, Vec<u8>) {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 251) as u8).collect();
        let path = std::env::temp_dir().join(format!("mistarcs-worker-{name}-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, &data).unwrap();
        (path, data)
    }

    #[derive(Default)]
    struct Store(std::sync::Mutex<std::collections::HashMap<String, bytes::Bytes>>);

    #[async_trait::async_trait]
    impl mistarcs_core::Backend for Store {
        fn kind(&self) -> &'static str {
            "memory"
        }
        async fn put(&self, key: &str, data: bytes::Bytes) -> Result<String> {
            self.0.lock().unwrap().insert(key.into(), data);
            Ok(key.into())
        }
        async fn get(&self, locator: &str) -> Result<bytes::Bytes> {
            self.0.lock().unwrap().get(locator).cloned().context("not stored")
        }
        async fn exists(&self, locator: &str) -> Result<bool> {
            Ok(self.0.lock().unwrap().contains_key(locator))
        }
        async fn delete(&self, locator: &str) -> Result<()> {
            self.0.lock().unwrap().remove(locator);
            Ok(())
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn files_go_up_and_come_back_byte_identical_through_workers() {
        use mistarcs_core::crypto::{Keys, random_key};
        use mistarcs_core::{Catalog, Engine, EngineOptions};
        for workers in [1, 2, 4] {
            let nodes: Vec<(String, std::sync::Arc<dyn mistarcs_core::Backend>)> =
                (0..3).map(|i| (format!("n{i}"), std::sync::Arc::new(Store::default()) as std::sync::Arc<dyn mistarcs_core::Backend>)).collect();
            let options = EngineOptions { segment_size: 1024 * 1024, probe_min_segments: 1000, ..Default::default() };
            let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
            e.set_keys(std::sync::Arc::new(Keys::from_master(random_key())));
            e.set_plain_work(std::sync::Arc::new(pool(workers)));
            let names: Vec<String> = (0..3).map(|i| format!("n{i}")).collect();
            for size in [0usize, 5, 3 * 1024 * 1024 + 123] {
                let (path, data) = temp_file("up", size);
                let vpath = format!("/w{workers}-{size}");
                e.put_file(&path, &vpath, &names, 2, false).await.unwrap();
                let out = std::env::temp_dir().join(format!("mistarcs-worker-out-{}", uuid::Uuid::new_v4()));
                e.get_file(&vpath, &out).await.unwrap();
                assert_eq!(std::fs::read(&out).unwrap(), data, "{workers} workers, {size} bytes");
                let _ = std::fs::remove_file(&out);
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// Speed with and without workers: `cargo test --release -p mistarcs
    /// workers_speed -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "measurement"]
    async fn workers_speed() {
        use mistarcs_core::crypto::{Keys, random_key};
        use mistarcs_core::{Catalog, Engine, EngineOptions};
        let (path, _) = temp_file("speed", 256 * 1024 * 1024);
        let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        // MISTARCS_SPEED_WORKERS="0,4,8" picks the counts to measure
        let counts: Vec<usize> = std::env::var("MISTARCS_SPEED_WORKERS")
            .ok()
            .map(|v| v.split(',').filter_map(|n| n.trim().parse().ok()).collect())
            .unwrap_or_else(|| vec![0, 1, 2, 3, 4]);
        for workers in counts {
            let nodes: Vec<(String, std::sync::Arc<dyn mistarcs_core::Backend>)> =
                (0..5).map(|i| (format!("n{i}"), std::sync::Arc::new(Store::default()) as std::sync::Arc<dyn mistarcs_core::Backend>)).collect();
            let options = EngineOptions { segment_size: 1024 * 1024, probe_min_segments: 100_000, ..Default::default() };
            let mut e = Engine::new(nodes, Catalog::memory(random_key(), Default::default()), options);
            e.set_keys(std::sync::Arc::new(Keys::from_master(random_key())));
            if workers > 0 {
                e.set_plain_work(std::sync::Arc::new(pool(workers)));
            }
            let names: Vec<String> = (0..5).map(|i| format!("n{i}")).collect();
            let t = std::time::Instant::now();
            e.put_file(&path, "/speed", &names, 3, false).await.unwrap();
            let up = t.elapsed();
            let out = std::env::temp_dir().join(format!("mistarcs-worker-speed-out-{}", uuid::Uuid::new_v4()));
            let t = std::time::Instant::now();
            e.get_file("/speed", &out).await.unwrap();
            let down = t.elapsed();
            let _ = std::fs::remove_file(&out);
            let mbs = |d: std::time::Duration| 256.0 / d.as_secs_f64();
            println!("{cores} cores, {workers} workers: up {:.0} MiB/s, down {:.0} MiB/s", mbs(up), mbs(down));
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_killed_worker_is_replaced_and_the_job_done() {
        let p = pool(1);
        let (path, data) = temp_file("kill", 100_000);
        let mut w = p.take().unwrap();
        w.child.kill().unwrap();
        let _ = w.child.wait();
        p.give_back(w);
        let plan = p.plan(&path, 64 * 1024).unwrap();
        assert_eq!(plan.size, data.len() as u64);
        assert_eq!(plan.file_hash, blake3_hex(&data));
        assert_eq!(plan.segment_hashes.len(), 2);
        // a job the worker refuses is the job's error, the worker lives on
        let missing = std::env::temp_dir().join(format!("mistarcs-worker-missing-{}", uuid::Uuid::new_v4()));
        assert!(format!("{:#}", p.hash_file(&missing).unwrap_err()).contains("cannot open"));
        assert_eq!(p.hash_file(&path).unwrap(), blake3_hex(&data));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_changed_file_is_refused_by_the_worker() {
        let p = pool(1);
        let (path, _) = temp_file("changed", 1000);
        let job = EncodeJob {
            path: path.clone(),
            offset: 0,
            len: 1000,
            hash: [0; 32],
            dek: key([3; 32]),
            file_id: uuid::Uuid::new_v4(),
            index: 0,
            count: 1,
            size: 1000,
            k: 2,
            n: 3,
        };
        assert!(format!("{:#}", p.encode(&job).unwrap_err()).contains("changed during the upload"));
        let _ = std::fs::remove_file(&path);
    }

    fn blake3_hex(data: &[u8]) -> String {
        let p = mistarcs_core::plain::InProcess { buffer: 1024 };
        let path = std::env::temp_dir().join(format!("mistarcs-worker-hash-{}", uuid::Uuid::new_v4()));
        std::fs::write(&path, data).unwrap();
        let h = p.hash_file(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        h
    }

    #[test]
    fn the_default_count_suits_real_computers() {
        let n = default_count();
        assert!((2..=4).contains(&n));
    }
}
