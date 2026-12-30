//! Loader for WASM plugins (wasmtime).
//!
//! The sandbox: a plugin is a core WebAssembly module that reaches nothing —
//! no files, no network — except the host functions imported from
//! `mistarcs`. A module may also import a small part of WASI preview 1
//! (clocks, random numbers, sleeping, an empty environment, stderr to the
//! debug log; see `wasi` below), which libraries built for `wasm32-wasip1`
//! need; every other WASI function answers `ENOSYS`. The host functions are
//! the same [`HostCtx`] functions native
//! plugins get: network through the transport layer (Tor enforced), files only
//! in the node's granted directory, only what the manifest declares. Each
//! instance has a memory limit; a trapping instance is thrown away without
//! affecting the tool. One instance serves one node; parallel streams use
//! several instances (a pool).
//!
//! The interface is described in `mistarcs_plugin_sdk::wasm_abi`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Context, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use bytes::Bytes;
use mistarcs_core::{Backend, Capabilities};
use mistarcs_plugin_sdk::Manifest;
use mistarcs_plugin_sdk::abi;
use wasmtime::{Caller, Engine, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use crate::host_api::{HostCtx, HostResult};

/// Memory limit per plugin instance.
const MEMORY_LIMIT: usize = 512 << 20;

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(Engine::default)
}

fn wasm_err(e: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{e:#}")
}

/// Per-instance state seen by the host functions.
struct StoreData {
    /// None while only reading the manifest: no host functions then
    ctx: Option<Arc<HostCtx>>,
    /// result of `fs_read` / `fs_list`, fetched by the plugin with `take`
    pending: Vec<u8>,
    /// last error message, fetched with `last_error`
    error: String,
    limits: StoreLimits,
}

// ---------------------------------------------------------------------------
// host functions (imports of the module `mistarcs`)

fn memory(caller: &mut Caller<'_, StoreData>) -> HostResult<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory()).ok_or((abi::ERROR, "plugin exports no memory".into()))
}

fn read_bytes(caller: &mut Caller<'_, StoreData>, ptr: u32, len: u32) -> HostResult<Vec<u8>> {
    let mem = memory(caller)?;
    let mut buf = vec![0u8; len as usize];
    mem.read(&*caller, ptr as usize, &mut buf).map_err(|_| (abi::ERROR, "argument outside plugin memory".to_string()))?;
    Ok(buf)
}

fn read_str(caller: &mut Caller<'_, StoreData>, ptr: u32, len: u32) -> HostResult<String> {
    String::from_utf8(read_bytes(caller, ptr, len)?).map_err(|_| (abi::ERROR, "argument is not valid UTF-8".to_string()))
}

fn write_bytes(caller: &mut Caller<'_, StoreData>, ptr: u32, data: &[u8]) -> HostResult<()> {
    let mem = memory(caller)?;
    mem.write(&mut *caller, ptr as usize, data).map_err(|_| (abi::ERROR, "buffer outside plugin memory".to_string()))
}

fn host(caller: &Caller<'_, StoreData>) -> HostResult<Arc<HostCtx>> {
    caller.data().ctx.clone().ok_or((abi::DENIED, "no host functions while reading the manifest".into()))
}

/// `>= 0` value, or `-status` with the message kept for `last_error`.
fn value(caller: &mut Caller<'_, StoreData>, r: HostResult<i64>) -> i64 {
    match r {
        Ok(v) => v,
        Err((code, msg)) => {
            caller.data_mut().error = msg;
            -(code as i64)
        }
    }
}

/// Status code (0 = OK), with the message kept for `last_error`.
fn status(caller: &mut Caller<'_, StoreData>, r: HostResult<()>) -> i32 {
    match r {
        Ok(()) => abi::OK,
        Err((code, msg)) => {
            caller.data_mut().error = msg;
            code
        }
    }
}

fn linker() -> Result<&'static Linker<StoreData>> {
    static LINKER: OnceLock<Linker<StoreData>> = OnceLock::new();
    if let Some(l) = LINKER.get() {
        return Ok(l);
    }
    let mut l: Linker<StoreData> = Linker::new(engine());
    let m = mistarcs_plugin_sdk::wasm_abi::IMPORT_MODULE;
    l.func_wrap(m, "log", |mut c: Caller<'_, StoreData>, level: u32, p: u32, n: u32| {
        if let (Ok(h), Ok(msg)) = (host(&c), read_str(&mut c, p, n)) {
            h.log(level, &msg);
        }
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "tcp_connect", |mut c: Caller<'_, StoreData>, hp: u32, hl: u32, port: u32| -> i64 {
        let r = (|| {
            let name = read_str(&mut c, hp, hl)?;
            host(&c)?.tcp_connect(&name, port as u16).map(|id| id as i64)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "tls_connect", |mut c: Caller<'_, StoreData>, hp: u32, hl: u32, port: u32| -> i64 {
        let r = (|| {
            let name = read_str(&mut c, hp, hl)?;
            host(&c)?.tls_connect(&name, port as u16).map(|id| id as i64)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "start_tls", |mut c: Caller<'_, StoreData>, stream: i64, np: u32, nl: u32| -> i32 {
        let r = (|| {
            let name = read_str(&mut c, np, nl)?;
            host(&c)?.start_tls(stream as u64, &name)
        })();
        status(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "read", |mut c: Caller<'_, StoreData>, stream: i64, buf: u32, cap: u32| -> i64 {
        let r = (|| {
            let mut tmp = vec![0u8; (cap as usize).min(1 << 20)];
            let n = host(&c)?.read(stream as u64, &mut tmp)?;
            write_bytes(&mut c, buf, &tmp[..n])?;
            Ok(n as i64)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "write_all", |mut c: Caller<'_, StoreData>, stream: i64, p: u32, n: u32| -> i32 {
        let r = (|| {
            let data = read_bytes(&mut c, p, n)?;
            host(&c)?.write_all(stream as u64, &data)
        })();
        status(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "close", |c: Caller<'_, StoreData>, stream: i64| {
        if let Ok(h) = host(&c) {
            h.close(stream as u64);
        }
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "fs_write", |mut c: Caller<'_, StoreData>, np: u32, nl: u32, dp: u32, dl: u32| -> i32 {
        let r = (|| {
            let name = read_str(&mut c, np, nl)?;
            let data = read_bytes(&mut c, dp, dl)?;
            host(&c)?.fs_write(&name, &data)
        })();
        status(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "fs_read", |mut c: Caller<'_, StoreData>, np: u32, nl: u32| -> i64 {
        let r = (|| {
            let name = read_str(&mut c, np, nl)?;
            let data = host(&c)?.fs_read(&name)?;
            let n = data.len() as i64;
            c.data_mut().pending = data;
            Ok(n)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "fs_exists", |mut c: Caller<'_, StoreData>, np: u32, nl: u32| -> i32 {
        let r = (|| {
            let name = read_str(&mut c, np, nl)?;
            host(&c)?.fs_exists(&name).map(|b| b as i64)
        })();
        value(&mut c, r) as i32
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "fs_delete", |mut c: Caller<'_, StoreData>, np: u32, nl: u32| -> i32 {
        let r = (|| {
            let name = read_str(&mut c, np, nl)?;
            host(&c)?.fs_delete(&name)
        })();
        status(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "fs_list", |mut c: Caller<'_, StoreData>| -> i64 {
        let r = (|| {
            let names = host(&c)?.fs_list()?.join("\n").into_bytes();
            let n = names.len() as i64;
            c.data_mut().pending = names;
            Ok(n)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "take", |mut c: Caller<'_, StoreData>, buf: u32, cap: u32| -> i64 {
        let data = std::mem::take(&mut c.data_mut().pending);
        let n = data.len().min(cap as usize);
        let r = write_bytes(&mut c, buf, &data[..n]).map(|_| n as i64);
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "http_request", |mut c: Caller<'_, StoreData>, rp: u32, rl: u32, bp: u32, bl: u32| -> i64 {
        let r = (|| {
            let req = read_bytes(&mut c, rp, rl)?;
            let body = read_bytes(&mut c, bp, bl)?;
            let (head, data) = host(&c)?.http_request(&req, &body)?;
            // pending: 4-byte little-endian head length, head JSON, body
            let mut pending = Vec::with_capacity(4 + head.len() + data.len());
            pending.extend_from_slice(&(head.len() as u32).to_le_bytes());
            pending.extend_from_slice(&head);
            pending.extend_from_slice(&data);
            let n = pending.len() as i64;
            c.data_mut().pending = pending;
            Ok(n)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "now_ms", |c: Caller<'_, StoreData>| -> i64 { host(&c).map(|h| h.now_ms() as i64).unwrap_or(0) }).map_err(wasm_err)?;
    l.func_wrap(m, "read_timeout", |mut c: Caller<'_, StoreData>, stream: i64, buf: u32, cap: u32, timeout_ms: u32| -> i64 {
        let r = (|| {
            let mut tmp = vec![0u8; (cap as usize).min(1 << 20)];
            match host(&c)?.read_timeout(stream as u64, &mut tmp, timeout_ms)? {
                Some(n) => {
                    write_bytes(&mut c, buf, &tmp[..n])?;
                    Ok(n as i64)
                }
                None => Err((abi::TIMEOUT, "timeout".to_string())),
            }
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "card_open", |mut c: Caller<'_, StoreData>, fp: u32, fl: u32| -> i64 {
        let r = (|| {
            let filter = read_str(&mut c, fp, fl)?;
            host(&c)?.card_open(&filter).map(|id| id as i64)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "card_transmit", |mut c: Caller<'_, StoreData>, card: i64, ap: u32, al: u32| -> i64 {
        let r = (|| {
            let apdu = read_bytes(&mut c, ap, al)?;
            let answer = host(&c)?.card_transmit(card as u64, &apdu)?;
            let n = answer.len() as i64;
            c.data_mut().pending = answer;
            Ok(n)
        })();
        value(&mut c, r)
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "card_close", |c: Caller<'_, StoreData>, card: i64| {
        if let Ok(h) = host(&c) {
            h.card_close(card as u64);
        }
    })
    .map_err(wasm_err)?;
    l.func_wrap(m, "random", |mut c: Caller<'_, StoreData>, buf: u32, len: u32| -> i32 {
        let mut tmp = vec![0u8; len as usize];
        if len > 1 << 20 || getrandom::fill(&mut tmp).is_err() {
            return abi::ERROR;
        }
        match write_bytes(&mut c, buf, &tmp) {
            Ok(()) => abi::OK,
            Err(_) => abi::ERROR,
        }
    })
    .map_err(wasm_err)?;
    wasi::add(&mut l)?;
    l.func_wrap(m, "last_error", |mut c: Caller<'_, StoreData>, buf: u32, cap: u32| -> i64 {
        let msg = c.data().error.clone().into_bytes();
        let n = msg.len().min(cap as usize);
        let _ = write_bytes(&mut c, buf, &msg[..n]);
        msg.len() as i64
    })
    .map_err(wasm_err)?;
    Ok(LINKER.get_or_init(|| l))
}

/// The linker for one module: the shared one, plus an `ENOSYS` answer for
/// every WASI function the module imports that is not provided.
fn module_linker(module: &Module) -> Result<Linker<StoreData>> {
    let mut l = linker()?.clone();
    for import in module.imports() {
        if import.module() != wasi::MODULE || wasi::PROVIDED.contains(&import.name()) {
            continue;
        }
        let wasmtime::ExternType::Func(ty) = import.ty() else {
            bail!("plugin imports a WASI value that is not a function: {}", import.name());
        };
        let errno_only = ty.results().len() == 1 && matches!(ty.results().next(), Some(wasmtime::ValType::I32));
        let name = import.name().to_string();
        l.func_new(wasi::MODULE, import.name(), ty.clone(), move |_, _, results| {
            if errno_only {
                results[0] = wasmtime::Val::I32(wasi::ENOSYS);
                Ok(())
            } else {
                Err(wasmtime::Error::msg(format!("the plugin called the WASI function {name}, which the host does not provide")))
            }
        })
        .map_err(wasm_err)?;
    }
    Ok(l)
}

/// The part of WASI preview 1 a plugin may use: nothing that reaches files or
/// the network. Libraries built for `wasm32-wasip1` (e.g. an SSH library)
/// need clocks, random numbers and sleeping; I/O stays with the host functions.
mod wasi {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use anyhow::Result;
    use wasmtime::{Caller, Linker};

    use super::{StoreData, memory, wasm_err};

    pub const MODULE: &str = "wasi_snapshot_preview1";
    pub const PROVIDED: &[&str] = &[
        "random_get",
        "clock_time_get",
        "clock_res_get",
        "poll_oneoff",
        "sched_yield",
        "proc_exit",
        "environ_get",
        "environ_sizes_get",
        "args_get",
        "args_sizes_get",
        "fd_write",
    ];

    const SUCCESS: i32 = 0;
    const EBADF: i32 = 8;
    const EFAULT: i32 = 21;
    const EINVAL: i32 = 28;
    pub const ENOSYS: i32 = 52;
    const ENOTSUP: i32 = 58;

    fn read_mem(c: &mut Caller<'_, StoreData>, ptr: u32, len: usize) -> Option<Vec<u8>> {
        let mem = memory(c).ok()?;
        let mut buf = vec![0u8; len];
        mem.read(&*c, ptr as usize, &mut buf).ok()?;
        Some(buf)
    }

    fn write_mem(c: &mut Caller<'_, StoreData>, ptr: u32, data: &[u8]) -> bool {
        match memory(c) {
            Ok(mem) => mem.write(&mut *c, ptr as usize, data).is_ok(),
            Err(_) => false,
        }
    }

    fn u32_at(b: &[u8], i: usize) -> u32 {
        u32::from_le_bytes(b[i..i + 4].try_into().unwrap_or_default())
    }

    fn u64_at(b: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or_default())
    }

    /// Nanoseconds on clock `id`: 0 = realtime, else monotonic (CPU-time
    /// clocks are answered with the monotonic clock).
    fn now(id: u32) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        if id == 0 {
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
        } else {
            START.get_or_init(Instant::now).elapsed().as_nanos() as u64 + 1
        }
    }

    pub fn add(l: &mut Linker<StoreData>) -> Result<()> {
        let m = MODULE;
        l.func_wrap(m, "random_get", |mut c: Caller<'_, StoreData>, buf: u32, len: u32| -> i32 {
            let mut data = vec![0u8; len as usize];
            if getrandom::fill(&mut data).is_err() {
                return EFAULT;
            }
            if write_mem(&mut c, buf, &data) { SUCCESS } else { EFAULT }
        })
        .map_err(wasm_err)?;
        l.func_wrap(m, "clock_time_get", |mut c: Caller<'_, StoreData>, id: u32, _precision: u64, out: u32| -> i32 {
            if id > 3 {
                return EINVAL;
            }
            if write_mem(&mut c, out, &now(id).to_le_bytes()) { SUCCESS } else { EFAULT }
        })
        .map_err(wasm_err)?;
        l.func_wrap(m, "clock_res_get", |mut c: Caller<'_, StoreData>, id: u32, out: u32| -> i32 {
            if id > 3 {
                return EINVAL;
            }
            if write_mem(&mut c, out, &1000u64.to_le_bytes()) { SUCCESS } else { EFAULT }
        })
        .map_err(wasm_err)?;
        // Sleeping: only clock subscriptions (what `std::thread::sleep` and
        // async runtimes use); waiting on files or sockets is not offered.
        l.func_wrap(m, "poll_oneoff", |mut c: Caller<'_, StoreData>, input: u32, output: u32, n: u32, out_n: u32| -> i32 {
            const SUB: usize = 48;
            const EVENT: usize = 32;
            if n == 0 || n > 4096 {
                return EINVAL;
            }
            let Some(subs) = read_mem(&mut c, input, n as usize * SUB) else { return EFAULT };
            let mut waits = Vec::with_capacity(n as usize);
            for s in subs.chunks(SUB) {
                if s[8] != 0 {
                    return ENOTSUP; // fd subscriptions
                }
                let (clock, timeout, abstime) = (u32_at(s, 16), u64_at(s, 24), s[40] & 1 == 1);
                let wait = if abstime { timeout.saturating_sub(now(clock)) } else { timeout };
                waits.push((u64_at(s, 0), wait));
            }
            let min = waits.iter().map(|w| w.1).min().unwrap_or(0);
            std::thread::sleep(Duration::from_nanos(min));
            let mut events = Vec::new();
            for (userdata, wait) in &waits {
                if *wait <= min {
                    let mut e = [0u8; EVENT];
                    e[0..8].copy_from_slice(&userdata.to_le_bytes());
                    // error 0, type 0 (clock)
                    events.extend_from_slice(&e);
                }
            }
            let count = (events.len() / EVENT) as u32;
            if !write_mem(&mut c, output, &events) || !write_mem(&mut c, out_n, &count.to_le_bytes()) {
                return EFAULT;
            }
            SUCCESS
        })
        .map_err(wasm_err)?;
        l.func_wrap(m, "sched_yield", || -> i32 { SUCCESS }).map_err(wasm_err)?;
        l.func_wrap(m, "proc_exit", |code: u32| -> wasmtime::Result<()> { Err(wasmtime::Error::msg(format!("the plugin exited (code {code})"))) })
            .map_err(wasm_err)?;
        // an empty environment and no arguments
        for name in ["environ_sizes_get", "args_sizes_get"] {
            l.func_wrap(m, name, |mut c: Caller<'_, StoreData>, count: u32, size: u32| -> i32 {
                if write_mem(&mut c, count, &0u32.to_le_bytes()) && write_mem(&mut c, size, &0u32.to_le_bytes()) { SUCCESS } else { EFAULT }
            })
            .map_err(wasm_err)?;
        }
        for name in ["environ_get", "args_get"] {
            l.func_wrap(m, name, |_: u32, _: u32| -> i32 { SUCCESS }).map_err(wasm_err)?;
        }
        // stdout is discarded, stderr (e.g. panic messages) goes to the debug log
        l.func_wrap(m, "fd_write", |mut c: Caller<'_, StoreData>, fd: u32, iovs: u32, iovs_len: u32, written: u32| -> i32 {
            if fd != 1 && fd != 2 {
                return EBADF;
            }
            if iovs_len > 1024 {
                return EINVAL;
            }
            let Some(vecs) = read_mem(&mut c, iovs, iovs_len as usize * 8) else { return EFAULT };
            let mut total = 0u32;
            let mut text = Vec::new();
            for v in vecs.chunks(8) {
                let (ptr, len) = (u32_at(v, 0), u32_at(v, 4));
                total = total.saturating_add(len);
                if fd == 2 && text.len() < 4096 {
                    let Some(b) = read_mem(&mut c, ptr, (len as usize).min(4096)) else { return EFAULT };
                    text.extend_from_slice(&b);
                }
            }
            if fd == 2 && let Some(h) = c.data().ctx.clone() {
                let msg = String::from_utf8_lossy(&text);
                if !msg.trim().is_empty() {
                    h.log(mistarcs_plugin_sdk::abi::LOG_DEBUG, msg.trim_end());
                }
            }
            if write_mem(&mut c, written, &total.to_le_bytes()) { SUCCESS } else { EFAULT }
        })
        .map_err(wasm_err)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// one instance

/// A module instance with its store; `Err` from a call means a trap or a host
/// failure — the instance is then thrown away.
struct Inst {
    store: Store<StoreData>,
    instance: Instance,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    free: TypedFunc<(u32, u32), ()>,
    result_ptr: TypedFunc<(), u32>,
    result_len: TypedFunc<(), u32>,
}

impl Inst {
    fn new(module: &Module, linker: &Linker<StoreData>, ctx: Option<Arc<HostCtx>>) -> Result<Self> {
        let limits = StoreLimitsBuilder::new().memory_size(MEMORY_LIMIT).instances(1).build();
        let mut store = Store::new(engine(), StoreData { ctx, pending: Vec::new(), error: String::new(), limits });
        store.limiter(|d| &mut d.limits);
        let instance = linker.instantiate(&mut store, module).map_err(|e| {
            let missing = module
                .imports()
                .find(|i| i.module() == mistarcs_plugin_sdk::wasm_abi::IMPORT_MODULE && linker.get_by_import(&mut store, i).is_none())
                .map(|i| i.name().to_string());
            match missing {
                Some(name) => anyhow!("the host is too old for this plugin (no host function '{name}')"),
                None => wasm_err(e),
            }
        })?;
        // a module built as a WASI reactor initialises itself here
        if let Ok(init) = instance.get_typed_func::<(), ()>(&mut store, "_initialize") {
            init.call(&mut store, ()).map_err(wasm_err)?;
        }
        let memory = instance.get_memory(&mut store, "memory").context("plugin exports no memory")?;
        let alloc = instance.get_typed_func(&mut store, "mistarcs_alloc").map_err(wasm_err)?;
        let free = instance.get_typed_func(&mut store, "mistarcs_free").map_err(wasm_err)?;
        let result_ptr = instance.get_typed_func(&mut store, "mistarcs_result_ptr").map_err(wasm_err)?;
        let result_len = instance.get_typed_func(&mut store, "mistarcs_result_len").map_err(wasm_err)?;
        Ok(Self { store, instance, memory, alloc, free, result_ptr, result_len })
    }

    fn abi(&mut self) -> Result<u32> {
        let f: TypedFunc<(), u32> = self.instance.get_typed_func(&mut self.store, "mistarcs_abi").map_err(wasm_err)?;
        f.call(&mut self.store, ()).map_err(wasm_err)
    }

    /// Copies `data` into the guest; returns (ptr, len).
    fn arg(&mut self, data: &[u8]) -> Result<(u32, u32)> {
        let len = u32::try_from(data.len()).context("argument too large")?;
        let ptr = self.alloc.call(&mut self.store, len).map_err(wasm_err)?;
        self.memory.write(&mut self.store, ptr as usize, data).map_err(wasm_err)?;
        Ok((ptr, len))
    }

    fn release(&mut self, (ptr, len): (u32, u32)) {
        let _ = self.free.call(&mut self.store, (ptr, len));
    }

    fn result(&mut self) -> Result<Vec<u8>> {
        let ptr = self.result_ptr.call(&mut self.store, ()).map_err(wasm_err)?;
        let len = self.result_len.call(&mut self.store, ()).map_err(wasm_err)?;
        let mut buf = vec![0u8; len as usize];
        self.memory.read(&self.store, ptr as usize, &mut buf).map_err(wasm_err)?;
        Ok(buf)
    }

    /// Calls an export with byte arguments; returns (status, result buffer).
    fn call(&mut self, name: &str, args: &[&[u8]]) -> Result<(i32, Vec<u8>)> {
        let mut ptrs = Vec::with_capacity(args.len());
        for a in args {
            ptrs.push(self.arg(a)?);
        }
        let code = match ptrs.as_slice() {
            [] => {
                let f: TypedFunc<(), i32> = self.instance.get_typed_func(&mut self.store, name).map_err(wasm_err)?;
                f.call(&mut self.store, ())
            }
            [(p, l)] => {
                let f: TypedFunc<(u32, u32), i32> = self.instance.get_typed_func(&mut self.store, name).map_err(wasm_err)?;
                f.call(&mut self.store, (*p, *l))
            }
            [(p1, l1), (p2, l2)] => {
                let f: TypedFunc<(u32, u32, u32, u32), i32> = self.instance.get_typed_func(&mut self.store, name).map_err(wasm_err)?;
                f.call(&mut self.store, (*p1, *l1, *p2, *l2))
            }
            _ => bail!("unsupported number of arguments"),
        }
        .map_err(|e| anyhow!("plugin trapped in {name}: {e:#}"))?;
        for p in ptrs {
            self.release(p);
        }
        let result = self.result()?;
        Ok((code, result))
    }
}

/// Turns a plugin answer into a result.
/// `locator[<TAB>hint]`, as plugins with hints read it.
fn target_text(locator: &str, hint: Option<&str>) -> String {
    match hint {
        Some(h) => format!("{locator}\t{h}"),
        None => locator.to_string(),
    }
}

/// `locator[<TAB>hint]` from a plugin's `put_hinted`.
fn stored_from(out: &[u8]) -> Result<mistarcs_core::Stored> {
    let text = String::from_utf8(out.to_vec()).map_err(|_| anyhow!("plugin returned an invalid locator"))?;
    Ok(match text.split_once('\t') {
        Some((l, h)) => mistarcs_core::Stored { locator: l.to_string(), hint: Some(h.to_string()).filter(|h| !h.is_empty()) },
        None => mistarcs_core::Stored { locator: text, hint: None },
    })
}

fn answer(kind: &str, (code, data): (i32, Vec<u8>)) -> Result<Vec<u8>> {
    match code {
        abi::OK => Ok(data),
        abi::NOT_FOUND => bail!("{kind}: not found: {}", String::from_utf8_lossy(&data)),
        abi::FULL => Err(mistarcs_core::backend::StorageFull(format!("{kind}: {}", String::from_utf8_lossy(&data))).into()),
        _ => bail!("{kind}: {}", String::from_utf8_lossy(&data)),
    }
}

// ---------------------------------------------------------------------------
// the plugin and its nodes

/// Name of the custom section that carries the manifest, so the host can
/// tell what a plugin is without compiling it.
pub const MANIFEST_SECTION: &str = "mistarcs.manifest";

/// Reads an unsigned LEB128 number; returns (value, bytes used).
fn leb(b: &[u8]) -> Option<(u32, usize)> {
    let (mut v, mut shift) = (0u32, 0);
    for (i, byte) in b.iter().enumerate().take(5) {
        v |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
        shift += 7;
    }
    None
}

fn leb_write(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// One section of a module: (id, start of the section, end, custom name).
type Section<'a> = (u8, usize, usize, Option<&'a str>);

/// The sections of a module.
fn sections(bytes: &[u8]) -> Option<Vec<Section<'_>>> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 8;
    while at < bytes.len() {
        let id = bytes[at];
        let (size, n) = leb(&bytes[at + 1..])?;
        let body = at + 1 + n;
        let end = body.checked_add(size as usize).filter(|e| *e <= bytes.len())?;
        let name = if id == 0 {
            let (len, m) = leb(&bytes[body..end])?;
            std::str::from_utf8(bytes.get(body + m..body + m + len as usize)?).ok()
        } else {
            None
        };
        out.push((id, at, end, name));
        at = end;
    }
    Some(out)
}

/// The embedded manifest (JSON), if the module has one.
pub fn embedded_manifest(bytes: &[u8]) -> Option<&[u8]> {
    let (_, start, end, _) = sections(bytes)?.into_iter().find(|(id, _, _, name)| *id == 0 && *name == Some(MANIFEST_SECTION))?;
    let (_, n) = leb(&bytes[start + 1..])?;
    let body = start + 1 + n;
    let (len, m) = leb(&bytes[body..end])?;
    bytes.get(body + m + len as usize..end)
}

/// The module with `manifest` embedded (an older embedded one replaced).
pub fn with_manifest(bytes: &[u8], manifest: &[u8]) -> Result<Vec<u8>> {
    let secs = sections(bytes).context("not a WASM module")?;
    let mut out = bytes[..8].to_vec();
    for (id, start, end, name) in secs {
        if !(id == 0 && name == Some(MANIFEST_SECTION)) {
            out.extend_from_slice(&bytes[start..end]);
        }
    }
    let mut body = Vec::new();
    leb_write(MANIFEST_SECTION.len() as u32, &mut body);
    body.extend_from_slice(MANIFEST_SECTION.as_bytes());
    body.extend_from_slice(manifest);
    out.push(0);
    leb_write(body.len() as u32, &mut out);
    out.extend(body);
    Ok(out)
}

/// Compiles a module and reads its manifest from an instance without host
/// functions (nothing here can reach the host).
fn compile(bytes: &[u8]) -> Result<(Module, Arc<Linker<StoreData>>, Manifest)> {
    let module = Module::new(engine(), bytes).map_err(wasm_err).context("not a valid WASM plugin")?;
    let linker = Arc::new(module_linker(&module)?);
    let mut inst = Inst::new(&module, &linker, None).context("cannot instantiate the plugin")?;
    let version = inst.abi().context("not a MistARCs plugin (no mistarcs_abi)")?;
    ensure!(version == abi::ABI_VERSION, "plugin ABI version {version} is not supported (this host speaks {})", abi::ABI_VERSION);
    let json = answer("manifest", inst.call("mistarcs_manifest", &[])?)?;
    let manifest: Manifest = serde_json::from_slice(&json).context("plugin manifest is not valid")?;
    Ok((module, linker, manifest))
}

/// The manifest JSON a module reports (compiles it): for embedding.
pub fn manifest_json(bytes: &[u8]) -> Result<Vec<u8>> {
    let (_, _, manifest) = compile(bytes)?;
    Ok(serde_json::to_vec(&manifest)?)
}

/// A compiled module with its linker.
type Compiled = (Module, Arc<Linker<StoreData>>);

/// A WASM plugin. With an embedded manifest it is compiled only when it is
/// first used; then the manifest it reports must equal the embedded one.
pub struct WasmPlugin {
    bytes: Vec<u8>,
    compiled: std::sync::OnceLock<std::result::Result<Compiled, String>>,
    pub manifest: Manifest,
    pub path: PathBuf,
    /// `blake3:<hex>` of the file.
    pub hash: String,
    pub kind: &'static str,
}

impl WasmPlugin {
    /// Reads the plugin: the embedded manifest if there is one (no compiling),
    /// else compiles it now.
    pub fn load(path: &Path, hash: String) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        let compiled = std::sync::OnceLock::new();
        let manifest: Manifest = match embedded_manifest(&bytes) {
            Some(json) => serde_json::from_slice(json).context("the embedded plugin manifest is not valid")?,
            None => {
                let (module, linker, manifest) = compile(&bytes)?;
                let _ = compiled.set(Ok((module, linker)));
                manifest
            }
        };
        ensure!(manifest.abi == abi::ABI_VERSION, "manifest declares ABI {}, expected {}", manifest.abi, abi::ABI_VERSION);
        if manifest.kind.is_empty() || !manifest.kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("invalid plugin kind '{}'", manifest.kind);
        }
        let kind: &'static str = Box::leak(manifest.kind.clone().into_boxed_str());
        Ok(Self { bytes, compiled, manifest, path: path.to_path_buf(), hash, kind })
    }

    /// The compiled module (compiled on first use).
    fn module(&self) -> Result<(&Module, &Arc<Linker<StoreData>>)> {
        let r = self.compiled.get_or_init(|| {
            let (module, linker, reported) = compile(&self.bytes).map_err(|e| format!("{e:#}"))?;
            if serde_json::to_value(&reported).ok() != serde_json::to_value(&self.manifest).ok() {
                return Err("the plugin's embedded manifest does not match what it reports; refused".into());
            }
            Ok((module, linker))
        });
        match r {
            Ok((m, l)) => Ok((m, l)),
            Err(e) => Err(anyhow!("{e}")),
        }
    }

    /// A fresh instance with the node opened.
    fn open_instance(&self, ctx: &Arc<HostCtx>, options_json: &str) -> Result<Inst> {
        let (module, linker) = self.module()?;
        let mut inst = Inst::new(module, linker, Some(ctx.clone()))?;
        answer(self.kind, inst.call("mistarcs_open", &[options_json.as_bytes()])?).context("cannot open node")?;
        Ok(inst)
    }
}

/// An opened security provider: one instance, named operations only.
pub(crate) struct WasmFactor {
    plugin: Arc<WasmPlugin>,
    inst: Mutex<Inst>,
}

impl WasmFactor {
    pub fn open(plugin: Arc<WasmPlugin>, ctx: HostCtx, options_json: String) -> Result<Self> {
        let ctx = Arc::new(ctx);
        let inst = std::thread::scope(|s| s.spawn(|| plugin.open_instance(&ctx, &options_json)).join().map_err(|_| anyhow!("plugin open panicked"))?)
            .map_err(|e| anyhow!("{}: {e:#}", plugin.kind))?;
        Ok(Self { plugin, inst: Mutex::new(inst) })
    }

    /// Runs a named operation (on its own thread: host functions may block).
    pub fn call(&self, op: &str, input: &[u8]) -> Result<Vec<u8>> {
        let mut guard = self.inst.lock().unwrap_or_else(|e| e.into_inner());
        let inst: &mut Inst = &mut guard;
        let out = std::thread::scope(|s| {
            s.spawn(move || inst.call("mistarcs_call", &[op.as_bytes(), input])).join().map_err(|_| anyhow!("plugin call panicked"))?
        })
        .map_err(|e| {
            if format!("{e:#}").contains("mistarcs_call") {
                anyhow!("{}: the plugin is too old for this program (no operations)", self.plugin.kind)
            } else {
                e
            }
        })?;
        match out.0 {
            abi::OK => Ok(out.1),
            _ => Err(anyhow!("{}", String::from_utf8_lossy(&out.1))),
        }
    }
}

/// A node served by a pool of instances.
pub(crate) struct WasmBackend {
    plugin: Arc<WasmPlugin>,
    ctx: Arc<HostCtx>,
    options_json: Arc<String>,
    pool: Arc<Mutex<Vec<Inst>>>,
    caps: Capabilities,
    /// the plugin deletes several objects with one `delete_many` (until it says it cannot)
    batch: std::sync::atomic::AtomicBool,
}

impl WasmBackend {
    /// Opens the first instance (on its own thread: host functions block on
    /// the runtime) and reads the capabilities.
    pub fn open(plugin: Arc<WasmPlugin>, ctx: HostCtx, options_json: String) -> Result<Self> {
        let ctx = Arc::new(ctx);
        let (inst, caps) = std::thread::scope(|s| {
            s.spawn(|| -> Result<(Inst, Capabilities)> {
                let mut inst = plugin.open_instance(&ctx, &options_json)?;
                let json = answer(plugin.kind, inst.call("mistarcs_capabilities", &[])?)?;
                let v: serde_json::Value = serde_json::from_slice(&json).context("invalid capabilities")?;
                let caps = Capabilities {
                    max_object_size: v["max_object_size"].as_u64(),
                    can_list: v["can_list"].as_bool().unwrap_or(false),
                    max_concurrency: v["streams"].as_u64().unwrap_or(1).max(1) as usize,
                    batch_delete: plugin.manifest.batch_delete,
                };
                Ok((inst, caps))
            })
            .join()
            .map_err(|_| anyhow!("plugin open panicked"))?
        })
        .map_err(|e| anyhow!("{}: {e:#}", plugin.kind))?;
        Ok(Self { plugin, ctx, options_json: Arc::new(options_json), pool: Arc::new(Mutex::new(vec![inst])), caps, batch: std::sync::atomic::AtomicBool::new(true) })
    }

    /// Runs a call and turns the answer into a result.
    async fn call(&self, name: &'static str, args: Vec<Vec<u8>>) -> Result<Vec<u8>> {
        let kind = self.plugin.kind;
        answer(kind, self.call_raw(name, args).await?)
    }

    /// Runs a call on a pooled (or new) instance, on a worker thread; returns
    /// the plugin's (status, result). An instance that trapped is dropped;
    /// others go back to the pool.
    async fn call_raw(&self, name: &'static str, args: Vec<Vec<u8>>) -> Result<(i32, Vec<u8>)> {
        let (plugin, ctx, opts, pool) = (self.plugin.clone(), self.ctx.clone(), self.options_json.clone(), self.pool.clone());
        tokio::task::spawn_blocking(move || {
            let pooled = pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
            let mut inst = match pooled {
                Some(i) => i,
                None => plugin.open_instance(&ctx, &opts)?,
            };
            let refs: Vec<&[u8]> = args.iter().map(|a| a.as_slice()).collect();
            let out = inst.call(name, &refs)?; // a trap drops `inst` here
            pool.lock().unwrap_or_else(|e| e.into_inner()).push(inst);
            Ok(out)
        })
        .await
        .map_err(|e| anyhow!("plugin call failed: {e}"))?
    }
}

#[async_trait]
impl Backend for WasmBackend {
    fn kind(&self) -> &'static str {
        self.plugin.kind
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    async fn put(&self, key: &str, data: Bytes) -> Result<String> {
        let out = self.call("mistarcs_put", vec![key.as_bytes().to_vec(), data.to_vec()]).await?;
        String::from_utf8(out).map_err(|_| anyhow!("{}: plugin returned an invalid locator", self.plugin.kind))
    }

    async fn get(&self, locator: &str) -> Result<Bytes> {
        Ok(Bytes::from(self.call("mistarcs_get", vec![locator.as_bytes().to_vec()]).await?))
    }

    async fn exists(&self, locator: &str) -> Result<bool> {
        let (code, out) = self.call_raw("mistarcs_exists", vec![locator.as_bytes().to_vec()]).await?;
        if code == abi::NOT_FOUND {
            return Ok(false); // an answer, not a failure
        }
        Ok(answer(self.plugin.kind, (code, out))?.first() == Some(&1))
    }

    async fn put_hinted(&self, key: &str, data: Bytes) -> Result<mistarcs_core::Stored> {
        if !self.plugin.manifest.hints {
            return Ok(mistarcs_core::Stored { locator: self.put(key, data).await?, hint: None });
        }
        let mut input = key.as_bytes().to_vec();
        input.push(0);
        input.extend_from_slice(&data);
        let out = answer(self.plugin.kind, self.call_raw("mistarcs_call", vec![mistarcs_plugin_sdk::PUT_HINTED.as_bytes().to_vec(), input]).await?)?;
        stored_from(&out)
    }

    async fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Bytes> {
        if !self.plugin.manifest.hints {
            return self.get(locator).await;
        }
        let args = vec![mistarcs_plugin_sdk::GET_HINTED.as_bytes().to_vec(), target_text(locator, hint).into_bytes()];
        Ok(Bytes::from(answer(self.plugin.kind, self.call_raw("mistarcs_call", args).await?)?))
    }

    async fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        if !self.plugin.manifest.hints {
            return self.exists(locator).await;
        }
        let args = vec![mistarcs_plugin_sdk::EXISTS_HINTED.as_bytes().to_vec(), target_text(locator, hint).into_bytes()];
        Ok(answer(self.plugin.kind, self.call_raw("mistarcs_call", args).await?)? == b"1")
    }

    async fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        if !self.plugin.manifest.hints {
            return self.delete(locator).await;
        }
        let args = vec![mistarcs_plugin_sdk::DELETE_HINTED.as_bytes().to_vec(), target_text(locator, hint).into_bytes()];
        let (code, out) = self.call_raw("mistarcs_call", args).await?;
        if code == abi::NOT_FOUND {
            return Ok(()); // already gone
        }
        answer(self.plugin.kind, (code, out)).map(|_| ())
    }

    async fn overhead(&self) -> mistarcs_core::Overhead {
        let args = vec![mistarcs_plugin_sdk::OVERHEAD.as_bytes().to_vec(), Vec::new()];
        match self.call_raw("mistarcs_call", args).await {
            Ok((abi::OK, out)) if !out.is_empty() => serde_json::from_slice(&out).unwrap_or_default(),
            // nothing, an error or an older plugin: the object takes its own size
            _ => mistarcs_core::Overhead::default(),
        }
    }

    async fn quota(&self) -> Result<Option<mistarcs_core::Quota>> {
        let args = vec![mistarcs_plugin_sdk::QUOTA.as_bytes().to_vec(), Vec::new()];
        match self.call_raw("mistarcs_call", args).await {
            Ok((abi::OK, out)) if out.is_empty() => Ok(None),
            Ok((abi::OK, out)) => Ok(Some(serde_json::from_slice(&out).map_err(|e| anyhow::anyhow!("{}: invalid quota answer: {e}", self.plugin.kind))?)),
            // an older plugin (no such operation or no `call` at all)
            Ok((_, err)) if String::from_utf8_lossy(&err).contains("has no operation") => Ok(None),
            Err(e) if format!("{e:#}").contains("mistarcs_call") => Ok(None),
            Ok((_, err)) => Err(anyhow::anyhow!("{}: quota: {}", self.plugin.kind, String::from_utf8_lossy(&err))),
            Err(e) => Err(e.context(format!("{}: quota", self.plugin.kind))),
        }
    }

    async fn delete_many(&self, targets: &[mistarcs_core::Target]) -> Vec<(String, String)> {
        use std::sync::atomic::Ordering;
        if self.batch.load(Ordering::Relaxed) {
            // hints only for plugins that understand them
            let hints = self.plugin.manifest.hints;
            let input = targets.iter().map(|t| if hints { target_text(&t.locator, t.hint.as_deref()) } else { t.locator.clone() }).collect::<Vec<_>>().join("\n");
            let args = vec![mistarcs_plugin_sdk::DELETE_MANY.as_bytes().to_vec(), input.into_bytes()];
            let fail_all = |why: String| targets.iter().map(|t| (t.locator.clone(), why.clone())).collect::<Vec<_>>();
            match self.call_raw("mistarcs_call", args).await {
                Ok((abi::OK, out)) => return mistarcs_core::backend::parse_delete_failures(&out),
                // an older plugin (no such operation or no `call` at all): one by one from now on
                Ok((_, err)) if String::from_utf8_lossy(&err).contains("has no operation") => self.batch.store(false, Ordering::Relaxed),
                Err(e) if format!("{e:#}").contains("mistarcs_call") => self.batch.store(false, Ordering::Relaxed),
                Ok((_, err)) => return fail_all(format!("{}: {}", self.plugin.kind, String::from_utf8_lossy(&err))),
                Err(e) => return fail_all(format!("{}: {e:#}", self.plugin.kind)),
            }
        }
        mistarcs_core::backend::delete_each(self, targets).await
    }

    async fn delete(&self, locator: &str) -> Result<()> {
        let (code, out) = self.call_raw("mistarcs_delete", vec![locator.as_bytes().to_vec()]).await?;
        if code == abi::NOT_FOUND {
            return Ok(()); // already gone
        }
        answer(self.plugin.kind, (code, out)).map(|_| ())
    }

    async fn list(&self) -> Result<Vec<String>> {
        if !self.caps.can_list {
            bail!("{} does not support listing", self.plugin.kind);
        }
        let out = self.call("mistarcs_list", Vec::new()).await?;
        Ok(String::from_utf8_lossy(&out).lines().filter(|l| !l.is_empty()).map(String::from).collect())
    }
}

#[cfg(test)]
mod manifest_section_tests {
    use super::*;

    #[test]
    fn embed_read_replace() {
        // the smallest module: header only, plus one type section
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        m.extend([1, 1, 0]); // type section, size 1, zero types
        assert!(embedded_manifest(&m).is_none());
        let a = with_manifest(&m, br#"{"kind":"a"}"#).unwrap();
        assert_eq!(embedded_manifest(&a).unwrap(), br#"{"kind":"a"}"#);
        let b = with_manifest(&a, br#"{"kind":"b"}"#).unwrap();
        assert_eq!(embedded_manifest(&b).unwrap(), br#"{"kind":"b"}"#);
        assert_eq!(sections(&b).unwrap().len(), 2, "the old manifest section is replaced");
        let big = vec![b'x'; 300]; // two-byte length
        assert_eq!(embedded_manifest(&with_manifest(&m, &big).unwrap()).unwrap(), &big[..]);
        assert!(embedded_manifest(b"not wasm").is_none());
    }
}
