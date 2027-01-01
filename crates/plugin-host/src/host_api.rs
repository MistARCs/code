//! The host functions offered to a plugin node.
//!
//! Every network connection goes through the transport layer (direct or
//! SOCKS/Tor, the node's isolation tag), TLS is done here with the host's
//! certificate policy, and files are limited to the node's granted directory.
//! A plugin may only use what its manifest declares under `needs`.
//!
//! The logic lives in [`HostCtx`]; the native plugin table ([`HostTable`]) and
//! the WASM imports (`wasm.rs`) are thin wrappers around it, so both kinds of
//! plugins get exactly the same rules.

use std::collections::HashMap;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};

use mistarcs_plugin_sdk::Need;
use mistarcs_plugin_sdk::abi::{self, HostV1, Sink, Slice};
use mistarcs_transport::tls::{self, TlsStream};
use mistarcs_transport::{ProxyConfig, Stream, dial};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::runtime::Handle;

/// A host function's failure: ABI status code and message.
pub(crate) type HostResult<T> = Result<T, (i32, String)>;

/// An open connection: plain (possibly through SOCKS) or TLS on top of it.
enum Conn {
    Raw(Stream),
    Tls(Box<TlsStream<Stream>>),
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Raw(s) => Pin::new(s).poll_read(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Raw(s) => Pin::new(s).poll_write(cx, buf),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Raw(s) => Pin::new(s).poll_flush(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Raw(s) => Pin::new(s).poll_shutdown(cx),
            Conn::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> (i32, String) {
    (abi::ERROR, e.to_string())
}

/// A failed write: a full disk is reported as such (another storage may take it).
fn write_err(e: std::io::Error) -> (i32, String) {
    match e.kind() {
        std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => (abi::FULL, e.to_string()),
        _ => io_err(e),
    }
}

/// `scheme://host[:port]` of a URL, for messages that must not show the path.
fn origin(url: &str) -> String {
    reqwest::Url::parse(url).map(|u| u.origin().ascii_serialization()).unwrap_or_else(|_| "<invalid url>".into())
}

/// An error with all its causes ("a: b: c"); HTTP errors hide the real reason
/// (refused certificate, proxy failure, …) in their sources.
fn with_causes(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let t = c.to_string();
        if !s.contains(&t) {
            s.push_str(": ");
            s.push_str(&t);
        }
        cur = c.source();
    }
    s
}

/// Per-node state and the host functions themselves.
pub(crate) struct HostCtx {
    pub kind: String,
    pub needs: Vec<Need>,
    pub proxy: ProxyConfig,
    /// per-node isolation tag (SOCKS username with stream isolation)
    pub tag: String,
    /// directory granted for `fs_*` (only with `needs: fs`)
    pub dir: Option<PathBuf>,
    pub rt: Handle,
    // one lock per connection, so a slow read does not block other streams
    streams: Mutex<HashMap<u64, Arc<Mutex<Option<Conn>>>>>,
    next: AtomicU64,
    /// HTTP client for this node (proxy with the node's isolation tag)
    http: OnceLock<reqwest::Client>,
    /// open smart cards (`needs: smartcard`)
    cards: Mutex<HashMap<u64, Arc<crate::smartcard::Session>>>,
}

impl HostCtx {
    pub fn new(kind: String, needs: Vec<Need>, proxy: ProxyConfig, tag: String, dir: Option<PathBuf>, rt: Handle) -> Self {
        Self {
            kind,
            needs,
            proxy,
            tag,
            dir,
            rt,
            streams: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            http: OnceLock::new(),
            cards: Mutex::new(HashMap::new()),
        }
    }

    fn require(&self, need: Need) -> HostResult<()> {
        if self.needs.contains(&need) {
            return Ok(());
        }
        let name = match need {
            Need::Tcp => "tcp",
            Need::Tls => "tls",
            Need::Http => "http",
            Need::Udp => "udp",
            Need::Fs => "fs",
            Need::Smartcard => "smartcard",
        };
        Err((abi::DENIED, format!("plugin '{}' did not declare '{name}' in its manifest", self.kind)))
    }

    fn add(&self, conn: Conn) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Arc::new(Mutex::new(Some(conn))));
        id
    }

    fn get(&self, id: u64) -> HostResult<Arc<Mutex<Option<Conn>>>> {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
            .ok_or((abi::ERROR, format!("unknown stream {id}")))
    }

    fn file(&self, name: &str) -> HostResult<PathBuf> {
        self.require(Need::Fs)?;
        let dir = self.dir.as_ref().ok_or((abi::ERROR, "no directory granted to this node".to_string()))?;
        let valid = !name.is_empty()
            && name.len() <= 200
            && name != "."
            && name != ".."
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !valid {
            return Err((abi::DENIED, format!("file name '{name}' is not allowed (flat names only)")));
        }
        Ok(dir.join(name))
    }

    pub fn log(&self, level: u32, msg: &str) {
        let debug = std::env::var_os("MISTARCS_PLUGIN_DEBUG").is_some();
        match level {
            abi::LOG_ERROR => eprintln!("plugin {}: error: {msg}", self.kind),
            abi::LOG_WARN => eprintln!("plugin {}: warning: {msg}", self.kind),
            _ if debug => eprintln!("plugin {}: {msg}", self.kind),
            _ => {}
        }
    }

    fn connect(&self, host: &str, port: u16, with_tls: bool) -> HostResult<u64> {
        let conn = self.rt.block_on(async {
            let stream = dial(&self.proxy, host, port, &self.tag).await.map_err(|e| io_err(format!("{e:#}")))?;
            if with_tls {
                let s = tls::upgrade(stream, host).await.map_err(|e| io_err(format!("{e:#}")))?;
                Ok::<_, (i32, String)>(Conn::Tls(Box::new(s)))
            } else {
                Ok(Conn::Raw(stream))
            }
        })?;
        Ok(self.add(conn))
    }

    /// TCP connection through the transport layer.
    pub fn tcp_connect(&self, host: &str, port: u16) -> HostResult<u64> {
        self.require(Need::Tcp)?;
        self.connect(host, port, false)
    }

    /// TCP + TLS (host's certificate policy).
    pub fn tls_connect(&self, host: &str, port: u16) -> HostResult<u64> {
        self.require(Need::Tls)?;
        self.connect(host, port, true)
    }

    /// Upgrades an open plain stream to TLS.
    pub fn start_tls(&self, stream: u64, server_name: &str) -> HostResult<()> {
        self.require(Need::Tls)?;
        let slot = self.get(stream)?;
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let raw = match guard.take() {
            Some(Conn::Raw(s)) => s,
            other => {
                *guard = other;
                return Err((abi::ERROR, "stream is already TLS or closed".into()));
            }
        };
        let tls = self.rt.block_on(tls::upgrade(raw, server_name)).map_err(|e| io_err(format!("{e:#}")))?;
        *guard = Some(Conn::Tls(Box::new(tls)));
        Ok(())
    }

    /// Reads up to `dst.len()` bytes; 0 = end of stream.
    pub fn read(&self, stream: u64, dst: &mut [u8]) -> HostResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let slot = self.get(stream)?;
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let conn = guard.as_mut().ok_or((abi::ERROR, "stream is closed".to_string()))?;
        self.rt.block_on(conn.read(dst)).map_err(io_err)
    }

    /// `read` with a time limit: `Ok(None)` when no data came in time. The
    /// cancelled read loses nothing (TCP and TLS reads are cancel-safe).
    pub fn read_timeout(&self, stream: u64, dst: &mut [u8], timeout_ms: u32) -> HostResult<Option<usize>> {
        if dst.is_empty() {
            return Ok(Some(0));
        }
        let slot = self.get(stream)?;
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let conn = guard.as_mut().ok_or((abi::ERROR, "stream is closed".to_string()))?;
        let limit = std::time::Duration::from_millis(u64::from(timeout_ms));
        match self.rt.block_on(async { tokio::time::timeout(limit, conn.read(dst)).await }) {
            Ok(r) => r.map(Some).map_err(io_err),
            Err(_) => Ok(None),
        }
    }

    pub fn write_all(&self, stream: u64, data: &[u8]) -> HostResult<()> {
        let slot = self.get(stream)?;
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        let conn = guard.as_mut().ok_or((abi::ERROR, "stream is closed".to_string()))?;
        self.rt
            .block_on(async {
                conn.write_all(data).await?;
                conn.flush().await
            })
            .map_err(io_err)
    }

    /// Closes a stream with a lingering close: send our end (TLS close_notify,
    /// then FIN), then keep reading until the peer closes too. Releasing the
    /// socket at once would answer the peer's last packets with a reset, and a
    /// reset makes the peer drop data it has not read yet — FTPS servers then
    /// keep a truncated upload. Done on the runtime, so closing works from any
    /// thread, also while a node is dropped.
    /// Opens a smart card (held exclusively until `card_close`).
    pub fn card_open(&self, filter: &str) -> HostResult<u64> {
        self.require(Need::Smartcard)?;
        let session = crate::smartcard::Session::open(filter).map_err(io_err)?;
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.cards.lock().unwrap_or_else(|e| e.into_inner()).insert(id, Arc::new(session));
        Ok(id)
    }

    pub fn card_transmit(&self, card: u64, apdu: &[u8]) -> HostResult<Vec<u8>> {
        self.require(Need::Smartcard)?;
        let session = self.cards.lock().unwrap_or_else(|e| e.into_inner()).get(&card).cloned().ok_or_else(|| io_err("unknown smart card handle"))?;
        session.transmit(apdu).map_err(io_err)
    }

    pub fn card_close(&self, card: u64) {
        self.cards.lock().unwrap_or_else(|e| e.into_inner()).remove(&card);
    }

    pub fn close(&self, stream: u64) {
        let slot = self.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&stream);
        let conn = slot.and_then(|s| s.lock().unwrap_or_else(|e| e.into_inner()).take());
        if let Some(mut conn) = conn {
            self.rt.spawn(async move {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                    let _ = conn.shutdown().await;
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = conn.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                })
                .await;
            });
        }
    }

    fn http_client(&self) -> HostResult<&reqwest::Client> {
        if let Some(c) = self.http.get() {
            return Ok(c);
        }
        let tls = mistarcs_transport::tls::client_config().map_err(|e| io_err(format!("{e:#}")))?;
        let mut builder = reqwest::Client::builder()
            // the same TLS configuration as every other connection
            .use_preconfigured_tls((*tls).clone())
            // a redirect could lead anywhere: the plugin decides
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(60))
            .timeout(std::time::Duration::from_secs(600));
        match self.proxy.reqwest_proxy(&self.tag).map_err(|e| io_err(format!("{e:#}")))? {
            Some(p) => builder = builder.proxy(p),
            None => builder = builder.no_proxy(),
        }
        let client = builder.build().map_err(|e| io_err(format!("cannot build the HTTP client: {e}")))?;
        Ok(self.http.get_or_init(|| client))
    }

    /// An HTTP request through the transport layer. `head` is JSON
    /// `RequestHead`; returns (JSON `ResponseHead`, body).
    pub fn http_request(&self, head: &[u8], body: &[u8]) -> HostResult<(Vec<u8>, Vec<u8>)> {
        use mistarcs_plugin_sdk::http::{RequestHead, ResponseHead};
        self.require(Need::Http)?;
        let req: RequestHead = serde_json::from_slice(head).map_err(|e| io_err(format!("invalid request: {e}")))?;
        let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|_| io_err(format!("invalid method '{}'", req.method)))?;
        let client = self.http_client()?;
        let mut rb = client.request(method, &req.url);
        for (k, v) in &req.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        if !body.is_empty() {
            rb = rb.body(body.to_vec());
        }
        let (status, headers, bytes) = self
            .rt
            .block_on(async {
                let resp = rb.send().await?;
                let status = resp.status().as_u16();
                let headers: Vec<(String, String)> =
                    resp.headers().iter().map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
                let bytes = resp.bytes().await?;
                Ok::<_, reqwest::Error>((status, headers, bytes))
            })
            // only scheme and host in errors: paths and queries can carry secrets
            // (Telegram puts the bot token into the path, presigned URLs a signature)
            .map_err(|e| {
                let e = e.without_url();
                match tls::certificate_hint(&e) {
                    Some(hint) => io_err(format!("HTTP {}: {} ({hint})", origin(&req.url), with_causes(&e))),
                    None => io_err(format!("HTTP {}: {}", origin(&req.url), with_causes(&e))),
                }
            })?;
        let head = serde_json::to_vec(&ResponseHead { status, headers }).map_err(io_err)?;
        Ok((head, bytes.to_vec()))
    }

    /// Wall-clock time in milliseconds since the Unix epoch.
    pub fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }

    pub fn fs_write(&self, name: &str, data: &[u8]) -> HostResult<()> {
        let path = self.file(name)?;
        // write to a temporary file first, so a crash never leaves half a file
        let tmp = path.with_extension(format!("tmp-{}", self.next.fetch_add(1, Ordering::Relaxed)));
        std::fs::write(&tmp, data).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            write_err(e)
        })?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            write_err(e)
        })
    }

    pub fn fs_read(&self, name: &str) -> HostResult<Vec<u8>> {
        let path = self.file(name)?;
        match std::fs::read(&path) {
            Ok(data) => Ok(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((abi::NOT_FOUND, format!("{name} not found"))),
            Err(e) => Err(io_err(e)),
        }
    }

    pub fn fs_exists(&self, name: &str) -> HostResult<bool> {
        let path = self.file(name)?;
        Ok(std::fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false))
    }

    pub fn fs_delete(&self, name: &str) -> HostResult<()> {
        let path = self.file(name)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(e)),
        }
    }

    pub fn fs_list(&self) -> HostResult<Vec<String>> {
        self.require(Need::Fs)?;
        let dir = self.dir.as_ref().ok_or((abi::ERROR, "no directory granted to this node".to_string()))?;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(io_err)? {
            let entry = entry.map_err(io_err)?;
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false)
                && let Some(name) = entry.file_name().to_str()
                && !name.contains(".tmp-")
            {
                names.push(name.to_string());
            }
        }
        Ok(names)
    }
}

// ---------------------------------------------------------------------------
// native plugins: the C table

/// The table handed to a native plugin, plus the state it points to. Boxed,
/// so both addresses stay put while the node is open.
pub(crate) struct HostTable {
    table: Box<HostV1>,
    _ctx: Box<HostCtx>,
}

impl HostTable {
    pub fn new(ctx: HostCtx) -> Self {
        let mut ctx = Box::new(ctx);
        let table = Box::new(HostV1 {
            size: std::mem::size_of::<HostV1>(),
            abi_version: abi::ABI_VERSION,
            ctx: (&mut *ctx) as *mut HostCtx as *mut c_void,
            log,
            tcp_connect,
            tls_connect,
            start_tls,
            read,
            write_all,
            close,
            fs_write,
            fs_read,
            fs_exists,
            fs_delete,
            fs_list,
            http_request,
            now_ms,
            read_timeout,
            random,
            card_open,
            card_transmit,
            card_close,
        });
        Self { table, _ctx: ctx }
    }

    pub fn as_ptr(&self) -> *const HostV1 {
        &*self.table
    }
}

// SAFETY: HostCtx is only shared behind locks/atomics; the table is read-only.
unsafe impl Send for HostTable {}
unsafe impl Sync for HostTable {}

/// Runs a host function body: catches panics, reports errors to `err`.
fn run(err: Sink, f: impl FnOnce() -> HostResult<()>) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => abi::OK,
        Ok(Err((code, msg))) => {
            // SAFETY: the plugin keeps `err` valid during the call
            unsafe { err.send(msg.as_bytes()) };
            code
        }
        Err(_) => {
            unsafe { err.send(b"host error") };
            abi::ERROR
        }
    }
}

/// # Safety
/// `ctx` is the pointer from our own table.
unsafe fn ctx<'a>(ctx: *mut c_void) -> &'a HostCtx {
    unsafe { &*(ctx as *const HostCtx) }
}

fn text<'a>(s: Slice) -> HostResult<&'a str> {
    // SAFETY: the plugin keeps the slice valid during the call
    unsafe { s.as_str() }.map_err(|_| (abi::ERROR, "argument is not valid UTF-8".to_string()))
}

unsafe extern "C" fn log(c: *mut c_void, level: u32, msg: Slice) {
    let _ = catch_unwind(|| {
        let msg = String::from_utf8_lossy(unsafe { msg.as_bytes() });
        unsafe { ctx(c) }.log(level, &msg);
    });
}

unsafe extern "C" fn tcp_connect(c: *mut c_void, host: Slice, port: u16, out: *mut u64, err: Sink) -> i32 {
    run(err, || {
        let id = unsafe { ctx(c) }.tcp_connect(text(host)?, port)?;
        unsafe { *out = id };
        Ok(())
    })
}

unsafe extern "C" fn tls_connect(c: *mut c_void, host: Slice, port: u16, out: *mut u64, err: Sink) -> i32 {
    run(err, || {
        let id = unsafe { ctx(c) }.tls_connect(text(host)?, port)?;
        unsafe { *out = id };
        Ok(())
    })
}

unsafe extern "C" fn start_tls(c: *mut c_void, stream: u64, server_name: Slice, err: Sink) -> i32 {
    run(err, || unsafe { ctx(c) }.start_tls(stream, text(server_name)?))
}

unsafe extern "C" fn read(c: *mut c_void, stream: u64, buf: *mut u8, cap: usize, out_len: *mut usize, err: Sink) -> i32 {
    run(err, || {
        let n = if cap == 0 || buf.is_null() {
            0
        } else {
            // SAFETY: the plugin provides `cap` writable bytes
            let dst = unsafe { std::slice::from_raw_parts_mut(buf, cap) };
            unsafe { ctx(c) }.read(stream, dst)?
        };
        unsafe { *out_len = n };
        Ok(())
    })
}

unsafe extern "C" fn write_all(c: *mut c_void, stream: u64, data: Slice, err: Sink) -> i32 {
    run(err, || unsafe { ctx(c) }.write_all(stream, unsafe { data.as_bytes() }))
}

unsafe extern "C" fn close(c: *mut c_void, stream: u64) {
    let _ = catch_unwind(|| unsafe { ctx(c) }.close(stream));
}

unsafe extern "C" fn fs_write(c: *mut c_void, name: Slice, data: Slice, err: Sink) -> i32 {
    run(err, || unsafe { ctx(c) }.fs_write(text(name)?, unsafe { data.as_bytes() }))
}

unsafe extern "C" fn fs_read(c: *mut c_void, name: Slice, out: Sink, err: Sink) -> i32 {
    run(err, || {
        let data = unsafe { ctx(c) }.fs_read(text(name)?)?;
        unsafe { out.send(&data) };
        Ok(())
    })
}

unsafe extern "C" fn fs_exists(c: *mut c_void, name: Slice, out: *mut u8, err: Sink) -> i32 {
    run(err, || {
        let found = unsafe { ctx(c) }.fs_exists(text(name)?)?;
        unsafe { *out = found as u8 };
        Ok(())
    })
}

unsafe extern "C" fn fs_delete(c: *mut c_void, name: Slice, err: Sink) -> i32 {
    run(err, || unsafe { ctx(c) }.fs_delete(text(name)?))
}

unsafe extern "C" fn http_request(c: *mut c_void, request: Slice, body: Slice, out_head: Sink, out_body: Sink, err: Sink) -> i32 {
    run(err, || {
        let (head, data) = unsafe { ctx(c) }.http_request(unsafe { request.as_bytes() }, unsafe { body.as_bytes() })?;
        unsafe {
            out_head.send(&head);
            out_body.send(&data);
        }
        Ok(())
    })
}

unsafe extern "C" fn read_timeout(c: *mut c_void, stream: u64, buf: *mut u8, cap: usize, timeout_ms: u32, out_len: *mut usize, err: Sink) -> i32 {
    let mut timed_out = false;
    let code = run(err, || {
        let n = if cap == 0 || buf.is_null() {
            0
        } else {
            // SAFETY: the plugin provides `cap` writable bytes
            let dst = unsafe { std::slice::from_raw_parts_mut(buf, cap) };
            match unsafe { ctx(c) }.read_timeout(stream, dst, timeout_ms)? {
                Some(n) => n,
                None => {
                    timed_out = true;
                    0
                }
            }
        };
        unsafe { *out_len = n };
        Ok(())
    });
    if timed_out { abi::TIMEOUT } else { code }
}

unsafe extern "C" fn card_open(c: *mut c_void, filter: Slice, out: *mut u64, err: Sink) -> i32 {
    run(err, || {
        let filter = unsafe { filter.as_str() }.map_err(|_| io_err("reader filter is not valid UTF-8"))?;
        let id = unsafe { ctx(c) }.card_open(filter)?;
        unsafe { *out = id };
        Ok(())
    })
}

unsafe extern "C" fn card_transmit(c: *mut c_void, card: u64, apdu: Slice, out: Sink, err: Sink) -> i32 {
    run(err, || {
        let answer = unsafe { ctx(c) }.card_transmit(card, unsafe { apdu.as_bytes() })?;
        unsafe { out.send(&answer) };
        Ok(())
    })
}

unsafe extern "C" fn card_close(c: *mut c_void, card: u64) {
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe { ctx(c) }.card_close(card)));
}

unsafe extern "C" fn random(_c: *mut c_void, buf: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return abi::OK;
    }
    if buf.is_null() {
        return abi::ERROR;
    }
    // SAFETY: the plugin provides `len` writable bytes
    let dst = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    if getrandom::fill(dst).is_ok() { abi::OK } else { abi::ERROR }
}

unsafe extern "C" fn now_ms(c: *mut c_void) -> u64 {
    catch_unwind(|| unsafe { ctx(c) }.now_ms()).unwrap_or(0)
}

unsafe extern "C" fn fs_list(c: *mut c_void, out_name: Sink, err: Sink) -> i32 {
    run(err, || {
        for name in unsafe { ctx(c) }.fs_list()? {
            unsafe { out_name.send(name.as_bytes()) };
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use mistarcs_plugin_sdk::{Host, Need};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// TCP through the host works; anything not declared in the manifest is refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn tcp_through_host_and_undeclared_needs_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let rt = Handle::current();
        let (echo, tls_err, fs_err) = tokio::task::spawn_blocking(move || {
            let table = HostTable::new(HostCtx::new("test".into(), vec![Need::Tcp], ProxyConfig::default(), "tag".into(), None, rt));
            let host = unsafe { Host::from_raw(table.as_ptr()) };
            let mut s = host.tcp_connect("127.0.0.1", port).unwrap();
            s.write_all(b"hello").unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            let tls_err = host.tls_connect("127.0.0.1", port).err().unwrap().to_string();
            let fs_err = host.fs_read("x").err().unwrap().to_string();
            drop(s);
            (buf, tls_err, fs_err)
        })
        .await
        .unwrap();
        assert_eq!(&echo, b"hello");
        assert!(tls_err.contains("did not declare 'tls'"), "{tls_err}");
        assert!(fs_err.contains("did not declare 'fs'"), "{fs_err}");
    }
}
