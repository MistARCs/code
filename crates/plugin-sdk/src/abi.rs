//! The binary interface between the MistARCs host and a native plugin (v1).
//!
//! Plain C layout (`repr(C)`), so a plugin does not have to be built with the
//! same Rust compiler as the host. Rules:
//!
//! - **No memory changes owner.** Variable-size results are handed to a
//!   [`Sink`] owned by the receiver, which copies them; plugin and host may use
//!   different allocators.
//! - Every table starts with its `size` and `abi_version`, so fields can be
//!   appended later without breaking older plugins or hosts.
//! - Functions return a status code; on failure a message goes to `err`.
//! - Panics never cross the boundary; they become [`ERROR`].
//!
//! A plugin exports one symbol, [`ENTRY_SYMBOL`], returning a [`PluginV1`].

use std::ffi::c_void;

/// The ABI version described here.
pub const ABI_VERSION: u32 = 1;

/// Name of the function every plugin exports: `fn() -> *const PluginV1`.
pub const ENTRY_SYMBOL: &[u8] = b"mistarcs_plugin_v1\0";

/// Success.
pub const OK: i32 = 0;
/// The object does not exist.
pub const NOT_FOUND: i32 = 1;
/// Any other failure; a message is written to `err`.
pub const ERROR: i32 = 2;
/// The host refused the request (e.g. a capability the plugin did not declare).
pub const DENIED: i32 = 3;
/// No data within the time limit (`read_timeout`); nothing was lost.
pub const TIMEOUT: i32 = 4;
/// The storage has no room left (quota or disk full); the object was not
/// stored. Older hosts treat it like [`ERROR`].
pub const FULL: i32 = 5;

/// Log levels for [`HostV1::log`].
pub const LOG_ERROR: u32 = 1;
pub const LOG_WARN: u32 = 2;
pub const LOG_INFO: u32 = 3;
pub const LOG_DEBUG: u32 = 4;

/// Borrowed bytes, valid only for the duration of the call.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Slice {
    pub ptr: *const u8,
    pub len: usize,
}

impl Slice {
    pub fn of(bytes: &[u8]) -> Self {
        Self { ptr: bytes.as_ptr(), len: bytes.len() }
    }

    /// # Safety
    /// `ptr` must be valid for `len` bytes for the lifetime `'a`.
    pub unsafe fn as_bytes<'a>(self) -> &'a [u8] {
        if self.len == 0 || self.ptr.is_null() {
            return &[];
        }
        // SAFETY: guaranteed by the caller
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// # Safety
    /// As [`Slice::as_bytes`].
    pub unsafe fn as_str<'a>(self) -> Result<&'a str, std::str::Utf8Error> {
        // SAFETY: guaranteed by the caller
        std::str::from_utf8(unsafe { self.as_bytes() })
    }
}

/// A receiver for variable-size data. The callee calls `push` (possibly
/// several times, e.g. once per list item); the receiver copies the bytes.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sink {
    pub ctx: *mut c_void,
    pub push: unsafe extern "C" fn(ctx: *mut c_void, data: Slice),
}

unsafe extern "C" fn push_extend(ctx: *mut c_void, data: Slice) {
    // SAFETY: ctx was created from `&mut Vec<u8>` in `Sink::bytes`
    let v = unsafe { &mut *(ctx as *mut Vec<u8>) };
    v.extend_from_slice(unsafe { data.as_bytes() });
}

unsafe extern "C" fn push_item(ctx: *mut c_void, data: Slice) {
    // SAFETY: ctx was created from `&mut Vec<Vec<u8>>` in `Sink::items`
    let v = unsafe { &mut *(ctx as *mut Vec<Vec<u8>>) };
    v.push(unsafe { data.as_bytes() }.to_vec());
}

impl Sink {
    /// A sink appending everything pushed to `v`.
    pub fn bytes(v: &mut Vec<u8>) -> Self {
        Self { ctx: v as *mut Vec<u8> as *mut c_void, push: push_extend }
    }

    /// A sink collecting every push as a separate item.
    pub fn items(v: &mut Vec<Vec<u8>>) -> Self {
        Self { ctx: v as *mut Vec<Vec<u8>> as *mut c_void, push: push_item }
    }

    /// # Safety
    /// The sink must still be valid (its receiver alive).
    pub unsafe fn send(self, data: &[u8]) {
        // SAFETY: guaranteed by the caller
        unsafe { (self.push)(self.ctx, Slice::of(data)) }
    }
}

/// Capabilities of an opened node.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct CapsV1 {
    /// Largest object the node can store; 0 = no limit.
    pub max_object_size: u64,
    /// 1 if `list` is supported.
    pub can_list: u8,
    /// Recommended number of parallel requests.
    pub streams: u32,
}

/// An opened node, owned by the plugin.
pub type Node = *mut c_void;

/// The plugin's function table.
#[repr(C)]
pub struct PluginV1 {
    pub size: usize,
    pub abi_version: u32,
    /// Writes the manifest (JSON) to `out`.
    pub manifest: unsafe extern "C" fn(out: Sink),
    /// Opens a node. `host` stays valid until `close`; `options_json` is a JSON
    /// object of string values.
    pub open: unsafe extern "C" fn(host: *const HostV1, options_json: Slice, out_node: *mut Node, err: Sink) -> i32,
    pub close: unsafe extern "C" fn(node: Node),
    pub capabilities: unsafe extern "C" fn(node: Node, out: *mut CapsV1),
    /// Stores `data` under the suggested `key`; writes the locator to `out_locator`.
    pub put: unsafe extern "C" fn(node: Node, key: Slice, data: Slice, out_locator: Sink, err: Sink) -> i32,
    pub get: unsafe extern "C" fn(node: Node, locator: Slice, out_data: Sink, err: Sink) -> i32,
    pub exists: unsafe extern "C" fn(node: Node, locator: Slice, out: *mut u8, err: Sink) -> i32,
    pub delete: unsafe extern "C" fn(node: Node, locator: Slice, err: Sink) -> i32,
    /// Pushes every locator to `out_key`, one push per locator.
    pub list: unsafe extern "C" fn(node: Node, out_key: Sink, err: Sink) -> i32,

    // ---- added later: the host checks `size` before calling ----
    /// A named operation beyond storage (security providers: `status`,
    /// `respond`, ...). Plugins without it answer `ERROR`.
    pub call: unsafe extern "C" fn(node: Node, op: Slice, input: Slice, out: Sink, err: Sink) -> i32,
}

/// The host's function table, handed to the plugin when a node is opened. All
/// functions may be called from several threads at once.
#[repr(C)]
pub struct HostV1 {
    pub size: usize,
    pub abi_version: u32,
    pub ctx: *mut c_void,
    pub log: unsafe extern "C" fn(ctx: *mut c_void, level: u32, msg: Slice),
    /// TCP connection through the host's transport (direct or SOCKS/Tor).
    /// Needs `tcp` in the manifest. Writes a stream handle to `out`.
    pub tcp_connect: unsafe extern "C" fn(ctx: *mut c_void, host: Slice, port: u16, out: *mut u64, err: Sink) -> i32,
    /// As `tcp_connect`, then TLS done by the host (host's certificate policy).
    /// Needs `tls`.
    pub tls_connect: unsafe extern "C" fn(ctx: *mut c_void, host: Slice, port: u16, out: *mut u64, err: Sink) -> i32,
    /// Upgrades an open stream to TLS (e.g. FTP `AUTH TLS`). Needs `tls`.
    pub start_tls: unsafe extern "C" fn(ctx: *mut c_void, stream: u64, server_name: Slice, err: Sink) -> i32,
    /// Reads up to `cap` bytes; `*out_len == 0` means end of stream.
    pub read: unsafe extern "C" fn(ctx: *mut c_void, stream: u64, buf: *mut u8, cap: usize, out_len: *mut usize, err: Sink) -> i32,
    pub write_all: unsafe extern "C" fn(ctx: *mut c_void, stream: u64, data: Slice, err: Sink) -> i32,
    pub close: unsafe extern "C" fn(ctx: *mut c_void, stream: u64),
    /// Files in the directory granted to the node (option `path`), flat names
    /// only. Need `fs`.
    pub fs_write: unsafe extern "C" fn(ctx: *mut c_void, name: Slice, data: Slice, err: Sink) -> i32,
    pub fs_read: unsafe extern "C" fn(ctx: *mut c_void, name: Slice, out: Sink, err: Sink) -> i32,
    pub fs_exists: unsafe extern "C" fn(ctx: *mut c_void, name: Slice, out: *mut u8, err: Sink) -> i32,
    pub fs_delete: unsafe extern "C" fn(ctx: *mut c_void, name: Slice, err: Sink) -> i32,
    /// Pushes every file name, one push per name.
    pub fs_list: unsafe extern "C" fn(ctx: *mut c_void, out_name: Sink, err: Sink) -> i32,

    // ---- added in ABI 1.1: check `size` before calling ----
    /// An HTTP request through the host's transport (direct or SOCKS/Tor,
    /// per-node isolation) with the host's TLS. `request` is JSON
    /// [`crate::http::RequestHead`]; the response head (JSON
    /// [`crate::http::ResponseHead`]) goes to `out_head`, the body to
    /// `out_body`. Redirects are not followed. Needs `http`.
    pub http_request: unsafe extern "C" fn(ctx: *mut c_void, request: Slice, body: Slice, out_head: Sink, out_body: Sink, err: Sink) -> i32,
    /// Wall-clock time in milliseconds since the Unix epoch (WASM plugins have
    /// no clock of their own).
    pub now_ms: unsafe extern "C" fn(ctx: *mut c_void) -> u64,

    // ---- added in ABI 1.2: check `size` before calling ----
    /// Like `read`, but gives up after `timeout_ms` without data and returns
    /// [`TIMEOUT`]; no data is lost then. Lets async protocol code (e.g. an SSH
    /// library on its own runtime) wait for data without blocking forever.
    pub read_timeout:
        unsafe extern "C" fn(ctx: *mut c_void, stream: u64, buf: *mut u8, cap: usize, timeout_ms: u32, out_len: *mut usize, err: Sink) -> i32,

    // ---- added in ABI 1.3: check `size` before calling ----
    /// Fills `len` bytes with cryptographically secure random numbers from the
    /// operating system (WASM plugins have no source of their own).
    pub random: unsafe extern "C" fn(ctx: *mut c_void, buf: *mut u8, len: usize) -> i32,

    // ---- added in ABI 1.4: check `size` before calling ----
    /// Opens the first smart card whose reader name contains `filter` and
    /// holds it exclusively (a transaction) until `card_close`. Needs
    /// `smartcard`. Writes a card handle to `out`.
    pub card_open: unsafe extern "C" fn(ctx: *mut c_void, filter: Slice, out: *mut u64, err: Sink) -> i32,
    /// Sends one APDU; the raw answer (data + status word) goes to `out`.
    pub card_transmit: unsafe extern "C" fn(ctx: *mut c_void, card: u64, apdu: Slice, out: Sink, err: Sink) -> i32,
    pub card_close: unsafe extern "C" fn(ctx: *mut c_void, card: u64),
}
