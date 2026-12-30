//! The plugin's view of the host: network, TLS, files and logging, all done by
//! the host on the plugin's behalf.

#[cfg(not(target_arch = "wasm32"))]
pub use native::{Card, Host, HostStream};
#[cfg(target_arch = "wasm32")]
pub use wasm::{Card, Host, HostStream};

/// Log level for [`Host::log`].
#[derive(Debug, Clone, Copy)]
pub enum Level {
    Error,
    Warn,
    Info,
    Debug,
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::io;

    use super::Level;
    use crate::abi::{self, HostV1, Sink, Slice};
    use crate::{Error, Result};

    /// Access to the host's functions. Cheap to copy; valid while the node is open.
    #[derive(Clone, Copy)]
    pub struct Host {
        vt: *const HostV1,
    }

    // SAFETY: the host guarantees its functions may be called from any thread.
    unsafe impl Send for Host {}
    unsafe impl Sync for Host {}

    /// Turns a status code plus error buffer into a `Result`.
    fn status(code: i32, err: Vec<u8>) -> Result<()> {
        let msg = || String::from_utf8_lossy(&err).into_owned();
        match code {
            abi::OK => Ok(()),
            abi::NOT_FOUND => Err(Error::NotFound(msg())),
            abi::FULL => Err(Error::Full(msg())),
            abi::DENIED => Err(Error::Other(format!("denied by the host: {}", msg()))),
            _ => Err(Error::Other(msg())),
        }
    }

    impl Host {
        /// # Safety
        /// `vt` must point to a host table that stays valid while the node is open.
        #[doc(hidden)]
        pub unsafe fn from_raw(vt: *const HostV1) -> Self {
            Self { vt }
        }

        fn vt(&self) -> &HostV1 {
            // SAFETY: guaranteed by `from_raw`
            unsafe { &*self.vt }
        }

        pub fn log(&self, level: Level, msg: &str) {
            let lvl = match level {
                Level::Error => abi::LOG_ERROR,
                Level::Warn => abi::LOG_WARN,
                Level::Info => abi::LOG_INFO,
                Level::Debug => abi::LOG_DEBUG,
            };
            let vt = self.vt();
            unsafe { (vt.log)(vt.ctx, lvl, Slice::of(msg.as_bytes())) };
        }

        /// TCP connection through the host's transport (direct or SOCKS/Tor).
        pub fn tcp_connect(&self, host: &str, port: u16) -> Result<HostStream> {
            self.connect(host, port, false)
        }

        /// The host table, if it has the ABI 1.1 functions.
        fn v11(&self) -> Result<&HostV1> {
            let vt = self.vt();
            if vt.size < std::mem::offset_of!(HostV1, read_timeout) {
                return Err(Error::msg("the host is too old for this plugin (needs plugin ABI 1.1)"));
            }
            Ok(vt)
        }

        /// The host table, if it has the ABI 1.2 functions.
        fn v12(&self) -> Result<&HostV1> {
            let vt = self.vt();
            if vt.size < std::mem::offset_of!(HostV1, random) {
                return Err(Error::msg("the host is too old for this plugin (needs plugin ABI 1.2)"));
            }
            Ok(vt)
        }

        /// Fills `buf` with secure random bytes from the host's operating system.
        pub fn random(&self, buf: &mut [u8]) -> Result<()> {
            let vt = self.vt();
            if vt.size < std::mem::offset_of!(HostV1, card_open) {
                return Err(Error::msg("the host is too old for this plugin (needs plugin ABI 1.3)"));
            }
            match unsafe { (vt.random)(vt.ctx, buf.as_mut_ptr(), buf.len()) } {
                abi::OK => Ok(()),
                _ => Err(Error::msg("the host has no random numbers")),
            }
        }

        /// Opens the first smart card whose reader name contains `filter`,
        /// held exclusively until the [`Card`] is dropped. Needs `smartcard`.
        pub fn card_open(&self, filter: &str) -> Result<Card> {
            let vt = self.vt();
            if vt.size < std::mem::size_of::<HostV1>() {
                return Err(Error::msg("the host is too old for this plugin (needs plugin ABI 1.4)"));
            }
            let (mut id, mut err) = (0u64, Vec::new());
            let code = unsafe { (vt.card_open)(vt.ctx, Slice::of(filter.as_bytes()), &mut id, Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(Card { host: *self, id })
        }

        /// An HTTP request through the host's transport, with the host's TLS.
        /// Redirects are not followed. Needs `http` in the manifest.
        pub fn http(&self, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<crate::HttpResponse> {
            let vt = self.v11()?;
            let req = crate::http::request_json(method, url, headers);
            let (mut head, mut out, mut err) = (Vec::new(), Vec::new(), Vec::new());
            let code = unsafe {
                (vt.http_request)(vt.ctx, Slice::of(&req), Slice::of(body), Sink::bytes(&mut head), Sink::bytes(&mut out), Sink::bytes(&mut err))
            };
            status(code, err)?;
            crate::http::response(&head, out)
        }

        /// Wall-clock time in milliseconds since the Unix epoch.
        pub fn now_ms(&self) -> u64 {
            match self.v11() {
                Ok(vt) => unsafe { (vt.now_ms)(vt.ctx) },
                Err(_) => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0),
            }
        }

        /// TCP + TLS, done by the host with its certificate policy.
        pub fn tls_connect(&self, host: &str, port: u16) -> Result<HostStream> {
            self.connect(host, port, true)
        }

        fn connect(&self, host: &str, port: u16, tls: bool) -> Result<HostStream> {
            let vt = self.vt();
            let mut id = 0u64;
            let mut err = Vec::new();
            let f = if tls { vt.tls_connect } else { vt.tcp_connect };
            let code = unsafe { f(vt.ctx, Slice::of(host.as_bytes()), port, &mut id, Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(HostStream { host: *self, id: Some(id) })
        }

        /// Writes a file in the node's granted directory (flat names only).
        pub fn fs_write(&self, name: &str, data: &[u8]) -> Result<()> {
            let vt = self.vt();
            let mut err = Vec::new();
            let code = unsafe { (vt.fs_write)(vt.ctx, Slice::of(name.as_bytes()), Slice::of(data), Sink::bytes(&mut err)) };
            status(code, err)
        }

        /// Reads a file; [`Error::NotFound`] if it does not exist.
        pub fn fs_read(&self, name: &str) -> Result<Vec<u8>> {
            let vt = self.vt();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = unsafe { (vt.fs_read)(vt.ctx, Slice::of(name.as_bytes()), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(out)
        }

        pub fn fs_exists(&self, name: &str) -> Result<bool> {
            let vt = self.vt();
            let mut found = 0u8;
            let mut err = Vec::new();
            let code = unsafe { (vt.fs_exists)(vt.ctx, Slice::of(name.as_bytes()), &mut found, Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(found != 0)
        }

        pub fn fs_delete(&self, name: &str) -> Result<()> {
            let vt = self.vt();
            let mut err = Vec::new();
            let code = unsafe { (vt.fs_delete)(vt.ctx, Slice::of(name.as_bytes()), Sink::bytes(&mut err)) };
            status(code, err)
        }

        pub fn fs_list(&self) -> Result<Vec<String>> {
            let vt = self.vt();
            let (mut items, mut err) = (Vec::new(), Vec::new());
            let code = unsafe { (vt.fs_list)(vt.ctx, Sink::items(&mut items), Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(items.into_iter().map(|b| String::from_utf8_lossy(&b).into_owned()).collect())
        }
    }

    /// A smart card held exclusively by this plugin; released on drop.
    pub struct Card {
        host: Host,
        id: u64,
    }

    impl Card {
        /// Sends one APDU; returns the raw answer (data + status word).
        pub fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>> {
            let vt = self.host.vt();
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = unsafe { (vt.card_transmit)(vt.ctx, self.id, Slice::of(apdu), Sink::bytes(&mut out), Sink::bytes(&mut err)) };
            status(code, err)?;
            Ok(out)
        }
    }

    impl Drop for Card {
        fn drop(&mut self) {
            let vt = self.host.vt();
            unsafe { (vt.card_close)(vt.ctx, self.id) };
        }
    }

    /// A connection opened by the host. Implements [`io::Read`] and [`io::Write`],
    /// so ordinary synchronous protocol code can run on top of it. Closed on drop.
    pub struct HostStream {
        host: Host,
        id: Option<u64>,
    }

    impl HostStream {
        fn id(&self) -> io::Result<u64> {
            self.id.ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "stream is closed"))
        }

        /// Upgrades this connection to TLS (e.g. after FTP `AUTH TLS`).
        pub fn start_tls(&mut self, server_name: &str) -> Result<()> {
            let id = self.id()?;
            let vt = self.host.vt();
            let mut err = Vec::new();
            let code = unsafe { (vt.start_tls)(vt.ctx, id, Slice::of(server_name.as_bytes()), Sink::bytes(&mut err)) };
            status(code, err)
        }

        /// Reads with a time limit: `Ok(None)` if no data came within
        /// `timeout_ms` (nothing is lost), `Ok(Some(0))` at the end of the
        /// stream. For async protocol code that must not block forever.
        pub fn read_timeout(&mut self, buf: &mut [u8], timeout_ms: u32) -> io::Result<Option<usize>> {
            let id = self.id()?;
            let vt = self.host.v12().map_err(|e| io::Error::other(e.to_string()))?;
            let mut n = 0usize;
            let mut err = Vec::new();
            let code = unsafe { (vt.read_timeout)(vt.ctx, id, buf.as_mut_ptr(), buf.len(), timeout_ms, &mut n, Sink::bytes(&mut err)) };
            if code == abi::TIMEOUT {
                return Ok(None);
            }
            status(code, err).map_err(|e| io::Error::other(e.to_string()))?;
            Ok(Some(n.min(buf.len())))
        }
    }

    impl io::Read for HostStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let id = self.id()?;
            let vt = self.host.vt();
            let mut n = 0usize;
            let mut err = Vec::new();
            let code = unsafe { (vt.read)(vt.ctx, id, buf.as_mut_ptr(), buf.len(), &mut n, Sink::bytes(&mut err)) };
            status(code, err).map_err(|e| io::Error::other(e.to_string()))?;
            Ok(n.min(buf.len()))
        }
    }

    impl io::Write for HostStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let id = self.id()?;
            let vt = self.host.vt();
            let mut err = Vec::new();
            let code = unsafe { (vt.write_all)(vt.ctx, id, Slice::of(buf), Sink::bytes(&mut err)) };
            status(code, err).map_err(|e| io::Error::other(e.to_string()))?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(()) // write_all hands the data to the host's transport immediately
        }
    }

    impl Drop for HostStream {
        fn drop(&mut self) {
            if let Some(id) = self.id.take() {
                let vt = self.host.vt();
                unsafe { (vt.close)(vt.ctx, id) };
            }
        }
    }
}

/// WASM plugins: the host functions are imports of the module `mistarcs`.
#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::io;

    use super::Level;
    use crate::abi;
    use crate::{Error, Result};

    #[link(wasm_import_module = "mistarcs")]
    unsafe extern "C" {
        fn log(level: u32, ptr: *const u8, len: usize);
        fn tcp_connect(host: *const u8, hlen: usize, port: u32) -> i64;
        fn tls_connect(host: *const u8, hlen: usize, port: u32) -> i64;
        fn start_tls(stream: i64, name: *const u8, nlen: usize) -> i32;
        fn read(stream: i64, buf: *mut u8, cap: usize) -> i64;
        fn write_all(stream: i64, ptr: *const u8, len: usize) -> i32;
        fn close(stream: i64);
        fn fs_write(name: *const u8, nlen: usize, data: *const u8, dlen: usize) -> i32;
        fn fs_read(name: *const u8, nlen: usize) -> i64;
        fn fs_exists(name: *const u8, nlen: usize) -> i32;
        fn fs_delete(name: *const u8, nlen: usize) -> i32;
        fn fs_list() -> i64;
        fn take(buf: *mut u8, cap: usize) -> i64;
        fn last_error(buf: *mut u8, cap: usize) -> i64;
        fn http_request(req: *const u8, rlen: usize, body: *const u8, blen: usize) -> i64;
        fn now_ms() -> i64;
        fn read_timeout(stream: i64, buf: *mut u8, cap: usize, timeout_ms: u32) -> i64;
        fn random(buf: *mut u8, len: usize) -> i32;
        fn card_open(filter: *const u8, flen: usize) -> i64;
        fn card_transmit(card: i64, apdu: *const u8, len: usize) -> i64;
        fn card_close(card: i64);
    }

    /// The host's last error message.
    fn message() -> String {
        let mut buf = vec![0u8; 512];
        let n = unsafe { last_error(buf.as_mut_ptr(), buf.len()) };
        if n as usize > buf.len() {
            buf.resize(n as usize, 0);
            unsafe { last_error(buf.as_mut_ptr(), buf.len()) };
        }
        buf.truncate(n.max(0) as usize);
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn fail(code: i32) -> Error {
        match code {
            abi::NOT_FOUND => Error::NotFound(message()),
            abi::FULL => Error::Full(message()),
            abi::DENIED => Error::Other(format!("denied by the host: {}", message())),
            _ => Error::Other(message()),
        }
    }

    fn value(v: i64) -> Result<u64> {
        if v >= 0 { Ok(v as u64) } else { Err(fail((-v) as i32)) }
    }

    fn status(code: i32) -> Result<()> {
        if code == abi::OK { Ok(()) } else { Err(fail(code)) }
    }

    /// Fetches the host's pending result (after `fs_read` / `fs_list`).
    fn pending(size: u64) -> Vec<u8> {
        let mut buf = vec![0u8; size as usize];
        let n = unsafe { take(buf.as_mut_ptr(), buf.len()) };
        buf.truncate(n.max(0) as usize);
        buf
    }

    /// Access to the host's functions.
    #[derive(Clone, Copy)]
    pub struct Host {
        _private: (),
    }

    impl Host {
        #[doc(hidden)]
        pub fn wasm() -> Self {
            Self { _private: () }
        }

        pub fn log(&self, level: Level, msg: &str) {
            let lvl = match level {
                Level::Error => abi::LOG_ERROR,
                Level::Warn => abi::LOG_WARN,
                Level::Info => abi::LOG_INFO,
                Level::Debug => abi::LOG_DEBUG,
            };
            unsafe { log(lvl, msg.as_ptr(), msg.len()) };
        }

        pub fn tcp_connect(&self, host: &str, port: u16) -> Result<HostStream> {
            let id = value(unsafe { tcp_connect(host.as_ptr(), host.len(), port as u32) })?;
            Ok(HostStream { id: Some(id as i64) })
        }

        pub fn tls_connect(&self, host: &str, port: u16) -> Result<HostStream> {
            let id = value(unsafe { tls_connect(host.as_ptr(), host.len(), port as u32) })?;
            Ok(HostStream { id: Some(id as i64) })
        }

        pub fn fs_write(&self, name: &str, data: &[u8]) -> Result<()> {
            status(unsafe { fs_write(name.as_ptr(), name.len(), data.as_ptr(), data.len()) })
        }

        pub fn fs_read(&self, name: &str) -> Result<Vec<u8>> {
            let size = value(unsafe { fs_read(name.as_ptr(), name.len()) })?;
            Ok(pending(size))
        }

        pub fn fs_exists(&self, name: &str) -> Result<bool> {
            let r = unsafe { fs_exists(name.as_ptr(), name.len()) };
            if r < 0 { Err(fail(-r)) } else { Ok(r == 1) }
        }

        pub fn fs_delete(&self, name: &str) -> Result<()> {
            status(unsafe { fs_delete(name.as_ptr(), name.len()) })
        }

        pub fn fs_list(&self) -> Result<Vec<String>> {
            let size = value(unsafe { fs_list() })?;
            let text = String::from_utf8_lossy(&pending(size)).into_owned();
            Ok(text.lines().filter(|l| !l.is_empty()).map(String::from).collect())
        }

        /// An HTTP request through the host's transport, with the host's TLS.
        /// Redirects are not followed. Needs `http` in the manifest.
        pub fn http(&self, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<crate::HttpResponse> {
            let req = crate::http::request_json(method, url, headers);
            let size = value(unsafe { http_request(req.as_ptr(), req.len(), body.as_ptr(), body.len()) })?;
            // pending: 4-byte little-endian head length, head JSON, body
            let all = pending(size);
            if all.len() < 4 {
                return Err(Error::msg("invalid HTTP response from host"));
            }
            let head_len = u32::from_le_bytes([all[0], all[1], all[2], all[3]]) as usize;
            if all.len() < 4 + head_len {
                return Err(Error::msg("invalid HTTP response from host"));
            }
            crate::http::response(&all[4..4 + head_len], all[4 + head_len..].to_vec())
        }

        /// Wall-clock time in milliseconds since the Unix epoch.
        pub fn now_ms(&self) -> u64 {
            unsafe { now_ms() }.max(0) as u64
        }

        /// Fills `buf` with secure random bytes from the host's operating system.
        pub fn random(&self, buf: &mut [u8]) -> Result<()> {
            status(unsafe { random(buf.as_mut_ptr(), buf.len()) })
        }

        /// Opens the first smart card whose reader name contains `filter`,
        /// held exclusively until the [`Card`] is dropped. Needs `smartcard`.
        pub fn card_open(&self, filter: &str) -> Result<Card> {
            let id = value(unsafe { card_open(filter.as_ptr(), filter.len()) })?;
            Ok(Card { id: id as i64 })
        }
    }

    /// A smart card held exclusively by this plugin; released on drop.
    pub struct Card {
        id: i64,
    }

    impl Card {
        /// Sends one APDU; returns the raw answer (data + status word).
        pub fn transmit(&self, apdu: &[u8]) -> Result<Vec<u8>> {
            let size = value(unsafe { card_transmit(self.id, apdu.as_ptr(), apdu.len()) })?;
            Ok(pending(size))
        }
    }

    impl Drop for Card {
        fn drop(&mut self) {
            unsafe { card_close(self.id) };
        }
    }

    /// A connection opened by the host; closed on drop.
    pub struct HostStream {
        id: Option<i64>,
    }

    impl HostStream {
        fn id(&self) -> io::Result<i64> {
            self.id.ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "stream is closed"))
        }

        /// Upgrades this connection to TLS (e.g. after FTP `AUTH TLS`).
        pub fn start_tls(&mut self, server_name: &str) -> Result<()> {
            let id = self.id()?;
            status(unsafe { start_tls(id, server_name.as_ptr(), server_name.len()) })
        }

        /// Reads with a time limit: `Ok(None)` if no data came within
        /// `timeout_ms` (nothing is lost), `Ok(Some(0))` at the end of the
        /// stream. For async protocol code that must not block forever.
        pub fn read_timeout(&mut self, buf: &mut [u8], timeout_ms: u32) -> io::Result<Option<usize>> {
            let id = self.id()?;
            let r = unsafe { read_timeout(id, buf.as_mut_ptr(), buf.len(), timeout_ms) };
            if r == -(abi::TIMEOUT as i64) {
                return Ok(None);
            }
            let n = value(r).map_err(|e| io::Error::other(e.to_string()))?;
            Ok(Some((n as usize).min(buf.len())))
        }
    }

    impl io::Read for HostStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let id = self.id()?;
            let n = value(unsafe { read(id, buf.as_mut_ptr(), buf.len()) }).map_err(|e| io::Error::other(e.to_string()))?;
            Ok((n as usize).min(buf.len()))
        }
    }

    impl io::Write for HostStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let id = self.id()?;
            status(unsafe { write_all(id, buf.as_ptr(), buf.len()) }).map_err(|e| io::Error::other(e.to_string()))?;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Drop for HostStream {
        fn drop(&mut self) {
            if let Some(id) = self.id.take() {
                unsafe { close(id) };
            }
        }
    }
}
