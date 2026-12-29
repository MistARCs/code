//! The interface between the MistARCs host and a WASM plugin (v1).
//!
//! A WASM plugin is a core WebAssembly module (`wasm32-unknown-unknown`, no
//! WASI): it has **no** access to files, network, clock or randomness of its
//! own — only the host functions imported from the module `mistarcs`. One
//! module instance serves one node; the host runs several instances of a node
//! for parallel streams.
//!
//! Guest exports (all `extern "C"`, pointers are offsets in the guest memory):
//!
//! | export | meaning |
//! |---|---|
//! | `memory` | the guest's linear memory |
//! | `mistarcs_abi() -> u32` | [`crate::abi::ABI_VERSION`] |
//! | `mistarcs_alloc(len) -> ptr` / `mistarcs_free(ptr, len)` | buffers the host writes arguments into |
//! | `mistarcs_manifest() -> status` | manifest JSON in the result buffer |
//! | `mistarcs_open(opts, len) -> status` | opens the node (options JSON) |
//! | `mistarcs_capabilities() -> status` | capabilities JSON in the result buffer |
//! | `mistarcs_put(key, klen, data, dlen) -> status` | locator in the result buffer |
//! | `mistarcs_get(loc, len) -> status` | data in the result buffer |
//! | `mistarcs_exists(loc, len) -> status` | result buffer: one byte, 1 = exists |
//! | `mistarcs_delete(loc, len) -> status` | |
//! | `mistarcs_list() -> status` | locators, one per line, in the result buffer |
//! | `mistarcs_call(op, oplen, in, inlen) -> status` | a named operation (security providers); answer in the result buffer |
//! | `mistarcs_result_ptr() -> ptr`, `mistarcs_result_len() -> len` | the result buffer (also the error message on failure) |
//!
//! Status codes are those of [`crate::abi`] (`OK`, `NOT_FOUND`, `ERROR`, `DENIED`).
//!
//! Host imports (module `mistarcs`). Functions returning `i64` give a value
//! `>= 0` on success and `-status` on failure; the message is then available
//! through `last_error`.
//!
//! | import | meaning |
//! |---|---|
//! | `log(level, ptr, len)` | |
//! | `tcp_connect(host, hlen, port) -> i64` | stream handle |
//! | `tls_connect(host, hlen, port) -> i64` | stream handle |
//! | `start_tls(stream, name, nlen) -> i32` | status |
//! | `read(stream, buf, cap) -> i64` | bytes read, 0 = end of stream |
//! | `write_all(stream, ptr, len) -> i32` | status |
//! | `close(stream)` | |
//! | `fs_write(name, nlen, data, dlen) -> i32` | status |
//! | `fs_read(name, nlen) -> i64` | size; fetch the data with `take` |
//! | `fs_exists(name, nlen) -> i32` | 1 / 0, or `-status` |
//! | `fs_delete(name, nlen) -> i32` | status |
//! | `fs_list() -> i64` | size of the names (one per line); fetch with `take` |
//! | `take(buf, cap) -> i64` | copies the pending result of `fs_read`/`fs_list` |
//! | `last_error(buf, cap) -> i64` | copies the last error message |
//! | `http_request(req, rlen, body, blen) -> i64` | (ABI 1.1) request JSON + body; the response waits for `take`: 4-byte little-endian head length, head JSON, body |
//! | `now_ms() -> i64` | (ABI 1.1) milliseconds since the Unix epoch |
//! | `read_timeout(stream, buf, cap, timeout_ms) -> i64` | (ABI 1.2) like `read`; `-4` (`TIMEOUT`) if no data came in time, nothing lost |
//! | `random(buf, len) -> i32` | (ABI 1.3) fills the buffer with secure random bytes; status |
//! | `card_open(filter, flen) -> i64` | (ABI 1.4) smart card handle; the card is held exclusively until `card_close` |
//! | `card_transmit(card, apdu, len) -> i64` | (ABI 1.4) size of the raw answer (data + status word); fetch with `take` |
//! | `card_close(card)` | (ABI 1.4) |
//!
//! A module may also import a small part of WASI preview 1
//! (`wasi_snapshot_preview1`, e.g. a Rust plugin built for `wasm32-wasip1`):
//! clocks, random numbers, sleeping (`poll_oneoff` with clock subscriptions),
//! an empty environment, `sched_yield`, `proc_exit` (ends the instance), and
//! `fd_write` to stdout/stderr (stderr goes to the debug log). Everything else
//! (files, sockets, …) answers `ENOSYS`: I/O stays with the host functions.

/// Name of the host import module.
pub const IMPORT_MODULE: &str = "mistarcs";
