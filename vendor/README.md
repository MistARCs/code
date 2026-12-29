# Patched third-party crates

Used through `[patch.crates-io]` in the workspace `Cargo.toml`. Each crate is
the published version, unchanged except for the lines listed here.

## Why

The SFTP plugin uses russh and russh-sftp (the same libraries as the former
built-in connector). As a WASM plugin it is built for `wasm32-wasip1`, so it
gets clocks and random numbers from the host's small WASI subset.

Both crates treat **every** `wasm32` target as a web browser: they start
background tasks with `wasm_bindgen_futures::spawn_local` and use browser
timers (`gloo-timers`). Outside a browser those call JavaScript that is not
there, and the plugin aborts ("cannot call wasm-bindgen imported functions on
non-wasm targets"). The patch narrows those conditions to the browser target
(`wasm32` with `target_os = "unknown"`), so on WASI the crates use their
normal tokio code path, as on every other platform.

Native builds compile exactly the same code as before.

## The patches

- `russh-util` 0.66.0 (Apache-2.0, https://github.com/warp-tech/russh):
  in `src/runtime.rs`, `src/time.rs` and `Cargo.toml`,
  `target_arch = "wasm32"` became
  `all(target_arch = "wasm32", target_os = "unknown")`.
  `LICENSE` copied from russh-sftp (same license, Apache-2.0).
- `russh-sftp` 4.0.0 (Apache-2.0, https://github.com/AspectUnk/russh-sftp):
  the same change in `src/client/runtime.rs` and in the two target-specific
  dependency tables of `Cargo.toml` (`gloo-timers`, `wasm-bindgen-futures`).
  `src/lib.rs` (server module) is unchanged.

## When to remove

As soon as the upstream crates distinguish browser WASM from WASI (or the
versions used here change): remove the directory and its `[patch.crates-io]`
entry, and check that the SFTP plugin still builds and runs as
`wasm32-wasip1` (`SpareFiles/wsl-testlab/plugin-sftp-test.sh`).
