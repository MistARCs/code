//! Loader for native plugins (.dll / .so / .dylib).
//!
//! Loading a native library runs its initialisation code, so only official
//! plugins and user plugins the user activated are ever loaded.

use std::path::{Path, PathBuf};

#[cfg(not(target_env = "musl"))]
use anyhow::ensure;
use anyhow::{Context, Result, bail};
use mistarcs_plugin_sdk::Manifest;
use mistarcs_plugin_sdk::abi::PluginV1;
#[cfg(not(target_env = "musl"))]
use mistarcs_plugin_sdk::abi::{self, Sink};

/// A loaded native plugin.
pub struct NativePlugin {
    // the function table lives inside the library: keep both together, and
    // never let `vt` outlive `_lib` (only handed out with an `Arc<Self>`)
    vt: *const PluginV1,
    #[cfg(not(target_env = "musl"))]
    _lib: libloading::Library,
    pub manifest: Manifest,
    pub path: PathBuf,
    /// `blake3:<hex>` of the file.
    pub hash: String,
    /// The kind as a `&'static str` (the core's `Backend::kind` wants one).
    pub kind: &'static str,
}

// SAFETY: the function table holds only plain function pointers; the plugin
// contract requires every function to be callable from any thread.
unsafe impl Send for NativePlugin {}
unsafe impl Sync for NativePlugin {}

/// Whether this build contains the native loader (not in static musl builds).
pub const NATIVE_LOADER: bool = cfg!(not(target_env = "musl"));

impl NativePlugin {
    /// # Safety
    /// Never loads anything in this build.
    #[cfg(target_env = "musl")]
    pub unsafe fn load(_path: &Path, _hash: String) -> Result<Self> {
        bail!("this static build has no native plugin loader")
    }

    /// # Safety
    /// Runs the library's initialisation code: `path` must be official or
    /// activated by the user.
    #[cfg(not(target_env = "musl"))]
    pub unsafe fn load(path: &Path, hash: String) -> Result<Self> {
        // SAFETY: the caller trusts the file
        let lib = unsafe { libloading::Library::new(path) }.with_context(|| format!("cannot load {}", path.display()))?;
        let vt = {
            // SAFETY: symbol type as defined by the plugin ABI
            let entry: libloading::Symbol<unsafe extern "C" fn() -> *const PluginV1> =
                unsafe { lib.get(abi::ENTRY_SYMBOL) }.context("not a MistARCs plugin (no entry point)")?;
            unsafe { entry() }
        };
        ensure!(!vt.is_null(), "plugin returned no function table");
        // SAFETY: non-null, points into the loaded library
        let table = unsafe { &*vt };
        ensure!(
            table.abi_version == abi::ABI_VERSION,
            "plugin ABI version {} is not supported (this host speaks {})",
            table.abi_version,
            abi::ABI_VERSION
        );
        ensure!(table.size >= std::mem::offset_of!(PluginV1, call), "plugin function table is too small");

        let mut json = Vec::new();
        unsafe { (table.manifest)(Sink::bytes(&mut json)) };
        let manifest: Manifest = serde_json::from_slice(&json).context("plugin manifest is not valid")?;
        ensure!(manifest.abi == abi::ABI_VERSION, "manifest declares ABI {}, expected {}", manifest.abi, abi::ABI_VERSION);
        if manifest.kind.is_empty() || !manifest.kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            bail!("invalid plugin kind '{}'", manifest.kind);
        }
        let kind: &'static str = Box::leak(manifest.kind.clone().into_boxed_str());
        Ok(Self { vt, _lib: lib, manifest, path: path.to_path_buf(), hash, kind })
    }

    pub(crate) fn vt(&self) -> &PluginV1 {
        // SAFETY: valid while the library is loaded, which `self` guarantees
        unsafe { &*self.vt }
    }

    /// Whether the plugin has the generic `call` (built with a newer SDK).
    pub(crate) fn has_call(&self) -> bool {
        self.vt().size >= std::mem::size_of::<PluginV1>()
    }
}

/// `blake3:<hex>` of a file's contents.
pub fn file_hash(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(format!("blake3:{}", blake3::hash(&bytes).to_hex()))
}

/// Whether a file looks like a native library for this platform.
pub fn is_library(path: &Path) -> bool {
    path.is_file() && path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case(std::env::consts::DLL_EXTENSION))
}
