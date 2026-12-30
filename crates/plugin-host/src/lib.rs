//! MistARCs plugin host.
//!
//! [`Connectors`] is the one place the frontend asks for storage connectors.
//! Every connector is a plugin file; the program itself contains none. Plugins
//! are presented to the core as ordinary [`Backend`]s.
//!
//! Rules (see ARCHITECTURE.md):
//! - **official** plugins — installed with the program (package manager or
//!   installer) into an official plugin directory — load automatically;
//! - **user** plugins (the user's own plugin directory) load only after the
//!   user activated them once; activation shows that they are not official.
//!   An inactive file is never loaded, since loading already runs its code;
//! - a plugin only gets what its manifest declares, and all its network traffic
//!   goes through the transport layer;
//! - an official plugin wins over a user plugin of the same kind;
//! - plugins of the kinds that used to be built in keep their node
//!   fingerprints, so existing nodes and manifests stay valid.

mod backend;
mod space;
mod host_api;
mod smartcard;
mod native;
mod wasm;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use mistarcs_backends::transformed::{Transform, Transformed};
use mistarcs_backends::{Options, ProxyConfig, StorageClass};
use mistarcs_core::Backend;
use mistarcs_plugin_sdk::{Need, Role};
pub use mistarcs_plugin_sdk::{Auth, Binding, Class, FactorTraits, FactorUse, Manifest, OptionSpec, Provider};

pub use native::{NATIVE_LOADER, NativePlugin, file_hash, is_library};
pub use wasm::WasmPlugin;

/// Embeds a WASM plugin's manifest into the file (a custom section), so the
/// host knows what the plugin is without compiling it. Returns the kind.
pub fn embed_manifest(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let json = wasm::manifest_json(&bytes).with_context(|| format!("{}", path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&json)?;
    let out = wasm::with_manifest(&bytes, &json)?;
    let tmp = path.with_extension("wasm.tmp");
    std::fs::write(&tmp, out).with_context(|| format!("cannot write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
    Ok(manifest.kind)
}

/// Options handled by the host for every node, never passed to a plugin.
/// Options every node may have; the host handles them, the plugin never sees them.
pub const HOST_OPTIONS: &[&str] = &["max_concurrency", "throttle_kbps", "jurisdiction", "data_location", "weight", "transform", "max_file_size", "site", "size"];

/// Smallest `max_file_size`: below it the engine's smallest segment would not fit.
const MIN_FILE_SIZE: u64 = 128 * 1024;

/// Where plugin files are looked for.
#[derive(Debug, Clone, Default)]
pub struct PluginDirs {
    /// Directories filled by the package manager / installer: official plugins.
    pub official: Vec<PathBuf>,
    /// The user's own plugin directory.
    pub user: Option<PathBuf>,
}

/// What happened to a plugin file.
#[derive(Debug, Clone)]
pub enum PluginState {
    /// Loaded and usable.
    Loaded,
    /// A user plugin that was not activated: not loaded.
    Inactive,
    /// Not loaded: this build cannot load native plugins.
    Disabled(String),
    /// Could not be loaded.
    Failed(String),
}

/// One plugin file found.
#[derive(Debug, Clone)]
pub struct PluginFile {
    pub path: PathBuf,
    /// Installed with the program (true) or the user's own (false).
    pub official: bool,
    /// A sandboxed WASM plugin (true) or a native library (false).
    pub wasm: bool,
    pub state: PluginState,
    pub manifest: Option<Manifest>,
}

/// A loaded plugin of either kind.
#[derive(Clone)]
enum Loaded {
    Native(Arc<NativePlugin>),
    Wasm(Arc<WasmPlugin>),
}

impl Loaded {
    fn manifest(&self) -> &Manifest {
        match self {
            Loaded::Native(p) => &p.manifest,
            Loaded::Wasm(p) => &p.manifest,
        }
    }

    fn path(&self) -> &Path {
        match self {
            Loaded::Native(p) => &p.path,
            Loaded::Wasm(p) => &p.path,
        }
    }
}

/// Built-in connectors plus loaded plugins.
#[derive(Default)]
pub struct Connectors {
    plugins: BTreeMap<String, Loaded>,
    /// security providers (`role: factor`), never storage kinds
    factors: BTreeMap<String, Loaded>,
    files: Vec<PluginFile>,
}

/// An opened security provider.
pub struct Factor {
    inner: FactorInner,
}

enum FactorInner {
    Native(backend::NativeFactor),
    Wasm(Box<wasm::WasmFactor>),
}

impl Factor {
    /// Runs one of the provider's operations (see `FactorProvider`).
    pub fn call(&self, op: &str, input: &[u8]) -> Result<Vec<u8>> {
        match &self.inner {
            FactorInner::Native(f) => f.call(op, input),
            FactorInner::Wasm(f) => f.call(op, input),
        }
    }
}

/// Whether a file is a WASM plugin.
pub fn is_wasm(path: &Path) -> bool {
    path.is_file() && path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("wasm"))
}

/// Whether a file is a plugin: a native library for this platform or WASM.
pub fn is_plugin_file(path: &Path) -> bool {
    is_library(path) || is_wasm(path)
}

fn plugin_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| is_plugin_file(p)).collect();
    paths.sort();
    paths
}

/// File name used to remember an activation.
pub fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

impl Connectors {
    /// No connectors at all (nothing installed).
    pub fn none() -> Self {
        Self::default()
    }

    /// The plugins: every plugin file in the official
    /// directories, and those in the user directory whose file name is in
    /// `activated`. If two plugins provide the same kind, official wins over
    /// own; between a native and a WASM plugin, `prefer_wasm` decides (true in
    /// privacy mode, where only WASM guarantees that Tor cannot be bypassed).
    pub fn load(dirs: &PluginDirs, activated: &[String], prefer_wasm: bool) -> Self {
        let mut me = Self::default();
        let mut found: Vec<(PathBuf, bool, bool)> = Vec::new();
        for dir in &dirs.official {
            found.extend(plugin_files(dir).into_iter().map(|p| {
                let w = is_wasm(&p);
                (p, true, w)
            }));
        }
        if let Some(dir) = &dirs.user
            && !dirs.official.iter().any(|o| o == dir)
        {
            found.extend(plugin_files(dir).into_iter().map(|p| {
                let w = is_wasm(&p);
                (p, false, w)
            }));
        }
        // order decides who wins a kind: official first, then the preferred format
        found.sort_by_key(|(_, official, wasm)| (!official, if prefer_wasm { !wasm } else { *wasm }));

        // compiling a WASM plugin takes a while: all of them at once
        let is_active = |path: &Path, official: bool| official || activated.iter().any(|a| a.eq_ignore_ascii_case(&file_name(path)));
        let mut compiled: Vec<Option<Result<WasmPlugin>>> = std::thread::scope(|s| {
            let jobs: Vec<_> = found
                .iter()
                .map(|(path, official, wasm)| {
                    (*wasm && is_active(path, *official)).then(|| s.spawn(move || WasmPlugin::load(path, file_hash(path).unwrap_or_default())))
                })
                .collect();
            jobs.into_iter()
                .map(|j| j.map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("loading the plugin failed")))))
                .collect()
        });

        for (i, (path, official, wasm)) in found.into_iter().enumerate() {
            let active = is_active(&path, official);
            let file = |state, manifest| PluginFile { path: path.clone(), official, wasm, state, manifest };
            if !active {
                me.files.push(file(PluginState::Inactive, None));
                continue;
            }
            if !wasm && !NATIVE_LOADER {
                me.files.push(file(PluginState::Disabled("this static build has no native plugin loader; use the .wasm plugin".into()), None));
                continue;
            }
            let loaded = if wasm {
                compiled[i].take().unwrap_or_else(|| Err(anyhow::anyhow!("plugin was not compiled"))).map(|p| Loaded::Wasm(Arc::new(p)))
            } else {
                let hash = file_hash(&path).unwrap_or_default();
                // SAFETY: an official plugin, or one the user activated
                unsafe { NativePlugin::load(&path, hash) }.map(|p| Loaded::Native(Arc::new(p)))
            };
            match loaded {
                Ok(p) => {
                    let manifest = p.manifest().clone();
                    if manifest.role == Role::Factor {
                        if let Some(other) = me.factors.get(&manifest.kind) {
                            let msg = format!("security provider '{}' is already provided by {}", manifest.kind, other.path().display());
                            me.files.push(file(PluginState::Failed(msg), Some(manifest)));
                        } else {
                            me.factors.insert(manifest.kind.clone(), p);
                            me.files.push(file(PluginState::Loaded, Some(manifest)));
                        }
                        continue;
                    }
                    if let Some(other) = me.plugins.get(&manifest.kind) {
                        let msg = format!("kind '{}' is already provided by {}", manifest.kind, other.path().display());
                        me.files.push(file(PluginState::Failed(msg), Some(manifest)));
                        continue;
                    }
                    me.plugins.insert(manifest.kind.clone(), p);
                    me.files.push(file(PluginState::Loaded, Some(manifest)));
                }
                Err(e) => me.files.push(file(PluginState::Failed(format!("{e:#}")), None)),
            }
        }
        me
    }

    /// Plugin files found, with their state.
    pub fn files(&self) -> &[PluginFile] {
        &self.files
    }

    fn plugin(&self, kind: &str) -> Option<&Loaded> {
        self.plugins.get(kind)
    }

    /// Opens a security provider (`role: factor`) with its options.
    pub fn factor(&self, kind: &str, opts: &Options) -> Result<Factor> {
        let Some(plugin) = self.factors.get(kind) else {
            bail!("the security provider '{kind}' is a plugin: install factor_{kind}.wasm into the plugins folder next to the program");
        };
        let (ctx, options_json, _, _) = prepare(plugin.manifest(), kind.to_string(), opts, &ProxyConfig::default())?;
        let inner = match plugin {
            Loaded::Native(p) => FactorInner::Native(backend::NativeFactor::open(p.clone(), host_api::HostTable::new(ctx), options_json)?),
            Loaded::Wasm(p) => FactorInner::Wasm(Box::new(wasm::WasmFactor::open(p.clone(), ctx, options_json)?)),
        };
        Ok(Factor { inner })
    }

    /// The manifest of a security provider.
    pub fn factor_manifest(&self, kind: &str) -> Option<&Manifest> {
        self.factors.get(kind).map(|p| p.manifest())
    }

    /// Installed security providers.
    pub fn factor_kinds(&self) -> Vec<String> {
        self.factors.keys().cloned().collect()
    }

    /// The manifest of the plugin that provides `kind`.
    pub fn manifest(&self, kind: &str) -> Option<&Manifest> {
        self.plugin(kind).map(|p| p.manifest())
    }

    pub fn is_known(&self, kind: &str) -> bool {
        self.plugins.contains_key(kind)
    }

    /// All usable kinds (one per loaded plugin).
    pub fn kinds(&self) -> Vec<String> {
        self.plugins.keys().cloned().collect()
    }

    /// Why a kind is not available, with a hint how to get it.
    pub fn missing(&self, kind: &str) -> String {
        let installed = if self.plugins.is_empty() { "none".to_string() } else { self.kinds().join(", ") };
        let hint = if mistarcs_backends::FORMER_BUILTIN_KINDS.contains(&kind) {
            format!(
                "; the {kind} connector is a plugin: install storage_{kind}.wasm (or the native library) into the plugins folder next to the program"
            )
        } else {
            String::new()
        };
        format!("no plugin for node kind '{kind}' is installed (installed: {installed}){hint}")
    }

    pub fn storage_class(&self, kind: &str) -> StorageClass {
        match self.plugin(kind).map(|p| p.manifest().class) {
            Some(Class::Professional) => StorageClass::Professional,
            Some(Class::Consumer) => StorageClass::Consumer,
            Some(Class::Experimental) => StorageClass::Experimental,
            None => mistarcs_backends::storage_class(kind),
        }
    }

    /// Node fingerprint (finds a node again after renaming). Plugins of the
    /// kinds that used to be built in get exactly the old fingerprint (the
    /// built-in's identifying options, in its order), so nodes and manifests
    /// stay valid; other plugins use their manifest's identity options.
    pub fn fingerprint(&self, kind: &str, opts: &Options) -> String {
        match self.plugin(kind) {
            Some(_) if mistarcs_backends::FORMER_BUILTIN_KINDS.contains(&kind) => mistarcs_backends::fingerprint(kind, opts),
            Some(p) => {
                let keys: Vec<&str> = p.manifest().options.iter().filter(|o| o.identity).map(|o| o.name.as_str()).collect();
                mistarcs_backends::fingerprint_with(kind, opts, &keys)
            }
            None => mistarcs_backends::fingerprint(kind, opts),
        }
    }

    /// Creates a connector for a node.
    pub fn build(&self, kind: &str, opts: &Options, proxy: &ProxyConfig) -> Result<Arc<dyn Backend>> {
        let Some(plugin) = self.plugin(kind) else {
            bail!("{}", self.missing(kind));
        };
        let tag = self.fingerprint(kind, opts);
        let (ctx, options_json, max_concurrency, throttle_kbps) = prepare(plugin.manifest(), tag, opts, proxy)?;
        let dir = ctx.dir.clone();
        let inner: Arc<dyn Backend> = match plugin {
            Loaded::Native(p) => Arc::new(backend::PluginBackend::open(p.clone(), host_api::HostTable::new(ctx), options_json)?),
            Loaded::Wasm(p) => Arc::new(wasm::WasmBackend::open(p.clone(), ctx, options_json)?),
        };
        // how much MistARCs may store there; a storage in a directory of this
        // computer: the drive's free space
        let size = opts.get("size").filter(|v| !v.trim().is_empty()).map(|v| mistarcs_backends::parse_size(v).context("option 'size'")).transpose()?;
        let inner: Arc<dyn Backend> = if dir.is_some() || size.is_some() { Arc::new(space::Space::new(inner, dir, size)) } else { inner };
        let max_file_size = opts
            .get("max_file_size")
            .map(|v| mistarcs_backends::parse_size(v).context("option 'max_file_size'"))
            .transpose()?;
        if let Some(m) = max_file_size {
            ensure!(m >= MIN_FILE_SIZE, "max_file_size must be at least 128KB (MistARCs does not make smaller pieces)");
        }
        let inner: Arc<dyn Backend> = if max_concurrency.is_none() && throttle_kbps.is_none() && max_file_size.is_none() {
            inner
        } else {
            Arc::new(mistarcs_backends::tuned::Tuned::new(inner, max_concurrency, throttle_kbps, max_file_size))
        };
        // every node reads transformed fragments; `transform` decides how it writes
        let transform = Transform::parse(opts.get("transform").map(String::as_str))?;
        Ok(Arc::new(Transformed::new(inner, transform)?))
    }
}

/// Checks the options against the manifest and builds the node's host context.
/// Returns (context, options JSON for the plugin, max_concurrency, throttle_kbps).
fn prepare(m: &Manifest, tag: String, opts: &Options, proxy: &ProxyConfig) -> Result<(host_api::HostCtx, String, Option<usize>, Option<u64>)> {
    mistarcs_transport::tls::ensure_crypto();
    if proxy.enabled() && m.needs.contains(&Need::Udp) {
        bail!("plugin '{}' needs UDP, which cannot go through the SOCKS proxy", m.kind);
    }
    let mut resolved = mistarcs_backends::resolve_options(opts)?;
    // `size` is asked for when the account is added; a node from before
    // still opens (it then has no known space)
    for o in m.options.iter().filter(|o| o.required && o.name != "size") {
        if !resolved.contains_key(&o.name) {
            bail!("missing option '{}'{}", o.name, if o.help.is_empty() { String::new() } else { format!(" ({})", o.help) });
        }
    }
    // the granted directory for `fs`
    let dir = if m.needs.contains(&Need::Fs) {
        let path = resolved.get("path").context("this plugin stores files: option 'path' is required")?;
        std::fs::create_dir_all(path).with_context(|| format!("cannot create {path}"))?;
        Some(std::fs::canonicalize(path).with_context(|| format!("cannot resolve {path}"))?)
    } else {
        None
    };
    // options naming a file: the plugin gets the contents (it may not read files)
    for o in m.options.iter().filter(|o| o.file) {
        if let Some(path) = resolved.get(&o.name).cloned() {
            let data = std::fs::read_to_string(&path).with_context(|| format!("option '{}': cannot read {path}", o.name))?;
            resolved.insert(o.name.clone(), data);
        }
    }
    let max_concurrency = parse_num(&resolved, "max_concurrency")?.map(|v| v.max(1) as usize);
    let throttle_kbps = parse_num(&resolved, "throttle_kbps")?;
    let plugin_opts: Options = resolved.into_iter().filter(|(k, _)| !HOST_OPTIONS.contains(&k.as_str())).collect();
    let options_json = serde_json::to_string(&plugin_opts)?;
    let rt = tokio::runtime::Handle::try_current().context("plugins need a running async runtime")?;
    let ctx = host_api::HostCtx::new(m.kind.clone(), m.needs.clone(), proxy.clone(), tag, dir, rt);
    Ok((ctx, options_json, max_concurrency, throttle_kbps))
}

fn parse_num(opts: &Options, key: &str) -> Result<Option<u64>> {
    opts.get(key).map(|v| v.parse::<u64>().with_context(|| format!("option '{key}' must be a number"))).transpose()
}
