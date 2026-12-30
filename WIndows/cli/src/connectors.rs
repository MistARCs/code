//! Where plugins come from, loading them, and how `plugins list` describes them.

use crate::*;

/// Official plugin directories, filled by the package manager or installer:
/// `plugins` next to the binary, and on Unix the system library paths.
pub(crate) fn official_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(d) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.join("plugins"))) {
        dirs.push(d);
    }
    if cfg!(unix) {
        dirs.push(PathBuf::from("/usr/lib/mistarcs/plugins"));
        dirs.push(PathBuf::from("/usr/local/lib/mistarcs/plugins"));
    }
    dirs
}

/// The user's own plugin directory: MISTARCS_PLUGINS_DIR, else `[plugins] dir`,
/// else `plugins` in the MistARCs home.
pub(crate) fn user_plugin_dir(config: &Config, home: &Path) -> PathBuf {
    if let Some(d) = std::env::var_os("MISTARCS_PLUGINS_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = &config.plugins.dir {
        return PathBuf::from(d);
    }
    home.join("plugins")
}

/// The plugins, loaded on a thread of their own from the start: compiling the
/// WASM plugins takes a moment, which then passes while the master password is
/// typed. The first use waits for them, with a note on a terminal.
pub(crate) struct LazyConnectors {
    ready: std::sync::OnceLock<mistarcs_plugin_host::Connectors>,
    loading: std::sync::Mutex<Option<std::thread::JoinHandle<mistarcs_plugin_host::Connectors>>>,
    /// show "initializing plugins . . . [done]" while waiting
    show: bool,
}

impl LazyConnectors {
    /// Built-in connectors plus plugins: official ones always, the user's own
    /// once activated. In privacy mode a WASM plugin wins over a native one of
    /// the same kind: only the sandbox guarantees that Tor cannot be bypassed.
    pub(crate) fn start(config: &Config, home: &Path, mode: Mode, show: bool) -> Self {
        let dirs = mistarcs_plugin_host::PluginDirs { official: official_plugin_dirs(), user: Some(user_plugin_dir(config, home)) };
        let activated = config.plugins.activated.clone();
        let handle = std::thread::Builder::new()
            .name("plugins".into())
            .spawn(move || mistarcs_plugin_host::Connectors::load(&dirs, &activated, mode == Mode::Privacy))
            .expect("cannot start a thread");
        Self { ready: std::sync::OnceLock::new(), loading: std::sync::Mutex::new(Some(handle)), show }
    }

    fn get(&self) -> &mistarcs_plugin_host::Connectors {
        self.ready.get_or_init(|| {
            let handle = self.loading.lock().unwrap_or_else(|e| e.into_inner()).take().expect("plugins are loaded once");
            let waits = self.show && !handle.is_finished();
            if waits {
                eprint!("initializing plugins");
                while !handle.is_finished() {
                    std::thread::sleep(std::time::Duration::from_millis(250));
                    eprint!(" .");
                    std::io::Write::flush(&mut std::io::stderr()).ok();
                }
            }
            let c = handle.join().unwrap_or_else(|p| std::panic::resume_unwind(p));
            if waits {
                eprintln!(" [done]");
            }
            c
        })
    }
}

impl std::ops::Deref for LazyConnectors {
    type Target = mistarcs_plugin_host::Connectors;
    fn deref(&self) -> &Self::Target {
        self.get()
    }
}

/// What a plugin is, for `plugins list`: storage class, or a security
/// provider's tags.
pub(crate) fn plugin_tags(m: &mistarcs_plugin_host::Manifest) -> String {
    use mistarcs_plugin_host::{Binding, FactorUse};
    match m.factor {
        Some(t) => format!(
            "security provider: {}, {}, {}",
            if t.usage == FactorUse::Factor { "second factor" } else { "unlock aid" },
            if t.binding == Binding::Portable { "portable" } else { "this computer only" },
            if t.privacy { "allowed in privacy mode" } else { "not in privacy mode" }
        ),
        None => format!("storage: {}", serde_json::to_value(m.class).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()),
    }
}
