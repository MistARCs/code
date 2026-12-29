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

/// Built-in connectors plus plugins: official ones always, the user's own once
/// activated. In privacy mode a WASM plugin wins over a native one of the same
/// kind: only the sandbox guarantees that Tor cannot be bypassed.
pub(crate) fn load_connectors(config: &Config, home: &Path, mode: Mode) -> mistarcs_plugin_host::Connectors {
    let dirs = mistarcs_plugin_host::PluginDirs { official: official_plugin_dirs(), user: Some(user_plugin_dir(config, home)) };
    mistarcs_plugin_host::Connectors::load(&dirs, &config.plugins.activated, mode == Mode::Privacy)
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
