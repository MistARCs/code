//! Plugins: list, activate, deactivate, embed manifests.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx, config_path: PathBuf) -> Result<u8> {
    match cmd {
        Cmd::Plugins(PluginsCmd::Embed { files }) => {
            let mut failed = 0;
            for f in &files {
                match mistarcs_plugin_host::embed_manifest(f) {
                    Ok(kind) => println!("{}: manifest of '{kind}' embedded", f.display()),
                    Err(e) => {
                        failed += 1;
                        eprintln!("{}: {e:#}", f.display());
                    }
                }
            }
            Ok(if failed == 0 { 0 } else { 1 })
        }

        Cmd::Plugins(PluginsCmd::Info { kind }) => {
            let m = ctx.connectors.manifest(&kind).with_context(|| ctx.connectors.missing(&kind))?;
            let flags = |o: &mistarcs_plugin_host::OptionSpec| {
                let mut f = Vec::new();
                for (on, name) in [(o.required, "required"), (o.secret, "secret"), (o.identity, "location"), (o.advanced, "advanced")] {
                    if on {
                        f.push(name);
                    }
                }
                f.join(",")
            };
            let options: Vec<serde_json::Value> = m
                .options
                .iter()
                .map(|o| json!({ "name": o.name, "flags": flags(o), "default": o.default, "help": o.help }))
                .collect();
            let class = serde_json::to_value(m.class).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
            let host: Vec<serde_json::Value> = NODE_OPTIONS.iter().map(|(n, h)| json!({ "name": n, "help": h })).collect();
            ctx.out(json!({ "kind": m.kind, "name": m.name, "class": class, "description": m.description, "options": options, "node_options": host }), || {
                let mut s = format!("{} ({}, {}): {}\n\nOPTIONS (set with account add --opt key=value or account set <name> key=value)", m.name, m.kind, class, m.description);
                for o in &m.options {
                    let default = o.default.as_deref().map(|d| format!(" [default: {d}]")).unwrap_or_default();
                    let f = flags(o);
                    let f = if f.is_empty() { String::new() } else { format!(" ({f})") };
                    s.push_str(&format!("\n  {:<18} {}{default}{f}", o.name, o.help));
                }
                s.push_str("\n\nEVERY NODE");
                for (n, h) in NODE_OPTIONS {
                    s.push_str(&format!("\n  {n:<18} {h}"));
                }
                s.push_str("\n\n(location: says where the fragments lie, cannot be changed by account set)");
                s
            });
            Ok(0)
        }

        Cmd::Plugins(PluginsCmd::List) => {
            use mistarcs_plugin_host::PluginState;
            let user_dir = user_plugin_dir(&ctx.config, &ctx.home);
            let rows: Vec<serde_json::Value> = ctx
                .connectors
                .files()
                .iter()
                .map(|f| {
                    let (state, note) = match &f.state {
                        PluginState::Loaded => ("active", String::new()),
                        PluginState::Inactive => ("inactive", "your own plugin: activate it with `mistarcs plugins activate <file>`".to_string()),
                        PluginState::Disabled(why) => ("disabled", why.clone()),
                        PluginState::Failed(e) => ("failed", e.clone()),
                    };
                    let m = f.manifest.as_ref();
                    json!({
                        "file": mistarcs_plugin_host::file_name(&f.path),
                        "path": f.path,
                        "origin": if f.official { "official" } else { "own" },
                        "format": if f.wasm { "wasm" } else { "native" },
                        "state": state,
                        "note": note,
                        "kind": m.map(|m| m.kind.clone()),
                        "version": m.map(|m| m.version.clone()),
                        "needs": m.map(|m| json!(m.needs)),
                        "tags": m.map(plugin_tags),
                    })
                })
                .collect();
            ctx.out(json!({ "official_dirs": official_plugin_dirs(), "user_dir": user_dir, "plugins": rows }), || {
                let mut s = format!("your plugin folder: {}", user_dir.display());
                if rows.is_empty() {
                    s.push_str("\nno plugins found");
                    return s;
                }
                s.push_str(&format!("\n{:<26} {:<9} {:<7} {:<9} {:<10} {:<8} NEEDS", "FILE", "ORIGIN", "FORMAT", "STATE", "KIND", "VERSION"));
                for r in &rows {
                    let needs = r["needs"].as_array().map(|a| a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                    s.push_str(&format!(
                        "\n{:<26} {:<9} {:<7} {:<9} {:<10} {:<8} {}",
                        r["file"].as_str().unwrap_or(""),
                        r["origin"].as_str().unwrap_or(""),
                        r["format"].as_str().unwrap_or(""),
                        r["state"].as_str().unwrap_or(""),
                        r["kind"].as_str().unwrap_or("-"),
                        r["version"].as_str().unwrap_or("-"),
                        needs
                    ));
                    if let Some(tags) = r["tags"].as_str().filter(|t| !t.is_empty()) {
                        s.push_str(&format!("\n    {tags}"));
                    }
                    if let Some(note) = r["note"].as_str().filter(|n| !n.is_empty()) {
                        s.push_str(&format!("\n    {note}"));
                    }
                }
                s
            });
            Ok(0)
        }

        Cmd::Plugins(PluginsCmd::Activate { file }) => {
            let user_dir = user_plugin_dir(&ctx.config, &ctx.home);
            // a path somewhere else: copy the file into the user's plugin folder
            let path = if file.is_file() {
                let dest = user_dir.join(file.file_name().context("not a file name")?);
                if std::fs::canonicalize(&file).ok() != std::fs::canonicalize(&dest).ok() {
                    std::fs::create_dir_all(&user_dir).with_context(|| format!("cannot create {}", user_dir.display()))?;
                    std::fs::copy(&file, &dest).with_context(|| format!("cannot copy to {}", dest.display()))?;
                }
                dest
            } else {
                let p = user_dir.join(&file);
                if !p.is_file() {
                    bail!("{} not found (give a path, or a file name in your plugin folder {})", file.display(), user_dir.display());
                }
                p
            };
            if !mistarcs_plugin_host::is_plugin_file(&path) {
                bail!("{} is not a plugin (a .wasm file, or a native library for this platform)", path.display());
            }
            let name = mistarcs_plugin_host::file_name(&path);
            let changed = config::set_plugin_active(&config_path, &name, true)?;
            if changed {
                if mistarcs_plugin_host::is_wasm(&path) {
                    eprintln!(
                        "NOTE: '{name}' is not an official MistARCs plugin. It runs sandboxed (it reaches the network and files only through MistARCs),\n      but it handles the encrypted fragments you give it. Use it at your own risk, and only if you got it from a source you trust."
                    );
                } else {
                    let tor = if ctx.mode == Mode::Privacy || ctx.proxy().enabled() { ", and it could connect around Tor / your proxy" } else { "" };
                    eprintln!(
                        "NOTE: '{name}' is not an official MistARCs plugin. It runs with the full rights of MistARCs and can read your data and keys{tor}.\n      Use it at your own risk, and only if you got it from a source you trust."
                    );
                }
            }
            ctx.out(json!({ "file": name, "path": path, "activated": changed }), || {
                if changed { format!("activated {name}") } else { format!("{name} was already active") }
            });
            Ok(0)
        }

        Cmd::Plugins(PluginsCmd::Deactivate { file }) => {
            let changed = config::set_plugin_active(&config_path, &file, false)?;
            ctx.out(json!({ "file": file, "deactivated": changed }), || {
                if changed { format!("deactivated {file}") } else { format!("{file} was not active") }
            });
            Ok(0)
        }
        _ => unreachable!("not a plugins command"),
    }
}

/// The options every node may have (the host handles them), for plugins info.
const NODE_OPTIONS: [(&str, &str); 9] = [
    ("size", "how much space MistARCs may take there, e.g. 500G (the space on the storage, overhead included)"),
    ("jurisdiction", "legal jurisdiction of the provider (company seat), e.g. DE, US"),
    ("data_location", "where the data lies, e.g. DE (informational)"),
    ("site", "failure domain: storages on the same server or at the same provider"),
    ("weight", "share of fragments in weighted placement (put --shards)"),
    ("max_file_size", "largest object MistARCs stores there, e.g. 20MB (at least 128KB)"),
    ("transform", "video: store the fragments as videos (experimental)"),
    ("max_concurrency", "parallel requests at most"),
    ("throttle_kbps", "bandwidth limit in KiB/s (tests, demos)"),
];
