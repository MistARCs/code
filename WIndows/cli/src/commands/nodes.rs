//! Storage nodes: add, remove, list, test, speed.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Node(NodeCmd::Add { name, kind, options }) => {
            if !ctx.connectors.is_known(&kind) {
                let inactive: Vec<String> = ctx
                    .connectors
                    .files()
                    .iter()
                    .filter(|f| matches!(f.state, mistarcs_plugin_host::PluginState::Inactive))
                    .map(|f| mistarcs_plugin_host::file_name(&f.path))
                    .collect();
                let hint = if inactive.is_empty() {
                    String::new()
                } else {
                    format!("\nnot yet activated plugins in your folder: {} (`mistarcs plugins activate <file>`)", inactive.join(", "))
                };
                bail!("{}{hint}", ctx.connectors.missing(&kind));
            }
            ctx.check_storage_class(&name, &kind)?;
            // secret options given in plain text go into the vault, never into config.toml
            let secret: Vec<String> =
                ctx.connectors.manifest(&kind).map(|m| m.options.iter().filter(|o| o.secret).map(|o| o.name.clone()).collect()).unwrap_or_default();
            let plain: Vec<String> =
                options.iter().filter(|(k, v)| secret.contains(k) && !v.is_empty() && !accounts::is_reference(v)).map(|(k, _)| k.clone()).collect();
            // an encrypted node file of privacy/remote mode, or RAM: secrets stay inside the node
            let inline = ctx.inline_secrets();
            if !plain.is_empty() && !inline && (ctx.remote || !ctx.vault_path().exists()) {
                bail!(
                    "{} would be stored in plain text in config.toml: give it as ask (asked when needed) or env:VARIABLE{}",
                    plain.iter().map(|k| format!("'{k}'")).collect::<Vec<_>>().join(", "),
                    if ctx.remote { ", or keep the nodes in an encrypted node file (--nodes-file) or in the shell's memory" } else { ", or create the vault first (`mistarcs init`) so it is kept encrypted" }
                );
            }
            // validate before writing (env: values must be resolvable)
            let resolved = ctx.resolve_asks(&name, &options.iter().cloned().collect())?;
            ctx.connectors.build(&kind, &resolved, &ctx.proxy()).context("invalid node options")?;
            let mut options = options;
            if !plain.is_empty() && !inline {
                let mut store = ctx.secret_store()?;
                for (k, v) in options.iter_mut().filter(|(k, _)| plain.contains(k)) {
                    let key = format!("{name}/{k}");
                    store.set(&key, v);
                    *v = format!("{}{key}", accounts::PREFIX);
                }
                store.save()?;
            }
            ctx.save_node(&name, &kind, &options)?;
            ctx.out(json!({ "added": name, "secrets_in_vault": if inline { Vec::new() } else { plain.clone() } }), || {
                let mut s = format!("node '{name}' saved to {}", ctx.nodes_place());
                if !plain.is_empty() && inline {
                    s.push_str(&format!("\n{} kept inside the node (encrypted there)", plain.join(", ")));
                } else if !plain.is_empty() {
                    s.push_str(&format!("\n{} kept encrypted in {} (config.toml refers to it)", plain.join(", "), ctx.secrets_path().display()));
                }
                s
            });
            // offline hint if the jurisdiction can be guessed but was not set
            let given: BTreeMap<String, String> = options.iter().cloned().collect();
            if !ctx.json
                && !given.contains_key("jurisdiction")
                && let Some(d) = mistarcs_backends::jurisdiction::detect(&kind, &given)
            {
                eprintln!("hint: jurisdiction looks like {} ({}); add --opt jurisdiction={} to confirm", d.code, d.reason, d.code);
            }
            Ok(0)
        }

        Cmd::Node(NodeCmd::Remove { name, force }) => {
            let engine = ctx.engine()?;
            let usage = engine.node_usage();
            if let Some(u) = usage.get(&name)
                && u.fragments > 0
                && !force
            {
                bail!(
                    "node '{name}' still stores {} fragments of {} files; move them first (move-fragments) or use --force",
                    u.fragments,
                    u.files
                );
            }
            ctx.remove_node(&name)?;
            ctx.out(json!({ "removed": name }), || format!("node '{name}' removed"));
            Ok(0)
        }

        Cmd::Node(NodeCmd::List) => {
            // usage counts come from the database; without one the storages
            // are listed all the same (space, provider), with nothing stored
            let no_db = if ctx.stick() {
                ctx.stick_db()?.is_none()
            } else if ctx.remote {
                ctx.remote_state().await?.located.is_none()
            } else {
                false
            };
            let engine = if no_db { ctx.engine_nodes_only()? } else { ctx.engine()? };
            let usage = engine.node_usage();
            let set = ctx.nodes()?;
            // the space of every storage, asked at once
            let names: Vec<String> = usage.keys().filter(|n| set.contains(n)).cloned().collect();
            let quotas: std::collections::HashMap<String, Result<Option<mistarcs_core::Quota>>> =
                engine.quotas(&names, std::time::Duration::from_secs(15)).await.into_iter().collect();
            let rows: Vec<_> = usage
                .iter()
                .map(|(name, u)| {
                    let (quota, space_text, space_error) = match quotas.get(name) {
                        Some(Ok(Some(q))) => (quota_json(q), space(q), None),
                        Some(Err(e)) => (serde_json::Value::Null, "?".to_string(), Some(format!("{e:#}"))),
                        _ => (serde_json::Value::Null, "no quota".to_string(), None),
                    };
                    let size = set.node(name).ok().and_then(|n| n.options.get("size").cloned());
                    let kind = set.node(name).map(|n| n.kind).unwrap_or_else(|_| "(not configured)".into());
                    let class = ctx.connectors.storage_class(&kind).as_str();
                    let (juris, juris_auto) = match set.jurisdiction_effective(name) {
                        Some((code, auto)) => (code, auto),
                        None => ("-".into(), false),
                    };
                    json!({ "name": name, "kind": kind, "class": class, "provider": set.provider(name), "jurisdiction": juris, "jurisdiction_guessed": juris_auto, "files": u.files, "fragments": u.fragments, "bytes": u.bytes, "quota": quota, "space": space_text, "space_error": space_error, "size": size, "size_missing": ctx.lacks_size(name) })
                })
                .collect();
            ctx.out(json!(rows), || {
                let mut s = format!("{:<16} {:<10} {:<14} {:<13} {:<7} {:>6} {:>10} {:>12}  {}", "NODE", "KIND", "PROVIDER", "CLASS", "JURIS", "FILES", "FRAGMENTS", "SIZE", "SPACE");
                for r in &rows {
                    // a guessed jurisdiction is shown with a trailing "?"
                    let juris = match (r["jurisdiction"].as_str().unwrap_or("-"), r["jurisdiction_guessed"].as_bool().unwrap_or(false)) {
                        (j, true) => format!("{j}?"),
                        (j, false) => j.to_string(),
                    };
                    s.push_str(&format!(
                        "\n{:<16} {:<10} {:<14} {:<13} {:<7} {:>6} {:>10} {:>12}  {}",
                        r["name"].as_str().unwrap_or(""),
                        r["kind"].as_str().unwrap_or(""),
                        r["provider"].as_str().unwrap_or("-"),
                        r["class"].as_str().unwrap_or(""),
                        juris,
                        r["files"].as_u64().unwrap_or(0),
                        r["fragments"].as_u64().unwrap_or(0),
                        human(r["bytes"].as_u64().unwrap_or(0)),
                        r["space"].as_str().unwrap_or("-")
                    ));
                }
                if let Err(e) = ctx.require_providers() {
                    s.push_str(&format!("\nnot ready to store files: {e:#}"));
                }
                if no_db {
                    s.push_str(&format!("\n{}", no_database_note(ctx)));
                }
                let mut unknown = Vec::new();
                let mut no_size = Vec::new();
                for r in &rows {
                    let name = r["name"].as_str().unwrap_or("");
                    if let Some(e) = r["space_error"].as_str() {
                        s.push_str(&format!("\n{name}: space unknown ({e})"));
                    }
                    if r["space"].as_str() == Some("no quota") || r["space"].as_str().is_some_and(|s| s.ends_with("no quota")) {
                        unknown.push(name.to_string());
                    } else if r["size_missing"].as_bool().unwrap_or(false) {
                        no_size.push(name.to_string());
                    }
                    if r["quota"]["used_share"].as_f64().is_some_and(|x| x >= NEARLY_FULL) {
                        s.push_str(&format!("\nwarning: {name} is nearly full: {}", r["space"].as_str().unwrap_or("")));
                    }
                }
                if !no_size.is_empty() {
                    s.push_str(&format!(
                        "\nno size: {} (these storages have no limit of their own: give each a size with account set <name> size=...; until then their space counts as unknown)",
                        no_size.join(", ")
                    ));
                }
                if !unknown.is_empty() {
                    let policy = engine.catalog.tree().settings.unknown_space.as_str();
                    s.push_str(&format!(
                        "\nno quota: {} can run full while being written (settings space.unknown: {policy}; node option size= gives a size)",
                        unknown.join(", ")
                    ));
                }
                if rows.iter().any(|r| r["jurisdiction_guessed"].as_bool().unwrap_or(false)) {
                    s.push_str("\n(a guessed jurisdiction is marked \"?\"; set jurisdiction= to confirm)");
                }
                // only nodes that still exist (an old entry may be left from a removed one)
                for (n, d) in engine.catalog.tree().settings.down.iter().filter(|(n, _)| set.contains(n)) {
                    s.push_str(&format!("\n{n}: down since {}, last asked {} ({})", local_time(d.since_unix), local_time(d.checked_unix), d.error));
                }
                s
            });
            Ok(0)
        }

        Cmd::Node(NodeCmd::Test { name }) => {
            let engine = ctx.engine_nodes_only()?;
            let names = match name {
                Some(n) => vec![n],
                None => engine.node_names(),
            };
            let mut failed = false;
            let mut rows = Vec::new();
            for n in names {
                match engine.probe_node(&n).await {
                    Ok(d) => {
                        rows.push(json!({ "node": n, "ok": true, "ms": d.as_millis() }));
                        if !ctx.json {
                            println!("{n:<16} ok    {} ms", d.as_millis());
                        }
                    }
                    Err(e) => {
                        failed = true;
                        rows.push(json!({ "node": n, "ok": false, "error": format!("{e:#}") }));
                        if !ctx.json {
                            println!("{n:<16} FAIL  {e:#}");
                        }
                    }
                }
            }
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            }
            // an unlocked vault: the result updates the nodes' state at once
            if ctx.keys.get().is_some()
                && let Ok(mut catalog) = ctx.catalog()
            {
                let now = mistarcs_core::vfs::now_unix();
                let settings = &mut catalog.tree_mut().settings;
                let mut changed = false;
                for r in &rows {
                    let n = r["node"].as_str().unwrap_or_default().to_string();
                    if r["ok"].as_bool() == Some(true) {
                        if settings.down.remove(&n).is_some() {
                            changed = true;
                            if !ctx.json {
                                eprintln!("node '{n}' answers again");
                            }
                        }
                    } else {
                        let error = r["error"].as_str().unwrap_or("no answer").to_string();
                        let since = settings.down.get(&n).map_or(now, |d| d.since_unix);
                        settings.down.insert(n, mistarcs_core::vfs::NodeDown { since_unix: since, checked_unix: now, error });
                        changed = true;
                    }
                }
                if changed {
                    catalog.save()?;
                    ctx.persist(&catalog).await?;
                }
            }
            Ok(if failed { 2 } else { 0 })
        }

        Cmd::Node(NodeCmd::Train { name, max, size, reset, test, set, set_up, set_down }) => {
            let mut catalog = ctx.catalog()?;
            if set.is_some() || set_up.is_some() || set_down.is_some() {
                ctx.nodes()?.node(&name)?;
                let kept = catalog.tree().settings.streams.get(&name).cloned();
                // what is not given stays as it was (or follows the other direction)
                let up = set.or(set_up).map(|n| n as u32).or(kept.as_ref().map(|k| k.up())).or(set_down.map(|n| n as u32)).unwrap_or(1);
                let down = set.or(set_down).map(|n| n as u32).or(kept.as_ref().map(|k| k.down())).or(set_up.map(|n| n as u32)).unwrap_or(1);
                anyhow::ensure!(up >= 1 && down >= 1, "at least 1 connection");
                let trained = mistarcs_core::vfs::Trained {
                    streams: up.max(down),
                    // measured speeds only belong to the measured numbers
                    up_bps: kept.as_ref().filter(|k| k.up() == up).map_or(0, |k| k.up_bps),
                    down_bps: kept.as_ref().filter(|k| k.down() == down).map_or(0, |k| k.down_bps),
                    at_unix: mistarcs_core::vfs::now_unix(),
                    up_streams: up,
                    down_streams: down,
                };
                catalog.tree_mut().settings.streams.insert(name.clone(), trained);
                catalog.save()?;
                ctx.persist(&catalog).await?;
                ctx.out(json!({ "node": name, "up": up, "down": down }), || {
                    format!("{name}: {up} parallel connections for uploads, {down} for downloads from now on (set by hand, stored in the database)")
                });
                return Ok(0);
            }
            if reset {
                let gone = catalog.tree_mut().settings.streams.remove(&name).is_some();
                catalog.save()?;
                ctx.persist(&catalog).await?;
                ctx.out(json!({ "node": name, "reset": gone }), || if gone { format!("{name}: learned connections forgotten") } else { format!("{name}: nothing learned yet") });
                return Ok(0);
            }
            let nc = ctx.nodes()?.node(&name)?;
            ctx.check_storage_class(&name, &nc.kind)?;
            let mut opts = ctx.resolve_asks(&name, &nc.options)?;
            // the user's own limit stays the upper bound of the levels too
            let own = ["max_concurrency", "streams"].iter().filter_map(|k| opts.get(*k).and_then(|v| v.parse::<usize>().ok())).min();
            let max = own.map_or(test.unwrap_or(max), |o| o.min(test.unwrap_or(max))).max(1);
            ctx.apply_streams(&nc.kind, &mut opts, max);
            let backend = ctx.connectors.build(&nc.kind, &opts, &ctx.proxy()).with_context(|| format!("node '{name}'"))?;
            let mut size = mistarcs_backends::parse_size(&size)? as usize;
            if let Some(cap) = backend.capabilities().max_object_size {
                size = size.min(cap as usize);
            }
            let progress = (!ctx.quiet && !ctx.json).then(crate::live::printer);
            if test.is_some() {
                // one level only, compared with what is stored; nothing changes
                if !ctx.json {
                    eprintln!("testing {name} with {max} connections, test objects of {}", human(size as u64));
                }
                let l = mistarcs_core::train::measure_level(backend, max, size, progress).await?;
                let kept = catalog.tree().settings.streams.get(&name).cloned();
                ctx.out(json!({ "node": name, "level": l, "stored": kept.as_ref().map(|k| json!({ "up": k.up(), "down": k.down() })) }), || {
                    let mut s = match &l.error {
                        Some(e) => format!("  x{:<3} stopped: {e}", l.streams),
                        None => format!("  x{:<3} up {:>12}/s   down {:>12}/s", l.streams, human(l.up_bps as u64), human(l.down_bps as u64)),
                    };
                    match &kept {
                        Some(k) => s.push_str(&format!(
                            "\n  stored: up x{} {}, down x{} {}",
                            k.up(),
                            if k.up_bps > 0 { format!("{}/s", human(k.up_bps)) } else { "(set by hand)".into() },
                            k.down(),
                            if k.down_bps > 0 { format!("{}/s", human(k.down_bps)) } else { "(set by hand)".into() }
                        )),
                        None => s.push_str("\n  nothing stored yet for this node"),
                    }
                    s.push_str(&format!("\nnothing changed; to use it: node train {name} --set {}", l.streams));
                    s
                });
                return Ok(if l.error.is_some() { 2 } else { 0 });
            }
            if !ctx.json {
                eprintln!("training {name}: up to {max} connections, test objects of {}", human(size as u64));
            }
            let report = mistarcs_core::train::train(backend, max, size, progress).await?;
            let at = |n: usize| report.levels.iter().find(|l| l.streams == n).expect("best is a measured level");
            let trained = mistarcs_core::vfs::Trained {
                streams: report.best_up.max(report.best_down) as u32,
                up_bps: at(report.best_up).up_bps as u64,
                down_bps: at(report.best_down).down_bps as u64,
                at_unix: mistarcs_core::vfs::now_unix(),
                up_streams: report.best_up as u32,
                down_streams: report.best_down as u32,
            };
            catalog.tree_mut().settings.streams.insert(name.clone(), trained);
            catalog.save()?;
            ctx.persist(&catalog).await?;
            ctx.out(json!({ "node": name, "report": report }), || {
                let mut s = String::new();
                for l in &report.levels {
                    let mark = match (l.streams == report.best_up, l.streams == report.best_down) {
                        (true, true) => "  <- best",
                        (true, false) => "  <- best up",
                        (false, true) => "  <- best down",
                        _ => "",
                    };
                    match &l.error {
                        Some(e) => s.push_str(&format!("  x{:<3} stopped: {e}\n", l.streams)),
                        None => s.push_str(&format!("  x{:<3} up {:>12}/s   down {:>12}/s{mark}\n", l.streams, human(l.up_bps as u64), human(l.down_bps as u64))),
                    }
                }
                s.push_str(&format!(
                    "{name}: {} parallel connections for uploads, {} for downloads from now on (stored in the database)",
                    report.best_up, report.best_down
                ));
                s
            });
            Ok(0)
        }

        Cmd::Node(NodeCmd::Speed) => {
            let chart = SpeedChart::load(&ctx.speed_path())?;
            let set = ctx.nodes()?;
            ctx.out(serde_json::to_value(&chart)?, || {
                let mut s = format!("{:<16} {:>12} {:>12} {:>8} {:>9}", "NODE", "DOWN/STREAM", "UP/STREAM", "STREAMS", "FAILURES");
                for name in set.names() {
                    let sp = chart.nodes.get(name).cloned().unwrap_or_default();
                    let streams = set
                        .node(name)
                        .ok()
                        .and_then(|n| ctx.connectors.build(&n.kind, &n.options, &ctx.proxy()).ok())
                        .map(|b| b.capabilities().max_concurrency.to_string())
                        .unwrap_or_else(|| "?".into());
                    s.push_str(&format!(
                        "\n{:<16} {:>12} {:>12} {:>8} {:>8.1}%",
                        name,
                        sp.down_bps.map(|b| format!("{}/s", human(b as u64))).unwrap_or_else(|| "-".into()),
                        sp.up_bps.map(|b| format!("{}/s", human(b as u64))).unwrap_or_else(|| "-".into()),
                        streams,
                        sp.failure_rate() * 100.0
                    ));
                }
                s
            });
            Ok(0)
        }
        _ => unreachable!("not a nodes command"),
    }
}

/// What to do when the storages hold no database for this password and
/// second factor yet (privacy and remote mode).
pub(crate) fn no_database_note(ctx: &Ctx) -> String {
    if ctx.stick() {
        crate::ctx::NO_STICK_DB.to_string()
    } else {
        "no database on the storages for this password and second factor yet: `mistarcs db push --new` creates an empty one (or check password, second factor and that the storages answer)".into()
    }
}
