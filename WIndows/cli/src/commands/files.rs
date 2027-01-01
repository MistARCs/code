//! Files in and out of the virtual file system: put, get, info, export, import.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Export { path, output, password, all: true } => {
            let catalog = ctx.catalog()?;
            let prefix = path.map(|p| ctx.resolve(&p)).unwrap_or_else(|| "/".into());
            let files: Vec<FileManifest> = catalog.all().into_iter().filter(|m| under_prefix(&m.path, &prefix)).collect();
            if files.is_empty() {
                bail!("no files below {prefix}");
            }
            let pw = if password { Some(read_new_secret("manifest password", MANIFEST_PASSWORD_ENV)?) } else { None };
            let refs = ctx.node_refs()?;
            std::fs::create_dir_all(&output).with_context(|| format!("cannot create {}", output.display()))?;
            let (mut written, mut failed) = (Vec::new(), Vec::new());
            for m in files {
                let out = manifest_file_for(&output, &m.path);
                let r = out
                    .parent()
                    .map(|d| std::fs::create_dir_all(d).with_context(|| format!("cannot create {}", d.display())))
                    .transpose()
                    .and_then(|_| ctx.write_manifest_with(&m, &out, pw.as_ref(), &refs));
                match r {
                    Ok(()) => written.push(json!({ "path": m.path, "manifest": out })),
                    Err(e) => failed.push(json!({ "path": m.path, "error": format!("{e:#}") })),
                }
            }
            let mode = if password { "own password" } else { "needs vault.json + master password" };
            ctx.out(json!({ "written": written, "failed": failed, "own_password": password }), || {
                let mut s = format!("{} manifest(s) written to {} ({mode})", written.len(), output.display());
                for f in &failed {
                    s.push_str(&format!("\nFAILED {}: {}", f["path"].as_str().unwrap_or(""), f["error"].as_str().unwrap_or("")));
                }
                s
            });
            Ok(if failed.is_empty() { 0 } else { 2 })
        }

        Cmd::Export { path, output, password, all: false } => {
            let path = ctx.resolve(&path.context("give the file's path (or --all)")?);
            let catalog = ctx.catalog()?;
            let m = catalog.get(&path).with_context(|| format!("{path} not found"))?;
            ctx.write_manifest(&m, &output, password)?;
            ctx.out(json!({ "path": m.path, "manifest": output, "own_password": password }), || {
                format!(
                    "manifest of {} written to {} ({})",
                    m.path,
                    output.display(),
                    if password { "own password" } else { "needs vault.json + master password" }
                )
            });
            Ok(0)
        }

        Cmd::Import { file, target, overwrite } => {
            let bundle = ctx.read_manifest(&file)?;
            let mut m = bundle.resolve(&ctx.node_refs()?)?;
            if let Some(t) = target {
                m.path = ctx.resolve(&t);
            }
            let mut catalog = ctx.catalog()?;
            if catalog.contains(&m.path) && !overwrite {
                bail!("{} already exists (use --overwrite or --as)", m.path);
            }
            let path = m.path.clone();
            catalog.put(m)?;
            catalog.save()?;
            ctx.persist(&catalog).await?;
            ctx.out(json!({ "imported": path }), || format!("{path} imported into the catalog"));
            Ok(0)
        }

        Cmd::Put { file, path, nodes, k, shards, overwrite, manifest_out, manifest_password, no_catalog } => {
            ensure!(!ctx.restore_pending(), "the restore is not finished: `mistarcs db pull` brings your vault and catalog back first");
            ctx.require_providers()?;
            let mut engine = ctx.engine_for(crate::ctx::Direction::Up)?;
            let explicit = !nodes.is_empty();
            let pool = if explicit {
                nodes
            } else if let Some(d) = &ctx.cfg().defaults.nodes {
                d.clone()
            } else {
                engine.node_names()
            };
            // nodes that are down get no fragments (the file has fewer then)
            let down = ctx.down_nodes();
            let (skipped, mut pool): (Vec<String>, Vec<String>) = pool.into_iter().partition(|n| down.contains(n));
            if !skipped.is_empty() && !ctx.json {
                eprintln!("note: left out because down: {} (see node list)", skipped.join(", "));
            }
            // distinct nodes available to place on
            let mut distinct: Vec<String> = Vec::new();
            for nm in &pool {
                if !distinct.contains(nm) {
                    distinct.push(nm.clone());
                }
            }
            // storages without room for a fragment get none
            let size = std::fs::metadata(&file).with_context(|| format!("cannot read {}", file.display()))?.len();
            let k_guess = k.or(ctx.cfg().defaults.k).unwrap_or(2).max(1) as u64;
            let quotas = engine.quotas(&distinct, std::time::Duration::from_secs(15)).await;
            // what a fragment takes on each storage (a mail: about a third more)
            let overheads = engine.overheads(&distinct).await;
            let (mut full, mut full_names) = (Vec::new(), Vec::new());
            for (name, q) in &quotas {
                let Ok(Some(q)) = q else { continue };
                let need = fragment_need(size, k_guess, overheads.get(name).copied().unwrap_or_default());
                match q.free_bytes() {
                    Some(free) if free < need => {
                        full.push(format!("{name} ({} free, needs about {})", human(free), human(need)));
                        full_names.push(name.clone());
                    }
                    _ if q.used_share().is_some_and(|s| s >= NEARLY_FULL) => eprintln!("warning: {name} is nearly full: {}", space(q)),
                    _ => {}
                }
            }
            if !full.is_empty() {
                if explicit {
                    bail!("not enough space on: {}", full.join(", "));
                }
                if !ctx.json {
                    eprintln!("note: left out because full: {}", full.join(", "));
                }
                distinct.retain(|n| !full_names.contains(n));
                pool.retain(|n| !full_names.contains(n));
            }
            // storages that do not tell their space can run full while being
            // written: settings space.unknown decides (explicit nodes are used)
            if !explicit {
                use mistarcs_core::vfs::UnknownSpace;
                let unknown: Vec<String> = quotas
                    .iter()
                    .filter(|(n, q)| distinct.contains(n) && (ctx.lacks_size(n) || !matches!(q, Ok(Some(q)) if q.known())))
                    .map(|(n, _)| n.clone())
                    .collect();
                let policy = engine.catalog.tree().settings.unknown_space;
                let keep: Vec<String> = match policy {
                    UnknownSpace::Normal => unknown.clone(),
                    UnknownSpace::Explicit => Vec::new(),
                    UnknownSpace::Last => {
                        let wanted = ctx.cfg().defaults.n.unwrap_or(2).max(2);
                        let known = distinct.len() - unknown.len();
                        unknown.iter().take(wanted.saturating_sub(known)).cloned().collect()
                    }
                };
                let out: Vec<String> = unknown.iter().filter(|n| !keep.contains(n)).cloned().collect();
                if !out.is_empty() {
                    if !ctx.json {
                        eprintln!("note: left out because their space is unknown (settings space.unknown: {}): {}", policy.as_str(), out.join(", "));
                    }
                    distinct.retain(|n| !out.contains(n));
                    pool.retain(|n| !out.contains(n));
                }
                if policy == UnknownSpace::Last && !keep.is_empty() {
                    eprintln!("warning: used although their space is unknown (too few storages with known space): {}", keep.join(", "));
                }
            }
            if distinct.len() < 2 {
                bail!("at least 2 nodes are needed (available: {})", distinct.len());
            }
            // fragment count: --shards wins, else one per node (or [defaults].n)
            let n = match shards {
                Some(s) => s,
                None if explicit => pool.len(),
                None => ctx.cfg().defaults.n.unwrap_or(distinct.len()).min(distinct.len()),
            };
            if n < 2 {
                bail!("at least 2 fragments are needed");
            }
            let k = k.or(ctx.cfg().defaults.k).unwrap_or(n - n / 2);
            // --shards (more fragments than nodes) uses weighted placement;
            // explicit nodes without --shards are used as given (and checked);
            // otherwise placement spreads one fragment per node by jurisdiction.
            // settings placement.balance: the emptiest storages (in percent) first;
            // jurisdictions and sites still come first. A storage without a
            // limit (S3 without size) or without a known fill counts as unknown.
            let balance = engine.catalog.tree().settings.balance;
            let fills: HashMap<String, f64> = quotas
                .iter()
                .filter_map(|(n, q)| match q {
                    Ok(Some(q)) if balance && !q.unlimited => q.used_share().map(|s| (n.clone(), s)),
                    _ => None,
                })
                .collect();
            let with_fill = |mut c: Vec<placement::Candidate>| {
                for x in &mut c {
                    x.fill = fills.get(&x.name).copied();
                }
                c
            };
            let (nodes, warnings) = if shards.is_some() {
                let p = placement::spread(&with_fill(ctx.candidates(&engine, &distinct)), n, k, false)?;
                (p.nodes, p.warnings)
            } else if explicit {
                let w = placement::check(&ctx.candidates(&engine, &pool), k);
                (pool, w)
            } else {
                let p = placement::choose(&with_fill(ctx.candidates(&engine, &distinct)), n, k, false)?;
                (p.nodes, p.warnings)
            };
            // warnings are shown even with --quiet
            for w in &warnings {
                eprintln!("warning: {w}");
            }
            // relative to the current directory; an existing directory takes the file in
            let file_name = file.file_name().and_then(|f| f.to_str()).context("cannot derive a name, give a virtual path")?;
            let vpath = match path {
                Some(p) => engine.catalog.tree().target_for(file_name, &ctx.resolve(&p)),
                None => mistarcs_core::vfs::join(&ctx.cwd(), file_name),
            };
            if no_catalog && engine.catalog.contains(&vpath) {
                bail!("{vpath} exists in the catalog; --no-catalog needs a new path");
            }
            // directories the upload creates: --no-catalog removes them again
            let mut new_dirs = Vec::new();
            let normalized = mistarcs_core::catalog::normalize_path(&vpath);
            let mut dir = mistarcs_core::vfs::parent(&normalized);
            while let Some(d) = dir.filter(|d| !engine.catalog.tree().is_dir(d)) {
                new_dirs.push(d.to_string());
                dir = mistarcs_core::vfs::parent(d);
            }
            // a storage that runs full during the upload hands its fragments to
            // one of the others that may be used (emptiest first)
            let mut spares: Vec<String> = distinct.iter().filter(|d| !nodes.contains(d)).cloned().collect();
            spares.sort_by(|a, b| fills.get(a).unwrap_or(&2.0).total_cmp(fills.get(b).unwrap_or(&2.0)));
            engine.set_spares(spares);
            let result = engine.put_file(&file, &vpath, &nodes, k, overwrite).await;
            ctx.save_speeds(&engine);
            ctx.note_node_states(&mut engine).await;
            let (m, upload) = result?;
            if let Some(out) = &manifest_out {
                ctx.write_manifest(&m, out, manifest_password)?;
                if !ctx.json {
                    println!("manifest written to {}", out.display());
                }
            }
            if no_catalog {
                engine.catalog.unlink(&m.path)?;
                for d in &new_dirs {
                    let _ = engine.catalog.tree_mut().rmdir(d);
                }
                engine.catalog.save()?;
            }
            if let Err(e) = ctx.persist(&engine.catalog).await {
                if is_conflict(&e) && !no_catalog {
                    // the upload is not recorded anywhere: remove its fragments
                    let left = engine.delete_fragments(&m).await;
                    let note = if left == 0 { "upload rolled back".to_string() } else { format!("upload rolled back, {left} fragments could not be deleted") };
                    return Err(e.context(note));
                }
                return Err(e);
            }
            ctx.out(
                json!({ "path": m.path, "size": m.size, "k": m.k, "n": m.n, "segments": m.segments.len(), "nodes": m.nodes(), "hash": m.hash, "upload": upload }),
                || {
                    format!(
                        "{} ({}) stored as {} fragments across {} nodes ({} per segment); any {} of {} fragments can restore it\n{}",
                        m.path,
                        human(m.size),
                        m.fragment_count(),
                        m.nodes().len(),
                        m.n,
                        m.k,
                        m.n,
                        describe_upload(&upload, m.size)
                    ) + &upload
                        .redirected
                        .iter()
                        .map(|(full, to)| format!("\nnote: {full} ran full during the upload; its fragments went to {to}"))
                        .collect::<String>()
                },
            );
            ctx.report_containers(&engine, false);
            Ok(0)
        }

        Cmd::Get { path, manifest, output, repair } => {
            // the file description comes from the catalog or a manifest file
            let (mut engine, m) = match (&path, &manifest) {
                (_, Some(file)) => {
                    let bundle = ctx.read_manifest(file)?;
                    let m = bundle.resolve(&ctx.node_refs()?)?;
                    (ctx.engine_nodes_reading()?, m)
                }
                (Some(p), None) => {
                    let engine = ctx.engine_for(crate::ctx::Direction::Down)?;
                    let p = ctx.resolve(p);
                    let m = engine.catalog.get(&p).with_context(|| format!("{p} not found"))?;
                    (engine, m)
                }
                (None, None) => unreachable!("clap requires path or --manifest"),
            };
            let result = match output.as_deref() {
                Some("-") => {
                    let mut stdout = tokio::io::stdout();
                    engine.restore(&m, &mut stdout).await.map(|r| (r, None))
                }
                other => {
                    let out = match other {
                        Some(o) => PathBuf::from(o),
                        None => PathBuf::from(m.path.rsplit('/').next().filter(|s| !s.is_empty()).context("invalid path")?),
                    };
                    engine.restore_to_file(&m, &out).await.map(|r| (r, Some(out)))
                }
            };
            ctx.save_speeds(&engine);
            ctx.note_node_states(&mut engine).await;
            let (report, out) = result?;
            // read-repair: heal exactly the fragments this download found bad
            let mut healed = 0usize;
            if repair && !report.bad.is_empty() {
                let bad: Vec<(u32, u16)> = report.bad.iter().map(|(s, sh, _)| (*s, *sh)).collect();
                let r = engine.rebuild_shards(&m.path, &bad).await?;
                ctx.persist(&engine.catalog).await?;
                healed = r.done;
                if !ctx.json && (r.done > 0 || !r.failed.is_empty()) {
                    let extra = if r.failed.is_empty() { String::new() } else { format!(", {} failed", r.failed.len()) };
                    eprintln!("read-repair: {} fragments healed{extra}", r.done);
                }
            }
            if let Some(out) = out {
                ctx.out(json!({ "path": m.path, "output": out, "size": m.size, "healed": healed, "download": report }), || {
                    format!("{} restored to {} ({})\n{}", m.path, out.display(), human(m.size), describe_download(&report, m.size))
                });
            } else if !ctx.quiet && !ctx.json {
                eprintln!("{}", describe_download(&report, m.size));
            }
            Ok(0)
        }

        Cmd::Info { path } => {
            let path = ctx.resolve(&path);
            let catalog = ctx.catalog()?;
            let m = catalog.get(&path).with_context(|| format!("{path} not found"))?;
            ctx.out(serde_json::to_value(&m)?, || {
                let mut s = format!(
                    "path:      {}\nfile id:   {}\nsize:      {} ({} bytes)\nhash:      {}\nk of n:    {} of {}\nsegments:  {} x {}\n",
                    m.path,
                    m.file_id,
                    human(m.size),
                    m.size,
                    m.hash,
                    m.k,
                    m.n,
                    m.segments.len(),
                    human(u64::from(m.segment_size))
                );
                for seg in &m.segments {
                    s.push_str(&format!("segment {:>4}:", seg.index));
                    for sh in &seg.shards {
                        s.push_str(&format!("  [{}] {}", sh.index, sh.node));
                    }
                    s.push('\n');
                }
                s.trim_end().to_string()
            });
            Ok(0)
        }

        _ => unreachable!("not a files command"),
    }
}

/// Whether `path` lies below `prefix` (both normalized, `/` = everything).
fn under_prefix(path: &str, prefix: &str) -> bool {
    let p = prefix.trim_end_matches('/');
    p.is_empty() || path == p || path.starts_with(&format!("{p}/"))
}

/// `<dir>/<virtual path>.mam`, every component made safe for any file system.
fn manifest_file_for(dir: &Path, virtual_path: &str) -> PathBuf {
    let mut out = dir.to_path_buf();
    let parts: Vec<&str> = virtual_path.split('/').filter(|c| !c.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        let mut safe: String = part.chars().map(|c| if c.is_control() || r#"<>:"|?*\"#.contains(c) { '_' } else { c }).collect();
        if safe == "." || safe == ".." {
            safe = safe.replace('.', "_");
        }
        if i + 1 == parts.len() {
            safe.push_str(".mam");
        }
        out.push(safe);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_paths() {
        assert!(under_prefix("/work/a.pdf", "/"));
        assert!(under_prefix("/work/a.pdf", "/work"));
        assert!(under_prefix("/work/a.pdf", "/work/"));
        assert!(!under_prefix("/workshop/a.pdf", "/work"));
        let d = Path::new("out");
        assert_eq!(manifest_file_for(d, "/work/a.pdf"), d.join("work").join("a.pdf.mam"));
        assert_eq!(manifest_file_for(d, "/x/../y:z?.txt"), d.join("x").join("__").join("y_z_.txt.mam"));
    }
}

/// About what one fragment of a `size`-byte file takes on a storage when any
/// `k` fragments restore it: its share with a little per-segment overhead, as
/// the storage keeps it (`overhead`, about 4 MiB objects), and room for one
/// container (privacy mode).
fn fragment_need(size: u64, k: u64, overhead: mistarcs_core::Overhead) -> u64 {
    let share = size.div_ceil(k.max(1));
    let bytes = share + share / 64;
    overhead.stored(bytes, bytes.div_ceil(4 << 20).max(1)) + 4 * 1024 * 1024
}

#[cfg(test)]
mod quota_tests {
    use super::fragment_need;

    #[test]
    fn a_fragment_needs_its_share_and_some_room() {
        let plain = mistarcs_core::Overhead::default();
        assert_eq!(fragment_need(0, 2, plain), 4 * 1024 * 1024);
        let need = fragment_need(100 * 1024 * 1024, 2, plain);
        assert!(need > 50 * 1024 * 1024 && need < 56 * 1024 * 1024, "{need}");
        // as mails: about a third more
        let mail = mistarcs_core::Overhead { ratio: 1.37, per_object: 1024 };
        let need = fragment_need(100 * 1024 * 1024, 2, mail);
        assert!(need > 68 * 1024 * 1024 && need < 76 * 1024 * 1024, "{need}");
    }
}
