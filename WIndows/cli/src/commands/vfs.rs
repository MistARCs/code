//! The virtual file system: cd, pwd, ls, md, rd, mv, cp, rm, attr, tree, du,
//! find, settings, and the local side (lcd, lpwd, lls). The rules live in
//! `mistarcs_core::vfs`; this file parses, asks and prints.

use std::io::IsTerminal;

use mistarcs_core::vfs::{self, AttrChange, DirItem, Tree};

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Pwd => {
            let cwd = ctx.cwd();
            ctx.out(json!({ "cwd": cwd }), || cwd.clone());
            Ok(0)
        }

        Cmd::Cd { path } => {
            ensure!(ctx.in_shell, "cd only works in the shell (mistarcs shell); outside it every path starts at /");
            let back = path.as_deref() == Some("-");
            let target = match path.as_deref() {
                None => "/".to_string(),
                Some("-") => ctx.prev_cwd.lock().unwrap_or_else(|e| e.into_inner()).clone().context("no previous directory")?,
                Some(p) => ctx.resolve(p),
            };
            let catalog = ctx.catalog()?;
            ensure!(catalog.tree().is_dir(&target), "{target} is not a directory");
            let old = std::mem::replace(&mut *ctx.cwd.lock().unwrap_or_else(|e| e.into_inner()), target.clone());
            *ctx.prev_cwd.lock().unwrap_or_else(|e| e.into_inner()) = Some(old);
            if back && !ctx.json {
                println!("{target}");
            }
            Ok(0)
        }

        Cmd::Ls { paths, long, recursive, by_time, by_size } => {
            let catalog = ctx.catalog()?;
            ls(ctx, catalog.tree(), paths, Listing { long, recursive, by_time, by_size })
        }

        Cmd::Md { paths, parents } => {
            let mut catalog = ctx.catalog()?;
            for p in &paths {
                catalog.tree_mut().mkdir(&ctx.resolve(p), parents)?;
            }
            catalog.save()?;
            ctx.persist(&catalog).await?;
            Ok(0)
        }

        Cmd::Rd { paths } => {
            let mut catalog = ctx.catalog()?;
            for p in expand_all(catalog.tree(), &ctx.cwd(), &paths)? {
                catalog.tree_mut().rmdir(&p)?;
            }
            catalog.save()?;
            ctx.persist(&catalog).await?;
            Ok(0)
        }

        Cmd::Mv { paths } => {
            let mut catalog = ctx.catalog()?;
            let (sources, target) = sources_and_target(ctx, catalog.tree(), &paths)?;
            for src in &sources {
                let to = catalog.tree().target_for(src, &target);
                catalog.rename(src, &to)?;
            }
            catalog.save()?;
            ctx.persist(&catalog).await?;
            ctx.out(json!({ "moved": sources, "to": target }), String::new);
            Ok(0)
        }

        Cmd::Cp { paths, recursive } => {
            let mut catalog = ctx.catalog()?;
            let (sources, target) = sources_and_target(ctx, catalog.tree(), &paths)?;
            let mut files = 0;
            for src in &sources {
                let to = catalog.tree().target_for(src, &target);
                files += catalog.tree_mut().copy(src, &to, recursive)?;
            }
            catalog.save()?;
            ctx.persist(&catalog).await?;
            ctx.out(json!({ "copied": sources, "to": target, "files": files }), String::new);
            Ok(0)
        }

        Cmd::Rm { paths, recursive, force, purge } => rm(ctx, paths, recursive, force, purge).await,
        Cmd::Trash(cmd) => trash(ctx, cmd).await,

        Cmd::Attr { args } => attr(ctx, args).await,

        Cmd::Tree { path } => {
            let catalog = ctx.catalog()?;
            let tree = catalog.tree();
            let root = ctx.resolve(path.as_deref().unwrap_or("."));
            ensure!(tree.is_dir(&root), "{root} is not a directory");
            let (mut lines, mut dirs, mut files) = (vec![root.clone()], 0, 0);
            draw_tree(tree, &root, "", &mut lines, &mut dirs, &mut files)?;
            ctx.out(json!({ "path": root, "directories": dirs, "files": files }), || {
                lines.push(format!("\n{}, {}", count(dirs, "directory", "directories"), count(files, "file", "files")));
                lines.join("\n")
            });
            Ok(0)
        }

        Cmd::Du { paths } => {
            let catalog = ctx.catalog()?;
            let paths = if paths.is_empty() { vec![".".to_string()] } else { paths };
            let mut rows = Vec::new();
            for p in expand_all(catalog.tree(), &ctx.cwd(), &paths)? {
                rows.push((p.clone(), catalog.tree().usage(&p)?));
            }
            ctx.out(json!(rows.iter().map(|(p, u)| json!({ "path": p, "usage": u })).collect::<Vec<_>>()), || {
                rows.iter()
                    .map(|(p, u)| {
                        let shared = if u.stored_bytes < u.bytes { format!("; stored once: {}", human(u.stored_bytes)) } else { String::new() };
                        format!("{:>10}  {p}  ({}, {}{shared})", human(u.bytes), count(u.files, "file", "files"), count(u.dirs, "directory", "directories"))
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            Ok(0)
        }

        Cmd::Find { pattern, path } => {
            let catalog = ctx.catalog()?;
            let dir = ctx.resolve(path.as_deref().unwrap_or("."));
            let found = catalog.tree().find(&dir, &pattern)?;
            ctx.out(json!(found), || found.join("\n"));
            Ok(if found.is_empty() { 1 } else { 0 })
        }

        Cmd::Settings { key, value } => settings(ctx, key, value).await,

        Cmd::Lcd { path } => {
            std::env::set_current_dir(&path).with_context(|| format!("cannot change to {}", path.display()))?;
            let now = std::env::current_dir()?;
            ctx.out(json!({ "local": now }), || now.display().to_string());
            Ok(0)
        }

        Cmd::Lpwd => {
            let now = std::env::current_dir()?;
            ctx.out(json!({ "local": now }), || now.display().to_string());
            Ok(0)
        }

        Cmd::Lls { path } => {
            let path = path.unwrap_or_else(|| PathBuf::from("."));
            // `*.exe`, `docs\\*.pdf`: a pattern in the last part (no shell expands it here)
            let (dir, pattern) = split_pattern(&path);
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .with_context(|| format!("cannot read {}", dir.display()))?
                .filter_map(|e| e.ok())
                .filter(|e| pattern.as_deref().is_none_or(|p| local_match(p, &e.file_name().to_string_lossy())))
                .map(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if e.file_type().is_ok_and(|t| t.is_dir()) { format!("{n}/") } else { n }
                })
                .collect();
            names.sort_by_key(|n| n.to_lowercase());
            ctx.out(json!(names), || columns(&names));
            Ok(0)
        }

        _ => unreachable!("not a file system command"),
    }
}

// ---------------------------------------------------------------- helpers

/// A local path whose last part has wildcards: (its directory, the pattern).
fn split_pattern(path: &Path) -> (PathBuf, Option<String>) {
    match path.file_name().map(|n| n.to_string_lossy().into_owned()) {
        Some(name) if mistarcs_core::vfs::has_wildcards(&name) => {
            let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
            (dir, Some(name))
        }
        _ => (path.to_path_buf(), None),
    }
}

/// Wildcard match of a local file name; Windows names ignore case.
fn local_match(pattern: &str, name: &str) -> bool {
    if cfg!(windows) {
        mistarcs_core::vfs::glob_match(&pattern.to_lowercase(), &name.to_lowercase())
    } else {
        mistarcs_core::vfs::glob_match(pattern, name)
    }
}

/// Expands every argument (wildcards, relative paths) against `cwd`.
fn expand_all(tree: &Tree, cwd: &str, args: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for a in args {
        for p in tree.expand(cwd, a)? {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// `mv`/`cp`: all arguments but the last are sources; several sources need
/// an existing directory as target.
fn sources_and_target(ctx: &Ctx, tree: &Tree, paths: &[String]) -> Result<(Vec<String>, String)> {
    let (target, sources) = paths.split_last().context("source and target are needed")?;
    let sources = expand_all(tree, &ctx.cwd(), sources)?;
    let target = ctx.resolve(target);
    ensure!(sources.len() == 1 || tree.is_dir(&target), "{target} is not a directory (needed for several sources)");
    Ok((sources, target))
}

/// Asks a yes/no question on the terminal; without one, -f is needed.
fn confirm(ctx: &Ctx, question: &str) -> Result<bool> {
    use std::io::Write;
    if ctx.json || !std::io::stdin().is_terminal() {
        bail!("{question} Confirmation needed: add -f");
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    crate::accounts::read_answer_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes" | "j" | "ja"))
}

/// Names in columns like `ls` on a terminal; one per line otherwise.
fn columns(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    if !std::io::stdout().is_terminal() {
        return names.join("\n");
    }
    let width: usize = std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()).unwrap_or(100);
    let col = names.iter().map(|n| n.chars().count()).max().unwrap_or(0) + 2;
    let cols = (width / col).max(1);
    let rows = names.len().div_ceil(cols);
    let mut out = Vec::new();
    for r in 0..rows {
        let mut line = String::new();
        for c in 0..cols {
            if let Some(n) = names.get(c * rows + r) {
                line.push_str(&format!("{n:<col$}"));
            }
        }
        out.push(line.trim_end().to_string());
    }
    out.join("\n")
}

// ---------------------------------------------------------------- ls

struct Listing {
    long: bool,
    recursive: bool,
    by_time: bool,
    by_size: bool,
}

fn display_name(i: &DirItem) -> String {
    if i.is_dir { format!("{}/", i.name) } else { i.name.clone() }
}

fn sort_items(items: &mut [DirItem], how: &Listing) {
    if how.by_size {
        items.sort_by_key(|a| std::cmp::Reverse(a.size));
    } else if how.by_time {
        items.sort_by_key(|a| std::cmp::Reverse(a.modified_unix));
    }
}

/// `ls -l` line: type, attribute, copies, size, date, name.
fn long_line(i: &DirItem, now: u64) -> String {
    let kind = if i.is_dir { 'd' } else { '-' };
    let copies = if i.is_dir { "-".to_string() } else { i.copies.to_string() };
    let size = if i.is_dir { "-".to_string() } else { human(i.size) };
    let until = match i.attr.immutable {
        Some(m) if i.attr.is_immutable(now) => m.until_unix.map(|u| format!("  (until {})", local_date(u - 1))).unwrap_or_default(),
        _ => String::new(),
    };
    format!("{kind} {:<2} {copies:>3} {size:>10}  {}  {}{until}", i.attr.label(now), local_time(i.modified_unix), display_name(i))
}

fn format_items(items: &[DirItem], how: &Listing) -> String {
    if how.long {
        let now = vfs::now_unix();
        items.iter().map(|i| long_line(i, now)).collect::<Vec<_>>().join("\n")
    } else {
        columns(&items.iter().map(display_name).collect::<Vec<_>>())
    }
}

fn ls(ctx: &Ctx, tree: &Tree, paths: Vec<String>, how: Listing) -> Result<u8> {
    let args = if paths.is_empty() { vec![".".to_string()] } else { paths };
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    for p in expand_all(tree, &ctx.cwd(), &args)? {
        match tree.item(&p) {
            Some(i) if i.is_dir => dirs.push(p),
            Some(i) => files.push(i),
            None => bail!("{p} not found"),
        }
    }
    let mut sections: Vec<(Option<String>, Vec<DirItem>)> = Vec::new();
    if !files.is_empty() {
        sort_items(&mut files, &how);
        sections.push((None, files));
    }
    let headers = how.recursive || dirs.len() + sections.len() > 1;
    let mut queue: std::collections::VecDeque<String> = dirs.into();
    while let Some(d) = queue.pop_front() {
        let mut items = tree.read_dir(&d)?;
        if how.recursive {
            // depth first, like ls -R: the subdirectories come right after
            for sub in items.iter().filter(|i| i.is_dir).rev() {
                queue.push_front(sub.path.clone());
            }
        }
        sort_items(&mut items, &how);
        sections.push((headers.then_some(d), items));
    }
    ctx.out(
        json!(sections.iter().map(|(d, items)| json!({ "directory": d, "items": items })).collect::<Vec<_>>()),
        || {
            sections
                .iter()
                .map(|(d, items)| {
                    let body = format_items(items, &how);
                    match d {
                        Some(d) => format!("{d}:\n{body}"),
                        None => body,
                    }
                })
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n")
        },
    );
    Ok(0)
}

fn draw_tree(tree: &Tree, dir: &str, indent: &str, lines: &mut Vec<String>, dirs: &mut usize, files: &mut usize) -> Result<()> {
    let items = tree.read_dir(dir)?;
    for (n, i) in items.iter().enumerate() {
        let last = n + 1 == items.len();
        lines.push(format!("{indent}{}{}", if last { "└── " } else { "├── " }, display_name(i)));
        if i.is_dir {
            *dirs += 1;
            draw_tree(tree, &i.path, &format!("{indent}{}", if last { "    " } else { "│   " }), lines, dirs, files)?;
        } else {
            *files += 1;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- rm

async fn rm(ctx: &Ctx, paths: Vec<String>, recursive: bool, force: bool, purge: bool) -> Result<u8> {
    let mut engine = ctx.engine()?;
    let targets = expand_all(engine.catalog.tree(), &ctx.cwd(), &paths)?;
    // look first, ask once, then change
    let (mut files, mut dirs, mut bytes, mut read_only, mut immutable) = (0, 0, 0, Vec::new(), Vec::new());
    for t in &targets {
        let tree = engine.catalog.tree();
        if tree.is_dir(t) && !recursive {
            bail!("{t} is a directory (use -r, or rd for an empty one)");
        }
        let p = tree.preview(t)?;
        files += p.files;
        dirs += p.dirs;
        bytes += p.bytes;
        read_only.extend(p.read_only);
        immutable.extend(p.immutable);
    }
    // with the trash on, rm moves there (not what is in the trash already)
    let settings = engine.catalog.tree().settings.clone();
    let to_trash = |t: &str| settings.trash && !purge && !vfs::is_within(t, vfs::TRASH_DIR);
    let all_to_trash = targets.iter().all(|t| to_trash(t));
    if !force {
        let has_dir = targets.iter().any(|t| engine.catalog.tree().is_dir(t));
        let verb = if all_to_trash { "Move to the trash:" } else { "Delete" };
        let ro = if read_only.is_empty() { String::new() } else { format!(", {} of them read-only", read_only.len()) };
        let question = if has_dir {
            Some(format!("{verb} {} ({}){ro} and {}?", count(files, "file", "files"), human(bytes), count(dirs, "directory", "directories")))
        } else if !read_only.is_empty() {
            Some(format!("{verb} read-only {}?", if read_only.len() == 1 { read_only[0].clone() } else { format!("files ({})", read_only.len()) }))
        } else {
            None
        };
        if let Some(q) = question
            && !confirm(ctx, &q)?
        {
            ctx.out(json!({ "deleted": 0 }), || "nothing deleted".into());
            return Ok(1);
        }
    }
    let now = vfs::now_unix();
    let mut removal = vfs::Removal::default();
    let (mut trashed_files, mut trashed_dirs) = (0usize, 0usize);
    for t in &targets {
        let tree = engine.catalog.tree();
        // an immutable file named directly stays, like one inside a directory
        if tree.entry(t).is_some_and(|e| e.attr.is_immutable(now)) {
            removal.kept.push(t.clone());
            continue;
        }
        if to_trash(t) {
            let p = tree.preview(t)?;
            if p.immutable.is_empty() {
                engine.catalog.tree_mut().move_to_trash(t)?;
                trashed_files += p.files;
                trashed_dirs += p.dirs;
            } else {
                // a directory with immutable files: everything else goes, one file at a time
                let movable: Vec<String> = tree.files_under(t).into_iter().map(|m| m.path).filter(|f| !p.immutable.contains(f)).collect();
                for f in &movable {
                    engine.catalog.tree_mut().move_to_trash(f)?;
                }
                trashed_files += movable.len();
                removal.kept.extend(p.immutable);
            }
            continue;
        }
        let r = engine.catalog.tree_mut().remove(t, recursive)?;
        removal.files += r.files;
        removal.dirs += r.dirs;
        removal.orphaned.extend(r.orphaned);
        removal.kept.extend(r.kept);
    }
    // what was removed inside the trash by hand, and what expired, leaves it
    engine.catalog.tree_mut().prune_trash();
    let expired = engine.catalog.tree().expired_trash(now, settings.trash_days);
    let mut expired_files = 0;
    if !expired.is_empty() {
        let r = engine.catalog.tree_mut().empty_trash(&expired)?;
        expired_files = r.files;
        removal.orphaned.extend(r.orphaned);
    }
    let mut head = Vec::new();
    if trashed_files + trashed_dirs > 0 {
        head.push(format!(
            "moved to the trash: {}, {} (trash list, trash restore)",
            count(trashed_files, "file", "files"),
            count(trashed_dirs, "directory", "directories")
        ));
    }
    if removal.files + removal.dirs > 0 || head.is_empty() {
        head.push(format!("deleted {}, {}", count(removal.files, "file", "files"), count(removal.dirs, "directory", "directories")));
    }
    if !expired.is_empty() {
        head.push(format!("trash: {} older than {} days deleted for good ({})", count(expired.len(), "entry", "entries"), settings.trash_days, count(expired_files, "file", "files")));
    }
    let info = json!({ "trashed_files": trashed_files, "trashed_directories": trashed_dirs, "expired_trash_entries": expired.len() });
    delete_removed(ctx, &mut engine, removal, head.join("\n"), info).await
}

/// Deletes the fragments of removed contents: records them in the deletion
/// queue first, then deletes (in the shell in the background). `head` is the
/// first part of the message, `info` goes into the JSON answer.
async fn delete_removed(ctx: &Ctx, engine: &mut Engine, removal: vfs::Removal, head: String, info: serde_json::Value) -> Result<u8> {
    let extra = |mut v: serde_json::Value| {
        if let (Some(obj), Some(more)) = (v.as_object_mut(), info.as_object()) {
            obj.extend(more.clone());
        }
        v
    };
    // record the removal with its fragments in the deletion queue first
    // (remote mode: may fail on a conflict), then delete, so no catalog points
    // to deleted data and nothing is forgotten when a storage does not answer
    engine.catalog.tree_mut().queue_delete(&removal.orphaned);
    engine.catalog.save()?;
    ctx.persist(&engine.catalog).await?;
    // in the shell (local mode) the deletion runs in the background and the
    // prompt comes back at once; its result goes into the catalog before a
    // later command (fragments another background job deletes are left out)
    if ctx.in_shell && !ctx.remote {
        let job = engine.purge_job(&ctx.down_nodes(), None, &ctx.busy);
        let n = job.len();
        if n > 0 {
            let targets = job.targets();
            let handle = tokio::spawn(job.run(None));
            ctx.started.lock().unwrap_or_else(|e| e.into_inner()).push(crate::shell::Background { home: ctx.home.clone(), targets, handle });
        }
        let queued = engine.catalog.tree().pending_count();
        ctx.out(extra(json!({ "files": removal.files, "directories": removal.dirs, "kept": removal.kept, "background_fragments": n, "queued_fragments": queued })), || {
            let mut s = head.clone();
            if !removal.kept.is_empty() {
                s.push_str(&format!("\nkept (immutable, attribute i): {}", removal.kept.join(", ")));
            }
            if n > 0 {
                s.push_str(&format!("\n{} deleted in the background (pending shows the queue)", count(n, "fragment is", "fragments are")));
            }
            let waiting = queued.saturating_sub(n).saturating_sub(ctx.busy.len());
            if waiting > 0 {
                s.push_str(&format!("\n{} wait for their storage to answer", count(waiting, "fragment", "fragments")));
            }
            s
        });
        ctx.report_containers(engine, false);
        return Ok(0);
    }
    // the whole queue in one go (also what earlier commands left): one table,
    // every storage at once; storages known to be down are left out
    let purge = engine.purge(&ctx.down_nodes(), None).await;
    ctx.note_node_states(engine).await;
    engine.catalog.save()?;
    if let Err(e) = ctx.persist(&engine.catalog).await {
        // harmless: deleting a fragment twice is fine, they are tried again later
        eprintln!("warning: the shorter deletion queue could not be written to the remote database: {e:#}");
    }
    let report = purge.delete.clone();
    let failed = report.failed;
    let left = purge.left;
    ctx.out(extra(json!({ "files": removal.files, "directories": removal.dirs, "kept": removal.kept, "failed_fragments": failed, "queued_fragments": left, "delete": report })), || {
        let mut s = head.clone();
        if !removal.kept.is_empty() {
            s.push_str(&format!("\nkept (immutable, attribute i): {}", removal.kept.join(", ")));
        }
        if !report.nodes.is_empty() {
            s.push('\n');
            s.push_str(&describe_delete(&report));
        }
        if left > 0 {
            let down: Vec<&String> = purge.skipped.keys().collect();
            let why = if down.is_empty() {
                String::new()
            } else {
                format!(" (left out: {})", down.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
            };
            s.push_str(&format!("\nin the deletion queue{why}: {}, deleted once the storage answers (pending shows them)", count(left, "fragment", "fragments")));
        }
        s
    });
    ctx.report_containers(engine, false);
    Ok(if failed == 0 { 0 } else { 2 })
}


// ---------------------------------------------------------------- trash

async fn trash(ctx: &Ctx, cmd: TrashCmd) -> Result<u8> {
    let now = vfs::now_unix();
    match cmd {
        TrashCmd::List => {
            let mut catalog = ctx.catalog()?;
            if catalog.tree_mut().prune_trash() > 0 {
                catalog.save()?;
                ctx.persist(&catalog).await?;
            }
            let tree = catalog.tree();
            let (on, days) = (tree.settings.trash, tree.settings.trash_days);
            let rows: Vec<serde_json::Value> = tree
                .trash()
                .iter()
                .map(|(id, t)| {
                    let p = tree.trashed_path(id).and_then(|path| tree.preview(&path).ok()).unwrap_or_default();
                    let expires = (days > 0).then(|| t.deleted_unix + u64::from(days) * 86_400);
                    json!({ "id": id, "original": t.original, "deleted_unix": t.deleted_unix, "files": p.files, "bytes": p.bytes, "expires_unix": expires })
                })
                .collect();
            ctx.out(json!({ "trash": on, "days": days, "entries": rows }), || {
                let mut s = format!(
                    "trash is {}; {}",
                    if on { "on" } else { "off" },
                    if days == 0 { "emptied only by hand (trash empty)".to_string() } else { format!("entries go for good after {days} days") }
                );
                if rows.is_empty() {
                    s.push_str("\nthe trash is empty");
                    return s;
                }
                s.push_str(&format!("\n{:<14} {:<16} {:>6} {:>10}  {:<16} {}", "ID", "DELETED", "FILES", "SIZE", "GOES", "WAS"));
                for r in &rows {
                    let at = |k: &str| r[k].as_u64().map(local_time).unwrap_or_else(|| "by hand".into());
                    s.push_str(&format!(
                        "\n{:<14} {:<16} {:>6} {:>10}  {:<16} {}",
                        r["id"].as_str().unwrap_or(""),
                        at("deleted_unix"),
                        r["files"].as_u64().unwrap_or(0),
                        human(r["bytes"].as_u64().unwrap_or(0)),
                        at("expires_unix"),
                        r["original"].as_str().unwrap_or("")
                    ));
                }
                s
            });
            Ok(0)
        }

        TrashCmd::Restore { entries, to } => {
            ensure!(to.is_none() || entries.len() == 1, "--to needs a single entry");
            let mut catalog = ctx.catalog()?;
            catalog.tree_mut().prune_trash();
            let mut restored = Vec::new();
            for e in &entries {
                let tree = catalog.tree();
                // an id, or the original path (the newest entry of that path)
                let id = if tree.trash().contains_key(e) {
                    e.clone()
                } else {
                    let path = ctx.resolve(e);
                    tree.trash().iter().rev().find(|(_, t)| t.original == path).map(|(id, _)| id.clone()).with_context(|| format!("{e} is not in the trash (trash list shows it)"))?
                };
                let to = to.as_deref().map(|p| ctx.resolve(p));
                restored.push(catalog.tree_mut().restore(&id, to.as_deref())?);
            }
            catalog.save()?;
            ctx.persist(&catalog).await?;
            ctx.out(json!({ "restored": restored }), || format!("restored: {}", restored.join(", ")));
            Ok(0)
        }

        TrashCmd::Empty { expired, force } => {
            let mut engine = ctx.engine()?;
            engine.catalog.tree_mut().prune_trash();
            let tree = engine.catalog.tree();
            let ids: Vec<String> = if expired { tree.expired_trash(now, tree.settings.trash_days) } else { tree.trash().keys().cloned().collect() };
            if ids.is_empty() {
                ctx.out(json!({ "emptied": 0 }), || if expired { "nothing in the trash has expired".into() } else { "the trash is empty".into() });
                return Ok(0);
            }
            if !force {
                let (files, bytes) = ids.iter().filter_map(|id| tree.trashed_path(id)).filter_map(|p| tree.preview(&p).ok()).fold((0, 0), |(f, b), p| (f + p.files, b + p.bytes));
                if !confirm(ctx, &format!("Delete {} in the trash ({}, {}) for good?", count(ids.len(), "entry", "entries"), count(files, "file", "files"), human(bytes)))? {
                    ctx.out(json!({ "emptied": 0 }), || "nothing deleted".into());
                    return Ok(1);
                }
            }
            let removal = engine.catalog.tree_mut().empty_trash(&ids)?;
            let head = format!("trash emptied: {}, {} deleted for good", count(ids.len(), "entry", "entries"), count(removal.files, "file", "files"));
            delete_removed(ctx, &mut engine, removal, head, json!({ "emptied": ids.len() })).await
        }
    }
}

// ---------------------------------------------------------------- attr

/// `--until 2027-06-30`: immutable through the end of that day (local time).
fn parse_until(s: &str) -> Result<u64> {
    let day = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").with_context(|| format!("invalid date '{s}' (YYYY-MM-DD)"))?;
    let end = day
        .succ_opt()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .and_then(|t| t.and_local_timezone(chrono::Local).earliest())
        .with_context(|| format!("invalid date '{s}'"))?
        .timestamp();
    ensure!(end > vfs::now_unix() as i64, "{s} lies in the past");
    Ok(end as u64)
}

async fn attr(ctx: &Ctx, args: Vec<String>) -> Result<u8> {
    let (mut changes, mut recursive, mut until, mut paths) = (Vec::new(), false, None, Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "+r" => changes.push(AttrChange::ReadOnly(true)),
            "-r" => changes.push(AttrChange::ReadOnly(false)),
            "+i" => changes.push(AttrChange::Immutable(None)),
            "-i" => changes.push(AttrChange::NotImmutable),
            "-R" | "--recursive" => recursive = true,
            "--until" => until = Some(parse_until(&it.next().context("--until needs a date (YYYY-MM-DD)")?)?),
            s if s.starts_with("--until=") => until = Some(parse_until(&s["--until=".len()..])?),
            s if s.starts_with(['-', '+']) => bail!("unknown change '{s}' (use +r, -r, +i, -i, --until DATE, -R)"),
            _ => paths.push(a),
        }
    }
    ensure!(!paths.is_empty(), "which files? (attr +i file)");
    if let Some(u) = until {
        let n = changes.iter().filter(|c| matches!(c, AttrChange::Immutable(_))).count();
        ensure!(n > 0, "--until goes with +i");
        for c in changes.iter_mut() {
            if matches!(c, AttrChange::Immutable(_)) {
                *c = AttrChange::Immutable(Some(u));
            }
        }
    }
    let mut catalog = ctx.catalog()?;
    let targets = expand_all(catalog.tree(), &ctx.cwd(), &paths)?;

    if changes.is_empty() {
        let tree = catalog.tree();
        let now = vfs::now_unix();
        let mut rows = Vec::new();
        for t in &targets {
            let i = tree.item(t).with_context(|| format!("{t} not found"))?;
            rows.push(i);
        }
        ctx.out(json!(rows), || {
            rows.iter()
                .map(|i| {
                    let until = i.attr.immutable.filter(|_| i.attr.is_immutable(now)).and_then(|m| m.until_unix).map(|u| format!("  (until {})", local_date(u - 1))).unwrap_or_default();
                    format!("{:<2}  {}{}{until}", i.attr.label(now), i.path, if i.is_dir { "/" } else { "" })
                })
                .collect::<Vec<_>>()
                .join("\n")
        });
        return Ok(0);
    }

    // removing i: the master password once more (setting immutable.password)
    if changes.contains(&AttrChange::NotImmutable) && catalog.tree().settings.immutable_needs_password {
        ask_password_again(ctx, "Master password (to remove attribute i): ")?;
    }
    let mut changed = 0;
    for t in &targets {
        for c in &changes {
            changed += catalog.tree_mut().set_attr(t, *c, recursive)?;
        }
    }
    catalog.save()?;
    ctx.persist(&catalog).await?;
    ctx.out(json!({ "changed": changed }), || format!("attribute changed on {}", count(changed, "entry", "entries")));
    Ok(0)
}

/// Asks for the master password again and compares it with the one of this session.
fn ask_password_again(ctx: &Ctx, prompt: &str) -> Result<()> {
    let known = ctx.password()?.clone();
    let typed = read_password(prompt)?;
    ensure!(typed.as_str() == known.as_str(), "wrong password");
    Ok(())
}

// ---------------------------------------------------------------- settings

const SETTINGS: [(&str, &str); 6] = [
    ("immutable.password", "removing attribute i asks for the master password again"),
    ("trash", "rm moves files and directories to /.trash instead of deleting them"),
    ("trash.days", "days before the trash deletes an entry for good (0: only by hand, trash empty)"),
    ("space.unknown", "storages that do not tell their space: last (only when needed), normal, explicit (only with --nodes)"),
    ("placement.balance", "uploads prefer the emptiest storages (in percent), so all fill up evenly"),
    ("containers.chaff", "privacy mode: decoy containers of random bytes, percent of the containers (0: none)"),
];

async fn settings(ctx: &Ctx, key: Option<String>, value: Option<String>) -> Result<u8> {
    let mut catalog = ctx.catalog()?;
    let show = |v: bool| if v { "on" } else { "off" };
    let Some(key) = key else {
        let s = &catalog.tree().settings;
        let days = s.trash_days.to_string();
        let chaff = format!("{}%", s.chaff);
        let rows = [
            ("immutable.password", show(s.immutable_needs_password)),
            ("trash", show(s.trash)),
            ("trash.days", days.as_str()),
            ("space.unknown", s.unknown_space.as_str()),
            ("placement.balance", show(s.balance)),
            ("containers.chaff", chaff.as_str()),
        ];
        ctx.out(json!(rows.iter().map(|(k, v)| json!({ "key": k, "value": v })).collect::<Vec<_>>()), || {
            rows.iter()
                .zip(SETTINGS)
                .map(|((k, v), (_, about))| format!("{k:<20} {v:<8}  {about}"))
                .collect::<Vec<_>>()
                .join("\n")
        });
        return Ok(0);
    };
    let known = SETTINGS.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", ");
    match key.as_str() {
        "immutable.password" => {
            let Some(value) = value else {
                let v = show(catalog.tree().settings.immutable_needs_password);
                ctx.out(json!({ "key": key, "value": v }), || v.to_string());
                return Ok(0);
            };
            let on = match value.to_lowercase().as_str() {
                "on" | "yes" | "true" | "an" | "ja" => true,
                "off" | "no" | "false" | "aus" | "nein" => false,
                _ => bail!("use on or off"),
            };
            if !on && catalog.tree().settings.immutable_needs_password {
                // switching a protection off is itself protected
                ask_password_again(ctx, "Master password (to switch this protection off): ")?;
            }
            catalog.tree_mut().settings.immutable_needs_password = on;
        }
        "trash" => {
            let Some(value) = value else {
                let v = show(catalog.tree().settings.trash);
                ctx.out(json!({ "key": key, "value": v }), || v.to_string());
                return Ok(0);
            };
            let on = match value.to_lowercase().as_str() {
                "on" | "yes" | "true" | "an" | "ja" => true,
                "off" | "no" | "false" | "aus" | "nein" => false,
                _ => bail!("use on or off"),
            };
            catalog.tree_mut().settings.trash = on;
            let left = catalog.tree().trash().len();
            if !on && left > 0 && !ctx.json {
                eprintln!("note: {} still in the trash (trash list; trash empty deletes them)", count(left, "entry is", "entries are"));
            }
        }
        "trash.days" => {
            let Some(value) = value else {
                let v = catalog.tree().settings.trash_days;
                ctx.out(json!({ "key": key, "value": v }), || v.to_string());
                return Ok(0);
            };
            let days: u32 = value.trim().parse().map_err(|_| anyhow::anyhow!("trash.days must be a number of days (0: only by hand)"))?;
            catalog.tree_mut().settings.trash_days = days;
        }
        "containers.chaff" => {
            let Some(value) = value else {
                let v = catalog.tree().settings.chaff;
                ctx.out(json!({ "key": key, "value": v }), || format!("{v}%"));
                return Ok(0);
            };
            let pct: u8 = value.trim().trim_end_matches('%').parse().ok().filter(|p| *p <= 100).context("containers.chaff is a percentage from 0 to 100")?;
            if pct > 0 && ctx.mode != Mode::Privacy && !ctx.json {
                eprintln!("note: decoy containers are used in privacy mode only");
            }
            catalog.tree_mut().settings.chaff = pct;
        }
        "placement.balance" => {
            let Some(value) = value else {
                let v = show(catalog.tree().settings.balance);
                ctx.out(json!({ "key": key, "value": v }), || v.to_string());
                return Ok(0);
            };
            catalog.tree_mut().settings.balance = match value.to_lowercase().as_str() {
                "on" | "yes" | "true" | "an" | "ja" => true,
                "off" | "no" | "false" | "aus" | "nein" => false,
                _ => bail!("use on or off"),
            };
        }
        "space.unknown" => {
            let Some(value) = value else {
                let v = catalog.tree().settings.unknown_space.as_str();
                ctx.out(json!({ "key": key, "value": v }), || v.to_string());
                return Ok(0);
            };
            catalog.tree_mut().settings.unknown_space =
                mistarcs_core::vfs::UnknownSpace::parse(&value).context("use last, normal or explicit")?;
        }
        _ => bail!("unknown setting '{key}' (known: {known})"),
    }
    catalog.save()?;
    ctx.persist(&catalog).await?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_in_the_last_part_lists_its_directory() {
        assert_eq!(split_pattern(Path::new("*.exe")), (PathBuf::from("."), Some("*.exe".into())));
        assert_eq!(split_pattern(Path::new("docs/a?.pdf")), (PathBuf::from("docs"), Some("a?.pdf".into())));
        assert_eq!(split_pattern(Path::new("docs")), (PathBuf::from("docs"), None));
        assert!(local_match("*.exe", "setup.exe"));
        assert!(!local_match("*.exe", "setup.msi"));
        if cfg!(windows) {
            assert!(local_match("*.exe", "Yubico Authenticator Installer.EXE"));
        }
    }
}
