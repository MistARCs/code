//! Keeping data healthy: health, repair, scan, move-fragments.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Scan { prefix, deep, max_files, repair } => {
            let mut engine = ctx.engine()?;
            let state_path = ctx.home.join("scan.json");
            let mut state: BTreeMap<String, u64> =
                std::fs::read(&state_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
            let mut files: Vec<String> = engine.catalog.content_paths(&ctx.resolve(&prefix));
            let total = files.len();
            // least-recently-scanned first (never-scanned = 0 -> first)
            files.sort_by_key(|p| state.get(p).copied().unwrap_or(0));
            let take = if max_files == 0 { files.len() } else { max_files.min(files.len()) };
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let mut worst = HealthStatus::Healthy;
            let mut healed = 0usize;
            let mut any_change = false;
            let mut rows = Vec::new();
            for p in files.into_iter().take(take) {
                let h = engine.check_file(&p, deep).await?;
                worst = match (worst, h.status) {
                    (HealthStatus::Lost, _) | (_, HealthStatus::Lost) => HealthStatus::Lost,
                    (HealthStatus::Degraded, _) | (_, HealthStatus::Degraded) => HealthStatus::Degraded,
                    _ => HealthStatus::Healthy,
                };
                let mut healed_here = 0usize;
                if repair && h.status == HealthStatus::Degraded {
                    let r = engine.heal(&p, h.problems.clone()).await?;
                    healed_here = r.done;
                    healed += r.done;
                    if r.done > 0 {
                        any_change = true;
                    }
                }
                state.insert(p.clone(), now);
                if !ctx.json {
                    let label = match h.status {
                        HealthStatus::Healthy => "ok      ",
                        HealthStatus::Degraded => "DEGRADED",
                        HealthStatus::Lost => "LOST    ",
                    };
                    let heal_s = if healed_here > 0 { format!(" (+{healed_here} healed)") } else { String::new() };
                    println!("{label} {}/{} intact  {}{heal_s}", h.min_available, h.n, h.path);
                }
                rows.push(serde_json::to_value(&h).unwrap_or_default());
            }
            if !ctx.remote {
                // remote/privacy mode leaves no local scan state behind
                if let Some(dir) = state_path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&state_path, serde_json::to_vec_pretty(&state)?)?;
            }
            if any_change {
                ctx.persist(&engine.catalog).await?;
            }
            ctx.note_node_states(&mut engine).await;
            let remaining = total.saturating_sub(take);
            ctx.out(
                json!({ "scanned": take, "remaining": remaining, "healed": healed, "worst": format!("{worst:?}").to_lowercase() }),
                || format!("scanned {take} of {total} files, {remaining} left for next run, {healed} fragments healed"),
            );
            Ok(match worst {
                HealthStatus::Lost => 3,
                HealthStatus::Degraded if !repair => 2,
                _ => 0,
            })
        }

        Cmd::Health { path, deep, quick } => {
            let mut engine = ctx.engine()?;
            let paths: Vec<String> = match path {
                // a directory: every file in it, each content once
                Some(p) => {
                    let p = ctx.resolve(&p);
                    if engine.catalog.tree().is_dir(&p) { engine.catalog.content_paths(&p) } else { vec![p] }
                }
                None => engine.catalog.content_paths("/"),
            };
            let checked = if quick {
                engine.check_files_quick(&paths).await?
            } else {
                let mut v = Vec::new();
                for p in &paths {
                    v.push(engine.check_file(p, deep).await?);
                }
                v
            };
            let mut worst = HealthStatus::Healthy;
            let mut reports = Vec::new();
            for h in checked {
                worst = match (worst, h.status) {
                    (HealthStatus::Lost, _) | (_, HealthStatus::Lost) => HealthStatus::Lost,
                    (HealthStatus::Degraded, _) | (_, HealthStatus::Degraded) => HealthStatus::Degraded,
                    _ => HealthStatus::Healthy,
                };
                if !ctx.json {
                    let label = match h.status {
                        HealthStatus::Healthy => "healthy ",
                        HealthStatus::Degraded => "DEGRADED",
                        HealthStatus::Lost => "LOST    ",
                    };
                    println!("{label} {}/{} intact (need {})  {}", h.min_available, h.n, h.k, h.path);
                    // one line per node and kind; every fragment with --json
                    for line in problem_lines(&h.problems) {
                        println!("         {line}");
                    }
                }
                reports.push(h);
            }
            if ctx.json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            }
            ctx.note_node_states(&mut engine).await;
            ctx.report_containers(&engine, true);
            Ok(match worst {
                HealthStatus::Healthy => 0,
                HealthStatus::Degraded => 2,
                HealthStatus::Lost => 3,
            })
        }

        Cmd::Repair { path, replace, deep } => {
            let mut engine = ctx.engine()?;
            let replace: HashMap<String, String> = replace.into_iter().collect();
            let paths: Vec<String> = match path {
                // a directory: every file in it, each content once
                Some(p) => {
                    let p = ctx.resolve(&p);
                    if engine.catalog.tree().is_dir(&p) { engine.catalog.content_paths(&p) } else { vec![p] }
                }
                None => engine.catalog.content_paths("/"),
            };
            let mut total = OpReport::default();
            // without --deep: one listing per storage for all files first
            let mut checked: Vec<Result<mistarcs_core::FileHealth>> = if deep {
                Vec::new()
            } else {
                match engine.check_files_quick(&paths).await {
                    Ok(h) => h.into_iter().map(Ok).collect(),
                    Err(e) => vec![Err(e)],
                }
            };
            checked.reverse();
            for p in paths {
                let result = if deep {
                    engine.repair_file(&p, &replace, true).await
                } else {
                    match checked.pop() {
                        Some(Ok(h)) => engine.repair_checked(h, &replace).await,
                        Some(Err(e)) => Err(e),
                        None => engine.repair_file(&p, &replace, false).await,
                    }
                };
                match result {
                    Ok(r) => {
                        if !ctx.json && (r.done > 0 || !r.failed.is_empty()) {
                            println!("{p}: {} fragments recreated", r.done);
                        }
                        total.done += r.done;
                        total.failed.extend(r.failed.into_iter().map(|f| format!("{p}: {f}")));
                    }
                    Err(e) => total.failed.push(format!("{p}: {e:#}")),
                }
            }
            // replaced fragments, and containers nothing lies in any more, go
            let purge = engine.purge(&ctx.down_nodes(), None).await;
            engine.catalog.save()?;
            ctx.note_node_states(&mut engine).await;
            ctx.out(serde_json::to_value(&total)?, || {
                let mut s = format!("repair finished: {} fragments recreated, {} failed", total.done, total.failed.len());
                for f in &total.failed {
                    s.push_str(&format!("\n  {f}"));
                }
                if purge.left > 0 {
                    s.push_str(&format!("\n{} old objects wait in the deletion queue (pending shows them)", purge.left));
                }
                s
            });
            ctx.persist(&engine.catalog).await?;
            Ok(report_code(&total))
        }

        Cmd::Orphans { nodes, delete, force } => {
            let mut engine = ctx.engine()?;
            let mut names = if nodes.is_empty() { engine.node_names() } else { nodes };
            // the wandering database's fragments are unknown to the catalog:
            // every name it could use on the nodes released for it is kept.
            // Only a database actually found proves the password and second
            // factor right; otherwise its nodes are not checked at all.
            let mut keep = std::collections::HashSet::new();
            let mut skipped = Vec::new();
            let db_nodes = ctx.config.db.nodes.clone().unwrap_or_default();
            if ctx.stick() {
                // the stick file opened, so the locator is right: every name a
                // stored database (or a leftover of an interrupted move) could use
                let locator = ctx.locator()?;
                let shards = db_nodes.len().max(16) as u16;
                for slot in 0..mistarcs_core::remote_db::SLOTS {
                    for shard in 0..shards {
                        keep.insert(locator.name(slot, shard));
                    }
                }
                keep.insert(locator.lock_name());
            } else if names.iter().any(|n| db_nodes.contains(n)) {
                match ctx.remote_state().await {
                    Ok(state) if state.located.is_some() => {
                        let shards = db_nodes.len().max(16) as u16;
                        for slot in 0..mistarcs_core::remote_db::SLOTS {
                            for shard in 0..shards {
                                keep.insert(state.locator.name(slot, shard));
                            }
                        }
                        // the in-use marker of the database
                        keep.insert(state.locator.lock_name());
                    }
                    found => {
                        let why = match found {
                            Err(e) => format!("{e:#}"),
                            Ok(_) => "no database found with this password and second factor".into(),
                        };
                        names.retain(|n| {
                            let db = db_nodes.contains(n);
                            if db {
                                skipped.push(mistarcs_core::engine::NodeOrphans { node: n.clone(), listed: 0, orphans: Vec::new(), error: Some(format!("released for the database, not checked: {why}")) });
                            }
                            !db
                        });
                    }
                }
            }
            // fragments in the deletion queue are known: they go with the queue
            let queued = engine.catalog.tree().pending_count();
            keep.extend(engine.catalog.tree().pending().values().flat_map(|q| q.keys().cloned()));
            let mut found = engine.orphans(&names, &keep).await;
            found.extend(skipped);
            let total: usize = found.iter().map(|f| f.orphans.len()).sum();
            if !ctx.json {
                for f in &found {
                    match &f.error {
                        Some(e) => println!("{:<16} not checked: {e}", f.node),
                        None => println!("{:<16} {} listed, {} orphaned", f.node, f.listed, f.orphans.len()),
                    }
                }
            }
            let mut report = None;
            if delete && total > 0 {
                let go = force || {
                    use std::io::{IsTerminal, Write};
                    anyhow::ensure!(!ctx.json && std::io::stdin().is_terminal(), "delete {total} objects: confirmation needed, add -f");
                    eprint!("Delete {total} orphaned objects? Fragments of another vault on these storages would be lost too. [y/N] ");
                    std::io::stderr().flush().ok();
                    let mut line = String::new();
                    crate::accounts::read_answer_line(&mut line)?;
                    matches!(line.trim().to_lowercase().as_str(), "y" | "yes" | "j" | "ja")
                };
                if go {
                    report = Some(engine.delete_orphans(&found).await);
                } else if !ctx.json {
                    println!("nothing deleted");
                }
            }
            ctx.note_node_states(&mut engine).await;
            let unchecked = found.iter().any(|f| f.error.is_some());
            ctx.out(json!({ "nodes": found, "orphans": total, "deleted": report, "queued_for_deletion": queued }), || {
                let mut s = match &report {
                    Some(r) => format!("{} orphaned objects deleted, {} failed", total - r.failed, r.failed),
                    None if total > 0 && !delete => format!("{total} orphaned objects; to delete them: orphans --delete"),
                    None if total > 0 => String::new(),
                    None => "no orphaned objects".into(),
                };
                if queued > 0 {
                    s.push_str(&format!("\n{queued} fragments are in the deletion queue and not counted here (see pending)"));
                }
                s
            });
            Ok(match (&report, unchecked) {
                (Some(r), _) if r.failed > 0 => 2,
                (_, true) => 2,
                _ => 0,
            })
        }

        Cmd::Pending { run, node, drop, force } => {
            let mut engine = ctx.engine()?;
            if drop {
                let name = node.context("--drop needs --node")?;
                let n = engine.catalog.tree().pending().get(&name).map_or(0, |q| q.len());
                if n == 0 {
                    ctx.out(json!({ "node": name, "dropped": 0 }), || format!("nothing queued for '{name}'"));
                    return Ok(0);
                }
                let go = force || {
                    use std::io::IsTerminal;
                    anyhow::ensure!(!ctx.json && std::io::stdin().is_terminal(), "forget {n} queued fragments: confirmation needed, add -f");
                    accounts::confirm(&format!("Forget {n} queued fragments on '{name}'? They stay on that storage (orphans finds them if it comes back)."), false)?
                };
                if !go {
                    ctx.out(json!({ "node": name, "dropped": 0 }), || "nothing forgotten".into());
                    return Ok(0);
                }
                engine.catalog.tree_mut().drop_pending(&name);
                engine.catalog.save()?;
                ctx.persist(&engine.catalog).await?;
                ctx.out(json!({ "node": name, "dropped": n }), || format!("{n} queued fragments on '{name}' forgotten"));
                return Ok(0);
            }
            let down = ctx.down_nodes();
            let mut report = None;
            if run {
                // a node named explicitly is tried even if it is marked down
                let skip = if node.is_some() { std::collections::HashSet::new() } else { down.clone() };
                let r = engine.purge(&skip, node.as_deref()).await;
                ctx.note_node_states(&mut engine).await;
                engine.catalog.save()?;
                ctx.persist(&engine.catalog).await?;
                report = Some(r);
            }
            let configured: std::collections::HashSet<String> = engine.node_names().into_iter().collect();
            let down = ctx.down_nodes();
            let rows: Vec<serde_json::Value> = engine
                .catalog
                .tree()
                .pending()
                .iter()
                .filter(|(n, _)| node.as_ref().is_none_or(|o| o == *n))
                .map(|(n, q)| {
                    let state = if !configured.contains(n) {
                        "not configured"
                    } else if down.contains(n) {
                        "down"
                    } else {
                        "reachable"
                    };
                    json!({ "node": n, "fragments": q.len(), "oldest_unix": q.values().map(|p| p.since_unix).min(), "state": state })
                })
                .collect();
            let total: usize = rows.iter().filter_map(|r| r["fragments"].as_u64()).sum::<u64>() as usize;
            ctx.out(json!({ "pending": rows, "total": total, "run": report, "in_background": ctx.busy.len() }), || {
                let mut s = String::new();
                if let Some(r) = &report
                    && !r.delete.nodes.is_empty()
                {
                    s.push_str(&describe_delete(&r.delete));
                    s.push('\n');
                }
                if !ctx.busy.is_empty() {
                    s.push_str(&format!("{} being deleted in the background\n", count(ctx.busy.len(), "fragment", "fragments")));
                }
                if total == 0 {
                    s.push_str("the deletion queue is empty");
                    return s;
                }
                s.push_str(&format!("{:<16} {:>9}  {:<16} {}", "NODE", "FRAGMENTS", "QUEUED SINCE", "STATE"));
                for r in &rows {
                    let since = r["oldest_unix"]
                        .as_u64()
                        .and_then(|t| chrono::DateTime::from_timestamp(t as i64, 0))
                        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                        .unwrap_or_default();
                    s.push_str(&format!(
                        "\n{:<16} {:>9}  {:<16} {}",
                        r["node"].as_str().unwrap_or(""),
                        r["fragments"].as_u64().unwrap_or(0),
                        since,
                        r["state"].as_str().unwrap_or("")
                    ));
                }
                let hint = if rows.iter().any(|r| r["state"] == "not configured") {
                    "\nnot configured: add the node again, or forget its queue with pending --drop --node NAME"
                } else {
                    ""
                };
                s.push_str(&format!("\n{} queued; pending --run deletes now{hint}", count(total, "fragment", "fragments")));
                s
            });
            Ok(match &report {
                Some(r) if r.delete.failed > 0 => 2,
                _ => 0,
            })
        }

        Cmd::Defrag { node } => {
            let mut engine = ctx.engine()?;
            if engine.container_stats().is_empty() {
                ctx.out(json!({ "nodes": [] }), || "no containers to pack (containers are used in privacy mode)".into());
                return Ok(0);
            }
            let report = engine.defrag(node.as_deref()).await?;
            // the new places first, then the old containers go
            engine.catalog.save()?;
            ctx.persist(&engine.catalog).await?;
            let purge = engine.purge(&ctx.down_nodes(), None).await;
            engine.catalog.save()?;
            if let Err(e) = ctx.persist(&engine.catalog).await {
                eprintln!("warning: the shorter deletion queue could not be written to the remote database: {e:#}");
            }
            ctx.out(json!({ "nodes": report, "queued_fragments": purge.left }), || {
                if report.is_empty() {
                    return "nothing to pack: no node would save a container".into();
                }
                let mut s = String::new();
                for r in &report {
                    s.push_str(&format!(
                        "{}: {} containers packed into {} ({} moved){}\n",
                        r.node,
                        r.before,
                        r.after,
                        human(r.bytes_moved),
                        if r.unreadable > 0 { format!(", {} could not be read and stay", r.unreadable) } else { String::new() }
                    ));
                }
                if purge.left > 0 {
                    s.push_str(&format!("{} old containers wait in the deletion queue (pending shows them)\n", purge.left));
                }
                s.trim_end().to_string()
            });
            Ok(if report.iter().any(|r| r.unreadable > 0) { 2 } else { 0 })
        }

        Cmd::MoveFragments { from, to, prefix, allow_colocate } => {
            let mut engine = ctx.engine()?;
            let r = engine.move_fragments(&from, &to, &ctx.resolve(&prefix), allow_colocate).await?;
            // the moved fragments go from the source, and its containers
            // once nothing lies in them any more
            let purge = engine.purge(&ctx.down_nodes(), None).await;
            engine.catalog.save()?;
            ctx.persist(&engine.catalog).await?;
            ctx.note_node_states(&mut engine).await;
            ctx.out(serde_json::to_value(&r)?, || {
                let mut s = format!("{} fragments moved from '{from}' to '{to}', {} failed", r.done, r.failed.len());
                for f in &r.failed {
                    s.push_str(&format!("\n  {f}"));
                }
                if purge.left > 0 {
                    s.push_str(&format!("\n{} old objects wait in the deletion queue (pending shows them)", purge.left));
                }
                s
            });
            Ok(report_code(&r))
        }
        _ => unreachable!("not a health command"),
    }
}
