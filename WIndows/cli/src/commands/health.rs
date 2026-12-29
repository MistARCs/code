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
            ctx.note_node_states(&mut engine).await;
            ctx.out(serde_json::to_value(&total)?, || {
                let mut s = format!("repair finished: {} fragments recreated, {} failed", total.done, total.failed.len());
                for f in &total.failed {
                    s.push_str(&format!("\n  {f}"));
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
            if names.iter().any(|n| db_nodes.contains(n)) {
                match ctx.remote_state().await {
                    Ok(state) if state.located.is_some() => {
                        let shards = db_nodes.len().max(16) as u16;
                        for slot in 0..mistarcs_core::remote_db::SLOTS {
                            for shard in 0..shards {
                                keep.insert(state.locator.name(slot, shard));
                            }
                        }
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
                    std::io::stdin().read_line(&mut line)?;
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
            ctx.out(json!({ "nodes": found, "orphans": total, "deleted": report }), || match &report {
                Some(r) => format!("{} orphaned objects deleted, {} failed", total - r.failed, r.failed),
                None if total > 0 && !delete => format!("{total} orphaned objects; to delete them: orphans --delete"),
                None if total > 0 => String::new(),
                None => "no orphaned objects".into(),
            });
            Ok(match (&report, unchecked) {
                (Some(r), _) if r.failed > 0 => 2,
                (_, true) => 2,
                _ => 0,
            })
        }

        Cmd::MoveFragments { from, to, prefix, allow_colocate } => {
            let mut engine = ctx.engine()?;
            let r = engine.move_fragments(&from, &to, &ctx.resolve(&prefix), allow_colocate).await?;
            ctx.persist(&engine.catalog).await?;
            ctx.note_node_states(&mut engine).await;
            ctx.out(serde_json::to_value(&r)?, || {
                let mut s = format!("{} fragments moved from '{from}' to '{to}', {} failed", r.done, r.failed.len());
                for f in &r.failed {
                    s.push_str(&format!("\n  {f}"));
                }
                s
            });
            Ok(report_code(&r))
        }
        _ => unreachable!("not a health command"),
    }
}
