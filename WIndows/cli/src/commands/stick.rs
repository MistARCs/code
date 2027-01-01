//! Privacy mode with a stick: the database lives on the stick while the user
//! works, and in exactly one place at a time. `db new`, `db store` (stick ->
//! storages), `db fetch` (storages -> stick), `db status`, `db copy`.

use crate::*;

/// The decoy's password and codeword at `db new`, for scripts.
const DECOY_PASSWORD_ENV: &str = "MISTARCS_DECOY_PASSWORD";
const DECOY_CODEWORD_ENV: &str = "MISTARCS_DECOY_CODEWORD";

/// The two ways to keep the database, put side by side at `db new`: the
/// user decides, there is no default.
const KEEP_CHOICE: &str = "Where should the database stay between sessions? You decide; `db store` and `db fetch` change it any time.\n\
     \n  stick     Only on this stick: the only copy. Without the stick, the master password and the second factor\n\
     \x20           nobody can restore your files, not even you (a dead man's switch). A copy on a second stick\n\
     \x20           (`mistarcs db copy <path>`) is the only way back.\n\
     \n  storages  On your storages between sessions, encrypted like your files: your accounts, the master password\n\
     \x20           and the second factor restore everything, also without the stick. Work on the stick as usual,\n\
     \x20           `mistarcs db store` when you finish, `mistarcs db fetch` next time.";

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx) -> Result<u8> {
    match cmd {
        Cmd::Db(DbCmd::New { keep }) => new(ctx, keep).await,
        Cmd::Db(DbCmd::Store) => store(ctx).await,
        Cmd::Db(DbCmd::Fetch) => fetch(ctx).await,
        Cmd::Db(DbCmd::Status) => status(ctx).await,
        Cmd::Db(DbCmd::Copy { path }) => copy(ctx, &path),
        Cmd::Db(DbCmd::Config { values, import }) => settings(ctx, &values, import),
        _ => bail!("not a stick command"),
    }
}

/// The nodes released for the database that the node file knows, and what
/// is stored on them. After a lost node file only some may be known again:
/// enough to read the database is enough, `db fetch` restores the others.
async fn on_storages(ctx: &Ctx) -> Result<(NodeList, Option<Located>, Vec<String>)> {
    let set = ctx.nodes()?;
    let (known, missing): (Vec<String>, Vec<String>) = ctx.db_nodes()?.into_iter().partition(|n| set.contains(n));
    ensure!(!known.is_empty(), "none of the database's nodes ({}) is in the node file: add them with account add", missing.join(", "));
    let engine = ctx.engine_nodes_only()?;
    let all = engine.node_handles(&known)?;
    let (found, mut unreachable) = remote_db::search(ctx.locator()?, &all).await?;
    // not in the node file: as good as unreachable for this search
    unreachable.extend(missing);
    Ok((all, found, unreachable))
}

/// Every node released for the database must be known to write it.
fn all_db_nodes_known(ctx: &Ctx) -> Result<()> {
    let set = ctx.nodes()?;
    let missing: Vec<String> = ctx.db_nodes()?.into_iter().filter(|n| !set.contains(n)).collect();
    ensure!(missing.is_empty(), "the database's nodes are not all in the node file ({}): add them with account add", missing.join(", "));
    Ok(())
}

fn unreachable_note(unreachable: &[String]) -> String {
    if unreachable.is_empty() { String::new() } else { format!(" (not reachable: {})", unreachable.join(", ")) }
}

/// Deletes the versions found on the storages; returns how many fragments
/// could not be deleted.
async fn delete_found(found: &Located, all: &NodeList) -> usize {
    let mut failed = remote_db::delete_version(&found.current, all).await;
    for v in &found.stale {
        failed += remote_db::delete_version(v, all).await;
    }
    failed
}

fn stick_path(ctx: &Ctx) -> Result<&PathBuf> {
    ctx.nodes_file.as_ref().context("no node file given (--nodes-file)")
}

async fn new(ctx: &Ctx, keep: Option<String>) -> Result<u8> {
    ensure!(ctx.stick_db()?.is_none(), "there is a database on the stick already; nothing created");
    let (_, found, unreachable) = on_storages(ctx).await?;
    if let Some(l) = &found {
        bail!("a database (generation {}) is stored on the storages: `mistarcs db fetch` brings it to the stick; nothing created", l.db.generation);
    }
    ensure!(
        unreachable.is_empty(),
        "cannot tell whether a database is stored on the storages: {} not reachable; try again (nothing created)",
        unreachable.join(", ")
    );
    let keep = match keep {
        Some(k) => k,
        None if std::io::IsTerminal::is_terminal(&std::io::stdin()) && !ctx.json => {
            eprintln!("{KEEP_CHOICE}\n");
            loop {
                // no default: an empty answer asks again
                match crate::accounts::ask("Keep it on the stick or on the storages? (stick/storages)", None)?.trim().to_ascii_lowercase().as_str() {
                    "stick" => break "stick".to_string(),
                    "storages" => break "storages".to_string(),
                    _ => eprintln!("answer stick or storages"),
                }
            }
        }
        None => bail!("say where the database stays between sessions: --keep stick or --keep storages (nothing created)"),
    };
    let decoy = ask_decoy(ctx)?;
    // the choice lies in the stick file's settings (a decoy gets the same)
    {
        let path = stick_path(ctx)?;
        let key = ctx.locator()?.node_file_key();
        let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
        let mut table = file.settings.clone().unwrap_or_default();
        config::set_stick_setting(&mut table, "db.keep", &keep)?;
        file.settings = Some(table);
        config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file)?;
    }
    let after = if keep == "storages" {
        "\nwork with it as usual; `mistarcs db store` moves it to your storages when you finish, `mistarcs db fetch` brings it back"
    } else {
        "\nit stays only on this stick: without the stick, the password and the second factor nobody can restore your files"
    };
    let keys = Arc::new(mistarcs_core::crypto::Keys::from_master(mistarcs_core::crypto::random_key()));
    crate::memguard::lock(&*keys);
    let _ = ctx.keys.set(keys.clone());
    let path = stick_path(ctx)?;
    let Some(decoy_key) = decoy else {
        let generation = ctx.write_stick_db(&mistarcs_core::Tree::default())?;
        ctx.out(json!({ "created": true, "generation": generation, "stick": path, "decoy": false, "keep": keep }), || {
            format!("new database created on the stick ({}): empty{after}", path.display())
        });
        return Ok(0);
    };
    // both at once: the real database knows the decoy's key, the decoy knows nothing
    let key = ctx.locator()?.node_file_key();
    let (mut real, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
    let mut real_db = RemoteDb::new(keys.master(), mistarcs_core::Tree::default(), 1);
    real_db.decoy = Some(mistarcs_core::crypto::hex(decoy_key.as_ref()));
    real.database = Some(Zeroizing::new(real_db.to_json()?));
    let decoy_db = RemoteDb::new(&mistarcs_core::crypto::random_key(), mistarcs_core::Tree::default(), 1);
    let decoy_file = config::StickFile { nodes: real.nodes.clone(), settings: real.settings.clone(), database: Some(Zeroizing::new(decoy_db.to_json()?)), place: None };
    config::save_stick_pair(path, config::PRIVATE_NODE_FILE_AAD, (&key, &real), (&decoy_key, &decoy_file))?;
    ctx.out(json!({ "created": true, "generation": 1, "stick": path, "decoy": true, "keep": keep }), || {
        format!(
            "new database created on the stick ({}): empty, with a decoy\n\
             put believable files into the decoy: start with the decoy password and codeword, then put them there; \
             your own database keeps the decoy in step (accounts, settings, and your data counted as its reserve){after}",
            path.display()
        )
    });
    Ok(0)
}

/// Asked at `db new`: a decoy database too? Its stick key, if so.
fn ask_decoy(ctx: &Ctx) -> Result<Option<mistarcs_core::crypto::SecretKey>> {
    let scripted = mistarcs_backends::secrets::var(DECOY_PASSWORD_ENV).is_some();
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin()) && !ctx.json;
    if !scripted
        && !(terminal
            && crate::accounts::confirm(
                "Create a decoy database as well? It opens with a password and codeword of its own and shows only what you put there",
                false,
            )?)
    {
        return Ok(None);
    }
    let password = read_new_secret("decoy password", DECOY_PASSWORD_ENV)?;
    let codeword = read_new_secret("decoy codeword", DECOY_CODEWORD_ENV)?;
    let key = mistarcs_core::remote_db::DbLocator::derive(password.as_bytes(), &codeword)?.node_file_key();
    crate::memguard::lock(&key);
    ensure!(key.as_ref() != ctx.locator()?.node_file_key().as_ref(), "the decoy needs a password or codeword different from your own");
    Ok(Some(key))
}

async fn store(ctx: &Ctx) -> Result<u8> {
    let mut db = ctx.stick_db()?.cloned().context("no database on the stick: nothing to store (`mistarcs db status` shows where it is)")?;
    // the settings travel too, so a new stick finds everything again
    db.settings = ctx.stick_file()?.settings.as_ref().filter(|t| !t.is_empty()).map(toml::to_string).transpose()?;
    // the nodes travel with it, so a lost node file can be rebuilt
    let set = ctx.nodes()?;
    db.nodes = set
        .names()
        .map(|name| {
            let nc = set.node(name)?;
            let mut opts = nc.options;
            opts.insert("kind".into(), nc.kind);
            Ok((name.clone(), opts))
        })
        .collect::<Result<_>>()?;
    all_db_nodes_known(ctx)?;
    let (all, found, _) = on_storages(ctx).await?;
    if let Some(l) = &found {
        ensure!(
            l.db.generation <= db.generation,
            "the storages hold a newer database (generation {}) than the stick (generation {}); nothing changed (`mistarcs db status`)",
            l.db.generation,
            db.generation
        );
    }
    if !ctx.quiet && !ctx.json {
        eprintln!("storing the database (generation {}, {} files) on the storages...", db.generation, db.tree.file_count());
    }
    let engine = ctx.engine_nodes_only()?;
    let (targets, released, k) = ctx.db_targets(&engine)?;
    let avoid: Vec<u16> = found.iter().flat_map(|l| std::iter::once(l.current.slot).chain(l.stale.iter().map(|v| v.slot))).collect();
    // a refusing node hands its fragment to another released one
    let written = remote_db::write(ctx.locator()?, &db, &targets, &released, k, &avoid, ctx.db_padding()).await?;
    // read back before the stick lets go of it
    let check = remote_db::locate(ctx.locator()?, &all).await?;
    if !check.as_ref().is_some_and(|l| l.current.slot == written.slot && l.db.generation == db.generation) {
        let _ = remote_db::delete_version(&written, &all).await;
        bail!("the database written to the storages could not be read back; it stays on the stick, nothing changed");
    }
    let failed = match &found {
        Some(l) => delete_found(l, &all).await,
        None => 0,
    };
    let path = stick_path(ctx)?;
    let key = ctx.locator()?.node_file_key();
    let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
    file.database = None;
    match &db.decoy {
        // the decoy counts the stored database's fragments as its reserve too
        Some(hex) => {
            let (decoy_key, decoy) = ctx.decoy_in_step(path, hex, &file, &db.tree, &written.objects)?;
            config::save_stick_pair(path, config::PRIVATE_NODE_FILE_AAD, (&key, &file), (&decoy_key, &decoy))?;
        }
        None => config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file)?,
    }
    let nodes: Vec<&str> = written.objects.iter().map(|(n, _)| n.as_str()).collect();
    ctx.out(json!({ "stored": true, "generation": db.generation, "nodes": nodes, "old_fragments_not_deleted": failed }), || {
        let mut s = format!(
            "database (generation {}, {} files) stored on {}; removed from the stick. `mistarcs db fetch` brings it back",
            db.generation,
            db.tree.file_count(),
            nodes.join(", ")
        );
        if failed > 0 {
            s.push_str(&format!("\n{failed} fragments of an older version could not be deleted yet (unreachable nodes)"));
        }
        s
    });
    Ok(0)
}

async fn fetch(ctx: &Ctx) -> Result<u8> {
    let (all, found, unreachable) = on_storages(ctx).await?;
    if let Some(on_stick) = ctx.stick_db()? {
        // a move that was interrupted after the stick had the database
        let Some(l) = &found else {
            bail!("the database is on the stick already (generation {}); nothing to fetch", on_stick.generation);
        };
        ensure!(
            l.db.generation <= on_stick.generation,
            "the storages hold a newer database (generation {}) than the stick (generation {}); nothing changed (`mistarcs db status`)",
            l.db.generation,
            on_stick.generation
        );
        let failed = delete_found(l, &all).await;
        ctx.out(json!({ "finished": true, "generation": on_stick.generation, "old_fragments_not_deleted": failed }), || {
            format!("the database is on the stick (generation {}); the copy left on the storages is deleted", on_stick.generation)
        });
        return Ok(0);
    }
    let l = found.with_context(|| {
        format!("no database found on the storages (wrong password or second factor, or none stored yet: `mistarcs db new`){}", unreachable_note(&unreachable))
    })?;
    let mut db = l.db.clone();
    // the nodes it carries: added where missing; accounts created again are
    // kept, but named when they point elsewhere than the database expects
    let path = stick_path(ctx)?;
    let key = ctx.locator()?.node_file_key();
    let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
    let (mut restored, mut differ) = (Vec::new(), Vec::new());
    for (name, opts) in std::mem::take(&mut db.nodes) {
        let mut opts = opts;
        let Some(kind) = opts.remove("kind") else { continue };
        match file.nodes.node(&name) {
            Err(_) => {
                let list: Vec<(String, String)> = opts.into_iter().collect();
                file.nodes.set(&name, &kind, &list);
                restored.push(name);
            }
            Ok(have) => {
                if have.kind != kind || ctx.connectors.fingerprint(&have.kind, &have.options) != ctx.connectors.fingerprint(&kind, &opts) {
                    let identity: Vec<String> = ctx
                        .connectors
                        .manifest(&kind)
                        .map(|m| m.options.iter().filter(|o| o.identity).filter_map(|o| opts.get(&o.name).map(|v| format!("{}={v}", o.name))).collect())
                        .unwrap_or_default();
                    differ.push(format!("account '{name}' does not match the database: it expects {kind} {}", identity.join(" ")));
                }
            }
        }
    }
    // the settings it carries fill in what the stick lacks (a value set on
    // the stick, e.g. db.nodes to find the database again, wins)
    if let Some(text) = db.settings.take() {
        let carried: toml::Table = toml::from_str(&text).context("the database's settings are damaged")?;
        let settings = file.settings.get_or_insert_with(toml::Table::new);
        for (section, values) in carried {
            if let (Some(dst), toml::Value::Table(src)) = (settings.entry(section).or_insert_with(|| toml::Value::Table(toml::Table::new())).as_table_mut(), values) {
                for (k, v) in src {
                    dst.entry(k).or_insert(v);
                }
            }
        }
    }
    file.database = Some(Zeroizing::new(db.to_json()?));
    match &db.decoy {
        Some(hex) => {
            let (decoy_key, decoy) = ctx.decoy_in_step(path, hex, &file, &db.tree, &[])?;
            config::save_stick_pair(path, config::PRIVATE_NODE_FILE_AAD, (&key, &file), (&decoy_key, &decoy))?;
        }
        None => config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file)?,
    }
    // on the stick and read back: now the storages let go of it
    let failed = delete_found(&l, &all).await;
    if !ctx.json {
        for d in &differ {
            eprintln!("warning: {d}; kept as you set it");
        }
    }
    ctx.out(
        json!({ "fetched": true, "generation": db.generation, "files": db.tree.file_count(), "nodes_restored": restored, "nodes_differ": differ, "old_fragments_not_deleted": failed }),
        || {
            let mut s = format!("database (generation {}, {} files) moved to the stick ({})", db.generation, db.tree.file_count(), path.display());
            if ctx.cfg().db.keep.as_deref() == Some("storages") {
                s.push_str("\nwhen you finish, `mistarcs db store` moves it back to your storages");
            }
            if !restored.is_empty() {
                s.push_str(&format!("\naccounts restored from the database: {}", restored.join(", ")));
            }
            if failed > 0 {
                s.push_str(&format!("\n{failed} fragments on the storages could not be deleted yet (unreachable nodes)"));
            }
            s
        },
    );
    Ok(0)
}

async fn status(ctx: &Ctx) -> Result<u8> {
    let on_stick = ctx.stick_db()?.map(|d| (d.generation, d.tree.file_count()));
    let (_, found, unreachable) = on_storages(ctx).await?;
    let stored = found.as_ref().map(|l| (l.db.generation, l.db.tree.file_count(), l.current.objects.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>()));
    let path = stick_path(ctx)?;
    let place = match (&on_stick, &stored) {
        (Some(_), Some(_)) => "both",
        (Some(_), None) => "stick",
        (None, Some(_)) => "storages",
        (None, None) => "none",
    };
    ctx.out(
        json!({
            "place": place,
            "stick": on_stick.map(|(g, f)| json!({ "generation": g, "files": f })),
            "storages": stored.as_ref().map(|(g, f, n)| json!({ "generation": g, "files": f, "nodes": n })),
            "unreachable": unreachable,
            "factor": ctx.db_factor()?.describe(),
            "keep": ctx.cfg().db.keep,
        }),
        || {
            let mut s = match (&on_stick, &stored) {
                (Some((g, f)), None) => format!("the database is on the stick ({}): generation {g}, {f} files", path.display()),
                (None, Some((g, f, n))) => format!("the database is stored on the storages: generation {g}, {f} files, fragments on {}\n`mistarcs db fetch` moves it to the stick", n.join(", ")),
                (Some((g, f)), Some((sg, _, _))) => format!(
                    "the database is on the stick (generation {g}, {f} files), and a copy (generation {sg}) is left on the storages from an interrupted move\n\
                     `mistarcs db fetch` deletes that copy, `mistarcs db store` replaces it and moves the database there"
                ),
                (None, None) => "no database on the stick and none found on the storages: `mistarcs db new` creates one".to_string(),
            };
            s.push_str(&format!("\nsecond factor: {}{}", ctx.db_factor().map(|f| f.describe()).unwrap_or_default(), unreachable_note(&unreachable)));
            match (ctx.cfg().db.keep.as_deref(), place) {
                (Some("storages"), "stick") => s.push_str("\nbetween sessions it stays on your storages (your choice): `mistarcs db store` when you finish"),
                (Some("storages"), _) => s.push_str("\nbetween sessions it stays on your storages (your choice)"),
                (Some("stick"), _) => s.push_str("\nbetween sessions it stays only on the stick (your choice: a dead man's switch)"),
                _ => {}
            }
            s
        },
    );
    Ok(0)
}

/// `db config`: the settings the stick file keeps.
fn settings(ctx: &Ctx, values: &[String], import: bool) -> Result<u8> {
    let path = stick_path(ctx)?;
    let key = ctx.locator()?.node_file_key();
    let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
    let mut table = file.settings.clone().unwrap_or_default();
    if values.is_empty() && !import {
        let text = if table.is_empty() { String::new() } else { toml::to_string(&table)? };
        ctx.out(json!({ "settings": table }), || {
            if text.is_empty() {
                "no settings in the stick file (`mistarcs db config db.nodes=a,b,c,d`, or --import from config.toml)".to_string()
            } else {
                format!("settings in the stick file ({}):\n{}", path.display(), text.trim_end())
            }
        });
        return Ok(0);
    }
    let mut changed = Vec::new();
    if import {
        let (from, found) = ctx.config.stick_settings();
        ensure!(!found.is_empty(), "config.toml has none of the settings a stick file keeps; nothing imported");
        for (section, v) in from {
            let dst = table.entry(section).or_insert_with(|| toml::Value::Table(toml::Table::new()));
            if let (Some(d), toml::Value::Table(src)) = (dst.as_table_mut(), v) {
                d.extend(src);
            }
        }
        changed.extend(found.iter().map(|k| k.to_string()));
    }
    for v in values {
        let (k, val) = v.split_once('=').with_context(|| format!("'{v}' is not key=value"))?;
        config::set_stick_setting(&mut table, k.trim(), val)?;
        changed.push(k.trim().to_string());
    }
    file.settings = Some(table);
    config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file)?;
    ctx.out(json!({ "changed": changed, "imported": import }), || {
        let mut s = format!("stick file settings changed: {}", changed.join(", "));
        if import {
            s.push_str("\nremove them from config.toml now: there they lie in plain text (only mode and the second factor stay there)");
        }
        s
    });
    Ok(0)
}

fn copy(ctx: &Ctx, to: &Path) -> Result<u8> {
    let from = stick_path(ctx)?;
    ensure!(!to.exists(), "{} exists already; nothing copied", to.display());
    let key = ctx.locator()?.node_file_key();
    let (file, _) = config::load_stick(from, &key, config::PRIVATE_NODE_FILE_AAD)?;
    config::save_stick(to, &key, config::PRIVATE_NODE_FILE_AAD, &file)?;
    let with_db = file.database.is_some();
    ctx.out(json!({ "copied": to, "database": with_db }), || {
        format!(
            "stick file copied to {} ({}); it opens with the same password and second factor",
            to.display(),
            if with_db { "nodes and database" } else { "nodes only: the database is stored on the storages" }
        )
    });
    Ok(0)
}
