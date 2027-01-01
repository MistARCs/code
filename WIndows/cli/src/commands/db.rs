//! The wandering remote database: push, pull, status, second factor, unlock aids.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx, config_path: PathBuf) -> Result<u8> {
    match cmd {
        Cmd::Db(DbCmd::Push { new }) => {
            // local mode: vault + local catalog; remote mode: the current database
            if new && !ctx.remote {
                bail!("--new is for remote and privacy mode; in local mode `db push` writes the vault and catalog you have");
            }
            let state = ctx.remote_state().await?;
            if new {
                if state.located.is_some() {
                    bail!("a database already exists for this password and second factor; nothing created");
                }
                // an encrypted node file that opened proves password and second
                // factor; without one a typo would create a second, separate database
                if ctx.nodes_file.is_none()
                    && std::io::IsTerminal::is_terminal(&std::io::stdin())
                    && !ctx.json
                    && !crate::accounts::confirm(
                        "No database answers to this password and second factor. Create a new, empty one? (a typo in either would make a second, separate database)",
                        false,
                    )?
                {
                    bail!("nothing created");
                }
                // privacy and remote mode keep no local vault: the new
                // database brings its own master key
                let keys = Arc::new(mistarcs_core::crypto::Keys::from_master(mistarcs_core::crypto::random_key()));
                let _ = ctx.keys.set(keys);
                let tree = mistarcs_core::Tree::default();
                let (v, _) = ctx.push_db(&tree).await?;
                let nodes: Vec<&str> = v.objects.iter().map(|(n, _)| n.as_str()).collect();
                ctx.out(json!({ "created": true, "generation": v.generation, "nodes": nodes }), || {
                    format!("new database created on {}: empty, generation {}", nodes.join(", "), v.generation.unwrap_or(0))
                });
                return Ok(0);
            }
            ensure!(!ctx.restore_pending(), "the restore is not finished: `mistarcs db pull` first (a push now would overwrite your database)");
            let mut catalog = ctx.catalog()?;
            // what this computer knows: the catalog, and the mirror's last write
            let known = if ctx.remote { None } else { ctx.mirror_generation()?.max(catalog.db_generation()) };
            if !ctx.remote
                && let Some(l) = &state.located
                && l.db.generation > known.unwrap_or(0)
            {
                bail!(
                    "the remote database (generation {}) has changes the local catalog does not know (based on {}); \
                     run `mistarcs db pull --merge` first",
                    l.db.generation,
                    known.map(|g| g.to_string()).unwrap_or_else(|| "none".into())
                );
            }
            let (v, failed) = ctx.push_db(catalog.tree()).await?;
            if !ctx.remote {
                catalog.set_db_generation(v.generation.unwrap_or(0));
                catalog.save()?;
                // from now on every change keeps it on the storages
                if ctx.mirror_on() {
                    ctx.save_mirror(&*ctx.keys()?, v.generation)?;
                }
            }
            let nodes: Vec<&str> = v.objects.iter().map(|(n, _)| n.as_str()).collect();
            ctx.out(json!({ "generation": v.generation, "nodes": nodes, "old_fragments_not_deleted": failed }), || {
                let mut s = format!("database generation {} written to {}", v.generation.unwrap_or(0), nodes.join(", "));
                if failed > 0 {
                    s.push_str(&format!("\n{failed} fragments of older versions could not be deleted yet (unreachable nodes)"));
                }
                s
            });
            Ok(0)
        }

        Cmd::Db(DbCmd::Status) => {
            let state = ctx.remote_state().await?;
            let Some(l) = &state.located else {
                bail!("no remote database found (wrong password or second factor, unreachable nodes, or not created yet: `mistarcs db push --new`)");
            };
            let nodes: Vec<&str> = l.current.objects.iter().map(|(n, _)| n.as_str()).collect();
            ctx.out(
                json!({ "generation": l.db.generation, "written_unix": l.db.written_unix, "files": l.db.tree.file_count(), "nodes": nodes, "stale_versions": l.stale.len(), "unreachable": l.unreachable, "factor": ctx.db_factor()?.describe(), "mirror": ctx.mirror_on() }),
                || {
                    let mirror = if ctx.mirror_on() { "\nkept up to date after every change on this computer" } else { "" };
                    format!(
                        "generation {} ({} files), written {} (unix time){mirror}\nsecond factor: {}{}\nfragments on: {}\nold versions left: {}{}",
                        l.db.generation,
                        l.db.tree.file_count(),
                        l.db.written_unix,
                        ctx.db_factor().map(|f| f.describe()).unwrap_or_default(),
                        if ctx.tpm_enabled() { " (unlock aid on this PC: TPM)" } else { "" },
                        nodes.join(", "),
                        l.stale.len(),
                        if l.unreachable.is_empty() { String::new() } else { format!("\nunreachable: {}", l.unreachable.join(", ")) }
                    )
                },
            );
            Ok(0)
        }

        Cmd::Db(DbCmd::Factor { factor, slot }) => {
            let new = match factor.as_str() {
                "codeword" => Factor::Codeword,
                "yubikey" => Factor::YubiKey(hw_from(slot)?),
                o => bail!("the factor is codeword or yubikey, not '{o}'"),
            };
            if let Factor::YubiKey(_) = new {
                let traits = ctx.check_provider_mode("yubikey")?;
                ensure!(traits.usage == mistarcs_plugin_host::FactorUse::Factor, "the 'yubikey' plugin is not a second factor");
            }
            let old = ctx.db_factor()?;
            if old == new && new != Factor::Codeword {
                bail!("the database already uses the {}", new.describe());
            }
            if ctx.stick() {
                // the stick file is sealed with a key from password + factor:
                // sealed again with the new one (the database must be on it)
                let path = ctx.nodes_file.as_ref().context("no node file given (--nodes-file)")?;
                let (file, _) = config::load_stick(path, &ctx.locator()?.node_file_key(), config::PRIVATE_NODE_FILE_AAD)?;
                ensure!(file.database.is_some(), "the database is stored on the storages: move it to the stick first (`mistarcs db fetch`), then change the factor");
                let password = ctx.password()?.clone();
                let new_answer = match new {
                    Factor::Codeword => Answer::Codeword(read_new_secret("codeword", NEW_CODEWORD_ENV)?),
                    Factor::YubiKey(hw) => Answer::Hardware(ctx.hardware_response(hw, password.as_bytes())?),
                };
                let new_key = new_answer.locator(password.as_bytes())?.node_file_key();
                config::save_stick(path, &new_key, config::PRIVATE_NODE_FILE_AAD, &file)?;
                let (name, slot) = match new {
                    Factor::Codeword => ("codeword", None),
                    Factor::YubiKey(Hw::Oath) => ("yubikey", None),
                    Factor::YubiKey(Hw::Slot(s)) => ("yubikey", Some(s)),
                };
                config::set_db_factor(&config_path, name, slot)?;
                ctx.out(json!({ "factor": new.describe(), "stick": path }), || {
                    format!("the stick file ({}) now opens with password + {}; config.toml updated", path.display(), new.describe())
                });
                return Ok(0);
            }
            if !ctx.quiet {
                eprintln!("finding the database with the current factor ({})...", old.describe());
            }
            let state = ctx.remote_state().await?;
            let located = state
                .located
                .as_ref()
                .context("no database found with the current factor (wrong password or second factor, or none written yet: mistarcs db push, or db push --new in remote and privacy mode)")?;
            if !ctx.quiet {
                eprintln!("found generation {}; now the new factor ({})", located.db.generation, new.describe());
            }
            let password = ctx.password()?.clone();
            let new_answer = match new {
                Factor::Codeword => Answer::Codeword(read_new_secret("codeword", NEW_CODEWORD_ENV)?),
                Factor::YubiKey(hw) => Answer::Hardware(ctx.hardware_response(hw, password.as_bytes())?),
            };
            let new_locator = new_answer.locator(password.as_bytes())?;
            let engine = ctx.engine_nodes_only()?;
            let (targets, all, k) = ctx.db_targets(&engine)?;
            let avoid: Vec<u16> = std::iter::once(located.current.slot).chain(located.stale.iter().map(|v| v.slot)).collect();
            // same contents and generation, so local catalogs stay in step
            let written = remote_db::write(&new_locator, &located.db, &targets, &all, k, &avoid, ctx.db_padding()).await?;
            let check = remote_db::locate(&new_locator, &all).await?;
            if !check.as_ref().is_some_and(|l| l.current.slot == written.slot && l.db.generation == located.db.generation) {
                let _ = remote_db::delete_version(&written, &all).await;
                bail!("the database written with the new factor could not be found again; the old one is kept, nothing changed");
            }
            // what else opens with password + factor follows the new one before
            // the old database goes; if it cannot, the new copy goes instead
            if let Err(e) = follow_new_factor(ctx, &state.locator, &new_locator) {
                let _ = remote_db::delete_version(&written, &all).await;
                return Err(e.context("the database with the old factor is kept, nothing changed"));
            }
            let mut failed = remote_db::delete_version(&located.current, &all).await;
            for v in &located.stale {
                failed += remote_db::delete_version(v, &all).await;
            }
            let (name, slot) = match new {
                Factor::Codeword => ("codeword", None),
                Factor::YubiKey(Hw::Oath) => ("yubikey", None),
                Factor::YubiKey(Hw::Slot(s)) => ("yubikey", Some(s)),
            };
            config::set_db_factor(&config_path, name, slot)?;
            // the TPM unlock aid holds the old factor: seal the new one
            if ctx.tpm_enabled() {
                let resealed = ctx.tpm_provider().and_then(|p| {
                    p.call("remove", &[])?;
                    p.call("enroll", &new_answer.sealed())
                });
                match resealed {
                    Ok(_) => eprintln!("TPM unlock aid: the new second factor is sealed"),
                    Err(e) => {
                        config::set_db_unlock(&config_path, None)?;
                        eprintln!("TPM unlock aid switched off, the new factor could not be sealed: {e:#}");
                    }
                }
            }
            let nodes: Vec<&str> = written.objects.iter().map(|(n, _)| n.as_str()).collect();
            ctx.out(json!({ "factor": new.describe(), "generation": located.db.generation, "nodes": nodes, "old_fragments_not_deleted": failed }), || {
                let mut s = format!(
                    "the database (generation {}) now opens with password + {}; written to {}; config.toml updated",
                    located.db.generation,
                    new.describe(),
                    nodes.join(", ")
                );
                if failed > 0 {
                    s.push_str(&format!("\n{failed} fragments of the old version could not be deleted yet (unreachable nodes)"));
                }
                s
            });
            Ok(0)
        }

        Cmd::Db(DbCmd::Unlock { action }) => match action.as_str() {
            "status" => {
                let st: serde_json::Value = match ctx.tpm_provider().and_then(|p| p.call("status", &[])) {
                    Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
                    Err(e) => json!({ "tpm": format!("{e:#}") }),
                };
                let enabled = ctx.tpm_enabled();
                ctx.out(json!({ "unlock": if enabled { "tpm" } else { "off" }, "tpm": st }), || {
                    format!(
                        "unlock aid: {}\nTPM: {}\nTPM key for this home: {}\nsealed second factor: {}",
                        if enabled { "TPM" } else { "off" },
                        st["tpm"].as_str().unwrap_or("?"),
                        if st["key"].as_bool() == Some(true) { "present" } else { "none" },
                        if st["sealed"].as_bool() == Some(true) { "present" } else { "none" }
                    )
                });
                Ok(0)
            }
            "tpm" => {
                let traits = ctx.check_provider_mode("tpm")?;
                ensure!(traits.usage == mistarcs_plugin_host::FactorUse::UnlockAid, "the 'tpm' plugin is not an unlock aid");
                ensure!(!ctx.tpm_enabled(), "the TPM unlock aid is on already (mistarcs db unlock off first)");
                let provider = ctx.tpm_provider()?;
                provider.call("check_free", &[])?;
                let factor = ctx.db_factor()?;
                // only seal a second factor that really opens the database
                let answer = ctx.factor_answer(factor)?;
                let locator = answer.locator(ctx.password()?.as_bytes())?;
                let engine = ctx.engine_nodes_only()?;
                let nodes = engine.node_handles(&ctx.db_nodes()?)?;
                remote_db::locate(&locator, &nodes)
                    .await?
                    .context("this second factor finds no database (wrong one, or none written yet: mistarcs db push, or db push --new in remote and privacy mode); nothing sealed")?;
                provider.call("enroll", &answer.sealed())?;
                config::set_db_unlock(&config_path, Some("tpm"))?;
                ctx.out(json!({ "unlock": "tpm", "factor": factor.describe() }), || {
                    format!(
                        "the {} is sealed by this PC's TPM: on this PC MistARCs no longer asks for it (the master password still);\n\
                         on any other PC it is asked for as before. Undo with `mistarcs db unlock off`.",
                        factor.describe()
                    )
                });
                Ok(0)
            }
            "off" => {
                let provider = ctx.tpm_provider()?;
                provider.call("remove", &[])?;
                config::set_db_unlock(&config_path, None)?;
                ctx.out(json!({ "unlock": "off" }), || "TPM unlock aid off: key and sealed file removed".to_string());
                Ok(0)
            }
            o => bail!("db unlock takes tpm, off or status, not '{o}'"),
        },

        Cmd::Db(DbCmd::Yubikey(YubikeyCmd::Status)) => {
            let provider = yubikey_provider(&ctx.connectors, Hw::Oath)?;
            let st: serde_json::Value = serde_json::from_slice(&provider.call("status", &[])?).context("invalid answer from the YubiKey plugin")?;
            let o = &st["oath"];
            let oath = if let Some(e) = o["error"].as_str() {
                format!("not available ({e})")
            } else if o["password"].as_bool() == Some(true) {
                format!("version {}, protected by a password (not usable by MistARCs yet)", o["version"].as_str().unwrap_or("?"))
            } else {
                format!(
                    "version {}, {} entries, \"{}\" entry: {}",
                    o["version"].as_str().unwrap_or("?"),
                    o["entries"].as_u64().unwrap_or(0),
                    yubikey::OATH_NAME,
                    if o["entry"].as_bool() == Some(true) { "present" } else { "none" }
                )
            };
            let slot = |k: &str| st[k].as_str().map(|v| if v == "empty" { v.to_string() } else { format!("in use: {v}") }).unwrap_or_default();
            let factor = ctx.db_factor().map(|f| f.describe()).unwrap_or_default();
            let firmware = st["firmware"].as_str().unwrap_or("?").to_string();
            ctx.out(json!({ "firmware": firmware, "slot1": slot("slot1"), "slot2": slot("slot2"), "oath": oath, "factor": factor }), || {
                format!("YubiKey (firmware {firmware})\nOTP slot 1: {}\nOTP slot 2: {}\nOATH:       {oath}\ndatabase factor: {factor}", slot("slot1"), slot("slot2"))
            });
            Ok(0)
        }

        Cmd::Db(DbCmd::Yubikey(YubikeyCmd::Setup { slot })) => {
            let hw = hw_from(slot)?;
            let provider = yubikey_provider(&ctx.connectors, hw)?;
            provider.call("check_free", &[])?;
            match hw {
                Hw::Oath => {
                    eprintln!("This creates the entry \"{}\" in the YubiKey's OATH application: HMAC-SHA256,", yubikey::OATH_NAME);
                    eprintln!("touch required. Your other OATH entries and the OTP slots stay as they are.");
                }
                Hw::Slot(s) => {
                    eprintln!("This programs the empty OTP slot {s} for HMAC-SHA1 challenge-response, WITHOUT touch:");
                    eprintln!("over the smart card interface the YubiKey cannot wait for a touch in an OTP slot.");
                }
            }
            eprintln!("A new random secret is shown ONCE at the end: write it down and lock it away. It is the");
            eprintln!("only way to open the database if the key is lost (and sets up a replacement key).");
            if !accounts::confirm("Set it up now?", false)? {
                bail!("cancelled, nothing changed");
            }
            let mut secret = Zeroizing::new([0u8; yubikey::SECRET_LEN]);
            getrandom::fill(&mut *secret).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
            provider.call("enroll", &*secret)?;
            let checked = match yubikey_check(&provider, hw, &*secret) {
                Ok(true) => "checked",
                Ok(false) => {
                    let _ = provider.call("remove", &[]);
                    bail!("the YubiKey answers differently than expected; the new entry was removed again, nothing else changed");
                }
                Err(e) => {
                    eprintln!("could not check it ({e:#}); check later with: mistarcs db yubikey test");
                    "not checked"
                }
            };
            let text = yubikey::format_secret(&*secret);
            let next = match hw {
                Hw::Oath => "mistarcs db factor yubikey".to_string(),
                Hw::Slot(s) => format!("mistarcs db factor yubikey --slot {s}"),
            };
            ctx.out(json!({ "where": Factor::YubiKey(hw).describe(), "checked": checked == "checked", "backup_secret": text }), || {
                format!(
                    "{} is set up ({checked}).\n\nBACKUP SECRET (shown once):\n\n    {text}\n\n\
                     Check it later with `mistarcs db yubikey test`; set up a replacement with `mistarcs db yubikey restore`.\n\
                     Next: `{next}` moves the database to password + YubiKey.",
                    Factor::YubiKey(hw).describe()
                )
            });
            Ok(0)
        }

        Cmd::Db(DbCmd::Yubikey(YubikeyCmd::Test { slot })) => {
            let hw = hw_from(slot)?;
            let text = read_secret("Backup secret (40 hex digits): ", YUBIKEY_SECRET_ENV)?;
            let secret = Zeroizing::new(yubikey::parse_secret(&text)?);
            let provider = yubikey_provider(&ctx.connectors, hw)?;
            let same = yubikey_check(&provider, hw, &*secret)?;
            ctx.out(json!({ "where": Factor::YubiKey(hw).describe(), "match": same }), || {
                if same {
                    format!("the {} and the backup secret match", Factor::YubiKey(hw).describe())
                } else {
                    format!("MISMATCH: the {} and this backup secret do not belong together", Factor::YubiKey(hw).describe())
                }
            });
            Ok(if same { 0 } else { 2 })
        }

        Cmd::Db(DbCmd::Yubikey(YubikeyCmd::Probe { slot })) => {
            let mut test = [0u8; 64];
            getrandom::fill(&mut test).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
            eprintln!("Touch your YubiKey if it blinks...");
            let provider = yubikey_provider(&ctx.connectors, hw_from(slot)?)?;
            println!("{}", String::from_utf8_lossy(&provider.call("probe", &test)?));
            Ok(0)
        }

        Cmd::Db(DbCmd::Yubikey(YubikeyCmd::Restore { slot })) => {
            let hw = hw_from(slot)?;
            let provider = yubikey_provider(&ctx.connectors, hw)?;
            provider.call("check_free", &[])?;
            let text = read_secret("Backup secret (40 hex digits): ", YUBIKEY_SECRET_ENV)?;
            let secret = Zeroizing::new(yubikey::parse_secret(&text)?);
            if !accounts::confirm(&format!("Set up the {} from this secret?", Factor::YubiKey(hw).describe()), false)? {
                bail!("cancelled, nothing changed");
            }
            provider.call("enroll", &*secret)?;
            if !yubikey_check(&provider, hw, &*secret)? {
                let _ = provider.call("remove", &[]);
                bail!("the YubiKey answers differently than expected; the new entry was removed again");
            }
            ctx.out(json!({ "where": Factor::YubiKey(hw).describe(), "restored": true }), || {
                format!("{} set up from the backup secret and checked", Factor::YubiKey(hw).describe())
            });
            Ok(0)
        }

        Cmd::Db(DbCmd::Pull { force, merge }) => {
            ensure!(!ctx.remote, "db pull writes local files; do not use it in remote mode");
            let restoring = ctx.restore_pending();
            let exists = ctx.vault_path().exists() || ctx.catalog_path().exists();
            if exists && !force && !merge && !restoring {
                bail!("a local vault or catalog exists already (use --merge to add remote entries, or --force to replace it)");
            }
            let state = ctx.remote_state().await?;
            let l = state.located.as_ref().context("no remote database found (wrong password or second factor?)")?;
            let master = mistarcs_core::crypto::unhex_key(&l.db.master_key)?;

            if merge && exists && !restoring {
                // the local vault must belong to the same master key
                let local = ctx.keys()?;
                ensure!(local.master() == &*master, "the remote database belongs to a different vault");
                let mut catalog = ctx.catalog()?;
                let mistarcs_core::vfs::Merged { added, conflicts } = catalog.tree_mut().merge_from(&l.db.tree);
                catalog.set_db_generation(l.db.generation);
                catalog.save()?;
                if ctx.mirror_on() {
                    ctx.save_mirror(&local, Some(l.db.generation))?;
                }
                ctx.out(json!({ "generation": l.db.generation, "added": added, "conflicts": conflicts }), || {
                    let mut s = format!("merged database generation {}: {} entries added", l.db.generation, added.len());
                    for a in &added {
                        s.push_str(&format!("\n  + {a}"));
                    }
                    for c in &conflicts {
                        s.push_str(&format!("\n  ! {c}: differs locally, local version kept"));
                    }
                    s
                });
                return Ok(if conflicts.is_empty() { 0 } else { 2 });
            }

            // restore: the accounts added meanwhile move from the
            // provisional vault to the real one
            let provisional = if restoring { Some(ctx.keys()?) } else { None };
            VaultFile::from_master(ctx.password()?.as_bytes(), &master)?.save(&ctx.vault_path())?;
            let keys = Keys::from_master(master);
            if let Some(old) = &provisional {
                let nodes = config::load_node_file(&ctx.nodes_path(), &old.secrets)?;
                config::save_node_file(&ctx.nodes_path(), &keys.secrets, &nodes)?;
                let mut secrets = crate::accounts::SecretStore::open(&ctx.secrets_path(), old)?;
                secrets.rekey(&keys);
                secrets.save()?;
            }
            if ctx.catalog_path().exists() {
                std::fs::remove_file(ctx.catalog_path())?;
            }
            let mut catalog = Catalog::open(ctx.catalog_path(), keys.catalog.clone())?;
            catalog.replace_tree(l.db.tree.clone());
            catalog.set_db_generation(l.db.generation);
            catalog.save()?;
            if ctx.mirror_on() {
                ctx.save_mirror(&keys, Some(l.db.generation))?;
            }
            if restoring {
                std::fs::remove_file(ctx.restore_path())?;
            }
            ctx.out(json!({ "generation": l.db.generation, "files": l.db.tree.file_count() }), || {
                format!("vault and catalog restored from database generation {} ({} files)", l.db.generation, l.db.tree.file_count())
            });
            Ok(0)
        }
        _ => unreachable!("not a db command"),
    }
}

/// After `db factor`: the files sealed with password + second factor follow
/// the new factor. Remote mode: the encrypted node file (--nodes-file).
/// Local mode: `db.key`, the locator the mirror writes the database with.
fn follow_new_factor(ctx: &Ctx, old: &DbLocator, new: &DbLocator) -> Result<()> {
    if ctx.remote
        && let Some(path) = &ctx.nodes_file
    {
        let (file, _) = config::load_stick(path, &old.node_file_key(), config::PRIVATE_NODE_FILE_AAD)
            .with_context(|| format!("cannot open the node file {} with the old factor", path.display()))?;
        config::save_stick(path, &new.node_file_key(), config::PRIVATE_NODE_FILE_AAD, &file)
            .with_context(|| format!("cannot seal the node file {} with the new factor", path.display()))?;
        if !ctx.quiet && !ctx.json {
            eprintln!("the node file {} now opens with the new factor", path.display());
        }
    }
    if ctx.mirror_on() && ctx.mirror_path().exists() {
        let generation = ctx.mirror_generation()?;
        crate::mirror::save(&ctx.mirror_path(), &*ctx.keys()?, &crate::mirror::Mirror { root: new.root().clone(), generation })
            .context("cannot keep the new factor's locator in db.key")?;
    }
    Ok(())
}
