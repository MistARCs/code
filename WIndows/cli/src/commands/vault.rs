//! Setting up the vault and its key slots.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx, home: PathBuf, config_path: PathBuf) -> Result<u8> {
    match cmd {
        Cmd::Init { restore, .. } => {
            std::fs::create_dir_all(&home)?;
            let mut created = Vec::new();
            if !config_path.exists() {
                std::fs::write(&config_path, config::SAMPLE)?;
                created.push(config_path.display().to_string());
            }
            let mirror = ctx.config.db.mirror != Some(false) && !ctx.remote && ctx.mode != Mode::Privacy;
            ensure!(!restore || mirror, "--restore is for local mode with the database on your storages ([db] mirror)");
            let mut factor = None;
            if !ctx.vault_path().exists() {
                // restore: the password of the database; a provisional vault
                // holds the accounts until `db pull` brings the real one
                let password = if restore { read_secret("Master password: ", PASSWORD_ENV)? } else { read_new_password()? };
                let (vault, keys) = VaultFile::create(password.as_bytes())?;
                if mirror {
                    let (f, answer) = init_factor(ctx, &config_path, password.as_bytes(), restore)?;
                    let locator = answer.locator(password.as_bytes())?;
                    crate::mirror::save(&ctx.mirror_path(), &keys, &crate::mirror::Mirror { root: locator.root().clone(), generation: None })?;
                    factor = Some(f);
                }
                vault.save(&ctx.vault_path())?;
                if restore {
                    std::fs::write(ctx.restore_path(), b"waiting for `mistarcs db pull`\n")?;
                }
                created.push(ctx.vault_path().display().to_string());
            }
            if created.is_empty() {
                bail!("{} is already initialised", home.display());
            }
            for c in created {
                println!("created {c}");
            }
            if ctx.home_source == config::HomeSource::Portable {
                println!("portable home: used on its own as long as it stays next to the program");
            }
            match factor {
                Some(f) if restore => println!(
                    "Now add your storage accounts (`mistarcs account add`), at least those that hold the database; \
                     then `mistarcs db pull` finds it with the master password and the {} and brings vault and catalog back.",
                    f.describe()
                ),
                Some(f) => println!(
                    "Your database (vault and catalog) is written to your storages after every change, as soon as you have \
                     storages at {MIN_PROVIDERS} different providers. Then your accounts, the master password and the {} bring \
                     everything back on a new computer (`mistarcs init --restore`). Until then keep a backup of vault.json.",
                    f.describe()
                ),
                None => println!("Keep a backup of vault.json: without it the password alone cannot decrypt your files."),
            }
            Ok(0)
        }

        Cmd::Unlock => {
            // the password (and in remote mode the second factor), the keys,
            // the catalog: afterwards every command answers at once
            if ctx.stick() && ctx.stick_db()?.is_none() {
                // the stick file opened, so password and second factor are right
                if !ctx.quiet && !ctx.json {
                    eprintln!("node file unlocked; {NO_STICK_DB}");
                }
                return Ok(0);
            }
            // remote mode: the node file opened, so password and second factor
            // are right, even though no database exists yet
            if ctx.remote && !ctx.stick() && ctx.nodes_file.is_some() && ctx.remote_state().await?.located.is_none() {
                if !ctx.quiet && !ctx.json {
                    eprintln!("node file unlocked; {}", crate::commands::nodes::no_database_note(ctx));
                }
                return Ok(0);
            }
            ctx.keys()?;
            let catalog = ctx.catalog()?;
            if !ctx.quiet && !ctx.json {
                eprintln!("vault unlocked");
            }
            // nodes that were down when last asked
            if !ctx.json {
                let configured = |n: &str| ctx.nodes().is_ok_and(|s| s.contains(n));
                for (n, d) in catalog.tree().settings.down.iter().filter(|(n, _)| configured(n)) {
                    eprintln!("warning: node '{n}' is down since {} ({})", local_time(d.since_unix), d.error);
                }
            }
            Ok(0)
        }

        Cmd::Vault(VaultCmd::Passwd) => {
            let vault = VaultFile::load(&ctx.vault_path())?;
            let old = read_password("Current master password: ")?;
            let new = read_new_password()?;
            vault.change_password(old.as_bytes(), new.as_bytes())?.save(&ctx.vault_path())?;
            ctx.out(json!({ "changed": true }), || "master password changed".into());
            Ok(0)
        }

        Cmd::Vault(VaultCmd::Slot(SlotCmd::List)) => {
            let vault = VaultFile::load(&ctx.vault_path())?;
            let rows: Vec<_> = vault.slots.iter().map(|s| json!({ "label": s.label, "factors": s.factors })).collect();
            ctx.out(json!(rows), || {
                vault.slots.iter().map(|s| format!("{:<16} {}", s.label, s.factors.join(" + "))).collect::<Vec<_>>().join("\n")
            });
            Ok(0)
        }

        Cmd::Vault(VaultCmd::Slot(SlotCmd::Add { label })) => {
            let vault = VaultFile::load(&ctx.vault_path())?;
            let keys = ctx.keys()?;
            let pw = read_new_secret(&format!("password for slot '{label}'"), "MISTARCS_NEW_SLOT_PASSWORD")?;
            vault.add_slot(&keys, &label, pw.as_bytes())?.save(&ctx.vault_path())?;
            ctx.out(json!({ "added": label }), || format!("key slot '{label}' added"));
            Ok(0)
        }

        Cmd::Vault(VaultCmd::Slot(SlotCmd::Remove { label })) => {
            let vault = VaultFile::load(&ctx.vault_path())?;
            ctx.keys()?; // only someone who can open the vault may remove slots
            vault.remove_slot(&label)?.save(&ctx.vault_path())?;
            ctx.out(json!({ "removed": label }), || format!("key slot '{label}' removed"));
            Ok(0)
        }

        Cmd::Vault(VaultCmd::Status) => {
            let vault = VaultFile::load(&ctx.vault_path())?;
            let password = read_password("Master password: ")?;
            let unlocked = vault.unlock_slot(password.as_bytes())?;
            let _ = ctx.keys.set(Arc::new(unlocked.keys));
            let files = ctx.catalog()?.tree().file_count();
            let slot = &vault.slots[unlocked.slot];
            ctx.out(
                json!({ "unlocked": true, "mode": ctx.mode.as_str(), "managed": ctx.policy.is_active(), "slot": slot.label, "slots": vault.slots.len(), "kdf": slot.kdf, "files": files }),
                || {
                    format!(
                        "mode: {}{}\nvault unlocked with slot '{}' ({} slots)\nkey derivation: {} ({} MiB, {} passes)\nfiles: {files}",
                        ctx.mode.as_str(),
                        if ctx.policy.is_active() { " (managed by policy)" } else { "" },
                        slot.label,
                        vault.slots.len(),
                        slot.kdf.algorithm,
                        slot.kdf.m_kib / 1024,
                        slot.kdf.t
                    )
                },
            );
            Ok(0)
        }
        _ => unreachable!("not a vault command"),
    }
}

/// The second factor of the database at `init`: codeword or YubiKey, the
/// user's choice (a script gets the codeword). Keeps `[db] factor` for a
/// YubiKey and returns the answer for this password.
fn init_factor(ctx: &Ctx, config_path: &Path, password: &[u8], restore: bool) -> Result<(Factor, Answer)> {
    let configured = ctx.config.db.factor.is_some();
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin()) && !ctx.json;
    let factor = if configured || !interactive {
        ctx.db_factor()?
    } else {
        eprintln!("The database on your storages is found with the master password and a second factor.");
        loop {
            match crate::accounts::ask("Second factor: codeword or yubikey", Some("codeword"))?.trim().to_ascii_lowercase().as_str() {
                "codeword" | "c" => break Factor::Codeword,
                "yubikey" | "y" => break Factor::YubiKey(hw_from(ctx.config.db.yubikey_slot)?),
                other => eprintln!("'{other}' is neither codeword nor yubikey"),
            }
        }
    };
    let answer = match factor {
        Factor::Codeword if restore => Answer::Codeword(read_secret("Codeword: ", CODEWORD_ENV)?),
        Factor::Codeword => Answer::Codeword(read_new_secret("codeword", CODEWORD_ENV)?),
        Factor::YubiKey(hw) => {
            let traits = ctx.check_provider_mode("yubikey")?;
            ensure!(traits.usage == mistarcs_plugin_host::FactorUse::Factor, "the 'yubikey' plugin is not a second factor");
            let answer = Answer::Hardware(ctx.hardware_response(hw, password)?);
            if !configured {
                config::set_db_factor(config_path, "yubikey", ctx.config.db.yubikey_slot)?;
            }
            answer
        }
    };
    Ok((factor, answer))
}
