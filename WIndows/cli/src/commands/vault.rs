//! Setting up the vault and its key slots.

use crate::*;

pub(crate) async fn run(cmd: Cmd, ctx: &Ctx, home: PathBuf, config_path: PathBuf) -> Result<u8> {
    match cmd {
        Cmd::Init { .. } => {
            std::fs::create_dir_all(&home)?;
            let mut created = Vec::new();
            if !config_path.exists() {
                std::fs::write(&config_path, config::SAMPLE)?;
                created.push(config_path.display().to_string());
            }
            if !ctx.vault_path().exists() {
                let password = read_new_password()?;
                let (vault, _) = VaultFile::create(password.as_bytes())?;
                vault.save(&ctx.vault_path())?;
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
            println!("Keep a backup of vault.json: without it the password alone cannot decrypt your files.");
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
