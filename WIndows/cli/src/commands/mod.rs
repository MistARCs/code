//! The commands, one source file per area; `exec` hands each command to its area.

mod vault;
mod db;
mod files;
mod health;
mod accounts;
mod nodes;
mod plugins;
mod vfs;

use crate::*;

/// Runs one command with a prepared context.
pub(crate) async fn exec(cli: Cli, ctx: &Ctx, home: PathBuf, config_path: PathBuf) -> Result<u8> {
    if !ctx.json {
        if ctx.policy.is_active() {
            let note = ctx.policy.policy.note.as_deref().unwrap_or("settings are enforced by your administrator");
            eprintln!("MANAGED: this client is governed by a policy — {note}");
        }
        // Windows cannot meet the privacy guarantees by design (plaintext cache,
        // OS traces, no real memory locking); allow it for tests, but warn.
        if ctx.mode == Mode::Privacy && cfg!(windows) {
            eprintln!(
                "WARNING: privacy mode on Windows does not provide seizure protection — \
                 Windows caches plaintext, leaves traces and has no real RAM locking. \
                 Privacy mode is meant for Linux / Tails; use it on Windows only for testing."
            );
        }
        if ctx.team_edition() && ctx.dev_any_storage() {
            eprintln!("DEV OVERRIDE: consumer and experimental storage allowed in {} mode (not for production)", ctx.mode.as_str());
        }
        // once per run (a shell warns at its first command)
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let skip = matches!(cli.cmd, Cmd::Init { .. } | Cmd::Version | Cmd::FinishBackground | Cmd::Plugins(_) | Cmd::Account(AccountCmd::Secure { .. }));
        if !ctx.quiet && !skip && !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            let plain = ctx.plain_secrets();
            if !plain.is_empty() {
                let mut nodes: Vec<&str> = plain.iter().map(|p| p.node.as_str()).collect();
                nodes.dedup();
                eprintln!(
                    "warning: {} of {} in plain text (config.toml or the env file): `mistarcs account secure` moves them into the encrypted vault",
                    count(plain.len(), "secret", "secrets"),
                    nodes.join(", ")
                );
            }
        }
    }
    // team edition: every configured node must be allowed, except for the
    // commands needed to look at and remove offending nodes
    if ctx.enforce_classes {
        for name in ctx.config.nodes.keys() {
            let kind = ctx.config.node(name)?.kind;
            ctx.check_storage_class(name, &kind)
                .map_err(|e| e.context("remove the node (`mistarcs node remove`) or use the dev override"))?;
        }
    }
    let needs_vault = !matches!(
        cli.cmd,
        Cmd::Init { .. } | Cmd::Version | Cmd::FinishBackground | Cmd::Node(_) | Cmd::Account(_) | Cmd::Db(_) | Cmd::Vault(_) | Cmd::Plugins(_) | Cmd::Oauth { .. } | Cmd::Pwd | Cmd::Lcd { .. } | Cmd::Lpwd | Cmd::Lls { .. }
    );
    if needs_vault {
        ctx.prepare().await?;
    }

    match cli.cmd {
        Cmd::Shell => bail!("already in a shell"),
        // the shell already put finished background deletions into the catalog
        Cmd::FinishBackground => Ok(0),
        Cmd::Version => {
            ctx.out(
                json!({ "version": env!("CARGO_PKG_VERSION"), "commit": env!("MISTARCS_COMMIT"), "built": env!("MISTARCS_BUILT") }),
                || format!("mistarcs {}", env!("MISTARCS_VERSION")),
            );
            Ok(0)
        }
        cmd @ (Cmd::Init { .. } | Cmd::Unlock | Cmd::Vault(_)) => vault::run(cmd, ctx, home, config_path).await,
        cmd @ Cmd::Db(_) => db::run(cmd, ctx, config_path).await,
        cmd @ (Cmd::Put { .. } | Cmd::Get { .. } | Cmd::Info { .. } | Cmd::Export { .. } | Cmd::Import { .. }) => files::run(cmd, ctx).await,
        cmd @ (Cmd::Ls { .. }
        | Cmd::Cd { .. }
        | Cmd::Pwd
        | Cmd::Md { .. }
        | Cmd::Rd { .. }
        | Cmd::Mv { .. }
        | Cmd::Cp { .. }
        | Cmd::Rm { .. }
        | Cmd::Attr { .. }
        | Cmd::Tree { .. }
        | Cmd::Du { .. }
        | Cmd::Find { .. }
        | Cmd::Settings { .. }
        | Cmd::Lcd { .. }
        | Cmd::Lpwd
        | Cmd::Lls { .. }) => vfs::run(cmd, ctx).await,
        cmd @ (Cmd::Health { .. } | Cmd::Repair { .. } | Cmd::Scan { .. } | Cmd::Orphans { .. } | Cmd::Pending { .. } | Cmd::MoveFragments { .. }) => health::run(cmd, ctx).await,
        cmd @ (Cmd::Account(_) | Cmd::Oauth { .. }) => accounts::run(cmd, ctx, config_path).await,
        cmd @ Cmd::Node(_) => nodes::run(cmd, ctx, config_path).await,
        cmd @ Cmd::Plugins(_) => plugins::run(cmd, ctx, config_path).await,
    }
}
