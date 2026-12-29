//! MistARCs command line client.
//!
//! Exit codes:
//! - 0  success / all files healthy
//! - 1  error
//! - 2  partial success / at least one file degraded (still readable)
//! - 3  at least one file lost (fewer than k fragments left)

mod config;
mod accounts;
mod yubikey;
mod oauth;
mod cli;
mod commands;
mod connectors;
mod ctx;
mod factor;
mod live;
mod output;
mod shell;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use mistarcs_core::engine::{HealthStatus, OpReport};
use mistarcs_backends::StorageClass;
use mistarcs_core::placement;
use mistarcs_core::remote_db::{self, DbLocator, DbVersion, Located, RemoteDb, SecondFactor};
use mistarcs_core::{BundleKey, Catalog, DownloadReport, Engine, EngineOptions, FileManifest, Keys, ManifestBundle, NodeRef, SpeedChart, VaultFile};
use zeroize::Zeroizing;
use serde_json::json;

use crate::config::{Config, Mode, Policy};

use crate::cli::*;
use crate::connectors::*;
use crate::ctx::*;
use crate::factor::*;
use crate::output::*;
use crate::shell::*;

/// Stack of the thread that runs the program: Windows gives the main thread
/// only 1 MiB, too little for a debug build (the large command set and deep
/// futures overflow it at the start).
const MAIN_STACK: usize = 16 << 20;
/// Stack of the runtime's worker threads.
const WORKER_STACK: usize = 8 << 20;

fn main() -> ExitCode {
    let main = std::thread::Builder::new().name("main".into()).stack_size(MAIN_STACK).spawn(|| {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(WORKER_STACK).build();
        match rt {
            Ok(rt) => rt.block_on(async_main()),
            Err(e) => {
                eprintln!("error: cannot start the async runtime: {e}");
                ExitCode::FAILURE
            }
        }
    });
    match main.map(|t| t.join()) {
        Ok(Ok(code)) => code,
        _ => ExitCode::FAILURE,
    }
}

async fn async_main() -> ExitCode {
    let cli = Cli::parse();
    if matches!(cli.cmd, Cmd::Shell) {
        return ExitCode::from(shell(cli.json, cli.home.clone()).await);
    }
    let json = cli.json;
    report(json, run(cli, &mut Session::default()).await)
}

/// Prints an error the way every command does; returns the exit code.
fn report(json: bool, r: Result<u8>) -> ExitCode {
    ExitCode::from(error_code(json, r))
}

fn error_code(json: bool, r: Result<u8>) -> u8 {
    match r {
        Ok(code) => code,
        Err(e) => {
            if json {
                println!("{}", json!({ "error": format!("{e:#}") }));
            } else {
                eprintln!("error: {e:#}");
            }
            1
        }
    }
}

async fn run(cli: Cli, session: &mut Session) -> Result<u8> {
    let (home, home_source) = match cli.cmd {
        Cmd::Init { portable: true } => {
            match config::resolve_home(cli.home.clone()).1 {
                config::HomeSource::Flag => bail!("--portable creates the home next to the program; leave out --home"),
                config::HomeSource::Env if !cli.quiet => eprintln!("note: MISTARCS_HOME is ignored for init --portable"),
                _ => {}
            }
            (config::portable_home().context("cannot find the program's folder")?, config::HomeSource::Portable)
        }
        _ => config::resolve_home(cli.home.clone()),
    };
    let config_path = Ctx::config_path(&home);
    match &cli.env_file {
        Some(f) => mistarcs_backends::secrets::load(f, true)?,
        None => mistarcs_backends::secrets::load(&home.join("secrets.env"), false)?,
    };

    let config = Config::load(&config_path)?;
    let policy = Policy::load(cli.policy.as_deref())?;
    let mode = resolve_mode(&config, &policy)?;
    let remote = cli.remote || config.db.remote.unwrap_or(false) || mode.remote_only();
    let plugin_key = format!("{}|{mode:?}|{:?}|{:?}", home.display(), config.plugins.activated, config.plugins.dir);
    let connectors = match &session.connectors {
        Some((key, c)) if *key == plugin_key => c.clone(),
        _ => {
            let c = Arc::new(load_connectors(&config, &home, mode));
            session.connectors = Some((plugin_key, c.clone()));
            c
        }
    };
    let session_locator = session.locator.as_ref().filter(|(h, _)| *h == home).map(|(_, l)| l.clone());
    let ctx = Ctx {
        connectors,
        session_locator,
        config,
        home: home.clone(),
        home_source,
        json: cli.json,
        quiet: cli.quiet,
        remote,
        mode,
        policy,
        enforce_classes: !matches!(cli.cmd, Cmd::Node(NodeCmd::List) | Cmd::Node(NodeCmd::Remove { .. }) | Cmd::Init { .. } | Cmd::Plugins(_) | Cmd::Oauth { .. } | Cmd::Account(AccountCmd::List | AccountCmd::Remove { .. })),
        keys: Default::default(),
        password: Default::default(),
        remote_state: Default::default(),
        asked: Default::default(),
        cwd: std::sync::Mutex::new(session.cwd.clone().unwrap_or_else(|| "/".into())),
        prev_cwd: std::sync::Mutex::new(session.prev_cwd.clone()),
        in_shell: session.active,
        seeded_down: Default::default(),
    };
    // what a shell session kept
    if let Some(pw) = session.password.clone() {
        let _ = ctx.password.set(pw);
    }
    if !ctx.remote
        && let Some((h, k)) = &session.keys
        && *h == home
    {
        let _ = ctx.keys.set(k.clone());
    }
    ctx.asked.lock().unwrap_or_else(|e| e.into_inner()).extend(session.asked.iter().map(|(k, v)| (k.clone(), v.clone())));
    // these change what the secrets open: forget them afterwards
    let forget = matches!(cli.cmd, Cmd::Init { .. } | Cmd::Vault(_) | Cmd::Db(DbCmd::Factor { .. } | DbCmd::Unlock { .. }));
    let result = commands::exec(cli, &ctx, home.clone(), config_path).await;
    // kept for the next command of a shell (a lock below forgets it)
    session.cwd = Some(ctx.cwd());
    session.prev_cwd = ctx.prev_cwd.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if forget {
        session.lock();
    } else {
        // only a password that opened the vault: a mistyped one must not be
        // reused by every later command (and by the next try at the start)
        match ctx.password.get() {
            Some(pw) if ctx.keys.get().is_some() => session.password = Some(pw.clone()),
            Some(_) if result.is_err() => session.password = None,
            _ => {}
        }
        if !ctx.remote
            && let Some(k) = ctx.keys.get()
        {
            session.keys = Some((home.clone(), k.clone()));
        }
        if let Some(st) = ctx.remote_state.get()
            && st.located.is_some()
        {
            session.locator = Some((home.clone(), st.locator.clone()));
        }
        session.asked = ctx.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // the file system for the shell's completion (only once unlocked:
        // never asks for anything itself)
        if session.active && ctx.keys.get().is_some() {
            session.tree = ctx.catalog().ok().map(|c| c.tree().clone());
        }
    }
    result
}
