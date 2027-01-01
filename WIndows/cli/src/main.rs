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
mod memguard;
mod mirror;
mod output;
mod shell;
mod tails;
mod shm;
mod worker;

use std::collections::{BTreeMap, HashMap, HashSet};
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
    // a worker process (started by MistARCs itself): no runtime, no config
    // (`worker --stdout`: writes restored data to its standard output)
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "worker") && (args.len() == 2 || (args.len() == 3 && args[2] == "--stdout")) {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            eprintln!("error: `worker` is started by MistARCs itself, not by hand");
            return ExitCode::FAILURE;
        }
        return ExitCode::from(worker::serve(args.len() == 3));
    }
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

/// Whether a command changes the database (catalog, settings, stored data);
/// looking around, reading and checking do not.
fn writes_database(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Init { .. }
        | Cmd::Shell
        | Cmd::Unlock
        | Cmd::Version
        | Cmd::Vault(_)
        | Cmd::Node(_)
        | Cmd::Account(_)
        | Cmd::Oauth { .. }
        | Cmd::Plugins(_)
        | Cmd::Export { .. }
        | Cmd::Ls { .. }
        | Cmd::Cd { .. }
        | Cmd::Pwd
        | Cmd::Info { .. }
        | Cmd::Tree { .. }
        | Cmd::Du { .. }
        | Cmd::Find { .. }
        | Cmd::Lcd { .. }
        | Cmd::Lpwd
        | Cmd::Lls { .. }
        | Cmd::Health { .. }
        | Cmd::FinishBackground
        | Cmd::Trash(TrashCmd::List) => false,
        Cmd::Db(d) => matches!(d, DbCmd::Push { .. } | DbCmd::Factor { .. }),
        Cmd::Get { repair, .. } | Cmd::Scan { repair, .. } => *repair,
        Cmd::Settings { value, .. } => value.is_some(),
        Cmd::Orphans { delete, .. } => *delete,
        Cmd::Pending { run, drop, .. } => *run || *drop,
        _ => true,
    }
}

/// Puts finished background deletions of `home` into its catalog: what was
/// deleted leaves the deletion queue. On a failure they are kept for later.
fn finish_background(ctx: &Ctx, finished: &mut Vec<(PathBuf, mistarcs_core::PurgeOutcome)>, home: &Path) {
    let (mine, others): (Vec<_>, Vec<_>) = std::mem::take(finished).into_iter().partition(|(h, _)| h == home);
    *finished = others;
    if mine.is_empty() {
        return;
    }
    let result = ctx.catalog().and_then(|mut catalog| {
        let mut by_node: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (node, locator) in mine.iter().flat_map(|(_, o)| o.deleted.iter()) {
            by_node.entry(node.clone()).or_default().push(locator.clone());
        }
        for (node, locators) in &by_node {
            catalog.tree_mut().strike_pending(node, locators);
        }
        catalog.save()?;
        Ok(catalog.tree().pending_count())
    });
    match result {
        Ok(left) => {
            if !ctx.json && !ctx.quiet {
                let deleted: usize = mine.iter().map(|(_, o)| o.deleted.len()).sum();
                let failed: usize = mine.iter().map(|(_, o)| o.failed.len()).sum();
                let mut s = format!("background deletion finished: {} deleted", count(deleted, "fragment", "fragments"));
                if failed > 0 {
                    s.push_str(&format!(", {failed} failed"));
                }
                if left > 0 {
                    s.push_str(&format!("; {} in the deletion queue (pending shows them)", count(left, "fragment", "fragments")));
                }
                eprintln!("{s}");
            }
        }
        Err(e) => {
            eprintln!("warning: the background deletion could not be recorded yet ({e:#}); it is tried again with the next command");
            finished.extend(mine);
        }
    }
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
        Cmd::Init { portable: true, .. } => {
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
    // a shell's background deletions: take the finished ones
    let busy = if session.active { session.collect_background(&home).await } else { HashSet::new() };
    let connectors = match &session.connectors {
        Some((key, c)) if *key == plugin_key => c.clone(),
        _ => {
            let show = !cli.json && !cli.quiet && std::io::IsTerminal::is_terminal(&std::io::stderr());
            let c = Arc::new(LazyConnectors::start(&config, &home, mode, show));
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
        enforce_classes: !matches!(cli.cmd, Cmd::Node(NodeCmd::List) | Cmd::Node(NodeCmd::Remove { .. }) | Cmd::Init { .. } | Cmd::Plugins(_) | Cmd::Oauth { .. } | Cmd::Account(AccountCmd::List | AccountCmd::Remove { .. } | AccountCmd::Set { .. })),
        keys: Default::default(),
        password: Default::default(),
        remote_state: Default::default(),
        asked: Default::default(),
        cwd: std::sync::Mutex::new(session.cwd.clone().unwrap_or_else(|| "/".into())),
        prev_cwd: std::sync::Mutex::new(session.prev_cwd.clone()),
        in_shell: session.active,
        seeded_down: Default::default(),
        started: Default::default(),
        busy,
        node_set: Default::default(),
        nodes_file: cli.nodes_file.clone(),
        ram_nodes: std::sync::Mutex::new(session.ram_nodes.clone()),
        locator_cache: Default::default(),
        held_lock: Default::default(),
        written_generation: Default::default(),
        stick_cache: Default::default(),
        stick_db_cache: Default::default(),
        effective: Default::default(),
        worker_pool: Default::default(),
    };
    // privacy mode: no core dump, no inspection by other processes, and the
    // whole process in locked memory where the system allows it
    if ctx.mode == Mode::Privacy {
        memguard::harden_process();
        static LOCKED: std::sync::Once = std::sync::Once::new();
        LOCKED.call_once(|| {
            let budget = config::ram_budget(ctx.policy.policy.max_ram.as_deref().or(ctx.config.defaults.max_ram.as_deref())).unwrap_or(0);
            // file data goes through worker processes with locked memory,
            // unless they are switched off (a worker that fails says so)
            let no_workers = ctx.config.defaults.workers == Some(0);
            if let memguard::Locked::SecretsOnly { limit } = memguard::lock_everything_if_allowed(budget)
                && no_workers
                && memguard::swaps_to_disk()
                && !ctx.quiet
                && !ctx.json
            {
                eprintln!(
                    "note: this system swaps to disk and allows only {} of locked memory: the keys, the password and the database \
                     are locked, file data in transit may reach swap (workers are off). Raise the limit (`ulimit -l`, /etc/security/limits.conf) \
                     or use encrypted swap or none",
                    human(limit)
                );
            }
        });
    }
    // what a shell session kept
    if let Some(pw) = session.password.clone() {
        memguard::lock_bytes(pw.as_ptr(), pw.capacity());
        let _ = ctx.password.set(pw);
    }
    if !ctx.remote
        && let Some((h, k)) = &session.keys
        && *h == home
    {
        let _ = ctx.keys.set(k.clone());
    }
    ctx.asked.lock().unwrap_or_else(|e| e.into_inner()).extend(session.asked.iter().map(|(k, v)| (k.clone(), v.clone())));
    // finished background deletions go into the catalog before the command
    // reads it (only with the vault unlocked: this never asks for anything)
    if !session.finished.is_empty() && !ctx.remote && ctx.keys.get().is_some() {
        finish_background(&ctx, &mut session.finished, &home);
    }
    // these change what the secrets open: forget them afterwards
    let forget = matches!(cli.cmd, Cmd::Init { .. } | Cmd::Vault(_) | Cmd::Db(DbCmd::Factor { .. } | DbCmd::Unlock { .. }));
    // a command that writes the database marks it as in use while it runs
    // (remote and privacy mode, where the database is the catalog; db push
    // and db factor in every mode). Not with a stick: it sits in one device
    // at a time, and the database is on it.
    let lock = !ctx.stick() && ((ctx.remote && writes_database(&cli.cmd)) || matches!(cli.cmd, Cmd::Db(DbCmd::Push { .. } | DbCmd::Factor { .. })));
    let take_over = cli.take_over;
    let result = match if lock { ctx.take_lock(take_over).await } else { Ok(()) } {
        Ok(()) => commands::exec(cli, &ctx, home.clone(), config_path).await,
        Err(e) => Err(e),
    };
    if lock {
        ctx.release_lock().await;
    }
    // kept for the next command of a shell (a lock below forgets it)
    session.cwd = Some(ctx.cwd());
    session.prev_cwd = ctx.prev_cwd.lock().unwrap_or_else(|e| e.into_inner()).clone();
    session.background.extend(ctx.started.lock().unwrap_or_else(|e| e.into_inner()).drain(..));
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
        // a locator that opened the node file is right, even before a database exists
        if ctx.nodes_file.is_some()
            && (ctx.node_set.get().is_some() || ctx.stick_cache.get().is_some())
            && let Some(l) = ctx.locator_cache.get()
        {
            session.locator = Some((home.clone(), l.clone()));
        }
        session.ram_nodes = ctx.ram_nodes.lock().unwrap_or_else(|e| e.into_inner()).clone();
        session.asked = ctx.asked.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // the file system for the shell's completion (only once unlocked:
        // never asks for anything itself)
        if session.active && ctx.keys.get().is_some() {
            session.tree = ctx.catalog().ok().map(|c| c.tree().clone());
        }
    }
    result
}
