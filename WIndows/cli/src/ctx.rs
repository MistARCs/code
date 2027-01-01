//! The context of one command: configuration, mode, plugins, password, keys and catalog.

use crate::*;

pub(crate) type NodeList = Vec<Arc<mistarcs_core::engine::Node>>;

/// Resolves the operating mode: policy wins, then config, then the legacy
/// `edition = "team"`, then privacy in Tails, otherwise single.
pub(crate) fn resolve_mode(config: &Config, policy: &Policy) -> Result<Mode> {
    if let Some(m) = &policy.policy.mode {
        return Mode::parse(m).context("invalid mode in policy");
    }
    if let Some(m) = &config.defaults.mode {
        return Mode::parse(m).context("invalid mode in configuration");
    }
    if config.defaults.edition.as_deref().map(str::trim) == Some("team") {
        return Ok(Mode::Team);
    }
    // Tails is what privacy mode is made for: no config.toml needed there
    if crate::tails::is_tails() {
        return Ok(Mode::Privacy);
    }
    Ok(Mode::Single)
}

/// Storages at this many different providers at least (see `require_providers`).
pub(crate) const MIN_PROVIDERS: usize = 4;
/// Development and lab tests: allow fewer providers.
pub(crate) const FEW_PROVIDERS_ENV: &str = "MISTARCS_DEV_FEW_PROVIDERS";

/// Only the nodes whose storage can list its objects (the database is found
/// by listing).
fn listing_only(engine: &Engine, names: Vec<String>) -> Vec<String> {
    names.into_iter().filter(|n| engine.node_handles(std::slice::from_ref(n)).ok().and_then(|h| h.first().map(|x| x.backend.capabilities().can_list)).unwrap_or(true)).collect()
}

pub(crate) struct Ctx {
    pub(crate) home: PathBuf,
    /// where `home` came from (for messages)
    pub(crate) home_source: config::HomeSource,
    pub(crate) config: Config,
    pub(crate) json: bool,
    pub(crate) quiet: bool,
    pub(crate) remote: bool,
    pub(crate) mode: Mode,
    pub(crate) policy: Policy,
    /// false for the commands that must work with forbidden nodes (list, remove)
    pub(crate) enforce_classes: bool,
    pub(crate) keys: std::sync::OnceLock<Arc<Keys>>,
    pub(crate) password: std::sync::OnceLock<Zeroizing<String>>,
    pub(crate) remote_state: std::sync::OnceLock<RemoteState>,
    /// cache of `ask:` secrets prompted this run, keyed by their prompt label
    pub(crate) asked: std::sync::Mutex<HashMap<String, String>>,
    /// the storage connectors: the plugins found next to the binary and the activated own ones
    pub(crate) connectors: Arc<crate::connectors::LazyConnectors>,
    /// the database locator kept by a shell session (no second factor again)
    pub(crate) session_locator: Option<DbLocator>,
    /// current directory in the virtual file system (shell; otherwise `/`)
    pub(crate) cwd: std::sync::Mutex<String>,
    /// the directory before the last `cd` (for `cd -`)
    pub(crate) prev_cwd: std::sync::Mutex<Option<String>>,
    /// running inside `mistarcs shell`
    pub(crate) in_shell: bool,
    /// nodes handed to the engine as down (known and recently checked)
    pub(crate) seeded_down: std::sync::Mutex<std::collections::HashSet<String>>,
    /// background deletions this command started (handed to the shell)
    pub(crate) started: std::sync::Mutex<Vec<crate::shell::Background>>,
    /// fragments the shell's background deletions are deleting right now
    pub(crate) busy: std::collections::HashSet<(String, String)>,
    /// the configured nodes, loaded on first use (see `nodes`)
    pub(crate) node_set: std::sync::OnceLock<config::NodeSet>,
    /// privacy and remote mode: the encrypted node file (`--nodes-file`)
    pub(crate) nodes_file: Option<PathBuf>,
    /// privacy and remote mode in the shell: nodes typed in, held in RAM only
    pub(crate) ram_nodes: std::sync::Mutex<Option<config::NodeSet>>,
    /// the database locator (password + second factor), derived once per run
    pub(crate) locator_cache: std::sync::OnceLock<DbLocator>,
    /// the in-use marker this run holds (with its renewal task)
    pub(crate) held_lock: std::sync::Mutex<Option<HeldLock>>,
    /// the database generation this run wrote last (a second write in the
    /// same run expects it, not the one found at the start)
    pub(crate) written_generation: std::sync::Mutex<Option<u64>>,
    /// the stick file (privacy and remote mode with --nodes-file), read once per run
    pub(crate) stick_cache: std::sync::OnceLock<config::StickFile>,
    /// the database on the stick (privacy mode), parsed once per run
    pub(crate) stick_db_cache: std::sync::OnceLock<Option<RemoteDb>>,
    /// config.toml with the stick file's settings over it (see `cfg`)
    pub(crate) effective: std::sync::OnceLock<Config>,
    /// worker processes for file plaintext, started once (see `workers`)
    pub(crate) worker_pool: std::sync::OnceLock<Option<Arc<dyn mistarcs_core::plain::PlainWork>>>,
}

/// Privacy mode with a stick file, but no database on it.
pub(crate) const NO_STICK_DB: &str =
    "no database on the stick: `mistarcs db fetch` brings it from the storages, `mistarcs db new` creates an empty one";

/// An in-use marker held by this run: renewed in the background until released.
pub(crate) struct HeldLock {
    locator: DbLocator,
    nodes: Vec<Arc<mistarcs_core::engine::Node>>,
    renew: tokio::task::JoinHandle<()>,
}

/// What a command mostly does: picks the learned connections per node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    Up,
    Down,
    /// checks, repairs, deletes: the larger of both
    Both,
}

/// A node found down is asked again after this many seconds.
const RECHECK_SECS: u64 = 300;

/// Another device changed the remote database while this command ran.
#[derive(Debug)]
pub(crate) struct DbConflict {
    pub(crate) expected: Option<u64>,
    pub(crate) found: Option<u64>,
}

impl std::fmt::Display for DbConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "none".into());
        write!(
            f,
            "the remote database was changed by another device while this command ran \
             (expected generation {}, found {}); single-user mode allows only one device at a time. \
             Nothing was overwritten.",
            g(self.expected),
            g(self.found)
        )
    }
}

impl std::error::Error for DbConflict {}

pub(crate) fn is_conflict(e: &anyhow::Error) -> bool {
    e.downcast_ref::<DbConflict>().is_some()
}

/// The remote database as found at startup (remote mode / db commands).
pub(crate) struct RemoteState {
    pub(crate) locator: DbLocator,
    pub(crate) located: Option<Located>,
}

/// Environment variable with the master password, for scripts. Prefer the
/// interactive prompt: environment variables can be read by other processes
/// of the same user.
pub(crate) const PASSWORD_ENV: &str = "MISTARCS_PASSWORD";

/// Development override: allow every storage class in the team edition.
pub(crate) const DEV_ANY_STORAGE_ENV: &str = "MISTARCS_DEV_ALLOW_ANY_STORAGE";

/// Environment variable with the codeword of the remote database, for scripts.
pub(crate) const CODEWORD_ENV: &str = "MISTARCS_CODEWORD";
/// The new codeword for `db factor codeword`, for scripts.
pub(crate) const NEW_CODEWORD_ENV: &str = "MISTARCS_NEW_CODEWORD";
/// The YubiKey's backup secret (hex) instead of the key itself: after a loss,
/// on systems without YubiKey support, for scripts.
pub(crate) const YUBIKEY_SECRET_ENV: &str = "MISTARCS_YUBIKEY_SECRET";

/// Environment variable with a manifest file password, for scripts.
pub(crate) const MANIFEST_PASSWORD_ENV: &str = "MISTARCS_MANIFEST_PASSWORD";

pub(crate) fn read_password(prompt: &str) -> Result<Zeroizing<String>> {
    read_secret(prompt, PASSWORD_ENV)
}

pub(crate) fn read_secret(prompt: &str, env: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = mistarcs_backends::secrets::var(env) {
        return Ok(Zeroizing::new(p));
    }
    Ok(Zeroizing::new(crate::accounts::hidden(prompt).context("cannot read password")?))
}

pub(crate) fn read_new_password() -> Result<Zeroizing<String>> {
    read_new_secret("master password", PASSWORD_ENV)
}

pub(crate) fn read_new_secret(what: &str, env: &str) -> Result<Zeroizing<String>> {
    if let Some(p) = mistarcs_backends::secrets::var(env) {
        // never set a new secret silently (a variable left over from a test)
        eprintln!("note: the new {what} is taken from {env}, not asked for");
        return Ok(Zeroizing::new(p));
    }
    let a = Zeroizing::new(crate::accounts::hidden(format!("New {what}: "))?);
    let b = Zeroizing::new(crate::accounts::hidden(format!("Repeat {what}: "))?);
    if *a != *b {
        bail!("the passwords do not match");
    }
    if a.chars().count() < 12 {
        eprintln!("warning: short password; a long passphrase is strongly recommended");
    }
    Ok(a)
}

impl Ctx {
    /// The current directory in the virtual file system.
    pub(crate) fn cwd(&self) -> String {
        self.cwd.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// A path argument resolved against the current directory.
    pub(crate) fn resolve(&self, path: &str) -> String {
        mistarcs_core::vfs::resolve(&self.cwd(), path)
    }

    pub(crate) fn config_path(home: &Path) -> PathBuf {
        home.join("config.toml")
    }

    pub(crate) fn vault_path(&self) -> PathBuf {
        self.home.join("vault.json")
    }

    /// No vault in the home: which home was used, and the ways out.
    pub(crate) fn no_vault_message(&self) -> String {
        let exe = std::env::current_exe().ok().and_then(|e| e.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_else(|| "mistarcs".into());
        format!(
            "no vault in {} ({})\n\
             \x20 vault in another home? start with --home <folder>, or set MISTARCS_HOME\n\
             \x20 portable: a folder named \"home\" next to {exe} is used on its own\n\
             \x20 new here: mistarcs init (or mistarcs init --portable)",
            self.home.display(),
            self.home_source.describe()
        )
    }

    pub(crate) fn catalog_path(&self) -> PathBuf {
        self.home.join("catalog.enc")
    }

    pub(crate) fn secrets_path(&self) -> PathBuf {
        self.home.join("secrets.vault")
    }

    /// The encrypted node file.
    pub(crate) fn nodes_path(&self) -> PathBuf {
        self.home.join("nodes.vault")
    }

    /// The configured nodes. Local mode: the encrypted node file (needs the
    /// vault unlocked); remote mode: `[nodes]` in config.toml, since there is
    /// no local vault there. In team mode every node must be allowed.
    /// Whether a node lacks the `size` its plugin asks for (S3, FTP): its
    /// space is then unknown, whatever the storage reports.
    pub(crate) fn lacks_size(&self, name: &str) -> bool {
        let Ok(nc) = self.nodes().and_then(|s| s.node(name)) else { return false };
        let required = self.connectors.manifest(&nc.kind).is_some_and(|m| m.options.iter().any(|o| o.name == "size" && o.required));
        required && nc.options.get("size").is_none_or(|v| v.trim().is_empty())
    }

    pub(crate) fn nodes(&self) -> Result<&config::NodeSet> {
        if let Some(set) = self.node_set.get() {
            return Ok(set);
        }
        let set = if self.remote {
            if self.nodes_file.is_some() {
                self.stick_file()?.nodes.clone()
            } else if let Some(set) = self.ram_nodes.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                set
            } else {
                self.config.node_set()
            }
        } else {
            if !self.config.nodes.is_empty() {
                bail!(
                    "{} lists nodes ([nodes]): nodes are kept encrypted in {} now; remove the [nodes] section and add the nodes again (node add / account add)",
                    Self::config_path(&self.home).display(),
                    self.nodes_path().display()
                );
            }
            if !self.vault_path().exists() {
                if self.nodes_path().exists() {
                    bail!("{}", self.no_vault_message());
                }
                config::NodeSet::default()
            } else {
                config::load_node_file(&self.nodes_path(), &self.keys()?.secrets)?
            }
        };
        if self.enforce_classes {
            for name in set.names() {
                let kind = set.node(name)?.kind;
                self.check_storage_class(name, &kind)
                    .map_err(|e| e.context("remove the node (`mistarcs node remove`) or use the dev override"))?;
            }
        }
        Ok(self.node_set.get_or_init(|| set))
    }

    /// Where secrets may lie as they are, inside the nodes: an encrypted node
    /// file of privacy/remote mode, or nodes held in RAM.
    pub(crate) fn inline_secrets(&self) -> bool {
        self.remote && (self.nodes_file.is_some() || self.in_shell)
    }

    /// Adds or replaces a node: in the encrypted node file; in privacy and
    /// remote mode in the node file given with --nodes-file, or in the shell
    /// in RAM only (never on this computer).
    pub(crate) fn save_node(&self, name: &str, kind: &str, options: &[(String, String)]) -> Result<()> {
        if self.remote {
            return self.change_remote_nodes(|set| {
                set.set(name, kind, options);
                Ok(())
            });
        }
        anyhow::ensure!(self.vault_path().exists(), "no vault yet: run `mistarcs init` first (the nodes are kept encrypted with it)");
        let key = &self.keys()?.secrets;
        let mut set = config::load_node_file(&self.nodes_path(), key)?;
        set.set(name, kind, options);
        config::save_node_file(&self.nodes_path(), key, &set)
    }

    /// Changes the nodes of privacy/remote mode where they are kept.
    fn change_remote_nodes(&self, change: impl FnOnce(&mut config::NodeSet) -> Result<()>) -> Result<()> {
        if let Some(path) = &self.nodes_file {
            // the stick file: the database part stays as it is
            let key = self.locator()?.node_file_key();
            let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
            change(&mut file.nodes)?;
            return config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file);
        }
        if self.in_shell {
            let mut ram = self.ram_nodes.lock().unwrap_or_else(|e| e.into_inner());
            let mut set = ram.clone().unwrap_or_else(|| self.config.node_set());
            change(&mut set)?;
            *ram = Some(set);
            return Ok(());
        }
        anyhow::ensure!(
            self.mode != Mode::Privacy,
            "privacy mode never writes nodes to this computer: give --nodes-file <a file on a removable drive>, or add them in the shell (held in RAM only)"
        );
        let path = Self::config_path(&self.home);
        let mut set = self.config.node_set();
        change(&mut set)?;
        // remote mode without a node file: config.toml as before
        let raw = if path.exists() { std::fs::read_to_string(&path)? } else { String::new() };
        let mut doc: toml_edit::DocumentMut = raw.parse().context("cannot parse configuration")?;
        doc.remove("nodes");
        std::fs::write(&path, doc.to_string())?;
        for name in set.names() {
            let nc = set.node(name)?;
            let opts: Vec<(String, String)> = nc.options.into_iter().collect();
            config::write_node(&path, name, &nc.kind, &opts)?;
        }
        Ok(())
    }

    /// The database locator (password + second factor): from the shell, or
    /// asked once per run. Opens the node file and finds the database.
    pub(crate) fn locator(&self) -> Result<&DbLocator> {
        if let Some(l) = self.locator_cache.get() {
            return Ok(l);
        }
        let l = match &self.session_locator {
            Some(l) => l.clone(),
            None => match self.mirror_locator()? {
                Some(l) => l,
                None => self.factor_answer(self.db_factor()?)?.locator(self.password()?.as_bytes())?,
            },
        };
        let l = self.locator_cache.get_or_init(|| l);
        crate::memguard::lock(l);
        Ok(l)
    }

    /// The settings in effect: config.toml, and with a stick the settings the
    /// stick file keeps ([db] nodes/n/k, [defaults], [proxy]) over it. Mode,
    /// second factor and plugins always come from config.toml.
    pub(crate) fn cfg(&self) -> &Config {
        if !self.stick() {
            return &self.config;
        }
        self.effective.get_or_init(|| {
            let merged = self.stick_file().ok().and_then(|f| f.settings.as_ref()).map(|t| self.config.with_stick_settings(t));
            match merged {
                Some(Ok(c)) => c,
                Some(Err(e)) => {
                    eprintln!("warning: {e:#}; config.toml alone is used");
                    self.config.clone()
                }
                None => {
                    if !self.quiet && !self.json && !self.config.stick_settings().1.is_empty() {
                        eprintln!("note: config.toml holds settings in plain text that the stick file can keep: `mistarcs db config --import`");
                    }
                    self.config.clone()
                }
            }
        })
    }

    /// Privacy mode with a stick file: the database lives on the stick while
    /// the user works (written after every change), and on the storages only
    /// when moved there (`db store`).
    pub(crate) fn stick(&self) -> bool {
        self.mode == Mode::Privacy && self.nodes_file.is_some()
    }

    /// The stick file (nodes and, in privacy mode, the database), read once
    /// per run; an interrupted write is recovered and reported.
    pub(crate) fn stick_file(&self) -> Result<&config::StickFile> {
        if let Some(f) = self.stick_cache.get() {
            return Ok(f);
        }
        let path = self.nodes_file.as_ref().context("no node file given (--nodes-file)")?;
        let (file, note) = config::load_stick(path, &self.locator()?.node_file_key(), config::PRIVATE_NODE_FILE_AAD)?;
        if let Some(n) = note
            && !self.quiet
        {
            eprintln!("note: {n}");
        }
        let file = self.stick_cache.get_or_init(|| file);
        // the decrypted database (catalog, account secrets) stays out of swap
        if let Some(db) = &file.database {
            crate::memguard::lock_bytes(db.as_ptr(), db.capacity());
        }
        Ok(file)
    }

    /// The database on the stick, if it is there (privacy mode).
    pub(crate) fn stick_db(&self) -> Result<Option<&RemoteDb>> {
        if let Some(d) = self.stick_db_cache.get() {
            return Ok(d.as_ref());
        }
        let db = match &self.stick_file()?.database {
            Some(json) => Some(RemoteDb::from_json(json)?),
            None => None,
        };
        Ok(self.stick_db_cache.get_or_init(|| db).as_ref())
    }

    /// Writes the database to the stick (privacy mode), one generation up.
    pub(crate) fn write_stick_db(&self, tree: &mistarcs_core::Tree) -> Result<u64> {
        let keys = self.keys()?;
        let path = self.nodes_file.as_ref().context("no node file given (--nodes-file)")?;
        let key = self.locator()?.node_file_key();
        let (mut file, _) = config::load_stick(path, &key, config::PRIVATE_NODE_FILE_AAD)?;
        let on_stick = match &file.database {
            Some(json) => {
                let db = RemoteDb::from_json(json)?;
                Some((db.generation, db.decoy))
            }
            None => None,
        };
        let written = *self.written_generation.lock().unwrap_or_else(|e| e.into_inner());
        let generation = written.max(on_stick.as_ref().map(|(g, _)| *g)).map_or(1, |g| g + 1);
        let mut db = RemoteDb::new(keys.master(), tree.clone(), generation);
        db.decoy = on_stick.and_then(|(_, d)| d);
        file.database = Some(Zeroizing::new(db.to_json()?));
        match &db.decoy {
            None => config::save_stick(path, &key, config::PRIVATE_NODE_FILE_AAD, &file)?,
            Some(hex) => {
                let (decoy_key, decoy) = self.decoy_in_step(path, hex, &file, tree, &[])?;
                config::save_stick_pair(path, config::PRIVATE_NODE_FILE_AAD, (&key, &file), (&decoy_key, &decoy))?;
            }
        }
        *self.written_generation.lock().unwrap_or_else(|e| e.into_inner()) = Some(generation);
        Ok(generation)
    }

    /// The decoy's slot brought in step with the real database: the same
    /// accounts and settings, and every object the real database keeps on
    /// the storages (plus `extra`, e.g. a stored database's fragments)
    /// recorded as the decoy's reserve, which it never removes on its own.
    pub(crate) fn decoy_in_step(
        &self,
        path: &Path,
        decoy_key_hex: &str,
        real: &config::StickFile,
        real_tree: &mistarcs_core::Tree,
        extra: &[(String, String)],
    ) -> Result<(mistarcs_core::crypto::SecretKey, config::StickFile)> {
        let decoy_key = mistarcs_core::crypto::unhex_key(decoy_key_hex)?;
        crate::memguard::lock(&decoy_key);
        let (mut decoy, _) = config::load_stick(path, &decoy_key, config::PRIVATE_NODE_FILE_AAD).context("the decoy's slot of the stick file does not open")?;
        decoy.nodes = real.nodes.clone();
        decoy.settings = real.settings.clone();
        if let Some(json) = &decoy.database {
            let mut db = RemoteDb::from_json(json)?;
            let mut reserve = real_tree.objects();
            for (node, object) in extra {
                reserve.entry(node.clone()).or_default().insert(object.clone(), None);
            }
            db.tree.set_reserve(reserve);
            decoy.database = Some(Zeroizing::new(db.to_json()?));
        }
        Ok((decoy_key, decoy))
    }

    /// Where `save_node` keeps the nodes (for messages).
    pub(crate) fn nodes_place(&self) -> String {
        if self.remote {
            match &self.nodes_file {
                Some(p) => format!("{} (encrypted)", p.display()),
                None if self.in_shell => "the shell's memory (gone when it ends or locks)".into(),
                None => Self::config_path(&self.home).display().to_string(),
            }
        } else {
            format!("{} (encrypted)", self.nodes_path().display())
        }
    }

    /// Removes a node from where `save_node` keeps it.
    pub(crate) fn remove_node(&self, name: &str) -> Result<()> {
        if self.remote {
            return self.change_remote_nodes(|set| {
                anyhow::ensure!(set.nodes.remove(name).is_some(), "node '{name}' is not configured");
                Ok(())
            });
        }
        let key = &self.keys()?.secrets;
        let mut set = config::load_node_file(&self.nodes_path(), key)?;
        anyhow::ensure!(set.nodes.remove(name).is_some(), "node '{name}' is not configured");
        config::save_node_file(&self.nodes_path(), key, &set)
    }

    /// Secret node options whose values lie in plain text (config.toml or the
    /// env file).
    pub(crate) fn plain_secrets(&self) -> Vec<accounts::PlainSecret> {
        let Ok(set) = self.nodes() else { return Vec::new() };
        let nodes: Vec<(String, config::NodeConfig)> = set.names().filter_map(|n| set.node(n).ok().map(|c| (n.clone(), c))).collect();
        let found = accounts::plain_secrets(nodes.iter().map(|(n, c)| (n.as_str(), c.kind.as_str(), &c.options)), |k| self.connectors.manifest(k));
        // values inside an encrypted node file (or in RAM) are not plain text on disk
        let inside = self.remote && (self.nodes_file.is_some() || self.ram_nodes.lock().unwrap_or_else(|e| e.into_inner()).is_some());
        found.into_iter().filter(|p| !(inside && p.plain == accounts::Plain::Config)).collect()
    }

    /// The encrypted account credentials (`vault:` option values).
    pub(crate) fn secret_store(&self) -> Result<accounts::SecretStore> {
        if self.remote && self.keys.get().is_none() {
            bail!("vault: option values are not available in remote mode (no local secrets.vault); use ask: or env: there");
        }
        accounts::SecretStore::open(&self.secrets_path(), self.keys()?.as_ref())
    }

    /// Master password, asked once per run.
    pub(crate) fn password(&self) -> Result<&Zeroizing<String>> {
        if self.password.get().is_none() {
            let pw = read_password("Master password: ")?;
            crate::memguard::lock_bytes(pw.as_ptr(), pw.capacity());
            let _ = self.password.set(pw);
        }
        Ok(self.password.get().expect("set above"))
    }

    /// Unlocks the vault once per run: from vault.json, or in remote mode
    /// from the remote database.
    pub(crate) fn keys(&self) -> Result<Arc<Keys>> {
        if let Some(k) = self.keys.get() {
            return Ok(k.clone());
        }
        let keys = if self.stick() {
            let db = self.stick_db()?.context(NO_STICK_DB)?;
            Arc::new(Keys::from_master(mistarcs_core::crypto::unhex_key(&db.master_key)?))
        } else if self.remote {
            let state = self.remote_state_blocking()?;
            let located = state.located.as_ref().context(
                "no remote database found (wrong password or second factor, unreachable nodes, or not created yet: `mistarcs db push --new` creates an empty one)",
            )?;
            Arc::new(Keys::from_master(mistarcs_core::crypto::unhex_key(&located.db.master_key)?))
        } else {
            if !self.vault_path().exists() {
                bail!("{}", self.no_vault_message());
            }
            let vault = VaultFile::load(&self.vault_path())?;
            Arc::new(vault.unlock(self.password()?.as_bytes())?)
        };
        // kept out of swap
        crate::memguard::lock(&*keys);
        let _ = self.keys.set(keys.clone());
        Ok(keys)
    }

    /// Nodes released for the remote database.
    pub(crate) fn db_nodes(&self) -> Result<Vec<String>> {
        // local mode: every node, unless [db] nodes says otherwise
        if self.cfg().db.nodes.is_none() && self.mirror_on() {
            let all: Vec<String> = self.nodes()?.names().cloned().collect();
            ensure!(all.len() >= 2, "the database needs at least 2 nodes");
            return Ok(all);
        }
        let nodes = self.cfg().db.nodes.clone().with_context(|| {
            if self.stick() {
                "no nodes released for the database: `mistarcs db config db.nodes=a,b,c,d` keeps them in the stick file"
            } else {
                "no nodes released for the database ([db] nodes in config.toml)"
            }
        })?;
        ensure!(nodes.len() >= 2, "[db] nodes needs at least 2 nodes");
        Ok(nodes)
    }

    /// The configured second factor of the database password.
    pub(crate) fn db_factor(&self) -> Result<Factor> {
        Ok(match self.config.db.factor.as_deref() {
            None | Some("codeword") => Factor::Codeword,
            Some("yubikey") => Factor::YubiKey(hw_from(self.config.db.yubikey_slot)?),
            Some(o) => bail!("[db] factor must be \"codeword\" or \"yubikey\", not \"{o}\""),
        })
    }

    /// The YubiKey's answer for this password: from the key (touch), or from
    /// the backup secret (environment or prompt) when there is no key.
    pub(crate) fn hardware_response(&self, hw: Hw, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let provider = yubikey_provider(&self.connectors, hw)?;
        let challenge = DbLocator::hardware_challenge(password);
        let soft = |text: &str| -> Result<Zeroizing<Vec<u8>>> {
            let secret = Zeroizing::new(yubikey::parse_secret(text)?);
            Ok(Zeroizing::new(provider.call("respond_soft", &soft_input(&*secret, &challenge))?))
        };
        if let Some(text) = mistarcs_backends::secrets::var(YUBIKEY_SECRET_ENV) {
            return soft(&text);
        }
        if !self.quiet && hw == Hw::Oath {
            eprintln!("Touch your YubiKey when it blinks...");
        }
        match provider.call("respond", &challenge) {
            Ok(r) => Ok(Zeroizing::new(r)),
            Err(e) if std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
                eprintln!("YubiKey: {e:#}");
                let text = Zeroizing::new(crate::accounts::hidden("Backup secret instead (40 hex digits, empty to cancel): ")?);
                if text.trim().is_empty() {
                    bail!("cancelled");
                }
                soft(&text)
            }
            Err(e) => Err(e),
        }
    }

    /// The second factor from the user: the codeword, or the YubiKey's
    /// answer (touch) for this password.
    pub(crate) fn factor_answer(&self, factor: Factor) -> Result<Answer> {
        Ok(match factor {
            Factor::Codeword => Answer::Codeword(read_secret("Codeword: ", CODEWORD_ENV)?),
            Factor::YubiKey(hw) => Answer::Hardware(self.hardware_response(hw, self.password()?.as_bytes())?),
        })
    }

    /// The TPM unlock aid of this home (plugin `factor_tpm`).
    pub(crate) fn tpm_provider(&self) -> Result<mistarcs_plugin_host::Factor> {
        let id: String = {
            use sha2::Digest;
            sha2::Sha256::digest(self.home.to_string_lossy().as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
        };
        let mut opts = mistarcs_backends::Options::new();
        opts.insert("path".into(), self.home.join("unlock").to_string_lossy().into_owned());
        opts.insert("key_name".into(), format!("MistARCs-unlock-{}", &id[..16]));
        // Linux: another TPM device, or a simulator (tcp:host:port), for tests
        if let Some(device) = std::env::var_os("MISTARCS_TPM_DEVICE") {
            opts.insert("device".into(), device.to_string_lossy().into_owned());
        }
        self.connectors.factor("tpm", &opts)
    }

    /// The tags of a security provider plugin (what it is for, where it works).
    pub(crate) fn provider_traits(&self, kind: &str) -> Result<(String, mistarcs_plugin_host::FactorTraits)> {
        let m = self
            .connectors
            .factor_manifest(kind)
            .with_context(|| format!("the security provider '{kind}' is a plugin: install factor_{kind} into the plugins folder next to the program"))?;
        let traits = m.factor.with_context(|| format!("the plugin '{kind}' does not say what kind of security provider it is"))?;
        Ok((m.name.clone(), traits))
    }

    /// Refuses a provider the privacy mode does not allow (a seized computer
    /// must give nothing away); elsewhere a note if it would not be allowed there.
    pub(crate) fn check_provider_mode(&self, kind: &str) -> Result<mistarcs_plugin_host::FactorTraits> {
        let (name, traits) = self.provider_traits(kind)?;
        let bound = traits.binding == mistarcs_plugin_host::Binding::ThisComputer;
        if !traits.privacy {
            ensure!(
                self.mode != Mode::Privacy,
                "{name} is not allowed in privacy mode: {}",
                if bound { "it keeps the second factor on this computer, so a seized computer could give it away" } else { "it is not privacy-safe" }
            );
            if !self.quiet {
                eprintln!(
                    "note: {name} {}is not available in the privacy edition{}",
                    if bound { "works on this computer only and " } else { "" },
                    if bound { " (a seized computer could unseal the second factor)" } else { "" }
                );
            }
        }
        Ok(traits)
    }

    /// The TPM unlock aid is configured and allowed in this mode.
    pub(crate) fn tpm_enabled(&self) -> bool {
        self.config.db.unlock.as_deref() == Some("tpm")
            && (self.mode != Mode::Privacy || self.provider_traits("tpm").is_ok_and(|(_, t)| t.privacy))
    }

    /// The second factor sealed by this PC's TPM.
    pub(crate) fn tpm_unseal(&self, factor: Factor) -> Result<Answer> {
        let data = Zeroizing::new(self.tpm_provider()?.call("respond", &[])?);
        Answer::unsealed(&data, factor)
    }

    /// The database nodes: where a new version goes (placement), all of them,
    /// and k.
    pub(crate) fn db_targets(&self, engine: &Engine) -> Result<(NodeList, NodeList, usize)> {
        let names = listing_only(engine, self.db_nodes()?);
        ensure!(names.len() >= 2, "the database needs at least 2 nodes that can list their objects");
        let n = self.cfg().db.n.unwrap_or(4).min(names.len());
        let k = self.cfg().db.k.unwrap_or(n - n / 2);
        let candidates = self.candidates(engine, &names);
        let placement = placement::choose(&candidates, n, k, true)?;
        for w in &placement.warnings {
            eprintln!("warning (database): {w}");
        }
        Ok((engine.node_handles(&placement.nodes)?, engine.node_handles(&names)?, k))
    }

    /// Derives the locator (password + second factor) and searches the database.
    pub(crate) async fn remote_state(&self) -> Result<&RemoteState> {
        if let Some(s) = self.remote_state.get() {
            return Ok(s);
        }
        let factor = self.db_factor()?;
        // the database's nodes must be known first (privacy: from the node file or typed in)
        let set = self.nodes()?;
        let missing: Vec<String> = self.db_nodes()?.into_iter().filter(|n| !set.contains(n)).collect();
        if !missing.is_empty() {
            let hint = match (&self.nodes_file, self.in_shell) {
                (Some(f), _) => format!("add them to {} with node add", f.display()),
                (None, true) => "add them with node add (held in RAM only), or start the shell with --nodes-file <file>".into(),
                (None, false) => "give --nodes-file <the encrypted node file>".into(),
            };
            bail!("the database's nodes are not known yet ({}): {hint}", missing.join(", "));
        }
        let engine = self.engine_nodes_only()?;
        let nodes = engine.node_handles(&listing_only(&engine, self.db_nodes()?))?;
        // a shell session's locator first, then the TPM unlock aid; else ask
        let mut found = None;
        // a locator derived already (it opened the node file), else a shell
        // session's locator: no second asking
        if let Some(locator) = self.locator_cache.get().or(self.session_locator.as_ref()) {
            let located = remote_db::locate(locator, &nodes).await?;
            if located.is_some() || self.locator_cache.get().is_some() {
                found = Some((locator.clone(), located));
            }
        }
        if self.config.db.unlock.as_deref() == Some("tpm") && !self.tpm_enabled() && self.mode == Mode::Privacy && !self.quiet {
            eprintln!("privacy mode: the TPM unlock aid in config.toml is ignored");
        }
        if found.is_none() && self.tpm_enabled() {
            match self.tpm_unseal(factor) {
                Ok(answer) => {
                    let locator = answer.locator(self.password()?.as_bytes())?;
                    match remote_db::locate(&locator, &nodes).await? {
                        Some(l) => found = Some((locator, Some(l))),
                        None if !self.quiet => eprintln!("TPM: the sealed second factor finds no database (changed?); asking for the {}", factor.describe()),
                        None => {}
                    }
                }
                Err(e) if !self.quiet => eprintln!("TPM unlock: {e:#}; asking for the {}", factor.describe()),
                Err(_) => {}
            }
        }
        let (locator, located) = match found {
            Some(f) => f,
            None => {
                let locator = self.locator()?.clone();
                let located = remote_db::locate(&locator, &nodes).await?;
                (locator, located)
            }
        };
        if let Some(l) = &located
            && !l.unreachable.is_empty()
            && !self.quiet
        {
            eprintln!("warning: database nodes not reachable: {}", l.unreachable.join(", "));
        }
        let _ = self.remote_state.set(RemoteState { locator, located });
        Ok(self.remote_state.get().expect("set above"))
    }

    /// `keys()` is synchronous; the remote state is loaded before by `prepare`.
    pub(crate) fn remote_state_blocking(&self) -> Result<&RemoteState> {
        self.remote_state.get().context("remote database not loaded")
    }

    /// Containers (privacy mode): how full they are per node (`all`), and a
    /// `defrag` suggestion where it saves containers (always).
    pub(crate) fn report_containers(&self, engine: &Engine, all: bool) {
        if self.json || self.quiet {
            return;
        }
        for (node, s) in engine.container_stats() {
            if s.suggests_defrag() {
                eprintln!(
                    "containers on {node}: {} hold what fits into {} (filled {:.0} %); `mistarcs defrag` packs them",
                    s.containers,
                    s.needed(),
                    s.fill() * 100.0
                );
            } else if all {
                eprintln!("containers on {node}: {}, filled {:.0} %", s.containers, s.fill() * 100.0);
            }
        }
    }

    /// Marks the database as in use before a command writes (see
    /// `remote_db::DbLock`): a fresh marker of another run means another
    /// device writes, or a run was aborted; then ask (or `--take-over`).
    pub(crate) async fn take_lock(&self, take_over: bool) -> Result<()> {
        let state = self.remote_state().await?;
        let locator = state.locator.clone();
        let nodes = self.engine_nodes_only()?.node_handles(&self.db_nodes()?)?;
        let now = mistarcs_core::vfs::now_unix();
        if let Some(other) = remote_db::read_lock(&locator, &nodes).await
            && other.is_fresh(now)
            && !take_over
        {
            let ago = now.saturating_sub(other.renewed_unix);
            let what = format!(
                "the database is in use since {} (last sign of life {ago} s ago): on another device, or by a run that was aborted",
                local_time(other.since_unix)
            );
            let expires = remote_db::LOCK_TTL_SECS.saturating_sub(ago);
            if self.json || !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                bail!("{what}; it expires in {expires} s, or take it over with --take-over");
            }
            eprintln!("{what}.");
            if !crate::accounts::confirm(&format!("Take it over (only if no other device is writing; otherwise wait {expires} s)?"), false)? {
                bail!("not taken over: nothing changed");
            }
        }
        let mut lock = remote_db::DbLock::new(now);
        remote_db::write_lock(&locator, &nodes, &lock).await?;
        let (renew_locator, renew_nodes) = (locator.clone(), nodes.clone());
        let renew = tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(remote_db::LOCK_RENEW_SECS)).await;
                lock.renewed_unix = mistarcs_core::vfs::now_unix();
                let _ = remote_db::write_lock(&renew_locator, &renew_nodes, &lock).await;
            }
        });
        *self.held_lock.lock().unwrap_or_else(|e| e.into_inner()) = Some(HeldLock { locator, nodes, renew });
        Ok(())
    }

    /// Removes the marker this run holds (if it holds one).
    pub(crate) async fn release_lock(&self) {
        let held = self.held_lock.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(h) = held {
            h.renew.abort();
            remote_db::clear_lock(&h.locator, &h.nodes).await;
        }
    }

    /// Loads the remote database before a command runs (remote mode).
    pub(crate) async fn prepare(&self) -> Result<()> {
        // privacy mode with a stick: the database is read from the stick when needed
        if self.remote && !self.stick() {
            self.remote_state().await?;
        }
        Ok(())
    }

    /// Writes the database to a new location and removes the old versions.
    pub(crate) async fn push_db(&self, tree: &mistarcs_core::Tree) -> Result<(DbVersion, usize)> {
        let keys = self.keys()?;
        let state = self.remote_state().await?;
        let engine = self.engine_nodes_only()?;
        let (targets, all, k) = self.db_targets(&engine)?;

        // single-user mode: search again right before writing; if another
        // device wrote meanwhile, refuse instead of overwriting its changes
        let fresh = remote_db::locate(&state.locator, &all).await?;
        let written_before = *self.written_generation.lock().unwrap_or_else(|e| e.into_inner());
        let expected = written_before.or(state.located.as_ref().map(|l| l.db.generation));
        let found = fresh.as_ref().map(|l| l.db.generation);
        if found != expected {
            return Err(DbConflict { expected, found }.into());
        }

        let generation = expected.map(|g| g + 1).unwrap_or(1);
        let db = RemoteDb::new(keys.master(), tree.clone(), generation);
        let avoid: Vec<u16> = fresh.iter().flat_map(|l| std::iter::once(l.current.slot).chain(l.stale.iter().map(|v| v.slot))).collect();
        let written = remote_db::write(&state.locator, &db, &targets, &all, k, &avoid, self.db_padding()).await?;
        *self.written_generation.lock().unwrap_or_else(|e| e.into_inner()) = Some(generation);
        // the new version is complete: remove all older ones
        let mut failed = 0;
        if let Some(l) = &fresh {
            failed += remote_db::delete_version(&l.current, &all).await;
            for v in &l.stale {
                failed += remote_db::delete_version(v, &all).await;
            }
        }
        Ok((written, failed))
    }

    /// After a command that changed the catalog: in remote mode, move the
    /// database to a new location; in local mode (catalog already saved)
    /// write it to the storages too, unless the mirror is switched off.
    pub(crate) async fn persist(&self, catalog: &Catalog) -> Result<()> {
        if self.stick() {
            self.write_stick_db(catalog.tree())?;
        } else if self.remote {
            let (_, failed) = self.push_db(catalog.tree()).await?;
            if failed > 0 && !self.quiet {
                eprintln!("warning: {failed} fragments of the previous database version could not be deleted yet");
            }
        } else if self.mirror_on()
            && let Err(e) = self.mirror(catalog).await
            && !self.quiet
        {
            // the change is saved on this computer; the next one tries again
            eprintln!("warning: the database was not written to your storages: {e:#}");
        }
        Ok(())
    }

    /// Local mode keeps the database on the storages as well (`[db] mirror`).
    pub(crate) fn mirror_on(&self) -> bool {
        !self.remote && !self.stick() && self.mode != Mode::Privacy && self.config.db.mirror != Some(false)
    }

    pub(crate) fn mirror_path(&self) -> PathBuf {
        self.home.join("db.key")
    }

    /// `init --restore` waits for `db pull`: nothing may be uploaded or
    /// written to the storages with the provisional vault.
    pub(crate) fn restore_path(&self) -> PathBuf {
        self.home.join("restore.pending")
    }

    pub(crate) fn restore_pending(&self) -> bool {
        self.restore_path().exists()
    }

    /// The locator kept in `db.key` (local mode), if there is one.
    fn mirror_locator(&self) -> Result<Option<DbLocator>> {
        if !self.mirror_on() || !self.mirror_path().exists() {
            return Ok(None);
        }
        Ok(crate::mirror::load(&self.mirror_path(), &*self.keys()?)?.map(|m| DbLocator::from_root(m.root)))
    }

    /// The database generation the mirror wrote or read last.
    pub(crate) fn mirror_generation(&self) -> Result<Option<u64>> {
        if !self.mirror_path().exists() {
            return Ok(None);
        }
        Ok(crate::mirror::load(&self.mirror_path(), &*self.keys()?)?.and_then(|m| m.generation))
    }

    /// Remembers the locator and the generation written or read last.
    pub(crate) fn save_mirror(&self, keys: &mistarcs_core::Keys, generation: Option<u64>) -> Result<()> {
        let locator = self.locator()?;
        crate::mirror::save(&self.mirror_path(), keys, &crate::mirror::Mirror { root: locator.root().clone(), generation })
    }

    /// Writes the database to the storages after a change (local mode).
    async fn mirror(&self, catalog: &Catalog) -> Result<()> {
        static NOTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        let note = |text: String| {
            if !self.quiet && !self.json && !NOTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!("note: {text}");
            }
        };
        ensure!(!self.restore_pending(), "the restore is not finished: `mistarcs db pull` first");
        let keys = self.keys()?;
        let Some(m) = crate::mirror::load(&self.mirror_path(), &keys)? else {
            note(
                "the database is not on your storages yet, so vault.json is the only way back: `mistarcs db push` puts it \
                 there once (asks for the second factor), then every change keeps it there"
                    .into(),
            );
            return Ok(());
        };
        if let Err(e) = self.require_providers() {
            note(format!("the database goes to your storages as soon as {e:#}"));
            return Ok(());
        }
        let state = self.remote_state().await?;
        let found = state.located.as_ref().map(|l| l.db.generation);
        if let Some(g) = found
            && Some(g) != m.generation
            && m.generation.is_none_or(|known| g > known)
        {
            bail!(
                "the database on your storages has changes this computer does not know (generation {g}, this computer: {}); \
                 `mistarcs db pull --merge`, then `mistarcs db push`",
                m.generation.map(|g| g.to_string()).unwrap_or_else(|| "none".into())
            );
        }
        let (v, failed) = self.push_db(catalog.tree()).await?;
        crate::mirror::save(&self.mirror_path(), &keys, &crate::mirror::Mirror { root: m.root.clone(), generation: v.generation })?;
        if failed > 0 && !self.quiet {
            eprintln!("warning: {failed} fragments of the previous database version could not be deleted yet");
        }
        Ok(())
    }

    /// The providers of the configured storages, each with its nodes.
    pub(crate) fn providers(&self) -> Result<BTreeMap<String, Vec<String>>> {
        let set = self.nodes()?;
        let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in set.names() {
            if let Some(p) = set.provider(name) {
                by.entry(p).or_default().push(name.clone());
            }
        }
        Ok(by)
    }

    /// MistARCs needs storages at [`MIN_PROVIDERS`] different providers:
    /// no single provider may be able to lose or hand over a file.
    pub(crate) fn require_providers(&self) -> Result<()> {
        if mistarcs_backends::secrets::var(FEW_PROVIDERS_ENV).is_some_and(|v| v == "1") {
            return Ok(());
        }
        let by = self.providers()?;
        if by.len() >= MIN_PROVIDERS {
            return Ok(());
        }
        let list = if by.is_empty() { "none yet".to_string() } else { by.keys().cloned().collect::<Vec<_>>().join(", ") };
        bail!(
            "storages at {MIN_PROVIDERS} different providers are needed, {} found ({list}): add {} more (`mistarcs account add`); \
             more storages of the same provider are welcome on top, for space and speed",
            by.len(),
            MIN_PROVIDERS - by.len()
        )
    }

    /// Placement candidates with jurisdiction, measured capacity and weight.
    /// Weight is the configured `weight` if set, else the measured capacity
    /// (so faster nodes get more fragments), else 1.
    pub(crate) fn candidates(&self, engine: &Engine, names: &[String]) -> Vec<placement::Candidate> {
        names
            .iter()
            .map(|n| {
                let capacity = engine.capacity(n);
                let set = self.nodes().ok();
                let weight = set.and_then(|s| s.weight(n)).or(capacity).unwrap_or(1.0);
                let jurisdiction = set.and_then(|s| s.jurisdiction_effective(n)).map(|(code, _)| code);
                placement::Candidate { name: n.clone(), jurisdiction, capacity, weight, site: set.and_then(|s| s.site(n)), fill: None }
            })
            .collect()
    }

    /// Configured nodes as kind + fingerprint (for manifest files).
    pub(crate) fn node_refs(&self) -> Result<BTreeMap<String, NodeRef>> {
        let set = self.nodes()?;
        set.names()
            .map(|name| {
                let nc = set.node(name)?;
                Ok((name.clone(), NodeRef { fingerprint: self.connectors.fingerprint(&nc.kind, &nc.options), kind: nc.kind }))
            })
            .collect()
    }

    /// Builds and encrypts the manifest file of a catalog entry.
    pub(crate) fn write_manifest(&self, m: &FileManifest, out: &Path, own_password: bool) -> Result<()> {
        let password = if own_password { Some(read_new_secret("manifest password", MANIFEST_PASSWORD_ENV)?) } else { None };
        self.write_manifest_with(m, out, password.as_ref(), &self.node_refs()?)
    }

    /// Writes one manifest file: with `password` its own, else vault mode.
    pub(crate) fn write_manifest_with(&self, m: &FileManifest, out: &Path, password: Option<&Zeroizing<String>>, refs: &BTreeMap<String, NodeRef>) -> Result<()> {
        let nodes = m
            .nodes()
            .into_iter()
            .map(|n| refs.get(&n).cloned().map(|r| (n.clone(), r)).with_context(|| format!("node '{n}' is not configured")))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let bundle = ManifestBundle::new(m.clone(), nodes);
        let data = match password {
            Some(pw) => bundle.encrypt(BundleKey::Password(pw.as_bytes()))?,
            None => bundle.encrypt(BundleKey::Vault(self.keys()?.as_ref()))?,
        };
        std::fs::write(out, data).with_context(|| format!("cannot write {}", out.display()))?;
        Ok(())
    }

    /// Reads a manifest file, asking for its password or the vault password.
    pub(crate) fn read_manifest(&self, path: &Path) -> Result<ManifestBundle> {
        let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
        if ManifestBundle::needs_password(&data)? {
            let pw = read_secret("Manifest password: ", MANIFEST_PASSWORD_ENV)?;
            ManifestBundle::decrypt(&data, BundleKey::Password(pw.as_bytes()))
        } else {
            ManifestBundle::decrypt(&data, BundleKey::Vault(self.keys()?.as_ref()))
        }
    }

    pub(crate) fn catalog(&self) -> Result<Catalog> {
        if self.stick() {
            let db = self.stick_db()?.context(NO_STICK_DB)?;
            self.show_notes(&db.notes);
            return Ok(Catalog::memory(self.keys()?.catalog.clone(), db.tree.clone()));
        }
        if self.remote {
            let state = self.remote_state_blocking()?;
            let (tree, notes) = state.located.as_ref().map(|l| (l.db.tree.clone(), l.db.notes.clone())).unwrap_or_default();
            self.show_notes(&notes);
            return Ok(Catalog::memory(self.keys()?.catalog.clone(), tree));
        }
        let mut catalog = Catalog::open(self.catalog_path(), self.keys()?.catalog.clone())?;
        if catalog.converted() {
            // written in the new format once, so the conversion runs only once
            self.show_notes(&catalog.take_notes());
            catalog.save()?;
        }
        Ok(catalog)
    }

    /// What converting an older catalog format had to change.
    fn show_notes(&self, notes: &[String]) {
        if !self.quiet {
            for n in notes {
                eprintln!("note: {n}");
            }
        }
    }

    /// Engine with unlocked vault and catalog.
    pub(crate) fn engine(&self) -> Result<Engine> {
        self.engine_for(Direction::Both)
    }

    /// Engine for one direction: learned connections for uploads or downloads.
    pub(crate) fn engine_for(&self, dir: Direction) -> Result<Engine> {
        let keys = self.keys()?;
        // privacy mode: files are stored in containers
        let mut engine = self.engine_with(self.catalog()?, dir, self.mode == Mode::Privacy)?;
        engine.set_keys(keys);
        Ok(engine)
    }

    /// Engine for node operations that need neither vault nor catalog. It
    /// writes plain objects: the wandering database is found by the names of
    /// its objects, and node tests delete what they write.
    pub(crate) fn engine_nodes_only(&self) -> Result<Engine> {
        // never saved: a throw-away catalog with a random key
        self.engine_with(Catalog::open(self.home.join("unused.catalog"), mistarcs_core::crypto::random_key())?, Direction::Both, false)
    }

    /// Like `engine_nodes_only`, but reads fragments in containers too (e.g.
    /// a restore from a manifest file).
    pub(crate) fn engine_nodes_reading(&self) -> Result<Engine> {
        self.engine_with(Catalog::open(self.home.join("unused.catalog"), mistarcs_core::crypto::random_key())?, Direction::Down, true)
    }

    pub(crate) fn team_edition(&self) -> bool {
        self.mode.professional_only() || self.policy.policy.require_professional_storage == Some(true)
    }

    /// SOCKS5/Tor proxy settings from the configuration.
    /// Resolves `ask:` option values by prompting for them once per run (hidden
    /// input, cached by label). `env:` values are left for the backend to
    /// resolve. Use `ask` / `ask:Label` so a secret never sits in config.toml.
    pub(crate) fn resolve_asks(&self, node: &str, opts: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
        let mut out = opts.clone();
        if out.values().any(|v| v.starts_with(accounts::PREFIX)) {
            let store = self.secret_store()?;
            for (k, v) in out.iter_mut() {
                if let Some(name) = v.strip_prefix(accounts::PREFIX) {
                    *v = store
                        .get(name)
                        .with_context(|| format!("node '{node}': {k} = {v} is not in the vault (OAuth: `mistarcs account reauth {node}`; otherwise remove the account and add it again)"))?
                        .clone();
                }
            }
        }
        for (k, v) in out.iter_mut() {
            let label = if v == "ask" {
                Some(format!("{k} for node '{node}'"))
            } else {
                v.strip_prefix("ask:").map(|rest| {
                    if rest.is_empty() { format!("{k} for node '{node}'") } else { rest.to_string() }
                })
            };
            if let Some(label) = label {
                let mut cache = self.asked.lock().unwrap_or_else(|e| e.into_inner());
                let val = match cache.get(&label) {
                    Some(val) => val.clone(),
                    None => {
                        use std::io::IsTerminal;
                        let secret = if std::io::stdin().is_terminal() {
                            crate::accounts::hidden(format!("Enter {label}: ")).context("cannot read secret")?
                        } else {
                            // non-interactive (piped/scripted): read one line from stdin
                            use std::io::Write;
                            eprint!("Enter {label}: ");
                            std::io::stderr().flush().ok();
                            let mut line = String::new();
                            crate::accounts::read_answer_line(&mut line).context("cannot read secret")?;
                            line.trim_end_matches(['\n', '\r']).to_string()
                        };
                        cache.insert(label.clone(), secret.clone());
                        secret
                    }
                };
                *v = val;
            }
        }
        Ok(out)
    }

    pub(crate) fn proxy(&self) -> mistarcs_backends::ProxyConfig {
        Self::proxy_from(&self.cfg().proxy)
    }

    /// The proxy a [proxy] section gives (Tails: Tor unless switched off).
    pub(crate) fn proxy_from(p: &config::ProxySection) -> mistarcs_backends::ProxyConfig {
        let socks5 = match (&p.socks5, p.tor) {
            (Some(a), _) => Some(a.clone()),
            (None, Some(true)) => Some(crate::tails::TOR_SOCKS.to_string()),
            // Tails: through Tor's SOCKS port unless switched off, so every
            // storage gets a circuit of its own
            (None, None) if crate::tails::is_tails() => Some(crate::tails::TOR_SOCKS.to_string()),
            _ => None,
        };
        mistarcs_backends::ProxyConfig { socks5, stream_isolation: p.stream_isolation.unwrap_or(true) }
    }

    pub(crate) fn dev_any_storage(&self) -> bool {
        if self.policy.policy.forbid_dev_override == Some(true) {
            return false; // the administrator disabled the override
        }
        self.config.dev.allow_any_storage_class.unwrap_or(false)
            || std::env::var(DEV_ANY_STORAGE_ENV).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    }

    /// The team edition only allows professional node kinds, unless the
    /// development override is active.
    pub(crate) fn check_storage_class(&self, name: &str, kind: &str) -> Result<()> {
        let class = self.connectors.storage_class(kind);
        if self.enforce_classes && self.team_edition() && class != StorageClass::Professional && !self.dev_any_storage() {
            bail!(
                "node '{name}' ({kind}) is {} storage; team/enterprise mode only allows professional storage \
                 (S3, FTP, WebDAV, local/NAS). For tests: [dev] allow_any_storage_class = true or {DEV_ANY_STORAGE_ENV}=1",
                class.as_str()
            );
        }
        Ok(())
    }

    /// The engine over the configured nodes. With `containers`, every storage
    /// keeps only containers of one size (privacy mode; reading plain objects
    /// from before still works).
    /// Privacy mode: database fragments as large as containers.
    pub(crate) fn db_padding(&self) -> Option<usize> {
        (self.mode == Mode::Privacy).then_some(mistarcs_core::container::DEFAULT_CAPACITY)
    }

    pub(crate) fn engine_with(&self, catalog: Catalog, dir: Direction, containers: bool) -> Result<Engine> {
        let mut nodes = Vec::new();
        let trained = catalog.tree().settings.streams.clone();
        let set = self.nodes()?;
        for name in set.names() {
            let nc = set.node(name)?;
            self.check_storage_class(name, &nc.kind)?;
            let mut opts = self.resolve_asks(name, &nc.options)?;
            if let Some(t) = trained.get(name) {
                let n = match dir {
                    Direction::Up => t.up(),
                    Direction::Down => t.down(),
                    Direction::Both => t.up().max(t.down()),
                };
                self.apply_streams(&nc.kind, &mut opts, n as usize);
            }
            let backend = self.connectors.build(&nc.kind, &opts, &self.proxy()).with_context(|| format!("node '{name}'"))?;
            let backend: Arc<dyn mistarcs_core::Backend> = if containers {
                Arc::new(
                    mistarcs_core::container::ContainerBackend::new(backend, mistarcs_core::container::DEFAULT_CAPACITY)
                        .with_jitter(mistarcs_core::container::JITTER),
                )
            } else {
                backend
            };
            nodes.push((name.clone(), backend));
        }
        let privacy = self.mode == Mode::Privacy;
        let mut options = EngineOptions { keys_only_in_catalog: privacy, mix_order: privacy, ..Default::default() };
        if let Some(s) = self.cfg().defaults.segment_size {
            options.segment_size = s;
        }
        let ram = self.policy.policy.max_ram.as_deref().or(self.cfg().defaults.max_ram.as_deref());
        options.ram_budget = config::ram_budget(ram)?;
        if let Some(p) = self.cfg().defaults.probe_min_segments {
            options.probe_min_segments = p;
        }
        if let Some(f) = self.cfg().defaults.slow_factor {
            options.slow_factor = f.max(1.0);
        }
        let mut engine = Engine::new(nodes, catalog, options);
        if let Some(pool) = self.workers() {
            engine.set_plain_work(pool);
        }
        // nodes found down a short while ago are not asked; older ones are tried again
        let now = mistarcs_core::vfs::now_unix();
        let down: Vec<(String, String)> = engine
            .catalog
            .tree()
            .settings
            .down
            .iter()
            .filter(|(n, d)| set.contains(n) && now.saturating_sub(d.checked_unix) < RECHECK_SECS)
            .map(|(n, d)| (n.clone(), format!("node down since {}, asked again after {}", local_time(d.since_unix), local_time(d.checked_unix + RECHECK_SECS))))
            .collect();
        *self.seeded_down.lock().unwrap_or_else(|e| e.into_inner()) = down.iter().map(|(n, _)| n.clone()).collect();
        engine.set_down(&down);
        engine.load_speeds(&SpeedChart::load(&self.speed_path())?);
        if !self.quiet && !self.json {
            engine.set_progress(crate::live::printer());
        }
        Ok(engine)
    }

    /// The worker processes for file plaintext (privacy mode by default,
    /// `defaults.workers` elsewhere), started once per run. None when there
    /// are to be none, or when none starts: privacy mode then carries on in
    /// this process, with a note.
    pub(crate) fn workers(&self) -> Option<Arc<dyn mistarcs_core::plain::PlainWork>> {
        // every mode: file plaintext only in locked worker memory; the speed
        // it costs stays far above what internet connections carry
        let count = self.cfg().defaults.workers.unwrap_or_else(crate::worker::default_count);
        if count == 0 {
            return None;
        }
        let pool = self.worker_pool.get_or_init(|| {
            let started = crate::worker::WorkerPool::new(count).and_then(|p| p.check().map(|locked| (p, locked)));
            match started {
                Ok((pool, locked)) => {
                    if !locked && !self.quiet && !self.json {
                        eprintln!("note: the workers' memory could not be locked (the system's limit for locked memory): file data may reach swap");
                    }
                    Some(Arc::new(pool) as Arc<dyn mistarcs_core::plain::PlainWork>)
                }
                Err(e) => {
                    if !self.quiet && !self.json {
                        eprintln!("note: no worker process could be started ({e:#}): file data is handled in this process and may reach swap");
                    }
                    None
                }
            }
        });
        pool.clone()
    }

    /// Nodes left out because they are down.
    pub(crate) fn down_nodes(&self) -> std::collections::HashSet<String> {
        self.seeded_down.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// After a command: nodes found down are recorded in the database (and
    /// reported), nodes that answer again are taken off the list.
    pub(crate) async fn note_node_states(&self, engine: &mut Engine) {
        let states = engine.node_states();
        let seeded = self.down_nodes();
        // fragments each node still holds after this command (e.g. none after repair --replace)
        let usage = engine.node_usage();
        let now = mistarcs_core::vfs::now_unix();
        let (mut changed, mut notes) = (false, Vec::new());
        {
            let settings = &mut engine.catalog.tree_mut().settings;
            for (n, why) in &states.down {
                if seeded.contains(n) {
                    continue; // known, not asked this time
                }
                match settings.down.get_mut(n) {
                    Some(d) => {
                        d.checked_unix = now;
                        d.error = why.clone();
                    }
                    None => {
                        settings.down.insert(n.clone(), mistarcs_core::vfs::NodeDown { since_unix: now, checked_unix: now, error: why.clone() });
                        let held = usage.get(n).map_or(0, |u| u.fragments);
                        notes.push(if held > 0 {
                            format!(
                                "warning: node '{n}' is down: {why}\n  its {held} fragments are left out until it answers again (asked every {} min); to move them: repair --replace {n}=<other node>",
                                RECHECK_SECS / 60
                            )
                        } else {
                            format!("warning: node '{n}' is down: {why}\n  it holds no fragments any more; remove it with: node remove {n}")
                        });
                    }
                }
                changed = true;
            }
            for n in &states.answered {
                if settings.down.remove(n).is_some() {
                    changed = true;
                    notes.push(format!("node '{n}' answers again"));
                }
            }
            // nodes that were removed meanwhile: their state goes too
            if let Ok(set) = self.nodes() {
                let before = settings.down.len();
                settings.down.retain(|n, _| set.contains(n));
                changed |= settings.down.len() != before;
            }
        }
        if changed {
            let saved = engine.catalog.save();
            let pushed = if saved.is_ok() { self.persist(&engine.catalog).await } else { saved };
            if let Err(e) = pushed {
                notes.push(format!("warning: node states not saved: {e:#}"));
            }
        }
        if !self.json {
            for n in notes {
                eprintln!("{n}");
            }
        }
    }

    /// Parallel connections for a node: what `node train` learned (or a
    /// level to try), never above a `streams` or `max_concurrency` option set
    /// by the user. Sets the host's limit and, if the plugin has one, its
    /// own (e.g. the size of a connection pool).
    pub(crate) fn apply_streams(&self, kind: &str, opts: &mut mistarcs_backends::Options, wanted: usize) {
        let own = ["max_concurrency", "streams"].iter().filter_map(|k| opts.get(*k).and_then(|v| v.parse::<usize>().ok())).min();
        let n = own.map_or(wanted, |o| o.min(wanted)).max(1).to_string();
        opts.insert("max_concurrency".into(), n.clone());
        if self.connectors.manifest(kind).is_some_and(|m| m.options.iter().any(|o| o.name == "streams")) {
            opts.insert("streams".into(), n);
        }
    }

    pub(crate) fn speed_path(&self) -> PathBuf {
        self.home.join("speed.json")
    }

    /// Persists the speed measurements collected by this run.
    pub(crate) fn save_speeds(&self, engine: &Engine) {
        if self.remote {
            return; // remote mode leaves no files behind
        }
        if let Err(e) = engine.speeds().save(&self.speed_path()) {
            eprintln!("warning: cannot save speed chart: {e:#}");
        }
    }

    pub(crate) fn out(&self, value: serde_json::Value, text: impl FnOnce() -> String) {
        if self.json {
            println!("{}", serde_json::to_string_pretty(&value).unwrap_or_default());
        } else {
            let t = text();
            if !t.is_empty() {
                println!("{t}");
            }
        }
    }
}
