//! Client configuration (`config.toml` in the MistARCs home directory).
//!
//! ```toml
//! [defaults]
//! k = 2                       # fragments needed to read a file (default: half of the nodes)
//! nodes = ["disk1", "s3a"]    # nodes used when `put` gets no --nodes (default: all)
//! segment_size = 4194304
//!
//! [nodes.disk1]
//! kind = "local"
//! path = "D:/mistarcs/disk1"
//!
//! [nodes.tg]
//! kind = "telegram"
//! token = "env:MISTARCS_TG_TOKEN"   # read from an environment variable
//! #                                 # (or "ask" to be prompted at runtime)
//! chat_id = "-1001234567890"
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;
use serde::Deserialize;

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub db: DbConfig,
    #[serde(default)]
    pub proxy: ProxySection,
    #[serde(default)]
    pub dev: DevConfig,
    #[serde(default)]
    pub plugins: PluginsSection,
    #[serde(default)]
    pub nodes: BTreeMap<String, toml::Table>,
}

/// Plugins (see ARCHITECTURE.md). Official plugins (installed with the
/// program) load automatically; the user's own plugins load once activated.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct PluginsSection {
    /// File names of the user's own plugins that the user activated.
    #[serde(default)]
    pub activated: Vec<String>,
    /// The user's own plugin directory (default: `plugins` in the MistARCs
    /// home; the variable MISTARCS_PLUGINS_DIR overrides both).
    pub dir: Option<String>,
}

/// SOCKS5 proxy (e.g. Tor) for all network connections: plugins connect only
/// through the program's transport layer, which applies it.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct ProxySection {
    /// SOCKS5 address, e.g. "127.0.0.1:9050".
    pub socks5: Option<String>,
    /// Shortcut: use Tor's default SOCKS5 at 127.0.0.1:9050.
    pub tor: Option<bool>,
    /// Separate Tor circuit per node (default true).
    pub stream_isolation: Option<bool>,
}

/// Settings for development and testing only.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct DevConfig {
    /// allow consumer and experimental node kinds in the team edition
    pub allow_any_storage_class: Option<bool>,
}

/// The wandering remote database.
#[derive(Debug, Default, Clone, Deserialize)]
pub struct DbConfig {
    /// nodes the database may move between (must support listing)
    pub nodes: Option<Vec<String>>,
    /// nodes per database version (default 4)
    pub n: Option<usize>,
    /// fragments needed to read it (default: half of n)
    pub k: Option<usize>,
    /// work without local vault/catalog: everything comes from the remote database
    pub remote: Option<bool>,
    /// privacy mode with a stick: where the database stays between
    /// sessions, "stick" (the only copy: a dead man's switch) or "storages"
    /// (`db store` when you finish); chosen at `db new`
    pub keep: Option<String>,
    /// local mode: write the database (vault + catalog) to the storages
    /// after every change (default true; false keeps it on this computer
    /// only, then vault.json is the only way back)
    pub mirror: Option<bool>,
    /// second part of the database password: "codeword" (default) or
    /// "yubikey" (switch with `mistarcs db factor`)
    pub factor: Option<String>,
    /// YubiKey slot for the challenge-response (default 2)
    pub yubikey_slot: Option<u8>,
    /// unlock aid on this PC: "tpm" (the second factor sealed by the TPM;
    /// `mistarcs db unlock`)
    pub unlock: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Defaults {
    pub k: Option<usize>,
    pub nodes: Option<Vec<String>>,
    pub segment_size: Option<usize>,
    /// RAM for uploads and downloads: "auto" (half of the free memory) or a size like "2GB"
    pub max_ram: Option<String>,
    /// files with at least this many segments start with a speed test
    pub probe_min_segments: Option<usize>,
    /// a node this many times slower than needed is skipped
    pub slow_factor: Option<f64>,
    /// nodes per file when `put` gets no --nodes (default: all nodes)
    pub n: Option<usize>,
    /// worker processes for the work on file plaintext, each with a locked
    /// arena: 0 = none; default: in privacy mode cores - 1 (2 to 4),
    /// otherwise none
    pub workers: Option<usize>,
    /// Operating mode: "privacy", "single" (default), "team" or "enterprise".
    pub mode: Option<String>,
    /// Deprecated alias for mode: "team" maps to the team mode.
    pub edition: Option<String>,
}

/// The four operating modes of the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Maximum protection: remote-only (no local vault/catalog), nothing persisted.
    Privacy,
    /// Single user with a local vault and catalog (default).
    Single,
    /// Team server, professional storage only.
    Team,
    /// Like team, plus stricter governance (audit, emergency keys — planned).
    Enterprise,
}

impl Mode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "privacy" => Ok(Self::Privacy),
            "single" => Ok(Self::Single),
            "team" => Ok(Self::Team),
            "enterprise" => Ok(Self::Enterprise),
            other => bail!("unknown mode '{other}' (privacy, single, team, enterprise)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Privacy => "privacy",
            Self::Single => "single",
            Self::Team => "team",
            Self::Enterprise => "enterprise",
        }
    }

    /// Only professional storage kinds are allowed.
    pub fn professional_only(self) -> bool {
        matches!(self, Self::Team | Self::Enterprise)
    }

    /// Nothing is stored locally; vault and catalog live in the remote database.
    pub fn remote_only(self) -> bool {
        self == Self::Privacy
    }
}

pub use mistarcs_backends::parse_size;

/// RAM budget for downloads in bytes.
pub fn ram_budget(setting: Option<&str>) -> Result<usize> {
    match setting.map(str::trim) {
        None | Some("auto") => {
            let mut sys = sysinfo::System::new().context("cannot read system memory")?;
            sys.refresh_memory();
            let free = sys.available_memory();
            // half of the free memory, keep at least 1 GiB for the system
            let budget = (free / 2).min(free.saturating_sub(1024 * 1024 * 1024));
            Ok(budget.max(64 * 1024 * 1024) as usize)
        }
        Some(v) => Ok(parse_size(v)? as usize),
    }
}


/// The configured nodes: from the encrypted node file (`nodes.vault`), or in
/// remote mode from `[nodes]` in config.toml. Each node is a table with its
/// `kind` and its options.
#[derive(Debug, Default, Clone)]
pub struct NodeSet {
    pub nodes: BTreeMap<String, toml::Table>,
}

impl NodeSet {
    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.nodes.keys()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.nodes.contains_key(name)
    }

    /// Jurisdiction configured for a node (option `jurisdiction`).
    pub fn jurisdiction(&self, name: &str) -> Option<String> {
        self.nodes.get(name)?.get("jurisdiction")?.as_str().map(|s| s.trim().to_ascii_uppercase())
    }

    /// Best-effort, offline guess of a node's jurisdiction from its endpoint,
    /// used only when none is set manually. See `backends::jurisdiction`.
    pub fn jurisdiction_auto(&self, name: &str) -> Option<mistarcs_backends::jurisdiction::Detected> {
        let nc = self.node(name).ok()?;
        mistarcs_backends::jurisdiction::detect(&nc.kind, &nc.options)
    }

    /// Effective jurisdiction and whether it was guessed: manual `jurisdiction`
    /// first, else the offline guess.
    pub fn jurisdiction_effective(&self, name: &str) -> Option<(String, bool)> {
        if let Some(j) = self.jurisdiction(name) {
            return Some((j, false));
        }
        self.jurisdiction_auto(name).map(|d| (d.code, true))
    }

    /// The provider running a node: option `provider`, else guessed from
    /// its kind and endpoint (see `backends::provider`).
    pub fn provider(&self, name: &str) -> Option<String> {
        let nc = self.node(name).ok()?;
        Some(mistarcs_backends::provider::detect(&nc.kind, &nc.options))
    }

    /// Failure domain of a node (option `site`): storages on the same server
    /// or at the same provider share one, so they can fail together.
    pub fn site(&self, name: &str) -> Option<String> {
        self.nodes.get(name)?.get("site")?.as_str().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
    }

    /// Placement weight configured for a node (option `weight`): its relative
    /// share of fragments in weighted placement. Accepts a float or integer.
    pub fn weight(&self, name: &str) -> Option<f64> {
        let v = self.nodes.get(name)?.get("weight")?;
        v.as_float().or_else(|| v.as_integer().map(|i| i as f64)).filter(|w| *w > 0.0)
    }

    pub fn node(&self, name: &str) -> Result<NodeConfig> {
        let table = self.nodes.get(name).with_context(|| format!("node '{name}' is not configured"))?;
        let kind = table.get("kind").and_then(|v| v.as_str()).with_context(|| format!("node '{name}' has no kind"))?;
        let mut options = BTreeMap::new();
        for (k, v) in table {
            if k == "kind" {
                continue;
            }
            let value = match v {
                toml::Value::String(s) => s.clone(),
                toml::Value::Integer(i) => i.to_string(),
                toml::Value::Boolean(b) => b.to_string(),
                toml::Value::Float(f) => f.to_string(),
                _ => bail!("node '{name}': option '{k}' must be a string, number or boolean"),
            };
            options.insert(k.clone(), value);
        }
        Ok(NodeConfig { kind: kind.to_string(), options })
    }

    /// Adds or replaces a node.
    pub fn set(&mut self, name: &str, kind: &str, options: &[(String, String)]) {
        let mut t = toml::Table::new();
        t.insert("kind".into(), toml::Value::String(kind.into()));
        for (k, v) in options {
            t.insert(k.clone(), toml::Value::String(v.clone()));
        }
        self.nodes.insert(name.to_string(), t);
    }

    /// The nodes as `[nodes]` TOML.
    pub fn to_toml(&self) -> Result<String> {
        let mut root = toml::Table::new();
        root.insert("nodes".into(), toml::Value::Table(self.nodes.iter().map(|(k, v)| (k.clone(), toml::Value::Table(v.clone()))).collect()));
        Ok(toml::to_string(&root)?)
    }

    /// The `[nodes]` of a TOML text.
    pub fn from_toml(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Only {
            #[serde(default)]
            nodes: BTreeMap<String, toml::Table>,
        }
        let only: Only = toml::from_str(text).context("not valid TOML")?;
        let set = Self { nodes: only.nodes };
        for name in set.names() {
            set.node(name)?;
        }
        Ok(set)
    }
}

const NODE_FILE_AAD: &[u8] = b"MistARCs nodes v1";
/// The node file of privacy and remote mode (key from password + second factor).
pub const PRIVATE_NODE_FILE_AAD: &[u8] = b"MistARCs private node file v1";

/// The encrypted node file: the nodes as TOML, sealed with the vault's
/// secrets key (XChaCha20-Poly1305). A missing file is an empty set.
pub fn load_node_file(path: &Path, key: &mistarcs_core::crypto::SecretKey) -> Result<NodeSet> {
    load_node_file_with(path, key, NODE_FILE_AAD)
}

/// Writes the encrypted node file (through a temporary file).
pub fn save_node_file(path: &Path, key: &mistarcs_core::crypto::SecretKey, set: &NodeSet) -> Result<()> {
    save_node_file_with(path, key, NODE_FILE_AAD, set)
}

/// A node file sealed for `aad`; a missing file is an empty set.
pub fn load_node_file_with(path: &Path, key: &mistarcs_core::crypto::SecretKey, aad: &[u8]) -> Result<NodeSet> {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(NodeSet::default()),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let plain = zeroize::Zeroizing::new(
        mistarcs_core::crypto::open_blob(key, aad, &blob).with_context(|| format!("cannot decrypt {name} (wrong password or second factor, or another vault?)"))?,
    );
    NodeSet::from_toml(std::str::from_utf8(&plain).with_context(|| format!("{name} is damaged"))?).with_context(|| format!("{name} is damaged"))
}

/// Writes a node file sealed for `aad` (through a temporary file).
pub fn save_node_file_with(path: &Path, key: &mistarcs_core::crypto::SecretKey, aad: &[u8], set: &NodeSet) -> Result<()> {
    let plain = zeroize::Zeroizing::new(set.to_toml()?);
    let blob = mistarcs_core::crypto::seal_blob(key, aad, plain.as_bytes())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("vault.tmp");
    std::fs::write(&tmp, blob).with_context(|| format!("cannot write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

/// The stick file of privacy mode (the node file given with `--nodes-file`):
/// the nodes and, while the user works, the database (its JSON). Sealed like
/// the node file, with the key from password + second factor.
#[derive(Default, Clone)]
pub struct StickFile {
    pub nodes: NodeSet,
    /// privacy mode's settings ([db] nodes/n/k, [defaults], [proxy]): kept
    /// here instead of in config.toml, where they would lie in plain text
    pub settings: Option<toml::Table>,
    /// the database as JSON (`RemoteDb`); `None` while it is stored on the
    /// storages, or before one exists
    pub database: Option<Zeroizing<String>>,
    /// where this file's slot lies, and the other slot as it is (another
    /// database's, or random): kept when only this slot is written
    pub place: Option<Place>,
}

/// The two halves of a stick file: which one this key opened, and the other
/// one's bytes.
#[derive(Clone)]
pub struct Place {
    own: usize,
    other: Vec<u8>,
}

impl StickFile {
    fn to_text(&self) -> Result<Zeroizing<String>> {
        let mut root = toml::Table::new();
        root.insert("nodes".into(), toml::Value::Table(self.nodes.nodes.iter().map(|(k, v)| (k.clone(), toml::Value::Table(v.clone()))).collect()));
        if let Some(settings) = self.settings.as_ref().filter(|t| !t.is_empty()) {
            root.insert("settings".into(), toml::Value::Table(settings.clone()));
        }
        if let Some(db) = &self.database {
            root.insert("database".into(), toml::Value::String(db.to_string()));
        }
        Ok(Zeroizing::new(toml::to_string(&root)?))
    }

    fn from_text(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Raw {
            #[serde(default)]
            nodes: BTreeMap<String, toml::Table>,
            #[serde(default)]
            database: Option<String>,
            #[serde(default)]
            settings: Option<toml::Table>,
        }
        let raw: Raw = toml::from_str(text).context("not valid TOML")?;
        let nodes = NodeSet { nodes: raw.nodes };
        for name in nodes.names() {
            nodes.node(name)?;
        }
        if let Some(t) = &raw.settings {
            StickSettings::parse(t)?;
        }
        Ok(Self { nodes, settings: raw.settings, database: raw.database.map(Zeroizing::new), place: None })
    }
}

/// The settings a stick file can keep: what privacy mode needs beyond the
/// second factor (which must be known before the file opens).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StickSettings {
    #[serde(default)]
    db: DbConfig,
    #[serde(default)]
    defaults: Defaults,
    #[serde(default)]
    proxy: ProxySection,
}

/// Keys `db config` accepts, with their kind of value.
pub const STICK_KEYS: &[(&str, &str)] = &[
    ("db.nodes", "list"),
    ("db.n", "number"),
    ("db.k", "number"),
    ("db.keep", "text"),
    ("defaults.n", "number"),
    ("defaults.k", "number"),
    ("defaults.nodes", "list"),
    ("defaults.segment_size", "size"),
    ("defaults.max_ram", "text"),
    ("defaults.probe_min_segments", "number"),
    ("defaults.slow_factor", "decimal"),
    ("defaults.workers", "number"),
    ("proxy.tor", "bool"),
    ("proxy.socks5", "text"),
    ("proxy.stream_isolation", "bool"),
];

impl StickSettings {
    fn parse(t: &toml::Table) -> Result<Self> {
        let s: Self = toml::Value::Table(t.clone()).try_into().context("the stick file's settings are damaged")?;
        ensure!(
            s.db.factor.is_none() && s.db.yubikey_slot.is_none() && s.db.unlock.is_none() && s.db.remote.is_none(),
            "the stick file's settings may not hold the second factor"
        );
        ensure!(s.defaults.mode.is_none() && s.defaults.edition.is_none(), "the stick file's settings may not hold the mode");
        ensure!(
            matches!(s.db.keep.as_deref(), None | Some("stick" | "storages")),
            "db.keep is \"stick\" or \"storages\""
        );
        Ok(s)
    }
}

impl Config {
    /// This configuration with a stick file's settings over it: privacy mode
    /// keeps [db] nodes/n/k, [defaults] and [proxy] in the encrypted stick
    /// file; mode and second factor stay in config.toml.
    pub fn with_stick_settings(&self, settings: &toml::Table) -> Result<Config> {
        let s = StickSettings::parse(settings)?;
        let mut c = self.clone();
        macro_rules! over {
            ($($dst:expr => $src:expr),* $(,)?) => { $( if $src.is_some() { $dst = $src.clone(); } )* };
        }
        over!(
            c.db.nodes => s.db.nodes, c.db.n => s.db.n, c.db.k => s.db.k, c.db.keep => s.db.keep,
            c.defaults.n => s.defaults.n, c.defaults.k => s.defaults.k, c.defaults.nodes => s.defaults.nodes,
            c.defaults.segment_size => s.defaults.segment_size, c.defaults.max_ram => s.defaults.max_ram,
            c.defaults.probe_min_segments => s.defaults.probe_min_segments, c.defaults.slow_factor => s.defaults.slow_factor,
            c.defaults.workers => s.defaults.workers,
            c.proxy.tor => s.proxy.tor, c.proxy.socks5 => s.proxy.socks5, c.proxy.stream_isolation => s.proxy.stream_isolation,
        );
        Ok(c)
    }

    /// The settings of this configuration a stick file can keep (`db config
    /// --import`), and the keys found.
    pub fn stick_settings(&self) -> (toml::Table, Vec<&'static str>) {
        let mut t = toml::Table::new();
        let mut found = Vec::new();
        let list = |v: &Vec<String>| toml::Value::Array(v.iter().map(|s| toml::Value::String(s.clone())).collect());
        let mut put = |key: &'static str, v: Option<toml::Value>| {
            if let Some(v) = v {
                let (section, name) = key.split_once('.').expect("section.key");
                t.entry(section).or_insert_with(|| toml::Value::Table(toml::Table::new())).as_table_mut().expect("a table").insert(name.into(), v);
                found.push(key);
            }
        };
        put("db.nodes", self.db.nodes.as_ref().map(list));
        put("db.n", self.db.n.map(|v| toml::Value::Integer(v as i64)));
        put("db.k", self.db.k.map(|v| toml::Value::Integer(v as i64)));
        put("db.keep", self.db.keep.clone().map(toml::Value::String));
        put("defaults.n", self.defaults.n.map(|v| toml::Value::Integer(v as i64)));
        put("defaults.k", self.defaults.k.map(|v| toml::Value::Integer(v as i64)));
        put("defaults.nodes", self.defaults.nodes.as_ref().map(list));
        put("defaults.segment_size", self.defaults.segment_size.map(|v| toml::Value::Integer(v as i64)));
        put("defaults.max_ram", self.defaults.max_ram.clone().map(toml::Value::String));
        put("defaults.probe_min_segments", self.defaults.probe_min_segments.map(|v| toml::Value::Integer(v as i64)));
        put("defaults.slow_factor", self.defaults.slow_factor.map(toml::Value::Float));
        put("defaults.workers", self.defaults.workers.map(|v| toml::Value::Integer(v as i64)));
        put("proxy.tor", self.proxy.tor.map(toml::Value::Boolean));
        put("proxy.socks5", self.proxy.socks5.clone().map(toml::Value::String));
        put("proxy.stream_isolation", self.proxy.stream_isolation.map(toml::Value::Boolean));
        (t, found)
    }
}

/// Sets one key of a stick file's settings (`db config key=value`); an empty
/// value removes it.
pub fn set_stick_setting(settings: &mut toml::Table, key: &str, value: &str) -> Result<()> {
    let Some((_, kind)) = STICK_KEYS.iter().find(|(k, _)| *k == key) else {
        let keys: Vec<&str> = STICK_KEYS.iter().map(|(k, _)| *k).collect();
        bail!("'{key}' is not kept in the stick file (keys: {}); mode and second factor stay in config.toml", keys.join(", "));
    };
    let (section, name) = key.split_once('.').expect("section.key");
    let value = value.trim();
    let table = settings.entry(section).or_insert_with(|| toml::Value::Table(toml::Table::new())).as_table_mut().context("damaged settings")?;
    if value.is_empty() {
        table.remove(name);
        if table.is_empty() {
            settings.remove(section);
        }
        return Ok(());
    }
    let v = match *kind {
        "list" => toml::Value::Array(value.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| toml::Value::String(s.into())).collect()),
        "number" => toml::Value::Integer(value.parse::<u32>().with_context(|| format!("{key} is a whole number"))?.into()),
        "size" => toml::Value::Integer(i64::try_from(parse_size(value)?).context("too large")?),
        "decimal" => toml::Value::Float(value.parse().with_context(|| format!("{key} is a number"))?),
        "bool" => toml::Value::Boolean(match value {
            "true" | "on" | "yes" => true,
            "false" | "off" | "no" => false,
            _ => bail!("{key} is true or false"),
        }),
        _ => toml::Value::String(value.into()),
    };
    table.insert(name.into(), v);
    StickSettings::parse(settings)?;
    Ok(())
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// A stick file is two halves of equal size, one slot each: an encrypted
/// blob padded to a power of two (at least `SLOT_MIN`), then random bytes.
/// A half that holds no database is random throughout. Nothing tells how
/// many databases a file holds or which half is which.
const SLOT_MIN: usize = 64 * 1024;

fn slot_sizes(half: usize) -> impl Iterator<Item = usize> {
    std::iter::successors(Some(SLOT_MIN), |s| s.checked_mul(2)).take_while(move |s| *s <= half)
}

/// The text sealed into a blob of a power-of-two size: length, text, zeros.
fn seal_slot(key: &mistarcs_core::crypto::SecretKey, aad: &[u8], text: &[u8]) -> Result<Vec<u8>> {
    let overhead = mistarcs_core::crypto::NONCE_LEN + mistarcs_core::crypto::TAG_LEN + 8;
    let size = std::iter::successors(Some(SLOT_MIN), |s| s.checked_mul(2)).find(|s| *s >= text.len() + overhead).context("the stick file is too large")?;
    let mut plain = Zeroizing::new(Vec::with_capacity(size - overhead + 8));
    plain.extend_from_slice(&(text.len() as u64).to_le_bytes());
    plain.extend_from_slice(text);
    plain.resize(size - mistarcs_core::crypto::NONCE_LEN - mistarcs_core::crypto::TAG_LEN, 0);
    mistarcs_core::crypto::seal_blob(key, aad, &plain)
}

/// The text of the slot in `half` this key opens, if any.
fn open_slot(key: &mistarcs_core::crypto::SecretKey, aad: &[u8], half: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    for size in slot_sizes(half.len()) {
        if let Ok(plain) = mistarcs_core::crypto::open_blob(key, aad, &half[..size]) {
            let len = u64::from_le_bytes(plain.get(..8)?.try_into().ok()?) as usize;
            return Some(Zeroizing::new(plain.get(8..8 + len)?.to_vec()));
        }
    }
    None
}

fn padded(mut bytes: Vec<u8>, to: usize) -> Vec<u8> {
    if bytes.len() < to {
        bytes.extend_from_slice(&mistarcs_core::crypto::random_bytes_vec(to - bytes.len()));
    }
    bytes
}

/// Opens a stick file's bytes with a key: its text and where it lies. A
/// stick file of before (one blob, no slots) is read too.
fn open_stick_bytes(bytes: &[u8], key: &mistarcs_core::crypto::SecretKey, aad: &[u8]) -> Option<(Zeroizing<Vec<u8>>, Option<Place>)> {
    if let Ok(plain) = mistarcs_core::crypto::open_blob(key, aad, bytes) {
        return Some((Zeroizing::new(plain), None));
    }
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let half = bytes.len() / 2;
    for own in 0..2 {
        if let Some(text) = open_slot(key, aad, &bytes[own * half..(own + 1) * half]) {
            let other = bytes[(1 - own) * half..(2 - own) * half].to_vec();
            return Some((text, Some(Place { own, other })));
        }
    }
    None
}

fn open_stick(path: &Path, key: &mistarcs_core::crypto::SecretKey, aad: &[u8]) -> Result<Option<StickFile>> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (plain, place) = open_stick_bytes(&bytes, key, aad).with_context(|| format!("cannot decrypt {name} (wrong password or second factor, or another vault?)"))?;
    let text = std::str::from_utf8(&plain).with_context(|| format!("{name} is damaged"))?;
    let mut file = StickFile::from_text(text).with_context(|| format!("{name} is damaged"))?;
    file.place = place;
    Ok(Some(file))
}

/// Reads the stick file. A write that was interrupted leaves `<file>.new`
/// (complete, newer) or `<file>.prev` (the generation before): the newest
/// that opens is taken, and the second value says so. A missing file is an
/// empty one.
pub fn load_stick(path: &Path, key: &mistarcs_core::crypto::SecretKey, aad: &[u8]) -> Result<(StickFile, Option<String>)> {
    let (new, prev) = (sibling(path, ".new"), sibling(path, ".prev"));
    if new.exists()
        && let Ok(Some(f)) = open_stick(&new, key, aad)
    {
        return Ok((f, Some(format!("{} was not finished; its new version is used", path.display()))));
    }
    match open_stick(path, key, aad) {
        Ok(Some(f)) => Ok((f, None)),
        Ok(None) if !prev.exists() => Ok((StickFile::default(), None)),
        result => match open_stick(&prev, key, aad) {
            Ok(Some(f)) => Ok((f, Some(format!("{} is missing or damaged; its previous version is used", path.display())))),
            _ => result.map(|f| (f.unwrap_or_default(), None)),
        },
    }
}

/// Writes the stick file so that an interruption never destroys it: the new
/// version goes to `<file>.new` and is flushed, the old one becomes
/// `<file>.prev`, the new one takes its place and is read back; only then is
/// `<file>.prev` overwritten with random bytes and deleted, so no older
/// version (with keys of files removed meanwhile) stays behind. On flash
/// memory overwriting is best effort; what may remain is encrypted.
pub fn save_stick(path: &Path, key: &mistarcs_core::crypto::SecretKey, aad: &[u8], file: &StickFile) -> Result<()> {
    let text = file.to_text()?;
    let own = seal_slot(key, aad, text.as_bytes())?;
    // the other half stays as it is (another database's, or random)
    let (index, other) = match &file.place {
        Some(p) => (p.own, p.other.clone()),
        None => (usize::from(mistarcs_core::crypto::random_bytes::<1>()[0] & 1), Vec::new()),
    };
    let half = own.len().max(other.len());
    let mut halves = [padded(own, half), padded(other, half)];
    if index == 1 {
        halves.swap(0, 1);
    }
    write_stick(path, &halves.concat(), &[(key, text.as_bytes())], aad)
}

/// Writes both slots afresh: this database's and another one's (the real
/// database keeps its decoy's slot up to date), in a random order.
pub fn save_stick_pair(path: &Path, aad: &[u8], a: (&mistarcs_core::crypto::SecretKey, &StickFile), b: (&mistarcs_core::crypto::SecretKey, &StickFile)) -> Result<()> {
    let (ta, tb) = (a.1.to_text()?, b.1.to_text()?);
    let (sa, sb) = (seal_slot(a.0, aad, ta.as_bytes())?, seal_slot(b.0, aad, tb.as_bytes())?);
    let half = sa.len().max(sb.len());
    let mut halves = [padded(sa, half), padded(sb, half)];
    if mistarcs_core::crypto::random_bytes::<1>()[0] & 1 == 1 {
        halves.swap(0, 1);
    }
    write_stick(path, &halves.concat(), &[(a.0, ta.as_bytes()), (b.0, tb.as_bytes())], aad)
}

/// Writes the stick file so that an interruption never destroys it: the new
/// version goes to `<file>.new` and is flushed, the old one becomes
/// `<file>.prev`, the new one takes its place and is read back (every slot
/// in `check` must open to its text); only then is `<file>.prev` overwritten
/// with random bytes and deleted, so no older version (with keys of files
/// removed meanwhile) stays behind. On flash memory overwriting is best
/// effort; what may remain is encrypted.
fn write_stick(path: &Path, bytes: &[u8], check: &[(&mistarcs_core::crypto::SecretKey, &[u8])], aad: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        std::fs::create_dir_all(dir)?;
    }
    let (new, prev) = (sibling(path, ".new"), sibling(path, ".prev"));
    {
        let mut f = std::fs::File::create(&new).with_context(|| format!("cannot write {}", new.display()))?;
        f.write_all(bytes).with_context(|| format!("cannot write {}", new.display()))?;
        f.sync_all().with_context(|| format!("cannot write {}", new.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600))?;
    }
    if prev.exists() {
        wipe(&prev)?;
    }
    if path.exists() {
        std::fs::rename(path, &prev).with_context(|| format!("cannot write {}", path.display()))?;
    }
    std::fs::rename(&new, path).with_context(|| format!("cannot write {}", path.display()))?;
    // read back before the previous version goes
    let back = std::fs::read(path).with_context(|| format!("cannot read {} back", path.display()))?;
    for (key, text) in check {
        let ok = open_stick_bytes(&back, key, aad).is_some_and(|(t, _)| t.as_slice() == *text);
        ensure!(ok, "{} does not read back correctly; the previous version is kept as {}", path.display(), prev.display());
    }
    if prev.exists() {
        wipe(&prev)?;
    }
    Ok(())
}

/// Overwrites a file with random bytes of the same length, flushes, deletes it.
fn wipe(path: &Path) -> Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(path).map(|m| m.len() as usize).unwrap_or(0);
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path).with_context(|| format!("cannot overwrite {}", path.display()))?;
        f.write_all(&mistarcs_core::crypto::random_bytes_vec(len))?;
        f.sync_all()?;
    }
    std::fs::remove_file(path).with_context(|| format!("cannot delete {}", path.display()))
}

pub struct NodeConfig {
    pub kind: String,
    pub options: BTreeMap<String, String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        toml::from_str(&raw).with_context(|| format!("invalid configuration {}", path.display()))
    }

    /// The nodes of config.toml (`[nodes]`): used in remote mode, where no
    /// local vault can open the encrypted node file.
    pub fn node_set(&self) -> NodeSet {
        NodeSet { nodes: self.nodes.clone() }
    }
}

/// System-wide policy, deployed by an administrator (GPO, Intune, Ansible,
/// Puppet, Landscape, a package …). It overrides the user configuration and
/// cannot be changed by the user, because the file is only writable by an
/// administrator / root.
///
/// Location: `%ProgramData%\MistARCs\policy.toml` on Windows,
/// `/etc/mistarcs/policy.toml` on Linux. (A registry-based source on Windows
/// can be added later; a file is enough and every deployment tool can place it.)
#[derive(Debug, Default, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub policy: PolicyRules,
    /// true if a policy file was actually present.
    #[serde(skip)]
    pub present: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct PolicyRules {
    /// Force an operating mode; the user cannot choose another.
    pub mode: Option<String>,
    /// Force professional-only storage regardless of mode.
    pub require_professional_storage: Option<bool>,
    /// Disable the development storage-class override.
    pub forbid_dev_override: Option<bool>,
    /// Force the RAM budget for uploads and downloads.
    pub max_ram: Option<String>,
    /// Shown to the user so they know who manages the policy.
    pub note: Option<String>,
}

impl Policy {
    pub fn system_path() -> PathBuf {
        if cfg!(windows) {
            let base = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:/ProgramData"));
            base.join("MistARCs").join("policy.toml")
        } else {
            PathBuf::from("/etc/mistarcs/policy.toml")
        }
    }

    /// Loads the system policy, or `--policy <file>` for testing.
    pub fn load(override_path: Option<&Path>) -> Result<Self> {
        let path = override_path.map(PathBuf::from).unwrap_or_else(Self::system_path);
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path).with_context(|| format!("cannot read policy {}", path.display()))?;
        let mut p: Self = toml::from_str(&raw).with_context(|| format!("invalid policy {}", path.display()))?;
        p.present = true;
        Ok(p)
    }

    pub fn is_active(&self) -> bool {
        self.present
    }
}

/// Default home: `%APPDATA%\MistARCs` on Windows, `~/.config/mistarcs` on Linux.
pub fn default_home() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    if cfg!(windows) { base.join("MistARCs") } else { base.join("mistarcs") }
}

/// Where the home directory came from (for messages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeSource {
    Flag,
    Env,
    Portable,
    Default,
}

impl HomeSource {
    pub fn describe(self) -> &'static str {
        match self {
            HomeSource::Flag => "given with --home",
            HomeSource::Env => "from MISTARCS_HOME",
            HomeSource::Portable => "the portable home next to the program",
            HomeSource::Default => "the default home",
        }
    }
}

/// A folder `home` next to the program: a portable installation (USB stick).
pub fn portable_home() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(|d| d.join("home"))
}

/// The home directory and where it came from: `--home`, then
/// MISTARCS_HOME, then a folder `home` next to the program, then the
/// system default.
pub fn resolve_home(given: Option<PathBuf>) -> (PathBuf, HomeSource) {
    if let Some(h) = given {
        let from_env = std::env::var_os("MISTARCS_HOME").is_some_and(|e| e == h.as_os_str());
        return (h, if from_env { HomeSource::Env } else { HomeSource::Flag });
    }
    match portable_home().filter(|p| p.is_dir()) {
        Some(p) => (p, HomeSource::Portable),
        None => (default_home(), HomeSource::Default),
    }
}

/// Adds or replaces a node in the configuration file, keeping comments.
pub fn write_node(path: &Path, name: &str, kind: &str, options: &[(String, String)]) -> Result<()> {
    let raw = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    let mut doc: toml_edit::DocumentMut = raw.parse().context("cannot parse configuration")?;
    if doc.get("nodes").is_none() {
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        doc["nodes"] = toml_edit::Item::Table(t);
    }
    let mut node = toml_edit::Table::new();
    node["kind"] = toml_edit::value(kind);
    for (k, v) in options {
        node[k.as_str()] = toml_edit::value(v.as_str());
    }
    doc["nodes"][name] = toml_edit::Item::Table(node);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, doc.to_string())?;
    Ok(())
}

/// Adds (or with `on = false` removes) a user plugin's file name in
/// `[plugins] activated`. Returns false if nothing changed.
pub fn set_plugin_active(path: &Path, file_name: &str, on: bool) -> Result<bool> {
    let raw = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    let mut doc: toml_edit::DocumentMut = raw.parse().context("cannot parse configuration")?;
    if doc.get("plugins").is_none() {
        doc["plugins"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let plugins = doc["plugins"].as_table_like_mut().context("[plugins] is not a table")?;
    if plugins.get("activated").is_none() {
        plugins.insert("activated", toml_edit::value(toml_edit::Array::new()));
    }
    let list = plugins.get_mut("activated").and_then(|i| i.as_array_mut()).context("[plugins] activated is not a list")?;
    let pos = list.iter().position(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(file_name)));
    match (on, pos) {
        (true, Some(_)) | (false, None) => return Ok(false),
        (true, None) => list.push(file_name),
        (false, Some(i)) => {
            list.remove(i);
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, doc.to_string())?;
    Ok(true)
}

/// Sets `[db] factor` (and `yubikey_slot`), keeping comments.
pub fn set_db_factor(path: &Path, factor: &str, slot: Option<u8>) -> Result<()> {
    let raw = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    let mut doc: toml_edit::DocumentMut = raw.parse().context("cannot parse configuration")?;
    if doc.get("db").is_none() {
        doc["db"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let db = doc["db"].as_table_like_mut().context("[db] is not a table")?;
    db.insert("factor", toml_edit::value(factor));
    match slot {
        Some(s) => {
            db.insert("yubikey_slot", toml_edit::value(s as i64));
        }
        None => {
            db.remove("yubikey_slot");
        }
    }
    std::fs::write(path, doc.to_string())?;
    Ok(())
}

/// Sets or removes `[db] unlock`, keeping comments.
pub fn set_db_unlock(path: &Path, unlock: Option<&str>) -> Result<()> {
    let raw = if path.exists() { std::fs::read_to_string(path)? } else { String::new() };
    let mut doc: toml_edit::DocumentMut = raw.parse().context("cannot parse configuration")?;
    if doc.get("db").is_none() {
        doc["db"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    let db = doc["db"].as_table_like_mut().context("[db] is not a table")?;
    match unlock {
        Some(u) => {
            db.insert("unlock", toml_edit::value(u));
        }
        None => {
            db.remove("unlock");
        }
    }
    std::fs::write(path, doc.to_string())?;
    Ok(())
}


pub const SAMPLE: &str = r#"# MistARCs client configuration
#
# The storage nodes are not in this file: `mistarcs account add <kind>` and
# `mistarcs node add` keep them encrypted in nodes.vault next to it, their
# secrets in secrets.vault. Only remote mode (no local vault) reads [nodes]
# from here, as in the examples at the end.

[defaults]
# mode = "single"  # privacy | single | team | enterprise
#                  #   privacy:    remote-only, nothing stored locally
#                  #   single:     local vault + catalog (default)
#                  #   team/enterprise: professional storage only (S3, FTP, WebDAV, local/NAS)
# k = 2            # fragments needed to read a file (default: half of the nodes)
# nodes = []       # nodes used by `put` without --nodes (default: all nodes)
# max_ram = "auto" # RAM for uploads and downloads: "auto" = half of the free memory, or e.g. "2GB"
# probe_min_segments = 10   # files with at least this many segments start with a speed test
# slow_factor = 3.0         # skip nodes this many times slower than needed
# workers = 3               # processes with locked memory for file plaintext
#                           #   (privacy mode: cores - 1, 2 to 4; 0 = none;
#                           #   other modes: none unless set)

# n = 4                     # nodes per file when put gets no --nodes (default: all)

# The database (catalog + master key) on your storages, found with the
# master password + second factor; see `mistarcs db --help`. In local mode
# it is written there after every change, so a new computer gets everything
# back with your accounts, the password and the second factor.
[db]
# nodes = ["alpha", "beta", "gamma", "delta", "epsilon"]   # default: every node that can list
# n = 4
# k = 2
# mirror = true             # false: keep the database on this computer only
#                           #   (then vault.json is the only way back)
# remote = false            # true: no local vault/catalog at all

# Plugins: official plugins (installed with MistARCs, e.g. by its apt
# packages) load automatically. Your own plugins go into your plugin folder
# (default: `plugins` in the MistARCs home) and load once you activate them
# with `mistarcs plugins activate <file>` — at your own risk.
# [plugins]
# dir = "D:/mistarcs/plugins"   # optional; MISTARCS_PLUGINS_DIR overrides
# activated = ["storage_mine.dll"]

# SOCKS5 proxy (e.g. Tor) for all network nodes except ftp (which cannot be
# routed and connects directly). Names are resolved by the proxy; if the proxy
# is down, routed nodes fail instead of falling back to a direct connection.
# In Tails Tor is used without this section (tor = false switches it off).
# [proxy]
# tor = true                # shortcut for socks5 = "127.0.0.1:9050"
# socks5 = "127.0.0.1:9050"
# stream_isolation = true   # separate Tor circuit per node

# Development and testing only: allow consumer/experimental node kinds in the
# team edition (also: environment variable MISTARCS_DEV_ALLOW_ANY_STORAGE=1)
# [dev]
# allow_any_storage_class = true

# Options for every node kind (node add --opt name=value):
#   max_concurrency = 4     # parallel streams the node accepts
#   throttle_kbps = 1024    # artificial bandwidth limit (testing)
#   jurisdiction = "DE"     # legal jurisdiction (company seat), used for placement
#                           # (if unset, guessed offline from region/host; a
#                           #  guess shows as "DE?" in `node list` — set to confirm)
#   data_location = "DE"    # where the data is stored, informational
#   weight = 3              # relative share of fragments in weighted placement
#                           # (put --shards); default: measured speed, else 1
#   transform = "video"     # experimental: store every fragment as a video with
#                           # sound (<key>.avi) whose picture and sound carry it;
#                           # for storage that keeps files unchanged. Can be
#                           # switched on or off any time: reading is automatic

# Remote mode only: nodes in this file. Secrets as "env:VARIABLE" or "ask"
# (asked at runtime), never as plain values.
# [nodes.disk1]
# kind = "local"
# path = "D:/mistarcs/disk1"

# [nodes.s3]
# kind = "s3"
# bucket = "my-bucket"
# region = "eu-central-1"
# endpoint = "https://s3.eu-central-1.amazonaws.com"
# access_key_id = "env:MISTARCS_S3_KEY"
# secret_access_key = "env:MISTARCS_S3_SECRET"

# [nodes.ftp]
# kind = "ftp"
# endpoint = "ftps://ftp.example.org:21"
# user = "mistarcs"
# password = "env:MISTARCS_FTP_PASSWORD"

# [nodes.sftp]
# kind = "sftp"
# host = "sftp.example.org"
# port = 22
# user = "mistarcs"
# password = "env:MISTARCS_SFTP_PASSWORD"   # or: key_file = "C:/keys/id_ed25519"
# host_key = "SHA256:…"                      # server fingerprint (ssh-keyscan host | ssh-keygen -lf -)
# root = "mistarcs"

# [nodes.onedrive]
# kind = "onedrive"
# client_id = "..."
# client_secret = "env:MISTARCS_OD_SECRET"
# refresh_token = "env:MISTARCS_OD_REFRESH"

# [nodes.gdrive]
# kind = "gdrive"
# client_id = "..."
# client_secret = "env:MISTARCS_GD_SECRET"
# refresh_token = "env:MISTARCS_GD_REFRESH"

# [nodes.dropbox]
# kind = "dropbox"
# client_id = "..."
# client_secret = "env:MISTARCS_DB_SECRET"
# refresh_token = "env:MISTARCS_DB_REFRESH"

# [nodes.mail]
# kind = "imap"
# host = "imap.example.org"
# user = "me@example.org"
# password = "env:MISTARCS_IMAP_PASSWORD"
# folder = "MistARCs"

# [nodes.tg]
# kind = "telegram"
# token = "env:MISTARCS_TG_TOKEN"
# chat_id = "-1001234567890"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stick_keeps_where_the_database_stays() {
        let mut t = toml::Table::new();
        set_stick_setting(&mut t, "db.keep", "storages").unwrap();
        let c = Config::default().with_stick_settings(&t).unwrap();
        assert_eq!(c.db.keep.as_deref(), Some("storages"));
        assert!(set_stick_setting(&mut toml::Table::new(), "db.keep", "cloud").is_err(), "only stick or storages");
    }

    fn stick_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mistarcs-stick-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_nodes() -> NodeSet {
        NodeSet::from_toml("[nodes.a]\nkind = \"local\"\npath = \"/x\"\n").unwrap()
    }

    #[test]
    fn the_stick_file_keeps_nodes_and_database_and_leaves_no_previous_version() {
        let dir = stick_dir("round");
        let path = dir.join("nodes.mistarcs");
        let key = mistarcs_core::crypto::random_key();
        let (empty, note) = load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap();
        assert!(empty.nodes.nodes.is_empty() && empty.database.is_none() && note.is_none(), "no file: empty");

        let file = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new("{\"db\":\"one \\\"quoted\\\"\"}".into())) };
        save_stick(&path, &key, PRIVATE_NODE_FILE_AAD, &file).unwrap();
        let second = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new("{\"db\":2}".into())) };
        save_stick(&path, &key, PRIVATE_NODE_FILE_AAD, &second).unwrap();
        assert!(!sibling(&path, ".prev").exists(), "the previous version is wiped after the write");
        assert!(!sibling(&path, ".new").exists());

        let (back, note) = load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap();
        assert!(note.is_none());
        assert_eq!(back.database.as_deref().map(|s| s.as_str()), Some("{\"db\":2}"));
        assert!(back.nodes.contains("a"));
        // two halves of equal size; the other half (no decoy here) is random
        let len = std::fs::metadata(&path).unwrap().len() as usize;
        assert!(len >= 2 * SLOT_MIN && len.is_multiple_of(2), "{len}");
        // a node file of before (one blob, nodes only) still opens
        let legacy = dir.join("legacy.mistarcs");
        save_node_file_with(&legacy, &key, PRIVATE_NODE_FILE_AAD, &sample_nodes()).unwrap();
        let (old, _) = load_stick(&legacy, &key, PRIVATE_NODE_FILE_AAD).unwrap();
        assert!(old.nodes.contains("a") && old.place.is_none());
        // another key does not open it
        assert!(load_stick(&path, &mistarcs_core::crypto::random_key(), PRIVATE_NODE_FILE_AAD).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_stick_file_keeps_settings_over_config_toml() {
        let mut t = toml::Table::new();
        set_stick_setting(&mut t, "db.nodes", "a, b,c").unwrap();
        set_stick_setting(&mut t, "db.k", "3").unwrap();
        set_stick_setting(&mut t, "defaults.segment_size", "2MiB").unwrap();
        set_stick_setting(&mut t, "proxy.tor", "off").unwrap();
        assert!(set_stick_setting(&mut t, "db.factor", "yubikey").is_err(), "the factor stays outside");
        assert!(set_stick_setting(&mut t, "defaults.mode", "single").is_err(), "the mode stays outside");
        assert!(set_stick_setting(&mut t, "db.k", "three").is_err());

        let outside: Config = toml::from_str("[defaults]\nmode = \"privacy\"\nn = 5\n[db]\nnodes = [\"x\"]\nk = 2\nfactor = \"codeword\"\n").unwrap();
        let c = outside.with_stick_settings(&t).unwrap();
        assert_eq!(c.db.nodes.as_deref(), Some(&["a".to_string(), "b".into(), "c".into()][..]), "the stick wins");
        assert_eq!((c.db.k, c.defaults.n, c.defaults.segment_size), (Some(3), Some(5), Some(2 * 1024 * 1024)), "outside fills the rest");
        assert_eq!((c.proxy.tor, c.db.factor.as_deref(), c.defaults.mode.as_deref()), (Some(false), Some("codeword"), Some("privacy")));

        // an empty value removes a key, and an empty section with it
        set_stick_setting(&mut t, "proxy.tor", "").unwrap();
        assert!(!t.contains_key("proxy"));

        // they round-trip through the encrypted file
        let dir = stick_dir("settings");
        let path = dir.join("nodes.mistarcs");
        let key = mistarcs_core::crypto::random_key();
        save_stick(&path, &key, PRIVATE_NODE_FILE_AAD, &StickFile { nodes: sample_nodes(), settings: Some(t.clone()), place: None, database: None }).unwrap();
        assert_eq!(load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap().0.settings, Some(t));

        // what config.toml holds that the stick file can keep
        let (from, found) = outside.stick_settings();
        assert_eq!(found, vec!["db.nodes", "db.k", "defaults.n"]);
        assert!(from["db"].get("factor").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_databases_share_a_stick_file_and_neither_shows_the_other() {
        let dir = stick_dir("pair");
        let path = dir.join("nodes.mistarcs");
        let (real, decoy) = (mistarcs_core::crypto::random_key(), mistarcs_core::crypto::random_key());
        let mut big = String::new();
        for i in 0..20_000 {
            big.push_str(&format!("entry {i} "));
        }
        let r = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new(big.clone())) };
        let d = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new("small".into())) };
        save_stick_pair(&path, PRIVATE_NODE_FILE_AAD, (&real, &r), (&decoy, &d)).unwrap();
        let (rf, _) = load_stick(&path, &real, PRIVATE_NODE_FILE_AAD).unwrap();
        let (mut df, _) = load_stick(&path, &decoy, PRIVATE_NODE_FILE_AAD).unwrap();
        assert_eq!(rf.database.as_deref().map(|s| s.as_str()), Some(big.as_str()));
        assert_eq!(df.database.as_deref().map(|s| s.as_str()), Some("small"));
        let len = std::fs::metadata(&path).unwrap().len();

        // the decoy writes only its own half; the real one stays readable
        df.database = Some(Zeroizing::new("small, changed".into()));
        save_stick(&path, &decoy, PRIVATE_NODE_FILE_AAD, &df).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len, "the file keeps its size");
        assert_eq!(load_stick(&path, &real, PRIVATE_NODE_FILE_AAD).unwrap().0.database.as_deref().map(|s| s.as_str()), Some(big.as_str()));

        // a decoy that grows beyond the slot: the real half is padded, still readable
        let mut grown = df.clone();
        grown.database = Some(Zeroizing::new(big.repeat(3)));
        save_stick(&path, &decoy, PRIVATE_NODE_FILE_AAD, &grown).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > len);
        assert_eq!(load_stick(&path, &real, PRIVATE_NODE_FILE_AAD).unwrap().0.database.as_deref().map(|s| s.as_str()), Some(big.as_str()));
        // a third key opens nothing
        assert!(load_stick(&path, &mistarcs_core::crypto::random_key(), PRIVATE_NODE_FILE_AAD).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_interrupted_stick_write_is_recovered() {
        let dir = stick_dir("recover");
        let path = dir.join("nodes.mistarcs");
        let key = mistarcs_core::crypto::random_key();
        let old = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new("old".into())) };
        save_stick(&path, &key, PRIVATE_NODE_FILE_AAD, &old).unwrap();
        // crashed after the old file became .prev, before .new took its place
        let new = StickFile { nodes: sample_nodes(), settings: None, place: None, database: Some(Zeroizing::new("new".into())) };
        save_stick(&sibling(&path, ".new"), &key, PRIVATE_NODE_FILE_AAD, &new).unwrap();
        std::fs::rename(&path, sibling(&path, ".prev")).unwrap();
        let (back, note) = load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap();
        assert_eq!(back.database.as_deref().map(|s| s.as_str()), Some("new"), "the complete new version wins");
        assert!(note.is_some());

        // .new broken (cut off), the file itself missing: the previous version
        std::fs::write(sibling(&path, ".new"), b"cut").unwrap();
        let (back, note) = load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap();
        assert_eq!(back.database.as_deref().map(|s| s.as_str()), Some("old"));
        assert!(note.unwrap().contains("previous"));

        // the next write cleans up after it
        save_stick(&path, &key, PRIVATE_NODE_FILE_AAD, &new).unwrap();
        assert!(!sibling(&path, ".prev").exists() && !sibling(&path, ".new").exists());
        assert_eq!(load_stick(&path, &key, PRIVATE_NODE_FILE_AAD).unwrap().0.database.as_deref().map(|s| s.as_str()), Some("new"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_node_file_is_encrypted_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("mistarcs-nodes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nodes.vault");
        let key = mistarcs_core::crypto::random_key();
        assert!(load_node_file(&path, &key).unwrap().nodes.is_empty(), "no file: no nodes");

        let mut set = NodeSet::from_toml(
            "[nodes.s3]\nkind = \"s3\"\nendpoint = \"https://s3.example.org\"\nweight = 2.5\n[nodes.disk]\nkind = \"local\"\npath = \"D:/n1\"\n",
        )
        .unwrap();
        set.set("mail", "imap", &[("host".into(), "imap.example.org".into()), ("password".into(), "vault:mail/password".into())]);
        save_node_file(&path, &key, &set).unwrap();

        let raw = std::fs::read(&path).unwrap();
        for plain in ["s3.example.org", "imap.example.org", "D:/n1", "kind"] {
            assert!(!raw.windows(plain.len()).any(|w| w == plain.as_bytes()), "{plain} is not readable in the file");
        }
        let back = load_node_file(&path, &key).unwrap();
        assert_eq!(back.names().cloned().collect::<Vec<_>>(), vec!["disk", "mail", "s3"]);
        assert_eq!(back.node("mail").unwrap().options["password"], "vault:mail/password");
        assert_eq!(back.weight("s3"), Some(2.5), "numbers keep their type");
        assert!(load_node_file(&path, &mistarcs_core::crypto::random_key()).is_err(), "another vault cannot open it");
        assert!(NodeSet::from_toml("[nodes.x]\nhost = \"no kind\"\n").is_err());

        // the node file of privacy mode: its own associated data and a key from
        // password + second factor; neither file opens as the other
        let private = dir.join("nodes.mistarcs");
        let locator = mistarcs_core::remote_db::DbLocator::derive(b"lab password", "lab codeword").unwrap();
        save_node_file_with(&private, &locator.node_file_key(), PRIVATE_NODE_FILE_AAD, &set).unwrap();
        assert_eq!(load_node_file_with(&private, &locator.node_file_key(), PRIVATE_NODE_FILE_AAD).unwrap().names().count(), 3);
        assert!(load_node_file_with(&private, &locator.node_file_key(), NODE_FILE_AAD).is_err(), "not a standard node file");
        let other = mistarcs_core::remote_db::DbLocator::derive(b"lab password", "another codeword").unwrap();
        let e = load_node_file_with(&private, &other.node_file_key(), PRIVATE_NODE_FILE_AAD).unwrap_err();
        assert!(format!("{e:#}").contains("wrong password or second factor"), "{e:#}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
