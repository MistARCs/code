//! Storage accounts: the assistant behind `mistarcs account add`, and the
//! encrypted store for the credentials it collects.
//!
//! The assistant follows the plugin's manifest: it asks for the options a
//! user has to give (secret ones hidden; tuning options are left out), and
//! signs in the way the plugin describes (`Auth`: fields, OAuth device code,
//! or a pasted OAuth code). Credentials never go into config.toml: they are
//! kept in `<home>/secrets.vault`, encrypted with a key derived from the
//! vault's master key, and the node options refer to them as
//! `vault:<node>/<option>`.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use mistarcs_backends::ProxyConfig;
use mistarcs_core::Keys;
use mistarcs_core::crypto::{SecretKey, open_blob, seal_blob};
use mistarcs_plugin_host::{Auth, Manifest};
use zeroize::Zeroizing;

use crate::oauth;

const AAD: &[u8] = b"MistARCs account secrets v1";
/// Option values that refer to the store.
pub const PREFIX: &str = "vault:";
/// Options an OAuth sign-in fills or makes needless (never asked one by one).
const OAUTH_OPTIONS: &[&str] = &["client_id", "client_secret", "refresh_token", "access_token", "password"];
/// The answer for "none of the providers" (ask for every option).
const OTHER_PROVIDER: &str = "other";

/// Account credentials, encrypted with the vault's secrets key.
pub struct SecretStore {
    path: PathBuf,
    key: SecretKey,
    map: BTreeMap<String, String>,
}

impl Drop for SecretStore {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for v in self.map.values_mut() {
            v.zeroize();
        }
    }
}

impl SecretStore {
    pub fn open(path: &Path, keys: &Keys) -> Result<Self> {
        let key = keys.secrets.clone();
        let map = match std::fs::read(path) {
            Ok(blob) => {
                let plain = Zeroizing::new(open_blob(&key, AAD, &blob).context("cannot decrypt secrets.vault (another vault?)")?);
                serde_json::from_slice(&plain).context("secrets.vault is damaged")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(Self { path: path.to_path_buf(), key, map })
    }

    pub fn get(&self, name: &str) -> Option<&String> {
        self.map.get(name)
    }

    /// Seals the secrets with another vault's key from the next `save` on.
    pub fn rekey(&mut self, keys: &Keys) {
        self.key = keys.secrets.clone();
    }

    pub fn set(&mut self, name: &str, value: &str) {
        self.map.insert(name.to_string(), value.to_string());
    }

    /// Removes every secret of a node; returns how many.
    pub fn remove_node(&mut self, node: &str) -> usize {
        let prefix = format!("{node}/");
        let before = self.map.len();
        self.map.retain(|k, _| !k.starts_with(&prefix));
        before - self.map.len()
    }

    pub fn count(&self, node: &str) -> usize {
        let prefix = format!("{node}/");
        self.map.keys().filter(|k| k.starts_with(&prefix)).count()
    }

    pub fn save(&self) -> Result<()> {
        let plain = Zeroizing::new(serde_json::to_vec(&self.map)?);
        let blob = seal_blob(&self.key, AAD, &plain)?;
        let tmp = self.path.with_extension("vault.tmp");
        std::fs::write(&tmp, blob).with_context(|| format!("cannot write {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, &self.path).with_context(|| format!("cannot write {}", self.path.display()))?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// secrets in plain text

/// A value that only refers to a secret kept elsewhere: the vault, an
/// environment variable, or a question at runtime.
pub fn is_reference(value: &str) -> bool {
    value.starts_with(PREFIX) || value.starts_with("env:") || value == "ask" || value.starts_with("ask:")
}

/// Where a secret lies in plain text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plain {
    /// the value itself in config.toml
    Config,
    /// `env:VARIABLE`, and the variable comes from the env file (not from the
    /// environment)
    EnvFile(String),
}

/// A secret option of a node whose value lies in plain text on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainSecret {
    pub node: String,
    pub option: String,
    pub plain: Plain,
}

/// The secret options of the nodes (as their plugins' manifests mark them)
/// whose values lie in plain text: in config.toml, or in the env file.
/// Nodes whose plugin is missing are left out (their secrets are unknown).
pub fn plain_secrets<'a>(
    nodes: impl IntoIterator<Item = (&'a str, &'a str, &'a BTreeMap<String, String>)>,
    manifest: impl Fn(&str) -> Option<&'a Manifest>,
) -> Vec<PlainSecret> {
    let mut out = Vec::new();
    for (node, kind, options) in nodes {
        let Some(m) = manifest(kind) else { continue };
        for opt in m.options.iter().filter(|o| o.secret) {
            let Some(value) = options.get(&opt.name).filter(|v| !v.is_empty()) else { continue };
            let plain = match value.strip_prefix("env:") {
                Some(var) if mistarcs_backends::secrets::file_only(var).is_some() => Plain::EnvFile(var.to_string()),
                _ if !is_reference(value) => Plain::Config,
                _ => continue,
            };
            out.push(PlainSecret { node: node.to_string(), option: opt.name.clone(), plain });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// questions

/// A console left in raw mode (no echo, no line input) by the shell's line
/// editor or an earlier hidden prompt swallows every key, and Enter never
/// ends the line: every question switches it back to normal line input first.
#[cfg(windows)]
pub(crate) fn cooked_console() {
    use windows_sys::Win32::System::Console::{
        ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, GetConsoleMode, GetStdHandle,
        STD_INPUT_HANDLE, SetConsoleMode,
    };
    // SAFETY: plain console calls on this process's standard input handle
    unsafe {
        let handle = GetStdHandle(STD_INPUT_HANDLE);
        let mut mode = 0;
        if GetConsoleMode(handle, &mut mode) != 0 {
            let cooked = (mode | ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_VIRTUAL_TERMINAL_INPUT;
            if cooked != mode {
                SetConsoleMode(handle, cooked);
            }
        }
    }
}

#[cfg(not(windows))]
pub(crate) fn cooked_console() {}

/// A hidden answer (password, key) from the console in normal line mode.
pub(crate) fn hidden(prompt: impl ToString) -> std::io::Result<String> {
    cooked_console();
    rpassword::prompt_password(prompt)
}

/// One line from standard input; the console in normal line mode first.
pub(crate) fn read_answer_line(line: &mut String) -> std::io::Result<usize> {
    cooked_console();
    std::io::stdin().read_line(line)
}

fn read_line() -> Result<String> {
    let mut line = String::new();
    read_answer_line(&mut line).context("cannot read the answer")?;
    Ok(line.trim_end_matches(['\n', '\r']).trim().to_string())
}

/// A visible question; empty answer = `default` (shown in brackets).
pub fn ask(label: &str, default: Option<&str>) -> Result<String> {
    match default {
        Some(d) if !d.is_empty() => eprint!("{label} [{d}]: "),
        _ => eprint!("{label}: "),
    }
    std::io::stderr().flush().ok();
    let a = read_line()?;
    Ok(if a.is_empty() { default.unwrap_or_default().to_string() } else { a })
}

/// A hidden question (a line from stdin when not on a terminal).
pub fn ask_secret(label: &str) -> Result<String> {
    if std::io::stdin().is_terminal() {
        return hidden(format!("{label}: ")).context("cannot read the answer");
    }
    eprint!("{label}: ");
    std::io::stderr().flush().ok();
    read_line()
}

/// Yes/no question, `default` when the answer is empty.
pub fn confirm(label: &str, default: bool) -> Result<bool> {
    let a = ask(&format!("{label} [{}]", if default { "Y/n" } else { "y/N" }), None)?;
    Ok(match a.to_ascii_lowercase().as_str() {
        "" => default,
        "y" | "yes" | "j" | "ja" => true,
        _ => false,
    })
}

// ---------------------------------------------------------------------------
// the assistant

/// What the assistant collected: options for config.toml (secrets as
/// `vault:` references) and the secrets themselves.
pub struct NewAccount {
    pub name: String,
    pub options: Vec<(String, String)>,
    pub secrets: Vec<(String, String)>,
}

/// Endpoint overrides (tests with stand-ins).
#[derive(Default)]
pub struct Overrides {
    pub auth_url: Option<String>,
    pub token_url: Option<String>,
    pub open_browser: bool,
}

/// Shown before every new account.
pub const DEDICATED_HINT: &str = "note: best use an account only for MistARCs, not one you use day to day: MistARCs fills it with \
fragments, and a full storage can stop its other use (a full mailbox receives no mail). Know the account's quota beforehand \
and enter it below as size (later: account set <name> size=...).";

/// Shown before a new account in privacy mode, where an account in daily (or
/// decoy) use hides the fragments among its other data.
pub const PRIVACY_SHARED_HINT: &str = "privacy mode: an account you also use for your own (or decoy) data hides the fragments \
among them, but they share its quota. Keep size well below what is free there, so your own use never runs out of space. \
A full mailbox, for example, neither sends nor receives (at Outlook.com attachments count against the 5 GB Microsoft storage \
that OneDrive uses too; MistARCs stores its fragments as mail text).";

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 40 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Asks for a new account of `kind`. `presets` (from `--opt`) are taken as
/// they are and not asked for.
pub async fn assistant(
    m: &Manifest,
    name: Option<String>,
    existing: &[String],
    presets: &[(String, String)],
    proxy: &ProxyConfig,
    o: &Overrides,
) -> Result<NewAccount> {
    eprintln!("{} ({}): {}", m.name, m.kind, m.description);
    let name = match name {
        Some(n) => n,
        None => {
            let mut i = 1;
            while existing.iter().any(|e| *e == format!("{}-{i}", m.kind)) {
                i += 1;
            }
            ask("Name for this storage", Some(&format!("{}-{i}", m.kind)))?
        }
    };
    if !valid_name(&name) {
        bail!("invalid name '{name}' (letters, digits, - and _)");
    }
    if existing.contains(&name) {
        bail!("a node named '{name}' exists already");
    }
    let mut acc = NewAccount { name: name.clone(), options: presets.to_vec(), secrets: Vec::new() };
    let given = |acc: &NewAccount, k: &str| acc.options.iter().any(|(n, _)| n == k);

    // a well-known service behind a generic plugin (e.g. Outlook behind IMAP)
    let provider = match choose_provider(m, option(&acc, "provider"))? {
        Some(p) => {
            for (k, v) in &p.options {
                if !given(&acc, k) {
                    acc.options.push((k.clone(), v.clone()));
                }
            }
            if !given(&acc, "provider") {
                acc.options.push(("provider".into(), p.name.clone()));
            }
            Some(p.name.clone())
        }
        None => {
            acc.options.retain(|(n, _)| n != "provider");
            None
        }
    };
    let auth = m.auth_for(provider.as_deref());
    let oauth = !matches!(auth, Auth::Fields);

    // the options a user gives
    for opt in &m.options {
        if opt.advanced || given(&acc, &opt.name) || (oauth && OAUTH_OPTIONS.contains(&opt.name.as_str())) {
            continue;
        }
        let label = format!("{} ({})", opt.help, opt.name);
        loop {
            let value = if opt.secret { ask_secret(&label)? } else { ask(&label, opt.default.as_deref())? };
            if value.is_empty() {
                if opt.required {
                    eprintln!("  this is needed");
                    continue;
                }
                break;
            }
            if opt.name == "size"
                && let Err(e) = mistarcs_backends::parse_size(&value)
            {
                eprintln!("  {e:#}");
                continue;
            }
            if opt.secret {
                keep_secret(&mut acc, &opt.name, value);
            } else if opt.default.as_deref() != Some(value.as_str()) {
                acc.options.push((opt.name.clone(), value));
            }
            break;
        }
    }

    // every account may get a size; where the plugin does not ask for it
    if !given(&acc, "size") && !m.options.iter().any(|o| o.name == "size") {
        loop {
            let value = ask("how much MistARCs may store here, e.g. 500G (empty: as the storage reports) (size)", None)?;
            if value.is_empty() {
                break;
            }
            match mistarcs_backends::parse_size(&value) {
                Ok(_) => {
                    acc.options.push(("size".into(), value));
                    break;
                }
                Err(e) => eprintln!("  {e:#}"),
            }
        }
    }
    if let Some(v) = option(&acc, "size") {
        mistarcs_backends::parse_size(&v).context("option 'size'")?;
    }

    // sign-in
    match auth {
        Auth::Fields => {}
        Auth::OauthDevice { device_url, token_url, scope, client_id, secret, help } => {
            let (id, sec) = client(&acc, client_id.as_deref(), *secret, help)?;
            let http = oauth::client(proxy)?;
            let token_url = o.token_url.clone().or_else(|| option(&acc, "token_url")).unwrap_or_else(|| token_url.clone());
            let device_url = o.auth_url.clone().unwrap_or_else(|| device_url.clone());
            let refresh = oauth::device_flow(&http, &device_url, &token_url, &id, sec.as_deref().map(|s| s.as_str()), scope, o.open_browser).await?;
            finish_oauth(&mut acc, id, sec, refresh);
        }
        Auth::OauthCode { auth_url, token_url, params, client_id, secret, help } => {
            let (id, sec) = client(&acc, client_id.as_deref(), *secret, help)?;
            let http = oauth::client(proxy)?;
            let token_url = o.token_url.clone().or_else(|| option(&acc, "token_url")).unwrap_or_else(|| token_url.clone());
            let auth_url = o.auth_url.clone().unwrap_or_else(|| auth_url.clone());
            let refresh = oauth::code_flow(&http, &auth_url, params, &token_url, &id, sec.as_deref().map(|s| s.as_str()), o.open_browser).await?;
            finish_oauth(&mut acc, id, sec, refresh);
        }
    }

    // secrets given with --opt go into the vault too, never into config.toml
    for opt in m.options.iter().filter(|o| o.secret) {
        if let Some(v) = option(&acc, &opt.name).filter(|v| !v.is_empty() && !is_reference(v)) {
            keep_secret(&mut acc, &opt.name, v);
        }
    }

    // disguise
    if !given(&acc, "transform")
        && confirm("Store the fragments as videos (transform = video; for storage that keeps files unchanged)?", false)?
    {
        acc.options.push(("transform".into(), "video".into()));
    }
    Ok(acc)
}

/// The provider for a new account: `preset` (from `--opt provider=`), or
/// asked when the plugin offers any. `None`: no provider ("other").
fn choose_provider(m: &Manifest, preset: Option<String>) -> Result<Option<&mistarcs_plugin_host::Provider>> {
    let Some(first) = m.providers.first() else {
        return Ok(None);
    };
    let answer = match preset {
        Some(p) => p,
        None => {
            eprintln!("Providers:");
            for p in &m.providers {
                eprintln!("  {:<10} {}", p.name, p.label);
            }
            eprintln!("  {OTHER_PROVIDER:<10} any other server (asks for every setting)");
            ask("Provider", Some(&first.name))?
        }
    };
    if answer == OTHER_PROVIDER {
        return Ok(None);
    }
    match m.providers.iter().find(|p| p.name == answer) {
        Some(p) => Ok(Some(p)),
        None => {
            let names: Vec<&str> = m.providers.iter().map(|p| p.name.as_str()).chain([OTHER_PROVIDER]).collect();
            bail!("unknown provider '{answer}' ({})", names.join(", "))
        }
    }
}

fn option(acc: &NewAccount, k: &str) -> Option<String> {
    acc.options.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
}

fn keep_secret(acc: &mut NewAccount, option: &str, value: String) {
    let key = format!("{}/{option}", acc.name);
    acc.options.retain(|(n, _)| n != option);
    acc.options.push((option.to_string(), format!("{PREFIX}{key}")));
    acc.secrets.push((key, value));
}

/// The OAuth client: shipped with the plugin, given with --opt, or asked.
fn client(acc: &NewAccount, shipped: Option<&str>, secret: bool, help: &str) -> Result<(String, Option<Zeroizing<String>>)> {
    let preset = option(acc, "client_id");
    let id = match shipped.map(str::to_string).or(preset) {
        Some(id) => id,
        None => {
            if !help.is_empty() {
                eprintln!("This needs an OAuth app of your own. {help}");
            }
            let id = ask("Client ID", None)?;
            if id.is_empty() {
                bail!("no client ID given");
            }
            id
        }
    };
    let sec = if secret {
        let s = ask_secret("Client secret")?;
        if s.is_empty() {
            bail!("no client secret given");
        }
        Some(Zeroizing::new(s))
    } else {
        None
    };
    Ok((id, sec))
}

fn finish_oauth(acc: &mut NewAccount, id: String, secret: Option<Zeroizing<String>>, refresh: String) {
    acc.options.retain(|(n, _)| n != "client_id");
    acc.options.push(("client_id".into(), id));
    if let Some(s) = secret {
        keep_secret(acc, "client_secret", s.to_string());
    }
    keep_secret(acc, "refresh_token", refresh);
}

/// A new sign-in for an existing OAuth account: returns the new refresh token
/// (the client id comes from the node's options, the secret from the store).
pub async fn reauth(m: &Manifest, options: &BTreeMap<String, String>, secret: Option<&str>, proxy: &ProxyConfig, o: &Overrides) -> Result<String> {
    let id = options.get("client_id").context("the node has no client_id")?;
    let http = oauth::client(proxy)?;
    match auth_of(m, options) {
        Auth::Fields => bail!("{} has no sign-in to renew: change its options with `account add` again", m.kind),
        Auth::OauthDevice { device_url, token_url, scope, .. } => {
            let token_url = o.token_url.clone().or_else(|| options.get("token_url").cloned()).unwrap_or_else(|| token_url.clone());
            let device_url = o.auth_url.clone().unwrap_or_else(|| device_url.clone());
            oauth::device_flow(&http, &device_url, &token_url, id, secret, scope, o.open_browser).await
        }
        Auth::OauthCode { auth_url, token_url, params, .. } => {
            let token_url = o.token_url.clone().or_else(|| options.get("token_url").cloned()).unwrap_or_else(|| token_url.clone());
            let auth_url = o.auth_url.clone().unwrap_or_else(|| auth_url.clone());
            oauth::code_flow(&http, &auth_url, params, &token_url, id, secret, o.open_browser).await
        }
    }
}

/// How a node signs in: the way of its provider (option `provider`), if any.
pub fn auth_of<'a>(m: &'a Manifest, options: &BTreeMap<String, String>) -> &'a Auth {
    m.auth_for(options.get("provider").map(String::as_str))
}

/// How a node signs in, for `account list`.
pub fn auth_kind(m: Option<&Manifest>, options: &BTreeMap<String, String>) -> &'static str {
    match m.map(|m| auth_of(m, options)) {
        Some(Auth::OauthDevice { .. }) => "oauth (device code)",
        Some(Auth::OauthCode { .. }) => "oauth (code)",
        Some(Auth::Fields) => "fields",
        None => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_roundtrip_and_wrong_key() {
        let dir = std::env::temp_dir().join(format!("mistarcs-acc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secrets.vault");
        let keys = Keys::from_master(mistarcs_core::crypto::random_key());
        let mut s = SecretStore::open(&path, &keys).unwrap();
        s.set("gd/refresh_token", "tok");
        s.set("gd/client_secret", "sec");
        s.set("mail/password", "pw");
        s.save().unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(3).any(|w| w == b"tok"), "stored encrypted");
        let mut s = SecretStore::open(&path, &keys).unwrap();
        assert_eq!(s.get("gd/refresh_token").map(String::as_str), Some("tok"));
        assert_eq!((s.count("gd"), s.remove_node("gd"), s.count("mail")), (2, 2, 1));
        let other = Keys::from_master(mistarcs_core::crypto::random_key());
        assert!(SecretStore::open(&path, &other).is_err());
        assert!(valid_name("gd-1_x") && !valid_name("a b") && !valid_name(""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_secrets_are_found() {
        let m = Manifest::new("demo", "Demo", "1", mistarcs_plugin_host::Class::Consumer)
            .option("host", &["identity"], "server")
            .option("password", &["secret"], "password")
            .option("token", &["secret"], "token");
        let opts = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<String, String>>();
        let a = opts(&[("host", "plain-host"), ("password", "hunter2"), ("token", "vault:a/token")]);
        let b = opts(&[("password", "ask"), ("token", "env:MISTARCS_TEST_SURELY_UNSET_VAR")]);
        let c = opts(&[("password", "ask:Mail password"), ("token", "")]);
        let unknown = opts(&[("password", "plain")]);
        let found = plain_secrets(
            [("a", "demo", &a), ("b", "demo", &b), ("c", "demo", &c), ("x", "missing-plugin", &unknown)],
            |k| (k == "demo").then_some(&m),
        );
        // only the plain password of a: references, empty values, non-secret
        // options and nodes without a plugin are not reported
        assert_eq!(found, vec![PlainSecret { node: "a".into(), option: "password".into(), plain: Plain::Config }]);
        assert!(is_reference("vault:x/y") && is_reference("env:X") && is_reference("ask") && is_reference("ask:Label"));
        assert!(!is_reference("asking") && !is_reference("hunter2"));
    }
}
