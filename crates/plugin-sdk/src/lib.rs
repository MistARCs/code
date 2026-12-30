//! SDK for MistARCs plugins.
//!
//! A storage connector implements [`StorageConnector`] and is exported with
//! [`export_storage_plugin!`]. It does all I/O through the [`Host`] it gets in
//! `open`: network connections go through the host's transport (direct or
//! SOCKS/Tor, per-node isolation), TLS is done by the host, and file access is
//! limited to the directory granted to the node. A plugin never opens its own
//! sockets.
//!
//! Calls are synchronous; the host runs them on worker threads and may call
//! one node from several threads at once, so connectors must be `Sync`.
//!
//! ```ignore
//! use mistarcs_plugin_sdk::*;
//!
//! struct MyConnector { host: Host }
//!
//! impl StorageConnector for MyConnector {
//!     fn manifest() -> Manifest { Manifest::new("my", "My storage", "0.1.0", Class::Professional) }
//!     fn open(host: Host, options: &Options) -> Result<Self> { Ok(Self { host }) }
//!     fn put(&self, key: &str, data: &[u8]) -> Result<String> { /* ... */ Ok(key.into()) }
//!     fn get(&self, locator: &str) -> Result<Vec<u8>> { Err(Error::not_found(locator)) }
//!     fn exists(&self, locator: &str) -> Result<bool> { Ok(false) }
//!     fn delete(&self, locator: &str) -> Result<()> { Ok(()) }
//! }
//!
//! export_storage_plugin!(MyConnector);
//! ```

pub mod abi;
mod host;
pub mod http;
pub mod util;
pub mod wasm_abi;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub use host::{Card, Host, HostStream, Level};
pub use http::HttpResponse;

/// Node options from the user's configuration (name -> value).
pub type Options = BTreeMap<String, String>;

/// What a plugin needs from the host. The host refuses requests outside these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Need {
    /// Plain TCP connections (through the host's transport).
    Tcp,
    /// TLS connections, or upgrading a TCP stream to TLS.
    Tls,
    /// HTTP requests (host API 1.1).
    Http,
    /// UDP. Cannot go through Tor: such a plugin is refused when a proxy is set.
    Udp,
    /// Files in the directory granted to the node (option `path`).
    Fs,
    /// Smart cards (APDUs through the operating system's smart card service),
    /// e.g. a YubiKey; host API 1.4.
    Smartcard,
}

/// What a security provider is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactorUse {
    /// The second factor itself (e.g. a YubiKey): `db factor`.
    #[default]
    Factor,
    /// Keeps the second factor so it is not asked for (e.g. a TPM): `db unlock`.
    UnlockAid,
}

/// Where a security provider works.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Binding {
    /// On any computer (the device travels with the user).
    #[default]
    Portable,
    /// Only on this computer (e.g. its TPM).
    ThisComputer,
}

/// The tags of a security provider: the host decides by them, not by name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorTraits {
    #[serde(default)]
    pub usage: FactorUse,
    #[serde(default)]
    pub binding: Binding,
    /// Allowed in privacy mode (where a seized computer must give nothing away).
    #[serde(default)]
    pub privacy: bool,
}

/// What a plugin is for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// A storage connector (the default).
    #[default]
    Storage,
    /// A security provider: the hardware part of the database password
    /// (see [`FactorProvider`]).
    Factor,
}

/// Storage class, as for the built-in connectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Professional,
    Consumer,
    Experimental,
}

/// One option the connector understands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionSpec {
    pub name: String,
    #[serde(default)]
    pub required: bool,
    /// A credential: never shown, may be given as `env:` or `ask:`.
    #[serde(default)]
    pub secret: bool,
    /// Identifies the storage location (host, bucket, path, user …); used for
    /// the node fingerprint, so a node is found again after renaming.
    #[serde(default)]
    pub identity: bool,
    /// The value is a path; the host reads that file and hands the plugin its
    /// contents (e.g. an SSH key: WASM plugins cannot read files themselves).
    #[serde(default)]
    pub file: bool,
    /// Not asked by the account assistant (tuning, testing): set with `--opt`.
    #[serde(default)]
    pub advanced: bool,
    /// The value used when the option is not given (shown by the assistant).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub help: String,
}

/// How a user signs in to the storage behind a plugin; the account assistant
/// (`mistarcs account add`) follows it. Option values it obtains go into the
/// encrypted vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Auth {
    /// Ask for the options (secret ones hidden).
    #[default]
    Fields,
    /// OAuth device code (RFC 8628): a code entered on any device, no browser
    /// needed on this one. Fills `client_id`, `client_secret` (if `secret`)
    /// and `refresh_token`.
    OauthDevice {
        device_url: String,
        token_url: String,
        scope: String,
        /// a client id shipped with the plugin (else the user is asked)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        /// the client also needs its secret
        #[serde(default)]
        secret: bool,
        /// where to register an own client (shown when asking for one)
        #[serde(default)]
        help: String,
    },
    /// OAuth authorization code shown by the service and pasted into the
    /// terminal (the address can be opened on any device). Fills the same
    /// options as `OauthDevice`.
    OauthCode {
        auth_url: String,
        token_url: String,
        /// extra query parameters of the authorization address
        #[serde(default)]
        params: Vec<(String, String)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        #[serde(default)]
        secret: bool,
        #[serde(default)]
        help: String,
    },
}

/// A well-known service behind a generic plugin (e.g. Outlook.com behind
/// IMAP): the account assistant offers it, presets its options and signs in
/// its way. The node keeps `provider = <name>`, so a new sign-in later
/// (`account reauth`) knows which one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub name: String,
    pub label: String,
    /// options set for this provider (not asked)
    #[serde(default)]
    pub options: Vec<(String, String)>,
    #[serde(default)]
    pub auth: Auth,
}

/// Describes a plugin to the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Node kind used in the configuration, e.g. `ftp`.
    pub kind: String,
    pub name: String,
    pub version: String,
    /// Plugin ABI version the plugin was built for.
    pub abi: u32,
    pub class: Class,
    #[serde(default)]
    pub needs: Vec<Need>,
    #[serde(default)]
    pub options: Vec<OptionSpec>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub role: Role,
    /// Security providers: what they are for, where they work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factor: Option<FactorTraits>,
    /// `delete_many` deletes several objects with few requests (the host then
    /// hands it batches; otherwise one fragment at a time per stream).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub batch_delete: bool,
    /// `put_hinted` returns a hint (e.g. a cloud file id) the host keeps next
    /// to the locator and hands back to `get_hinted`, `exists_hinted`,
    /// `delete_hinted` and `delete_many`, so no lookup is needed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hints: bool,
    /// Presets for well-known services (see [`Provider`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<Provider>,
}

impl Manifest {
    pub fn new(kind: &str, name: &str, version: &str, class: Class) -> Self {
        Self {
            kind: kind.into(),
            name: name.into(),
            version: version.into(),
            abi: abi::ABI_VERSION,
            class,
            needs: Vec::new(),
            options: Vec::new(),
            description: String::new(),
            auth: Auth::Fields,
            role: Role::Storage,
            factor: None,
            batch_delete: false,
            hints: false,
            providers: Vec::new(),
        }
    }

    /// Adds a preset for a well-known service (see [`Provider`]).
    pub fn provider(mut self, name: &str, label: &str, options: &[(&str, &str)], auth: Auth) -> Self {
        self.providers.push(Provider {
            name: name.into(),
            label: label.into(),
            options: options.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            auth,
        });
        self
    }

    /// How a node of this plugin signs in: its provider's way, if it has one.
    pub fn auth_for(&self, provider: Option<&str>) -> &Auth {
        provider.and_then(|p| self.providers.iter().find(|x| x.name == p)).map_or(&self.auth, |p| &p.auth)
    }

    /// Declares that the plugin returns and uses hints (see [`Manifest::hints`]).
    pub fn hints(mut self) -> Self {
        self.hints = true;
        self
    }

    /// Declares that `delete_many` really deletes in batches.
    pub fn batch_delete(mut self) -> Self {
        self.batch_delete = true;
        self
    }

    /// Marks the plugin as a security provider with its tags.
    pub fn factor(mut self, usage: FactorUse, binding: Binding, privacy: bool) -> Self {
        self.role = Role::Factor;
        self.factor = Some(FactorTraits { usage, binding, privacy });
        self
    }

    /// How a user signs in (default: ask for the options).
    pub fn auth(mut self, auth: Auth) -> Self {
        self.auth = auth;
        self
    }

    /// Sets the default value of the option added last.
    pub fn default_value(mut self, value: &str) -> Self {
        if let Some(o) = self.options.last_mut() {
            o.default = Some(value.into());
        }
        self
    }

    pub fn need(mut self, need: Need) -> Self {
        self.needs.push(need);
        self
    }

    pub fn describe(mut self, text: &str) -> Self {
        self.description = text.into();
        self
    }

    /// Adds an option. `flags` may contain `required`, `secret`, `identity`,
    /// `file` (the host passes the contents of the file the value names),
    /// `advanced` (not asked by the account assistant).
    pub fn option(mut self, name: &str, flags: &[&str], help: &str) -> Self {
        self.options.push(OptionSpec {
            name: name.into(),
            required: flags.contains(&"required"),
            secret: flags.contains(&"secret"),
            identity: flags.contains(&"identity"),
            file: flags.contains(&"file"),
            advanced: flags.contains(&"advanced"),
            default: None,
            help: help.into(),
        });
        self
    }
}

/// Capabilities of an opened node.
#[derive(Debug, Clone, Copy)]
pub struct Capabilities {
    pub max_object_size: Option<u64>,
    pub can_list: bool,
    pub streams: u32,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self { max_object_size: None, can_list: false, streams: 4 }
    }
}

/// A plugin error. `NotFound` is reported to the host separately, because
/// "the object is gone" is an answer, not a failure; `Full` too, because the
/// host can then put the object on another storage.
#[derive(Debug)]
pub enum Error {
    NotFound(String),
    /// The storage has no room left (quota exceeded, disk full).
    Full(String),
    Other(String),
}

impl Error {
    pub fn not_found(what: impl fmt::Display) -> Self {
        Self::NotFound(format!("{what} not found"))
    }
    pub fn full(text: impl fmt::Display) -> Self {
        Self::Full(text.to_string())
    }
    pub fn msg(text: impl fmt::Display) -> Self {
        Self::Other(text.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) | Self::Full(m) | Self::Other(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound(e.to_string()),
            std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded => Self::Full(e.to_string()),
            _ => Self::Other(e.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A storage connector. All methods may be called from several threads at once.
pub trait StorageConnector: Sized + Send + Sync + 'static {
    fn manifest() -> Manifest;

    /// Opens a node. Should not do network I/O yet if it can be avoided: the
    /// host may open nodes it never uses.
    fn open(host: Host, options: &Options) -> Result<Self>;

    fn capabilities(&self) -> Capabilities {
        Capabilities::default()
    }

    /// Stores `data` under the suggested `key` (a GUID); returns the locator.
    fn put(&self, key: &str, data: &[u8]) -> Result<String>;

    /// Returns the object, or [`Error::NotFound`].
    fn get(&self, locator: &str) -> Result<Vec<u8>>;

    /// `Ok(false)` = the storage answered and the object is gone.
    fn exists(&self, locator: &str) -> Result<bool>;

    fn delete(&self, locator: &str) -> Result<()>;

    /// All locators stored by MistARCs on this node.
    fn list(&self) -> Result<Vec<String>> {
        Err(Error::msg("listing is not supported"))
    }

    /// Like `put`, also returns a hint for later calls (e.g. a cloud file
    /// id). Only asked of plugins whose manifest declares `hints`.
    fn put_hinted(&self, key: &str, data: &[u8]) -> Result<(String, Option<String>)> {
        Ok((self.put(key, data)?, None))
    }

    /// Like `get`; `hint` is what `put_hinted` returned (absent for objects
    /// stored without one).
    fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Vec<u8>> {
        let _ = hint;
        self.get(locator)
    }

    fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        let _ = hint;
        self.exists(locator)
    }

    fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        let _ = hint;
        self.delete(locator)
    }

    /// Deletes several objects at once; by default `delete_hinted` for each.
    /// Plugins whose service deletes many with one request override this.
    /// Returns the locators that could not be deleted, with the reason; one
    /// that is already gone counts as deleted.
    fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        targets
            .iter()
            .filter_map(|t| match self.delete_hinted(&t.locator, t.hint.as_deref()) {
                Ok(()) | Err(Error::NotFound(_)) => None,
                Err(e) => Some((t.locator.clone(), e.to_string())),
            })
            .collect()
    }

    /// How much space the storage has, if the service says (bytes). Asked
    /// through the `quota` operation; older plugins simply report nothing.
    fn quota(&self) -> Result<Option<Quota>> {
        Ok(None)
    }

    /// How much more space an object takes on the storage than its bytes
    /// (e.g. base64 in a mail). Asked through the `overhead` operation; None
    /// (and older plugins): the object takes its own size.
    fn overhead(&self) -> Result<Option<Overhead>> {
        Ok(None)
    }

    /// A named operation beyond storage (used by security providers).
    fn call(&self, op: &str, _input: &[u8]) -> Result<Vec<u8>> {
        Err(Error::msg(format!("this plugin has no operation '{op}'")))
    }
}

/// How much space a storage has (bytes); `None` where it does not say.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    pub total: Option<u64>,
    pub used: Option<u64>,
    pub free: Option<u64>,
    /// No limit to run into (pay per use, or a messenger without one).
    #[serde(default)]
    pub unlimited: bool,
}

/// The space an object of `n` bytes takes on a storage: about
/// `n * ratio + per_object`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Overhead {
    pub ratio: f64,
    pub per_object: u64,
}

/// A stored object to delete: its locator and the hint from storing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub locator: String,
    pub hint: Option<String>,
}

/// The `call` operation behind [`StorageConnector::delete_many`]: input one
/// `locator[<TAB>hint]` per line, output one `locator<TAB>reason` line per failure.
pub const DELETE_MANY: &str = "delete_many";
/// `put_hinted`: input `key`, a 0 byte, the data; output `locator[<TAB>hint]`.
pub const PUT_HINTED: &str = "put_hinted";
/// `get_hinted`: input `locator[<TAB>hint]`; output the object.
pub const GET_HINTED: &str = "get_hinted";
/// `exists_hinted`: input `locator[<TAB>hint]`; output `1` or `0`.
pub const EXISTS_HINTED: &str = "exists_hinted";
/// `delete_hinted`: input `locator[<TAB>hint]`; output nothing.
pub const DELETE_HINTED: &str = "delete_hinted";
/// `quota`: no input; output the [`Quota`] as JSON, or nothing if unknown.
pub const QUOTA: &str = "quota";
/// `overhead`: no input; output the [`Overhead`] as JSON, or nothing.
pub const OVERHEAD: &str = "overhead";

/// `locator[<TAB>hint]` as the host sends it.
fn split_target(input: &[u8]) -> Result<(String, Option<String>)> {
    let text = std::str::from_utf8(input).map_err(|_| Error::msg("locator is not UTF-8"))?;
    Ok(match text.split_once('\t') {
        Some((l, h)) => (l.to_string(), Some(h.to_string()).filter(|h| !h.is_empty())),
        None => (text.to_string(), None),
    })
}

/// Routes `call`: the operations the SDK knows itself, then the plugin's own.
fn dispatch_call<T: StorageConnector>(t: &T, op: &str, input: &[u8]) -> Result<Vec<u8>> {
    match op {
        DELETE_MANY => {
            let text = std::str::from_utf8(input).map_err(|_| Error::msg("delete_many: locators are not UTF-8"))?;
            let targets: Vec<Target> = text
                .lines()
                .filter(|l| !l.is_empty())
                .map(|l| split_target(l.as_bytes()).map(|(locator, hint)| Target { locator, hint }))
                .collect::<Result<_>>()?;
            let failed = t.delete_many(&targets);
            let lines: Vec<String> = failed.into_iter().map(|(l, why)| format!("{l}\t{}", why.replace(['\r', '\n', '\t'], " "))).collect();
            Ok(lines.join("\n").into_bytes())
        }
        PUT_HINTED => {
            let at = input.iter().position(|b| *b == 0).ok_or_else(|| Error::msg("put_hinted: no key"))?;
            let key = std::str::from_utf8(&input[..at]).map_err(|_| Error::msg("put_hinted: key is not UTF-8"))?;
            let (locator, hint) = t.put_hinted(key, &input[at + 1..])?;
            Ok(match hint {
                Some(h) => format!("{locator}\t{h}"),
                None => locator,
            }
            .into_bytes())
        }
        GET_HINTED => {
            let (l, h) = split_target(input)?;
            t.get_hinted(&l, h.as_deref())
        }
        EXISTS_HINTED => {
            let (l, h) = split_target(input)?;
            Ok(if t.exists_hinted(&l, h.as_deref())? { b"1".to_vec() } else { b"0".to_vec() })
        }
        DELETE_HINTED => {
            let (l, h) = split_target(input)?;
            t.delete_hinted(&l, h.as_deref()).map(|()| Vec::new())
        }
        QUOTA => match t.quota()? {
            Some(q) => serde_json::to_vec(&q).map_err(|e| Error::msg(format!("quota: {e}"))),
            None => Ok(Vec::new()),
        },
        OVERHEAD => match t.overhead()? {
            Some(o) => serde_json::to_vec(&o).map_err(|e| Error::msg(format!("overhead: {e}"))),
            None => Ok(Vec::new()),
        },
        _ => t.call(op, input),
    }
}

/// A security provider: a device (or service) that answers a challenge
/// derived from the master password, the hardware part of the database
/// password. The same answer must come from [`respond_soft`] with the backup
/// secret, so a lost device can be replaced.
///
/// [`respond_soft`]: FactorProvider::respond_soft
pub trait FactorProvider: Sized + Send + Sync + 'static {
    /// The manifest; mark it with [`Manifest::factor`].
    fn manifest() -> Manifest;
    fn open(host: Host, options: &Options) -> Result<Self>;
    /// The device and what is set up on it, as a JSON object.
    fn status(&self) -> Result<String>;
    /// `Ok` if `enroll` would not overwrite anything.
    fn check_free(&self) -> Result<()>;
    /// Stores the backup secret on the device; never overwrites.
    fn enroll(&self, secret: &[u8]) -> Result<()>;
    /// Removes what `enroll` created (after a failed check).
    fn remove(&self) -> Result<()>;
    /// The device's answer (may wait for a touch).
    fn respond(&self, challenge: &[u8]) -> Result<Vec<u8>>;
    /// The same answer, computed from the backup secret (no device).
    fn respond_soft(&self, secret: &[u8], challenge: &[u8]) -> Result<Vec<u8>>;
    /// Diagnosis text (optional).
    fn probe(&self, _challenge: &[u8]) -> Result<String> {
        Err(Error::msg("no diagnosis"))
    }
}

/// The operations of a security provider over the generic `call`.
#[doc(hidden)]
pub fn factor_call<T: FactorProvider>(t: &T, op: &str, input: &[u8]) -> Result<Vec<u8>> {
    match op {
        "status" => t.status().map(String::into_bytes),
        "check_free" => t.check_free().map(|_| Vec::new()),
        "enroll" => t.enroll(input).map(|_| Vec::new()),
        "remove" => t.remove().map(|_| Vec::new()),
        "respond" => t.respond(input),
        "respond_soft" => {
            // input: secret length (1 byte), secret, challenge
            let n = *input.first().ok_or_else(|| Error::msg("empty input"))? as usize;
            let secret = input.get(1..1 + n).ok_or_else(|| Error::msg("short input"))?;
            t.respond_soft(secret, &input[1 + n..])
        }
        "probe" => t.probe(input).map(String::into_bytes),
        other => Err(Error::msg(format!("unknown operation '{other}'"))),
    }
}

/// Exports a [`FactorProvider`] as a plugin (native library or WASM module).
#[macro_export]
macro_rules! export_factor_plugin {
    ($ty:ty) => {
        #[doc(hidden)]
        pub struct __MistarcsFactor($ty);
        impl $crate::StorageConnector for __MistarcsFactor {
            fn manifest() -> $crate::Manifest {
                <$ty as $crate::FactorProvider>::manifest()
            }
            fn open(host: $crate::Host, options: &$crate::Options) -> $crate::Result<Self> {
                <$ty as $crate::FactorProvider>::open(host, options).map(__MistarcsFactor)
            }
            fn put(&self, _key: &str, _data: &[u8]) -> $crate::Result<String> {
                Err($crate::Error::msg("a security provider stores nothing"))
            }
            fn get(&self, _locator: &str) -> $crate::Result<Vec<u8>> {
                Err($crate::Error::msg("a security provider stores nothing"))
            }
            fn exists(&self, _locator: &str) -> $crate::Result<bool> {
                Err($crate::Error::msg("a security provider stores nothing"))
            }
            fn delete(&self, _locator: &str) -> $crate::Result<()> {
                Err($crate::Error::msg("a security provider stores nothing"))
            }
            fn call(&self, op: &str, input: &[u8]) -> $crate::Result<Vec<u8>> {
                $crate::factor_call(&self.0, op, input)
            }
        }
        $crate::export_storage_plugin!(__MistarcsFactor);
    };
}

/// Exports a [`StorageConnector`] as a plugin: a native library, or a WASM
/// module when built for `wasm32` (same source, two build targets).
#[cfg(not(target_arch = "wasm32"))]
#[macro_export]
macro_rules! export_storage_plugin {
    ($ty:ty) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_plugin_v1() -> *const $crate::abi::PluginV1 {
            static VTABLE: $crate::abi::PluginV1 = $crate::__export::vtable::<$ty>();
            &VTABLE
        }
    };
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub mod __export {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use crate::abi::{self, CapsV1, HostV1, Node, PluginV1, Sink, Slice};
    use crate::{Error, Host, Options, Result, StorageConnector};

    pub const fn vtable<T: StorageConnector>() -> PluginV1 {
        PluginV1 {
            size: std::mem::size_of::<PluginV1>(),
            abi_version: abi::ABI_VERSION,
            manifest: manifest::<T>,
            open: open::<T>,
            close: close::<T>,
            capabilities: capabilities::<T>,
            put: put::<T>,
            get: get::<T>,
            exists: exists::<T>,
            delete: delete::<T>,
            list: list::<T>,
            call: call::<T>,
        }
    }

    /// Runs `f`, turning errors and panics into a status code plus message.
    fn guard(err: Sink, f: impl FnOnce() -> Result<()>) -> i32 {
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(Ok(())) => abi::OK,
            Ok(Err(Error::NotFound(m))) => {
                // SAFETY: the host keeps `err` valid during the call
                unsafe { err.send(m.as_bytes()) };
                abi::NOT_FOUND
            }
            Ok(Err(Error::Full(m))) => {
                unsafe { err.send(m.as_bytes()) };
                abi::FULL
            }
            Ok(Err(Error::Other(m))) => {
                unsafe { err.send(m.as_bytes()) };
                abi::ERROR
            }
            Err(_) => {
                unsafe { err.send(b"the plugin panicked") };
                abi::ERROR
            }
        }
    }

    /// # Safety
    /// `node` must come from `open::<T>`.
    unsafe fn this<'a, T>(node: Node) -> &'a T {
        unsafe { &*(node as *const T) }
    }

    fn text<'a>(s: Slice) -> Result<&'a str> {
        // SAFETY: the host keeps the slice valid during the call
        unsafe { s.as_str() }.map_err(|_| Error::msg("argument is not valid UTF-8"))
    }

    unsafe extern "C" fn manifest<T: StorageConnector>(out: Sink) {
        let _ = catch_unwind(|| {
            let json = serde_json::to_vec(&T::manifest()).unwrap_or_default();
            unsafe { out.send(&json) };
        });
    }

    unsafe extern "C" fn open<T: StorageConnector>(host: *const HostV1, options_json: Slice, out_node: *mut Node, err: Sink) -> i32 {
        guard(err, || {
            if host.is_null() || out_node.is_null() {
                return Err(Error::msg("null pointer from host"));
            }
            let options: Options =
                serde_json::from_slice(unsafe { options_json.as_bytes() }).map_err(|e| Error::msg(format!("invalid options: {e}")))?;
            let host = unsafe { Host::from_raw(host) };
            let node = T::open(host, &options)?;
            unsafe { *out_node = Box::into_raw(Box::new(node)) as Node };
            Ok(())
        })
    }

    unsafe extern "C" fn close<T: StorageConnector>(node: Node) {
        if !node.is_null() {
            let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(node as *mut T) })));
        }
    }

    unsafe extern "C" fn capabilities<T: StorageConnector>(node: Node, out: *mut CapsV1) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let c = unsafe { this::<T>(node) }.capabilities();
            unsafe {
                *out = CapsV1 { max_object_size: c.max_object_size.unwrap_or(0), can_list: c.can_list as u8, streams: c.streams.max(1) }
            };
        }));
    }

    unsafe extern "C" fn put<T: StorageConnector>(node: Node, key: Slice, data: Slice, out_locator: Sink, err: Sink) -> i32 {
        guard(err, || {
            let locator = unsafe { this::<T>(node) }.put(text(key)?, unsafe { data.as_bytes() })?;
            unsafe { out_locator.send(locator.as_bytes()) };
            Ok(())
        })
    }

    unsafe extern "C" fn get<T: StorageConnector>(node: Node, locator: Slice, out_data: Sink, err: Sink) -> i32 {
        guard(err, || {
            let data = unsafe { this::<T>(node) }.get(text(locator)?)?;
            unsafe { out_data.send(&data) };
            Ok(())
        })
    }

    unsafe extern "C" fn exists<T: StorageConnector>(node: Node, locator: Slice, out: *mut u8, err: Sink) -> i32 {
        guard(err, || {
            let found = unsafe { this::<T>(node) }.exists(text(locator)?)?;
            unsafe { *out = found as u8 };
            Ok(())
        })
    }

    unsafe extern "C" fn delete<T: StorageConnector>(node: Node, locator: Slice, err: Sink) -> i32 {
        guard(err, || unsafe { this::<T>(node) }.delete(text(locator)?))
    }

    unsafe extern "C" fn call<T: StorageConnector>(node: Node, op: Slice, input: Slice, out: Sink, err: Sink) -> i32 {
        guard(err, || {
            let answer = super::dispatch_call(unsafe { this::<T>(node) }, text(op)?, unsafe { input.as_bytes() })?;
            unsafe { out.send(&answer) };
            Ok(())
        })
    }

    unsafe extern "C" fn list<T: StorageConnector>(node: Node, out_key: Sink, err: Sink) -> i32 {
        guard(err, || {
            for key in unsafe { this::<T>(node) }.list()? {
                unsafe { out_key.send(key.as_bytes()) };
            }
            Ok(())
        })
    }
}

/// Exports a [`StorageConnector`] as a WASM plugin (see [`wasm_abi`]).
#[cfg(target_arch = "wasm32")]
#[macro_export]
macro_rules! export_storage_plugin {
    ($ty:ty) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_abi() -> u32 {
            $crate::abi::ABI_VERSION
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_alloc(len: usize) -> *mut u8 {
            $crate::__export_wasm::alloc(len)
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_free(ptr: *mut u8, len: usize) {
            unsafe { $crate::__export_wasm::free(ptr, len) }
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_result_ptr() -> *const u8 {
            $crate::__export_wasm::result_ptr()
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_result_len() -> usize {
            $crate::__export_wasm::result_len()
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_manifest() -> i32 {
            $crate::__export_wasm::manifest::<$ty>()
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_open(p: *const u8, l: usize) -> i32 {
            unsafe { $crate::__export_wasm::open::<$ty>(p, l) }
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_capabilities() -> i32 {
            $crate::__export_wasm::capabilities::<$ty>()
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_put(k: *const u8, kl: usize, d: *const u8, dl: usize) -> i32 {
            unsafe { $crate::__export_wasm::put::<$ty>(k, kl, d, dl) }
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_get(p: *const u8, l: usize) -> i32 {
            unsafe { $crate::__export_wasm::get::<$ty>(p, l) }
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_exists(p: *const u8, l: usize) -> i32 {
            unsafe { $crate::__export_wasm::exists::<$ty>(p, l) }
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_delete(p: *const u8, l: usize) -> i32 {
            unsafe { $crate::__export_wasm::delete::<$ty>(p, l) }
        }
        #[unsafe(no_mangle)]
        pub extern "C" fn mistarcs_list() -> i32 {
            $crate::__export_wasm::list::<$ty>()
        }
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn mistarcs_call(o: *const u8, ol: usize, i: *const u8, il: usize) -> i32 {
            unsafe { $crate::__export_wasm::call::<$ty>(o, ol, i, il) }
        }
    };
}

/// The guest side of the WASM interface. One instance serves one node: the
/// opened connector lives in `NODE`, results in `RESULT` until the next call.
#[cfg(target_arch = "wasm32")]
#[doc(hidden)]
pub mod __export_wasm {
    use std::any::Any;
    use std::sync::{Mutex, OnceLock};

    use crate::abi;
    use crate::{Error, Host, Options, Result, StorageConnector};

    static NODE: OnceLock<Box<dyn Any + Send + Sync>> = OnceLock::new();
    static RESULT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

    pub fn alloc(len: usize) -> *mut u8 {
        let mut v = Vec::<u8>::with_capacity(len.max(1));
        let p = v.as_mut_ptr();
        std::mem::forget(v);
        p
    }

    /// # Safety
    /// `ptr` / `len` must come from [`alloc`].
    pub unsafe fn free(ptr: *mut u8, len: usize) {
        if !ptr.is_null() {
            drop(unsafe { Vec::from_raw_parts(ptr, 0, len.max(1)) });
        }
    }

    pub fn result_ptr() -> *const u8 {
        RESULT.lock().unwrap_or_else(|e| e.into_inner()).as_ptr()
    }

    pub fn result_len() -> usize {
        RESULT.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Stores the outcome in the result buffer and returns the status code.
    fn done(r: Result<Vec<u8>>) -> i32 {
        let (code, bytes) = match r {
            Ok(b) => (abi::OK, b),
            Err(Error::NotFound(m)) => (abi::NOT_FOUND, m.into_bytes()),
            Err(Error::Full(m)) => (abi::FULL, m.into_bytes()),
            Err(Error::Other(m)) => (abi::ERROR, m.into_bytes()),
        };
        *RESULT.lock().unwrap_or_else(|e| e.into_inner()) = bytes;
        code
    }

    unsafe fn bytes<'a>(p: *const u8, l: usize) -> &'a [u8] {
        if l == 0 || p.is_null() { &[] } else { unsafe { std::slice::from_raw_parts(p, l) } }
    }

    unsafe fn text<'a>(p: *const u8, l: usize) -> Result<&'a str> {
        std::str::from_utf8(unsafe { bytes(p, l) }).map_err(|_| Error::msg("argument is not valid UTF-8"))
    }

    fn node<T: StorageConnector>() -> Result<&'static T> {
        NODE.get().and_then(|n| n.downcast_ref::<T>()).ok_or_else(|| Error::msg("node is not open"))
    }

    pub fn manifest<T: StorageConnector>() -> i32 {
        done(serde_json::to_vec(&T::manifest()).map_err(|e| Error::msg(e.to_string())))
    }

    /// # Safety
    /// Pointer and length into the guest memory, written by the host.
    pub unsafe fn open<T: StorageConnector>(p: *const u8, l: usize) -> i32 {
        done((|| {
            let options: Options = serde_json::from_slice(unsafe { bytes(p, l) }).map_err(|e| Error::msg(format!("invalid options: {e}")))?;
            let n = T::open(Host::wasm(), &options)?;
            NODE.set(Box::new(n)).map_err(|_| Error::msg("node is already open"))?;
            Ok(Vec::new())
        })())
    }

    pub fn capabilities<T: StorageConnector>() -> i32 {
        done(node::<T>().map(|n| {
            let c = n.capabilities();
            serde_json::json!({ "max_object_size": c.max_object_size, "can_list": c.can_list, "streams": c.streams })
                .to_string()
                .into_bytes()
        }))
    }

    /// # Safety
    /// Pointers and lengths into the guest memory, written by the host.
    pub unsafe fn put<T: StorageConnector>(k: *const u8, kl: usize, d: *const u8, dl: usize) -> i32 {
        done((|| Ok(node::<T>()?.put(unsafe { text(k, kl) }?, unsafe { bytes(d, dl) })?.into_bytes()))())
    }

    /// # Safety
    /// As [`put`].
    pub unsafe fn get<T: StorageConnector>(p: *const u8, l: usize) -> i32 {
        done((|| node::<T>()?.get(unsafe { text(p, l) }?))())
    }

    /// # Safety
    /// As [`put`].
    pub unsafe fn exists<T: StorageConnector>(p: *const u8, l: usize) -> i32 {
        done((|| Ok(vec![node::<T>()?.exists(unsafe { text(p, l) }?)? as u8]))())
    }

    /// # Safety
    /// As [`put`].
    pub unsafe fn delete<T: StorageConnector>(p: *const u8, l: usize) -> i32 {
        done((|| node::<T>()?.delete(unsafe { text(p, l) }?).map(|_| Vec::new()))())
    }

    pub fn list<T: StorageConnector>() -> i32 {
        done(node::<T>().and_then(|n| n.list()).map(|keys| keys.join("\n").into_bytes()))
    }

    /// # Safety
    /// Pointers and lengths into the guest memory, written by the host.
    pub unsafe fn call<T: StorageConnector>(o: *const u8, ol: usize, i: *const u8, il: usize) -> i32 {
        done((|| crate::dispatch_call(node::<T>()?, unsafe { text(o, ol) }?, unsafe { bytes(i, il) }))())
    }
}
