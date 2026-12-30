//! SMB storage plugin: fragments as files in a folder of an SMB share
//! (Samba, Windows, NAS devices), with an SMB 3.1.1 client of its own.
//!
//! The TCP connection is opened by the host, so it goes through the transport
//! layer (direct or SOCKS/Tor, per-node isolation); no system SMB client and
//! no mount are needed, and the plugin runs as WASM too (Tails).
//!
//! Security: SMB 3.1.1 only (pre-authentication integrity), NTLMv2 sign-in,
//! every request signed (AES-CMAC); guest sessions are refused. The fragments
//! are encrypted before they reach the plugin, so SMB encryption (AES-GCM)
//! is off by default and used when the share demands it, or with
//! `encrypt = auto` (whenever offered: hides folder names) or `required`.
//!
//! Options: `host`, `share`, `user`, `password` (required), `port` (445),
//! `domain` (empty: the server's), `root` (folder in the share, default
//! `mistarcs`), `encrypt` (`off` | `auto` | `required`), `streams` (4).

mod ntlm;
mod smb;

use std::sync::Mutex;

use mistarcs_plugin_sdk::*;
use smb::{Conn, Encrypt, Params, Status};

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.len() <= 200 && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

/// An SMB status as a plugin error (missing files as `NotFound`).
fn status(what: &str, s: Status) -> Error {
    match s.0 {
        smb::STATUS_OBJECT_NAME_NOT_FOUND | smb::STATUS_OBJECT_PATH_NOT_FOUND => Error::not_found(what),
        u32::MAX => Error::msg(format!("SMB: {what}: connection failed")),
        code => Error::msg(format!("SMB: {what}: {}", smb::status_text(code))),
    }
}

struct Smb {
    host: Host,
    params: Params,
    /// folder in the share, components separated by `\`
    root: String,
    streams: u32,
    pool: Mutex<Vec<Conn>>,
}

impl Smb {
    fn path(&self, key: &str) -> String {
        if self.root.is_empty() { key.to_string() } else { format!("{}\\{key}", self.root) }
    }

    /// Runs `op` on a pooled connection; retries once on a fresh one when the
    /// pooled connection turns out to be dead.
    fn connect(&self) -> Result<Conn> {
        let c = Conn::open(self.host, &self.params)?;
        let how = if c.encrypted() { "encrypted (AES-GCM)" } else { "signed (AES-CMAC)" };
        self.host.log(Level::Debug, &format!("smb: connected to {}\\{}, SMB 3.1.1, {how}", self.params.host, self.params.share));
        Ok(c)
    }

    fn with<T>(&self, mut op: impl FnMut(&mut Conn) -> Result<T>) -> Result<T> {
        let pooled = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let (mut c, fresh) = match pooled {
            Some(c) => (c, false),
            None => (self.connect()?, true),
        };
        let mut result = op(&mut c);
        if !fresh && c.broken {
            c = self.connect()?;
            result = op(&mut c);
        }
        if !c.broken {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < self.streams as usize {
                pool.push(c);
            }
        }
        result
    }

    /// Creates the root folder (each level).
    fn make_root(&self, c: &mut Conn) -> Result<()> {
        let mut path = String::new();
        for part in self.root.split('\\') {
            if !path.is_empty() {
                path.push('\\');
            }
            path.push_str(part);
            let (id, _) = c
                .create(&path, smb::FILE_READ_ATTRIBUTES | smb::SYNCHRONIZE, smb::ATTR_DIRECTORY, smb::FILE_OPEN_IF, smb::FILE_DIRECTORY_FILE)
                .map_err(|s| status(&format!("folder {path}"), s))?;
            c.close(&id)?;
        }
        Ok(())
    }

    fn write(&self, c: &mut Conn, key: &str, data: &[u8]) -> std::result::Result<(), (bool, Error)> {
        let path = self.path(key);
        let access = smb::FILE_WRITE_DATA | smb::FILE_READ_ATTRIBUTES | smb::DELETE | smb::SYNCHRONIZE;
        let (id, _) = c
            .create(&path, access, smb::ATTR_NORMAL, smb::FILE_OVERWRITE_IF, smb::FILE_NON_DIRECTORY_FILE)
            .map_err(|s| (s.0 == smb::STATUS_OBJECT_PATH_NOT_FOUND, status(key, s)))?;
        let written = c.write_all(&id, data);
        let closed = c.close(&id);
        if let Err(e) = written.and(closed) {
            // no half-written fragment left behind
            if !c.broken {
                let _ = self.remove(c, key);
            }
            return Err((false, e));
        }
        Ok(())
    }

    fn remove(&self, c: &mut Conn, key: &str) -> Result<()> {
        match c.create(&self.path(key), smb::DELETE | smb::FILE_READ_ATTRIBUTES, 0, smb::FILE_OPEN, smb::FILE_NON_DIRECTORY_FILE | smb::FILE_DELETE_ON_CLOSE) {
            Ok((id, _)) => c.close(&id),
            Err(s) if matches!(s.0, smb::STATUS_OBJECT_NAME_NOT_FOUND | smb::STATUS_OBJECT_PATH_NOT_FOUND) => Ok(()),
            Err(s) => Err(status(key, s)),
        }
    }
}

impl StorageConnector for Smb {
    fn manifest() -> Manifest {
        Manifest::new("smb", "SMB share", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Tcp)
            .option("host", &["required", "identity"], "SMB server (name or address)")
            .option("share", &["required", "identity"], "share name")
            .option("user", &["required", "identity"], "user name")
            .option("password", &["required", "secret"], "password")
            .option("port", &["identity", "advanced"], "port")
            .default_value("445")
            .option("domain", &["advanced"], "domain or workgroup (empty: the server's)")
            .option("root", &["identity", "advanced"], "folder in the share for the fragments")
            .default_value("mistarcs")
            .option("encrypt", &["advanced"], "off (sign only; the fragments are encrypted already; shares that demand encryption get it), auto (encrypt whenever the server offers it), or required")
            .default_value("off")
            .option("streams", &["advanced"], "parallel connections")
            .default_value("4")
            .describe("Fragments as files on an SMB share (Samba, Windows, NAS): SMB 3.1.1, signed (encrypted where the share demands it), with its own client on a TCP connection from the host: goes through Tor like every other connector; no mount needed.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let need = |k: &str| get(k).ok_or_else(|| Error::msg(format!("missing option '{k}'")));
        let encrypt = match get("encrypt").as_deref() {
            None | Some("off") => Encrypt::Off,
            Some("auto") => Encrypt::Auto,
            Some("required") => Encrypt::Required,
            Some(o) => return Err(Error::msg(format!("encrypt must be auto, required or off, not '{o}'"))),
        };
        let share = need("share")?.trim_matches(['\\', '/']).to_string();
        if share.is_empty() || share.contains(['\\', '/']) {
            return Err(Error::msg("share is a single name, e.g. 'data' (use root for a folder inside it)"));
        }
        let root = get("root").unwrap_or_else(|| "mistarcs".into());
        let parts: Vec<&str> = root.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
        if parts.iter().any(|p| *p == "." || *p == ".." || p.contains([':', '*', '?', '"', '<', '>', '|'])) {
            return Err(Error::msg(format!("invalid root folder '{root}'")));
        }
        let params = Params {
            host: need("host")?,
            port: get("port").map(|p| p.parse().map_err(|_| Error::msg("invalid port"))).transpose()?.unwrap_or(445),
            share,
            user: need("user")?,
            password: options.get("password").cloned().filter(|p| !p.is_empty()).ok_or_else(|| Error::msg("missing option 'password'"))?,
            domain: get("domain").unwrap_or_default(),
            encrypt,
        };
        let streams = get("streams").and_then(|s| s.parse().ok()).unwrap_or(4u32).clamp(1, 32);
        Ok(Self { host, params, root: parts.join("\\"), streams, pool: Mutex::new(Vec::new()) })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: None, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        self.with(|c| match self.write(c, key, data) {
            Ok(()) => Ok(()),
            Err((true, _)) if !self.root.is_empty() => {
                self.make_root(c)?;
                self.write(c, key, data).map_err(|(_, e)| e)
            }
            Err((_, e)) => Err(e),
        })?;
        Ok(key.to_string())
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        self.with(|c| {
            let access = smb::FILE_READ_DATA | smb::FILE_READ_ATTRIBUTES | smb::SYNCHRONIZE;
            let (id, size) = c.create(&self.path(locator), access, 0, smb::FILE_OPEN, smb::FILE_NON_DIRECTORY_FILE).map_err(|s| status(locator, s))?;
            let data = c.read_all(&id, size);
            let closed = c.close(&id);
            let data = data?;
            closed?;
            Ok(data)
        })
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        self.with(|c| match c.create(&self.path(locator), smb::FILE_READ_ATTRIBUTES, 0, smb::FILE_OPEN, smb::FILE_NON_DIRECTORY_FILE) {
            Ok((id, _)) => c.close(&id).map(|_| true),
            Err(s) if matches!(s.0, smb::STATUS_OBJECT_NAME_NOT_FOUND | smb::STATUS_OBJECT_PATH_NOT_FOUND) => Ok(false),
            Err(s) => Err(status(locator, s)),
        })
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        self.with(|c| self.remove(c, locator))
    }

    /// The size of the share's volume (the root folder, or the share itself
    /// while nothing is stored yet).
    fn quota(&self) -> Result<Option<Quota>> {
        self.with(|c| {
            let access = smb::FILE_READ_ATTRIBUTES | smb::SYNCHRONIZE;
            let (id, _) = match c.create(&self.root, access, 0, smb::FILE_OPEN, smb::FILE_DIRECTORY_FILE) {
                Ok(v) => v,
                Err(s) if matches!(s.0, smb::STATUS_OBJECT_NAME_NOT_FOUND | smb::STATUS_OBJECT_PATH_NOT_FOUND) => {
                    c.create("", access, 0, smb::FILE_OPEN, smb::FILE_DIRECTORY_FILE).map_err(|s| status("share", s))?
                }
                Err(s) => return Err(status("root folder", s)),
            };
            let size = c.fs_size(&id);
            let closed = c.close(&id);
            let (total, free) = size?;
            closed?;
            // used: the whole volume, not only MistARCs (as a drive reports it)
            Ok(Some(Quota { total: Some(total), used: Some(total.saturating_sub(free)), free: Some(free), unlimited: false }))
        })
    }

    fn list(&self) -> Result<Vec<String>> {
        self.with(|c| {
            let access = smb::FILE_READ_DATA | smb::FILE_READ_ATTRIBUTES | smb::SYNCHRONIZE;
            let (id, _) = match c.create(&self.root, access, 0, smb::FILE_OPEN, smb::FILE_DIRECTORY_FILE) {
                Ok(v) => v,
                Err(s) if matches!(s.0, smb::STATUS_OBJECT_NAME_NOT_FOUND | smb::STATUS_OBJECT_PATH_NOT_FOUND) => return Ok(Vec::new()),
                Err(s) => return Err(status("root folder", s)),
            };
            let names = c.list_dir(&id);
            let closed = c.close(&id);
            let names = names?;
            closed?;
            Ok(names.into_iter().filter(|n| check_name(n).is_ok()).collect())
        })
    }
}

export_storage_plugin!(Smb);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(check_name("0b7c8f2e-1111.avi").is_ok());
        assert!(check_name(".hidden").is_err());
        assert!(check_name("a\\b").is_err());
        assert!(check_name("..").is_err());
    }

    #[test]
    fn manifest_options() {
        let m = Smb::manifest();
        assert_eq!(m.kind, "smb");
        let secret: Vec<_> = m.options.iter().filter(|o| o.secret).map(|o| o.name.as_str()).collect();
        assert_eq!(secret, ["password"]);
        let asked: Vec<_> = m.options.iter().filter(|o| !o.advanced).map(|o| o.name.as_str()).collect();
        assert_eq!(asked, ["host", "share", "user", "password"]);
    }
}
