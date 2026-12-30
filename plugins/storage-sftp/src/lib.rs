//! SFTP storage plugin (russh + russh-sftp, pure Rust, the same libraries as
//! the former built-in connector).
//!
//! The TCP connection comes from the host, so it goes through the transport
//! layer (direct or SOCKS/Tor, per-node isolation). The SSH library is async:
//! every connection runs on its own small single-threaded runtime inside the
//! plugin, reading from the host stream with a time limit (host API 1.2), so
//! the runtime never blocks forever while it has other work to do.
//!
//! Options (compatible with the former built-in `sftp`): `host`, `user`
//! (required), `port` (default 22), `password` or `key_file` (the host reads
//! the file) [+ `key_passphrase`], `root` (default `mistarcs`, relative to the
//! login directory), `host_key` (required: the server's `SHA256:…`
//! fingerprint, or `any` to switch verification off for a trusted local
//! server), `max_object_size`, `streams` (parallel connections, default 4).
//! Verifying the host key matters most over Tor, where an exit node could
//! pretend to be the server.

use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use mistarcs_plugin_sdk::*;
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long a read waits for data before the runtime gets control back, by
/// the number of reads in a row that found nothing: first just look (other
/// tasks of the SSH library may have work to do), then wait longer and
/// longer while the connection stays quiet, so an idle runtime does not spin.
const BACKOFF_MS: [u32; 8] = [0, 0, 0, 1, 2, 5, 10, 20];

/// A host stream as an async stream for the SSH library.
struct Io {
    stream: HostStream,
    idle: usize,
}

impl AsyncRead for Io {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let wait = BACKOFF_MS[this.idle.min(BACKOFF_MS.len() - 1)];
        match this.stream.read_timeout(buf.initialize_unfilled(), wait) {
            Ok(Some(n)) => {
                this.idle = 0;
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Ok(None) => {
                // nothing yet: let the runtime run other tasks, then look again
                this.idle += 1;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.idle = 0; // an answer will follow soon
        Poll::Ready(this.stream.write(buf))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Host-key check: the pinned SHA256 fingerprint, or any key for `any`.
struct Verifier {
    pinned: Option<String>,
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> std::result::Result<bool, Self::Error> {
        let Some(want) = &self.pinned else {
            return Ok(true);
        };
        match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => Ok(fingerprints_match(want, &key.fingerprint(HashAlg::Sha256).to_string())),
            PublicKeyOrCertificate::Certificate(_) => Ok(false), // certificate pinning is not supported
        }
    }
}

/// Compares SHA256 fingerprints, tolerating the `SHA256:` prefix and base64
/// padding. Base64 is case-sensitive, so it is not lowercased.
fn fingerprints_match(want: &str, got: &str) -> bool {
    let norm = |s: &str| s.trim().trim_start_matches("SHA256:").trim_end_matches('=').to_string();
    norm(want) == norm(got)
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

fn is_missing(e: &russh_sftp::client::error::Error) -> bool {
    matches!(e, russh_sftp::client::error::Error::Status(s) if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile)
}

enum Auth {
    Password(String),
    Key(Arc<russh::keys::PrivateKey>),
}

struct Config {
    host: String,
    port: u16,
    user: String,
    auth: Auth,
    root: String,
    host_key: Option<String>,
}

/// One SSH connection with its SFTP session, on its own runtime.
struct Conn {
    rt: tokio::runtime::Runtime,
    _handle: Handle<Verifier>,
    sftp: SftpSession,
}

type Fut<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + 'a>>;

struct Sftp {
    host: Host,
    cfg: Config,
    max_object_size: Option<u64>,
    streams: u32,
    pool: Mutex<Vec<Conn>>,
}

impl Sftp {
    fn connect(&self) -> Result<Conn> {
        let c = &self.cfg;
        // event_interval(1): look at the waiting operation after every task
        // run. With the default (61), an answer that is already there waits
        // for up to 61 polls of the reading task, each of which may wait for
        // data (see BACKOFF_MS): seconds per operation instead of milliseconds.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .event_interval(1)
            .build()
            .map_err(|e| Error::msg(format!("runtime: {e}")))?;
        let stream = Io { stream: self.host.tcp_connect(&c.host, c.port)?, idle: 0 };
        let t0 = self.host.now_ms();
        let step = |what: &str| self.host.log(Level::Debug, &format!("{what} after {} ms", self.host.now_ms() - t0));
        let (handle, sftp) = rt.block_on(async {
            let config = Arc::new(client::Config::default());
            let verifier = Verifier { pinned: c.host_key.clone() };
            let mut handle = client::connect_stream(config, stream, verifier).await.map_err(|e| {
                let msg = e.to_string();
                if msg.contains("UnknownKey") || msg.to_lowercase().contains("unknown key") {
                    Error::msg(format!("SSH host key of {}:{} does not match host_key", c.host, c.port))
                } else {
                    Error::msg(format!("SSH connection to {}:{} failed: {msg}", c.host, c.port))
                }
            })?;
            let ok = match &c.auth {
                Auth::Password(pw) => handle.authenticate_password(&c.user, pw).await,
                Auth::Key(key) => {
                    let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
                    handle.authenticate_publickey(&c.user, PrivateKeyWithHashAlg::new(key.clone(), hash)).await
                }
            }
            .map_err(|e| Error::msg(format!("SSH authentication failed: {e}")))?
            .success();
            step("SSH handshake and login");
            if !ok {
                return Err(Error::msg(format!("SSH authentication rejected for user '{}'", c.user)));
            }
            let channel = handle.channel_open_session().await.map_err(|e| Error::msg(format!("cannot open SSH session: {e}")))?;
            channel.request_subsystem(true, "sftp").await.map_err(|e| Error::msg(format!("server has no SFTP subsystem: {e}")))?;
            let sftp = SftpSession::new(channel.into_stream()).await.map_err(|e| Error::msg(format!("cannot start SFTP: {e}")))?;
            let _ = sftp.create_dir(&c.root).await; // "already exists" is fine
            step("SFTP session ready");
            Ok::<_, Error>((handle, sftp))
        })?;
        Ok(Conn { rt, _handle: handle, sftp })
    }

    /// Runs `op` on a pooled connection; a failure (other than "not found")
    /// is retried once on a fresh connection.
    fn with<T>(&self, op: impl for<'a> Fn(&'a SftpSession) -> Fut<'a, T>) -> Result<T> {
        let pooled = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let (mut conn, fresh) = match pooled {
            Some(c) => (c, false),
            None => (self.connect()?, true),
        };
        let t0 = self.host.now_ms();
        let mut result = conn.rt.block_on(op(&conn.sftp));
        self.host.log(Level::Debug, &format!("operation took {} ms", self.host.now_ms() - t0));
        if matches!(result, Err(Error::Other(_))) && !fresh {
            conn = self.connect()?;
            result = conn.rt.block_on(op(&conn.sftp));
        }
        if !matches!(result, Err(Error::Other(_))) {
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < self.streams as usize {
                pool.push(conn);
            }
        }
        result
    }

    fn path(&self, key: &str) -> Result<String> {
        check_name(key)?;
        Ok(format!("{}/{}", self.cfg.root, key))
    }
}

impl StorageConnector for Sftp {
    fn manifest() -> Manifest {
        Manifest::new("sftp", "SFTP", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Tcp)
            .option("host", &["required", "identity"], "SSH server")
            .option("port", &["identity"], "port")
            .default_value("22")
            .option("user", &["required", "identity"], "login name")
            .option("password", &["secret"], "password (empty if you use a key file)")
            .option("key_file", &["file"], "private key file (empty if you use a password)")
            .option("key_passphrase", &["secret"], "passphrase of the key file (empty if none)")
            .option("root", &["identity", "advanced"], "directory for the fragments")
            .default_value("mistarcs")
            .option("host_key", &["required"], "the server's key fingerprint, SHA256:… (on the server: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub), or 'any' (insecure)")
            .option("max_object_size", &["advanced"], "largest fragment in bytes")
            .option("streams", &["advanced"], "parallel connections")
            .default_value("4")
            .describe("SFTP over SSH (pure Rust), on a TCP connection from the host: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let auth = if let Some(key) = options.get("key_file").filter(|k| !k.trim().is_empty()) {
            let key = russh::keys::decode_secret_key(key, options.get("key_passphrase").map(String::as_str))
                .map_err(|e| Error::msg(format!("cannot load the key in key_file: {e}")))?;
            Auth::Key(Arc::new(key))
        } else if let Some(pw) = options.get("password") {
            Auth::Password(pw.clone())
        } else {
            return Err(Error::msg("sftp needs 'password' or 'key_file'"));
        };
        let host_key = match get("host_key").as_deref() {
            None => {
                return Err(Error::msg(
                    "sftp needs 'host_key' (the server's SHA256 fingerprint, e.g. host_key=\"SHA256:…\"; or host_key=\"any\" to disable verification for a trusted local server)",
                ));
            }
            Some("any") => None,
            Some(fp) => Some(fp.to_string()),
        };
        let root = get("root").map(|r| r.trim_matches('/').to_string()).filter(|r| !r.is_empty()).unwrap_or_else(|| "mistarcs".into());
        let cfg = Config {
            host: get("host").ok_or_else(|| Error::msg("missing option 'host'"))?,
            port: get("port").map(|p| p.parse().map_err(|_| Error::msg("invalid port"))).transpose()?.unwrap_or(22),
            user: get("user").ok_or_else(|| Error::msg("missing option 'user'"))?,
            auth,
            root,
            host_key,
        };
        let max_object_size = get("max_object_size").map(|v| v.parse().map_err(|_| Error::msg("invalid max_object_size"))).transpose()?;
        let streams = get("streams").and_then(|s| s.parse().ok()).unwrap_or(4u32).max(1);
        Ok(Self { host, cfg, max_object_size, streams, pool: Mutex::new(Vec::new()) })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: self.max_object_size, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        let path = self.path(key)?;
        let data: Arc<[u8]> = Arc::from(data);
        self.with(|s| {
            let (path, data) = (path.clone(), data.clone());
            Box::pin(async move { s.write(path.as_str(), &data).await.map_err(|e| Error::msg(format!("sftp write failed: {e}"))) })
        })?;
        Ok(key.to_string())
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        let path = self.path(locator)?;
        self.with(|s| {
            let path = path.clone();
            Box::pin(async move {
                s.read(path.as_str()).await.map_err(|e| if is_missing(&e) { Error::not_found(&path) } else { Error::msg(format!("sftp read failed: {e}")) })
            })
        })
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        let path = self.path(locator)?;
        self.with(|s| {
            let path = path.clone();
            Box::pin(async move { s.try_exists(path.as_str()).await.map_err(|e| Error::msg(format!("sftp stat failed: {e}"))) })
        })
    }

    fn delete(&self, locator: &str) -> Result<()> {
        let path = self.path(locator)?;
        self.with(|s| {
            let path = path.clone();
            Box::pin(async move {
                match s.remove_file(path.as_str()).await {
                    Ok(()) => Ok(()),
                    Err(e) if is_missing(&e) => Ok(()),
                    Err(e) => Err(Error::msg(format!("sftp remove failed: {e}"))),
                }
            })
        })
    }

    /// The file system's size (`statvfs@openssh.com`), if the server offers it.
    fn quota(&self) -> Result<Option<Quota>> {
        let root = self.cfg.root.clone();
        self.with(|s| {
            let root = root.clone();
            Box::pin(async move {
                // the root may not exist yet: then ask for the login directory
                let info = match s.fs_info(root.as_str()).await {
                    Ok(i) => i,
                    Err(_) => s.fs_info(".").await.map_err(|e| Error::msg(format!("sftp statvfs failed: {e}")))?,
                };
                Ok(info.map(|v| statvfs_quota(v.fragment_size, v.blocks, v.blocks_free, v.blocks_avail)))
            })
        })
    }

    fn list(&self) -> Result<Vec<String>> {
        let root = self.cfg.root.clone();
        self.with(|s| {
            let root = root.clone();
            Box::pin(async move {
                let dir = s.read_dir(root.as_str()).await.map_err(|e| Error::msg(format!("sftp list failed: {e}")))?;
                Ok(dir.map(|e| e.file_name()).filter(|n| check_name(n).is_ok()).collect())
            })
        })
    }
}

/// statvfs counts in fragments; `blocks_avail` is what an unprivileged user may
/// use, `blocks_free` includes the part reserved for root. Used is the whole
/// file system, not only MistARCs (as a drive reports it).
fn statvfs_quota(fragment: u64, blocks: u64, free: u64, avail: u64) -> Quota {
    Quota {
        total: Some(blocks.saturating_mul(fragment)),
        used: Some(blocks.saturating_sub(free).saturating_mul(fragment)),
        free: Some(avail.saturating_mul(fragment)),
        unlimited: false,
    }
}

export_storage_plugin!(Sftp);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_from_statvfs() {
        assert_eq!(statvfs_quota(4096, 1000, 300, 250), Quota { total: Some(4_096_000), used: Some(2_867_200), free: Some(1_024_000), unlimited: false });
    }

    #[test]
    fn fingerprint_matching() {
        let fp = "SHA256:abcDEF123+/ghiJKL";
        assert!(fingerprints_match(fp, fp));
        assert!(fingerprints_match("abcDEF123+/ghiJKL", fp));
        assert!(fingerprints_match("SHA256:abcDEF123+/ghiJKL==", fp));
        assert!(!fingerprints_match("SHA256:abcdef123+/ghijkl", fp), "base64 is case-sensitive");
        assert!(!fingerprints_match("SHA256:other", fp));
    }
}
