//! FTP / FTPS storage plugin.
//!
//! Every connection — control and data — is opened by the host, so FTP goes
//! through the host's transport (direct or SOCKS/Tor, per-node isolation) like
//! every other connector, and FTPS uses the host's TLS and certificate policy.
//!
//! Options (compatible with the former built-in `ftp` connector, so the plugin
//! can replace it without moving data):
//! - `endpoint` (required): `ftp://host[:port]`, or `ftps://host[:port]` for
//!   explicit TLS (`AUTH TLS`, data channels protected with `PROT P`)
//! - `user`, `password` (default: anonymous)
//! - `root` (default `/mistarcs`): directory for the fragments, created if needed
//! - `streams` (default 2): parallel control connections
//!
//! Passive data connections always go to the host name of the control
//! connection, never to the address in the server's reply: behind NAT that
//! address is often private, and an onion service has none at all.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Mutex;

use mistarcs_plugin_sdk::*;

struct Config {
    host: String,
    port: u16,
    tls: bool,
    user: String,
    password: String,
    root: String,
}

fn parse_endpoint(endpoint: &str) -> Result<(String, u16, bool)> {
    let e = endpoint.trim();
    let (tls, rest) = if let Some(r) = e.strip_prefix("ftps://") {
        (true, r)
    } else if let Some(r) = e.strip_prefix("ftp://") {
        (false, r)
    } else {
        (false, e)
    };
    let hostport = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| Error::msg(format!("invalid port in '{endpoint}'")))?),
        None => (hostport, 21),
    };
    if host.is_empty() {
        return Err(Error::msg(format!("no host in '{endpoint}'")));
    }
    Ok((host.to_string(), port, tls))
}

/// One logged-in control connection.
struct Session {
    ctl: BufReader<HostStream>,
}

/// A server reply: code and text (last line).
struct Reply {
    code: u16,
    text: String,
}

/// A refused upload; 452 (insufficient storage) and 552 (exceeded storage
/// allocation) say the server is full.
fn store_error(r: &Reply) -> Error {
    let text = format!("FTP upload: {}", r.text);
    if r.code == 452 || r.code == 552 { Error::full(text) } else { Error::msg(text) }
}

impl Session {
    fn read_reply(&mut self) -> Result<Reply> {
        let mut line = String::new();
        if self.ctl.read_line(&mut line)? == 0 {
            return Err(Error::msg("FTP server closed the connection"));
        }
        let code: u16 = line.get(..3).and_then(|c| c.parse().ok()).ok_or_else(|| Error::msg(format!("bad FTP reply: {}", line.trim_end())))?;
        // multi-line reply: "123-..." until "123 ..."
        if line.as_bytes().get(3) == Some(&b'-') {
            let end = format!("{code} ");
            loop {
                line.clear();
                if self.ctl.read_line(&mut line)? == 0 {
                    return Err(Error::msg("FTP server closed the connection"));
                }
                if line.starts_with(&end) {
                    break;
                }
            }
        }
        Ok(Reply { code, text: line.trim_end().to_string() })
    }

    fn send(&mut self, cmd: &str) -> Result<()> {
        let s = self.ctl.get_mut();
        s.write_all(cmd.as_bytes())?;
        s.write_all(b"\r\n")?;
        Ok(())
    }

    fn cmd(&mut self, cmd: &str) -> Result<Reply> {
        self.send(cmd)?;
        self.read_reply()
    }

    /// Sends `cmd` and requires a reply in `ok`.
    fn expect(&mut self, cmd: &str, ok: &[u16]) -> Result<Reply> {
        let r = self.cmd(cmd)?;
        if ok.contains(&r.code) {
            Ok(r)
        } else {
            let shown = if cmd.starts_with("PASS ") { "PASS ***" } else { cmd };
            Err(Error::msg(format!("FTP {shown}: {}", r.text)))
        }
    }

    fn open(host: &Host, c: &Config) -> Result<Self> {
        let mut s = Self { ctl: BufReader::new(host.tcp_connect(&c.host, c.port)?) };
        let greeting = s.read_reply()?;
        if greeting.code != 220 {
            return Err(Error::msg(format!("FTP server not ready: {}", greeting.text)));
        }
        if c.tls {
            s.expect("AUTH TLS", &[234])?;
            if !s.ctl.buffer().is_empty() {
                return Err(Error::msg("unexpected data before the TLS handshake"));
            }
            s.ctl.get_mut().start_tls(&c.host)?;
        }
        let r = s.cmd(&format!("USER {}", c.user))?;
        match r.code {
            230 => {}
            331 | 332 => {
                s.expect(&format!("PASS {}", c.password), &[230, 202])?;
            }
            _ => return Err(Error::msg(format!("FTP login failed: {}", r.text))),
        }
        if c.tls {
            s.expect("PBSZ 0", &[200])?;
            s.expect("PROT P", &[200])?;
        }
        s.expect("TYPE I", &[200])?;
        s.enter_root(&c.root)?;
        Ok(s)
    }

    /// Changes into `root`, creating missing directories.
    fn enter_root(&mut self, root: &str) -> Result<()> {
        if self.cmd(&format!("CWD {root}"))?.code == 250 {
            return Ok(());
        }
        let absolute = root.starts_with('/');
        if absolute {
            self.expect("CWD /", &[250])?;
        }
        for part in root.split('/').filter(|p| !p.is_empty()) {
            if self.cmd(&format!("CWD {part}"))?.code != 250 {
                self.expect(&format!("MKD {part}"), &[257])?;
                self.expect(&format!("CWD {part}"), &[250])?;
            }
        }
        Ok(())
    }

    /// Opens a passive data connection (EPSV, else PASV), always to the
    /// control connection's host name.
    fn data(&mut self, host: &Host, c: &Config) -> Result<HostStream> {
        let r = self.cmd("EPSV")?;
        let port = if r.code == 229 {
            // "229 Entering Extended Passive Mode (|||port|)"
            r.text
                .rsplit("|||")
                .next()
                .and_then(|t| t.split('|').next())
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or_else(|| Error::msg(format!("bad EPSV reply: {}", r.text)))?
        } else {
            let r = self.expect("PASV", &[227])?;
            // "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"
            let inner = r.text.split('(').nth(1).and_then(|t| t.split(')').next()).ok_or_else(|| Error::msg(format!("bad PASV reply: {}", r.text)))?;
            let nums: Vec<u16> = inner.split(',').filter_map(|n| n.trim().parse().ok()).collect();
            if nums.len() != 6 {
                return Err(Error::msg(format!("bad PASV reply: {}", r.text)));
            }
            nums[4] * 256 + nums[5]
        };
        host.tcp_connect(&c.host, port)
    }

    /// After the server accepted a transfer command: protect the data channel.
    fn secure(&self, data: &mut HostStream, c: &Config) -> Result<()> {
        if c.tls {
            data.start_tls(&c.host)?;
        }
        Ok(())
    }

    fn store(&mut self, host: &Host, c: &Config, name: &str, bytes: &[u8]) -> Result<()> {
        let mut data = self.data(host, c)?;
        let r = self.cmd(&format!("STOR {name}"))?;
        if r.code != 125 && r.code != 150 {
            return Err(store_error(&r));
        }
        self.secure(&mut data, c)?;
        data.write_all(bytes)?;
        drop(data); // end of file for the server
        self.read_reply().and_then(|r| if r.code == 226 || r.code == 250 { Ok(()) } else { Err(store_error(&r)) })
    }

    fn retrieve(&mut self, host: &Host, c: &Config, name: &str) -> Result<Vec<u8>> {
        let mut data = self.data(host, c)?;
        let r = self.cmd(&format!("RETR {name}"))?;
        match r.code {
            125 | 150 => {}
            550 => return Err(Error::not_found(name)),
            _ => return Err(Error::msg(format!("FTP download: {}", r.text))),
        }
        self.secure(&mut data, c)?;
        let mut out = Vec::new();
        data.read_to_end(&mut out)?;
        drop(data);
        let done = self.read_reply()?;
        if done.code != 226 && done.code != 250 {
            return Err(Error::msg(format!("FTP download: {}", done.text)));
        }
        Ok(out)
    }

    fn names(&mut self, host: &Host, c: &Config) -> Result<Vec<String>> {
        let mut data = self.data(host, c)?;
        let r = self.cmd("NLST")?;
        match r.code {
            125 | 150 => {}
            // some servers answer an empty directory with 450/550
            450 | 550 => return Ok(Vec::new()),
            _ => return Err(Error::msg(format!("FTP list: {}", r.text))),
        }
        self.secure(&mut data, c)?;
        let mut text = String::new();
        data.read_to_string(&mut text)?;
        drop(data);
        let done = self.read_reply()?;
        if done.code != 226 && done.code != 250 {
            return Err(Error::msg(format!("FTP list: {}", done.text)));
        }
        Ok(text
            .lines()
            .map(|l| l.trim().rsplit('/').next().unwrap_or("").to_string())
            .filter(|n| !n.is_empty() && !n.ends_with(".part"))
            .collect())
    }
}

struct Ftp {
    host: Host,
    cfg: Config,
    streams: u32,
    /// idle logged-in sessions; one transfer at a time per session
    pool: Mutex<Vec<Session>>,
}

impl Ftp {
    /// Runs `op` on a pooled session; on failure retries once on a fresh one
    /// (an idle session may have been closed by the server).
    fn with<T>(&self, mut op: impl FnMut(&mut Session) -> Result<T>) -> Result<T> {
        let pooled = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let (mut s, fresh) = match pooled {
            Some(s) => (s, false),
            None => (Session::open(&self.host, &self.cfg)?, true),
        };
        let result = match op(&mut s) {
            Err(Error::Other(_)) if !fresh => {
                s = Session::open(&self.host, &self.cfg)?;
                op(&mut s)
            }
            r => r,
        };
        if result.is_ok() || matches!(result, Err(Error::NotFound(_))) {
            self.pool.lock().unwrap_or_else(|e| e.into_inner()).push(s);
        }
        result
    }
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

impl StorageConnector for Ftp {
    fn manifest() -> Manifest {
        Manifest::new("ftp", "FTP / FTPS", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Tcp)
            .need(Need::Tls)
            .option("endpoint", &["required", "identity"], "ftp://host[:port] or ftps://host[:port] (explicit TLS)")
            .option("user", &["identity"], "login name (empty: anonymous)")
            .option("password", &["secret"], "password")
            .option("root", &["identity", "advanced"], "directory for the fragments")
            .default_value("/mistarcs")
            .option("size", &["required"], "how much MistARCs may store here, e.g. 500G (larger than the real space: the storage can run full)")
            .option("streams", &["advanced"], "parallel connections")
            .default_value("2")
            .describe("FTP and FTPS through the host's transport: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let endpoint = options.get("endpoint").ok_or_else(|| Error::msg("missing option 'endpoint'"))?;
        let (h, port, tls) = parse_endpoint(endpoint)?;
        let streams = options.get("streams").map(|s| s.parse::<u32>().map_err(|_| Error::msg("option 'streams' must be a number"))).transpose()?.unwrap_or(2).max(1);
        let cfg = Config {
            host: h,
            port,
            tls,
            user: options.get("user").cloned().unwrap_or_else(|| "anonymous".into()),
            password: options.get("password").cloned().unwrap_or_default(),
            root: options.get("root").cloned().filter(|r| !r.trim().is_empty()).unwrap_or_else(|| "/mistarcs".into()),
        };
        // no network yet: the first operation logs in
        Ok(Self { host, cfg, streams, pool: Mutex::new(Vec::new()) })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: None, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let part = format!("{key}.part");
        self.with(|s| {
            // upload under a temporary name, then rename: never half a fragment
            s.store(&self.host, &self.cfg, &part, data)?;
            s.expect(&format!("RNFR {part}"), &[350])?;
            s.expect(&format!("RNTO {key}"), &[250])?;
            Ok(())
        })?;
        Ok(key.to_string())
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        self.with(|s| s.retrieve(&self.host, &self.cfg, locator))
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        self.with(|s| {
            let r = s.cmd(&format!("SIZE {locator}"))?;
            match r.code {
                213 => Ok(true),
                550 => Ok(false),
                // SIZE not supported: fall back to the listing
                _ => Ok(s.names(&self.host, &self.cfg)?.iter().any(|n| n == locator)),
            }
        })
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        self.with(|s| {
            let r = s.cmd(&format!("DELE {locator}"))?;
            match r.code {
                250 | 550 => Ok(()), // 550: already gone
                _ => Err(Error::msg(format!("FTP delete: {}", r.text))),
            }
        })
    }

    fn list(&self) -> Result<Vec<String>> {
        self.with(|s| s.names(&self.host, &self.cfg))
    }
}

export_storage_plugin!(Ftp);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_asked_without_a_default_and_root_keeps_its_own() {
        let m = <Ftp as StorageConnector>::manifest();
        let opt = |n: &str| m.options.iter().find(|o| o.name == n).unwrap_or_else(|| panic!("option {n}"));
        assert!(opt("size").required && opt("size").default.is_none());
        assert_eq!(opt("root").default.as_deref(), Some("/mistarcs"));
    }

    #[test]
    fn endpoints() {
        assert_eq!(parse_endpoint("ftp://host:2121").unwrap(), ("host".into(), 2121, false));
        assert_eq!(parse_endpoint("ftps://h.example").unwrap(), ("h.example".into(), 21, true));
        assert_eq!(parse_endpoint("127.0.0.1").unwrap(), ("127.0.0.1".into(), 21, false));
        assert_eq!(parse_endpoint("ftp://abc.onion/").unwrap(), ("abc.onion".into(), 21, false));
        assert!(parse_endpoint("ftp://:21").is_err());
    }

    #[test]
    fn names() {
        assert!(check_name("6f9b1c2e-0000-4000-8000-000000000001").is_ok());
        assert!(check_name("../x").is_err());
        assert!(check_name(".hidden").is_err());
        assert!(check_name("a b").is_err());
    }
}
