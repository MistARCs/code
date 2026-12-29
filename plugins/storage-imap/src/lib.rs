//! IMAP storage plugin: every fragment is one mail with a base64 attachment in
//! a dedicated folder; the subject carries the object key.
//!
//! The connection (implicit TLS, port 993) is opened by the host, so it goes
//! through the transport layer (direct or SOCKS/Tor, per-node isolation) with
//! the host's certificate policy.
//!
//! Options (compatible with the former built-in `imap`, same mail format, so
//! the plugin can replace it without moving data): `host`, `user`, `password`
//! (required), `port` (default 993), `folder` (default `MistARCs`),
//! `max_object_size` (default 16 MiB; base64 adds about 33 %), `streams`
//! (default 1: parallel IMAP connections).
//! Consumer storage, like the big clouds: tested live against several
//! providers. Mail providers limit mailbox and message sizes and may not
//! expect mailboxes to be used for file storage: check their terms.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Mutex;

use mistarcs_plugin_sdk::util::{base64, base64_decode};
use mistarcs_plugin_sdk::*;

/// How the connection is protected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Transport {
    /// TLS from the first byte (port 993)
    Tls,
    /// plain connection, then STARTTLS before the login; refused if the
    /// server does not agree (no fallback to plain text)
    StartTls,
    /// no encryption at all (login and data readable on the way)
    Plain,
}

struct Config {
    host: String,
    port: u16,
    transport: Transport,
    user: String,
    password: String,
    folder: String,
}

/// One untagged response line, with the literals it carried.
struct Untagged {
    text: String,
    literals: Vec<Vec<u8>>,
}

struct Reply {
    ok: bool,
    text: String,
    untagged: Vec<Untagged>,
}

struct Session {
    conn: BufReader<HostStream>,
    next_tag: u32,
    /// The folder actually used (see `Session::open`).
    folder: String,
}

/// An IMAP quoted string.
fn quoted(s: &str) -> Result<String> {
    if s.contains(['\r', '\n']) {
        return Err(Error::msg("line breaks are not allowed here"));
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

impl Session {
    /// Reads one line with its literals ("{n}\r\n" + n bytes, repeatedly).
    fn read_response(&mut self) -> Result<Untagged> {
        let mut text = String::new();
        let mut literals = Vec::new();
        loop {
            let mut line = Vec::new();
            if self.conn.read_until(b'\n', &mut line)? == 0 {
                return Err(Error::msg("IMAP server closed the connection"));
            }
            let s = String::from_utf8_lossy(&line).into_owned();
            let trimmed = s.trim_end_matches(['\r', '\n']);
            // a literal follows if the line ends with {n}
            if trimmed.ends_with('}')
                && let Some(open) = trimmed.rfind('{')
                && let Ok(n) = trimmed[open + 1..trimmed.len() - 1].trim_end_matches('+').parse::<usize>()
            {
                text.push_str(&trimmed[..open]);
                text.push_str("{}");
                let mut lit = vec![0u8; n];
                self.conn.read_exact(&mut lit)?;
                literals.push(lit);
                continue;
            }
            text.push_str(trimmed);
            return Ok(Untagged { text, literals });
        }
    }

    /// Sends a command and collects responses up to its tagged result.
    fn command(&mut self, cmd: &str) -> Result<Reply> {
        let tag = format!("m{}", self.next_tag);
        self.next_tag += 1;
        self.conn.get_mut().write_all(format!("{tag} {cmd}\r\n").as_bytes())?;
        self.finish(&tag)
    }

    fn finish(&mut self, tag: &str) -> Result<Reply> {
        let mut untagged = Vec::new();
        loop {
            let r = self.read_response()?;
            if let Some(rest) = r.text.strip_prefix(&format!("{tag} ")) {
                return Ok(Reply { ok: rest.starts_with("OK"), text: rest.to_string(), untagged });
            }
            if r.text.starts_with('*') {
                untagged.push(r);
            }
        }
    }

    fn expect(&mut self, cmd: &str, what: &str) -> Result<Reply> {
        let r = self.command(cmd)?;
        if r.ok { Ok(r) } else { Err(Error::msg(format!("IMAP {what}: {}", r.text))) }
    }

    fn open(host: &Host, c: &Config) -> Result<Self> {
        let stream = match c.transport {
            Transport::Tls => host.tls_connect(&c.host, c.port)?,
            Transport::StartTls | Transport::Plain => host.tcp_connect(&c.host, c.port)?,
        };
        let mut s = Self { conn: BufReader::new(stream), next_tag: 1, folder: c.folder.clone() };
        let greeting = s.read_response()?;
        if !greeting.text.starts_with("* OK") && !greeting.text.starts_with("* PREAUTH") {
            return Err(Error::msg(format!("IMAP server not ready: {}", greeting.text)));
        }
        if c.transport == Transport::StartTls {
            s.expect("STARTTLS", "STARTTLS refused by the server").map_err(|e| Error::msg(format!("{e} (no fallback to plain text)")))?;
            s.conn.get_mut().start_tls(&c.host)?;
        }
        s.expect(&format!("LOGIN {} {}", quoted(&c.user)?, quoted(&c.password)?), "login").map_err(|_| Error::msg("IMAP login failed"))?;
        // The former built-in connector quoted the folder name twice, so its
        // data lies in a folder whose name includes the quotes ("MistARCs").
        // If that folder exists, keep using it: existing data stays readable
        // and nothing has to be moved.
        let legacy = format!("\"{}\"", c.folder);
        if s.command(&format!("SELECT {}", quoted(&legacy)?))?.ok {
            s.folder = legacy;
            return Ok(s);
        }
        let folder = quoted(&c.folder)?;
        if !s.command(&format!("SELECT {folder}"))?.ok {
            s.expect(&format!("CREATE {folder}"), "create folder")?;
            s.expect(&format!("SELECT {folder}"), "select folder")?;
        }
        Ok(s)
    }

    fn append(&mut self, msg: &[u8]) -> Result<()> {
        let tag = format!("m{}", self.next_tag);
        self.next_tag += 1;
        let folder = quoted(&self.folder)?;
        self.conn.get_mut().write_all(format!("{tag} APPEND {folder} (\\Seen) {{{}}}\r\n", msg.len()).as_bytes())?;
        // wait for the continuation request, unless the server refuses
        let r = self.read_response()?;
        if !r.text.starts_with('+') {
            return Err(Error::msg(format!("IMAP append refused: {}", r.text)));
        }
        let w = self.conn.get_mut();
        w.write_all(msg)?;
        w.write_all(b"\r\n")?;
        let done = self.finish(&tag)?;
        if done.ok { Ok(()) } else { Err(Error::msg(format!("IMAP append: {}", done.text))) }
    }

    /// UIDs of the messages whose subject is `key` (newest last).
    fn find(&mut self, key: &str) -> Result<Option<u32>> {
        self.expect("NOOP", "noop")?; // see messages appended by other sessions
        let r = self.expect(&format!("UID SEARCH SUBJECT {}", quoted(key)?), "search")?;
        Ok(uids(&r).into_iter().max())
    }
}

/// A search for messages with any of the names as subject:
/// `OR SUBJECT "a" OR SUBJECT "b" SUBJECT "c"`.
fn subject_query(names: &[String]) -> Result<String> {
    let mut q = String::new();
    for (i, n) in names.iter().enumerate() {
        check_name(n)?;
        if i + 1 < names.len() {
            q.push_str("OR ");
        }
        q.push_str(&format!("SUBJECT {} ", quoted(n)?));
    }
    Ok(q.trim_end().to_string())
}

/// Numbers of all "* SEARCH" responses.
fn uids(r: &Reply) -> Vec<u32> {
    r.untagged
        .iter()
        .filter_map(|u| u.text.strip_prefix("* SEARCH"))
        .flat_map(|rest| rest.split_whitespace().filter_map(|n| n.parse().ok()).collect::<Vec<u32>>())
        .collect()
}

/// A minimal MIME message carrying the fragment as attachment (the format of
/// the former built-in connector).
fn build_message(key: &str, data: &[u8]) -> Vec<u8> {
    let boundary = format!("=_mistarcs_{key}");
    let b64 = base64(data);
    let mut msg = String::with_capacity(b64.len() + b64.len() / 76 * 2 + 1024);
    msg.push_str("From: MistARCs <mistarcs@localhost>\r\n");
    msg.push_str("To: MistARCs <mistarcs@localhost>\r\n");
    msg.push_str(&format!("Subject: {key}\r\n"));
    msg.push_str(&format!("Message-ID: <{key}@mistarcs.local>\r\n"));
    msg.push_str("MIME-Version: 1.0\r\n");
    msg.push_str(&format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"));
    msg.push_str(&format!("--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{key}\r\n"));
    msg.push_str(&format!(
        "--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{key}.bin\"\r\n\r\n"
    ));
    for line in b64.as_bytes().chunks(76) {
        msg.push_str(std::str::from_utf8(line).unwrap_or_default());
        msg.push_str("\r\n");
    }
    msg.push_str(&format!("--{boundary}--\r\n"));
    msg.into_bytes()
}

/// Extracts the attachment; tolerates servers that change CRLF to LF.
fn extract_attachment(raw: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::msg("stored mail is not ASCII"))?;
    let start = text.find("Content-Disposition: attachment").ok_or_else(|| Error::msg("stored mail has no attachment"))?;
    let rest = &text[start..];
    let body_start = rest
        .find("\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| rest.find("\n\n").map(|i| i + 2))
        .ok_or_else(|| Error::msg("malformed attachment part"))?;
    let body = &rest[body_start..];
    let end = body.find("--=_mistarcs_").ok_or_else(|| Error::msg("attachment boundary not found"))?;
    base64_decode(&body[..end]).ok_or_else(|| Error::msg("invalid base64 attachment"))
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

struct Imap {
    host: Host,
    cfg: Config,
    max_object_size: u64,
    streams: u32,
    pool: Mutex<Vec<Session>>,
}

impl Imap {
    /// Runs `op` on a pooled session; retries once on a fresh one.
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
            let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < self.streams as usize {
                pool.push(s);
            }
        }
        result
    }
}

impl StorageConnector for Imap {
    fn manifest() -> Manifest {
        Manifest::new("imap", "IMAP mailbox", env!("CARGO_PKG_VERSION"), Class::Consumer)
            .batch_delete()
            .need(Need::Tcp)
            .need(Need::Tls)
            .option("host", &["required", "identity"], "IMAP server")
            .option("tls", &[], "implicit (TLS from the start), starttls, or none (unencrypted: only on networks you trust)")
            .default_value("implicit")
            .option("port", &["identity"], "port (empty: 993 with implicit TLS, else 143)")
            .option("user", &["required", "identity"], "login name")
            .option("password", &["required", "secret"], "password (or app password)")
            .option("folder", &["identity", "advanced"], "folder for the fragments")
            .default_value("MistARCs")
            .option("max_object_size", &["advanced"], "largest fragment in bytes")
            .default_value("16777216")
            .option("streams", &["advanced"], "parallel connections")
            .default_value("1")
            .describe("Fragments as mail attachments in an IMAP folder, over TLS (implicit or STARTTLS) or, on trusted networks, unencrypted; through the host's transport: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let folder = get("folder").unwrap_or_else(|| "MistARCs".into());
        if folder.contains('"') {
            return Err(Error::msg("folder name must not contain quotes"));
        }
        let transport = match get("tls").as_deref() {
            None | Some("implicit") | Some("ssl") => Transport::Tls,
            Some("starttls") => Transport::StartTls,
            Some("none") | Some("plain") => Transport::Plain,
            Some(other) => return Err(Error::msg(format!("tls must be implicit, starttls or none, not '{other}'"))),
        };
        let cfg = Config {
            host: get("host").ok_or_else(|| Error::msg("missing option 'host'"))?,
            port: get("port").map(|p| p.parse().map_err(|_| Error::msg("invalid port"))).transpose()?.unwrap_or(if transport == Transport::Tls { 993 } else { 143 }),
            transport,
            user: get("user").ok_or_else(|| Error::msg("missing option 'user'"))?,
            password: options.get("password").cloned().ok_or_else(|| Error::msg("missing option 'password'"))?,
            folder,
        };
        let max_object_size = get("max_object_size").map(|v| v.parse().map_err(|_| Error::msg("invalid max_object_size"))).transpose()?.unwrap_or(16 << 20);
        let streams = get("streams").and_then(|s| s.parse().ok()).unwrap_or(1u32).max(1);
        Ok(Self { host, cfg, max_object_size, streams, pool: Mutex::new(Vec::new()) })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: Some(self.max_object_size), can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let msg = build_message(key, data);
        self.with(|s| s.append(&msg))?;
        Ok(key.to_string())
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        let raw = self.with(|s| {
            let uid = s.find(locator)?.ok_or_else(|| Error::not_found(locator))?;
            let r = s.expect(&format!("UID FETCH {uid} BODY.PEEK[]"), "fetch")?;
            r.untagged.into_iter().find_map(|u| u.literals.into_iter().next()).ok_or_else(|| Error::msg("message has no body"))
        })?;
        extract_attachment(&raw)
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        self.with(|s| Ok(s.find(locator)?.is_some()))
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        self.with(|s| {
            if let Some(uid) = s.find(locator)? {
                s.expect(&format!("UID STORE {uid} +FLAGS.SILENT (\\Deleted)"), "delete")?;
                s.expect("EXPUNGE", "expunge")?;
            }
            Ok(())
        })
    }

    /// One search per 50 names, one flag command for every message found,
    /// one EXPUNGE: a few round trips instead of four per fragment.
    fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        // name-based: no hints
        let locators: Vec<String> = targets.iter().map(|t| t.locator.clone()).collect();
        let locators = &locators[..];
        let result = self.with(|s| {
            s.expect("NOOP", "noop")?;
            let mut found = Vec::new();
            for chunk in locators.chunks(50) {
                let r = s.expect(&format!("UID SEARCH {}", subject_query(chunk)?), "search")?;
                found.extend(uids(&r));
            }
            if !found.is_empty() {
                for set in found.chunks(500) {
                    let set = set.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                    s.expect(&format!("UID STORE {set} +FLAGS.SILENT (\\Deleted)"), "delete")?;
                }
                s.expect("EXPUNGE", "expunge")?;
            }
            Ok(())
        });
        match result {
            Ok(()) => Vec::new(),
            Err(e) => locators.iter().map(|l| (l.clone(), e.to_string())).collect(),
        }
    }

    fn list(&self) -> Result<Vec<String>> {
        self.with(|s| {
            s.expect("NOOP", "noop")?;
            let all = uids(&s.expect("UID SEARCH ALL", "search")?);
            let mut keys = Vec::new();
            for chunk in all.chunks(200) {
                let set = chunk.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                let r = s.expect(&format!("UID FETCH {set} (BODY.PEEK[HEADER.FIELDS (SUBJECT)])"), "list")?;
                for lit in r.untagged.iter().flat_map(|u| u.literals.iter()) {
                    let header = String::from_utf8_lossy(lit);
                    if let Some(subject) = header.lines().find_map(|l| l.strip_prefix("Subject:")) {
                        let k = subject.trim();
                        if check_name(k).is_ok() {
                            keys.push(k.to_string());
                        }
                    }
                }
            }
            Ok(keys)
        })
    }
}

export_storage_plugin!(Imap);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_for_many_subjects() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(subject_query(&names(&["a"])).unwrap(), r#"SUBJECT "a""#);
        assert_eq!(subject_query(&names(&["a", "b", "c"])).unwrap(), r#"OR SUBJECT "a" OR SUBJECT "b" SUBJECT "c""#);
        assert!(subject_query(&names(&["ok", "bad name"])).is_err());
    }

    #[test]
    fn mime_roundtrip_and_compat() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let msg = build_message("0b7c8f2e-1111-2222-3333-444455556666", &data);
        assert_eq!(extract_attachment(&msg).unwrap(), data);
        // a server that turned CRLF into LF
        let lf = String::from_utf8(msg).unwrap().replace("\r\n", "\n");
        assert_eq!(extract_attachment(lf.as_bytes()).unwrap(), data);
    }

    #[test]
    fn quoting() {
        assert_eq!(quoted(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        assert!(quoted("a\r\nb").is_err());
    }
}
