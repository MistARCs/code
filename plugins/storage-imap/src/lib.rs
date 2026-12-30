//! IMAP storage plugin: every fragment is one mail in a dedicated folder; the
//! subject carries the object key. The fragment is base64 text in the mail
//! body (`format = text`, the default), not an attachment: some providers
//! count attachments against a smaller storage (Outlook.com: the 5 GB
//! Microsoft storage shared with OneDrive). `format = attachment` writes the
//! older format; both are read.
//!
//! The connection (implicit TLS, port 993) is opened by the host, so it goes
//! through the transport layer (direct or SOCKS/Tor, per-node isolation) with
//! the host's certificate policy.
//!
//! Options (compatible with the former built-in `imap`, same mail format, so
//! the plugin can replace it without moving data): `host`, `user`, `password`,
//! `port` (default 993), `folder` (default `MistARCs`), `max_object_size`
//! (default 16 MiB; base64 adds about 33 %), `streams` (default 1: parallel
//! IMAP connections).
//!
//! Sign-in: with `password` (LOGIN), or with OAuth (SASL XOAUTH2) for
//! mailboxes that no longer take passwords, such as Outlook.com and
//! Microsoft 365: `refresh_token` and `client_id` (the account assistant
//! fills them with the `outlook` provider), optionally `client_secret`,
//! `token_url` and `scope`; or a fixed `access_token`. The access token is
//! renewed through the host's HTTP before it expires, and once more when the
//! server refuses it. Tokens never go into errors.
//!
//! Consumer storage, like the big clouds: tested live against several
//! providers. Mail providers limit mailbox and message sizes and may not
//! expect mailboxes to be used for file storage: check their terms.

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::Mutex;

use mistarcs_plugin_sdk::util::{base64, base64_decode};
use mistarcs_plugin_sdk::*;
use serde::Deserialize;

/// Application (client) ID of the MistARCs app registration at Microsoft
/// (public client, no secret; the one the OneDrive plugin uses).
const MISTARCS_CLIENT_ID: &str = "79943fec-4f08-496d-8018-0a3ad7c9dcb4";
/// `common`: personal as well as work and school accounts.
const MS_DEVICE_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode";
const MS_TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
/// IMAP access to Exchange Online and Outlook.com, plus a refresh token.
const MS_SCOPE: &str = "offline_access https://outlook.office.com/IMAP.AccessAsUser.All";
/// Renew the access token this long before it expires.
const REFRESH_EARLY_MS: u64 = 120_000;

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
    login: Login,
    folder: String,
}

/// How the plugin signs in.
enum Login {
    /// IMAP LOGIN with the password
    Password(String),
    /// SASL XOAUTH2 with a bearer token
    OAuth(OAuth),
}

/// The OAuth client and the current tokens.
struct OAuth {
    token_url: String,
    client_id: String,
    client_secret: String,
    scope: String,
    /// false with a fixed `access_token`
    refreshable: bool,
    tokens: Mutex<Tokens>,
}

struct Tokens {
    access: String,
    refresh: String,
    /// `host.now_ms()` from which the access token is renewed
    renew_at: u64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    #[serde(default = "one_hour")]
    expires_in: u64,
}

fn one_hour() -> u64 {
    3600
}

/// `user=<user>^Aauth=Bearer <token>^A^A`, base64 (the XOAUTH2 initial response).
fn xoauth2(user: &str, token: &str) -> Result<String> {
    if user.contains(['\x01', '\r', '\n']) || token.is_empty() || token.contains(['\x01', '\r', '\n', ' ']) {
        return Err(Error::msg("invalid user or token for XOAUTH2"));
    }
    Ok(base64(format!("user={user}\x01auth=Bearer {token}\x01\x01").as_bytes()))
}

fn form(pairs: &[(&str, &str)]) -> String {
    let enc = |s: &str| -> String {
        s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
    };
    pairs.iter().map(|(k, v)| format!("{k}={}", enc(v))).collect::<Vec<_>>().join("&")
}

/// The service's error code and description from a token answer, never tokens.
fn token_error(status: u16, body: &[u8]) -> Error {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let code = v["error"].as_str().unwrap_or("");
    let desc: String = v["error_description"].as_str().unwrap_or("").lines().next().unwrap_or("").chars().take(200).collect();
    let detail = [code, desc.as_str()].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(": ");
    let hint = if code == "invalid_grant" { " (the sign-in expired or was revoked: run `mistarcs account reauth <node>`)" } else { "" };
    Error::msg(format!("IMAP OAuth token renewal failed: HTTP {status}{}{hint}", if detail.is_empty() { String::new() } else { format!(": {detail}") }))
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

/// `* QUOTA "<root>" (STORAGE <used> <limit> ...)`: the storage resource,
/// counted in units of 1024 bytes (RFC 2087 / 9208).
fn parse_quota(r: &Reply) -> Option<Quota> {
    r.untagged.iter().filter(|u| u.text.to_ascii_uppercase().starts_with("* QUOTA ")).find_map(|u| {
        let upper = u.text.to_ascii_uppercase();
        let at = upper.find("STORAGE")?;
        let mut nums = upper[at + "STORAGE".len()..].split(|c: char| c.is_whitespace() || c == '(' || c == ')').filter(|s| !s.is_empty());
        let used = nums.next()?.parse::<u64>().ok()? * 1024;
        let limit = nums.next()?.parse::<u64>().ok()? * 1024;
        Some(Quota { total: Some(limit), used: Some(used), free: None, unlimited: false })
    })
}

/// A refused APPEND; a full mailbox (`[OVERQUOTA]`, RFC 5530) is reported
/// as such, so the fragment can go to another storage.
fn append_error(what: &str, reply: &str) -> Error {
    let text = format!("{what}: {reply}");
    if reply.to_ascii_uppercase().contains("[OVERQUOTA]") { Error::full(text) } else { Error::msg(text) }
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

    /// Connects (with TLS or STARTTLS as configured) up to the login.
    fn connect(host: &Host, c: &Config) -> Result<Self> {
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
        Ok(s)
    }

    fn login(&mut self, user: &str, password: &str) -> Result<()> {
        self.expect(&format!("LOGIN {} {}", quoted(user)?, quoted(password)?), "login").map_err(|_| Error::msg("IMAP login failed"))?;
        Ok(())
    }

    /// SASL XOAUTH2 (with the initial response in the command if the server
    /// offers SASL-IR). `Ok(false)`: the server refused the token. A failure
    /// answer ("+ <base64 JSON>") is answered with an empty line, which ends
    /// the exchange with the tagged NO.
    fn authenticate_xoauth2(&mut self, user: &str, token: &str) -> Result<bool> {
        let caps = self.expect("CAPABILITY", "capability")?;
        let caps: String = caps.untagged.iter().map(|u| u.text.to_ascii_uppercase()).collect::<Vec<_>>().join(" ");
        if !caps.split_whitespace().any(|c| c == "AUTH=XOAUTH2") {
            return Err(Error::msg("the IMAP server does not offer OAuth sign-in (AUTH=XOAUTH2)"));
        }
        let ir = xoauth2(user, token)?;
        let tag = format!("m{}", self.next_tag);
        self.next_tag += 1;
        let mut pending = if caps.split_whitespace().any(|c| c == "SASL-IR") {
            self.conn.get_mut().write_all(format!("{tag} AUTHENTICATE XOAUTH2 {ir}\r\n").as_bytes())?;
            None
        } else {
            self.conn.get_mut().write_all(format!("{tag} AUTHENTICATE XOAUTH2\r\n").as_bytes())?;
            Some(ir)
        };
        loop {
            let r = self.read_response()?;
            if let Some(rest) = r.text.strip_prefix(&format!("{tag} ")) {
                return Ok(rest.starts_with("OK"));
            }
            if r.text.starts_with('+') {
                let answer = pending.take().unwrap_or_default();
                self.conn.get_mut().write_all(format!("{answer}\r\n").as_bytes())?;
            }
        }
    }

    /// Selects the fragment folder (created if missing).
    fn select_folder(&mut self, c: &Config) -> Result<()> {
        let s = self;
        // The former built-in connector quoted the folder name twice, so its
        // data lies in a folder whose name includes the quotes ("MistARCs").
        // If that folder exists, keep using it: existing data stays readable
        // and nothing has to be moved.
        let legacy = format!("\"{}\"", c.folder);
        if s.command(&format!("SELECT {}", quoted(&legacy)?))?.ok {
            s.folder = legacy;
            return Ok(());
        }
        let folder = quoted(&c.folder)?;
        if !s.command(&format!("SELECT {folder}"))?.ok {
            s.expect(&format!("CREATE {folder}"), "create folder")?;
            s.expect(&format!("SELECT {folder}"), "select folder")?;
        }
        Ok(())
    }

    fn append(&mut self, msg: &[u8]) -> Result<()> {
        let tag = format!("m{}", self.next_tag);
        self.next_tag += 1;
        let folder = quoted(&self.folder)?;
        self.conn.get_mut().write_all(format!("{tag} APPEND {folder} (\\Seen) {{{}}}\r\n", msg.len()).as_bytes())?;
        // wait for the continuation request, unless the server refuses
        let r = self.read_response()?;
        if !r.text.starts_with('+') {
            return Err(append_error("IMAP append refused", &r.text));
        }
        let w = self.conn.get_mut();
        w.write_all(msg)?;
        w.write_all(b"\r\n")?;
        let done = self.finish(&tag)?;
        if done.ok { Ok(()) } else { Err(append_error("IMAP append", &done.text)) }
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

/// What a fragment of `n` bytes takes as a mail: about n * 1.37 + 1 KiB.
const MAIL_OVERHEAD: Overhead = Overhead { ratio: 4.0 / 3.0 * 78.0 / 76.0, per_object: 1024 };

const BEGIN: &str = "-----BEGIN MISTARCS FRAGMENT-----";
const END: &str = "-----END MISTARCS FRAGMENT-----";

/// A plain-text mail carrying the fragment as base64 text in its body: for
/// the provider it is mail text, not an attachment.
fn build_text_message(key: &str, data: &[u8]) -> Vec<u8> {
    let b64 = base64(data);
    let mut msg = String::with_capacity(b64.len() + b64.len() / 76 * 2 + 512);
    msg.push_str("From: MistARCs <mistarcs@localhost>\r\n");
    msg.push_str("To: MistARCs <mistarcs@localhost>\r\n");
    msg.push_str(&format!("Subject: {key}\r\n"));
    msg.push_str(&format!("Message-ID: <{key}@mistarcs.local>\r\n"));
    msg.push_str("MIME-Version: 1.0\r\n");
    msg.push_str("Content-Type: text/plain; charset=us-ascii\r\n");
    msg.push_str("Content-Transfer-Encoding: 7bit\r\n\r\n");
    msg.push_str(BEGIN);
    msg.push_str("\r\n");
    for line in b64.as_bytes().chunks(76) {
        msg.push_str(std::str::from_utf8(line).unwrap_or_default());
        msg.push_str("\r\n");
    }
    msg.push_str(END);
    msg.push_str("\r\n");
    msg.into_bytes()
}

/// The fragment of a stored mail, in either format.
fn extract_fragment(raw: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::msg("stored mail is not ASCII"))?;
    match text.find(BEGIN) {
        Some(start) => {
            let body = &text[start + BEGIN.len()..];
            let end = body.find(END).ok_or_else(|| Error::msg("stored mail: end of the fragment not found"))?;
            base64_decode(&body[..end]).ok_or_else(|| Error::msg("invalid base64 in the mail text"))
        }
        None => extract_attachment(raw),
    }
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

/// The sign-in from the options: `auth`, else OAuth when a token is given,
/// else the password (the OAuth rules are those of the OneDrive plugin).
fn login(options: &Options) -> Result<Login> {
    let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let (access, refresh) = (get("access_token"), get("refresh_token"));
    let oauth = match get("auth").as_deref() {
        Some("password") => false,
        Some("xoauth2") | Some("oauth") | Some("oauth2") => true,
        None => access.is_some() || refresh.is_some(),
        Some(other) => return Err(Error::msg(format!("auth must be password or xoauth2, not '{other}'"))),
    };
    if !oauth {
        let pw = options.get("password").cloned().filter(|p| !p.is_empty());
        return pw.map(Login::Password).ok_or_else(|| Error::msg("missing option 'password' (or sign in with OAuth: refresh_token and client_id)"));
    }
    let token_url = get("token_url").unwrap_or_else(|| MS_TOKEN_URL.into());
    if !(token_url.starts_with("https://") || token_url.starts_with("http://")) {
        return Err(Error::msg("token_url must start with https:// or http://"));
    }
    let (tokens, refreshable, client_id) = match (access, refresh) {
        (Some(access), None) => (Tokens { access, refresh: String::new(), renew_at: u64::MAX }, false, String::new()),
        (None, Some(refresh)) => {
            let id = get("client_id").ok_or_else(|| Error::msg("client_id must be set when refresh_token is set"))?;
            (Tokens { access: String::new(), refresh, renew_at: 0 }, true, id)
        }
        (Some(_), Some(_)) => return Err(Error::msg("access_token and refresh_token cannot be set at the same time")),
        (None, None) => return Err(Error::msg("OAuth sign-in needs refresh_token and client_id, or access_token (`mistarcs account add imap` fills them)")),
    };
    Ok(Login::OAuth(OAuth {
        token_url,
        client_id,
        client_secret: get("client_secret").unwrap_or_default(),
        scope: get("scope").unwrap_or_else(|| MS_SCOPE.into()),
        refreshable,
        tokens: Mutex::new(tokens),
    }))
}

struct Imap {
    host: Host,
    cfg: Config,
    max_object_size: u64,
    streams: u32,
    format: Format,
    pool: Mutex<Vec<Session>>,
}

/// How a fragment is put into a mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    /// base64 text in a plain-text mail body
    Text,
    /// a base64 attachment (the former built-in connector's format)
    Attachment,
}

impl Imap {
    /// A valid access token and whether it was renewed just now; renewed when
    /// it is about to expire or is `stale` (the server refused it).
    fn token(&self, o: &OAuth, stale: Option<&str>) -> Result<(String, bool)> {
        let mut t = o.tokens.lock().unwrap_or_else(|e| e.into_inner());
        let expired = t.access.is_empty() || self.host.now_ms() >= t.renew_at;
        if o.refreshable && (expired || stale == Some(t.access.as_str())) {
            self.renew(o, &mut t)?;
            return Ok((t.access.clone(), true));
        }
        Ok((t.access.clone(), false))
    }

    /// Exchanges the refresh token (the service may rotate it).
    fn renew(&self, o: &OAuth, t: &mut Tokens) -> Result<()> {
        let mut pairs = vec![("client_id", o.client_id.as_str())];
        if !o.client_secret.is_empty() {
            pairs.push(("client_secret", o.client_secret.as_str()));
        }
        pairs.extend([("grant_type", "refresh_token"), ("refresh_token", t.refresh.as_str())]);
        if !o.scope.is_empty() {
            pairs.push(("scope", o.scope.as_str()));
        }
        let headers = [("Content-Type", "application/x-www-form-urlencoded"), ("Accept", "application/json")];
        let r = self.host.http("POST", &o.token_url, &headers, form(&pairs).as_bytes())?;
        if r.status != 200 {
            return Err(token_error(r.status, &r.body));
        }
        let answer: TokenResponse = serde_json::from_slice(&r.body).map_err(|_| Error::msg("IMAP OAuth token renewal: invalid answer"))?;
        t.access = answer.access_token;
        if let Some(rt) = answer.refresh_token.filter(|rt| !rt.is_empty()) {
            t.refresh = rt;
        }
        t.renew_at = (self.host.now_ms() + answer.expires_in.saturating_mul(1000)).saturating_sub(REFRESH_EARLY_MS);
        Ok(())
    }

    /// A new signed-in session on the fragment folder. With OAuth a refused
    /// token is renewed once (it may have been revoked or expired early).
    fn open_session(&self) -> Result<Session> {
        let mut s = Session::connect(&self.host, &self.cfg)?;
        match &self.cfg.login {
            Login::Password(pw) => s.login(&self.cfg.user, pw)?,
            Login::OAuth(o) => {
                let (token, renewed) = self.token(o, None)?;
                if !s.authenticate_xoauth2(&self.cfg.user, &token)? {
                    if renewed || !o.refreshable {
                        return Err(Error::msg(
                            "IMAP sign-in with OAuth refused (is IMAP enabled for this mailbox, and was the sign-in made for IMAP?)",
                        ));
                    }
                    let (token, _) = self.token(o, Some(&token))?;
                    s = Session::connect(&self.host, &self.cfg)?;
                    if !s.authenticate_xoauth2(&self.cfg.user, &token)? {
                        return Err(Error::msg("IMAP sign-in with OAuth refused, also with a renewed token (is IMAP enabled for this mailbox?)"));
                    }
                }
            }
        }
        s.select_folder(&self.cfg)?;
        Ok(s)
    }

    /// Runs `op` on a pooled session; retries once on a fresh one.
    fn with<T>(&self, mut op: impl FnMut(&mut Session) -> Result<T>) -> Result<T> {
        let pooled = self.pool.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let (mut s, fresh) = match pooled {
            Some(s) => (s, false),
            None => (self.open_session()?, true),
        };
        let result = match op(&mut s) {
            Err(Error::Other(_)) if !fresh => {
                s = self.open_session()?;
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
            .need(Need::Http)
            .provider(
                "outlook",
                "Outlook.com, Hotmail, Microsoft 365 (sign in with Microsoft, no password)",
                &[("host", "outlook.office365.com"), ("tls", "implicit"), ("port", "993"), ("auth", "xoauth2")],
                Auth::OauthDevice {
                    device_url: MS_DEVICE_URL.into(),
                    token_url: MS_TOKEN_URL.into(),
                    scope: MS_SCOPE.into(),
                    client_id: Some(MISTARCS_CLIENT_ID.into()),
                    secret: false,
                    help: "Signs in with the MistARCs app; a company may have to allow it first (admin consent), and IMAP must be enabled for the mailbox.".into(),
                },
            )
            .option("host", &["required", "identity"], "IMAP server")
            .option("tls", &[], "implicit (TLS from the start), starttls, or none (unencrypted: only on networks you trust)")
            .default_value("implicit")
            .option("port", &["identity"], "port (empty: 993 with implicit TLS, else 143)")
            .option("user", &["required", "identity"], "login name (Outlook: the mail address)")
            .option("password", &["secret"], "password or app password (not needed with OAuth)")
            .option("auth", &["advanced"], "password or xoauth2 (empty: xoauth2 if a refresh_token or access_token is set)")
            .option("refresh_token", &["secret", "advanced"], "OAuth refresh token for XOAUTH2 (needs client_id)")
            .option("client_id", &["advanced"], "OAuth application (client) id")
            .option("client_secret", &["secret", "advanced"], "OAuth client secret (confidential apps only)")
            .option("access_token", &["secret", "advanced"], "fixed OAuth access token instead of refresh_token (expires after about an hour)")
            .option("token_url", &["advanced"], "OAuth token endpoint")
            .default_value(MS_TOKEN_URL)
            .option("scope", &["advanced"], "OAuth scope asked for when the token is renewed")
            .default_value(MS_SCOPE)
            .option("provider", &["advanced"], "the preset the account assistant used (outlook)")
            .option("folder", &["identity", "advanced"], "folder for the fragments")
            .default_value("MistARCs")
            .option("format", &["advanced"], "text: the fragment as text in the mail body (not an attachment); attachment: the older format")
            .default_value("text")
            .option("max_object_size", &["advanced"], "largest fragment in bytes")
            .default_value("16777216")
            .option("streams", &["advanced"], "parallel connections")
            .default_value("1")
            .describe("Fragments as base64 text in mails in an IMAP folder, over TLS (implicit or STARTTLS) or, on trusted networks, unencrypted; signs in with a password or with OAuth (XOAUTH2, e.g. Outlook.com); through the host's transport: goes through Tor like every other connector.")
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
            login: login(options)?,
            folder,
        };
        let max_object_size = get("max_object_size").map(|v| v.parse().map_err(|_| Error::msg("invalid max_object_size"))).transpose()?.unwrap_or(16 << 20);
        let streams = get("streams").and_then(|s| s.parse().ok()).unwrap_or(1u32).max(1);
        let format = match get("format").as_deref() {
            None | Some("text") => Format::Text,
            Some("attachment") => Format::Attachment,
            Some(other) => return Err(Error::msg(format!("format must be text or attachment, not '{other}'"))),
        };
        Ok(Self { host, cfg, max_object_size, streams, format, pool: Mutex::new(Vec::new()) })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: Some(self.max_object_size), can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let msg = match self.format {
            Format::Text => build_text_message(key, data),
            Format::Attachment => build_message(key, data),
        };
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
        extract_fragment(&raw)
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

    /// A fragment takes more space as a mail: base64 (4/3) in lines of 76
    /// characters plus CRLF (78/76), and the headers and markers.
    fn overhead(&self) -> Result<Option<Overhead>> {
        Ok(Some(MAIL_OVERHEAD))
    }

    /// The mailbox quota, if the server offers the QUOTA extension.
    fn quota(&self) -> Result<Option<Quota>> {
        self.with(|s| {
            let caps = s.expect("CAPABILITY", "capability")?;
            if !caps.untagged.iter().any(|u| u.text.to_ascii_uppercase().split_whitespace().any(|c| c == "QUOTA")) {
                return Ok(None);
            }
            let folder = quoted(&s.folder)?;
            let r = s.command(&format!("GETQUOTAROOT {folder}"))?;
            Ok(if r.ok { parse_quota(&r) } else { None })
        })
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
    fn the_overhead_covers_what_a_mail_takes() {
        let key = "0b7c8f2e-1111-2222-3333-444455556666";
        for n in [0usize, 1, 1000, 70_000, 4 << 20] {
            let data = vec![7u8; n];
            let estimate = (n as f64 * MAIL_OVERHEAD.ratio).ceil() as u64 + MAIL_OVERHEAD.per_object;
            for msg in [build_text_message(key, &data), build_message(key, &data)] {
                let len = msg.len() as u64;
                assert!(estimate >= len, "{n} bytes: estimate {estimate} < mail {len}");
                assert!(estimate - len < 2048, "{n} bytes: estimate {estimate} far above mail {len}");
            }
        }
    }

    #[test]
    fn text_body_roundtrip_and_both_formats_read() {
        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 253) as u8).collect();
        let key = "0b7c8f2e-1111-2222-3333-444455556666";
        let text = build_text_message(key, &data);
        let s = String::from_utf8(text.clone()).unwrap();
        assert!(!s.contains("Content-Disposition") && !s.contains("multipart"), "no attachment, no parts");
        assert!(s.lines().all(|l| l.len() <= 78), "lines within the mail limit");
        assert_eq!(extract_fragment(&text).unwrap(), data);
        assert_eq!(extract_fragment(s.replace("\r\n", "\n").as_bytes()).unwrap(), data, "LF only");
        // fragments stored as attachments before are still read
        assert_eq!(extract_fragment(&build_message(key, &data)).unwrap(), data);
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
    fn xoauth2_initial_response() {
        // the example from Google's XOAUTH2 description
        assert_eq!(
            xoauth2("someuser@example.com", "ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg").unwrap(),
            "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ=="
        );
        assert!(xoauth2("a@b", "").is_err());
        assert!(xoauth2("a@b", "tok\r\nA1 LOGOUT").is_err());
        assert!(xoauth2("a\x01b", "tok").is_err());
    }

    #[test]
    fn sign_in_from_options() {
        let o = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Options>();
        assert!(matches!(login(&o(&[("password", "pw")])).unwrap(), Login::Password(p) if p == "pw"));
        assert!(login(&o(&[])).err().unwrap().to_string().contains("password"));
        match login(&o(&[("refresh_token", "rt"), ("client_id", "id")])).unwrap() {
            Login::OAuth(a) => {
                assert!(a.refreshable);
                assert_eq!((a.token_url.as_str(), a.scope.as_str(), a.client_id.as_str()), (MS_TOKEN_URL, MS_SCOPE, "id"));
            }
            Login::Password(_) => panic!("expected OAuth"),
        }
        assert!(matches!(login(&o(&[("access_token", "at")])).unwrap(), Login::OAuth(a) if !a.refreshable));
        // a password beside a token: the token wins unless auth says otherwise
        assert!(matches!(login(&o(&[("password", "pw"), ("access_token", "at")])).unwrap(), Login::OAuth(_)));
        assert!(matches!(login(&o(&[("password", "pw"), ("access_token", "at"), ("auth", "password")])).unwrap(), Login::Password(_)));
        assert!(login(&o(&[("refresh_token", "rt")])).is_err(), "client_id missing");
        assert!(login(&o(&[("auth", "xoauth2")])).is_err(), "no token");
        assert!(login(&o(&[("access_token", "a"), ("refresh_token", "r"), ("client_id", "id")])).is_err());
        assert!(login(&o(&[("auth", "kerberos"), ("password", "pw")])).is_err());
        assert!(login(&o(&[("access_token", "a"), ("token_url", "ftp://x")])).is_err());
    }

    #[test]
    fn token_errors_carry_no_tokens() {
        let e = token_error(400, br#"{"error":"invalid_grant","error_description":"AADSTS70000: expired\r\nTrace ID: x","refresh_token":"SECRET"}"#).to_string();
        assert!(e.contains("invalid_grant") && e.contains("AADSTS70000") && e.contains("account reauth"), "{e}");
        assert!(!e.contains("SECRET") && !e.contains("Trace"), "{e}");
        assert_eq!(form(&[("a", "b c"), ("scope", "x/y")]), "a=b%20c&scope=x%2Fy");
    }

    #[test]
    fn quota_answer() {
        let line = |t: &str| Untagged { text: t.into(), literals: Vec::new() };
        let r = Reply { ok: true, text: "OK".into(), untagged: vec![line("* QUOTAROOT MistARCs ROOT"), line("* QUOTA ROOT (STORAGE 1024 15728640 MESSAGE 3 1000)")] };
        assert_eq!(parse_quota(&r), Some(Quota { total: Some(15_728_640 * 1024), used: Some(1024 * 1024), free: None, unlimited: false }));
        let none = Reply { ok: true, text: "OK".into(), untagged: vec![line("* QUOTA ROOT (MESSAGE 3 1000)")] };
        assert_eq!(parse_quota(&none), None);
    }

    #[test]
    fn quoting() {
        assert_eq!(quoted(r#"a"b\c"#).unwrap(), r#""a\"b\\c""#);
        assert!(quoted("a\r\nb").is_err());
    }
}
