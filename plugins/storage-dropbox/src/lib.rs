//! Dropbox storage plugin (Dropbox API v2).
//!
//! All requests go through the host's HTTP (transport layer: direct or
//! SOCKS/Tor, per-node isolation; the host's TLS policy).
//!
//! Options (compatible with the former built-in `dropbox`, which used OpenDAL,
//! so the plugin can replace it without moving data): `root` (default
//! `/mistarcs/`), `access_token`, or `refresh_token` + `client_id` +
//! `client_secret`; `max_object_size` (default 150 MiB, the limit of a single
//! upload), `streams` (default 4). For tests: `api_url`, `content_url`.
//!
//! Objects are `<root><key>` with the root normalized as OpenDAL does it, e.g.
//! key `abc` with the default root is `/mistarcs/abc`. Uploads create missing
//! folders, so the root is never created explicitly.
//!
//! Access tokens from the refresh token are cached until two minutes before
//! they expire; a 401 refreshes once more. Tokens never appear in errors.

use std::sync::Mutex;

use mistarcs_plugin_sdk::*;
use serde::Deserialize;
use serde_json::{Value, json};

/// Largest body for `files/upload` (larger files need upload sessions).
const SINGLE_UPLOAD_LIMIT: u64 = 150 * 1024 * 1024;

enum Auth {
    /// A fixed access token: never refreshed.
    Static(String),
    Refresh { refresh_token: String, client_id: String, client_secret: String },
}

/// The cached access token of a refresh-token node.
#[derive(Default)]
struct Session {
    token: String,
    /// ms since the epoch; the token is refreshed from then on
    expires_at: u64,
}

struct Dropbox {
    host: Host,
    /// normalized: leading and trailing '/'
    root: String,
    auth: Auth,
    session: Mutex<Session>,
    api_url: String,
    content_url: String,
    max_object_size: u64,
    streams: u32,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: u64,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ErrorBody {
    error_summary: String,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = ".tag")]
    tag: String,
    name: String,
}

#[derive(Deserialize)]
struct ListResponse {
    entries: Vec<Entry>,
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    has_more: bool,
}

/// Keys are GUIDs from the engine (same rule as the built-in connectors).
fn check_key(key: &str) -> Result<()> {
    // GUIDs, also with an extension (`<key>.avi` from a transform)
    if key.is_empty() || key.starts_with('.') || !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(Error::msg(format!("invalid object key '{key}'")));
    }
    Ok(())
}

/// OpenDAL's `normalize_root`: `/` or `/a/b/`, empty and `.` segments dropped.
fn normalize_root(v: &str) -> String {
    let inner = v.split('/').filter(|s| !s.is_empty() && *s != ".").collect::<Vec<_>>().join("/");
    if inner.is_empty() { "/".into() } else { format!("/{inner}/") }
}

/// The Dropbox path of an object (OpenDAL's `build_rooted_absolute_path`).
fn object_path(root: &str, key: &str) -> String {
    format!("{root}{key}")
}

/// The folder to list: the root without its trailing '/' (`""` is the Dropbox root).
fn folder_path(root: &str) -> String {
    root.trim_end_matches('/').to_string()
}

/// Whether a Dropbox error means "not found", as OpenDAL decides it: the
/// `error_summary` of a 409 first, else HTTP 404.
fn is_not_found(status: u16, body: &[u8]) -> bool {
    let summary = serde_json::from_slice::<ErrorBody>(body).map(|e| e.error_summary).unwrap_or_default();
    if ["path/not_found", "path_lookup/not_found", "from_lookup/not_found"].iter().any(|p| summary.starts_with(p)) {
        return true;
    }
    if summary.starts_with("path/conflict") || summary.starts_with("too_many_write_operations") {
        return false;
    }
    status == 404
}

/// JSON for the `Dropbox-API-Arg` header: non-ASCII escaped, as Dropbox asks.
fn header_json(v: &Value) -> String {
    let mut out = String::new();
    for c in v.to_string().chars() {
        if (c as u32) < 0x7f {
            out.push(c);
        } else {
            for u in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}

/// `application/x-www-form-urlencoded` like the `url` crate (space as '+').
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Credentials from the options; the same combinations as OpenDAL accepts.
fn auth_from(options: &Options) -> Result<Auth> {
    let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    match (get("access_token"), get("refresh_token")) {
        (Some(t), None) => Ok(Auth::Static(t)),
        (None, Some(refresh_token)) => Ok(Auth::Refresh {
            refresh_token,
            client_id: get("client_id").ok_or_else(|| Error::msg("client_id must be set when refresh_token is set"))?,
            client_secret: get("client_secret").ok_or_else(|| Error::msg("client_secret must be set when refresh_token is set"))?,
        }),
        (Some(_), Some(_)) => Err(Error::msg("access_token and refresh_token can not be set at the same time")),
        (None, None) => Err(Error::msg("access_token or refresh_token must be set")),
    }
}

/// Replaces every secret in `text` with `***`.
fn redact(text: &str, secrets: &[&str]) -> String {
    secrets.iter().filter(|s| !s.is_empty()).fold(text.to_string(), |t, s| t.replace(s, "***"))
}

impl Dropbox {
    fn lock(&self) -> std::sync::MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The access token, refreshed when needed (one refresh at a time).
    fn token(&self) -> Result<String> {
        let (refresh_token, client_id, client_secret) = match &self.auth {
            Auth::Static(t) => return Ok(t.clone()),
            Auth::Refresh { refresh_token, client_id, client_secret } => (refresh_token, client_id, client_secret),
        };
        let mut s = self.lock();
        let now = self.host.now_ms();
        if s.token.is_empty() || s.expires_at <= now {
            let form = format!(
                "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}",
                form_encode(refresh_token),
                form_encode(client_id),
                form_encode(client_secret)
            );
            let r = self.host.http(
                "POST",
                &format!("{}/oauth2/token", self.api_url),
                &[("Content-Type", "application/x-www-form-urlencoded")],
                form.as_bytes(),
            )?;
            // the body may echo credentials: never show it
            if !r.is_success() {
                return Err(Error::msg(format!("Dropbox OAuth token request failed (HTTP {})", r.status)));
            }
            let t: TokenResponse = serde_json::from_slice(&r.body).map_err(|_| Error::msg("invalid Dropbox OAuth token response"))?;
            s.token = t.access_token;
            s.expires_at = now.saturating_add(t.expires_in.saturating_mul(1000)).saturating_sub(120_000);
        }
        Ok(s.token.clone())
    }

    /// A POST with the bearer token; on 401 the token is refreshed once.
    fn call(&self, url: &str, arg: Option<&str>, content_type: Option<&str>, body: &[u8]) -> Result<HttpResponse> {
        let mut retried = false;
        loop {
            let token = self.token()?;
            let bearer = format!("Bearer {token}");
            let mut headers = vec![("Authorization", bearer.as_str())];
            if let Some(a) = arg {
                headers.push(("Dropbox-API-Arg", a));
            }
            if let Some(c) = content_type {
                headers.push(("Content-Type", c));
            }
            if body.is_empty() {
                headers.push(("Content-Length", "0"));
            }
            let r = self.host.http("POST", url, &headers, body)?;
            if r.status == 401 && !retried && matches!(self.auth, Auth::Refresh { .. }) {
                let mut s = self.lock();
                if s.token == token {
                    s.token.clear();
                }
                retried = true;
                continue;
            }
            return Ok(r);
        }
    }

    /// An RPC endpoint on the API host with a JSON body.
    fn rpc(&self, endpoint: &str, args: &Value) -> Result<HttpResponse> {
        self.call(&format!("{}/2/{endpoint}", self.api_url), None, Some("application/json"), args.to_string().as_bytes())
    }

    /// An error for a failed call, without any secret in it.
    fn fail(&self, what: &str, r: &HttpResponse) -> Error {
        let summary = serde_json::from_slice::<ErrorBody>(&r.body).map(|e| e.error_summary).unwrap_or_default();
        let detail = if summary.is_empty() { r.text() } else { summary };
        let cached = self.lock().token.clone();
        let mut secrets = vec![cached.as_str()];
        match &self.auth {
            Auth::Static(t) => secrets.push(t),
            Auth::Refresh { refresh_token, client_secret, .. } => secrets.extend([refresh_token.as_str(), client_secret.as_str()]),
        }
        let detail: String = redact(&detail, &secrets).chars().take(200).collect();
        let text = format!("Dropbox {what} failed (HTTP {}): {}", r.status, detail.trim());
        if detail.contains("insufficient_space") || detail.contains("insufficient_quota") { Error::full(text) } else { Error::msg(text) }
    }
}

#[derive(Deserialize)]
struct SpaceUsage {
    used: u64,
    allocation: Allocation,
}

/// individual: `allocated`; team: `allocated` for the team (and `used` of it)
#[derive(Deserialize)]
struct Allocation {
    allocated: Option<u64>,
}

fn space_quota(s: &SpaceUsage) -> Quota {
    Quota { total: s.allocation.allocated, used: Some(s.used), free: None, unlimited: false }
}

impl StorageConnector for Dropbox {
    fn manifest() -> Manifest {
        Manifest::new("dropbox", "Dropbox", env!("CARGO_PKG_VERSION"), Class::Consumer)
            .auth(mistarcs_plugin_sdk::Auth::OauthCode {
                auth_url: "https://www.dropbox.com/oauth2/authorize".into(),
                token_url: "https://api.dropboxapi.com/oauth2/token".into(),
                params: vec![("response_type".into(), "code".into()), ("token_access_type".into(), "offline".into())],
                client_id: None,
                secret: true,
                help: "dropbox.com/developers/apps: create an app (scoped access, permissions files.content.read and files.content.write); it gives an app key and an app secret.".into(),
            })
            .need(Need::Http)
            .option("root", &["identity", "advanced"], "folder for the fragments")
            .default_value("/mistarcs/")
            .option("access_token", &["secret", "advanced"], "access token (instead of refresh_token, client_id, client_secret)")
            .option("refresh_token", &["secret"], "OAuth refresh token")
            .option("client_id", &["identity"], "app key (with refresh_token)")
            .option("client_secret", &["secret"], "app secret (with refresh_token)")
            .option("max_object_size", &["advanced"], "largest fragment in bytes")
            .default_value("157286400")
            .option("streams", &["advanced"], "parallel requests")
            .default_value("4")
            .option("api_url", &["advanced"], "API server, for tests")
            .default_value("https://api.dropboxapi.com")
            .option("content_url", &["advanced"], "content server, for tests")
            .default_value("https://content.dropboxapi.com")
            .describe("Dropbox (API v2, same layout as the former built-in) through the host's HTTP: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let url = |k: &str, default: &str| -> Result<String> {
            let u = get(k).unwrap_or_else(|| default.into()).trim_end_matches('/').to_string();
            if u.starts_with("https://") || u.starts_with("http://") { Ok(u) } else { Err(Error::msg(format!("{k} must start with http:// or https://"))) }
        };
        let auth = auth_from(options)?;
        let max_object_size =
            get("max_object_size").map(|v| v.parse().map_err(|_| Error::msg("option 'max_object_size' must be a number of bytes"))).transpose()?;
        Ok(Self {
            host,
            // as the built-in: a given root is used as it is, even when empty
            root: normalize_root(options.get("root").map_or("/mistarcs/", String::as_str)),
            auth,
            session: Mutex::new(Session::default()),
            api_url: url("api_url", "https://api.dropboxapi.com")?,
            content_url: url("content_url", "https://content.dropboxapi.com")?,
            max_object_size: max_object_size.unwrap_or(SINGLE_UPLOAD_LIMIT),
            streams: get("streams").map(|s| s.parse().map_err(|_| Error::msg("option 'streams' must be a number"))).transpose()?.unwrap_or(4u32).max(1),
        })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: Some(self.max_object_size), can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_key(key)?;
        if data.len() as u64 > SINGLE_UPLOAD_LIMIT {
            return Err(Error::msg("fragment too large for a single Dropbox upload (150 MiB)"));
        }
        let arg = header_json(&json!({
            "path": object_path(&self.root, key),
            "mode": "overwrite",
            "mute": true,
            "autorename": false,
            "strict_conflict": false,
        }));
        let r = self.call(&format!("{}/2/files/upload", self.content_url), Some(&arg), Some("application/octet-stream"), data)?;
        if r.is_success() { Ok(key.to_string()) } else { Err(self.fail("upload", &r)) }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_key(locator)?;
        let arg = header_json(&json!({ "path": object_path(&self.root, locator) }));
        let r = self.call(&format!("{}/2/files/download", self.content_url), Some(&arg), None, &[])?;
        match r.status {
            200 | 206 => Ok(r.body),
            s if is_not_found(s, &r.body) => Err(Error::not_found(locator)),
            _ => Err(self.fail("download", &r)),
        }
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_key(locator)?;
        let args = json!({
            "include_deleted": false,
            "include_has_explicit_shared_members": false,
            "include_media_info": false,
            "path": folder_path(&object_path(&self.root, locator)),
        });
        let r = self.rpc("files/get_metadata", &args)?;
        match r.status {
            200 => Ok(true),
            s if is_not_found(s, &r.body) => Ok(false),
            _ => Err(self.fail("metadata lookup", &r)),
        }
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_key(locator)?;
        let r = self.rpc("files/delete_v2", &json!({ "path": folder_path(&object_path(&self.root, locator)) }))?;
        match r.status {
            200 => Ok(()),
            s if is_not_found(s, &r.body) => Ok(()),
            _ => Err(self.fail("delete", &r)),
        }
    }

    /// The account's space (`users/get_space_usage`).
    fn quota(&self) -> Result<Option<Quota>> {
        let r = self.rpc("users/get_space_usage", &Value::Null)?;
        if !r.is_success() {
            return Err(self.fail("space usage", &r));
        }
        let s: SpaceUsage = serde_json::from_slice(&r.body).map_err(|_| Error::msg("invalid Dropbox space usage"))?;
        Ok(Some(space_quota(&s)))
    }

    fn list(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        let mut r = self.rpc("files/list_folder", &json!({ "path": folder_path(&self.root), "recursive": false, "limit": 1000 }))?;
        loop {
            if !r.is_success() {
                // a missing root folder is an empty node
                return if is_not_found(r.status, &r.body) { Ok(names) } else { Err(self.fail("listing", &r)) };
            }
            let page: ListResponse = serde_json::from_slice(&r.body).map_err(|_| Error::msg("invalid Dropbox listing"))?;
            names.extend(page.entries.into_iter().filter(|e| e.tag == "file").map(|e| e.name));
            if !page.has_more {
                return Ok(names);
            }
            r = self.rpc("files/list_folder/continue", &json!({ "cursor": page.cursor }))?;
        }
    }
}

export_storage_plugin!(Dropbox);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_from_space_usage() {
        let individual: SpaceUsage = serde_json::from_str(r#"{"used":314,"allocation":{".tag":"individual","allocated":2000}}"#).unwrap();
        assert_eq!(space_quota(&individual), Quota { total: Some(2000), used: Some(314), free: None, unlimited: false });
        let team: SpaceUsage = serde_json::from_str(r#"{"used":5,"allocation":{".tag":"team","used":900,"allocated":10000,"user_within_team_space_allocated":0}}"#).unwrap();
        assert_eq!(space_quota(&team).total, Some(10000));
    }

    #[test]
    fn roots_and_paths() {
        assert_eq!(normalize_root("/mistarcs/"), "/mistarcs/");
        assert_eq!(normalize_root("mistarcs"), "/mistarcs/");
        assert_eq!(normalize_root("//a/./b//"), "/a/b/");
        assert_eq!(normalize_root(""), "/");
        assert_eq!(normalize_root("/"), "/");
        assert_eq!(object_path("/mistarcs/", "abc-1"), "/mistarcs/abc-1");
        assert_eq!(object_path("/", "abc"), "/abc");
        assert_eq!(folder_path("/mistarcs/"), "/mistarcs");
        assert_eq!(folder_path("/"), "");
    }

    #[test]
    fn keys() {
        assert!(check_key("0f8c-AB_9").is_ok());
        assert!(check_key("0f8c-AB_9.avi").is_ok(), "a transformed fragment");
        for bad in ["", "a/b", "..", ".avi", "a b"] {
            assert!(check_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn not_found_mapping() {
        let e = |s: &str| format!(r#"{{"error_summary":"{s}","error":{{}}}}"#).into_bytes();
        assert!(is_not_found(409, &e("path/not_found/..")));
        assert!(is_not_found(409, &e("path_lookup/not_found/...")));
        assert!(is_not_found(409, &e("from_lookup/not_found/")));
        assert!(!is_not_found(409, &e("path/conflict/file/..")));
        assert!(!is_not_found(409, &e("path/restricted_content/")));
        assert!(!is_not_found(429, &e("too_many_write_operations/")));
        assert!(is_not_found(404, b"not json"));
        assert!(!is_not_found(404, &e("path/conflict/")));
        assert!(!is_not_found(500, b""));
        assert!(!is_not_found(401, &e("expired_access_token/")));
    }

    #[test]
    fn header_escaping() {
        assert_eq!(header_json(&json!({ "path": "/a" })), r#"{"path":"/a"}"#);
        assert_eq!(header_json(&json!({ "path": "/ä😀" })), r#"{"path":"/\u00e4\ud83d\ude00"}"#);
    }

    #[test]
    fn form_like_url_crate() {
        assert_eq!(form_encode("refresh+/= &%"), "refresh%2B%2F%3D+%26%25");
        assert_eq!(form_encode("client&=+ id"), "client%26%3D%2B+id");
        assert_eq!(form_encode("secret%+&= é"), "secret%25%2B%26%3D+%C3%A9");
        assert_eq!(form_encode("a*b-c.d_e~"), "a*b-c.d_e%7E");
    }

    #[test]
    fn credentials() {
        let o = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Options>();
        assert!(matches!(auth_from(&o(&[("access_token", "t")])), Ok(Auth::Static(_))));
        assert!(matches!(
            auth_from(&o(&[("refresh_token", "r"), ("client_id", "i"), ("client_secret", "s")])),
            Ok(Auth::Refresh { .. })
        ));
        assert!(auth_from(&o(&[("refresh_token", "r"), ("client_id", "i")])).is_err());
        assert!(auth_from(&o(&[("access_token", "t"), ("refresh_token", "r")])).is_err());
        assert!(auth_from(&o(&[("access_token", " ")])).is_err());
    }

    #[test]
    fn redaction() {
        assert_eq!(redact("bad token sl.ABC in header", &["sl.ABC", ""]), "bad token *** in header");
    }
}
