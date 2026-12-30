//! Google Drive storage plugin, compatible with the former built-in `gdrive`
//! (OpenDAL 0.60): same folders, names and lookups, so existing data stays
//! where it is.
//!
//! Drive is id-based. The folder chain `root` (default `/mistarcs/`: folder
//! `mistarcs` in My Drive, or in the shared drive `drive_id`) is resolved name
//! by name with `name = '<name>' and '<parent>' in parents and trashed = false`
//! (plus the folder mimeType for folders), newest first, as OpenDAL does;
//! missing folders are created. A key is the name of a file in that folder.
//! Putting an existing key replaces the content of that file id; delete moves
//! the file to the trash. Uploads up to 4 MiB are one multipart request,
//! larger ones a resumable session in 4 MiB chunks (OpenDAL's split).
//!
//! Options: `refresh_token` with `client_id` and `client_secret` (refreshed
//! at `token_url`), or a fixed `access_token`; `root`, `drive_id`,
//! `max_object_size`, `streams` (default 4); `api_url` and `token_url` for
//! tests. Tokens never appear in URLs or in error messages.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use mistarcs_plugin_sdk::util::percent_encode;
use mistarcs_plugin_sdk::*;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const FOLDER: &str = "application/vnd.google-apps.folder";
/// Single-request uploads up to this size, larger ones in chunks of it.
const CHUNK: usize = 4 * 1024 * 1024;
/// Refresh a token this long before it expires (as reqsign does).
const REFRESH_EARLY_MS: u64 = 120_000;

#[derive(Deserialize)]
struct Trashed {
    #[serde(default)]
    trashed: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFile {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    mime_type: String,
    size: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileList {
    #[serde(default)]
    files: Vec<DriveFile>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    expires_in: Option<u64>,
}

#[derive(Deserialize)]
struct ApiError {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    message: String,
    #[serde(default)]
    errors: Vec<ErrorReason>,
}

#[derive(Deserialize)]
struct ErrorReason {
    #[serde(default)]
    reason: String,
}

enum Auth {
    Fixed(String),
    Refresh {
        client_id: String,
        client_secret: String,
        refresh_token: String,
    },
}

struct Token {
    value: String,
    expires_ms: Option<u64>,
}

/// Where an upload goes: over an existing file id, or new into a folder.
enum Target<'a> {
    Existing(&'a str),
    New(&'a str),
}

struct Gdrive {
    host: Host,
    auth: Auth,
    token: Mutex<Option<Token>>,
    api: String,
    token_url: String,
    drive_id: Option<String>,
    /// Folder names from the drive root down to the storage folder.
    root: Vec<String>,
    /// Id of the storage folder, once resolved.
    folder: Mutex<Option<String>>,
    /// Key -> file id.
    files: Mutex<HashMap<String, String>>,
    max_object_size: Option<u64>,
    streams: u32,
    /// `delete = permanent` (default): files.delete; `trash`: into the Drive trash
    permanent: bool,
}

/// `delete`: permanent (default) or trash.
fn permanent_delete(v: Option<&str>) -> Result<bool> {
    match v.map(str::trim).filter(|v| !v.is_empty()) {
        None | Some("permanent") => Ok(true),
        Some("trash") => Ok(false),
        Some(other) => Err(Error::msg(format!("delete must be permanent or trash, not '{other}'"))),
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn enc(s: &str) -> String {
    percent_encode(s, false)
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !key.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(Error::msg(format!("invalid object name '{key}'")))
    }
}

/// Folder names of a root path, as OpenDAL normalizes it.
fn root_folders(root: &str) -> Vec<String> {
    root.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(String::from)
        .collect()
}

/// A string literal for a Drive query.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

/// The query that finds `name` in `parent` (OpenDAL's terms, in its order).
fn lookup_query(parent: &str, name: &str, folder: bool) -> String {
    let mut q = format!(
        "name = {} and {} in parents and trashed = false",
        quote(name),
        quote(parent)
    );
    if folder {
        q.push_str(&format!(" and mimeType = '{FOLDER}'"));
    }
    q
}

/// A multipart/related body: JSON metadata, then the content.
fn multipart(boundary: &str, metadata: &str, content_type: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(data.len() + metadata.len() + 200);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// Bytes stored so far by a resumable session, from its `Range: bytes=0-N`.
fn persisted(range: Option<&str>) -> u64 {
    range
        .and_then(|r| r.strip_prefix("bytes=0-"))
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(0, |v| v + 1)
}

/// `scheme://host[:port]` of a URL.
fn origin(url: &str) -> &str {
    let rest = url.find("://").map_or(0, |i| i + 3);
    url[rest..].find('/').map_or(url, |i| &url[..rest + i])
}

/// The absolute target of a redirect.
fn redirect_target(from: &str, location: &str) -> String {
    if location.starts_with("https://") || location.starts_with("http://") {
        location.to_string()
    } else {
        format!("{}/{}", origin(from), location.trim_start_matches('/'))
    }
}

/// An error for a failed Drive response. Rate limits (429, Drive's 403
/// rate-limit reasons) and server errors are errors like the rest: the engine
/// retries. Never contains a URL or a token.
fn api_error(what: &str, resp: &HttpResponse) -> Error {
    let (message, reason) = match serde_json::from_slice::<ApiError>(&resp.body) {
        Ok(e) => (
            e.error.message,
            e.error
                .errors
                .into_iter()
                .next()
                .map(|r| r.reason)
                .unwrap_or_default(),
        ),
        Err(_) => (resp.text().chars().take(200).collect(), String::new()),
    };
    let s = resp.status;
    let rate_limited = s == 429
        || (s == 403
            && (matches!(
                reason.as_str(),
                "rateLimitExceeded" | "userRateLimitExceeded"
            ) || message == "User rate limit exceeded."));
    let message: String = message.chars().take(300).collect();
    if reason == "storageQuotaExceeded" {
        return Error::full(format!("Google Drive {what} failed: storage quota exceeded: {message}"));
    }
    if rate_limited {
        Error::msg(format!(
            "Google Drive rate limit ({what}, HTTP {s}): {message}"
        ))
    } else if s >= 500 {
        Error::msg(format!(
            "Google Drive temporarily unavailable ({what}, HTTP {s}): {message}"
        ))
    } else {
        Error::msg(format!("Google Drive {what} failed (HTTP {s}): {message}"))
    }
}

/// Decodes a successful JSON response.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct About {
    #[serde(default)]
    storage_quota: StorageQuota,
}

/// Drive gives int64 values as strings; `limit` is missing when unlimited.
#[derive(Deserialize, Default)]
struct StorageQuota {
    limit: Option<String>,
    usage: Option<String>,
}

/// The account's quota from `about?fields=storageQuota`.
fn about_quota(about: &About) -> Quota {
    let num = |v: &Option<String>| v.as_deref().and_then(|s| s.parse::<u64>().ok());
    Quota { total: num(&about.storage_quota.limit), used: num(&about.storage_quota.usage), free: None, unlimited: false }
}

fn parse<T: DeserializeOwned>(resp: &HttpResponse, what: &str) -> Result<T> {
    if !resp.is_success() {
        return Err(api_error(what, resp));
    }
    serde_json::from_slice(&resp.body)
        .map_err(|_| Error::msg(format!("invalid Google Drive response ({what})")))
}

impl Gdrive {
    /// Removes a file by id: for good (files.delete) or into the trash.
    fn remove(&self, id: &str) -> Result<HttpResponse> {
        let url = format!("{}/drive/v3/files/{}?supportsAllDrives=true", self.api, enc(id));
        if self.permanent {
            self.call("DELETE", &url, &[], &[])
        } else {
            self.call("PATCH", &url, &[("Content-Type", "application/json")], br#"{"trashed":true}"#)
        }
    }

    /// A valid access token. `stale` is one the API just rejected: it is
    /// replaced unless another thread has done so already.
    fn token(&self, stale: Option<&str>) -> Result<String> {
        let (client_id, client_secret, refresh_token) = match &self.auth {
            Auth::Fixed(t) => return Ok(t.clone()),
            Auth::Refresh {
                client_id,
                client_secret,
                refresh_token,
            } => (client_id, client_secret, refresh_token),
        };
        // held during the refresh, so concurrent callers wait for one exchange
        let mut cached = lock(&self.token);
        let now = self.host.now_ms();
        if let Some(t) = cached.as_ref()
            && stale != Some(t.value.as_str())
            && t.expires_ms.is_none_or(|e| e > now + REFRESH_EARLY_MS)
        {
            return Ok(t.value.clone());
        }
        let body = json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        })
        .to_string();
        let resp = self.host.http(
            "POST",
            &self.token_url,
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )?;
        if resp.status != 200 {
            let code = serde_json::from_slice::<serde_json::Value>(&resp.body)
                .ok()
                .and_then(|v| {
                    v["error"]
                        .as_str()
                        .map(|s| s.chars().take(60).collect::<String>())
                })
                .unwrap_or_default();
            return Err(Error::msg(
                format!("Google token refresh failed (HTTP {}) {code}", resp.status)
                    .trim_end()
                    .to_string(),
            ));
        }
        let t: TokenResponse = serde_json::from_slice(&resp.body)
            .map_err(|_| Error::msg("invalid Google token response"))?;
        *cached = Some(Token {
            value: t.access_token.clone(),
            expires_ms: t.expires_in.map(|s| now + s * 1000),
        });
        Ok(t.access_token)
    }

    /// A Drive request with the bearer token; after a 401 the token is
    /// refreshed and the request sent once more.
    fn call(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse> {
        let mut token = self.token(None)?;
        let mut retried = false;
        loop {
            let bearer = format!("Bearer {token}");
            let mut all = vec![("Authorization", bearer.as_str())];
            all.extend_from_slice(headers);
            let resp = self.host.http(method, url, &all, body)?;
            if resp.status == 401 && !retried && matches!(self.auth, Auth::Refresh { .. }) {
                retried = true;
                token = self.token(Some(&token))?;
                continue;
            }
            return Ok(resp);
        }
    }

    fn corpora(&self) -> String {
        self.drive_id
            .as_deref()
            .map(|d| format!("&corpora=drive&driveId={}", enc(d)))
            .unwrap_or_default()
    }

    /// The id of the newest `name` in `parent`; a 404 (parent gone) is `NotFound`.
    fn query(&self, parent: &str, name: &str, folder: bool) -> Result<Option<String>> {
        let url = format!(
            "{}/drive/v3/files?q={}&orderBy={}&pageSize=1&supportsAllDrives=true&includeItemsFromAllDrives=true{}",
            self.api,
            enc(&lookup_query(parent, name, folder)),
            enc("modifiedTime desc,createdTime desc"),
            self.corpora()
        );
        let resp = self.call("GET", &url, &[], &[])?;
        if resp.status == 404 {
            return Err(Error::not_found(name));
        }
        Ok(parse::<FileList>(&resp, "lookup")?
            .files
            .into_iter()
            .next()
            .map(|f| f.id))
    }

    fn create_folder(&self, parent: &str, name: &str) -> Result<String> {
        let body = json!({ "name": name, "mimeType": FOLDER, "parents": [parent] }).to_string();
        let url = format!("{}/drive/v3/files?supportsAllDrives=true", self.api);
        let resp = self.call(
            "POST",
            &url,
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )?;
        Ok(parse::<DriveFile>(&resp, "folder creation")?.id)
    }

    /// The id of the storage folder; `create` makes missing folders. The lock
    /// is held throughout, so parallel puts never create a folder twice.
    fn folder(&self, create: bool) -> Result<Option<String>> {
        let mut cached = lock(&self.folder);
        if let Some(id) = cached.as_ref() {
            return Ok(Some(id.clone()));
        }
        // the id of a shared drive is also the id of its root folder
        let mut id = self.drive_id.clone().unwrap_or_else(|| "root".into());
        for name in &self.root {
            id = match self.query(&id, name, true) {
                Ok(Some(child)) => child,
                Ok(None) if create => self.create_folder(&id, name)?,
                Ok(None) => return Ok(None),
                Err(Error::NotFound(_)) => {
                    return Err(Error::msg(
                        "Google Drive: the drive or a parent folder was not found (HTTP 404)",
                    ));
                }
                Err(e) => return Err(e),
            };
        }
        *cached = Some(id.clone());
        Ok(Some(id))
    }

    fn forget_folder(&self) {
        *lock(&self.folder) = None;
        lock(&self.files).clear();
    }

    /// The file id of `key`, cached or looked up (`fresh` skips the cache).
    fn file_id(&self, key: &str, fresh: bool) -> Result<Option<String>> {
        if !fresh && let Some(id) = lock(&self.files).get(key).cloned() {
            return Ok(Some(id));
        }
        let mut retried = false;
        loop {
            let Some(folder) = self.folder(false)? else {
                return Ok(None);
            };
            match self.query(&folder, key, false) {
                Ok(found) => {
                    let mut files = lock(&self.files);
                    match &found {
                        Some(id) => files.insert(key.to_string(), id.clone()),
                        None => files.remove(key),
                    };
                    return Ok(found);
                }
                // the cached folder is gone: resolve it again
                Err(Error::NotFound(_)) if !retried => {
                    retried = true;
                    self.forget_folder();
                }
                Err(Error::NotFound(_)) => {
                    return Err(Error::msg(
                        "Google Drive: the storage folder disappeared during the lookup",
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Uploads `data`; returns the final response (or the first failed one).
    fn upload(&self, target: &Target, key: &str, data: &[u8]) -> Result<HttpResponse> {
        let base = format!("{}/upload/drive/v3/files", self.api);
        let media = mistarcs_plugin_sdk::util::content_type(key);
        if data.len() <= CHUNK {
            return match target {
                Target::Existing(id) => self.call(
                    "PATCH",
                    &format!("{base}/{}?uploadType=media&supportsAllDrives=true", enc(id)),
                    &[("Content-Type", media)],
                    data,
                ),
                Target::New(parent) => {
                    let boundary = format!("mistarcs-{key}-{}", self.host.now_ms());
                    let metadata = json!({ "name": key, "parents": [parent] }).to_string();
                    self.call(
                        "POST",
                        &format!("{base}?uploadType=multipart&supportsAllDrives=true"),
                        &[(
                            "Content-Type",
                            &format!("multipart/related; boundary={boundary}"),
                        )],
                        &multipart(&boundary, &metadata, media, data),
                    )
                }
            };
        }
        let (method, url, metadata) = match target {
            Target::Existing(id) => (
                "PATCH",
                format!(
                    "{base}/{}?uploadType=resumable&supportsAllDrives=true",
                    enc(id)
                ),
                "{}".to_string(),
            ),
            Target::New(parent) => (
                "POST",
                format!("{base}?uploadType=resumable&supportsAllDrives=true"),
                json!({ "name": key, "parents": [parent] }).to_string(),
            ),
        };
        let total = data.len().to_string();
        let headers = [
            ("Content-Type", "application/json; charset=UTF-8"),
            ("X-Upload-Content-Type", media),
            ("X-Upload-Content-Length", total.as_str()),
        ];
        let resp = self.call(method, &url, &headers, metadata.as_bytes())?;
        if resp.status != 200 {
            return Ok(resp);
        }
        // the session URL gets the token too: it must point back to the API
        let session = resp
            .header("Location")
            .filter(|l| l.starts_with(&format!("{}/", self.api)))
            .ok_or_else(|| Error::msg("Google Drive returned no usable upload session"))?
            .to_string();
        let mut start = 0;
        for chunk in data.chunks(CHUNK) {
            let end = start + chunk.len();
            let range = format!("bytes {start}-{}/{}", end - 1, data.len());
            let resp = self.call(
                "PUT",
                &session,
                &[
                    ("Content-Type", media),
                    ("Content-Range", &range),
                ],
                chunk,
            )?;
            if end == data.len() || resp.status != 308 {
                return Ok(resp);
            }
            if persisted(resp.header("Range")) != end as u64 {
                return Err(Error::msg(
                    "Google Drive did not store the whole upload chunk",
                ));
            }
            start = end;
        }
        Err(Error::msg("Google Drive upload ended early"))
    }

    /// `alt=media` download; follows redirects, with the token only on the API origin.
    fn download(&self, id: &str) -> Result<HttpResponse> {
        let mut url = format!(
            "{}/drive/v3/files/{}?alt=media&supportsAllDrives=true",
            self.api,
            enc(id)
        );
        for _ in 0..5 {
            let resp = if url.starts_with(&format!("{}/", self.api)) {
                self.call("GET", &url, &[], &[])?
            } else {
                self.host.http("GET", &url, &[], &[])?
            };
            match (resp.status, resp.header("Location")) {
                (301 | 302 | 303 | 307 | 308, Some(location)) => {
                    url = redirect_target(&url, location)
                }
                _ => return Ok(resp),
            }
        }
        Err(Error::msg("Google Drive download: too many redirects"))
    }
}

impl StorageConnector for Gdrive {
    fn manifest() -> Manifest {
        Manifest::new("gdrive", "Google Drive", env!("CARGO_PKG_VERSION"), Class::Consumer)
            .batch_delete()
            .hints()
            .auth(mistarcs_plugin_sdk::Auth::OauthDevice {
                device_url: "https://oauth2.googleapis.com/device/code".into(),
                token_url: "https://oauth2.googleapis.com/token".into(),
                scope: "https://www.googleapis.com/auth/drive.file".into(),
                client_id: None,
                secret: true,
                help: "Google Cloud Console: enable the Google Drive API, then create an OAuth client of type \"TVs and Limited Input devices\"; it gives a client ID and a client secret.".into(),
            })
            .need(Need::Http)
            .option("refresh_token", &["secret"], "OAuth refresh token (with client_id and client_secret)")
            .option("client_id", &["identity"], "OAuth client id")
            .option("client_secret", &["secret"], "OAuth client secret")
            .option("access_token", &["secret", "advanced"], "fixed access token instead of a refresh token (expires after an hour)")
            .option("root", &["identity", "advanced"], "folder path")
            .default_value("/mistarcs/")
            .option("drive_id", &["identity", "advanced"], "shared drive id (empty: My Drive)")
            .option("max_object_size", &["advanced"], "largest fragment in bytes (empty: no limit)")
            .option("streams", &["advanced"], "parallel requests")
            .default_value("4")
            .option("delete", &["advanced"], "permanent: deleted fragments are gone at once; trash: they go to the Drive trash first (and count against the quota until it is emptied)")
            .default_value("permanent")
            .option("api_url", &["advanced"], "Drive API base, for tests")
            .default_value("https://www.googleapis.com")
            .option("token_url", &["advanced"], "OAuth token endpoint, for tests")
            .default_value("https://oauth2.googleapis.com/token")
            .describe("Fragments as files in a Google Drive folder via the Drive API v3, through the host's HTTP (so also through Tor); finds the data of the built-in gdrive connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| {
            options
                .get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let auth = match (get("access_token"), get("refresh_token")) {
            (Some(_), Some(_)) => {
                return Err(Error::msg(
                    "access_token and refresh_token cannot be set at the same time",
                ));
            }
            (Some(token), None) => Auth::Fixed(token),
            (None, Some(refresh_token)) => Auth::Refresh {
                client_id: get("client_id")
                    .ok_or_else(|| Error::msg("client_id must be set when refresh_token is set"))?,
                client_secret: get("client_secret").ok_or_else(|| {
                    Error::msg("client_secret must be set when refresh_token is set")
                })?,
                refresh_token,
            },
            (None, None) => {
                return Err(Error::msg(
                    "missing option 'refresh_token' (with client_id and client_secret) or 'access_token'",
                ));
            }
        };
        if let Auth::Fixed(t) = &auth
            && !t.chars().all(|c| c.is_ascii_graphic())
        {
            return Err(Error::msg("the access token contains invalid characters"));
        }
        let drive_id = get("drive_id");
        if drive_id.as_deref().is_some_and(|d| {
            !d.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        }) {
            return Err(Error::msg("invalid drive_id"));
        }
        let url = |k: &str, default: &str| -> Result<String> {
            let u = get(k)
                .unwrap_or_else(|| default.into())
                .trim_end_matches('/')
                .to_string();
            if u.starts_with("https://") || u.starts_with("http://") {
                Ok(u)
            } else {
                Err(Error::msg(format!("invalid {k}")))
            }
        };
        let max_object_size = get("max_object_size")
            .map(|v| v.parse().map_err(|_| Error::msg("invalid max_object_size")))
            .transpose()?;
        let me = Self {
            host,
            auth,
            token: Mutex::new(None),
            api: url("api_url", "https://www.googleapis.com")?,
            token_url: url("token_url", "https://oauth2.googleapis.com/token")?,
            drive_id,
            // as the built-in: the default applies only when `root` is absent
            root: root_folders(options.get("root").map_or("/mistarcs/", |r| r.as_str())),
            folder: Mutex::new(None),
            files: Mutex::new(HashMap::new()),
            max_object_size,
            streams: get("streams")
                .and_then(|s| s.parse().ok())
                .unwrap_or(4u32)
                .max(1),
            permanent: permanent_delete(get("delete").as_deref())?,
        };
        // Resolve (and if needed create) the storage folder now. As WASM, a
        // node is served by several instances, each with its own folder lock;
        // the first instance is opened alone, before any parallel work, so
        // doing it here keeps parallel first uploads from creating the folder
        // twice. Best effort: an unreachable Drive must not fail the open.
        let _ = me.folder(true);
        Ok(me)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            max_object_size: self.max_object_size,
            can_list: true,
            streams: self.streams,
        }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let mut retried = false;
        loop {
            let resp = match self.file_id(key, retried)? {
                Some(id) => self.upload(&Target::Existing(&id), key, data)?,
                None => {
                    let folder = self
                        .folder(true)?
                        .ok_or_else(|| Error::msg("Google Drive: no storage folder"))?;
                    self.upload(&Target::New(&folder), key, data)?
                }
            };
            // a cached file or folder id went stale: resolve everything again
            if resp.status == 404 && !retried {
                retried = true;
                self.forget_folder();
                continue;
            }
            let file: DriveFile = parse(&resp, "upload")?;
            lock(&self.files).insert(key.to_string(), file.id);
            return Ok(key.to_string());
        }
    }

    /// Fragment keys are new GUIDs: no lookup for an existing file first
    /// (one request less per fragment); the file id is the hint.
    fn put_hinted(&self, key: &str, data: &[u8]) -> Result<(String, Option<String>)> {
        check_name(key)?;
        let mut retried = false;
        loop {
            let folder = self.folder(true)?.ok_or_else(|| Error::msg("Google Drive: no storage folder"))?;
            let resp = self.upload(&Target::New(&folder), key, data)?;
            // the cached folder id went stale: resolve it again
            if resp.status == 404 && !retried {
                retried = true;
                self.forget_folder();
                continue;
            }
            let file: DriveFile = parse(&resp, "upload")?;
            lock(&self.files).insert(key.to_string(), file.id.clone());
            return Ok((key.to_string(), Some(file.id)));
        }
    }

    /// With the file id: straight to the download, no lookup by name.
    fn get_hinted(&self, locator: &str, hint: Option<&str>) -> Result<Vec<u8>> {
        check_name(locator)?;
        if let Some(id) = hint {
            let resp = self.download(id)?;
            if resp.is_success() {
                return Ok(resp.body);
            }
            if resp.status != 404 {
                return Err(api_error("download", &resp));
            }
            // not under this id any more: look it up by name
        }
        self.get(locator)
    }

    fn exists_hinted(&self, locator: &str, hint: Option<&str>) -> Result<bool> {
        check_name(locator)?;
        if let Some(id) = hint {
            let url = format!("{}/drive/v3/files/{}?fields=id,trashed&supportsAllDrives=true", self.api, enc(id));
            let resp = self.call("GET", &url, &[], &[])?;
            match resp.status {
                200 => return Ok(!parse::<Trashed>(&resp, "stat")?.trashed),
                404 => {} // not under this id: by name
                _ => return Err(api_error("stat", &resp)),
            }
        }
        self.exists(locator)
    }

    fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        check_name(locator)?;
        let Some(id) = hint else { return self.delete(locator) };
        let resp = self.remove(id)?;
        lock(&self.files).remove(locator);
        match resp.status {
            200..=299 | 404 => Ok(()),
            _ => Err(api_error("delete", &resp)),
        }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        let mut fresh = false;
        loop {
            let Some(id) = self.file_id(locator, fresh)? else {
                return Err(Error::not_found(locator));
            };
            let resp = self.download(&id)?;
            if resp.status == 404 {
                lock(&self.files).remove(locator);
                if fresh {
                    return Err(Error::not_found(locator));
                }
                fresh = true;
                continue;
            }
            if !resp.is_success() {
                return Err(api_error("download", &resp));
            }
            return Ok(resp.body);
        }
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        // always asks Drive: the query also sees files trashed elsewhere
        Ok(self.file_id(locator, true)?.is_some())
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        let mut fresh = false;
        loop {
            let Some(id) = self.file_id(locator, fresh)? else {
                return Ok(());
            };
            let resp = self.remove(&id)?;
            lock(&self.files).remove(locator);
            match resp.status {
                200..=299 => return Ok(()),
                404 if !fresh => fresh = true,
                404 => return Ok(()),
                _ => return Err(api_error("delete", &resp)),
            }
        }
    }

    /// The account's storage quota. A shared drive has none of its own.
    fn quota(&self) -> Result<Option<Quota>> {
        if self.drive_id.is_some() {
            return Ok(None);
        }
        let resp = self.call("GET", &format!("{}/drive/v3/about?fields=storageQuota", self.api), &[], &[])?;
        Ok(Some(about_quota(&parse::<About>(&resp, "quota")?)))
    }

    fn list(&self) -> Result<Vec<String>> {
        let mut keys: Vec<String> = self.entries()?.into_iter().map(|(name, _)| name).collect();
        keys.sort();
        keys.dedup();
        Ok(keys)
    }

    /// Trashes many files with batch requests (up to 100 calls each) instead
    /// of one request per file; the file ids come from one listing of the
    /// folder (or a lookup each, for a few files).
    fn delete_many(&self, targets: &[mistarcs_plugin_sdk::Target]) -> Vec<(String, String)> {
        let locators: Vec<String> = targets.iter().map(|t| t.locator.clone()).collect();
        let fail_all = |e: &Error| locators.iter().map(|l| (l.clone(), e.to_string())).collect::<Vec<_>>();
        if let Some(e) = locators.iter().find_map(|l| check_name(l).err()) {
            return fail_all(&e);
        }
        // with a hint the file id is known; the others need a lookup
        let mut known: Vec<(String, String)> = targets.iter().filter_map(|t| Some((t.locator.clone(), t.hint.clone()?))).collect();
        let unknown: Vec<String> = targets.iter().filter(|t| t.hint.is_none()).map(|t| t.locator.clone()).collect();
        let looked_up = if unknown.is_empty() { Ok(Vec::new()) } else { self.ids_of(&unknown) };
        let ids = match looked_up.map(|found| {
            known.extend(found);
            known
        }) {
            Ok(ids) => ids,
            Err(e) => {
                self.host.log(Level::Warn, &format!("batch delete: file ids not found: {e}"));
                return fail_all(&e);
            }
        };
        let mut failed: Vec<(String, String)> = Vec::new();
        for chunk in ids.chunks(BATCH_MAX) {
            match self.batch_trash(chunk) {
                Ok(f) => {
                    if let Some((_, why)) = f.first() {
                        self.host.log(Level::Warn, &format!("batch delete: {} of {} not trashed ({why})", f.len(), chunk.len()));
                    }
                    failed.extend(f)
                }
                Err(e) => {
                    self.host.log(Level::Warn, &format!("batch delete failed: {e}"));
                    failed.extend(chunk.iter().map(|(l, _)| (l.clone(), e.to_string())))
                }
            }
        }
        // a locator with several files (uploaded twice) fails if one of them did
        failed.sort();
        failed.dedup_by(|a, b| a.0 == b.0);
        let mut cache = lock(&self.files);
        for l in &locators {
            cache.remove(l);
        }
        failed
    }
}

/// Most calls Drive takes in one batch request.
const BATCH_MAX: usize = 100;

impl Gdrive {
    /// Every file in the storage folder: (name, id); folders and Google
    /// documents (no size) are left out.
    fn entries(&self) -> Result<Vec<(String, String)>> {
        let mut retried = false;
        'folder: loop {
            let Some(folder) = self.folder(false)? else {
                return Ok(Vec::new());
            };
            let q = format!("{} in parents and trashed = false", quote(&folder));
            let (mut out, mut page) = (Vec::new(), String::new());
            loop {
                let mut url = format!(
                    "{}/drive/v3/files?pageSize=1000&q={}&fields={}&supportsAllDrives=true&includeItemsFromAllDrives=true{}",
                    self.api,
                    enc(&q),
                    enc("nextPageToken,files(id,name,mimeType,size)"),
                    self.corpora()
                );
                if !page.is_empty() {
                    url.push_str(&format!("&pageToken={}", enc(&page)));
                }
                let resp = self.call("GET", &url, &[], &[])?;
                if resp.status == 404 && !retried {
                    retried = true;
                    self.forget_folder();
                    continue 'folder;
                }
                let list: FileList = parse(&resp, "listing")?;
                out.extend(list.files.into_iter().filter(|f| f.mime_type != FOLDER && f.size.is_some()).map(|f| (f.name, f.id)));
                match list.next_page_token {
                    Some(t) if !t.is_empty() => page = t,
                    _ => break,
                }
            }
            return Ok(out);
        }
    }

    /// (locator, file id) for every file of the locators that exists; many
    /// locators: one listing of the folder, a few: a lookup each.
    fn ids_of(&self, locators: &[String]) -> Result<Vec<(String, String)>> {
        if locators.len() < 10 {
            let mut out = Vec::new();
            for l in locators {
                if let Some(id) = self.file_id(l, false)? {
                    out.push((l.clone(), id));
                }
            }
            return Ok(out);
        }
        // one listing (1000 names per page) instead of a lookup per file; no
        // clock and no memory shared between the plugin's instances, so every
        // call lists for itself
        let wanted: std::collections::HashSet<&str> = locators.iter().map(String::as_str).collect();
        let mut out: Vec<(String, String)> = self.entries()?.into_iter().filter(|(name, _)| wanted.contains(name.as_str())).collect();
        out.sort();
        Ok(out)
    }

    /// One batch request that trashes the files; returns the failed locators.
    fn batch_trash(&self, files: &[(String, String)]) -> Result<Vec<(String, String)>> {
        const BOUNDARY: &str = "mistarcs_batch_7b1d2e";
        let mut body = String::new();
        for (i, (_, id)) in files.iter().enumerate() {
            let call = if self.permanent {
                format!("DELETE /drive/v3/files/{}?supportsAllDrives=true HTTP/1.1\r\n\r\n", enc(id))
            } else {
                format!(
                    "PATCH /drive/v3/files/{}?supportsAllDrives=true HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{{\"trashed\":true}}\r\n",
                    enc(id)
                )
            };
            body.push_str(&format!("--{BOUNDARY}\r\nContent-Type: application/http\r\nContent-ID: <{i}>\r\n\r\n{call}"));
        }
        body.push_str(&format!("--{BOUNDARY}--\r\n"));
        let ctype = format!("multipart/mixed; boundary={BOUNDARY}");
        let resp = self.call("POST", &format!("{}/batch/drive/v3", self.api), &[("Content-Type", &ctype)], body.as_bytes())?;
        if !resp.is_success() {
            return Err(api_error("batch delete", &resp));
        }
        let statuses = batch_statuses(&resp)?;
        Ok(files
            .iter()
            .enumerate()
            .filter_map(|(i, (l, _))| match statuses.get(&i) {
                Some(200..=299) | Some(404) => None,
                Some(code) => Some((l.clone(), format!("Google Drive: delete failed (HTTP {code})"))),
                None => Some((l.clone(), "Google Drive: no answer for this file in the batch".to_string())),
            })
            .collect())
    }
}

/// The status of every call in a batch answer, by the number in its
/// Content-ID (`response-<i>`), or by position if there is none.
fn batch_statuses(resp: &HttpResponse) -> Result<HashMap<usize, u16>> {
    let ctype = resp.header("Content-Type").unwrap_or_default();
    let boundary = ctype
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
        .ok_or_else(|| Error::msg("Google Drive: batch answer without a boundary"))?;
    let text = String::from_utf8_lossy(&resp.body);
    let mut out = HashMap::new();
    for (pos, part) in text.split(&format!("--{boundary}")).skip(1).filter(|p| !p.starts_with("--")).enumerate() {
        let id = part
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("content-id").then(|| v.trim().trim_matches(['<', '>']).to_string())
            })
            .and_then(|v| v.strip_prefix("response-").map(|n| n.trim_matches(['<', '>']).to_string()))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(pos);
        if let Some(code) = part.lines().find_map(|l| l.strip_prefix("HTTP/1.1 ").and_then(|r| r.split_whitespace().next()?.parse::<u16>().ok())) {
            out.insert(id, code);
        }
    }
    Ok(out)
}

export_storage_plugin!(Gdrive);

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn quota_from_about() {
        let about: About = serde_json::from_str(r#"{"storageQuota":{"limit":"16106127360","usage":"5368709120","usageInDrive":"1"}}"#).unwrap();
        assert_eq!(about_quota(&about), Quota { total: Some(16_106_127_360), used: Some(5_368_709_120), free: None, unlimited: false });
        let unlimited: About = serde_json::from_str(r#"{"storageQuota":{"usage":"42"}}"#).unwrap();
        assert_eq!(about_quota(&unlimited), Quota { total: None, used: Some(42), free: None, unlimited: false });
    }

    #[test]
    fn queries() {
        assert_eq!(
            lookup_query("root", "mistarcs", true),
            format!(
                "name = 'mistarcs' and 'root' in parents and trashed = false and mimeType = '{FOLDER}'"
            )
        );
        assert_eq!(
            lookup_query("0Abc", "k-1", false),
            "name = 'k-1' and '0Abc' in parents and trashed = false"
        );
        assert_eq!(quote(r"it's a\b"), r"'it\'s a\\b'");
        assert_eq!(enc("name = 'a'"), "name%20%3D%20%27a%27");
    }

    #[test]
    fn roots() {
        assert_eq!(root_folders("/mistarcs/"), ["mistarcs"]);
        assert_eq!(root_folders("a//b/./c"), ["a", "b", "c"]);
        assert!(root_folders("/").is_empty());
        assert!(root_folders("").is_empty());
    }

    #[test]
    fn multipart_body() {
        let b = multipart("B", r#"{"name":"k"}"#, "application/octet-stream", b"\x00\x01");
        let s = String::from_utf8_lossy(&b);
        assert!(s.starts_with("--B\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{\"name\":\"k\"}\r\n--B\r\nContent-Type: application/octet-stream\r\n\r\n"));
        assert!(b.ends_with(b"\x00\x01\r\n--B--\r\n"));
    }

    #[test]
    fn resumable_ranges() {
        assert_eq!(persisted(Some("bytes=0-4194303")), 4 * 1024 * 1024);
        assert_eq!(persisted(None), 0);
        assert_eq!(persisted(Some("garbage")), 0);
    }

    #[test]
    fn redirects() {
        assert_eq!(
            origin("https://www.googleapis.com/drive/v3/files/x?alt=media"),
            "https://www.googleapis.com"
        );
        assert_eq!(origin("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(
            redirect_target("https://a.example/x/y", "/z?q=1"),
            "https://a.example/z?q=1"
        );
        assert_eq!(
            redirect_target("https://a.example/x", "https://b.example/c"),
            "https://b.example/c"
        );
    }

    #[test]
    fn errors() {
        let rate = r#"{"error":{"code":403,"message":"User rate limit exceeded.","errors":[{"reason":"userRateLimitExceeded"}]}}"#;
        assert!(
            api_error("upload", &resp(403, rate))
                .to_string()
                .starts_with("Google Drive rate limit (upload, HTTP 403)")
        );
        assert!(
            api_error("lookup", &resp(429, ""))
                .to_string()
                .contains("rate limit")
        );
        let denied = r#"{"error":{"code":403,"message":"Insufficient permissions","errors":[{"reason":"insufficientFilePermissions"}]}}"#;
        assert_eq!(
            api_error("upload", &resp(403, denied)).to_string(),
            "Google Drive upload failed (HTTP 403): Insufficient permissions"
        );
        assert!(
            api_error("download", &resp(503, "<html>busy</html>"))
                .to_string()
                .starts_with(
                    "Google Drive temporarily unavailable (download, HTTP 503): <html>busy"
                )
        );
        assert!(
            matches!(parse::<FileList>(&resp(200, r#"{"files":[]}"#), "x"), Ok(l) if l.files.is_empty() && l.next_page_token.is_none())
        );
        assert!(parse::<FileList>(&resp(200, "nope"), "x").is_err());
    }

    #[test]
    fn batch_answers() {
        let body = "--batch_x\r\nContent-Type: application/http\r\nContent-ID: <response-1>\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n{}\r\n\
                    --batch_x\r\nContent-Type: application/http\r\nContent-ID: <response-0>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}\r\n\
                    --batch_x\r\nContent-Type: application/http\r\n\r\nHTTP/1.1 403 Forbidden\r\n\r\n{}\r\n--batch_x--\r\n";
        let resp = HttpResponse { status: 200, headers: vec![("Content-Type".into(), "multipart/mixed; boundary=batch_x".into())], body: body.as_bytes().to_vec() };
        let s = batch_statuses(&resp).unwrap();
        assert_eq!((s[&0], s[&1], s[&2]), (200, 404, 403), "by Content-ID, else by position");
    }

    #[test]
    fn listing_json() {
        let l: FileList = serde_json::from_str(
            r#"{"nextPageToken":"t2","files":[{"id":"1","name":"a","mimeType":"application/octet-stream","size":"3"},{"id":"2","name":"d","mimeType":"application/vnd.google-apps.folder"}]}"#,
        )
        .unwrap();
        assert_eq!(l.next_page_token.as_deref(), Some("t2"));
        let files: Vec<_> = l
            .files
            .into_iter()
            .filter(|f| f.mime_type != FOLDER && f.size.is_some())
            .map(|f| f.name)
            .collect();
        assert_eq!(files, ["a"]);
    }
}
