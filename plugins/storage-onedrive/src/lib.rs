//! OneDrive storage plugin, via Microsoft Graph.
//!
//! Compatible with the former built-in `onedrive` (Apache OpenDAL 0.60), so
//! the plugin can replace it without moving data: the same item paths
//! (`/me/drive/root:<root><key>`, percent-encoded as OpenDAL does), the same
//! token refresh and the same upload strategy (simple upload up to 4 MiB, an
//! upload session in 3.75 MiB chunks above). Graph creates missing folders on
//! upload, so the root folder needs no extra request.
//!
//! Options: `root` (default `/mistarcs/`), either `access_token` or
//! `refresh_token` with `client_id` (plus `client_secret` for confidential
//! apps), `max_object_size` (bytes), `streams` (default 4). For tests only:
//! `api_url`, `token_url`.
//!
//! All requests go through the host's HTTP, which does not follow redirects:
//! downloads answer 302 with a pre-authenticated URL, which the plugin fetches
//! itself, without the bearer token. Tokens and URLs never go into errors.

use std::sync::Mutex;

use mistarcs_plugin_sdk::*;

/// Application (client) ID of the MistARCs app registration at Microsoft
/// (public client: no secret; the same for every user).
pub const MISTARCS_CLIENT_ID: &str = "79943fec-4f08-496d-8018-0a3ad7c9dcb4";
use serde::Deserialize;
use serde::de::IgnoredAny;

const GRAPH_URL: &str = "https://graph.microsoft.com/v1.0";
/// `common`: personal as well as work and school accounts (as OpenDAL).
const TOKEN_URL: &str = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
const SCOPE: &str = "offline_access Files.ReadWrite";
/// The `$select` OpenDAL sends with uploads and listings.
const SELECT: &str = "$select=id,name,lastModifiedDateTime,eTag,size,parentReference,folder,file";
/// Larger bodies go through an upload session (as OpenDAL).
const MAX_SIMPLE: usize = 4 * 1024 * 1024;
/// Upload session chunk: Graph wants multiples of 320 KiB (as OpenDAL: 12 x 320 KiB).
const CHUNK: usize = 327_680 * 12;
/// Refresh the access token this long before it expires (as OpenDAL).
const REFRESH_EARLY_MS: u64 = 120_000;
const MAX_REDIRECTS: usize = 5;

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: u64,
}

#[derive(Deserialize)]
struct DriveQuota {
    #[serde(default)]
    quota: Option<GraphQuota>,
}

#[derive(Deserialize)]
struct GraphQuota {
    total: Option<u64>,
    used: Option<u64>,
    remaining: Option<u64>,
}

fn drive_quota(d: DriveQuota) -> Option<Quota> {
    d.quota.map(|q| Quota { total: q.total, used: q.used, free: q.remaining, unlimited: false })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadSession {
    upload_url: String,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    value: Vec<Item>,
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    name: String,
    file: Option<IgnoredAny>,
}

struct Session {
    access_token: String,
    refresh_token: String,
    /// `host.now_ms()` from which the token is refreshed
    refresh_at: u64,
}

struct OneDrive {
    host: Host,
    api: String,
    token_url: String,
    /// normalized as OpenDAL does: `/` or `/a/b/`
    root: String,
    client_id: String,
    client_secret: String,
    /// false with a fixed `access_token`
    refreshable: bool,
    session: Mutex<Session>,
    max_object_size: Option<u64>,
    streams: u32,
    /// `delete = permanent` (default): permanentDelete; `trash`: into the recycle bin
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

/// `permanentDelete` of an item, relative to the API version.
fn permanent_delete_path(id: &str) -> String {
    format!("/me/drive/items/{}/permanentDelete", encode_path(id))
}

#[derive(Deserialize)]
struct ItemId {
    id: String,
}

/// The item id in an upload answer (the stored DriveItem).
fn uploaded_id(body: &[u8]) -> Option<String> {
    serde_json::from_slice::<ItemId>(body).ok().map(|i| i.id).filter(|i| !i.is_empty())
}

/// Keys are GUIDs from the engine (same rule as the built-in connectors).
fn check_key(key: &str) -> Result<()> {
    // GUIDs, also with an extension (`<key>.avi` from a transform)
    if key.is_empty() || key.starts_with('.') || !key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) {
        return Err(Error::msg(format!("invalid object key '{key}'")));
    }
    Ok(())
}

/// OpenDAL's `normalize_root`: `/` or one leading and one trailing `/`.
fn normalize_root(v: &str) -> String {
    let p = v.split('/').filter(|s| !s.is_empty() && *s != ".").collect::<Vec<_>>().join("/");
    if p.is_empty() { "/".into() } else { format!("/{p}/") }
}

/// OpenDAL's `percent_encode_path`: like `encodeURIComponent`, but keeps `/`.
fn encode_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The Graph item URL OpenDAL uses for `key` (append `:/content` etc.).
fn item_url(api: &str, root: &str, key: &str) -> String {
    format!("{api}{}", item_path(root, key))
}

/// The item path relative to the API version (as `$batch` wants it).
fn item_path(root: &str, key: &str) -> String {
    format!("/me/drive/root:{}", encode_path(&format!("{root}{key}")))
}

/// Most requests Graph takes in one `$batch`.
const BATCH_MAX: usize = 20;

#[derive(Deserialize)]
struct BatchAnswer {
    responses: Vec<BatchItem>,
}

#[derive(Deserialize)]
struct BatchItem {
    id: String,
    status: u16,
    #[serde(default)]
    body: Option<serde_json::Value>,
}

/// The first page of the root folder's children, as OpenDAL lists it.
fn children_url(api: &str, root: &str) -> String {
    if root == "/" {
        format!("{api}/me/drive/root/children?{SELECT}")
    } else {
        format!("{api}/me/drive/root:{}:/children?{SELECT}", encode_path(root.trim_end_matches('/')))
    }
}

/// Inclusive byte ranges for an upload session.
fn chunk_plan(total: usize) -> Vec<(usize, usize)> {
    (0..total).step_by(CHUNK).map(|start| (start, (start + CHUNK).min(total) - 1)).collect()
}

/// `scheme://authority` of a URL.
fn origin(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    url[start..].find('/').map_or(url, |i| &url[..start + i])
}

/// The target of a redirect (absolute, or absolute path on the same origin).
fn resolve_location(base: &str, location: &str) -> Option<String> {
    if location.starts_with("https://") || location.starts_with("http://") {
        Some(location.into())
    } else if location.starts_with('/') && !location.starts_with("//") {
        Some(format!("{}{location}", origin(base)))
    } else {
        None
    }
}

/// An `application/x-www-form-urlencoded` body, encoded as OpenDAL does.
fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{k}={}", encode_path(v))).collect::<Vec<_>>().join("&")
}

/// Code and message of a Graph (`{"error":{"code",..}}`) or OAuth
/// (`{"error":"..","error_description":..}`) error body.
fn describe(body: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let (code, text) = match &v["error"] {
        e @ serde_json::Value::Object(_) => (e["code"].as_str(), e["message"].as_str()),
        serde_json::Value::String(c) => (Some(c.as_str()), v["error_description"].as_str()),
        _ => (None, None),
    };
    let mut s = code.unwrap_or_default().to_string();
    if let Some(t) = text.filter(|t| !t.is_empty()) {
        s = if s.is_empty() { t.to_string() } else { format!("{s}: {t}") };
    }
    s.chars().take(200).collect()
}

/// An error for an unexpected answer. 429 and 5xx are plain errors: the engine retries.
fn fail(what: &str, r: &HttpResponse) -> Error {
    let kind = match r.status {
        401 => " (access token rejected)",
        429 => " (throttled)",
        500..=599 => " (server error)",
        _ => "",
    };
    let detail = describe(&r.body);
    let detail = if detail.is_empty() { String::new() } else { format!(": {detail}") };
    let text = format!("OneDrive {what}: HTTP {}{kind}{detail}", r.status);
    let body = r.text();
    if r.status == 507 || body.contains("quotaLimitReached") || body.contains("insufficientStorage") {
        Error::full(text)
    } else {
        Error::msg(text)
    }
}

impl OneDrive {
    /// A valid access token; refreshed when expired or when it is `stale` (got a 401).
    fn token(&self, stale: Option<&str>) -> Result<String> {
        let mut s = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let expired = s.access_token.is_empty() || self.host.now_ms() >= s.refresh_at;
        if self.refreshable && (expired || stale == Some(s.access_token.as_str())) {
            self.refresh(&mut s)?;
        }
        Ok(s.access_token.clone())
    }

    /// Exchanges the refresh token (as OpenDAL; Microsoft may rotate it).
    fn refresh(&self, s: &mut Session) -> Result<()> {
        let mut pairs = vec![("client_id", self.client_id.as_str())];
        if !self.client_secret.is_empty() {
            pairs.push(("client_secret", self.client_secret.as_str()));
        }
        pairs.extend([("scope", SCOPE), ("refresh_token", s.refresh_token.as_str()), ("grant_type", "refresh_token")]);
        let r = self.host.http("POST", &self.token_url, &[("Content-Type", "application/x-www-form-urlencoded")], form(&pairs).as_bytes())?;
        if r.status != 200 {
            return Err(fail("token refresh", &r));
        }
        let t: TokenResponse = serde_json::from_slice(&r.body).map_err(|_| Error::msg("OneDrive token refresh: invalid response"))?;
        s.access_token = t.access_token;
        if let Some(rt) = t.refresh_token.filter(|rt| !rt.is_empty()) {
            s.refresh_token = rt;
        }
        s.refresh_at = (self.host.now_ms() + t.expires_in.saturating_mul(1000)).saturating_sub(REFRESH_EARLY_MS);
        Ok(())
    }

    /// A Graph request with the bearer token; on 401 once more with a fresh token.
    fn send(&self, method: &str, url: &str, extra: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse> {
        let call = |token: &str| {
            let auth = format!("Bearer {token}");
            let mut headers = vec![("Authorization", auth.as_str())];
            headers.extend_from_slice(extra);
            if body.is_empty() && matches!(method, "PUT" | "POST") {
                headers.push(("Content-Length", "0"));
            }
            self.host.http(method, url, &headers, body)
        };
        let token = self.token(None)?;
        let r = call(&token)?;
        if r.status == 401 && self.refreshable {
            return call(&self.token(Some(&token))?);
        }
        Ok(r)
    }

    fn item(&self, key: &str) -> String {
        item_url(&self.api, &self.root, key)
    }

    /// The id of the item at `key`, or None if there is none.
    fn item_id(&self, key: &str) -> Result<Option<String>> {
        let r = self.send("GET", &format!("{}?$select=id", self.item(key)), &[], &[])?;
        match r.status {
            200 => Ok(uploaded_id(&r.body)),
            404 => Ok(None),
            _ => Err(fail("stat", &r)),
        }
    }

    /// One `$batch` round trip: (status, body) per request id.
    fn batch(&self, requests: Vec<serde_json::Value>) -> Result<std::collections::HashMap<String, (u16, Option<serde_json::Value>)>> {
        let body = serde_json::json!({ "requests": requests }).to_string();
        let r = self.send("POST", &format!("{}/$batch", self.api), &[("Content-Type", "application/json")], body.as_bytes())?;
        if !r.is_success() {
            return Err(fail("batch", &r));
        }
        let a: BatchAnswer = serde_json::from_slice(&r.body).map_err(|e| Error::msg(format!("OneDrive: unreadable batch answer: {e}")))?;
        Ok(a.responses.into_iter().map(|i| (i.id, (i.status, i.body))).collect())
    }

    /// Deletes for good: item ids from the hints, the others looked up by
    /// path (one batch), then permanentDelete (one batch per 20).
    fn delete_many_for_good(&self, targets: &[Target]) -> Vec<(String, String)> {
        let mut failed = Vec::new();
        for chunk in targets.chunks(BATCH_MAX) {
            if let Some(e) = chunk.iter().find_map(|t| check_key(&t.locator).err()) {
                failed.extend(chunk.iter().map(|t| (t.locator.clone(), e.to_string())));
                continue;
            }
            // ids: from the hints, or looked up by path
            let mut ids: Vec<Option<String>> = chunk.iter().map(|t| t.hint.clone()).collect();
            let missing: Vec<serde_json::Value> = chunk
                .iter()
                .enumerate()
                .filter(|(i, _)| ids[*i].is_none())
                .map(|(i, t)| serde_json::json!({ "id": i.to_string(), "method": "GET", "url": format!("{}?$select=id", item_path(&self.root, &t.locator)) }))
                .collect();
            if !missing.is_empty() {
                match self.batch(missing) {
                    Ok(answers) => {
                        for (i, id) in ids.iter_mut().enumerate() {
                            if id.is_none()
                                && let Some((200, Some(body))) = answers.get(&i.to_string())
                            {
                                *id = body["id"].as_str().map(String::from);
                            }
                        }
                    }
                    Err(e) => {
                        failed.extend(chunk.iter().filter(|t| t.hint.is_none()).map(|t| (t.locator.clone(), e.to_string())));
                    }
                }
            }
            // what has no id is gone already (or its lookup failed above)
            let deletes: Vec<serde_json::Value> = ids
                .iter()
                .enumerate()
                .filter_map(|(i, id)| id.as_ref().map(|id| serde_json::json!({ "id": i.to_string(), "method": "POST", "url": permanent_delete_path(id) })))
                .collect();
            if deletes.is_empty() {
                continue;
            }
            match self.batch(deletes) {
                Ok(answers) => {
                    for (i, t) in chunk.iter().enumerate().filter(|(i, _)| ids[*i].is_some()) {
                        match answers.get(&i.to_string()).map(|(s, _)| *s) {
                            Some(200..=299) | Some(404) => {}
                            Some(code) => failed.push((t.locator.clone(), format!("OneDrive: permanent delete failed (HTTP {code})"))),
                            None => failed.push((t.locator.clone(), "OneDrive: no answer for this file in the batch".to_string())),
                        }
                    }
                }
                Err(e) => failed.extend(chunk.iter().enumerate().filter(|(i, _)| ids[*i].is_some()).map(|(_, t)| (t.locator.clone(), e.to_string()))),
            }
        }
        failed
    }
}

impl StorageConnector for OneDrive {
    fn manifest() -> Manifest {
        Manifest::new("onedrive", "OneDrive (Microsoft Graph)", env!("CARGO_PKG_VERSION"), Class::Consumer)
            .batch_delete()
            .hints()
            .auth(mistarcs_plugin_sdk::Auth::OauthDevice {
                device_url: "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode".into(),
                token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token".into(),
                scope: "offline_access Files.ReadWrite".into(),
                // the MistARCs app registration (tenant extr3m.de): any Entra
                // tenant + personal Microsoft accounts, public client, no secret
                client_id: Some(MISTARCS_CLIENT_ID.into()),
                secret: false,
                help: "Signs in with the MistARCs app; a company may have to allow it first (admin consent). Your own app instead: --opt client_id=<id> (Entra app registration, any tenant + personal accounts, public client flows on, Files.ReadWrite).".into(),
            })
            .need(Need::Http)
            .option("root", &["identity", "advanced"], "folder for the fragments")
            .default_value("/mistarcs/")
            .option("refresh_token", &["secret"], "OAuth refresh token (needs client_id)")
            .option("client_id", &["identity"], "application (client) id of the app registration")
            .option("client_secret", &["secret"], "client secret (confidential apps only)")
            .option("access_token", &["secret", "advanced"], "fixed access token instead of refresh_token (expires after about an hour)")
            .option("max_object_size", &["advanced"], "largest fragment in bytes (empty: no limit)")
            .option("streams", &["advanced"], "parallel requests")
            .default_value("4")
            .option("delete", &["advanced"], "permanent: deleted fragments are gone at once; trash: they go to the OneDrive recycle bin first")
            .default_value("permanent")
            .option("api_url", &["advanced"], "Graph API base, for tests")
            .default_value("https://graph.microsoft.com/v1.0")
            .option("token_url", &["advanced"], "OAuth token endpoint, for tests")
            .default_value("https://login.microsoftonline.com/common/oauth2/v2.0/token")
            .describe("OneDrive via Microsoft Graph through the host's HTTP: goes through Tor like every other connector; same paths as the former built-in.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let url = |k: &str, default: &str| -> Result<String> {
            let v = get(k).unwrap_or_else(|| default.into());
            if !(v.starts_with("https://") || v.starts_with("http://")) {
                return Err(Error::msg(format!("{k} must start with http:// or https://")));
            }
            Ok(v.trim_end_matches('/').to_string())
        };
        let size = |k: &str| get(k).map(|v| v.parse::<u64>().map_err(|_| Error::msg(format!("option '{k}' must be a number")))).transpose();

        // the same rules as OpenDAL's builder
        let (session, refreshable, client_id) = match (get("access_token"), get("refresh_token")) {
            (Some(access_token), None) => (Session { access_token, refresh_token: String::new(), refresh_at: u64::MAX }, false, String::new()),
            (None, Some(refresh_token)) => {
                let id = get("client_id").ok_or_else(|| Error::msg("client_id must be set when refresh_token is set"))?;
                (Session { access_token: String::new(), refresh_token, refresh_at: 0 }, true, id)
            }
            (Some(_), Some(_)) => return Err(Error::msg("access_token and refresh_token cannot be set at the same time")),
            (None, None) => return Err(Error::msg("access_token or refresh_token must be set")),
        };
        Ok(Self {
            host,
            api: url("api_url", GRAPH_URL)?,
            token_url: url("token_url", TOKEN_URL)?,
            // an explicit root is taken as OpenDAL takes it (even empty: the drive root)
            root: normalize_root(options.get("root").map_or("/mistarcs/", String::as_str)),
            client_id,
            client_secret: get("client_secret").unwrap_or_default(),
            refreshable,
            session: Mutex::new(session),
            max_object_size: size("max_object_size")?,
            streams: size("streams")?.unwrap_or(4).clamp(1, 64) as u32,
            permanent: permanent_delete(get("delete").as_deref())?,
        })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: self.max_object_size, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        self.put_hinted(key, data).map(|(l, _)| l)
    }

    /// Uploads and keeps the item id as hint: deleting for good needs it.
    fn put_hinted(&self, key: &str, data: &[u8]) -> Result<(String, Option<String>)> {
        check_key(key)?;
        let item = self.item(key);
        if data.len() <= MAX_SIMPLE {
            let url = format!("{item}:/content?@microsoft.graph.conflictBehavior=replace&{SELECT}");
            let r = self.send("PUT", &url, &[("Content-Type", mistarcs_plugin_sdk::util::content_type(key))], data)?;
            return if matches!(r.status, 200 | 201) { Ok((key.into(), uploaded_id(&r.body))) } else { Err(fail("upload", &r)) };
        }
        let body = serde_json::json!({ "item": { "@microsoft.graph.conflictBehavior": "replace", "name": key } }).to_string();
        let r = self.send("POST", &format!("{item}:/createUploadSession"), &[("Content-Type", "application/json")], body.as_bytes())?;
        if r.status != 200 {
            return Err(fail("upload session", &r));
        }
        let session: UploadSession = serde_json::from_slice(&r.body).map_err(|_| Error::msg("OneDrive upload session: invalid response"))?;
        let mut id = None;
        for (start, end) in chunk_plan(data.len()) {
            let range = format!("bytes {start}-{end}/{}", data.len());
            // the upload URL is pre-authenticated: Graph wants no bearer token there
            let r = self.host.http("PUT", &session.upload_url, &[("Content-Range", &range)], &data[start..=end])?;
            if !matches!(r.status, 200..=202) {
                return Err(fail("chunk upload", &r));
            }
            // the last chunk answers with the stored item
            if matches!(r.status, 200 | 201) {
                id = uploaded_id(&r.body);
            }
        }
        Ok((key.into(), id))
    }

    fn get_hinted(&self, locator: &str, _hint: Option<&str>) -> Result<Vec<u8>> {
        self.get(locator)
    }

    fn exists_hinted(&self, locator: &str, _hint: Option<&str>) -> Result<bool> {
        self.exists(locator)
    }

    /// Deletes for good with the item id (the hint, or looked up by path),
    /// or into the recycle bin with `delete = trash`.
    fn delete_hinted(&self, locator: &str, hint: Option<&str>) -> Result<()> {
        check_key(locator)?;
        if !self.permanent {
            let r = self.send("DELETE", &self.item(locator), &[], &[])?;
            return if r.is_success() || r.status == 404 { Ok(()) } else { Err(fail("delete", &r)) };
        }
        let id = match hint {
            Some(id) => id.to_string(),
            None => match self.item_id(locator)? {
                Some(id) => id,
                None => return Ok(()), // gone already
            },
        };
        let r = self.send("POST", &format!("{}{}", self.api, permanent_delete_path(&id)), &[], &[])?;
        match r.status {
            200..=299 | 404 => Ok(()),
            _ => Err(fail("permanent delete", &r)),
        }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_key(locator)?;
        let mut url = format!("{}:/content", self.item(locator));
        let mut r = self.send("GET", &url, &[], &[])?;
        for hop in 0.. {
            if !matches!(r.status, 301 | 302 | 303 | 307 | 308) {
                break;
            }
            let next = r.header("Location").and_then(|l| resolve_location(&url, l));
            url = next.filter(|_| hop < MAX_REDIRECTS).ok_or_else(|| Error::msg("OneDrive download: invalid or too many redirects"))?;
            // a pre-authenticated URL: never send the bearer token there
            r = self.host.http("GET", &url, &[], &[])?;
        }
        match r.status {
            200 => Ok(r.body),
            404 => Err(Error::not_found(locator)),
            _ => Err(fail("download", &r)),
        }
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_key(locator)?;
        let r = self.send("GET", &self.item(locator), &[], &[])?;
        match r.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(fail("stat", &r)),
        }
    }

    fn delete(&self, locator: &str) -> Result<()> {
        self.delete_hinted(locator, None)
    }

    /// Deletes with `$batch`: up to 20 requests in one round trip; for good
    /// (permanentDelete by item id) unless `delete = trash`.
    fn delete_many(&self, targets: &[Target]) -> Vec<(String, String)> {
        if self.permanent {
            return self.delete_many_for_good(targets);
        }
        // into the recycle bin: by path
        let locators: Vec<String> = targets.iter().map(|t| t.locator.clone()).collect();
        let locators = &locators[..];
        let mut failed = Vec::new();
        for chunk in locators.chunks(BATCH_MAX) {
            if let Some(e) = chunk.iter().find_map(|l| check_key(l).err()) {
                failed.extend(chunk.iter().map(|l| (l.clone(), e.to_string())));
                continue;
            }
            let requests: Vec<_> = chunk
                .iter()
                .enumerate()
                .map(|(i, l)| serde_json::json!({ "id": i.to_string(), "method": "DELETE", "url": item_path(&self.root, l) }))
                .collect();
            let body = serde_json::json!({ "requests": requests }).to_string();
            let answer = self
                .send("POST", &format!("{}/$batch", self.api), &[("Content-Type", "application/json")], body.as_bytes())
                .and_then(|r| if r.is_success() { Ok(r) } else { Err(fail("batch delete", &r)) })
                .and_then(|r| serde_json::from_slice::<BatchAnswer>(&r.body).map_err(|e| Error::msg(format!("OneDrive: unreadable batch answer: {e}"))));
            match answer {
                Ok(a) => {
                    let status: std::collections::HashMap<String, u16> = a.responses.into_iter().map(|r| (r.id, r.status)).collect();
                    for (i, l) in chunk.iter().enumerate() {
                        match status.get(&i.to_string()) {
                            Some(200..=299) | Some(404) => {}
                            Some(code) => failed.push((l.clone(), format!("OneDrive: delete failed (HTTP {code})"))),
                            None => failed.push((l.clone(), "OneDrive: no answer for this file in the batch".to_string())),
                        }
                    }
                }
                Err(e) => failed.extend(chunk.iter().map(|l| (l.clone(), e.to_string()))),
            }
        }
        failed
    }

    /// The drive's quota (`/me/drive?$select=quota`).
    fn quota(&self) -> Result<Option<Quota>> {
        let r = self.send("GET", &format!("{}/me/drive?$select=quota", self.api), &[], &[])?;
        if r.status != 200 {
            return Err(fail("quota", &r));
        }
        let d: DriveQuota = serde_json::from_slice(&r.body).map_err(|_| Error::msg("OneDrive quota: invalid response"))?;
        Ok(drive_quota(d))
    }

    fn list(&self) -> Result<Vec<String>> {
        let api_origin = format!("{}/", origin(&self.api));
        let mut url = children_url(&self.api, &self.root);
        let mut names = Vec::new();
        loop {
            let r = self.send("GET", &url, &[], &[])?;
            if r.status == 404 {
                break; // nothing stored yet
            }
            if r.status != 200 {
                return Err(fail("list", &r));
            }
            let page: Page = serde_json::from_slice(&r.body).map_err(|_| Error::msg("OneDrive list: invalid response"))?;
            names.extend(page.value.into_iter().filter(|i| i.file.is_some()).map(|i| i.name));
            match page.next_link {
                None => break,
                // the bearer token goes along: only to the API itself
                Some(next) if next.starts_with(&api_origin) => url = next,
                Some(_) => return Err(Error::msg("OneDrive list: next page link outside the API")),
            }
        }
        Ok(names)
    }
}

export_storage_plugin!(OneDrive);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_option_and_item_ids() {
        assert!(permanent_delete(None).unwrap());
        assert!(permanent_delete(Some("permanent")).unwrap());
        assert!(!permanent_delete(Some("trash")).unwrap());
        assert!(permanent_delete(Some("shred")).is_err());
        // personal item ids contain "!", which a URL path may carry as it is
        assert_eq!(permanent_delete_path("ABC!123"), "/me/drive/items/ABC!123/permanentDelete");
        assert_eq!(uploaded_id(br#"{"id":"0123ABC!45","name":"k"}"#).as_deref(), Some("0123ABC!45"));
        assert_eq!(uploaded_id(b"{}"), None);
    }

    #[test]
    fn quota_from_the_drive() {
        let d: DriveQuota = serde_json::from_str(r#"{"quota":{"deleted":0,"remaining":750,"state":"normal","total":1000,"used":250}}"#).unwrap();
        assert_eq!(drive_quota(d), Some(Quota { total: Some(1000), used: Some(250), free: Some(750), unlimited: false }));
        let none: DriveQuota = serde_json::from_str("{}").unwrap();
        assert_eq!(drive_quota(none), None);
    }

    #[test]
    fn roots() {
        assert_eq!(normalize_root("/mistarcs/"), "/mistarcs/");
        assert_eq!(normalize_root("mistarcs"), "/mistarcs/");
        assert_eq!(normalize_root("//a/./b//"), "/a/b/");
        assert_eq!(normalize_root(""), "/");
        assert_eq!(normalize_root("/"), "/");
    }

    #[test]
    fn encoding() {
        assert_eq!(encode_path("/a b/c"), "/a%20b/c");
        assert_eq!(encode_path("-_.!~*'()"), "-_.!~*'()");
        assert_eq!(encode_path("ä+&?#:%"), "%C3%A4%2B%26%3F%23%3A%25");
    }

    #[test]
    fn paths() {
        let api = GRAPH_URL;
        assert_eq!(item_url(api, "/mistarcs/", "0a1b-c_d"), "https://graph.microsoft.com/v1.0/me/drive/root:/mistarcs/0a1b-c_d");
        assert_eq!(item_url(api, "/", "k"), "https://graph.microsoft.com/v1.0/me/drive/root:/k");
        assert_eq!(item_url(api, "/My Files/", "k"), "https://graph.microsoft.com/v1.0/me/drive/root:/My%20Files/k");
        assert_eq!(children_url(api, "/mistarcs/"), format!("{api}/me/drive/root:/mistarcs:/children?{SELECT}"));
        assert_eq!(children_url(api, "/a b/c/"), format!("{api}/me/drive/root:/a%20b/c:/children?{SELECT}"));
        assert_eq!(children_url(api, "/"), format!("{api}/me/drive/root/children?{SELECT}"));
    }

    #[test]
    fn keys() {
        assert!(check_key("3f2a9c1e-0b7d-4e5f-9a8b-123456789abc").is_ok());
        assert!(check_key("3f2a9c1e-0b7d-4e5f-9a8b-123456789abc.avi").is_ok(), "a transformed fragment");
        for bad in ["", "a/b", "..", ".avi", "a b", "a:b"] {
            assert!(check_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chunks() {
        assert_eq!(CHUNK % (320 * 1024), 0);
        assert!(chunk_plan(0).is_empty());
        assert_eq!(chunk_plan(10), vec![(0, 9)]);
        assert_eq!(chunk_plan(CHUNK), vec![(0, CHUNK - 1)]);
        let total = 32 * 1024 * 1024 + 5;
        let plan = chunk_plan(total);
        assert_eq!(plan.len(), total.div_ceil(CHUNK));
        assert_eq!(plan.last().unwrap().1, total - 1);
        for w in plan.windows(2) {
            assert_eq!(w[0].1 + 1, w[1].0);
            assert_eq!(w[0].1 + 1 - w[0].0, CHUNK); // all but the last are full chunks
        }
    }

    #[test]
    fn redirects() {
        assert_eq!(origin("https://graph.microsoft.com/v1.0"), "https://graph.microsoft.com");
        assert_eq!(origin("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(resolve_location("https://a.example/x/y", "https://b.example/d?t=1").unwrap(), "https://b.example/d?t=1");
        assert_eq!(resolve_location("http://127.0.0.1:9/x", "/dl/abc").unwrap(), "http://127.0.0.1:9/dl/abc");
        assert!(resolve_location("https://a.example/x", "//evil.example/x").is_none());
        assert!(resolve_location("https://a.example/x", "relative").is_none());
    }

    #[test]
    fn token_form() {
        let f = form(&[("client_id", "id"), ("scope", SCOPE), ("refresh_token", "M.a+b/c=")]);
        assert_eq!(f, "client_id=id&scope=offline_access%20Files.ReadWrite&refresh_token=M.a%2Bb/c%3D");
    }

    #[test]
    fn errors() {
        let resp = |status, body: &str| HttpResponse { status, headers: vec![], body: body.as_bytes().to_vec() };
        let e = fail("download", &resp(404, r#"{"error":{"code":"itemNotFound","message":"Item not found"}}"#));
        assert_eq!(e.to_string(), "OneDrive download: HTTP 404: itemNotFound: Item not found");
        let e = fail("list", &resp(429, r#"{"error":{"code":"activityLimitReached","message":""}}"#));
        assert_eq!(e.to_string(), "OneDrive list: HTTP 429 (throttled): activityLimitReached");
        let e = fail("token refresh", &resp(400, r#"{"error":"invalid_grant","error_description":"expired"}"#));
        assert_eq!(e.to_string(), "OneDrive token refresh: HTTP 400: invalid_grant: expired");
        let e = fail("upload", &resp(503, "<html>secret-looking page</html>"));
        assert_eq!(e.to_string(), "OneDrive upload: HTTP 503 (server error)");
        assert_eq!(describe(&[b'x'; 500]), "");
        assert_eq!(describe(format!(r#"{{"error":{{"code":"c","message":"{}"}}}}"#, "m".repeat(500)).as_bytes()).len(), 200);
    }

    #[test]
    fn batch_paths_are_relative() {
        assert_eq!(item_path("/MistARCs/", "abc-1"), "/me/drive/root:/MistARCs/abc-1");
        assert_eq!(item_url("https://graph.microsoft.com/v1.0", "/MistARCs/", "abc-1"), "https://graph.microsoft.com/v1.0/me/drive/root:/MistARCs/abc-1");
        let a: BatchAnswer = serde_json::from_str(r#"{"responses":[{"id":"1","status":404,"body":{}},{"id":"0","status":204}]}"#).unwrap();
        assert_eq!((a.responses[0].id.as_str(), a.responses[0].status, a.responses[1].status), ("1", 404, 204));
    }

    #[test]
    fn manifest() {
        let m = OneDrive::manifest();
        assert_eq!(m.kind, "onedrive");
        let flag = |n: &str| m.options.iter().find(|o| o.name == n).unwrap().clone();
        assert!(flag("root").identity && flag("client_id").identity);
        assert!(flag("refresh_token").secret && flag("client_secret").secret && flag("access_token").secret);
        assert!(!flag("api_url").identity && !flag("token_url").identity);
    }
}
