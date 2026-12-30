//! WebDAV storage plugin.
//!
//! All requests go through the host's HTTP (transport layer: direct or
//! SOCKS/Tor, per-node isolation; the host's TLS policy).
//!
//! Options (compatible with the former built-in `webdav`, so the plugin can
//! replace it without moving data): `endpoint` (required), `username`,
//! `password`, `root` (default `/mistarcs/`), `streams` (default 4).
//! Objects live at `<endpoint>/<root>/<key>`; missing collections are created.

use mistarcs_plugin_sdk::util::{base64, percent_decode};
use mistarcs_plugin_sdk::*;

struct Dav {
    host: Host,
    /// collection URL for the objects, ending with '/'
    base: String,
    /// collection URLs from the endpoint down to `base`, for MKCOL
    parents: Vec<String>,
    auth: Option<String>,
    streams: u32,
}

/// RFC 4331: `quota-used-bytes` and `quota-available-bytes` of a collection.
fn dav_quota(xml: &str) -> Option<Quota> {
    let first = |tag: &str| util::xml_values(xml, tag).into_iter().find_map(|v| v.trim().parse::<u64>().ok());
    let (used, free) = (first("quota-used-bytes"), first("quota-available-bytes"));
    if used.is_none() && free.is_none() {
        return None;
    }
    Some(Quota { total: used.zip(free).map(|(u, f)| u.saturating_add(f)), used, free, unlimited: false })
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

impl Dav {
    fn send(&self, method: &str, url: &str, extra: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse> {
        let mut headers: Vec<(&str, &str)> = extra.to_vec();
        if let Some(a) = &self.auth {
            headers.push(("Authorization", a.as_str()));
        }
        self.host.http(method, url, &headers, body)
    }

    fn fail(what: &str, r: &HttpResponse) -> Error {
        let text = format!("WebDAV {what}: HTTP {} {}", r.status, r.text().chars().take(200).collect::<String>());
        // 507 Insufficient Storage (RFC 4918)
        if r.status == 507 { Error::full(text) } else { Error::msg(text) }
    }

    /// Creates the collections down to `base` (existing ones are fine).
    fn make_collections(&self) -> Result<()> {
        for url in &self.parents {
            let r = self.send("MKCOL", url, &[], &[])?;
            // 201 created, 405 exists already; some servers answer 301/409 for existing ones
            if !(r.is_success() || matches!(r.status, 301 | 405 | 409)) {
                return Err(Self::fail("MKCOL", &r));
            }
        }
        Ok(())
    }
}

impl StorageConnector for Dav {
    fn manifest() -> Manifest {
        Manifest::new("webdav", "WebDAV", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Http)
            .option("endpoint", &["required", "identity"], "https://host[:port][/path]")
            .option("username", &["identity"], "user name (Basic auth)")
            .option("password", &["secret"], "password")
            .option("root", &["identity", "advanced"], "collection for the fragments")
            .default_value("/mistarcs/")
            .option("streams", &["advanced"], "parallel requests")
            .default_value("4")
            .describe("WebDAV through the host's HTTP: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let endpoint = options.get("endpoint").ok_or_else(|| Error::msg("missing option 'endpoint'"))?.trim().trim_end_matches('/').to_string();
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
            return Err(Error::msg("endpoint must start with http:// or https://"));
        }
        let root = options.get("root").map(|r| r.trim().to_string()).unwrap_or_else(|| "/mistarcs/".into());
        let segments: Vec<&str> = root.split('/').filter(|s| !s.is_empty()).collect();
        let mut parents = Vec::new();
        let mut url = endpoint.clone();
        for s in &segments {
            url = format!("{url}/{s}");
            parents.push(format!("{url}/"));
        }
        let base = format!("{url}/");
        let auth = options.get("username").map(|u| format!("Basic {}", base64(format!("{u}:{}", options.get("password").map(String::as_str).unwrap_or("")).as_bytes())));
        let streams = options.get("streams").and_then(|s| s.parse().ok()).unwrap_or(4u32).max(1);
        Ok(Self { host, base, parents, auth, streams })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: None, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let url = format!("{}{key}", self.base);
        let mut r = self.send("PUT", &url, &[("Content-Type", "application/octet-stream")], data)?;
        if matches!(r.status, 404 | 409) {
            // the collection does not exist yet
            self.make_collections()?;
            r = self.send("PUT", &url, &[("Content-Type", "application/octet-stream")], data)?;
        }
        if r.is_success() { Ok(key.to_string()) } else { Err(Self::fail("upload", &r)) }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        let r = self.send("GET", &format!("{}{locator}", self.base), &[], &[])?;
        match r.status {
            200 => Ok(r.body),
            404 => Err(Error::not_found(locator)),
            _ => Err(Self::fail("download", &r)),
        }
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        let r = self.send("HEAD", &format!("{}{locator}", self.base), &[], &[])?;
        match r.status {
            200 | 204 => Ok(true),
            404 => Ok(false),
            _ => Err(Self::fail("exists", &r)),
        }
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        let r = self.send("DELETE", &format!("{}{locator}", self.base), &[], &[])?;
        if r.is_success() || r.status == 404 { Ok(()) } else { Err(Self::fail("delete", &r)) }
    }

    /// The collection's quota (RFC 4331), if the server reports it.
    fn quota(&self) -> Result<Option<Quota>> {
        let body = br#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:quota-available-bytes/><d:quota-used-bytes/></d:prop></d:propfind>"#;
        let r = self.send("PROPFIND", &self.base, &[("Depth", "0"), ("Content-Type", "application/xml")], body)?;
        if r.status == 404 {
            return Ok(None); // nothing stored yet
        }
        if r.status != 207 {
            return Err(Self::fail("quota", &r));
        }
        Ok(dav_quota(&r.text()))
    }

    fn list(&self) -> Result<Vec<String>> {
        let body = br#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;
        let r = self.send("PROPFIND", &self.base, &[("Depth", "1"), ("Content-Type", "application/xml")], body)?;
        if r.status == 404 {
            return Ok(Vec::new()); // nothing stored yet
        }
        if r.status != 207 {
            return Err(Self::fail("list", &r));
        }
        Ok(util::xml_values(&r.text(), "href")
            .into_iter()
            .filter(|h| !h.ends_with('/')) // the collection itself and sub-collections
            .filter_map(|h| percent_decode(&h).rsplit('/').next().map(String::from))
            .filter(|n| check_name(n).is_ok())
            .collect())
    }
}

export_storage_plugin!(Dav);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_properties() {
        let xml = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/mistarcs/</d:href><d:propstat><d:prop><d:quota-available-bytes>750</d:quota-available-bytes><d:quota-used-bytes>250</d:quota-used-bytes></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
        assert_eq!(dav_quota(xml), Some(Quota { total: Some(1000), used: Some(250), free: Some(750), unlimited: false }));
        let unknown = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:prop><d:quota-used-bytes/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response></d:multistatus>"#;
        assert_eq!(dav_quota(unknown), None);
    }
}
