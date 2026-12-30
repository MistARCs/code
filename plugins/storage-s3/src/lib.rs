//! S3 storage plugin (AWS Signature Version 4).
//!
//! All requests go through the host's HTTP (transport layer: direct or
//! SOCKS/Tor, per-node isolation; the host's TLS policy). The signature is
//! computed here; the time comes from the host (WASM has no clock).
//!
//! Options (compatible with the former built-in `s3`, so the plugin can replace
//! it without moving data): `bucket`, `region` (required), `endpoint` (default
//! `https://s3.<region>.amazonaws.com`), `access_key_id`, `secret_access_key`,
//! `root` (default `/mistarcs/`), `enable_virtual_host_style` (default: true for
//! AWS, which wants the bucket in the host name; false with an own `endpoint`,
//! as most S3-compatible servers need path-style URLs), `streams` (default 4).
//! Objects are `<root>/<key>` in the bucket.

use hmac::{Hmac, Mac};
use mistarcs_plugin_sdk::util::{percent_encode, xml_values};
use mistarcs_plugin_sdk::*;
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

/// `YYYYMMDDTHHMMSSZ` and `YYYYMMDD` for a Unix time in milliseconds.
fn amz_dates(ms: u64) -> (String, String) {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // civil date from days since 1970-01-01 (H. Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let date = format!("{y:04}{m:02}{d:02}");
    (format!("{date}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60), date)
}

/// The parts of a SigV4 signature for one request.
struct Signed {
    authorization: String,
    payload_hash: String,
    amz_date: String,
}

/// Signs a request (header-based SigV4). `path` is the raw (unencoded) path,
/// `query` the raw pairs, `extra` further headers to sign (lower-case names).
#[allow(clippy::too_many_arguments)]
fn sign(
    method: &str,
    host: &str,
    path: &str,
    query: &[(String, String)],
    extra: &[(&str, &str)],
    payload: &[u8],
    region: &str,
    access_key: &str,
    secret_key: &str,
    now_ms: u64,
) -> Signed {
    let (amz_date, date) = amz_dates(now_ms);
    let payload_hash = sha256_hex(payload);
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (percent_encode(k, false), percent_encode(v, false))).collect();
    q.sort();
    let canonical_query = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), host.to_string()),
        ("x-amz-content-sha256".into(), payload_hash.clone()),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    headers.extend(extra.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())));
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>().join(";");
    let canonical_request =
        format!("{method}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}", percent_encode(path, true));
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}", sha256_hex(canonical_request.as_bytes()));
    let k_date = hmac(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, b"s3");
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex(&hmac(&k_signing, string_to_sign.as_bytes()));
    Signed {
        authorization: format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"),
        payload_hash,
        amz_date,
    }
}

struct S3 {
    host: Host,
    scheme: String,
    /// host[:port] as the HTTP client sends it in the Host header
    authority: String,
    bucket: String,
    region: String,
    /// root without the leading '/', with a trailing '/' (or empty)
    prefix: String,
    virtual_host: bool,
    access_key: String,
    secret_key: String,
    streams: u32,
    /// bytes under the prefix and when they were counted (ms)
    used: std::sync::Mutex<Option<(u64, u64)>>,
}

/// How long a count of the stored bytes is reused (it costs a LIST request
/// per 1000 objects).
const USED_FOR_MS: u64 = 5 * 60 * 1000;

/// Bucket in the host name or in the path. Given: as set. AWS (no own
/// endpoint): in the host name, as AWS wants it, unless the bucket name has a
/// dot (it would not match the TLS certificate). An own endpoint: in the path.
fn virtual_host_style(own_endpoint: bool, bucket: &str, given: Option<&str>) -> bool {
    match given {
        Some(v) => v.eq_ignore_ascii_case("true"),
        None => !own_endpoint && !bucket.contains('.'),
    }
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

impl S3 {
    /// (Host header, raw path) for an object key, or the bucket root for "".
    fn target(&self, key: &str) -> (String, String) {
        let object = if key.is_empty() { String::new() } else { format!("{}{key}", self.prefix) };
        if self.virtual_host {
            (format!("{}.{}", self.bucket, self.authority), format!("/{object}"))
        } else {
            (self.authority.clone(), format!("/{}/{object}", self.bucket))
        }
    }

    fn request(&self, method: &str, key: &str, query: &[(String, String)], body: &[u8]) -> Result<HttpResponse> {
        let (host, path) = self.target(key);
        let s = sign(method, &host, &path, query, &[], body, &self.region, &self.access_key, &self.secret_key, self.host.now_ms());
        let mut url = format!("{}://{host}{}", self.scheme, percent_encode(&path, true));
        if !query.is_empty() {
            let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (percent_encode(k, false), percent_encode(v, false))).collect();
            q.sort();
            url.push('?');
            url.push_str(&q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&"));
        }
        self.host.http(
            method,
            &url,
            &[("Authorization", &s.authorization), ("x-amz-date", &s.amz_date), ("x-amz-content-sha256", &s.payload_hash)],
            body,
        )
    }

    fn fail(what: &str, r: &HttpResponse) -> Error {
        let code = xml_values(&r.text(), "Code").into_iter().next().unwrap_or_default();
        let text = format!("S3 {what}: HTTP {} {code}", r.status);
        // AWS has no limit; S3-compatible servers (MinIO and others) can run full
        if r.status == 507 || code.contains("StorageFull") || code.contains("QuotaExceeded") { Error::full(text) } else { Error::msg(text) }
    }
}

impl StorageConnector for S3 {
    fn manifest() -> Manifest {
        Manifest::new("s3", "S3", env!("CARGO_PKG_VERSION"), Class::Professional)
            .need(Need::Http)
            .option("endpoint", &["identity"], "https://host[:port] (empty: AWS for the region)")
            .option("region", &["required", "identity"], "region, e.g. eu-central-1")
            .option("bucket", &["required", "identity"], "bucket name")
            .option("access_key_id", &["required", "secret"], "access key")
            .option("secret_access_key", &["required", "secret"], "secret key")
            .option("root", &["identity", "advanced"], "prefix for the fragments")
            .default_value("/mistarcs/")
            .option("size", &["required"], "how much MistARCs may store here, e.g. 500G (larger than the real space: the storage can run full)")
            .option("enable_virtual_host_style", &["advanced"], "true: bucket.host URLs instead of path-style (default: true for AWS, false with an own endpoint)")
            .option("streams", &["advanced"], "parallel requests")
            .default_value("4")
            .describe("S3 and S3-compatible storage (AWS Signature V4) through the host's HTTP: goes through Tor like every other connector.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let bucket = get("bucket").ok_or_else(|| Error::msg("missing option 'bucket'"))?;
        let region = get("region").ok_or_else(|| Error::msg("missing option 'region'"))?;
        let virtual_host = virtual_host_style(get("endpoint").is_some(), &bucket, get("enable_virtual_host_style").as_deref());
        let endpoint = get("endpoint").unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let (scheme, rest) = endpoint.split_once("://").ok_or_else(|| Error::msg("endpoint must start with http:// or https://"))?;
        if scheme != "http" && scheme != "https" {
            return Err(Error::msg("endpoint must start with http:// or https://"));
        }
        let mut authority = rest.trim_end_matches('/').split('/').next().unwrap_or("").to_string();
        // the HTTP client leaves default ports out of the Host header
        if (scheme == "https" && authority.ends_with(":443")) || (scheme == "http" && authority.ends_with(":80")) {
            authority.truncate(authority.rfind(':').unwrap_or(authority.len()));
        }
        let root = get("root").unwrap_or_else(|| "/mistarcs/".into());
        let trimmed = root.trim_matches('/');
        let prefix = if trimmed.is_empty() { String::new() } else { format!("{trimmed}/") };
        Ok(Self {
            host,
            scheme: scheme.to_string(),
            authority,
            bucket,
            region,
            prefix,
            virtual_host,
            // every write needs them: an empty key only shows later as "403 AccessDenied"
            access_key: get("access_key_id").ok_or_else(|| Error::msg("missing option 'access_key_id' (the access key); set it with: account set <name> access_key_id=..."))?,
            secret_key: get("secret_access_key").ok_or_else(|| Error::msg("missing option 'secret_access_key' (the secret key); set it with: account set <name> secret_access_key=..."))?,
            streams: get("streams").and_then(|s| s.parse().ok()).unwrap_or(4u32).max(1),
            used: std::sync::Mutex::new(None),
        })
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { max_object_size: None, can_list: true, streams: self.streams }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let r = self.request("PUT", key, &[], data)?;
        if r.is_success() { Ok(key.to_string()) } else { Err(Self::fail("upload", &r)) }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        check_name(locator)?;
        let r = self.request("GET", locator, &[], &[])?;
        match r.status {
            200 => Ok(r.body),
            404 => Err(Error::not_found(locator)),
            _ => Err(Self::fail("download", &r)),
        }
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        check_name(locator)?;
        let r = self.request("HEAD", locator, &[], &[])?;
        match r.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(Self::fail("exists", &r)),
        }
    }

    fn delete(&self, locator: &str) -> Result<()> {
        check_name(locator)?;
        let r = self.request("DELETE", locator, &[], &[])?;
        if r.is_success() || r.status == 404 { Ok(()) } else { Err(Self::fail("delete", &r)) }
    }

    fn list(&self) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        self.walk("list", |text| {
            keys.extend(
                xml_values(text, "Key")
                    .into_iter()
                    .filter_map(|k| k.strip_prefix(&self.prefix).map(String::from))
                    .filter(|k| check_name(k).is_ok()),
            )
        })?;
        Ok(keys)
    }

    /// S3 has no limit (pay per use); what is used is the sum of the objects
    /// under the prefix, counted at most every few minutes.
    fn quota(&self) -> Result<Option<Quota>> {
        let now = self.host.now_ms();
        let cached = *self.used.lock().unwrap_or_else(|e| e.into_inner());
        let used = match cached {
            Some((bytes, at)) if now.saturating_sub(at) < USED_FOR_MS => bytes,
            _ => {
                let mut bytes = 0u64;
                self.walk("quota", |text| bytes += page_bytes(text))?;
                *self.used.lock().unwrap_or_else(|e| e.into_inner()) = Some((bytes, now));
                bytes
            }
        };
        Ok(Some(Quota { used: Some(used), unlimited: true, ..Quota::default() }))
    }
}

impl S3 {
    /// Every page of ListObjectsV2 under the prefix.
    fn walk(&self, what: &str, mut page: impl FnMut(&str)) -> Result<()> {
        let mut token: Option<String> = None;
        loop {
            let mut q = vec![("list-type".to_string(), "2".to_string()), ("prefix".to_string(), self.prefix.clone())];
            if let Some(t) = &token {
                q.push(("continuation-token".into(), t.clone()));
            }
            let r = self.request("GET", "", &q, &[])?;
            if !r.is_success() {
                return Err(Self::fail(what, &r));
            }
            let text = r.text();
            page(&text);
            let truncated = xml_values(&text, "IsTruncated").first().is_some_and(|v| v == "true");
            token = xml_values(&text, "NextContinuationToken").into_iter().next();
            if !truncated || token.is_none() {
                return Ok(());
            }
        }
    }
}

/// The sizes of the objects on one listing page.
fn page_bytes(text: &str) -> u64 {
    xml_values(text, "Size").iter().filter_map(|s| s.trim().parse::<u64>().ok()).sum()
}

export_storage_plugin!(S3);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_asked_without_a_default_and_root_keeps_its_own() {
        let m = <S3 as StorageConnector>::manifest();
        let opt = |n: &str| m.options.iter().find(|o| o.name == n).unwrap_or_else(|| panic!("option {n}"));
        assert!(opt("size").required && opt("size").default.is_none());
        assert_eq!(opt("root").default.as_deref(), Some("/mistarcs/"));
        // an account without keys is refused when it is added, not later with 403
        assert!(opt("access_key_id").required && opt("secret_access_key").required);
        assert!(opt("access_key_id").secret && opt("secret_access_key").secret);
    }

    #[test]
    fn aws_puts_the_bucket_in_the_host_name() {
        assert!(virtual_host_style(false, "mistarcs-test-123-eu-north-1-an", None));
        assert!(!virtual_host_style(false, "my.dotted.bucket", None), "dots would break TLS");
        assert!(!virtual_host_style(true, "minio-bucket", None), "own endpoint: path-style");
        assert!(!virtual_host_style(false, "b", Some("false")));
        assert!(virtual_host_style(true, "b", Some("true")));
    }

    #[test]
    fn a_listing_page_adds_up() {
        let page = "<ListBucketResult><Contents><Key>m/a</Key><Size>1000</Size></Contents><Contents><Key>m/b</Key><Size>234</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>";
        assert_eq!(page_bytes(page), 1234);
    }

    #[test]
    fn dates() {
        assert_eq!(amz_dates(1_369_353_600_000), ("20130524T000000Z".into(), "20130524".into()));
        assert_eq!(amz_dates(951_782_400_000).1, "20000229"); // leap day
        assert_eq!(amz_dates(0).0, "19700101T000000Z");
    }

    /// The "GET Object" example of the AWS SigV4 documentation.
    #[test]
    fn aws_documentation_example() {
        let s = sign(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            &[],
            &[("range", "bytes=0-9")],
            b"",
            "us-east-1",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            1_369_353_600_000,
        );
        assert!(s.authorization.ends_with("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), "{}", s.authorization);
        assert!(s.authorization.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
    }
}
