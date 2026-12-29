//! Best-effort, **offline** guess of a node's legal jurisdiction from its
//! endpoint. This never makes a network request (that would reveal which
//! hosts you use); it only reads the region and host already in the config.
//!
//! The result is a hint, not a fact: a manually set `jurisdiction` always
//! wins, and an unknown result simply means "set it yourself". The tables are
//! curated and deliberately conservative — when in doubt it returns `None`
//! rather than a wrong country.

use crate::Options;

/// A guessed jurisdiction and why it was guessed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// ISO-3166 alpha-2 country code, upper case (e.g. "DE").
    pub code: String,
    /// Short human reason, e.g. "region eu-central-1" or "host ends in .de".
    pub reason: String,
}

/// Guesses the jurisdiction for a node from its non-secret options. Returns
/// `None` when nothing reliable can be read (local disk, a generic `.com`
/// host, an unknown region, …).
pub fn detect(kind: &str, opts: &Options) -> Option<Detected> {
    // 1. an explicit S3 region is the strongest signal
    if kind == "s3"
        && let Some(region) = opts.get("region").map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty())
        && let Some(code) = region_country(&region)
    {
        return Some(Detected { code: code.into(), reason: format!("region {region}") });
    }
    // 2. the endpoint / host
    let host = host_of(kind, opts)?;
    // a region or data-centre token inside the host (fra1, fsn1, eu-central-1, …)
    if let Some((code, token)) = host_region(&host) {
        return Some(Detected { code: code.into(), reason: format!("host region {token}") });
    }
    // a country-code top-level domain (.de, .ch, …)
    if let Some((code, tld)) = cctld(&host) {
        return Some(Detected { code: code.into(), reason: format!("host ends in .{tld}") });
    }
    None
}

/// Endpoint host for the kinds that have a reachable one.
fn host_of(kind: &str, opts: &Options) -> Option<String> {
    let raw = match kind {
        "s3" | "ftp" | "webdav" => opts.get("endpoint")?,
        "sftp" | "imap" => opts.get("host")?,
        _ => return None,
    };
    let h = host_from(raw);
    (!h.is_empty()).then_some(h)
}

/// Extracts the bare host from an endpoint URL or `host:port` string.
fn host_from(raw: &str) -> String {
    let s = raw.trim();
    let s = s.rsplit("://").next().unwrap_or(s); // strip scheme
    let s = s.split('/').next().unwrap_or(s); // strip path
    let s = s.rsplit('@').next().unwrap_or(s); // strip user@
    // strip :port (but keep IPv6 brackets out of scope — hosts here are names)
    let s = s.split(':').next().unwrap_or(s);
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Country for an S3-style region string.
fn region_country(region: &str) -> Option<&'static str> {
    // exact, provider-neutral AWS-style regions and common S3 providers
    let exact = match region {
        // AWS — Americas
        "us-east-1" | "us-east-2" | "us-west-1" | "us-west-2" => "US",
        "ca-central-1" | "ca-west-1" => "CA",
        "sa-east-1" => "BR",
        // AWS — Europe
        "eu-west-1" => "IE",
        "eu-west-2" => "GB",
        "eu-west-3" => "FR",
        "eu-central-1" => "DE",
        "eu-central-2" => "CH",
        "eu-north-1" => "SE",
        "eu-south-1" => "IT",
        "eu-south-2" => "ES",
        // AWS — Asia-Pacific, Middle East, Africa
        "ap-south-1" | "ap-south-2" => "IN",
        "ap-northeast-1" | "ap-northeast-3" => "JP",
        "ap-northeast-2" => "KR",
        "ap-southeast-1" => "SG",
        "ap-southeast-2" => "AU",
        "ap-southeast-3" => "ID",
        "ap-east-1" => "HK",
        "af-south-1" => "ZA",
        "me-south-1" => "BH",
        "me-central-1" => "AE",
        "il-central-1" => "IL",
        // Scaleway
        "fr-par" => "FR",
        "nl-ams" => "NL",
        "pl-waw" => "PL",
        _ => "",
    };
    if !exact.is_empty() {
        return Some(exact);
    }
    // coarse prefixes for families we did not list exactly
    if region.starts_with("us-gov-") || region.starts_with("us-") {
        return Some("US");
    }
    if region.starts_with("cn-") {
        return Some("CN");
    }
    None
}

/// A region/data-centre token appearing inside a host name.
fn host_region(host: &str) -> Option<(&'static str, String)> {
    // split into tokens on '.' and '-' and test each against known codes
    let tokens: Vec<&str> = host.split(['.', '-']).filter(|t| !t.is_empty()).collect();
    // first, multi-part region strings like "eu-central-1" embedded in the host
    for win in host.split('.') {
        if let Some(c) = region_country(win) {
            return Some((c, win.to_string()));
        }
    }
    // then single data-centre tokens (DigitalOcean, Hetzner, OVH, Linode, …)
    for t in tokens {
        if let Some(c) = dc_token(t) {
            return Some((c, t.to_string()));
        }
    }
    None
}

/// Single data-centre / city tokens used by common providers.
fn dc_token(t: &str) -> Option<&'static str> {
    Some(match t {
        // DigitalOcean / Vultr / Linode style
        "nyc1" | "nyc2" | "nyc3" | "sfo1" | "sfo2" | "sfo3" | "ash" | "hil" => "US",
        "ams1" | "ams2" | "ams3" => "NL",
        "fra1" | "fra" => "DE",
        "lon1" | "lon" => "GB",
        "sgp1" | "sgp" => "SG",
        "blr1" | "blr" => "IN",
        "syd1" | "syd" => "AU",
        "tor1" | "tor" => "CA",
        // Hetzner
        "fsn1" | "nbg1" => "DE",
        "hel1" => "FI",
        // OVH
        "gra" | "rbx" | "sbg" => "FR",
        "bhs" => "CA",
        "waw" => "PL",
        _ => return None,
    })
}

/// Country-code TLD of a host, limited to ccTLDs that reliably indicate a
/// jurisdiction (generic-use ones like .io/.co/.me/.tv are deliberately left
/// out, as they say nothing about where data sits).
fn cctld(host: &str) -> Option<(&'static str, String)> {
    let last = host.rsplit('.').next()?;
    let code = match last {
        "uk" => "GB", // .uk / .co.uk
        "de" => "DE",
        "fr" => "FR",
        "ch" => "CH",
        "nl" => "NL",
        "is" => "IS",
        "se" => "SE",
        "no" => "NO",
        "fi" => "FI",
        "it" => "IT",
        "es" => "ES",
        "pt" => "PT",
        "pl" => "PL",
        "at" => "AT",
        "be" => "BE",
        "dk" => "DK",
        "cz" => "CZ",
        "sk" => "SK",
        "hu" => "HU",
        "ro" => "RO",
        "gr" => "GR",
        "ie" => "IE",
        "lu" => "LU",
        "li" => "LI",
        "ca" => "CA",
        "us" => "US",
        "jp" => "JP",
        "au" => "AU",
        "nz" => "NZ",
        "br" => "BR",
        "in" => "IN",
        "sg" => "SG",
        "kr" => "KR",
        "za" => "ZA",
        _ => return None,
    };
    Some((code, last.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(pairs: &[(&str, &str)]) -> Options {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn s3_region_wins() {
        let d = detect("s3", &opts(&[("region", "eu-central-1"), ("endpoint", "https://s3.example.io")])).unwrap();
        assert_eq!(d.code, "DE");
        assert!(d.reason.contains("eu-central-1"));
    }

    #[test]
    fn s3_region_prefix_us() {
        assert_eq!(detect("s3", &opts(&[("region", "us-west-99")])).unwrap().code, "US");
    }

    #[test]
    fn host_region_token() {
        let d = detect("s3", &opts(&[("endpoint", "https://fra1.digitaloceanspaces.com")])).unwrap();
        assert_eq!(d.code, "DE");
    }

    #[test]
    fn host_embedded_region() {
        let d = detect("s3", &opts(&[("endpoint", "s3.eu-west-2.amazonaws.com")])).unwrap();
        assert_eq!(d.code, "GB");
    }

    #[test]
    fn sftp_cctld() {
        let d = detect("sftp", &opts(&[("host", "backup.example.de")])).unwrap();
        assert_eq!(d.code, "DE");
        assert!(d.reason.contains(".de"));
    }

    #[test]
    fn co_uk_is_gb() {
        assert_eq!(detect("imap", &opts(&[("host", "mail.example.co.uk")])).unwrap().code, "GB");
    }

    #[test]
    fn generic_tld_is_unknown() {
        assert!(detect("sftp", &opts(&[("host", "box.example.io")])).is_none());
        assert!(detect("s3", &opts(&[("endpoint", "https://minio.example.com")])).is_none());
    }

    #[test]
    fn local_has_no_jurisdiction() {
        assert!(detect("local", &opts(&[("path", "/srv/data")])).is_none());
    }
}
