//! Which provider runs a storage, guessed **offline** from its kind and
//! endpoint (like the jurisdiction). MistARCs wants storages at four
//! different providers at least: one provider alone must never be able to
//! lose or hand over enough fragments. Storages of the same provider count
//! once; a node's `provider` option always wins over the guess.

use crate::Options;

/// The provider of a storage: a short lower-case name such as "google",
/// "aws" or "hetzner.de" (the registrable domain when there is no better
/// name). Every storage has one: without a host the kind names it.
pub fn detect(kind: &str, opts: &Options) -> String {
    if let Some(p) = opts.get("provider").map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()) {
        return p;
    }
    let fixed = match kind {
        "gdrive" => Some("google"),
        "onedrive" => Some("microsoft"),
        "dropbox" => Some("dropbox"),
        "telegram" => Some("telegram"),
        // this computer, a disk or a NAS share mounted on it
        "local" => Some("local"),
        _ => None,
    };
    if let Some(f) = fixed {
        return f.into();
    }
    let raw = match kind {
        "s3" | "ftp" | "webdav" => opts.get("endpoint"),
        "sftp" | "imap" | "smb" => opts.get("host"),
        _ => None,
    };
    match raw.map(|r| host_from(r)).filter(|h| !h.is_empty()) {
        Some(host) => of_host(&host),
        // S3 without an endpoint is Amazon's
        None if kind == "s3" => "aws".into(),
        None => kind.to_ascii_lowercase(),
    }
}

/// The provider of a host: known names for the big ones, else the
/// registrable domain, else the host itself (an IP address).
fn of_host(host: &str) -> String {
    let domain = registrable(host);
    let known = match domain.as_str() {
        "google.com" | "gmail.com" | "googlemail.com" | "googleapis.com" | "googleusercontent.com" => "google",
        "outlook.com" | "office365.com" | "hotmail.com" | "live.com" | "microsoft.com" | "sharepoint.com" | "windows.net" => "microsoft",
        "amazonaws.com" | "amazon.com" => "aws",
        "icloud.com" | "me.com" | "apple.com" => "apple",
        "dropbox.com" | "dropboxapi.com" => "dropbox",
        "backblazeb2.com" | "backblaze.com" => "backblaze",
        "wasabisys.com" => "wasabi",
        "cloudflarestorage.com" => "cloudflare",
        "your-storagebox.de" | "hetzner.com" | "hetzner.de" | "your-objectstorage.com" => "hetzner",
        "ionos.com" | "ionos.de" | "ionoscloud.com" => "ionos",
        "digitaloceanspaces.com" => "digitalocean",
        "linodeobjects.com" => "linode",
        "scw.cloud" => "scaleway",
        "ovh.net" | "ovh.com" | "ovh.us" | "ovh.ca" | "cloud.ovh.net" => "ovh",
        "gmx.net" | "gmx.de" | "gmx.com" => "gmx",
        "web.de" => "web.de",
        "posteo.de" => "posteo",
        "mailbox.org" => "mailbox.org",
        "proton.me" | "protonmail.com" => "proton",
        _ => "",
    };
    if known.is_empty() { domain } else { known.into() }
}

/// The registrable domain of a host, without a public suffix list: the
/// last two labels, three where the second-level label is a generic one of
/// a country (co.uk, com.au, …). An IP address stays as it is.
fn registrable(host: &str) -> String {
    if host.parse::<std::net::IpAddr>().is_ok() || !host.contains('.') {
        return host.into();
    }
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    let generic = ["co", "com", "net", "org", "ac", "gov", "edu", "or", "ne", "gv"];
    let take = if n >= 3 && labels[n - 1].len() == 2 && generic.contains(&labels[n - 2]) { 3 } else { 2 };
    labels[n.saturating_sub(take)..].join(".")
}

/// Extracts the bare host from an endpoint URL or `host:port` string.
fn host_from(raw: &str) -> String {
    let s = raw.trim();
    let s = s.rsplit("://").next().unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.rsplit('@').next().unwrap_or(s);
    let s = s.split(':').next().unwrap_or(s);
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(pairs: &[(&str, &str)]) -> Options {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn providers_are_told_apart_by_kind_and_domain() {
        assert_eq!(detect("gdrive", &opts(&[])), "google");
        assert_eq!(detect("imap", &opts(&[("host", "imap.gmail.com")])), "google", "Gmail and Drive are one provider");
        assert_eq!(detect("onedrive", &opts(&[])), "microsoft");
        assert_eq!(detect("imap", &opts(&[("host", "outlook.office365.com")])), "microsoft");
        assert_eq!(detect("s3", &opts(&[("bucket", "b"), ("region", "eu-central-1")])), "aws");
        assert_eq!(detect("s3", &opts(&[("endpoint", "https://s3.eu-central-1.amazonaws.com")])), "aws");
        assert_eq!(detect("s3", &opts(&[("endpoint", "https://fsn1.your-objectstorage.com")])), "hetzner");
        assert_eq!(detect("sftp", &opts(&[("host", "u123.your-storagebox.de:23")])), "hetzner");
        assert_eq!(detect("webdav", &opts(&[("endpoint", "https://dav.example.co.uk/remote.php")])), "example.co.uk");
        assert_eq!(detect("ftp", &opts(&[("endpoint", "ftp://files.example.org")])), "example.org");
        assert_eq!(detect("sftp", &opts(&[("host", "10.0.0.5")])), "10.0.0.5");
        assert_eq!(detect("local", &opts(&[("path", "D:/a")])), "local");
    }

    #[test]
    fn the_provider_option_wins() {
        assert_eq!(detect("local", &opts(&[("path", "E:/nas"), ("provider", "My-NAS")])), "my-nas");
        assert_eq!(detect("s3", &opts(&[("provider", " Garage ")])), "garage");
    }
}
