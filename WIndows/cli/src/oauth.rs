//! `mistarcs oauth`: sign in to a cloud service once and keep its refresh
//! token for the node options (`refresh_token = "vault:oauth/NAME"`).
//!
//! - Google Drive and OneDrive: the device code flow (open a page on any
//!   device, enter a code); Google with `--browser`: the authorization code
//!   flow with PKCE and a redirect to a short-lived listener on 127.0.0.1.
//! - The account assistant (`mistarcs account add`) uses the same flows, as
//!   the plugin's manifest describes them.
//! - Dropbox: the code flow without a redirect: Dropbox shows a code, which is
//!   pasted into the terminal.
//!
//! The token is never shown: it goes straight into the vault
//! (`secrets.vault`, encrypted with a key from the master key), or, only
//! when `--env-file` is given, in plain text into that env file. All
//! requests go through the configured proxy (Tor) with the transport's TLS
//! settings.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use mistarcs_backends::ProxyConfig;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

/// The services and their endpoints (overridable for tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Google,
    OneDrive,
    Dropbox,
}

impl Service {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "google" | "gdrive" => Ok(Self::Google),
            "onedrive" | "microsoft" => Ok(Self::OneDrive),
            "dropbox" => Ok(Self::Dropbox),
            other => bail!("unknown service '{other}' (google, onedrive, dropbox)"),
        }
    }

    /// node kind and the prefix of the variables
    fn kind(self) -> (&'static str, &'static str) {
        match self {
            Self::Google => ("gdrive", "MISTARCS_GDRIVE"),
            Self::OneDrive => ("onedrive", "MISTARCS_ONEDRIVE"),
            Self::Dropbox => ("dropbox", "MISTARCS_DROPBOX"),
        }
    }

    /// (authorization or device code endpoint, token endpoint)
    fn endpoints(self, browser: bool) -> (&'static str, &'static str) {
        match self {
            Self::Google if browser => ("https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token"),
            Self::Google => ("https://oauth2.googleapis.com/device/code", "https://oauth2.googleapis.com/token"),
            Self::OneDrive => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/devicecode",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            ),
            Self::Dropbox => ("https://www.dropbox.com/oauth2/authorize", "https://api.dropboxapi.com/oauth2/token"),
        }
    }
}

pub struct Request<'a> {
    pub service: Service,
    pub client_id: &'a str,
    /// Google and Dropbox: the client secret (app secret)
    pub client_secret: Option<Zeroizing<String>>,
    /// Google: full Drive access instead of only the files MistARCs creates
    pub full_access: bool,
    /// Google: sign in in a browser on this machine (redirect to 127.0.0.1)
    /// instead of the device code
    pub browser: bool,
    pub open_browser: bool,
    pub auth_url: Option<String>,
    pub token_url: Option<String>,
    /// variable prefix, e.g. MISTARCS_GDRIVE
    pub prefix: Option<String>,
    pub proxy: ProxyConfig,
}

/// Where the tokens of a sign-in go.
pub enum Keep<'a> {
    /// encrypted in the vault (`secrets.vault`), as `oauth/<VARIABLE>`
    Vault(&'a mut crate::accounts::SecretStore),
    /// plain text in an env file (only when asked for)
    EnvFile(&'a Path),
}

/// Runs the sign-in and keeps the refresh token (and the client secret, if
/// any). Returns the hint for `node add`.
pub async fn run(r: Request<'_>, keep: Keep<'_>) -> Result<String> {
    let (kind, default_prefix) = r.service.kind();
    let prefix = r.prefix.clone().unwrap_or_else(|| default_prefix.to_string());
    if !prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("invalid prefix '{prefix}' (letters, digits and _)");
    }
    let (auth_default, token_default) = r.service.endpoints(r.browser);
    let auth = r.auth_url.clone().unwrap_or_else(|| auth_default.to_string());
    let token = r.token_url.clone().unwrap_or_else(|| token_default.to_string());
    let http = client(&r.proxy)?;
    let secret = r.client_secret.as_ref().map(|s| s.as_str());

    let refresh = match r.service {
        Service::Google if r.browser => google(&r, &http, &auth, &token).await?,
        Service::Google => device_flow(&http, &auth, &token, r.client_id, secret, google_scope(r.full_access), r.open_browser).await?,
        Service::OneDrive => device_flow(&http, &auth, &token, r.client_id, None, "offline_access Files.ReadWrite", r.open_browser).await?,
        Service::Dropbox => {
            let params = [("response_type".to_string(), "code".to_string()), ("token_access_type".to_string(), "offline".to_string())];
            code_flow(&http, &auth, &params, &token, r.client_id, Some(secret.context("Dropbox needs the app secret")?), r.open_browser).await?
        }
    };
    let token_var = format!("{prefix}_REFRESH_TOKEN");
    let secret_var = format!("{prefix}_CLIENT_SECRET");
    let mut kept = vec![(token_var.clone(), "refresh_token", Zeroizing::new(refresh))];
    if let Some(secret) = &r.client_secret {
        kept.push((secret_var, "client_secret", secret.clone()));
    }
    let mut opts = format!("--opt client_id={}", r.client_id);
    let place = match keep {
        Keep::Vault(store) => {
            for (var, option, value) in &kept {
                let key = format!("{OAUTH_KEYS}{var}");
                store.set(&key, value);
                opts.push_str(&format!(" --opt {option}={}{key}", crate::accounts::PREFIX));
            }
            store.save()?;
            "encrypted in the vault (secrets.vault)".to_string()
        }
        Keep::EnvFile(path) => {
            for (var, option, value) in &kept {
                mistarcs_backends::secrets::store(path, var, value)?;
                opts.push_str(&format!(" --opt {option}=env:{var}"));
            }
            format!("in plain text in {} (better: leave out --env-file, then it goes into the vault)", path.display())
        }
    };
    Ok(format!(
        "refresh token kept {place}\nnext: mistarcs node add <name> --kind {kind} {opts}\n(or in one step: mistarcs account add {kind})"
    ))
}

/// Vault entries `mistarcs oauth` writes (not tied to a node name yet).
pub const OAUTH_KEYS: &str = "oauth/";

fn google_scope(full: bool) -> &'static str {
    if full { "https://www.googleapis.com/auth/drive" } else { "https://www.googleapis.com/auth/drive.file" }
}

pub fn client(proxy: &ProxyConfig) -> Result<reqwest::Client> {
    mistarcs_transport::tls::ensure_crypto();
    let tls = mistarcs_transport::tls::client_config()?;
    let mut b = reqwest::Client::builder()
        .use_preconfigured_tls((*tls).clone())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(60))
        .timeout(Duration::from_secs(120));
    b = match proxy.reqwest_proxy("oauth")? {
        Some(p) => b.proxy(p),
        None => b.no_proxy(),
    };
    Ok(b.build()?)
}

/// Random URL-safe text (`n` random bytes).
fn random(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
    Ok(base64url(&b))
}

fn base64url(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = c.iter().enumerate().fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=c.len() {
            out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// PKCE: (verifier, S256 challenge)
fn pkce() -> Result<(String, String)> {
    let verifier = random(32)?;
    let challenge = base64url(&Sha256::digest(verifier.as_bytes()));
    Ok((verifier, challenge))
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn form(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&")
}

fn url_with(base: &str, pairs: &[(&str, &str)]) -> String {
    format!("{base}{}{}", if base.contains('?') { "&" } else { "?" }, form(pairs))
}

fn open(url: &str) {
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32").args(["url.dll,FileProtocolHandler", url]).spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    if r.is_err() {
        eprintln!("(could not open a browser: open the address yourself)");
    }
}

/// POSTs a form to the token endpoint; returns the JSON answer. Error texts
/// carry only the service's error code and description, never tokens.
async fn post(http: &reqwest::Client, url: &str, body: String) -> Result<(u16, Value)> {
    let resp = http
        .post(url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("request to the sign-in service failed: {}", e.without_url()))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let json: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok((status, json))
}

fn refresh_token(status: u16, json: &Value) -> Result<String> {
    if let Some(t) = json["refresh_token"].as_str().filter(|t| !t.is_empty()) {
        return Ok(t.to_string());
    }
    let code = json["error"].as_str().unwrap_or("no refresh token in the answer");
    let desc = json["error_description"].as_str().unwrap_or("");
    let desc: String = desc.chars().take(200).collect();
    bail!("sign-in failed (HTTP {status}): {code} {desc}")
}

fn secret<'a>(r: &'a Request) -> Result<&'a str> {
    r.client_secret.as_ref().map(|s| s.as_str()).context("this service needs the client secret")
}

async fn google(r: &Request<'_>, http: &reqwest::Client, auth: &str, token: &str) -> Result<String> {
    let (verifier, challenge) = pkce()?;
    let state = random(16)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.context("cannot listen on 127.0.0.1")?;
    let redirect = format!("http://127.0.0.1:{}", listener.local_addr()?.port());
    let scope = google_scope(r.full_access);
    let url = url_with(
        auth,
        &[
            ("client_id", r.client_id),
            ("redirect_uri", &redirect),
            ("response_type", "code"),
            ("scope", scope),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("state", &state),
        ],
    );
    println!("Sign in with Google in your browser:\n{url}");
    if r.open_browser {
        open(&url);
    }
    let code = tokio::time::timeout(Duration::from_secs(600), wait_for_code(&listener, &state))
        .await
        .context("no answer from the browser within 10 minutes")??;
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &redirect),
        ("client_id", r.client_id),
        ("client_secret", secret(r)?),
        ("code_verifier", &verifier),
    ]);
    let (status, json) = post(http, token, body).await?;
    refresh_token(status, &json)
}

/// Serves the redirect: takes the `code` (checking `state`), answers the browser.
async fn wait_for_code(listener: &tokio::net::TcpListener, state: &str) -> Result<String> {
    loop {
        let (mut sock, _) = listener.accept().await?;
        let mut buf = vec![0u8; 8192];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        let target = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("");
        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let params: Vec<(String, String)> = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), percent_decode(v)))
            .collect();
        let get = |k: &str| params.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        if get("code").is_none() && get("error").is_none() {
            // e.g. /favicon.ico
            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            continue;
        }
        let (ok, page) = match (get("code"), get("state"), get("error")) {
            (Some(code), Some(s), None) if s == state => (Some(code), "Signed in. You can close this window and return to MistARCs."),
            (_, _, Some(_)) => (None, "Sign-in was cancelled or refused. You can close this window."),
            _ => (None, "Unexpected answer (state mismatch). You can close this window."),
        };
        let html = format!("<!doctype html><meta charset=utf-8><title>MistARCs</title><p>{page}</p>");
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}", html.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        return match ok {
            Some(code) => Ok(code),
            None => bail!("sign-in was not completed: {}", get("error").unwrap_or_else(|| "state mismatch".into())),
        };
    }
}

/// Decodes a query value (`%XX`, `+` as space).
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 3;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// OAuth device code flow (RFC 8628): shows an address and a code to enter on
/// any device; polls until the user signed in. Returns the refresh token.
pub async fn device_flow(
    http: &reqwest::Client,
    device_url: &str,
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    scope: &str,
    open_browser: bool,
) -> Result<String> {
    let (status, json) = post(http, device_url, form(&[("client_id", client_id), ("scope", scope)])).await?;
    // Microsoft says verification_uri, Google verification_url
    let verify = json["verification_uri"].as_str().or_else(|| json["verification_url"].as_str());
    let (Some(device_code), Some(user_code), Some(verify)) = (json["device_code"].as_str(), json["user_code"].as_str(), verify) else {
        let code = json["error"].as_str().unwrap_or("no device code");
        bail!("sign-in could not start (HTTP {status}): {code} {}", json["error_description"].as_str().unwrap_or(""))
    };
    let mut interval = json["interval"].as_u64().unwrap_or(5).max(1);
    let expires = json["expires_in"].as_u64().unwrap_or(900);
    println!("Sign in on any device: open {verify} and enter the code {user_code}");
    if open_browser {
        open(verify);
    }
    let start = std::time::Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        if start.elapsed().as_secs() > expires {
            bail!("the code expired before the sign-in was completed");
        }
        let mut pairs = vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", client_id),
            ("device_code", device_code),
        ];
        if let Some(secret) = client_secret {
            pairs.push(("client_secret", secret));
        }
        let (status, json) = post(http, token_url, form(&pairs)).await?;
        match json["error"].as_str() {
            Some("authorization_pending") => continue,
            Some("slow_down") => interval += 5,
            _ => return refresh_token(status, &json),
        }
    }
}

/// OAuth authorization code flow without a redirect: the service shows a code
/// after the sign-in (on any device), which is pasted into the terminal.
pub async fn code_flow(
    http: &reqwest::Client,
    auth_url: &str,
    params: &[(String, String)],
    token_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    open_browser: bool,
) -> Result<String> {
    let mut pairs: Vec<(&str, &str)> = vec![("client_id", client_id)];
    pairs.extend(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let url = url_with(auth_url, &pairs);
    println!("Sign in on any device, allow access, and paste the code you are shown:\n{url}");
    if open_browser {
        open(&url);
    }
    eprint!("Code: ");
    let mut code = String::new();
    crate::accounts::read_answer_line(&mut code).context("cannot read the code")?;
    let code = code.trim();
    if code.is_empty() {
        bail!("no code entered");
    }
    let mut body = vec![("grant_type", "authorization_code"), ("code", code), ("client_id", client_id)];
    if let Some(secret) = client_secret {
        body.push(("client_secret", secret));
    }
    let (status, json) = post(http, token_url, form(&body)).await?;
    refresh_token(status, &json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_and_encoding() {
        // RFC 7636, appendix B
        let challenge = base64url(&Sha256::digest(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(encode("a b/c"), "a%20b%2Fc");
        assert_eq!(percent_decode("4%2F0Ab_x+y"), "4/0Ab_x y");
        assert_eq!(url_with("https://x/auth", &[("a", "1"), ("b", "2 3")]), "https://x/auth?a=1&b=2%203");
    }
}
