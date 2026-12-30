//! Telegram storage plugin: every fragment is sent as a document to a chat
//! (e.g. a private channel where the bot is admin), via the Bot API.
//!
//! Telegram cannot look files up by name, so the locator is
//! `<message_id>:<file_id>` as returned by `sendDocument`.
//!
//! Options (compatible with the former built-in `telegram`): `token`
//! (required, secret), `chat_id` (required: numeric id or `@channelname`),
//! `api_url` (default `https://api.telegram.org`, for self-hosted Bot API
//! servers), `max_object_size` (default 20 MB: the public download limit).
//!
//! Limitations: no listing (the Bot API cannot enumerate chat history);
//! `exists` relies on `getFile`, and a file may stay retrievable by its
//! `file_id` for a while after its message was deleted.
//!
//! The token is part of every URL. The host never shows URL paths in errors,
//! and this plugin never puts a URL into its own messages.

use mistarcs_plugin_sdk::util::percent_encode;
use mistarcs_plugin_sdk::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct ApiResponse<T> {
    ok: bool,
    result: Option<T>,
    error_code: Option<i64>,
    description: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    message_id: i64,
    document: Option<Document>,
}

#[derive(Deserialize)]
struct Document {
    file_id: String,
}

#[derive(Deserialize)]
struct File {
    file_path: Option<String>,
}

enum Outcome<T> {
    Ok(T),
    Rejected(i64, String),
}

struct Telegram {
    host: Host,
    token: String,
    chat_id: String,
    api_url: String,
    max_object_size: u64,
}

fn check_name(key: &str) -> Result<()> {
    let ok = !key.is_empty() && key.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !key.starts_with('.');
    if ok { Ok(()) } else { Err(Error::msg(format!("invalid object name '{key}'"))) }
}

fn split_locator(locator: &str) -> Result<(i64, &str)> {
    let (msg, file) = locator.split_once(':').ok_or_else(|| Error::msg("invalid Telegram locator"))?;
    let id = msg.parse().map_err(|_| Error::msg("invalid message id in locator"))?;
    if file.is_empty() || !file.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
        return Err(Error::msg("invalid file id in locator"));
    }
    Ok((id, file))
}

/// A multipart/form-data body with text fields and one file part.
fn multipart(boundary: &str, fields: &[(&str, &str)], file_field: &str, file_name: &str, data: &[u8]) -> Vec<u8> {
    let content_type = mistarcs_plugin_sdk::util::content_type(file_name);
    let mut body = Vec::with_capacity(data.len() + 1024);
    for (name, value) in fields {
        body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes());
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{file_name}\"\r\nContent-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

impl Telegram {
    fn method_url(&self, method: &str) -> String {
        format!("{}/bot{}/{}", self.api_url, self.token, method)
    }

    /// Calls a Bot API method and decodes its envelope. Rate limits and server
    /// errors are errors (the engine retries); other refusals are answers.
    fn call<T: for<'de> Deserialize<'de>>(&self, method: &str, content_type: &str, body: &[u8]) -> Result<Outcome<T>> {
        let resp = self.host.http("POST", &self.method_url(method), &[("Content-Type", content_type)], body)?;
        let env: ApiResponse<T> =
            serde_json::from_slice(&resp.body).map_err(|_| Error::msg(format!("invalid Telegram response (HTTP {})", resp.status)))?;
        if env.ok {
            return env.result.map(Outcome::Ok).ok_or_else(|| Error::msg("Telegram response without result"));
        }
        let code = env.error_code.unwrap_or(i64::from(resp.status));
        let desc = env.description.unwrap_or_default();
        if code == 429 || code >= 500 {
            return Err(Error::msg(format!("Telegram temporarily unavailable ({code}): {desc}")));
        }
        Ok(Outcome::Rejected(code, desc))
    }

    fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
        pairs.iter().map(|(k, v)| format!("{k}={}", percent_encode(v, false))).collect::<Vec<_>>().join("&").into_bytes()
    }

    fn file_path(&self, file_id: &str) -> Result<Outcome<String>> {
        Ok(match self.call::<File>("getFile", "application/x-www-form-urlencoded", &Self::form(&[("file_id", file_id)]))? {
            Outcome::Ok(f) => Outcome::Ok(f.file_path.ok_or_else(|| Error::msg("Telegram returned no file path (file too large?)"))?),
            Outcome::Rejected(c, d) => Outcome::Rejected(c, d),
        })
    }
}

impl StorageConnector for Telegram {
    fn manifest() -> Manifest {
        Manifest::new("telegram", "Telegram chat (Bot API)", env!("CARGO_PKG_VERSION"), Class::Experimental)
            .need(Need::Http)
            .option("token", &["required", "secret"], "bot token (from @BotFather)")
            .option("chat_id", &["required", "identity"], "numeric chat id (-100…) or @channelname of the chat the bot posts to")
            .option("api_url", &["identity", "advanced"], "Bot API server")
            .default_value("https://api.telegram.org")
            .option("max_object_size", &["advanced"], "largest fragment in bytes")
            .default_value("20000000")
            .describe("Fragments as documents in a Telegram chat via the Bot API, through the host's HTTP: goes through Tor like every other connector. No listing.")
    }

    fn open(host: Host, options: &Options) -> Result<Self> {
        let get = |k: &str| options.get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let token = get("token").ok_or_else(|| Error::msg("missing option 'token'"))?;
        // the token goes into the URL path: refuse anything that could change the URL
        if !token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-')) {
            return Err(Error::msg("the bot token contains invalid characters"));
        }
        let max_object_size =
            get("max_object_size").map(|v| v.parse().map_err(|_| Error::msg("invalid max_object_size"))).transpose()?.unwrap_or(20_000_000);
        Ok(Self {
            host,
            token,
            chat_id: get("chat_id").ok_or_else(|| Error::msg("missing option 'chat_id'"))?,
            api_url: get("api_url").unwrap_or_else(|| "https://api.telegram.org".into()).trim_end_matches('/').to_string(),
            max_object_size,
        })
    }

    fn capabilities(&self) -> Capabilities {
        // Telegram rate-limits bots per chat: keep uploads sequential
        Capabilities { max_object_size: Some(self.max_object_size), can_list: false, streams: 1 }
    }

    fn put(&self, key: &str, data: &[u8]) -> Result<String> {
        check_name(key)?;
        let boundary = format!("mistarcs-{key}-{}", self.host.now_ms());
        let body = multipart(
            &boundary,
            &[("chat_id", &self.chat_id), ("caption", key), ("disable_notification", "true")],
            "document",
            // a transformed fragment keeps its own name (e.g. `<key>.avi`)
            &if key.contains('.') { key.to_string() } else { format!("{key}.bin") },
            data,
        );
        match self.call::<Message>("sendDocument", &format!("multipart/form-data; boundary={boundary}"), &body)? {
            Outcome::Ok(m) => {
                let doc = m.document.ok_or_else(|| Error::msg("Telegram did not store the upload as a document"))?;
                Ok(format!("{}:{}", m.message_id, doc.file_id))
            }
            Outcome::Rejected(c, d) => Err(Error::msg(format!("Telegram rejected the upload ({c}): {d}"))),
        }
    }

    fn get(&self, locator: &str) -> Result<Vec<u8>> {
        let (_, file_id) = split_locator(locator)?;
        let path = match self.file_path(file_id)? {
            Outcome::Ok(p) => p,
            Outcome::Rejected(400, _) => return Err(Error::not_found(locator)),
            Outcome::Rejected(c, d) => return Err(Error::msg(format!("Telegram file not available ({c}): {d}"))),
        };
        if path.contains("..") || path.contains(['?', '#']) {
            return Err(Error::msg("Telegram returned an invalid file path"));
        }
        let resp = self.host.http("GET", &format!("{}/file/bot{}/{}", self.api_url, self.token, path), &[], &[])?;
        if !resp.is_success() {
            return Err(Error::msg(format!("Telegram file download failed (HTTP {})", resp.status)));
        }
        Ok(resp.body)
    }

    fn exists(&self, locator: &str) -> Result<bool> {
        let (_, file_id) = split_locator(locator)?;
        match self.file_path(file_id)? {
            Outcome::Ok(_) => Ok(true),
            Outcome::Rejected(400, _) => Ok(false),
            Outcome::Rejected(c, d) => Err(Error::msg(format!("Telegram error ({c}): {d}"))),
        }
    }

    fn delete(&self, locator: &str) -> Result<()> {
        let (message_id, _) = split_locator(locator)?;
        let body = Self::form(&[("chat_id", &self.chat_id), ("message_id", &message_id.to_string())]);
        match self.call::<bool>("deleteMessage", "application/x-www-form-urlencoded", &body)? {
            Outcome::Ok(_) => Ok(()),
            Outcome::Rejected(400, d) if d.contains("not found") => Ok(()),
            Outcome::Rejected(c, d) => Err(Error::msg(format!("Telegram could not delete the message ({c}): {d}"))),
        }
    }

    /// A chat has no storage limit.
    fn quota(&self) -> Result<Option<Quota>> {
        Ok(Some(Quota { unlimited: true, ..Quota::default() }))
    }

    fn list(&self) -> Result<Vec<String>> {
        Err(Error::msg("Telegram cannot list stored fragments"))
    }
}

export_storage_plugin!(Telegram);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locators() {
        assert_eq!(split_locator("42:BQACAgIAAx-_z").unwrap(), (42, "BQACAgIAAx-_z"));
        assert!(split_locator("42").is_err());
        assert!(split_locator("x:abc").is_err());
        assert!(split_locator("1:../../x").is_err());
    }

    #[test]
    fn multipart_body() {
        let b = multipart("B", &[("chat_id", "@c")], "document", "k.bin", b"\x00\x01");
        let s = String::from_utf8_lossy(&b);
        assert!(s.starts_with("--B\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n@c\r\n--B\r\n"));
        assert!(b.ends_with(b"\x00\x01\r\n--B--\r\n"));
    }
}
