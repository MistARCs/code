//! HTTP through the host ([`crate::Host::http`]).

use serde::{Deserialize, Serialize};

/// What the plugin sends to the host (the body travels separately).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestHead {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// What the host returns (the body travels separately).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseHead {
    pub status: u16,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The body as text (lossy), for error messages and XML.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub(crate) fn request_json(method: &str, url: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let head = RequestHead {
        method: method.to_string(),
        url: url.to_string(),
        headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
    };
    serde_json::to_vec(&head).unwrap_or_default()
}

pub(crate) fn response(head_json: &[u8], body: Vec<u8>) -> crate::Result<HttpResponse> {
    let head: ResponseHead = serde_json::from_slice(head_json).map_err(|e| crate::Error::msg(format!("invalid HTTP response from host: {e}")))?;
    Ok(HttpResponse { status: head.status, headers: head.headers, body })
}
