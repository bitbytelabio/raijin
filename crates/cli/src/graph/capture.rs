//! The one normalized exchange every graph source becomes: live feed items, the extension's
//! fetches, and offline `.burp`/archive rows.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::history::source::Exchange;
use crate::history::{RowSource, header_value, split_message};

/// Where an exchange came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Proxy,
    Live,
    Sitemap,
    Offline,
    Archive,
    Fetch,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Proxy => "proxy",
            Source::Live => "live",
            Source::Sitemap => "sitemap",
            Source::Offline => "offline",
            Source::Archive => "archive",
            Source::Fetch => "fetch",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Capture {
    /// Where to read the exchange again: `proxy:<id>`, `<project>:<id>`, `live:<epoch>:<seq>`, ...
    pub origin_ref: String,
    pub source: Source,
    /// Burp tool name (`PROXY`, `REPEATER`, ...) or Raijin's tool name for archive rows.
    pub tool: String,
    pub time_ms: Option<i64>,
    pub url: String,
    pub method: String,
    pub request: Vec<u8>,
    pub status: Option<u16>,
    /// Burp's MIME type name (`HTML`, `SCRIPT`, ...).
    pub mime: Option<String>,
    pub content_type: Option<String>,
    pub response_head: Option<Vec<u8>>,
    /// The body when it was sent (analyzable responses); may be cut.
    pub response_body: Option<Vec<u8>>,
    pub response_sha256: Option<[u8; 32]>,
    pub response_len: Option<u64>,
}

/// One item of `traffic_feed` / `traffic_fetch` (the extension's `FeedItem`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FeedItem {
    pub url: String,
    pub method: String,
    pub tool: String,
    pub time_epoch_ms: Option<i64>,
    pub request_b64: String,
    pub has_response: bool,
    pub status: Option<u16>,
    pub mime: Option<String>,
    pub content_type: Option<String>,
    pub response_head_b64: Option<String>,
    pub response_length: Option<u64>,
    pub response_body_sha256: Option<String>,
    pub response_body_b64: Option<String>,
    pub seq: Option<u64>,
    pub id: Option<u64>,
    pub index: Option<u64>,
    pub error: Option<String>,
    pub skipped: Option<String>,
}

impl Capture {
    pub fn from_feed_item(item: &FeedItem, source: Source, origin_ref: String) -> Option<Capture> {
        if item.url.is_empty() || item.request_b64.is_empty() {
            return None;
        }
        let request = STANDARD.decode(&item.request_b64).ok()?;
        let decode = |b: Option<&str>| b.and_then(|b| STANDARD.decode(b).ok());
        let response_sha256 = item.response_body_sha256.as_deref().and_then(unhex32);
        Some(Capture {
            origin_ref,
            source,
            tool: item.tool.clone(),
            time_ms: item.time_epoch_ms,
            url: item.url.clone(),
            method: item.method.clone(),
            request,
            status: if item.has_response { item.status } else { None },
            mime: item.mime.clone(),
            content_type: item.content_type.clone(),
            response_head: decode(item.response_head_b64.as_deref()),
            response_body: decode(item.response_body_b64.as_deref()),
            response_sha256,
            response_len: item.response_length,
        })
    }

    /// An offline row with its messages (load both request and response).
    pub fn from_exchange(ex: &Exchange) -> Option<Capture> {
        let url = ex.row.url.clone()?;
        let request = ex.request.clone()?;
        let (response_head, response_body) = match &ex.response {
            Some(raw) => {
                let (head, body) = split_message(raw);
                (Some(head.to_vec()), Some(body.to_vec()))
            }
            None => (None, None),
        };
        let content_type = ex
            .response
            .as_deref()
            .and_then(|r| header_value(r, "content-type"));
        let mime = content_type
            .as_deref()
            .map(|ct| mime_of(ct, &url).to_owned());
        let response_sha256 = response_body.as_deref().map(|b| Sha256::digest(b).into());
        Some(Capture {
            origin_ref: ex.row.reference.clone(),
            source: match ex.row.source {
                RowSource::Proxy => Source::Offline,
                RowSource::Archive => Source::Archive,
            },
            tool: ex.row.tool.to_ascii_uppercase(),
            time_ms: i64::try_from(ex.row.time_epoch_ms).ok().filter(|t| *t > 0),
            method: ex.row.method.clone().unwrap_or_else(|| "GET".to_owned()),
            url,
            request,
            status: ex.row.status.and_then(|s| u16::try_from(s).ok()),
            mime,
            content_type,
            response_len: response_body.as_ref().map(|b| b.len() as u64),
            response_head,
            response_body,
            response_sha256,
        })
    }

    /// Identity of the exchange: the same request with the same response is one observation
    /// however often a source is read.
    pub fn obs_key(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.request);
        hasher.update([0u8]);
        if let Some(sha) = &self.response_sha256 {
            hasher.update(sha);
        }
        hasher.update(self.status.unwrap_or(0).to_be_bytes());
        hasher.update(self.method.as_bytes());
        hasher.update(self.url.as_bytes());
        // A resend from a testing tool is its own observation even when nothing changed.
        hasher.update([u8::from(super::is_testing(&self.tool))]);
        hasher.finalize().into()
    }

    /// Response header lines as `(name, value)`.
    pub fn response_headers(&self) -> Vec<(String, String)> {
        self.response_head.as_deref().map_or_default(header_lines)
    }

    pub fn request_headers(&self) -> Vec<(String, String)> {
        header_lines(split_message(&self.request).0)
    }

    pub fn is_html(&self) -> bool {
        self.mime
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("HTML"))
            || self
                .content_type
                .as_deref()
                .is_some_and(|c| c.to_ascii_lowercase().contains("html"))
    }
}

/// Header lines of a message head (the start line skipped).
pub fn header_lines(head: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_owned(), value.trim().to_owned()))
        })
        .collect()
}

/// Burp's MIME type name for a content type (the names `isAnalyzable` and the graph use).
pub fn mime_of(content_type: &str, url: &str) -> &'static str {
    let ct = content_type.to_ascii_lowercase();
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    if ct.contains("html") {
        "HTML"
    } else if ct.contains("javascript")
        || ct.contains("ecmascript")
        || super::has_ext(&path, &["js", "mjs"])
    {
        "SCRIPT"
    } else if ct.contains("json") {
        "JSON"
    } else if ct.contains("xml") {
        "XML"
    } else if ct.contains("css") {
        "CSS"
    } else if ct.starts_with("image/") {
        "IMAGE"
    } else if ct.contains("text/plain") {
        "PLAIN_TEXT"
    } else {
        "UNRECOGNIZED"
    }
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in text.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feed_items_decode() {
        let item = FeedItem {
            url: "https://a.example/x".to_owned(),
            method: "GET".to_owned(),
            tool: "REPEATER".to_owned(),
            request_b64: STANDARD.encode("GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n"),
            has_response: true,
            status: Some(200),
            response_head_b64: Some(
                STANDARD.encode("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"),
            ),
            response_body_b64: Some(STANDARD.encode("<p>")),
            response_body_sha256: Some(hex_of(&Sha256::digest(b"<p>"))),
            ..FeedItem::default()
        };
        let capture =
            Capture::from_feed_item(&item, Source::Live, "live:1".to_owned()).expect("capture");
        assert_eq!(capture.status, Some(200));
        assert_eq!(capture.response_body.as_deref(), Some(&b"<p>"[..]));
        assert_eq!(capture.response_sha256, Some(Sha256::digest(b"<p>").into()));
        assert_eq!(
            capture.response_headers(),
            vec![("Content-Type".to_owned(), "text/html".to_owned())]
        );
        let mut other = capture.clone();
        other.origin_ref = "proxy:9".to_owned();
        assert_eq!(
            capture.obs_key(),
            other.obs_key(),
            "the key ignores where the exchange was read"
        );
    }

    fn hex_of(bytes: &[u8]) -> String {
        crate::graph::store::hex(bytes)
    }
}
