//! Value flows and reflections: values a response hands out (JSON fields, hidden inputs, CSRF
//! metas, cookies) and the requests that send them back; request values echoed in the response.

use std::sync::LazyLock;

use anyhow::Result;
use regex::Regex;
use rusqlite::{Connection, params};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::capture::Capture;
use super::params::Param;

const MIN_LEN: usize = 6;
const MAX_LEN: usize = 512;
const MAX_PRODUCED: usize = 500;
const MAX_DEPTH: usize = 8;
const PREVIEW_CHARS: usize = 24;

static HIDDEN_INPUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<input\b[^>]*>").expect("valid regex"));
static META: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<meta\b[^>]*>").expect("valid regex"));
static ATTR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)\b([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))"#).expect("valid regex")
});

fn attrs(tag: &str) -> Vec<(String, String)> {
    ATTR.captures_iter(tag)
        .map(|c| {
            let value = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map_or("", |m| m.as_str());
            (c[1].to_ascii_lowercase(), value.to_owned())
        })
        .collect()
}

/// A value worth following: long enough to be specific, short enough to be an id or token.
fn trackable(value: &str) -> bool {
    let len = value.chars().count();
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return (4..=20).contains(&len);
    }
    (MIN_LEN..=MAX_LEN).contains(&len)
}

pub fn value_hash(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes())[..16].to_vec()
}

/// Values the response of `cap` produces, as `(location, value)`.
pub fn produced(cap: &Capture) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (name, value) in cap.response_headers() {
        if name.eq_ignore_ascii_case("set-cookie")
            && let Some((n, v)) = value.split(';').next().and_then(|p| p.split_once('='))
            && trackable(v.trim())
        {
            out.push((format!("cookie:{}", n.trim()), v.trim().to_owned()));
        }
    }
    let Some(body) = cap.response_body.as_deref() else {
        return out;
    };
    if cap.is_html() {
        let text = String::from_utf8_lossy(body);
        for tag in HIDDEN_INPUT.find_iter(&text) {
            let a = attrs(tag.as_str());
            let get = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            if get("type").is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
                && let (Some(name), Some(value)) = (get("name"), get("value"))
                && trackable(value)
            {
                out.push((format!("html:{name}"), value.to_owned()));
            }
        }
        for tag in META.find_iter(&text) {
            let a = attrs(tag.as_str());
            let get = |k: &str| a.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            if let (Some(name), Some(value)) = (get("name"), get("content"))
                && name.to_ascii_lowercase().contains("csrf")
                && trackable(value)
            {
                out.push((format!("html:{name}"), value.to_owned()));
            }
        }
    } else if let Ok(json) = serde_json::from_slice::<Value>(body) {
        json_values("", &json, 0, &mut out);
    }
    out.truncate(MAX_PRODUCED);
    out
}

fn json_values(prefix: &str, value: &Value, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > MAX_DEPTH || out.len() >= MAX_PRODUCED {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                json_values(&path, v, depth + 1, out);
            }
        }
        Value::Array(items) => {
            let path = format!("{prefix}[]");
            for v in items {
                json_values(&path, v, depth + 1, out);
            }
        }
        Value::String(s) if trackable(s) => out.push((format!("json:{prefix}"), s.clone())),
        Value::Number(n) if n.is_u64() || n.is_i64() => {
            let text = n.to_string();
            if trackable(&text) {
                out.push((format!("json:{prefix}"), text));
            }
        }
        _ => {}
    }
}

/// Stores the values `cap` produces and the request values it consumes, and its reflections.
pub fn record(conn: &Connection, cap: &Capture, obs_id: i64, params: &[Param]) -> Result<()> {
    let mut insert = conn.prepare_cached(
        "INSERT OR IGNORE INTO value_seen(value_hash, role, obs_id, location, preview) VALUES(?1, ?2, ?3, ?4, ?5)",
    )?;
    for (location, value) in produced(cap) {
        insert.execute(params![
            value_hash(&value),
            "produced",
            obs_id,
            location,
            preview(&value)
        ])?;
    }
    for p in params {
        if trackable(&p.value) {
            let location = format!("{}:{}", p.location, p.name);
            insert.execute(params![
                value_hash(&p.value),
                "consumed",
                obs_id,
                location,
                preview(&p.value)
            ])?;
        }
    }
    let mut reflect = conn.prepare_cached(
        "INSERT OR IGNORE INTO reflection(obs_id, location, name, place) VALUES(?1, ?2, ?3, ?4)",
    )?;
    for (location, name, place) in reflections(cap, params) {
        reflect.execute(params![obs_id, location, name, place])?;
    }
    Ok(())
}

fn preview(value: &str) -> String {
    value.chars().take(PREVIEW_CHARS).collect()
}

/// Request values found again in the response: `(location, name, place)`.
pub fn reflections(cap: &Capture, params: &[Param]) -> Vec<(&'static str, String, &'static str)> {
    const BORING: [&str; 5] = ["true", "false", "null", "undefined", "none"];
    let mut out = Vec::new();
    let head = cap.response_head.as_deref().unwrap_or_default();
    let body = cap.response_body.as_deref().unwrap_or_default();
    if head.is_empty() && body.is_empty() {
        return out;
    }
    for p in params {
        if matches!(p.location, "cookie" | "header") {
            continue;
        }
        let v = p.value.as_str();
        let numeric = v.bytes().all(|b| b.is_ascii_digit());
        if v.len() < 4
            || BORING.iter().any(|b| b.eq_ignore_ascii_case(v))
            || (numeric && v.len() < 5)
        {
            continue;
        }
        let decoded = url::form_urlencoded::parse(format!("x={v}").as_bytes())
            .next()
            .map(|(_, d)| d.into_owned());
        let needles: Vec<&str> = std::iter::once(v)
            .chain(decoded.as_deref().filter(|d| *d != v))
            .collect();
        for (place, hay) in [("header", head), ("body", body)] {
            if needles
                .iter()
                .any(|n| memchr::memmem::find(hay, n.as_bytes()).is_some())
            {
                out.push((p.location, p.name.clone(), place));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::capture::Source;

    fn capture(head: &str, body: &str) -> Capture {
        Capture {
            origin_ref: "t:1".to_owned(),
            source: Source::Offline,
            tool: "PROXY".to_owned(),
            time_ms: Some(1),
            url: "https://h/x".to_owned(),
            method: "GET".to_owned(),
            request: Vec::new(),
            status: Some(200),
            mime: None,
            content_type: Some("application/json".to_owned()),
            response_head: Some(head.as_bytes().to_vec()),
            response_body: Some(body.as_bytes().to_vec()),
            response_sha256: None,
            response_len: None,
        }
    }

    #[test]
    fn json_ids_and_cookies_are_produced() {
        let cap = capture(
            "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abcdef123; Path=/\r\n\r\n",
            r#"{"order":{"id":"ord_77Ab3","n":12345,"small":12},"ok":true}"#,
        );
        let produced = produced(&cap);
        assert!(produced.contains(&("json:order.id".to_owned(), "ord_77Ab3".to_owned())));
        assert!(produced.contains(&("json:order.n".to_owned(), "12345".to_owned())));
        assert!(produced.contains(&("cookie:sid".to_owned(), "abcdef123".to_owned())));
        assert!(!produced.iter().any(|(l, _)| l == "json:order.small"));
    }

    #[test]
    fn echoed_params_are_reflections() {
        let cap = capture(
            "HTTP/1.1 200 OK\r\n\r\n",
            "<p>you searched for hello world</p>",
        );
        let params = vec![
            Param {
                location: "query",
                name: "q".to_owned(),
                value: "hello+world".to_owned(),
            },
            Param {
                location: "query",
                name: "page".to_owned(),
                value: "2".to_owned(),
            },
        ];
        assert_eq!(
            reflections(&cap, &params),
            vec![("query", "q".to_owned(), "body")]
        );
    }
}
