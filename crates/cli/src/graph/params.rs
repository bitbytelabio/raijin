//! Request parameters (query, form, JSON, multipart, cookies, auth headers) with their values, and
//! the value classifier templating and parameter types share.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::history::{header_value, split_message};

/// Deepest JSON path flattened.
const MAX_JSON_DEPTH: usize = 8;

/// Parameters read per request at most.
const MAX_PARAMS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub location: &'static str,
    pub name: String,
    pub value: String,
}

static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("valid regex")
});
static DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}").expect("valid regex"));
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$").expect("valid regex")
});
static JWT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$").expect("valid regex")
});
static MULTIPART_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)content-disposition:\s*form-data;[^\r\n]*?\bname="([^"]*)""#)
        .expect("valid regex")
});
static SECRET_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^x-.*(token|key|auth|csrf)").expect("valid regex"));

/// The type of a value: `int`, `uuid`, `oid`, `hash`, `date`, `bool`, `email`, `url`, `jwt`,
/// `token` or `string`.
pub fn classify(value: &str) -> &'static str {
    let v = value.trim();
    if v.is_empty() {
        return "string";
    }
    let hex = v.bytes().all(|b| b.is_ascii_hexdigit());
    if v.bytes().all(|b| b.is_ascii_digit()) && v.len() <= 19 {
        "int"
    } else if UUID.is_match(v) {
        "uuid"
    } else if hex && v.len() == 24 {
        "oid"
    } else if hex && v.len() >= 16 {
        "hash"
    } else if DATE.is_match(v) {
        "date"
    } else if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false") {
        "bool"
    } else if EMAIL.is_match(v) {
        "email"
    } else if v.starts_with("http://") || v.starts_with("https://") {
        "url"
    } else if JWT.is_match(v) {
        "jwt"
    } else if is_token(v) {
        "token"
    } else {
        "string"
    }
}

/// Long, mixed letters and digits from a token alphabet, with high entropy.
fn is_token(v: &str) -> bool {
    v.len() >= 20
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-=.".contains(&b))
        && v.bytes().any(|b| b.is_ascii_alphabetic())
        && v.bytes().any(|b| b.is_ascii_digit())
        && shannon(v) >= 3.5
}

/// Shannon entropy in bits per byte.
pub fn shannon(text: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in text.bytes() {
        counts[usize::from(b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let len = text.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

/// Every parameter of a request: its URL query, body (form, JSON, multipart field names), session
/// cookies and auth-like headers.
pub fn request_params(request: &[u8], url: &str) -> Vec<Param> {
    let mut out = Vec::new();
    if let Some((_, query)) = url.split('#').next().unwrap_or_default().split_once('?') {
        for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
            push(&mut out, "query", &name, &value);
        }
    }
    let (head, body) = split_message(request);
    let content_type = header_value(request, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if !body.is_empty() {
        if content_type.contains("application/x-www-form-urlencoded") {
            for (name, value) in url::form_urlencoded::parse(body) {
                push(&mut out, "form", &name, &value);
            }
        } else if content_type.contains("multipart/") {
            let text = String::from_utf8_lossy(body);
            for c in MULTIPART_NAME.captures_iter(&text) {
                push(&mut out, "multipart", &c[1], "");
            }
        } else if let Ok(json) = serde_json::from_slice::<Value>(body) {
            flatten("", &json, 0, &mut out);
        }
    }
    for (name, value) in super::capture::header_lines(head) {
        if name.eq_ignore_ascii_case("cookie") {
            for pair in value.split(';') {
                if let Some((n, v)) = pair.trim().split_once('=') {
                    push(&mut out, "cookie", n.trim(), v.trim());
                }
            }
        } else if name.eq_ignore_ascii_case("authorization") || SECRET_HEADER.is_match(&name) {
            push(&mut out, "header", &name, &value);
        }
    }
    out
}

fn push(out: &mut Vec<Param>, location: &'static str, name: &str, value: &str) {
    if name.trim().is_empty() || out.len() >= MAX_PARAMS {
        return;
    }
    out.push(Param {
        location,
        name: name.to_owned(),
        value: value.to_owned(),
    });
}

/// JSON scalars as dot paths (`user.name`, `items[].id`).
fn flatten(prefix: &str, value: &Value, depth: usize, out: &mut Vec<Param>) {
    if depth > MAX_JSON_DEPTH {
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
                flatten(&path, v, depth + 1, out);
            }
        }
        Value::Array(items) => {
            let path = format!("{prefix}[]");
            for v in items.iter().take(20) {
                flatten(&path, v, depth + 1, out);
            }
        }
        Value::String(s) => push(out, "json", prefix, s),
        Value::Null => push(out, "json", prefix, ""),
        other => push(out, "json", prefix, &other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_classify() {
        assert_eq!(classify("12345"), "int");
        assert_eq!(classify("3fa85f64-5717-4562-b3fc-2c963f66afa6"), "uuid");
        assert_eq!(classify("507f1f77bcf86cd799439011"), "oid");
        assert_eq!(classify("d41d8cd98f00b204e9800998ecf8427e"), "hash");
        assert_eq!(classify("2024-01-31"), "date");
        assert_eq!(classify("a@b.co"), "email");
        assert_eq!(classify("aB3dE5fG7hJ9kL1mN3pQ5rS7"), "token");
        assert_eq!(classify("hello-world"), "string");
    }

    #[test]
    fn params_come_from_every_place() {
        let raw = b"POST /a?x=1 HTTP/1.1\r\nCookie: sid=s1; t=2\r\nX-CSRF-Token: c\r\nContent-Type: application/json\r\n\r\n{\"user\":{\"name\":\"n\"},\"ids\":[1,2]}";
        let params: Vec<(&str, String)> = request_params(raw, "https://h/a?x=1")
            .into_iter()
            .map(|p| (p.location, p.name))
            .collect();
        assert_eq!(
            params,
            vec![
                ("query", "x".to_owned()),
                ("json", "user.name".to_owned()),
                ("json", "ids[]".to_owned()),
                ("json", "ids[]".to_owned()),
                ("cookie", "sid".to_owned()),
                ("cookie", "t".to_owned()),
                ("header", "X-CSRF-Token".to_owned()),
            ]
        );
        let form = b"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na=1&b%5B%5D=2";
        let names: Vec<String> = request_params(form, "https://h/")
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["a", "b[]"]);
        let multipart = b"POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=x\r\n\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\nz\r\n--x--";
        assert_eq!(request_params(multipart, "https://h/")[0].name, "file");
    }
}
