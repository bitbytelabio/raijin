//! Who sent a request: a fingerprint of its credentials (JWT subject, Authorization value, session
//! cookies), so statuses can be compared per identity. Agents name fingerprints with labels.

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::store::hex;

/// Cookie names that carry a session.
static SESSION_COOKIE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(sess|sid|token|auth|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid|laravel_session)",
    )
    .expect("valid regex")
});

pub const ANONYMOUS: &str = "anonymous";

/// `(fingerprint, kind)` of a request's credentials; `anonymous` without any.
pub fn fingerprint(headers: &[(String, String)]) -> (String, &'static str) {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim())
    };
    if let Some(auth) = header("authorization").filter(|a| !a.is_empty()) {
        if let Some(token) = auth
            .get(..7)
            .filter(|p| p.eq_ignore_ascii_case("bearer "))
            .map(|_| auth[7..].trim())
            && let Some((iss, sub)) = jwt_subject(token)
        {
            return (format!("jwt:{iss}:{sub}"), "jwt");
        }
        return (format!("auth:{}", short_hash(auth)), "auth");
    }
    let mut session: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.trim().split_once('=')?;
            SESSION_COOKIE
                .is_match(name.trim())
                .then(|| format!("{}={}", name.trim(), value.trim()))
        })
        .collect();
    if session.is_empty() {
        return (ANONYMOUS.to_owned(), ANONYMOUS);
    }
    session.sort();
    session.dedup();
    (
        format!("cookie:{}", short_hash(&session.join(";"))),
        "cookie",
    )
}

/// `(iss, sub)` of a JWT whose payload has a `sub`.
fn jwt_subject(token: &str) -> Option<(String, String)> {
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    let text = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    };
    let sub = claims.get("sub").and_then(text)?;
    let iss = claims.get("iss").and_then(text).unwrap_or_default();
    Some((iss, sub))
}

fn short_hash(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes())[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    fn jwt(payload: &str) -> String {
        format!(
            "eyJhbGciOiJIUzI1NiJ9.{}.sig",
            URL_SAFE_NO_PAD.encode(payload)
        )
    }

    #[test]
    fn a_jwt_subject_is_stable_across_tokens() {
        let a = fingerprint(&[h(
            "Authorization",
            &format!("Bearer {}", jwt(r#"{"sub":"42","iss":"idp","iat":1}"#)),
        )]);
        let b = fingerprint(&[h(
            "authorization",
            &format!("bearer {}", jwt(r#"{"sub":"42","iss":"idp","iat":2}"#)),
        )]);
        assert_eq!(a, ("jwt:idp:42".to_owned(), "jwt"));
        assert_eq!(a, b);
    }

    #[test]
    fn session_cookies_fingerprint_and_other_cookies_do_not() {
        let a = fingerprint(&[h("Cookie", "theme=dark; PHPSESSID=abc; _ga=1")]);
        let b = fingerprint(&[h("Cookie", "PHPSESSID=abc; theme=light")]);
        let c = fingerprint(&[h("Cookie", "PHPSESSID=xyz")]);
        assert_eq!(a.1, "cookie");
        assert_eq!(a, b, "only session cookies count");
        assert_ne!(a, c);
        assert_eq!(fingerprint(&[h("Cookie", "theme=dark")]).0, ANONYMOUS);
        assert_eq!(
            fingerprint(&[h("Authorization", "Basic dXNlcjpwYXNz")]).1,
            "auth"
        );
    }
}
