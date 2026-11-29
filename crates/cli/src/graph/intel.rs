//! Non-credential findings worth a look: internal addresses and URLs, cloud storage buckets,
//! error and version disclosures, sensitive paths, and (opt-in) emails and phone numbers.
//! Credentials are Kingfisher's ([`super::secrets`]).

use std::sync::LazyLock;

use regex::bytes::Regex;

/// Matches kept per rule per text.
const MAX_PER_RULE: usize = 50;

/// Rules reported only when `graph_secrets` names them.
pub const OPT_IN: [&str; 2] = ["email_address", "phone_number"];

struct Rule {
    name: &'static str,
    pattern: Regex,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    [
        ("ipv4_internal", r"\b(?:10\.[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}\b"),
        (
            "internal_url",
            r#"(?i)https?://(?:localhost|127\.0\.0\.1|10\.[0-9.]+|172\.(?:1[6-9]|2[0-9]|3[01])\.[0-9.]+|192\.168\.[0-9.]+)[:/][^\s'"<>]+"#,
        ),
        (
            "s3_bucket",
            r"(?i)(?:https?://)?\b[a-z0-9][a-z0-9.-]+\.s3[.-](?:us|eu|ap|sa|ca|me|af)-[a-z]+-[0-9]+\.amazonaws\.com|s3://[a-z0-9][a-z0-9.-]+",
        ),
        ("azure_storage", r"(?i)\b[a-z0-9]+\.blob\.core\.windows\.net"),
        ("gcs_bucket", r"(?i)storage\.googleapis\.com/[a-z0-9][a-z0-9._-]+"),
        (
            "stack_trace",
            r"(?i)(?:at\s+[a-z]+\.[a-z]+\.[a-z]+|Traceback \(most recent|Exception in thread|Fatal error:|SQLSTATE\[)",
        ),
        ("sql_error", r"(?i)(?:mysql_|pg_|sqlite_|ORA-[0-9]+|SQL syntax|syntax error at|unterminated quoted string)"),
        ("server_version", r"(?i)(?:apache|nginx|iis|tomcat|express|flask|django|spring|rails)[/\s-]+[0-9]+\.[0-9]+"),
        ("framework_version", r"(?i)(?:x-powered-by|x-aspnet-version|x-runtime|x-generator)[:\s]+[^\r\n]+"),
        ("php_version", r"(?i)PHP/[0-9]+\.[0-9]+\.[0-9]+"),
        (
            "sensitive_path",
            r"(?i)/(?:admin|debug|test|staging|internal|backup|config|setup|install|phpinfo|server-status|server-info|\.env|\.git|wp-admin|actuator)(?:/|$)",
        ),
        ("email_address", r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        ("phone_number", r"(?:\+?1[-.\s]?)?\(?\b[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b"),
    ]
    .into_iter()
    .map(|(name, pattern)| Rule { name, pattern: Regex::new(pattern).expect("valid intel regex") })
    .collect()
});

/// Every intel rule name.
pub fn names() -> Vec<&'static str> {
    RULES.iter().map(|r| r.name).collect()
}

/// `(rule, byte offset, matched text)` of every intel match in `bytes`.
pub fn scan(bytes: &[u8]) -> Vec<(&'static str, usize, String)> {
    let mut out = Vec::new();
    for rule in RULES.iter() {
        for m in rule.pattern.find_iter(bytes).take(MAX_PER_RULE) {
            out.push((
                rule.name,
                m.start(),
                String::from_utf8_lossy(m.as_bytes()).trim_end().to_owned(),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scan;

    #[test]
    fn intel_rules_match() {
        let text = "see http://10.0.0.5:8080/admin and bucket.s3.us-east-1.amazonaws.com; X-Powered-By: PHP/8.1.2\nmail a@b.io";
        let names: Vec<&str> = scan(text.as_bytes())
            .into_iter()
            .map(|(n, _, _)| n)
            .collect();
        for want in [
            "ipv4_internal",
            "internal_url",
            "s3_bucket",
            "framework_version",
            "php_version",
            "email_address",
        ] {
            assert!(names.contains(&want), "{want} in {names:?}");
        }
    }
}
