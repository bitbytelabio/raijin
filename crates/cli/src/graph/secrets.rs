//! Secrets in traffic and scripts: credentials by Kingfisher's rules, plus the intel rules
//! ([`super::intel`]). In a script a match counts only inside a string literal or a comment, so
//! code that merely looks like a key is not reported.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::Result;
use kingfisher_scanner::{Confidence, RulesDatabase, ScanControl, Scanner, get_builtin_rules};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};

use super::intel;
use jsmap::LiteralSpan;

/// Longest value stored.
const MAX_VALUE_CHARS: usize = 200;

/// Time one text may take.
const SCAN_TIMEOUT: Duration = Duration::from_secs(2);

/// Kingfisher's scanner and the rules it was built from.
pub struct Engine {
    scanner: Scanner,
    db: Arc<RulesDatabase>,
}

static ENGINE: OnceLock<Result<Engine, String>> = OnceLock::new();

/// The compiled Kingfisher rules (built once per process).
pub fn engine() -> Result<&'static Engine, &'static str> {
    ENGINE
        .get_or_init(|| {
            let rules = get_builtin_rules(Some(Confidence::Low))
                .map_err(|e| format!("Kingfisher rules: {e:#}"))?;
            let db = Arc::new(
                RulesDatabase::from_rule_collection(rules)
                    .map_err(|e| format!("Kingfisher rules: {e:#}"))?,
            );
            Ok(Engine {
                scanner: Scanner::new(Arc::clone(&db)),
                db,
            })
        })
        .as_ref()
        .map_err(String::as_str)
}

impl Engine {
    /// `(id, name)` of every Kingfisher rule.
    pub fn rules(&self) -> impl Iterator<Item = (&str, &str)> {
        self.db.rules().iter().map(|r| (r.id(), r.name()))
    }
}

/// One match, before it is placed.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule_id: String,
    pub rule_name: String,
    pub category: &'static str,
    pub confidence: &'static str,
    pub value: String,
    pub start: usize,
}

/// Credential and intel matches in `bytes`; a note when the scan ran out of time or failed.
pub fn scan(bytes: &[u8]) -> (Vec<Hit>, Option<String>) {
    let mut hits = Vec::new();
    let mut note = None;
    match engine() {
        Ok(engine) => {
            let control = ScanControl::default().with_timeout(SCAN_TIMEOUT);
            let found = control.and_then(|c| engine.scanner.scan_bytes_with_control(bytes, &c));
            match found {
                Ok(findings) => {
                    for f in findings {
                        hits.push(Hit {
                            rule_id: f.rule_id.clone(),
                            rule_name: f.rule_name.clone(),
                            category: "credential",
                            confidence: match f.confidence {
                                Confidence::Low => "low",
                                Confidence::Medium => "medium",
                                Confidence::High => "high",
                            },
                            value: f.secret.chars().take(MAX_VALUE_CHARS).collect(),
                            start: f.location.start_offset,
                        });
                    }
                }
                Err(e) => note = Some(format!("secret scan stopped: {e:#}")),
            }
        }
        Err(e) => note = Some(e.to_owned()),
    }
    for (rule, start, value) in intel::scan(bytes) {
        hits.push(Hit {
            rule_id: rule.to_owned(),
            rule_name: rule.to_owned(),
            category: "intel",
            confidence: "low",
            value: value.chars().take(MAX_VALUE_CHARS).collect(),
            start,
        });
    }
    (hits, note)
}

/// Where a hit is stored.
pub struct Place<'p> {
    pub obs_id: Option<i64>,
    pub artifact_id: Option<i64>,
    pub part: &'p str,
}

/// Stores `hit` at `place`; `line`/`col` from `text_index`.
pub fn store(
    conn: &Connection,
    hit: &Hit,
    place: &Place<'_>,
    line: u32,
    col: u32,
    context: &str,
) -> Result<()> {
    let hash = &Sha256::digest(hit.value.as_bytes())[..16];
    conn.execute(
        "INSERT OR IGNORE INTO secret(rule_id, rule_name, category, confidence, value, value_hash, obs_id, artifact_id,
         part, line, col, context) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            hit.rule_id,
            hit.rule_name,
            hit.category,
            hit.confidence,
            hit.value,
            hash,
            place.obs_id,
            place.artifact_id,
            place.part,
            line,
            col,
            context
        ],
    )?;
    Ok(())
}

/// 1-based line and column of byte `offset`.
pub fn line_col(text: &[u8], offset: usize) -> (u32, u32) {
    let offset = offset.min(text.len());
    let before = &text[..offset];
    let line = memchr::memchr_iter(b'\n', before).count() + 1;
    let col = offset - memchr::memrchr(b'\n', before).map_or(0, |i| i + 1) + 1;
    (
        u32::try_from(line).unwrap_or(u32::MAX),
        u32::try_from(col).unwrap_or(u32::MAX),
    )
}

/// Scans one HTTP message part (`request` / `response`); `head_len` bytes of `bytes` are headers.
pub fn scan_message(
    conn: &Connection,
    bytes: &[u8],
    head_len: usize,
    place: &Place<'_>,
    notes: &mut Vec<String>,
) -> Result<()> {
    let (hits, note) = scan(bytes);
    notes.extend(note);
    for hit in &hits {
        let (line, col) = line_col(bytes, hit.start);
        let context = if hit.start < head_len {
            "header"
        } else {
            "body"
        };
        store(conn, hit, place, line, col, context)?;
    }
    Ok(())
}

/// Scans a script: a match counts inside a string literal (`string:<owner>`) or a comment; a script
/// read by the regex fallback has no spans, so everything counts there.
pub fn scan_script(
    conn: &Connection,
    text: &str,
    literals: &[LiteralSpan],
    comments: &[(u32, u32)],
    fallback: bool,
    place: &Place<'_>,
    notes: &mut Vec<String>,
) -> Result<()> {
    let (hits, note) = scan(text.as_bytes());
    notes.extend(note);
    for hit in &hits {
        let Some(context) = script_context(hit.start, literals, comments, fallback) else {
            continue;
        };
        let (line, col) = line_col(text.as_bytes(), hit.start);
        store(conn, hit, place, line, col, &context)?;
    }
    Ok(())
}

/// `string:<owner>`, `comment`, or None for a match in code.
pub fn script_context(
    start: usize,
    literals: &[LiteralSpan],
    comments: &[(u32, u32)],
    fallback: bool,
) -> Option<String> {
    let at = u32::try_from(start).ok()?;
    // The innermost literal holding the match (templates nest).
    if let Some(lit) = literals.iter().rev().find(|l| l.start <= at && at < l.end) {
        return Some(format!("string:{}", lit.key.as_deref().unwrap_or("")));
    }
    if comments.iter().any(|&(s, e)| s <= at && at < e) {
        return Some("comment".to_owned());
    }
    fallback.then(|| "script".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_in_a_string_counts_and_the_same_text_in_code_does_not() {
        let text = "const k = \"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789\";\n// AKIA\nvar ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789 = 1;";
        let report = jsmap::analyze_script(text, jsmap::Lang::Js);
        let first = text.find("ghp_").expect("first");
        let second = text.rfind("ghp_").expect("second");
        assert_eq!(
            script_context(first, &report.literals, &report.comments, false).as_deref(),
            Some("string:k")
        );
        assert_eq!(
            script_context(
                text.find("AKIA").expect("comment"),
                &report.literals,
                &report.comments,
                false
            )
            .as_deref(),
            Some("comment")
        );
        assert_eq!(
            script_context(second, &report.literals, &report.comments, false),
            None
        );
    }

    #[test]
    fn kingfisher_finds_a_github_token() {
        let (hits, note) = scan(b"token = \"ghp_R5x2kVb8NqLm3Tz9WcYd4Hf7Jp1Gs6Ae0Ku2\"");
        assert!(note.is_none(), "{note:?}");
        assert!(
            hits.iter()
                .any(|h| h.category == "credential" && h.rule_id.contains("github")),
            "{hits:?}"
        );
    }

    #[test]
    fn positions_are_one_based() {
        assert_eq!(line_col(b"ab\ncd", 4), (2, 2));
        assert_eq!(line_col(b"ab", 0), (1, 1));
    }
}
