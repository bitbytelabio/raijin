//! The regex scan for scripts the parser cannot read (ported from the extension's former
//! `JsEndpoints`): quoted absolute paths, full URLs, and path template literals.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::lines::LineIndex;
use crate::sinks::split_query;
use crate::{Confidence, Finding, FindingKind, ScriptReport, Sink};

static QUOTED_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["'`](/[A-Za-z0-9_\-./:~@{}]+(?:\?[A-Za-z0-9_\-.=&%{}]*)?)["'`]"#)
        .expect("valid regex")
});
static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"https?://[A-Za-z0-9._\-]+(?::[0-9]+)?(?:/[A-Za-z0-9_\-./?=&%#:~@]*)?")
        .expect("valid regex")
});
static TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"`((?:\$\{[^`{}]{1,80}\})?(?:https?://(?:[A-Za-z0-9._\-:]|\$\{[^`{}]{1,80}\})*)?/(?:[A-Za-z0-9_\-./:~@%?=&#]|\$\{[^`{}]{1,80}\})*)`")
        .expect("valid regex")
});
static INTERPOLATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{([^`{}]{1,80})\}").expect("valid regex"));

/// Every path and URL the three patterns find, as low-confidence string findings.
pub(crate) fn scan(text: &str) -> ScriptReport {
    let lines = LineIndex::new(text);
    let mut seen: HashSet<String> = HashSet::new();
    let mut found: Vec<(u32, String)> = Vec::new();
    for m in QUOTED_PATH.captures_iter(text) {
        let g = m.get(1).expect("group 1");
        if !g.as_str().starts_with("//") {
            found.push((offset(g.start()), g.as_str().to_owned()));
        }
    }
    for m in TEMPLATE.captures_iter(text) {
        let g = m.get(1).expect("group 1");
        if g.as_str().contains("${") {
            let value = INTERPOLATION.replace_all(g.as_str(), |c: &regex::Captures<'_>| {
                format!("{{{}}}", c[1].trim())
            });
            found.push((offset(g.start()), value.into_owned()));
        }
    }
    for m in URL.find_iter(text) {
        found.push((offset(m.start()), m.as_str().to_owned()));
    }
    let mut findings = Vec::new();
    for (start, raw) in found {
        if !seen.insert(raw.clone()) {
            continue;
        }
        let (value, query) = split_query(raw.split('#').next().unwrap_or_default());
        let (line, col) = lines.line_col(start);
        findings.push(Finding {
            kind: FindingKind::Endpoint,
            value,
            method: None,
            headers: Vec::new(),
            query,
            body: Vec::new(),
            body_kind: None,
            sink: Sink::String,
            confidence: Confidence::Low,
            start,
            line,
            col,
            prefix_unknown: false,
        });
    }
    ScriptReport {
        findings,
        ..ScriptReport::default()
    }
}

fn offset(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}
