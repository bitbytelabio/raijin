//! Checks Burp Scanner `BChecks` (language `v1-beta` and `v2-beta`) offline: a pest grammar for the
//! syntax, then the structure rules a grammar cannot say (where actions run, names, properties,
//! `v1-beta` limits). Java regexes and what a check finds are left to Burp.
#![forbid(unsafe_code)]

mod analyze;
#[allow(clippy::pedantic)]
mod grammar;

use grammar::{BCheckParser, Rule};
use pest::Parser;
use pest::error::{Error, ErrorVariant, LineColLocation};
use serde::Serialize;

/// Scripts over this size get one error and are not parsed.
const MAX_SCRIPT_BYTES: usize = 1 << 20;
/// Errors, and warnings, listed at most; the last one listed counts the rest.
const MAX_ISSUES: usize = 1000;

/// One problem in a script; line and column are 1-based, as an editor shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

/// What `check` found. `given` is `response`, `request`, `host`, `path`, `insertion point`
/// or `<kind> or <kind> insertion point`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub valid: bool,
    pub language: Option<String>,
    pub name: Option<String>,
    pub given: Option<String>,
    pub sends_requests: bool,
    pub uses_collaborator: bool,
    pub reports: usize,
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
}

impl Report {
    /// None without errors; else `<n> BCheck error(s): line L, column C: <message>; ... and <k> more.`
    /// listing the first `max`.
    pub fn error_summary(&self, max: usize) -> Option<String> {
        if self.errors.is_empty() {
            return None;
        }
        let n = self.errors.len();
        let shown = self
            .errors
            .iter()
            .take(max)
            .map(|i| format!("line {}, column {}: {}", i.line, i.column, i.message))
            .collect::<Vec<_>>()
            .join("; ");
        let plural = if n == 1 { "" } else { "s" };
        let more = if n > max {
            format!("; ... and {} more", n - max)
        } else {
            String::new()
        };
        Some(format!("{n} BCheck error{plural}: {shown}{more}."))
    }

    /// One note per warning: `BCheck warning, line L: <message>`.
    pub fn warning_notes(&self) -> Vec<String> {
        self.warnings
            .iter()
            .map(|w| format!("BCheck warning, line {}: {}", w.line, w.message))
            .collect()
    }
}

/// Checks `script`: the grammar, then the structure rules (analyze.rs).
pub fn check(script: &str) -> Report {
    let mut report = Report::default();
    if script.len() > MAX_SCRIPT_BYTES {
        report.errors.push(Issue {
            line: 1,
            column: 1,
            message: format!(
                "the script is {} bytes; scripts over 1 MiB are not checked",
                script.len()
            ),
        });
        return report;
    }
    match BCheckParser::parse(Rule::file, script) {
        Ok(mut pairs) => {
            if let Some(file) = pairs.next() {
                let found = analyze::analyze(file, &mut report);
                report.errors = locate(script, found.errors);
                report.warnings = locate(script, found.warnings);
            }
        }
        Err(e) => report.errors.push(parse_issue(&e)),
    }
    for (issues, kind) in [
        (&mut report.errors, "errors"),
        (&mut report.warnings, "warnings"),
    ] {
        issues.sort_by_key(|i| (i.line, i.column));
        issues.dedup();
        cap(issues, kind);
    }
    report.valid = report.errors.is_empty();
    report
}

/// Issues by byte offset as 1-based lines and columns (columns count chars), in one pass over
/// `script`; ordered by position.
fn locate(script: &str, mut pending: Vec<analyze::Pending>) -> Vec<Issue> {
    pending.sort_by_key(|(offset, _)| *offset);
    let mut issues = Vec::with_capacity(pending.len());
    let (mut line, mut column) = (1, 1);
    let mut chars = script.char_indices().peekable();
    for (offset, message) in pending {
        while let Some(&(at, c)) = chars.peek() {
            if at >= offset {
                break;
            }
            if c == '\n' {
                line += 1;
                column = 1;
            } else {
                column += 1;
            }
            chars.next();
        }
        issues.push(Issue {
            line,
            column,
            message,
        });
    }
    issues
}

/// Keeps the first [`MAX_ISSUES`] of a sorted list, the last of them saying how many were left out.
fn cap(issues: &mut Vec<Issue>, kind: &str) {
    if issues.len() <= MAX_ISSUES {
        return;
    }
    let left_out = issues.len() - (MAX_ISSUES - 1);
    issues.truncate(MAX_ISSUES);
    if let Some(last) = issues.last_mut() {
        last.message = format!("{left_out} more {kind} from here on are not listed");
    }
}

fn parse_issue(e: &Error<Rule>) -> Issue {
    let (LineColLocation::Pos((line, column)) | LineColLocation::Span((line, column), _)) =
        e.line_col;
    let message = match &e.variant {
        ErrorVariant::ParsingError { positives, .. } if !positives.is_empty() => {
            format!("expected {}", list(positives))
        }
        ErrorVariant::ParsingError { negatives, .. } if !negatives.is_empty() => {
            format!("unexpected {}", list(negatives))
        }
        ErrorVariant::ParsingError { .. } => "the script does not parse here".to_owned(),
        ErrorVariant::CustomError { message } => message.clone(),
    };
    Issue {
        line,
        column,
        message,
    }
}

/// The rules' descriptions, deduplicated in order, as `a`, `a or b`, `a, b or c`.
fn list(rules: &[Rule]) -> String {
    let mut seen: Vec<String> = Vec::new();
    for rule in rules {
        let d = describe(*rule);
        if !seen.contains(&d) {
            seen.push(d);
        }
    }
    match seen.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::new(),
    }
}

fn describe(rule: Rule) -> String {
    let text = match rule {
        Rule::EOI => "the end of the script",
        Rule::kw_metadata | Rule::metadata => "`metadata:`",
        Rule::kw_end => "`end if`",
        Rule::literal => "a \"string\"",
        Rule::template => "a `string`",
        Rule::expression | Rule::interpolation => "a {variable or function}",
        Rule::language_level => "`v1-beta` or `v2-beta`",
        Rule::severity_level => "`info`, `low`, `medium` or `high`",
        Rule::confidence_level => "`certain`, `firm` or `tentative`",
        Rule::integer => "a number",
        Rule::variable_name => "a variable name",
        Rule::request_name => "a request name",
        Rule::reference => "a variable",
        Rule::condition
        | Rule::conjunct
        | Rule::comparison
        | Rule::negation
        | Rule::group
        | Rule::interactions => "a condition",
        Rule::comparator => "`matches`, `differs from`, `in` or `is`",
        Rule::change | Rule::edit | Rule::removal | Rule::mode => {
            "a request change (`method:`, `path:`, `headers:`, ...)"
        }
        Rule::payload_change => "`appending:` or `replacing:`",
        _ => {
            let name = format!("{rule:?}");
            return match name.strip_prefix("kw_") {
                Some(word) => format!("`{word}`"),
                None => name.replace('_', " "),
            };
        }
    };
    text.to_owned()
}
