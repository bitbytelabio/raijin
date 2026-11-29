//! The fixtures under tests/fixtures: `valid/` pass clean, `warn/` only warn, `invalid/` fail
//! first where the tables say.

use std::collections::BTreeSet;
use std::path::Path;

/// File, line of the first error, text it contains.
const INVALID: &[(&str, usize, &str)] = &[
    ("no-metadata.bcheck", 1, "`metadata:`"),
    ("no-name.bcheck", 1, "`name:`"),
    ("missing-end-if.bcheck", 12, "`end if`"),
    ("bad-severity.bcheck", 10, "`medium`"),
    ("send-in-response.bcheck", 8, "given response"),
    ("v1-continue.bcheck", 9, "v2-beta"),
    ("unknown-variable.bcheck", 8, "`marker` is not defined"),
    ("bad-property.bcheck", 8, "latest.response.status"),
    ("function-name-variable.bcheck", 8, "reserved"),
    ("two-given.bcheck", 14, "the end of the script"),
    ("random-str-range.bcheck", 9, "random_str"),
    ("define-in-run-for-each.bcheck", 11, "define:"),
];

/// File, line of a warning, text it contains.
const WARN: &[(&str, usize, &str)] = &[
    ("passive-tag-sends.bcheck", 6, "passive"),
    (
        "interactions-without-collaborator.bcheck",
        11,
        "generate_collaborator_address",
    ),
    ("no-author.bcheck", 1, "author"),
];

fn fixtures(dir: &str) -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(dir);
    let mut files: Vec<(String, String)> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("{}: {e}", root.display()))
        .map(|entry| {
            let path = entry.expect("fixture entry").path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("file name")
                .to_owned();
            let text = std::fs::read_to_string(&path).expect("fixture text");
            (name, text)
        })
        .collect();
    files.sort();
    files
}

fn names(files: &[(String, String)]) -> BTreeSet<&str> {
    files.iter().map(|(n, _)| n.as_str()).collect()
}

fn fixture(dir: &str, name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(dir)
            .join(name),
    )
    .expect("fixture")
}

#[test]
fn valid_fixtures_pass() {
    let files = fixtures("valid");
    assert_eq!(files.len(), 6, "valid fixtures: {:?}", names(&files));
    for (name, text) in &files {
        let report = bcheck::check(text);
        assert!(
            report.valid && report.errors.is_empty(),
            "{name}: {:?}",
            report.errors
        );
        assert!(report.warnings.is_empty(), "{name}: {:?}", report.warnings);
    }
}

#[test]
fn warn_fixtures_only_warn() {
    let files = fixtures("warn");
    assert_eq!(names(&files), WARN.iter().map(|(n, ..)| *n).collect());
    for (name, line, text) in WARN {
        let report = bcheck::check(&fixture("warn", name));
        assert!(report.valid, "{name}: {:?}", report.errors);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.line == *line && w.message.contains(text)),
            "{name}: no warning on line {line} with {text:?}: {:?}",
            report.warnings
        );
    }
}

#[test]
fn invalid_fixtures_fail_where_expected() {
    let files = fixtures("invalid");
    assert_eq!(names(&files), INVALID.iter().map(|(n, ..)| *n).collect());
    for (name, line, text) in INVALID {
        let report = bcheck::check(&fixture("invalid", name));
        assert!(!report.valid, "{name} passed");
        let first = &report.errors[0];
        assert!(
            first.line == *line && first.message.contains(text),
            "{name}: wanted line {line} with {text:?}, got {first:?}"
        );
    }
}

#[test]
fn the_summary_says_what_a_check_does() {
    let report = bcheck::check(&fixture("valid", "host-collaborator.bcheck"));
    assert_eq!(report.given.as_deref(), Some("host"));
    assert_eq!(report.language.as_deref(), Some("v2-beta"));
    assert_eq!(
        report.name.as_deref(),
        Some("Referer fetched by the server")
    );
    assert!(report.sends_requests && report.uses_collaborator);
    assert_eq!(report.reports, 2);

    let report = bcheck::check(&fixture("valid", "insertion-point.bcheck"));
    assert_eq!(
        report.given.as_deref(),
        Some("query or body insertion point")
    );
}

#[test]
fn a_script_over_the_size_limit_is_not_parsed() {
    let script = "#".repeat((1 << 20) + 1);
    let report = bcheck::check(&script);
    assert!(!report.valid);
    assert_eq!(report.errors.len(), 1);
    assert_eq!((report.errors[0].line, report.errors[0].column), (1, 1));
    assert!(report.errors[0].message.contains("1 MiB"));
}

#[test]
fn many_errors_on_one_line_are_capped_and_cheap() {
    let headers = vec!["{a}:{a}"; 50_000].join(",");
    let script = format!(
        "metadata:\n    language: v2-beta\n    name: \"x\"\n\ngiven request then\n    send request:\n        headers: {headers}\n    report issue:\n        severity: low\n        confidence: firm\n"
    );
    let started = std::time::Instant::now();
    let report = bcheck::check(&script);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(report.errors.len(), 1000);
    assert_eq!((report.errors[0].line, report.errors[0].column), (7, 19));
    let last = report.errors.last().expect("last");
    assert!(
        last.message.contains("99001 more errors"),
        "{}",
        last.message
    );
}

#[test]
fn the_error_summary_lists_the_first_errors() {
    let report = bcheck::check(&fixture("invalid", "function-name-variable.bcheck"));
    let summary = report.error_summary(1).expect("errors");
    assert!(
        summary.starts_with(&format!("{} BCheck error", report.errors.len())),
        "{summary}"
    );
    assert!(summary.contains("line 8, column 5"), "{summary}");
    assert!(
        bcheck::check(&fixture("valid", "v1-request.bcheck"))
            .error_summary(5)
            .is_none()
    );
}
