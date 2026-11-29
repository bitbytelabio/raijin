//! `PortSwigger`'s `BCheck` library must pass: `raijin data update bchecks` downloads it to
//! `~/.raijin/data/bchecks`, or point `RAIJIN_BCHECK_CORPUS` at a checkout.

use std::path::{Path, PathBuf};

/// Files `PortSwigger`'s `BCheckChecker` rejects too: (path relative to the corpus, its message).
const ALLOWED: &[(&str, &str)] = &[];

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "bcheck") {
                out.push(path);
            }
        }
    }
}

#[test]
#[ignore = "needs PortSwigger's BChecks: raijin data update bchecks"]
fn portswigger_bchecks_pass() {
    let root = std::env::var_os("RAIJIN_BCHECK_CORPUS").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".raijin/data/bchecks"),
        PathBuf::from,
    );
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    assert!(
        files.len() >= 200,
        "{} holds {} BChecks",
        root.display(),
        files.len()
    );

    let mut failures = Vec::new();
    let mut warnings: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for path in &files {
        let relative = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        if ALLOWED.iter().any(|(p, _)| *p == relative) {
            continue;
        }
        let text = std::fs::read_to_string(path).expect("BCheck text");
        let report = bcheck::check(&text);
        if !report.valid {
            failures.push(format!("{relative}: {:?}", report.errors));
        }
        for warning in report.warnings {
            *warnings.entry(warning.message).or_default() += 1;
        }
    }
    println!(
        "{} BChecks checked, {} with errors",
        files.len(),
        failures.len()
    );
    for (message, count) in &warnings {
        println!("warning x{count}: {message}");
    }
    for failure in &failures {
        println!("{failure}");
    }
    assert!(
        failures.is_empty(),
        "{} of {} BChecks fail",
        failures.len(),
        files.len()
    );
}
