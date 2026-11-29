//! Offline sync: a project's `.burp` Proxy history and Raijin archive, reread when a file changed
//! (the observation key makes a reread add nothing twice).

use std::path::Path;
use std::time::{Instant, UNIX_EPOCH};

use anyhow::Result;

use super::SyncReport;
use super::capture::Capture;
use super::ingest::{BATCH, ingest_batch};
use super::store::Store;
use crate::config::Target;
use crate::history::source::{self, Kinds, Load};
use crate::history::{Filters, Selection};

/// Raised inside a file read to stop at the deadline.
#[derive(Debug)]
struct Deadline;

impl std::fmt::Display for Deadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sync deadline reached")
    }
}

impl std::error::Error for Deadline {}

/// `size:mtime_ms` of a file, or None when it is missing.
fn stamp(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    Some(format!("{}:{mtime}", meta.len()))
}

/// Reads every changed file of `project` into the graph until `deadline`.
pub fn sync_offline(
    target: &Target,
    project: &str,
    store: &mut Store,
    deadline: Instant,
    report: &mut SyncReport,
) -> Result<()> {
    let selection = Selection {
        project: vec![project.to_owned()],
        file: Vec::new(),
    };
    let sources = source::discover(target, &selection)?;
    for src in sources {
        let files = [
            (
                src.burp.clone(),
                Kinds {
                    proxy: true,
                    archive: false,
                },
            ),
            (
                src.archive.as_ref().map(|d| d.join(source::EXCHANGES_FILE)),
                Kinds {
                    proxy: false,
                    archive: true,
                },
            ),
        ];
        for (file, kinds) in files {
            let Some(file) = file else { continue };
            let Some(now) = stamp(&file) else { continue };
            let key = format!("file:{}", file.display());
            if store.meta(&key)?.as_deref() == Some(now.as_str()) {
                continue;
            }
            if Instant::now() >= deadline {
                report.behind = true;
                return Ok(());
            }
            let mut batch: Vec<Capture> = Vec::with_capacity(BATCH);
            let mut notes = Vec::new();
            let load = Load {
                request: true,
                response: true,
            };
            let read = source::for_each_exchange(
                &src,
                &Filters::default(),
                kinds,
                load,
                &mut notes,
                |ex| {
                    if let Some(capture) = Capture::from_exchange(&ex) {
                        batch.push(capture);
                    }
                    if batch.len() >= BATCH {
                        ingest_batch(store, &batch, report)?;
                        batch.clear();
                        if Instant::now() >= deadline {
                            return Err(anyhow::Error::new(Deadline));
                        }
                    }
                    Ok(())
                },
            );
            for note in notes {
                report.note(note);
            }
            match read {
                Ok(()) => {
                    ingest_batch(store, &batch, report)?;
                    store.set_meta(&key, &now)?;
                }
                Err(e) if is_deadline(&e) => {
                    report.behind = true;
                    return Ok(());
                }
                Err(e) => report.note(format!("{}: {e:#}", file.display())),
            }
        }
    }
    Ok(())
}

/// Whether `e` is the deadline stop (bproj wraps a visitor error in its own text).
fn is_deadline(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Deadline>().is_some() || format!("{e:#}").contains("sync deadline reached")
}
