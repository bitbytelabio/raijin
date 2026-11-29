//! Adding captures to the graph: hosts, paths, observations, params, identities and Referer edges,
//! then the analysis, secret and value-flow hooks.

use anyhow::Result;
use rusqlite::{Connection, params};

use super::capture::{Capture, Source};
use super::params::{Param, classify, request_params};
use super::store::{self, Store};
use super::{SyncReport, analyze, flows, identity, secrets, template};

/// Captures per transaction.
pub const BATCH: usize = 200;

/// `(origin, path)` of an absolute http(s) URL; the origin drops default ports.
pub fn split_url(url: &str) -> Option<(String, String)> {
    let parsed = url::Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    Some((
        parsed.origin().ascii_serialization(),
        parsed.path().to_owned(),
    ))
}

/// The URL without its fragment, as pending fetches and artifacts key it.
pub fn url_key(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// Ingests `captures` in one transaction, then recomputes the touched hosts' templates.
pub fn ingest_batch(
    store: &mut Store,
    captures: &[Capture],
    report: &mut SyncReport,
) -> Result<()> {
    let tx = store.conn.transaction()?;
    for cap in captures {
        ingest(&tx, cap, report)?;
    }
    for host in std::mem::take(&mut report.touched) {
        template::retemplate(&tx, host)?;
    }
    tx.commit()?;
    Ok(())
}

/// Adds one capture; a capture already in the graph (same request and response) is skipped.
pub fn ingest(conn: &Connection, cap: &Capture, report: &mut SyncReport) -> Result<Option<i64>> {
    let Some((origin, path)) = split_url(&cap.url) else {
        return Ok(None);
    };
    let raw = template::normalize(&path);
    let host = store::host_id(conn, &origin)?;
    let tool = cap.tool.to_ascii_uppercase();
    if store::find_path(conn, host, &raw)?.is_none() {
        if matches!(tool.as_str(), "SCANNER" | "INTRUDER") {
            report.attach_only_skipped += 1;
            return Ok(None);
        }
        if cap.status == Some(404) {
            report.misses += 1;
            return Ok(None);
        }
    }
    let path_id = store::path_id(conn, host, &raw)?;
    report.touched.insert(host);
    if cap.source == Source::Sitemap && cap.status.is_none() {
        report.ingested.sitemap += 1;
        conn.execute(
            "INSERT OR IGNORE INTO edge(kind, src_kind, src_id, dst_kind, dst_id) VALUES('sitemap', 'path', ?1, 'path', ?1)",
            [path_id],
        )?;
        return Ok(None);
    }
    let request_headers = cap.request_headers();
    let (fingerprint, kind) = identity::fingerprint(&request_headers);
    conn.execute(
        "INSERT OR IGNORE INTO identity(fingerprint, kind, first_seen_ms) VALUES(?1, ?2, ?3)",
        params![fingerprint, kind, cap.time_ms],
    )?;
    let identity_id: i64 = conn.query_row(
        "SELECT id FROM identity WHERE fingerprint=?1",
        [&fingerprint],
        |r| r.get(0),
    )?;
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO observation(obs_key, path_id, method, status, tool, source, identity_id, time_ms, mime,
         response_len, origin_ref) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            cap.obs_key().as_slice(),
            path_id,
            cap.method,
            cap.status,
            tool,
            cap.source.as_str(),
            identity_id,
            cap.time_ms,
            cap.mime,
            cap.response_len.and_then(|l| i64::try_from(l).ok()),
            cap.origin_ref
        ],
    )?;
    if inserted == 0 {
        return Ok(None);
    }
    let obs_id = conn.last_insert_rowid();
    match cap.source {
        Source::Proxy => report.ingested.proxy += 1,
        Source::Live => report.ingested.live += 1,
        Source::Sitemap => report.ingested.sitemap += 1,
        Source::Offline | Source::Archive => report.ingested.offline += 1,
        Source::Fetch => report.ingested.fetch += 1,
    }
    let params = request_params(&cap.request, &cap.url);
    {
        let mut insert = conn.prepare_cached(
            "INSERT OR IGNORE INTO obs_param(obs_id, location, name, type) VALUES(?1, ?2, ?3, ?4)",
        )?;
        for p in &params {
            insert.execute(params![obs_id, p.location, p.name, classify(&p.value)])?;
        }
    }
    link_referer(conn, &request_headers, path_id)?;
    conn.execute(
        "UPDATE pending_fetch SET state='fetched', status=?1 WHERE url=?2",
        params![cap.status, url_key(&cap.url)],
    )?;
    analyze_and_scan(conn, cap, obs_id, &params, report)?;
    Ok(Some(obs_id))
}

/// The `refers` edge from the page a request's Referer names, when the graph has that page.
fn link_referer(
    conn: &Connection,
    request_headers: &[(String, String)],
    path_id: i64,
) -> Result<()> {
    if let Some(referer) = request_headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("referer"))
        .map(|(_, v)| v)
        && let Some((ref_origin, ref_path)) = split_url(referer)
        && let Some(ref_host) = conn
            .query_row("SELECT id FROM host WHERE origin=?1", [&ref_origin], |r| {
                r.get::<_, i64>(0)
            })
            .ok()
        && let Some((ref_path_id, _)) =
            store::find_path(conn, ref_host, &template::normalize(&ref_path))?
        && ref_path_id != path_id
    {
        store::edge(conn, "refers", ("path", ref_path_id), ("path", path_id))?;
    }
    Ok(())
}

/// The body's analysis, the secret scan of both messages and the value flows of a new observation.
fn analyze_and_scan(
    conn: &Connection,
    cap: &Capture,
    obs_id: i64,
    params: &[Param],
    report: &mut SyncReport,
) -> Result<()> {
    let mut notes = Vec::new();
    let analyzed_script = match (&cap.response_body, cap.status) {
        (Some(body), Some(200..=299)) if !body.is_empty() => {
            analyze::analyze(conn, cap, body, report, &mut notes)?
        }
        _ => false,
    };
    // Requests and response heads always; bodies of scripts were scanned with their literals.
    let place = |part| secrets::Place {
        obs_id: Some(obs_id),
        artifact_id: None,
        part,
    };
    let head_len = crate::history::split_message(&cap.request).0.len();
    secrets::scan_message(conn, &cap.request, head_len, &place("request"), &mut notes)?;
    if let Some(head) = &cap.response_head {
        let mut message = head.clone();
        if !analyzed_script && let Some(body) = &cap.response_body {
            message.extend_from_slice(body);
        }
        secrets::scan_message(conn, &message, head.len(), &place("response"), &mut notes)?;
    }
    flows::record(conn, cap, obs_id, params)?;
    for note in notes {
        report.note(note);
    }
    Ok(())
}
