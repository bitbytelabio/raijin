//! What scripts, pages and source maps declare, recorded as artifacts, declarations, chunk and
//! source-map fetches still to make, and the edges between them.

use anyhow::Result;
use jsmap::{ChunkBase, FindingKind, HtmlReport, Lang, LinkKind, MapReport, ScriptReport, Sink};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use super::capture::Capture;
use super::ingest::{split_url, url_key};
use super::store::{self, now_ms};
use super::{SyncReport, secrets, template};

/// Declarations kept per script.
const MAX_DECLARATIONS: usize = 5000;
/// Snippet length kept per declaration.
const SNIPPET_CHARS: usize = 160;

/// Analyzes the body of `cap` once per content hash. True when it was read as a script (its
/// secrets were scanned with the literal filter, so the HTTP scan skips the body).
pub fn analyze(
    conn: &Connection,
    cap: &Capture,
    body: &[u8],
    report: &mut SyncReport,
    notes: &mut Vec<String>,
) -> Result<bool> {
    let kind = body_kind(cap, body);
    let Some(kind) = kind else { return Ok(false) };
    let sha: Vec<u8> = cap
        .response_sha256
        .map_or_else(|| Sha256::digest(body).to_vec(), |s| s.to_vec());
    let url = url_key(&cap.url).to_owned();
    let Ok(base) = url::Url::parse(&url) else {
        return Ok(false);
    };
    // Relative URLs resolve against the origin, so the same content on another origin
    // declares other endpoints and is analyzed again.
    let origin = base.origin().ascii_serialization();
    let done: bool = conn
        .query_row(
            "SELECT 1 FROM analyzed WHERE sha256=?1 AND origin=?2",
            params![sha, origin],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if done {
        // The same content at another URL of this origin still gets its artifact.
        store::artifact_id(conn, kind, &url, Some(&sha))?;
        return Ok(kind == "script");
    }
    let fallback = match kind {
        "script" => {
            let text = String::from_utf8_lossy(body);
            let artifact = store::artifact_id(conn, "script", &url, Some(&sha))?;
            link_referrer(conn, &url, artifact)?;
            let script = jsmap::analyze_script(&text, Lang::from_path(base.path()));
            let map = script_map(conn, cap, &text, &base, artifact, report, notes)?;
            record_script(
                conn,
                artifact,
                &base,
                &text,
                &script,
                map.as_ref(),
                0,
                report,
            )?;
            let place = secrets::Place {
                obs_id: None,
                artifact_id: Some(artifact),
                part: "script",
            };
            secrets::scan_script(
                conn,
                &text,
                &script.literals,
                &script.comments,
                script.parse.fallback,
                &place,
                notes,
            )?;
            report.analyzed.scripts += 1;
            script.parse.fallback
        }
        "source_map" => {
            match jsmap::parse_source_map(body) {
                Some(map) => {
                    let referrer = pending_referrer(conn, &url)?;
                    record_map(conn, &url, &sha, &base, &map, referrer, report, notes)?;
                }
                None => notes.push(format!("{url}: not a source map")),
            }
            false
        }
        _ => {
            let text = String::from_utf8_lossy(body);
            let artifact = store::artifact_id(conn, "page", &url, Some(&sha))?;
            let html = jsmap::analyze_html(&text);
            record_page(conn, artifact, &base, &html, report)?;
            report.analyzed.pages += 1;
            false
        }
    };
    conn.execute(
        "INSERT OR IGNORE INTO analyzed(sha256, origin, kind, fallback) VALUES(?1, ?2, ?3, ?4)",
        params![sha, origin, kind, fallback],
    )?;
    Ok(kind == "script")
}

/// `script`, `source_map`, `page`, or None for anything else (JSON, images, ...).
fn body_kind(cap: &Capture, body: &[u8]) -> Option<&'static str> {
    if memchr::memchr(0, &body[..body.len().min(4096)]).is_some() {
        return None;
    }
    let path = cap
        .url
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ct = cap
        .content_type
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mime = cap.mime.as_deref().unwrap_or_default();
    let head = String::from_utf8_lossy(&body[..body.len().min(64)]);
    let head = head.trim_start();
    if super::has_ext(&path, &["map"])
        || head.starts_with(")]}'")
        || (head.starts_with('{') && head.contains("\"version\":3"))
    {
        return Some("source_map");
    }
    if mime.eq_ignore_ascii_case("SCRIPT")
        || ct.contains("javascript")
        || ct.contains("ecmascript")
        || super::has_ext(&path, &["js", "mjs", "cjs"])
    {
        return Some("script");
    }
    if cap.is_html() {
        return Some("page");
    }
    None
}

/// A newly seen script or map that a page or script asked for: the `loads` / `maps` edge.
fn link_referrer(conn: &Connection, url: &str, artifact: i64) -> Result<()> {
    if let Some(referrer) = pending_referrer(conn, url)? {
        let kind: String =
            conn.query_row("SELECT kind FROM artifact WHERE id=?1", [referrer], |r| {
                r.get(0)
            })?;
        let edge = if kind == "page" { "loads" } else { "imports" };
        store::edge(conn, edge, ("artifact", referrer), ("artifact", artifact))?;
    }
    Ok(())
}

fn pending_referrer(conn: &Connection, url: &str) -> Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT referrer_artifact_id FROM pending_fetch WHERE url=?1",
            [url],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten())
}

/// Whether `url` already has a response in the graph.
fn observed(conn: &Connection, url: &str) -> Result<bool> {
    let Some((origin, path)) = split_url(url) else {
        return Ok(true);
    };
    Ok(conn
        .query_row(
            "SELECT 1 FROM observation o JOIN path p ON p.id=o.path_id JOIN host h ON h.id=p.host_id
             WHERE h.origin=?1 AND p.raw=?2 AND o.status IS NOT NULL LIMIT 1",
            params![origin, template::normalize(&path)],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Queues `url` for `graph_fetch` unless it was already requested.
fn queue(conn: &Connection, url: &str, kind: &str, referrer: i64) -> Result<()> {
    let url = url_key(url);
    if observed(conn, url)? {
        return Ok(());
    }
    conn.execute(
        "INSERT OR IGNORE INTO pending_fetch(url, kind, referrer_artifact_id, state) VALUES(?1, ?2, ?3, 'pending')",
        params![url, kind, referrer],
    )?;
    Ok(())
}

/// The script's source map: an inline one parsed now, an external one queued (or linked when the
/// graph has it).
fn script_map(
    conn: &Connection,
    cap: &Capture,
    text: &str,
    base: &url::Url,
    artifact: i64,
    report: &mut SyncReport,
    notes: &mut Vec<String>,
) -> Result<Option<MapReport>> {
    let headers = cap.response_headers();
    let Some(reference) = jsmap::source_map_reference(text, &headers) else {
        return Ok(None);
    };
    if let Some(bytes) = jsmap::inline_source_map(&reference) {
        let Some(map) = jsmap::parse_source_map(&bytes) else {
            return Ok(None);
        };
        let map_url = format!("{}#inline-map", url_key(base.as_str()));
        let sha = Sha256::digest(&bytes).to_vec();
        record_map(
            conn,
            &map_url,
            &sha,
            base,
            &map,
            Some(artifact),
            report,
            notes,
        )?;
        return Ok(Some(map));
    }
    let Ok(map_url) = base.join(&reference) else {
        return Ok(None);
    };
    if !matches!(map_url.scheme(), "http" | "https") {
        return Ok(None);
    }
    let existing: Option<i64> = conn
        .query_row(
            "SELECT id FROM artifact WHERE kind='source_map' AND url=?1 LIMIT 1",
            [url_key(map_url.as_str())],
            |r| r.get(0),
        )
        .optional()?;
    match existing {
        Some(map) => store::edge(conn, "maps", ("artifact", artifact), ("artifact", map))?,
        None => queue(conn, map_url.as_str(), "source_map", artifact)?,
    }
    Ok(None)
}

/// Origin and path of a declared URL, resolved against the script or page at `base`. Relative
/// paths are joined as text (a template's `{id}` must stay as written); `relative` allows them.
pub fn resolve(base: &url::Url, value: &str, relative: bool) -> Option<(String, String)> {
    let lower = value.to_ascii_lowercase();
    for scheme in ["https", "http", "wss", "ws"] {
        if let Some(rest) = lower
            .strip_prefix(scheme)
            .and_then(|r| r.strip_prefix("://"))
        {
            let cut = value.len() - rest.len();
            let rest = &value[cut..];
            let (authority, path) = rest
                .find('/')
                .map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
            if authority.is_empty() || authority.contains(['{', '}', '@']) {
                return None;
            }
            let mut authority = authority.to_ascii_lowercase();
            let default = if matches!(scheme, "https" | "wss") {
                ":443"
            } else {
                ":80"
            };
            if authority.ends_with(default) {
                authority.truncate(authority.len() - default.len());
            }
            return Some((format!("{scheme}://{authority}"), path.to_owned()));
        }
    }
    if let Some(rest) = value.strip_prefix("//") {
        return resolve(base, &format!("{}://{rest}", base.scheme()), relative);
    }
    let origin = base.origin().ascii_serialization();
    if value.starts_with('/') {
        return Some((origin, value.to_owned()));
    }
    if !relative || value.contains(':') || value.starts_with('{') {
        return None;
    }
    let dir = &base.path()[..=base.path().rfind('/').unwrap_or(0)];
    let mut segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in value.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    Some((origin, format!("/{}", segments.join("/"))))
}

fn snippet(text: &str, start: u32) -> String {
    let start = usize::try_from(start).unwrap_or(0).min(text.len());
    let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
    let from = if start - line_start > 40 {
        start - 40
    } else {
        line_start
    };
    let mut from = from;
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let line: String = text[from..]
        .chars()
        .take_while(|c| *c != '\n')
        .take(SNIPPET_CHARS)
        .collect();
    line.trim().to_owned()
}

/// Upserts the declaration of `(origin, path)` and its params; returns the template id.
#[allow(clippy::too_many_arguments)]
fn declare(
    conn: &Connection,
    origin: &str,
    path: &str,
    kind: &str,
    artifact: i64,
    method: Option<&str>,
    sink: &str,
    confidence: &str,
    position: (u32, u32),
    original: Option<(i64, u32)>,
    snippet: &str,
    prefix_unknown: bool,
    params_: &[(&str, &str)],
    report: &mut SyncReport,
) -> Result<i64> {
    let host = store::host_id(conn, origin)?;
    let template = store::template_id(conn, host, path, kind, now_ms())?;
    conn.execute(
        "INSERT OR IGNORE INTO declaration(artifact_id, template_id, method, sink, confidence, line, col,
         orig_artifact_id, orig_line, snippet, prefix_unknown) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            artifact,
            template,
            method,
            sink,
            confidence,
            position.0,
            position.1,
            original.map(|o| o.0),
            original.map(|o| o.1),
            snippet,
            prefix_unknown
        ],
    )?;
    let decl: i64 = conn.query_row(
        "SELECT id FROM declaration WHERE artifact_id=?1 AND template_id=?2 AND method IS ?3 AND line=?4 AND col=?5",
        params![artifact, template, method, position.0, position.1],
        |r| r.get(0),
    )?;
    let mut insert = conn.prepare_cached(
        "INSERT OR IGNORE INTO decl_param(decl_id, location, name) VALUES(?1, ?2, ?3)",
    )?;
    for (location, name) in params_ {
        insert.execute(params![decl, location, name])?;
    }
    report.touched.insert(host);
    Ok(template)
}

/// Records a script's findings, GraphQL operations and chunks (lines shifted by `line_offset` for
/// an inline script).
#[allow(clippy::too_many_arguments)]
fn record_script(
    conn: &Connection,
    artifact: i64,
    base: &url::Url,
    text: &str,
    script: &ScriptReport,
    map: Option<&MapReport>,
    line_offset: u32,
    report: &mut SyncReport,
) -> Result<()> {
    for f in script.findings.iter().take(MAX_DECLARATIONS) {
        let relative = f.sink != Sink::String;
        let resolved = if f.kind == FindingKind::ClientRoute {
            Some((base.origin().ascii_serialization(), f.value.clone()))
        } else {
            resolve(base, &f.value, relative)
        };
        let Some((origin, path)) = resolved else {
            continue;
        };
        let path = template::normalize(&path);
        // A path of only unknown parts (`/{id}`) names no endpoint.
        if path != "/"
            && path
                .split('/')
                .filter(|s| !s.is_empty())
                .all(|s| s.starts_with('{') && s.ends_with('}'))
        {
            continue;
        }
        let kind = if f.kind == FindingKind::ClientRoute {
            "client_route"
        } else {
            template::path_kind(&path, false)
        };
        let original = map
            .and_then(|m| m.original(f.line, f.col))
            .and_then(|(source, line, _)| {
                let url = format!("{}#{source}", map_url_of(base));
                conn.query_row(
                    "SELECT id FROM artifact WHERE kind='source_file' AND url=?1 LIMIT 1",
                    [url],
                    |r| r.get(0),
                )
                .ok()
                .map(|id: i64| (id, line))
            });
        let body_location = f.body_kind.map_or("body", jsmap::BodyKind::as_str);
        let mut decl_params: Vec<(&str, &str)> = Vec::new();
        decl_params.extend(f.query.iter().map(|q| ("query", q.as_str())));
        decl_params.extend(f.headers.iter().map(|h| ("header", h.as_str())));
        decl_params.extend(f.body.iter().map(|b| (body_location, b.as_str())));
        declare(
            conn,
            &origin,
            &path,
            kind,
            artifact,
            f.method.as_deref(),
            f.sink.as_str(),
            f.confidence.as_str(),
            (f.line + line_offset, f.col),
            original,
            &snippet(text, f.start),
            f.prefix_unknown,
            &decl_params,
            report,
        )?;
    }
    let origin = base.origin().ascii_serialization();
    for op in &script.graphql {
        let path = format!(
            "{} {}",
            op.op_type,
            op.name.as_deref().unwrap_or("anonymous")
        );
        let vars: Vec<(&str, &str)> = op
            .variables
            .iter()
            .map(|(n, _)| ("graphql_var", n.as_str()))
            .collect();
        let snippet = op
            .persisted_hash
            .as_ref()
            .map_or_else(|| op.fields.join(", "), |h| format!("sha256Hash {h}"));
        declare(
            conn,
            &origin,
            &path,
            "graphql_op",
            artifact,
            Some("POST"),
            "graphql",
            "high",
            (op.line + line_offset, op.col),
            None,
            &snippet,
            false,
            &vars,
            report,
        )?;
    }
    for chunk in &script.chunks {
        if let Some(url) = chunk_url(base, &chunk.path, &chunk.base) {
            queue(conn, &url, "chunk", artifact)?;
        }
    }
    Ok(())
}

/// Where a script's map artifacts are keyed: the script URL's own inline map.
fn map_url_of(base: &url::Url) -> String {
    format!("{}#inline-map", url_key(base.as_str()))
}

/// Absolute URL of a chunk.
fn chunk_url(base: &url::Url, path: &str, chunk_base: &ChunkBase) -> Option<String> {
    let origin = base.origin().ascii_serialization();
    let joined = match chunk_base {
        ChunkBase::Script => base.join(path).ok()?.to_string(),
        ChunkBase::OriginRoot => format!("{origin}/{}", path.trim_start_matches('/')),
        ChunkBase::NextRoot => format!("{origin}/_next/{}", path.trim_start_matches('/')),
        ChunkBase::PublicPath(p)
            if p.starts_with("http://") || p.starts_with("https://") || p.starts_with("//") =>
        {
            base.join(p).ok()?.join(path).ok()?.to_string()
        }
        ChunkBase::PublicPath(p) => {
            let p = format!("/{}/", p.trim_matches('/'));
            let p = if p == "//" { "/".to_owned() } else { p };
            format!("{origin}{p}{}", path.trim_start_matches('/'))
        }
    };
    Some(joined)
}

/// Records a source map and the scripts among its original sources.
#[allow(clippy::too_many_arguments)]
fn record_map(
    conn: &Connection,
    map_url: &str,
    sha: &[u8],
    base: &url::Url,
    map: &MapReport,
    referrer: Option<i64>,
    report: &mut SyncReport,
    notes: &mut Vec<String>,
) -> Result<()> {
    let map_artifact = store::artifact_id(conn, "source_map", map_url, Some(sha))?;
    if let Some(script) = referrer {
        store::edge(
            conn,
            "maps",
            ("artifact", script),
            ("artifact", map_artifact),
        )?;
    }
    for source in &map.sources {
        let Some(content) = &source.content else {
            continue;
        };
        let url = format!("{map_url}#{}", source.name);
        let sha = Sha256::digest(content.as_bytes()).to_vec();
        let file = store::artifact_id(conn, "source_file", &url, Some(&sha))?;
        store::edge(
            conn,
            "contains",
            ("artifact", map_artifact),
            ("artifact", file),
        )?;
        if source.name.contains("node_modules/") || !Lang::is_script_path(&source.name) {
            continue;
        }
        let script = jsmap::analyze_script(content, Lang::from_path(&source.name));
        record_script(conn, file, base, content, &script, None, 0, report)?;
        let place = secrets::Place {
            obs_id: None,
            artifact_id: Some(file),
            part: "source_file",
        };
        secrets::scan_script(
            conn,
            content,
            &script.literals,
            &script.comments,
            script.parse.fallback,
            &place,
            notes,
        )?;
    }
    report.analyzed.source_maps += 1;
    Ok(())
}

/// Records a page's links, forms, scripts and inline scripts.
fn record_page(
    conn: &Connection,
    artifact: i64,
    base: &url::Url,
    html: &HtmlReport,
    report: &mut SyncReport,
) -> Result<()> {
    for link in &html.links {
        let target = if link.url.is_empty() {
            Some(base.clone())
        } else {
            base.join(&link.url).ok()
        };
        let Some(target) = target.filter(|t| matches!(t.scheme(), "http" | "https")) else {
            continue;
        };
        if link.kind == LinkKind::Script {
            let url = url_key(target.as_str()).to_owned();
            let script: Option<i64> = conn
                .query_row(
                    "SELECT id FROM artifact WHERE kind='script' AND url=?1 LIMIT 1",
                    [&url],
                    |r| r.get(0),
                )
                .optional()?;
            match script {
                Some(script) => {
                    store::edge(conn, "loads", ("artifact", artifact), ("artifact", script))?;
                }
                None => queue(conn, &url, "chunk", artifact)?,
            }
        }
        let origin = target.origin().ascii_serialization();
        let path = template::normalize(target.path());
        let (sink, confidence) = match link.kind {
            LinkKind::Href => ("href", "medium"),
            LinkKind::Src => ("src", "medium"),
            LinkKind::Script => ("script_src", "high"),
            LinkKind::FormAction => ("form_action", "high"),
            LinkKind::Iframe => ("iframe", "medium"),
            LinkKind::LinkRel => ("link_rel", "low"),
        };
        let method = link
            .method
            .as_deref()
            .map_or_else(|| "GET".to_owned(), str::to_ascii_uppercase);
        let mut decl_params: Vec<(&str, &str)> = Vec::new();
        let query: Vec<String> = target.query_pairs().map(|(k, _)| k.into_owned()).collect();
        decl_params.extend(query.iter().map(|q| ("query", q.as_str())));
        let input_location = if method == "GET" { "query" } else { "form" };
        decl_params.extend(link.inputs.iter().map(|i| (input_location, i.as_str())));
        declare(
            conn,
            &origin,
            &path,
            template::path_kind(&path, link.kind != LinkKind::FormAction),
            artifact,
            Some(&method),
            sink,
            confidence,
            (link.line, 1),
            None,
            &link.url,
            false,
            &decl_params,
            report,
        )?;
    }
    for (text, line) in &html.inline_scripts {
        let script = jsmap::analyze_script(text, Lang::Js);
        record_script(
            conn,
            artifact,
            base,
            text,
            &script,
            None,
            line.saturating_sub(1),
            report,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_urls_resolve_against_the_script() {
        let base = url::Url::parse("https://app.example.com/static/js/main.js").expect("url");
        assert_eq!(
            resolve(&base, "/api/users/{id}", false),
            Some((
                "https://app.example.com".to_owned(),
                "/api/users/{id}".to_owned()
            ))
        );
        assert_eq!(
            resolve(&base, "HTTPS://Api.Example.com:443/v1", false),
            Some(("https://api.example.com".to_owned(), "/v1".to_owned()))
        );
        assert_eq!(
            resolve(&base, "//cdn.example.com/x", false),
            Some(("https://cdn.example.com".to_owned(), "/x".to_owned()))
        );
        assert_eq!(
            resolve(&base, "../data/{id}.json", true),
            Some((
                "https://app.example.com".to_owned(),
                "/static/data/{id}.json".to_owned()
            ))
        );
        assert_eq!(resolve(&base, "users", false), None);
        assert_eq!(resolve(&base, "{url}", true), None);
        assert_eq!(resolve(&base, "https://{host}/x", false), None);
    }

    #[test]
    fn the_same_script_on_another_origin_declares_its_endpoints_there() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = store::Store::open(&dir.path().join("g.sqlite")).expect("store");
        let body = b"fetch('/api/orders', {method: 'POST'});";
        let mut report = SyncReport::default();
        let mut notes = Vec::new();
        for origin in ["http://127.0.0.1:3000", "http://192.168.1.7:3000"] {
            let cap = Capture {
                origin_ref: "t:1".to_owned(),
                source: crate::graph::capture::Source::Offline,
                tool: "PROXY".to_owned(),
                time_ms: Some(1),
                url: format!("{origin}/main.js"),
                method: "GET".to_owned(),
                request: Vec::new(),
                status: Some(200),
                mime: Some("SCRIPT".to_owned()),
                content_type: Some("application/javascript".to_owned()),
                response_head: None,
                response_body: Some(body.to_vec()),
                response_sha256: None,
                response_len: None,
            };
            analyze(&store.conn, &cap, body, &mut report, &mut notes).expect("analyze");
        }
        let hosts: Vec<String> = store
            .conn
            .prepare(
                "SELECT h.origin FROM declaration d JOIN template t ON t.id=d.template_id \
                 JOIN host h ON h.id=t.host_id WHERE t.path='/api/orders' ORDER BY h.origin",
            )
            .expect("prepare")
            .query_map([], |r| r.get(0))
            .expect("query")
            .collect::<rusqlite::Result<_>>()
            .expect("rows");
        assert_eq!(hosts, ["http://127.0.0.1:3000", "http://192.168.1.7:3000"]);
        assert_eq!(report.analyzed.scripts, 2);
    }

    #[test]
    fn chunk_urls() {
        let base = url::Url::parse("https://a.example/static/js/main.js").expect("url");
        assert_eq!(
            chunk_url(
                &base,
                "static/js/1.js",
                &ChunkBase::PublicPath("/".to_owned())
            )
            .as_deref(),
            Some("https://a.example/static/js/1.js")
        );
        assert_eq!(
            chunk_url(&base, "1.js", &ChunkBase::Script).as_deref(),
            Some("https://a.example/static/js/1.js")
        );
        assert_eq!(
            chunk_url(&base, "static/chunks/a.js", &ChunkBase::NextRoot).as_deref(),
            Some("https://a.example/_next/static/chunks/a.js")
        );
        assert_eq!(
            chunk_url(&base, "assets/x.js", &ChunkBase::OriginRoot).as_deref(),
            Some("https://a.example/assets/x.js")
        );
    }
}
