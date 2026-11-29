//! The `graph_*` tools: project resolution, the catch-up sync (live through `traffic_feed`,
//! offline from the project's files), `graph_fetch` through `traffic_fetch`, and the queries.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rmcp::model::{CallToolResult, JsonObject};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Core, LocalTool, local_args, result_value, text};
use crate::burp::instance;
use crate::config::Target;
use crate::graph::capture::{Capture, FeedItem, Source};
use crate::graph::ingest::ingest_batch;
use crate::graph::query::{self, Refused};
use crate::graph::store::Store;
use crate::graph::{self, FetchKind, SyncReport};
use crate::mcp::api::Endpoint;
use crate::mcp::error::{self, Code, ToolError};

/// Where the graph's traffic comes from.
enum Mode {
    Live(Endpoint),
    Offline,
}

impl Mode {
    fn name(&self) -> &'static str {
        match self {
            Mode::Live(_) => "live",
            Mode::Offline => "offline",
        }
    }
}

/// The open graph of a project. A call takes the store out while it works, so a panicking call
/// drops it (rolling its transaction back) and the next call reopens the file.
struct SharedStore {
    path: PathBuf,
    slot: Mutex<Option<Store>>,
}

type Shared = Arc<SharedStore>;

/// One `traffic_feed` page.
#[derive(Debug, Deserialize)]
struct FeedPage {
    epoch: String,
    #[serde(default)]
    items: Vec<FeedItem>,
    next_cursor: u64,
    #[serde(default)]
    more: bool,
    #[serde(default)]
    missed: u64,
    total: Option<u64>,
}

/// Items per `traffic_feed` page.
const PAGE_LIMIT: u64 = 200;
/// URLs per `traffic_fetch` call (the extension's cap).
const FETCH_BATCH: usize = 25;

enum Call {
    Sync(graph::SyncParams),
    Summary(graph::SummaryParams),
    Endpoints(graph::EndpointsParams),
    Node(graph::NodeParams),
    Identity(graph::IdentityParams),
    Fetch(graph::FetchParams),
    Secrets(graph::SecretsParams),
    Flows(graph::FlowsParams),
    Diff(graph::DiffParams),
}

impl Call {
    fn project(&self) -> Option<&str> {
        match self {
            Call::Sync(p) => p.project.as_deref(),
            Call::Summary(p) => p.project.as_deref(),
            Call::Endpoints(p) => p.project.as_deref(),
            Call::Node(p) => p.project.as_deref(),
            Call::Identity(p) => p.project.as_deref(),
            Call::Fetch(p) => p.project.as_deref(),
            Call::Secrets(p) => p.project.as_deref(),
            Call::Flows(p) => p.project.as_deref(),
            Call::Diff(p) => p.project.as_deref(),
        }
    }
}

fn parse(
    local: &LocalTool,
    arguments: Option<JsonObject>,
) -> Result<(Call, Vec<String>), ToolError> {
    Ok(match local.name {
        "graph_sync" => local_args(local, arguments).map(|(p, n)| (Call::Sync(p), n))?,
        "graph_summary" => local_args(local, arguments).map(|(p, n)| (Call::Summary(p), n))?,
        "graph_endpoints" => local_args(local, arguments).map(|(p, n)| (Call::Endpoints(p), n))?,
        "graph_node" => local_args(local, arguments).map(|(p, n)| (Call::Node(p), n))?,
        "graph_identity" => local_args(local, arguments).map(|(p, n)| (Call::Identity(p), n))?,
        "graph_fetch" => local_args(local, arguments).map(|(p, n)| (Call::Fetch(p), n))?,
        "graph_secrets" => local_args(local, arguments).map(|(p, n)| (Call::Secrets(p), n))?,
        "graph_flows" => local_args(local, arguments).map(|(p, n)| (Call::Flows(p), n))?,
        _ => local_args(local, arguments).map(|(p, n)| (Call::Diff(p), n))?,
    })
}

/// The graph file is named after the project: only names `burp_up` accepts.
fn valid_project(name: &str) -> Result<(), ToolError> {
    crate::config::validate_project_name(name).map_err(|e| {
        ToolError::new(Code::InvalidArguments, format!("{e:#}"))
            .param("project")
            .got(json!(name))
    })
}

/// A query failure as the tool error the caller sees.
fn query_error(tool: &str, e: &anyhow::Error) -> ToolError {
    match e.downcast_ref::<Refused>() {
        Some(r) => {
            let code = if r.allowed.is_empty() {
                Code::InvalidArguments
            } else {
                Code::InvalidEnum
            };
            let mut err = ToolError::new(code, format!("{tool}: {}.", r.message));
            if let Some(param) = r.param {
                err = err.param(param);
            }
            if !r.allowed.is_empty() {
                err = err.allowed(r.allowed.iter().map(|a| json!(a)).collect());
            }
            err
        }
        None => ToolError::new(Code::ToolFailed, format!("{tool}: {e:#}")),
    }
}

/// Runs `f` on the store on a blocking thread.
async fn blocking<T: Send + 'static>(
    store: &Shared,
    f: impl FnOnce(&mut Store) -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || {
        let lock_error = || anyhow::anyhow!("graph store lock poisoned");
        let taken = store.slot.lock().map_err(|_| lock_error())?.take();
        let mut open = match taken {
            Some(open) => open,
            None => Store::open(&store.path)?,
        };
        let out = f(&mut open);
        *store.slot.lock().map_err(|_| lock_error())? = Some(open);
        out
    })
    .await
    .map_err(|e| anyhow::anyhow!("graph worker failed: {e}"))?
}

impl Core {
    pub(super) async fn graph(
        &self,
        local: &'static LocalTool,
        arguments: Option<JsonObject>,
    ) -> CallToolResult {
        match self.graph_inner(local, arguments).await {
            Ok(result) => result,
            Err(e) => e.into_result(),
        }
    }

    async fn graph_inner(
        &self,
        local: &'static LocalTool,
        arguments: Option<JsonObject>,
    ) -> Result<CallToolResult, ToolError> {
        let (call, mut notes) = parse(local, arguments)?;
        let (project, mode, project_note) = self.graph_project(call.project()).await?;
        notes.extend(project_note);
        let target = self.target_or_error()?.clone();
        let lock = {
            let mut locks = self.graph_locks.lock().map_err(|_| {
                ToolError::new(Code::Internal, "graph locks poisoned by an earlier panic")
            })?;
            Arc::clone(locks.entry(project.clone()).or_default())
        };
        let _guard = lock.lock().await;
        let file = target.graph_file(&project);
        let path = file.clone();
        let store = tokio::task::spawn_blocking(move || Store::open(&file))
            .await
            .map_err(|e| ToolError::new(Code::Internal, e.to_string()))?
            .map_err(|e| ToolError::new(Code::ToolFailed, format!("{}: {e:#}", local.name)))?;
        let schema_rebuilt = store.rebuilt;
        let store: Shared = Arc::new(SharedStore {
            path,
            slot: Mutex::new(Some(store)),
        });
        let (seconds, rebuild) = match &call {
            Call::Sync(p) => {
                let wanted = p.max_seconds.unwrap_or(graph::DEFAULT_SYNC_SECONDS);
                let used = wanted.clamp(1, graph::MAX_SYNC_SECONDS);
                if used != wanted {
                    notes.push(format!("max_seconds clamped to {used}"));
                }
                (used, p.rebuild)
            }
            _ => (graph::AUTO_SYNC_SECONDS, false),
        };
        if rebuild {
            blocking(&store, Store::rebuild)
                .await
                .map_err(|e| query_error(local.name, &e))?;
        }
        let mut report = self
            .graph_sync(
                &target,
                &project,
                &mode,
                &store,
                Duration::from_secs(seconds),
            )
            .await;
        if schema_rebuilt {
            report.note("graph rebuilt: schema changed");
        }
        if report.behind && !matches!(call, Call::Sync(_)) {
            report.note("call graph_sync to catch up");
        }
        let name = local.name;
        let value = match call {
            Call::Sync(_) => Ok(serde_json::to_value(&report).unwrap_or(Value::Null)),
            Call::Fetch(p) => self.graph_fetch(&mode, &store, p).await,
            Call::Summary(p) => blocking(&store, move |s| query::summary(&s.conn, &p)).await,
            Call::Endpoints(p) => blocking(&store, move |s| query::endpoints(&s.conn, &p)).await,
            Call::Node(p) => blocking(&store, move |s| query::node(&s.conn, &p)).await,
            Call::Identity(p) => blocking(&store, move |s| query::identity(&s.conn, &p)).await,
            Call::Secrets(p) => blocking(&store, move |s| query::secrets(&s.conn, &p)).await,
            Call::Flows(p) => blocking(&store, move |s| query::flows(&s.conn, &p)).await,
            Call::Diff(p) => blocking(&store, move |s| query::diff(&s.conn, &p)).await,
        }
        .map_err(|e| query_error(name, &e))?;
        let mut out = serde_json::Map::new();
        out.insert("project".to_owned(), json!(project));
        out.insert("mode".to_owned(), json!(mode.name()));
        match value {
            Value::Object(map) if name != "graph_sync" => {
                out.extend(map);
                out.insert(
                    "sync".to_owned(),
                    serde_json::to_value(&report).unwrap_or(Value::Null),
                );
            }
            other => {
                out.insert("sync".to_owned(), other);
            }
        }
        Ok(error::with_notes(text(&Value::Object(out)), &notes))
    }

    /// The project a graph call reads: the named one (live when its Burp runs), else the only
    /// running one, else the default project. In remote mode, the remote Raijin.
    async fn graph_project(
        &self,
        wanted: Option<&str>,
    ) -> Result<(String, Mode, Option<String>), ToolError> {
        if self.remote.is_some() {
            if self.target.is_none() {
                return Err(ToolError::new(
                    Code::ConfigError,
                    "graph needs a target folder (raijin init).",
                ));
            }
            let name = wanted.unwrap_or("remote");
            valid_project(name)?;
            let endpoint = self.endpoint(wanted).await?;
            return Ok((name.to_owned(), Mode::Live(endpoint), None));
        }
        let target = self.target_or_error()?;
        let statuses = instance::status_all(target)
            .await
            .map_err(|e| ToolError::new(Code::ToolFailed, format!("{e:#}")))?;
        let running: Vec<&instance::Status> = statuses
            .iter()
            .filter(|s| s.state == instance::State::Running && s.api_url.is_some())
            .collect();
        let live = |s: &instance::Status| {
            Mode::Live(Endpoint {
                url: s.api_url.clone().unwrap_or_default(),
                token: None,
            })
        };
        let (name, note) = match wanted {
            Some(wanted) => {
                if target.archive_dir(wanted).is_dir()
                    && !target.known_projects().iter().any(|k| k == wanted)
                {
                    (wanted.to_owned(), None)
                } else {
                    self.resolve_project(wanted)?
                }
            }
            None => match running.as_slice() {
                [only] => (only.project.clone(), None),
                _ => (
                    target
                        .project_or_default(None)
                        .map_err(|e| ToolError::new(Code::ConfigError, format!("{e:#}")))?,
                    None,
                ),
            },
        };
        valid_project(&name)?;
        let mode = running
            .iter()
            .find(|s| s.project == name)
            .map_or(Mode::Offline, |s| live(s));
        Ok((name, mode, note))
    }

    /// Catches the graph up until `budget` runs out.
    async fn graph_sync(
        &self,
        target: &Arc<Target>,
        project: &str,
        mode: &Mode,
        store: &Shared,
        budget: Duration,
    ) -> SyncReport {
        let started = Instant::now();
        let deadline = started + budget;
        let mut report = SyncReport {
            mode: mode.name(),
            ..SyncReport::default()
        };
        match mode {
            Mode::Live(endpoint) => {
                if let Err(e) = self
                    .graph_sync_live(endpoint, store, deadline, &mut report)
                    .await
                {
                    report.note(e);
                }
            }
            Mode::Offline => {
                let target = Arc::clone(target);
                let project = project.to_owned();
                let result = blocking(store, move |s| {
                    let mut report = SyncReport {
                        mode: "offline",
                        ..SyncReport::default()
                    };
                    graph::sync::sync_offline(&target, &project, s, deadline, &mut report)?;
                    Ok(report)
                })
                .await;
                match result {
                    Ok(r) => report = r,
                    Err(e) => report.note(format!("{e:#}")),
                }
            }
        }
        report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        report
    }

    async fn feed_page(
        &self,
        endpoint: &Endpoint,
        source: &str,
        cursor: u64,
    ) -> Result<FeedPage, String> {
        let mut args = JsonObject::new();
        args.insert("source".to_owned(), json!(source));
        args.insert("cursor".to_owned(), json!(cursor));
        args.insert("limit".to_owned(), json!(PAGE_LIMIT));
        args.insert("bodies".to_owned(), json!("analyzable"));
        let result = self
            .api
            .call(endpoint, "traffic_feed", Some(&args))
            .await
            .map_err(|e| format!("traffic_feed: {e}"))?;
        let value = result_value(&result);
        if result.is_error == Some(true) {
            let message = value
                .get("error")
                .and_then(Value::as_str)
                .map_or_else(|| value.to_string(), str::to_owned);
            return Err(format!(
                "traffic_feed failed ({message}); a Raijin extension older than this CLI has no traffic feed"
            ));
        }
        serde_json::from_value(value).map_err(|e| format!("traffic_feed: unreadable page: {e}"))
    }

    /// Proxy history from `proxy_next`, the site map once per extension load, then the other tools'
    /// traffic from `live_cursor`; each page ingested and its cursor saved before the next.
    async fn graph_sync_live(
        &self,
        endpoint: &Endpoint,
        store: &Shared,
        deadline: Instant,
        report: &mut SyncReport,
    ) -> Result<(), String> {
        let meta = |key: &'static str| {
            let store = Arc::clone(store);
            async move { blocking(&store, move |s| s.meta(key)).await.ok().flatten() }
        };
        let mut epoch: Option<String> = None;
        for source in ["proxy", "sitemap", "live"] {
            let mut cursor: u64 = match source {
                "proxy" => meta("proxy_next").await,
                "sitemap" => meta("sitemap_next").await,
                _ => meta("live_cursor").await,
            }
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
            if source == "sitemap"
                && epoch.is_some()
                && meta("sitemap_epoch").await == epoch
                && meta("sitemap_done").await.as_deref() == Some("1")
            {
                continue;
            }
            loop {
                if Instant::now() >= deadline {
                    report.behind = true;
                    return Ok(());
                }
                let mut page = self.feed_page(endpoint, source, cursor).await?;
                let fresh = epoch.get_or_insert_with(|| page.epoch.clone()).clone();
                // A cursor of an earlier extension load, or a cleared history, starts over.
                let reset = match source {
                    "proxy" => page.total.is_some_and(|t| t < cursor),
                    "sitemap" => {
                        meta("sitemap_epoch").await.as_deref() != Some(fresh.as_str()) && cursor > 0
                    }
                    _ => meta("live_epoch").await.as_deref() != Some(fresh.as_str()) && cursor > 0,
                };
                if reset {
                    page = self.feed_page(endpoint, source, 0).await?;
                }
                if source == "live" {
                    report.missed_live += page.missed;
                }
                let short = fresh.chars().take(8).collect::<String>();
                let captures: Vec<Capture> = page
                    .items
                    .iter()
                    .filter_map(|item| {
                        let (src, origin_ref) = match source {
                            "proxy" => (
                                Source::Proxy,
                                format!("proxy:{}", item.id.unwrap_or_default()),
                            ),
                            "sitemap" => (
                                Source::Sitemap,
                                format!("sitemap:{}", item.index.unwrap_or_default()),
                            ),
                            _ => (
                                Source::Live,
                                format!("live:{short}:{}", item.seq.unwrap_or_default()),
                            ),
                        };
                        Capture::from_feed_item(item, src, origin_ref)
                    })
                    .collect();
                let next = page.next_cursor;
                let more = page.more;
                let page_empty = page.items.is_empty();
                let (cursor_key, epoch_key) = match source {
                    "proxy" => ("proxy_next", None),
                    "sitemap" => ("sitemap_next", Some("sitemap_epoch")),
                    _ => ("live_cursor", Some("live_epoch")),
                };
                let result = ingest_isolated(store, captures).await;
                let fresh_epoch = fresh.clone();
                let result = blocking(store, move |s| {
                    s.set_meta(cursor_key, &next.to_string())?;
                    if let Some(key) = epoch_key {
                        s.set_meta(key, &fresh_epoch)?;
                    }
                    if source == "sitemap" {
                        s.set_meta("sitemap_done", if more { "0" } else { "1" })?;
                    }
                    Ok(())
                })
                .await
                .map_err(|e| format!("{e:#}"))
                .map(|()| result)?;
                merge(report, result);
                // An empty page that does not move the cursor has nothing more to give now.
                let stuck = next == cursor && page_empty;
                cursor = next;
                if !more || stuck {
                    break;
                }
            }
        }
        Ok(())
    }

    async fn graph_fetch(
        &self,
        mode: &Mode,
        store: &Shared,
        p: graph::FetchParams,
    ) -> anyhow::Result<Value> {
        let Mode::Live(endpoint) = mode else {
            return Err(anyhow::Error::new(Refused {
                message: "graph_fetch needs a running Burp for this project; start it with burp_up"
                    .to_owned(),
                param: Some("project"),
                allowed: Vec::new(),
            }));
        };
        let (limit, clamped) = graph::clamp("limit", p.limit, 25, 100);
        let kind = match p.kind.unwrap_or_default() {
            FetchKind::Chunks => "chunk",
            FetchKind::SourceMaps => "source_map",
            FetchKind::All => "%",
        };
        let host = format!("%{}%", p.host.unwrap_or_default());
        let count_templates = |s: &mut Store| -> anyhow::Result<i64> {
            Ok(s.conn
                .query_row("SELECT COUNT(*) FROM template", [], |r| r.get(0))?)
        };
        let (urls, before) = blocking(store, move |s| {
            let mut stmt = s.conn.prepare(
                "SELECT url FROM pending_fetch WHERE state='pending' AND kind LIKE ?1 AND url LIKE ?2 ORDER BY kind DESC, rowid LIMIT ?3",
            )?;
            let urls: Vec<String> = stmt
                .query_map(rusqlite::params![kind, host, i64::try_from(limit).unwrap_or(100)], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            drop(stmt);
            let before = count_templates(s)?;
            Ok((urls, before))
        })
        .await?;
        let mut tally = FetchTally {
            notes: clamped.into_iter().collect(),
            ..FetchTally::default()
        };
        for chunk in urls.chunks(FETCH_BATCH) {
            if !self.fetch_batch(endpoint, store, chunk, &mut tally).await? {
                break;
            }
        }
        let (after, remaining) = blocking(store, move |s| {
            let after = count_templates(s)?;
            let remaining: i64 = s.conn.query_row(
                "SELECT COUNT(*) FROM pending_fetch WHERE state='pending'",
                [],
                |r| r.get(0),
            )?;
            Ok((after, remaining))
        })
        .await?;
        let mut out = json!({
            "fetched": tally.fetched, "out_of_scope": tally.out_of_scope, "failed": tally.failed,
            "new_templates": (after - before).max(0), "remaining_pending": remaining,
        });
        if !tally.scope_warnings.is_empty() {
            out["scope_warnings"] = json!(tally.scope_warnings);
        }
        if !tally.notes.is_empty() {
            out["notes"] = json!(tally.notes);
        }
        Ok(out)
    }

    /// Fetches one batch of URLs and ingests what came back; false when the extension failed.
    async fn fetch_batch(
        &self,
        endpoint: &Endpoint,
        store: &Shared,
        chunk: &[String],
        tally: &mut FetchTally,
    ) -> anyhow::Result<bool> {
        let mut args = JsonObject::new();
        args.insert("urls".to_owned(), json!(chunk));
        let result = match self.api.call(endpoint, "traffic_fetch", Some(&args)).await {
            Ok(r) => r,
            Err(e) => {
                tally.notes.push(format!("traffic_fetch: {e}"));
                return Ok(false);
            }
        };
        let value = result_value(&result);
        if result.is_error == Some(true) {
            tally.notes.push(format!("traffic_fetch failed: {value}"));
            return Ok(false);
        }
        if let Some(Value::Array(w)) = value.get("scope_warnings") {
            tally.scope_warnings.extend(w.iter().cloned());
        }
        let items: Vec<FeedItem> = value
            .get("items")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let (states, captures) = tally.classify(chunk, &items);
        let batch = blocking(store, move |s| {
            let mut report = SyncReport::default();
            ingest_batch(s, &captures, &mut report)?;
            for (url, state, status) in &states {
                s.conn.execute(
                    "UPDATE pending_fetch SET state=?1, status=?2 WHERE url=?3",
                    rusqlite::params![state, status, url],
                )?;
            }
            Ok(report)
        })
        .await?;
        tally.notes.extend(batch.notes);
        Ok(true)
    }
}

/// A fetched URL's new pending state and status.
type PendingState = (String, &'static str, Option<u16>);

/// What `graph_fetch` got so far.
#[derive(Default)]
struct FetchTally {
    fetched: u64,
    out_of_scope: u64,
    failed: u64,
    scope_warnings: Vec<Value>,
    notes: Vec<String>,
}

impl FetchTally {
    /// Each URL's new pending state, and the exchanges to ingest.
    fn classify(
        &mut self,
        urls: &[String],
        items: &[FeedItem],
    ) -> (Vec<PendingState>, Vec<Capture>) {
        let mut states = Vec::new();
        let mut captures = Vec::new();
        for (url, item) in urls.iter().zip(items) {
            if item.skipped.is_some() {
                self.out_of_scope += 1;
                states.push((url.clone(), "out_of_scope", None));
            } else if item.error.is_some() || item.request_b64.is_empty() {
                self.failed += 1;
                states.push((url.clone(), "failed", None));
            } else if let Some(capture) =
                Capture::from_feed_item(item, Source::Fetch, format!("fetch:{url}"))
            {
                let ok = capture.status.is_some_and(|s| (200..300).contains(&s));
                if ok {
                    self.fetched += 1;
                } else {
                    self.failed += 1;
                }
                states.push((
                    url.clone(),
                    if ok { "fetched" } else { "failed" },
                    capture.status,
                ));
                captures.push(capture);
            }
        }
        (states, captures)
    }
}

/// Ingests `captures` in one transaction; when that fails (or panics), one by one, skipping and
/// noting each capture that fails, so one bad exchange never stops the cursor.
async fn ingest_isolated(store: &Shared, captures: Vec<Capture>) -> SyncReport {
    let retry = captures.clone();
    let whole = blocking(store, move |s| {
        let mut report = SyncReport::default();
        ingest_batch(s, &captures, &mut report)?;
        Ok(report)
    })
    .await;
    if let Ok(report) = whole {
        return report;
    }
    let mut report = SyncReport::default();
    for capture in retry {
        let origin = capture.origin_ref.clone();
        let one = blocking(store, move |s| {
            let mut report = SyncReport::default();
            ingest_batch(s, std::slice::from_ref(&capture), &mut report)?;
            Ok(report)
        })
        .await;
        match one {
            Ok(r) => merge(&mut report, r),
            Err(e) => report.note(format!("skipped {origin}: {e:#}")),
        }
    }
    report
}

/// Adds a batch's counts and notes to `into`.
fn merge(into: &mut SyncReport, from: SyncReport) {
    into.ingested.proxy += from.ingested.proxy;
    into.ingested.live += from.ingested.live;
    into.ingested.sitemap += from.ingested.sitemap;
    into.ingested.offline += from.ingested.offline;
    into.ingested.fetch += from.ingested.fetch;
    into.analyzed.scripts += from.analyzed.scripts;
    into.analyzed.pages += from.analyzed.pages;
    into.analyzed.source_maps += from.analyzed.source_maps;
    into.misses += from.misses;
    into.attach_only_skipped += from.attach_only_skipped;
    for note in from.notes {
        into.note(note);
    }
}
