//! The endpoint graph of a project: every endpoint seen in traffic or named by its scripts, pages
//! and source maps, as templates with params, coverage, statuses per identity, value flows and
//! secrets. Built from a running Burp (`traffic_feed`) or offline from `.burp` files and the
//! archive, stored in `.raijin/graph/<project>.sqlite`, read through the `graph_*` MCP tools.

pub mod analyze;
pub mod capture;
pub mod flows;
pub mod identity;
pub mod ingest;
pub mod intel;
pub mod params;
pub mod query;
pub mod secrets;
pub mod store;
pub mod sync;
pub mod template;

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Calls a `graph_sync` may run for at most, in seconds.
pub const MAX_SYNC_SECONDS: u64 = 1800;
pub const DEFAULT_SYNC_SECONDS: u64 = 120;
/// Time every other `graph_*` call gives its catch-up sync.
pub const AUTO_SYNC_SECONDS: u64 = 10;

/// What one sync did.
#[derive(Debug, Default, Serialize)]
pub struct SyncReport {
    pub mode: &'static str,
    pub ingested: Ingested,
    pub analyzed: Analyzed,
    /// 404s on paths nothing else names (not added).
    pub misses: u64,
    /// Scanner/Intruder requests to paths nothing else names (not added).
    pub attach_only_skipped: u64,
    /// Live traffic evicted from the extension's ring before it was read.
    pub missed_live: u64,
    /// The deadline came first: call `graph_sync` to catch up.
    pub behind: bool,
    pub elapsed_ms: u64,
    pub notes: Vec<String>,
    /// Hosts whose templates need recomputing.
    #[serde(skip)]
    pub touched: BTreeSet<i64>,
}

#[derive(Debug, Default, Serialize)]
pub struct Ingested {
    pub proxy: u64,
    pub live: u64,
    pub sitemap: u64,
    pub offline: u64,
    pub fetch: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Analyzed {
    pub scripts: u64,
    pub pages: u64,
    pub source_maps: u64,
}

impl SyncReport {
    pub fn note(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.notes.contains(&note) && self.notes.len() < 20 {
            self.notes.push(note);
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SyncParams {
    /// Project (default: the running one, else the default project).
    pub project: Option<String>,
    /// Empty the graph (identity labels stay) and read everything again.
    pub rebuild: bool,
    /// Seconds to sync before returning with `behind` (default 120, max 1800).
    pub max_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SummaryParams {
    pub project: Option<String>,
    /// Only this host (substring of the origin, e.g. `api.example.com`).
    pub host: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum StateFilter {
    /// Named by a script, page or the site map, never requested.
    Discovered,
    /// Requested with a response, never by a testing tool.
    Requested,
    /// Sent by a testing tool (Repeater, Intruder, Scanner, extensions, Raijin).
    Tested,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SourceFilter {
    Traffic,
    Js,
    SourceMap,
    Html,
    Sitemap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KindFilter {
    Api,
    Page,
    Static,
    ClientRoute,
    GraphqlOp,
}

impl KindFilter {
    pub fn as_str(self) -> &'static str {
        match self {
            KindFilter::Api => "api",
            KindFilter::Page => "page",
            KindFilter::Static => "static",
            KindFilter::ClientRoute => "client_route",
            KindFilter::GraphqlOp => "graphql_op",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct EndpointsParams {
    pub project: Option<String>,
    /// Only origins containing this text.
    pub host: Option<String>,
    /// Only templates starting with this path.
    pub prefix: Option<String>,
    pub state: Option<StateFilter>,
    /// Where the endpoint was seen: traffic, js (a script), `source_map` (an original source), html (a page link or form), sitemap.
    pub source: Option<SourceFilter>,
    pub kind: Option<KindFilter>,
    /// Only endpoints this identity (label or fingerprint) requested.
    pub identity: Option<String>,
    /// Only endpoints that answered this status.
    pub status: Option<u16>,
    /// Row to start at (the result's `next_cursor`).
    pub cursor: Option<usize>,
    /// Rows to return (default 100, max 1000).
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct NodeParams {
    pub project: Option<String>,
    /// Endpoint id from `graph_endpoints`.
    pub id: Option<i64>,
    /// With `template`, instead of `id`: the origin (or a unique part of it).
    pub host: Option<String>,
    /// With `host`: the template path, e.g. `/api/users/{id}`.
    pub template: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
pub struct IdentityParams {
    #[serde(default)]
    pub project: Option<String>,
    /// Fingerprint from `graph_summary` `identities` (`cookie:...`, `jwt:...`, `auth:...`).
    pub fingerprint: String,
    /// Name shown instead of the fingerprint (`alice`, `admin`); empty or absent clears it.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FetchKind {
    Chunks,
    SourceMaps,
    #[default]
    All,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FetchParams {
    pub project: Option<String>,
    /// chunks (scripts bundles load on demand), `source_maps`, or all (default).
    pub kind: Option<FetchKind>,
    /// Only URLs on origins containing this text.
    pub host: Option<String>,
    /// URLs to fetch (default 25, max 100).
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum MinConfidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SecretsParams {
    pub project: Option<String>,
    pub host: Option<String>,
    /// Rule id or name substrings (Kingfisher rules such as `aws`, `github`, or intel rules such as `internal_url`, `email_address`); empty: every credential and intel rule except the opt-in `email_address` and `phone_number`.
    pub categories: Vec<String>,
    /// Lowest confidence shown (default medium; intel rules are low and show at low, or when named in categories).
    pub min_confidence: Option<MinConfidence>,
    pub cursor: Option<usize>,
    /// Rows to return (default 100, max 1000).
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FlowKind {
    /// A value a response produced, sent back by a later request.
    Value,
    /// A request value echoed in its response.
    Reflection,
    #[default]
    All,
}

#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct FlowsParams {
    pub project: Option<String>,
    pub host: Option<String>,
    /// Only flows touching templates starting with this path.
    pub prefix: Option<String>,
    pub kind: Option<FlowKind>,
    pub cursor: Option<usize>,
    /// Rows to return (default 50, max 500).
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DiffMode {
    /// Statuses of identity `a` against identity `b` per endpoint.
    Identity,
    /// What changed since `since_ms`: new endpoints and changed statuses.
    Time,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct DiffParams {
    #[serde(default)]
    pub project: Option<String>,
    /// identity or time (required).
    #[serde(default)]
    pub mode: Option<DiffMode>,
    /// mode identity: the first identity (label or fingerprint).
    #[serde(default)]
    pub a: Option<String>,
    /// mode identity: the second identity.
    #[serde(default)]
    pub b: Option<String>,
    /// mode time: epoch milliseconds to compare against.
    #[serde(default)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub cursor: Option<usize>,
    /// Rows to return (default 100, max 1000).
    #[serde(default)]
    pub limit: Option<usize>,
}

/// Whether the path of `url` (query and fragment cut) ends with one of `exts` (`js`, `map`), in any case.
pub fn has_ext(url: &str, exts: &[&str]) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let last = path.rsplit('/').next().unwrap_or(path);
    last.rsplit_once('.')
        .is_some_and(|(_, ext)| exts.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// Burp tools that only browse or replay sessions; every other tool's traffic tests what it sends.
pub fn is_testing(tool: &str) -> bool {
    ![
        "PROXY",
        "TARGET",
        "SITEMAP",
        "SUITE",
        "LOGGER",
        "RECORDED_LOGIN_REPLAYER",
    ]
    .iter()
    .any(|t| t.eq_ignore_ascii_case(tool))
}

/// `value` clamped into `range`, and the clamp note when it moved.
pub fn clamp(
    name: &str,
    value: Option<usize>,
    default: usize,
    max: usize,
) -> (usize, Option<String>) {
    let wanted = value.unwrap_or(default);
    let used = wanted.clamp(1, max);
    (
        used,
        (used != wanted).then(|| format!("{name} clamped to {used}")),
    )
}
