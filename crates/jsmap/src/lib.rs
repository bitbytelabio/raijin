//! The HTTP surface of JavaScript, HTML and source maps, read statically: endpoints with their
//! methods, headers and body/query params (folded from constants, templates and concatenation),
//! client-side routes, lazily loaded chunks (webpack, Vite, Next.js), GraphQL operations, links and
//! forms of a page, and the original sources of a source map.
//!
//! Scripts are parsed with oxc; a script oxc cannot parse (or one over [`MAX_PARSE_BYTES`]) is read
//! with three regexes instead ([`ParseStatus::fallback`]). Nothing here does IO.

mod chunks;
mod depth;
mod fallback;
mod fold;
mod graphql;
mod html;
mod lines;
mod routes;
mod script;
mod sinks;
mod sourcemap;

use serde::Serialize;

pub use html::analyze_html;
pub use script::analyze_script;
pub use sourcemap::{inline_source_map, parse_source_map, source_map_reference};

/// Scripts larger than this are not parsed but read by the regex fallback.
pub const MAX_PARSE_BYTES: usize = 32 << 20;

/// The language a script is parsed as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// JavaScript module with JSX.
    #[default]
    Js,
    Jsx,
    Ts,
    Tsx,
}

impl Lang {
    /// The language of a file name or URL path by its extension; JavaScript when unknown.
    pub fn from_path(path: &str) -> Lang {
        let path = path.split(['?', '#']).next().unwrap_or(path);
        let ext = path
            .rsplit_once('.')
            .map_or_default(|(_, e)| e.to_ascii_lowercase());
        match ext.as_str() {
            "ts" | "mts" | "cts" => Lang::Ts,
            "tsx" => Lang::Tsx,
            "jsx" => Lang::Jsx,
            _ => Lang::Js,
        }
    }

    /// Whether a source file of this name is worth parsing for endpoints (script sources only).
    pub fn is_script_path(path: &str) -> bool {
        let path = path.split(['?', '#']).next().unwrap_or(path);
        let ext = path
            .rsplit_once('.')
            .map_or_default(|(_, e)| e.to_ascii_lowercase());
        matches!(
            ext.as_str(),
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "vue" | "svelte"
        )
    }
}

/// What a script declares.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScriptReport {
    pub findings: Vec<Finding>,
    pub chunks: Vec<ChunkRef>,
    pub graphql: Vec<GraphqlOp>,
    /// Every string and template literal, for telling a secret in a string from one in code.
    pub literals: Vec<LiteralSpan>,
    /// Byte spans of the comments.
    pub comments: Vec<(u32, u32)>,
    /// The `sourceMappingURL` the script names, if any.
    pub source_map_ref: Option<String>,
    pub parse: ParseStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Endpoint,
    ClientRoute,
}

/// One endpoint or client route a script names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub kind: FindingKind,
    /// Path or URL without its query; unknown parts as `{name}`.
    pub value: String,
    pub method: Option<String>,
    pub headers: Vec<String>,
    pub query: Vec<String>,
    pub body: Vec<String>,
    pub body_kind: Option<BodyKind>,
    pub sink: Sink,
    pub confidence: Confidence,
    /// Byte offset of the URL expression in the script.
    pub start: u32,
    /// 1-based line and 1-based byte column of [`Finding::start`].
    pub line: u32,
    pub col: u32,
    /// The URL began with an unknown value (a base URL held in a variable) that was dropped.
    pub prefix_unknown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyKind {
    Json,
    Form,
    Multipart,
    Text,
}

impl BodyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            BodyKind::Json => "json",
            BodyKind::Form => "form",
            BodyKind::Multipart => "multipart",
            BodyKind::Text => "text",
        }
    }
}

/// The call or construct a URL was passed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Sink {
    Fetch,
    Axios,
    Xhr,
    Jquery,
    HttpClient,
    NewUrl,
    NewRequest,
    Location,
    WindowOpen,
    Beacon,
    WebSocket,
    EventSource,
    JsxAttr,
    Router,
    String,
}

impl Sink {
    pub fn as_str(self) -> &'static str {
        match self {
            Sink::Fetch => "fetch",
            Sink::Axios => "axios",
            Sink::Xhr => "xhr",
            Sink::Jquery => "jquery",
            Sink::HttpClient => "http_client",
            Sink::NewUrl => "new_url",
            Sink::NewRequest => "new_request",
            Sink::Location => "location",
            Sink::WindowOpen => "window_open",
            Sink::Beacon => "beacon",
            Sink::WebSocket => "web_socket",
            Sink::EventSource => "event_source",
            Sink::JsxAttr => "jsx_attr",
            Sink::Router => "router",
            Sink::String => "string",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// A script a bundle loads on demand, relative to [`ChunkRef::base`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Hash)]
pub struct ChunkRef {
    pub path: String,
    pub base: ChunkBase,
    pub via: ChunkVia,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ChunkBase {
    /// The directory of the script that names it.
    Script,
    /// The origin's root.
    OriginRoot,
    /// The origin's `/_next/`.
    NextRoot,
    /// Webpack's public path (absolute or origin-relative).
    PublicPath(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ChunkVia {
    Webpack,
    Vite,
    NextManifest,
    DynamicImport,
}

impl ChunkVia {
    pub fn as_str(self) -> &'static str {
        match self {
            ChunkVia::Webpack => "webpack",
            ChunkVia::Vite => "vite",
            ChunkVia::NextManifest => "next_manifest",
            ChunkVia::DynamicImport => "dynamic_import",
        }
    }
}

/// A GraphQL operation in a script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlOp {
    /// `query`, `mutation` or `subscription`.
    pub op_type: String,
    pub name: Option<String>,
    /// `(name, type)` of each variable.
    pub variables: Vec<(String, String)>,
    /// Top-level selected fields.
    pub fields: Vec<String>,
    /// Hash of a persisted (APQ) operation.
    pub persisted_hash: Option<String>,
    pub line: u32,
    pub col: u32,
}

/// A string or template literal: byte span and the name that owns it (property key, variable,
/// callee), if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiteralSpan {
    pub start: u32,
    pub end: u32,
    pub key: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ParseStatus {
    /// oxc gave up on the script.
    pub panicked: bool,
    /// Syntax errors oxc recovered from.
    pub errors: usize,
    /// Read by the regex fallback, not the parser.
    pub fallback: bool,
}

/// What a page links to and runs.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HtmlReport {
    pub links: Vec<HtmlLink>,
    /// Inline scripts: text and the 1-based line of their `<script>` tag.
    pub inline_scripts: Vec<(String, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HtmlLink {
    pub url: String,
    pub kind: LinkKind,
    /// A form's method (lowercase as written).
    pub method: Option<String>,
    /// A form's field names.
    pub inputs: Vec<String>,
    pub line: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Href,
    Src,
    Script,
    FormAction,
    Iframe,
    LinkRel,
}

/// A parsed source map: its sources and the mappings back to them.
#[derive(Debug, Clone)]
pub struct MapReport {
    pub sources: Vec<MapSource>,
    pub(crate) map: ::sourcemap::SourceMap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MapSource {
    /// Source name with the map's `sourceRoot` applied.
    pub name: String,
    pub content: Option<String>,
}

impl MapReport {
    /// The original `(source, line, col)` of a generated position (1-based line and column, as in
    /// [`Finding`]).
    pub fn original(&self, line: u32, col: u32) -> Option<(String, u32, u32)> {
        let token = self
            .map
            .lookup_token(line.checked_sub(1)?, col.saturating_sub(1))?;
        let source = token.get_source()?.to_owned();
        Some((source, token.get_src_line() + 1, token.get_src_col() + 1))
    }
}
