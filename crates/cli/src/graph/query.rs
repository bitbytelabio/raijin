//! Reading the graph: summary, endpoint rows, one endpoint whole, identities, secrets, value flows
//! and diffs.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    DiffMode, DiffParams, EndpointsParams, FlowKind, FlowsParams, IdentityParams, MinConfidence,
    NodeParams, SecretsParams, SourceFilter, StateFilter, SummaryParams, clamp, intel, is_testing,
    secrets,
};

/// A call the caller fixes: `message`, the parameter at fault and the values it allows.
#[derive(Debug)]
pub struct Refused {
    pub message: String,
    pub param: Option<&'static str>,
    pub allowed: Vec<String>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Refused {}

fn refused(message: impl Into<String>, param: &'static str, allowed: Vec<String>) -> anyhow::Error {
    anyhow::Error::new(Refused {
        message: message.into(),
        param: Some(param),
        allowed,
    })
}

/// One endpoint (template) with everything the listings show.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Row {
    pub id: i64,
    pub host: String,
    pub template: String,
    pub kind: String,
    pub methods: BTreeSet<String>,
    pub state: &'static str,
    pub sources: BTreeSet<&'static str>,
    pub params: Vec<ParamRow>,
    pub statuses: BTreeMap<String, BTreeSet<u16>>,
    pub seen_in: Vec<SeenIn>,
    pub observations: u64,
    #[serde(skip)]
    pub first_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamRow {
    pub name: String,
    #[serde(rename = "in")]
    pub location: String,
    pub types: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeenIn {
    pub artifact: String,
    pub line: u32,
    pub col: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orig: Option<String>,
}

fn state_rank(state: &str) -> u8 {
    match state {
        "discovered" => 0,
        "requested" => 1,
        _ => 2,
    }
}

/// Display name of an identity: its label, else its fingerprint.
const DISPLAY: &str = "COALESCE(NULLIF(i.label, ''), i.fingerprint)";

/// Every endpoint of the hosts matching `host` (all when None), unsorted.
pub fn rows(conn: &Connection, host: Option<&str>) -> Result<BTreeMap<i64, Row>> {
    let host_like = format!("%{}%", host.unwrap_or(""));
    let mut out: BTreeMap<i64, Row> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT t.id, h.origin, t.path, t.kind, t.first_seen_ms FROM template t JOIN host h ON h.id=t.host_id WHERE h.origin LIKE ?1",
        )?;
        let mut q = stmt.query([&host_like])?;
        while let Some(r) = q.next()? {
            let id: i64 = r.get(0)?;
            out.insert(
                id,
                Row {
                    id,
                    host: r.get(1)?,
                    template: r.get(2)?,
                    kind: r.get(3)?,
                    first_ms: r.get(4)?,
                    state: "discovered",
                    ..Row::default()
                },
            );
        }
    }
    add_observations(conn, &mut out)?;
    add_declarations(conn, &mut out)?;
    add_sitemap(conn, &mut out)?;
    add_params(conn, &mut out)?;
    Ok(out)
}

/// Methods, statuses per identity, state and sources from the observations.
fn add_observations(conn: &Connection, out: &mut BTreeMap<i64, Row>) -> Result<()> {
    let mut stmt = conn.prepare(&format!(
            "SELECT p.template_id, o.method, o.status, o.tool, o.source, {DISPLAY}, o.time_ms FROM observation o
             JOIN path p ON p.id=o.path_id JOIN identity i ON i.id=o.identity_id WHERE p.template_id IS NOT NULL"
        ))?;
    let mut q = stmt.query([])?;
    while let Some(r) = q.next()? {
        let Some(row) = out.get_mut(&r.get::<_, i64>(0)?) else {
            continue;
        };
        let status: Option<u16> = r.get(2)?;
        let tool: String = r.get(3)?;
        let source: String = r.get(4)?;
        row.methods.insert(r.get(1)?);
        row.observations += 1;
        row.sources.insert(if source == "sitemap" {
            "sitemap"
        } else {
            "traffic"
        });
        if let Some(status) = status {
            row.statuses.entry(r.get(5)?).or_default().insert(status);
            if state_rank(row.state) < 1 {
                row.state = "requested";
            }
        }
        if is_testing(&tool) && source != "sitemap" {
            row.state = "tested";
        }
        let time: Option<i64> = r.get(6)?;
        if let Some(t) = time {
            row.first_ms = Some(row.first_ms.map_or(t, |f| f.min(t)));
        }
    }
    Ok(())
}

/// Methods, sources and the first places a script or page names each endpoint.
fn add_declarations(conn: &Connection, out: &mut BTreeMap<i64, Row>) -> Result<()> {
    let mut stmt = conn.prepare(
            "SELECT d.template_id, d.method, a.kind, a.url, d.line, d.col, oa.url, d.orig_line FROM declaration d
             JOIN artifact a ON a.id=d.artifact_id LEFT JOIN artifact oa ON oa.id=d.orig_artifact_id ORDER BY d.id",
        )?;
    let mut q = stmt.query([])?;
    while let Some(r) = q.next()? {
        let Some(row) = out.get_mut(&r.get::<_, i64>(0)?) else {
            continue;
        };
        if let Some(m) = r.get::<_, Option<String>>(1)? {
            row.methods.insert(m);
        }
        let kind: String = r.get(2)?;
        row.sources.insert(match kind.as_str() {
            "page" => "html",
            "source_file" => "source_map",
            _ => "js",
        });
        if row.seen_in.len() < 3 {
            let orig = match (r.get::<_, Option<String>>(6)?, r.get::<_, Option<u32>>(7)?) {
                (Some(url), Some(line)) => {
                    Some(format!("{}:{line}", url.rsplit('#').next().unwrap_or(&url)))
                }
                _ => None,
            };
            row.seen_in.push(SeenIn {
                artifact: r.get(3)?,
                line: r.get(4)?,
                col: r.get(5)?,
                orig,
            });
        }
    }
    Ok(())
}

/// Endpoints the site map listed without a response.
fn add_sitemap(conn: &Connection, out: &mut BTreeMap<i64, Row>) -> Result<()> {
    let mut stmt = conn.prepare(
            "SELECT DISTINCT p.template_id FROM edge e JOIN path p ON p.id=e.src_id WHERE e.kind='sitemap' AND p.template_id IS NOT NULL",
        )?;
    for id in stmt.query_map([], |r| r.get::<_, i64>(0))? {
        if let Some(row) = out.get_mut(&id?) {
            row.sources.insert("sitemap");
        }
    }
    Ok(())
}

/// Params seen in requests (with value types) and declared by scripts and forms.
fn add_params(conn: &Connection, out: &mut BTreeMap<i64, Row>) -> Result<()> {
    let mut params: BTreeMap<(i64, String, String), BTreeSet<String>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT p.template_id, op.location, op.name, op.type FROM obs_param op JOIN observation o ON o.id=op.obs_id
             JOIN path p ON p.id=o.path_id WHERE p.template_id IS NOT NULL AND op.location NOT IN ('cookie', 'header')",
        )?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            params
                .entry((r.get(0)?, r.get(2)?, r.get(1)?))
                .or_default()
                .insert(r.get(3)?);
        }
        let mut stmt = conn.prepare(
            "SELECT DISTINCT d.template_id, dp.location, dp.name FROM decl_param dp JOIN declaration d ON d.id=dp.decl_id",
        )?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            params.entry((r.get(0)?, r.get(2)?, r.get(1)?)).or_default();
        }
    }
    for ((id, name, location), types) in params {
        if let Some(row) = out.get_mut(&id)
            && row.params.len() < 100
        {
            row.params.push(ParamRow {
                name,
                location,
                types,
            });
        }
    }
    Ok(())
}

fn sorted(rows: BTreeMap<i64, Row>) -> Vec<Row> {
    let mut rows: Vec<Row> = rows.into_values().collect();
    rows.sort_by(|a, b| {
        state_rank(a.state)
            .cmp(&state_rank(b.state))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.template.cmp(&b.template))
    });
    rows
}

fn source_name(s: SourceFilter) -> &'static str {
    match s {
        SourceFilter::Traffic => "traffic",
        SourceFilter::Js => "js",
        SourceFilter::SourceMap => "source_map",
        SourceFilter::Html => "html",
        SourceFilter::Sitemap => "sitemap",
    }
}

fn state_name(s: StateFilter) -> &'static str {
    match s {
        StateFilter::Discovered => "discovered",
        StateFilter::Requested => "requested",
        StateFilter::Tested => "tested",
    }
}

/// Labels and fingerprints of every identity.
fn identities(conn: &Connection) -> Result<Vec<(String, Option<String>)>> {
    let mut stmt = conn.prepare("SELECT fingerprint, label FROM identity ORDER BY id")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

/// The display name `wanted` stands for (a label or a fingerprint).
fn identity_name(conn: &Connection, wanted: &str, param: &'static str) -> Result<String> {
    let all = identities(conn)?;
    for (fp, label) in &all {
        if label.as_deref().filter(|l| !l.is_empty()) == Some(wanted) {
            return Ok(wanted.to_owned());
        }
        if fp == wanted {
            return Ok(label
                .clone()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| fp.clone()));
        }
    }
    let known: Vec<String> = all
        .into_iter()
        .map(|(fp, label)| label.filter(|l| !l.is_empty()).unwrap_or(fp))
        .collect();
    Err(refused(
        format!(
            "no identity \"{wanted}\"; the graph has {}",
            known.join(", ")
        ),
        param,
        known,
    ))
}

pub fn endpoints(conn: &Connection, p: &EndpointsParams) -> Result<Value> {
    let (limit, clamped) = clamp("limit", p.limit, 100, 1000);
    let identity = p
        .identity
        .as_deref()
        .map(|i| identity_name(conn, i, "identity"))
        .transpose()?;
    let rows: Vec<Row> = sorted(rows(conn, p.host.as_deref())?)
        .into_iter()
        .filter(|r| {
            p.prefix
                .as_deref()
                .is_none_or(|x| r.template.starts_with(x))
        })
        .filter(|r| p.state.is_none_or(|s| r.state == state_name(s)))
        .filter(|r| p.source.is_none_or(|s| r.sources.contains(source_name(s))))
        .filter(|r| p.kind.is_none_or(|k| r.kind == k.as_str()))
        .filter(|r| identity.as_ref().is_none_or(|i| r.statuses.contains_key(i)))
        .filter(|r| {
            p.status
                .is_none_or(|s| r.statuses.values().any(|set| set.contains(&s)))
        })
        .collect();
    Ok(page(rows, p.cursor, limit, clamped))
}

/// Endpoint counts of one host.
#[derive(Default)]
struct HostCounts {
    templates: u64,
    by_state: BTreeMap<&'static str, u64>,
    by_kind: BTreeMap<String, u64>,
}

pub fn summary(conn: &Connection, p: &SummaryParams) -> Result<Value> {
    let all = rows(conn, p.host.as_deref())?;
    let mut hosts: BTreeMap<String, HostCounts> = BTreeMap::new();
    for row in all.values() {
        let entry = hosts.entry(row.host.clone()).or_default();
        entry.templates += 1;
        *entry.by_state.entry(row.state).or_default() += 1;
        *entry.by_kind.entry(row.kind.clone()).or_default() += 1;
    }
    let hosts: Vec<Value> = hosts
        .into_iter()
        .map(|(origin, c)| {
            json!({"origin": origin, "templates": c.templates, "by_state": c.by_state, "by_kind": c.by_kind})
        })
        .collect();
    let mut idents = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT i.fingerprint, i.kind, i.label, COUNT(o.id) FROM identity i LEFT JOIN observation o ON o.identity_id=i.id
             GROUP BY i.id ORDER BY COUNT(o.id) DESC",
        )?;
        let mut q = stmt.query([])?;
        while let Some(r) = q.next()? {
            idents.push(
                json!({"fingerprint": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?,
                "label": r.get::<_, Option<String>>(2)?, "requests": r.get::<_, i64>(3)?}),
            );
        }
    }
    let mut untested: Vec<&Row> = all
        .values()
        .filter(|r| r.kind != "static" && r.state != "tested")
        .collect();
    untested.sort_by_key(|r| {
        (
            r.observations > 0,
            r.params.is_empty(),
            std::cmp::Reverse(r.observations),
            r.template.clone(),
        )
    });
    let untested: Vec<Value> = untested
        .into_iter()
        .take(20)
        .map(|r| json!({"id": r.id, "host": r.host, "template": r.template, "kind": r.kind, "methods": r.methods, "state": r.state, "params": r.params.len()}))
        .collect();
    let pending = |kind: &str| -> Result<i64> {
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM pending_fetch WHERE kind=?1 AND state='pending'",
            [kind],
            |r| r.get(0),
        )?)
    };
    let secrets: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT rule_id || hex(value_hash)) FROM secret WHERE category='credential'",
        [],
        |r| r.get(0),
    )?;
    let mut warnings = Vec::new();
    if idents.len() > 1 && identities(conn)?.iter().all(|(_, l)| l.is_none()) {
        warnings
            .push("identities have no labels: name them with graph_identity so statuses read well");
    }
    Ok(json!({
        "hosts": hosts,
        "identities": idents,
        "untested_top": untested,
        "pending_fetch": {"chunks": pending("chunk")?, "source_maps": pending("source_map")?},
        "secrets": secrets,
        "warnings": warnings,
    }))
}

/// The template id `p` names.
fn node_id(conn: &Connection, p: &NodeParams) -> Result<i64> {
    if let Some(id) = p.id {
        let found: Option<i64> = conn
            .query_row("SELECT id FROM template WHERE id=?1", [id], |r| r.get(0))
            .optional()?;
        return found.ok_or_else(|| {
            refused(
                format!("no endpoint {id}; graph_endpoints lists the ids"),
                "id",
                Vec::new(),
            )
        });
    }
    let (Some(host), Some(template)) = (&p.host, &p.template) else {
        return Err(refused(
            "give 'id', or 'host' and 'template'",
            "id",
            Vec::new(),
        ));
    };
    let mut stmt = conn.prepare(
        "SELECT t.id, h.origin FROM template t JOIN host h ON h.id=t.host_id WHERE t.path=?1 AND h.origin LIKE ?2 ORDER BY t.id",
    )?;
    let hits: Vec<(i64, String)> = stmt
        .query_map(params![template, format!("%{host}%")], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    match hits.as_slice() {
        [(id, _), ..] if hits.iter().all(|(_, o)| *o == hits[0].1) => Ok(*id),
        [] => Err(refused(
            format!("no endpoint {template} on {host}; graph_endpoints lists them"),
            "template",
            Vec::new(),
        )),
        several => Err(refused(
            format!("'{host}' matches several hosts; name one"),
            "host",
            several.iter().map(|(_, o)| o.clone()).collect(),
        )),
    }
}

pub fn node(conn: &Connection, p: &NodeParams) -> Result<Value> {
    let id = node_id(conn, p)?;
    let all = rows(conn, None)?;
    let row = all.get(&id).cloned().unwrap_or_default();
    let mut samples = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT o.method, o.status, o.tool, {DISPLAY}, o.time_ms, o.origin_ref, p.raw FROM observation o JOIN path p ON p.id=o.path_id
             JOIN identity i ON i.id=o.identity_id WHERE p.template_id=?1 ORDER BY o.time_ms DESC LIMIT 5"
        ))?;
        let mut q = stmt.query([id])?;
        while let Some(r) = q.next()? {
            samples.push(json!({"method": r.get::<_, String>(0)?, "status": r.get::<_, Option<u16>>(1)?, "tool": r.get::<_, String>(2)?,
                "identity": r.get::<_, String>(3)?, "time_ms": r.get::<_, Option<i64>>(4)?, "ref": r.get::<_, String>(5)?,
                "path": r.get::<_, String>(6)?}));
        }
    }
    let mut declarations = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT a.url, d.method, d.sink, d.confidence, d.line, d.col, oa.url, d.orig_line, d.snippet FROM declaration d
             JOIN artifact a ON a.id=d.artifact_id LEFT JOIN artifact oa ON oa.id=d.orig_artifact_id WHERE d.template_id=?1 LIMIT 20",
        )?;
        let mut q = stmt.query([id])?;
        while let Some(r) = q.next()? {
            let snippet: Option<String> = r.get(8)?;
            declarations.push(json!({"artifact_url": r.get::<_, String>(0)?, "method": r.get::<_, Option<String>>(1)?,
                "sink": r.get::<_, Option<String>>(2)?, "confidence": r.get::<_, Option<String>>(3)?, "line": r.get::<_, u32>(4)?,
                "col": r.get::<_, u32>(5)?, "orig_file": r.get::<_, Option<String>>(6)?.map(|u| u.rsplit('#').next().unwrap_or_default().to_owned()),
                "orig_line": r.get::<_, Option<u32>>(7)?, "snippet": snippet.map(|s| s.chars().take(160).collect::<String>())}));
        }
    }
    let mut incoming = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT h.origin || sp.raw FROM edge e JOIN path sp ON sp.id=e.src_id JOIN path dp ON dp.id=e.dst_id
             JOIN host h ON h.id=sp.host_id WHERE e.kind='refers' AND dp.template_id=?1 LIMIT 20",
        )?;
        for url in stmt.query_map([id], |r| r.get::<_, String>(0))? {
            incoming.push(json!({"kind": "refers", "from": url?}));
        }
        let mut stmt = conn.prepare(
            "SELECT DISTINCT a.url FROM declaration d JOIN artifact a ON a.id=d.artifact_id WHERE d.template_id=?1 AND a.kind='page' LIMIT 20",
        )?;
        for url in stmt.query_map([id], |r| r.get::<_, String>(0))? {
            if incoming.len() < 20 {
                incoming.push(json!({"kind": "links", "from": url?}));
            }
        }
    }
    let mut param_values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT v.location, v.preview FROM value_seen v JOIN observation o ON o.id=v.obs_id JOIN path p ON p.id=o.path_id
             WHERE p.template_id=?1 AND v.role='consumed' LIMIT 500",
        )?;
        let mut q = stmt.query([id])?;
        while let Some(r) = q.next()? {
            let values = param_values.entry(r.get(0)?).or_default();
            if values.len() < 3 {
                values.push(r.get(1)?);
            }
        }
    }
    let params: Vec<Value> = row
        .params
        .iter()
        .map(|p| {
            let values = param_values
                .get(&format!("{}:{}", p.location, p.name))
                .cloned()
                .unwrap_or_default();
            json!({"name": p.name, "in": p.location, "types": p.types, "values": values})
        })
        .collect();
    let count = |sql: &str| -> Result<i64> { Ok(conn.query_row(sql, [id], |r| r.get(0))?) };
    let flows = count(
        "SELECT COUNT(*) FROM value_seen v JOIN observation o ON o.id=v.obs_id JOIN path p ON p.id=o.path_id WHERE p.template_id=?1",
    )?;
    let reflections = count(
        "SELECT COUNT(*) FROM reflection r JOIN observation o ON o.id=r.obs_id JOIN path p ON p.id=o.path_id WHERE p.template_id=?1",
    )?;
    let sample: Option<String> = conn
        .query_row(
            "SELECT raw FROM path WHERE template_id=?1 ORDER BY id LIMIT 1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(json!({
        "id": id, "host": row.host, "template": row.template, "kind": row.kind, "methods": row.methods, "state": row.state,
        "sources": row.sources, "params": params, "statuses": row.statuses, "observations": samples,
        "declarations": declarations, "incoming": incoming,
        "flows": {"values": flows, "reflections": reflections, "see": {"do": "graph_flows", "host": row.host, "prefix": row.template}},
        "sample_url": format!("{}{}", row.host, sample.unwrap_or_else(|| row.template.clone())),
    }))
}

pub fn identity(conn: &Connection, p: &IdentityParams) -> Result<Value> {
    if p.fingerprint.trim().is_empty() {
        return Err(refused(
            "fingerprint must not be empty; graph_summary lists the identities",
            "fingerprint",
            Vec::new(),
        ));
    }
    let label = p.label.as_deref().map(str::trim).filter(|l| !l.is_empty());
    let changed = conn.execute(
        "UPDATE identity SET label=?1 WHERE fingerprint=?2",
        params![label, p.fingerprint],
    )?;
    if changed == 0 {
        let known: Vec<String> = identities(conn)?.into_iter().map(|(fp, _)| fp).collect();
        return Err(refused(
            format!(
                "no identity with fingerprint \"{}\"; graph_summary lists them: {}",
                p.fingerprint,
                known.join(", ")
            ),
            "fingerprint",
            known,
        ));
    }
    Ok(json!({"fingerprint": p.fingerprint, "label": label}))
}

fn confidence_rank(c: &str) -> MinConfidence {
    match c {
        "high" => MinConfidence::High,
        "medium" => MinConfidence::Medium,
        _ => MinConfidence::Low,
    }
}

pub fn secrets(conn: &Connection, p: &SecretsParams) -> Result<Value> {
    let (limit, clamped) = clamp("limit", p.limit, 100, 1000);
    let min = p.min_confidence.unwrap_or(MinConfidence::Medium);
    let wanted: Vec<String> = p
        .categories
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let intel_names = intel::names();
    if !wanted.is_empty() {
        let kingfisher: Vec<(String, String)> = secrets::engine().map_or_default(|e| {
            e.rules()
                .map(|(id, name)| (id.to_ascii_lowercase(), name.to_ascii_lowercase()))
                .collect()
        });
        for w in &wanted {
            let hits = intel_names.iter().any(|n| n.contains(w.as_str()))
                || kingfisher
                    .iter()
                    .any(|(id, name)| id.contains(w.as_str()) || name.contains(w.as_str()));
            if !hits {
                let mut allowed: Vec<String> =
                    intel_names.iter().map(|n| (*n).to_owned()).collect();
                allowed.push("or any Kingfisher rule id substring".to_owned());
                return Err(refused(
                    format!("no secret rule matches category \"{w}\""),
                    "categories",
                    allowed,
                ));
            }
        }
    }
    let host_like = format!("%{}%", p.host.as_deref().unwrap_or(""));
    let mut stmt = conn.prepare(
        "SELECT s.rule_id, s.rule_name, s.category, s.confidence, s.value, hex(s.value_hash), s.part, s.line, s.col, s.context,
                COALESCE(h.origin || pa.raw, a.url) AS place
         FROM secret s
         LEFT JOIN observation o ON o.id=s.obs_id LEFT JOIN path pa ON pa.id=o.path_id LEFT JOIN host h ON h.id=pa.host_id
         LEFT JOIN artifact a ON a.id=s.artifact_id
         WHERE COALESCE(h.origin || pa.raw, a.url) LIKE ?1 ORDER BY s.id",
    )?;
    let mut groups: BTreeMap<(String, String), (Value, u64, Vec<Value>)> = BTreeMap::new();
    let mut order: Vec<(String, String)> = Vec::new();
    let mut q = stmt.query([&host_like])?;
    while let Some(r) = q.next()? {
        let rule_id: String = r.get(0)?;
        let rule_name: String = r.get(1)?;
        let category: String = r.get(2)?;
        let confidence: String = r.get(3)?;
        let lower_id = rule_id.to_ascii_lowercase();
        let named = wanted.iter().any(|w| {
            lower_id.contains(w.as_str()) || rule_name.to_ascii_lowercase().contains(w.as_str())
        });
        if !wanted.is_empty() && !named {
            continue;
        }
        if wanted.is_empty() && category == "intel" && intel::OPT_IN.contains(&rule_id.as_str()) {
            continue;
        }
        let explicit_intel = named && category == "intel";
        if !explicit_intel && confidence_rank(&confidence) < min {
            continue;
        }
        let key = (rule_id.clone(), r.get::<_, String>(5)?);
        let place = json!({"url": r.get::<_, Option<String>>(10)?, "part": r.get::<_, String>(6)?, "line": r.get::<_, u32>(7)?,
            "col": r.get::<_, u32>(8)?, "context": r.get::<_, String>(9)?});
        if let Some((_, n, more)) = groups.get_mut(&key) {
            *n += 1;
            if more.len() < 4 {
                more.push(place);
            }
        } else {
            order.push(key.clone());
            let head = json!({"rule_id": rule_id, "rule_name": rule_name, "category": category, "confidence": confidence,
                "value": r.get::<_, String>(4)?, "first": place});
            groups.insert(key, (head, 1, Vec::new()));
        }
    }
    let total = order.len();
    let cursor = p.cursor.unwrap_or(0);
    let rows: Vec<Value> = order
        .iter()
        .skip(cursor)
        .take(limit)
        .filter_map(|k| groups.get(k))
        .map(|(head, n, more)| {
            let mut v = head.clone();
            v["occurrences"] = json!(n);
            v["more_places"] = json!(more);
            v
        })
        .collect();
    let next = (cursor + rows.len() < total).then_some(cursor + rows.len());
    let mut out = json!({"total": total, "rows": rows, "next_cursor": next});
    if let Some(note) = clamped {
        out["notes"] = json!([note]);
    }
    Ok(out)
}

/// One producer-to-consumer value flow: how often, one value preview, the first refs.
struct FlowGroup {
    count: u64,
    preview: String,
    from_ref: String,
    to_ref: String,
}

pub fn flows(conn: &Connection, p: &FlowsParams) -> Result<Value> {
    let (limit, clamped) = clamp("limit", p.limit, 50, 500);
    let kind = p.kind.unwrap_or_default();
    let host_like = format!("%{}%", p.host.as_deref().unwrap_or(""));
    let prefix = p.prefix.clone().unwrap_or_default();
    let mut rows: Vec<Value> = Vec::new();
    if matches!(kind, FlowKind::Value | FlowKind::All) {
        let mut stmt = conn.prepare(
            "SELECT hp.origin, tp.path, op.method, pv.location, hc.origin, tc.path, oc.method, cv.location, pv.preview,
                    op.origin_ref, oc.origin_ref
             FROM value_seen pv
             JOIN value_seen cv ON cv.value_hash=pv.value_hash AND cv.role='consumed' AND cv.obs_id<>pv.obs_id
             JOIN observation op ON op.id=pv.obs_id JOIN observation oc ON oc.id=cv.obs_id
             JOIN path pp ON pp.id=op.path_id JOIN path pc ON pc.id=oc.path_id
             JOIN template tp ON tp.id=pp.template_id JOIN template tc ON tc.id=pc.template_id
             JOIN host hp ON hp.id=pp.host_id JOIN host hc ON hc.id=pc.host_id
             WHERE pv.role='produced' AND (op.time_ms IS NULL OR oc.time_ms IS NULL OR op.time_ms <= oc.time_ms)
               AND NOT (pv.location LIKE 'cookie:%' AND cv.location LIKE 'cookie:%')
               AND (hp.origin LIKE ?1 OR hc.origin LIKE ?1) AND (tp.path LIKE ?2 OR tc.path LIKE ?2)
             LIMIT 100000",
        )?;
        let mut groups: BTreeMap<Vec<String>, FlowGroup> = BTreeMap::new();
        let mut q = stmt.query(params![host_like, format!("{prefix}%")])?;
        while let Some(r) = q.next()? {
            let key: Vec<String> = (0..8)
                .map(|i| r.get::<_, String>(i))
                .collect::<rusqlite::Result<_>>()?;
            if let Some(group) = groups.get_mut(&key) {
                group.count += 1;
            } else {
                let group = FlowGroup {
                    count: 1,
                    preview: r.get(8)?,
                    from_ref: r.get(9)?,
                    to_ref: r.get(10)?,
                };
                groups.insert(key, group);
            }
        }
        let mut sorted: Vec<(Vec<String>, FlowGroup)> = groups.into_iter().collect();
        sorted.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
        for (
            k,
            FlowGroup {
                count,
                preview,
                from_ref,
                to_ref,
            },
        ) in sorted
        {
            rows.push(json!({"kind": "value",
                "from": {"host": k[0], "template": k[1], "method": k[2], "location": k[3], "ref": from_ref},
                "to": {"host": k[4], "template": k[5], "method": k[6], "location": k[7], "ref": to_ref},
                "count": count, "preview": preview}));
        }
    }
    if matches!(kind, FlowKind::Reflection | FlowKind::All) {
        let mut stmt = conn.prepare(
            "SELECT h.origin, t.path, o.method, r.location, r.name, r.place, COUNT(*), MIN(o.origin_ref)
             FROM reflection r JOIN observation o ON o.id=r.obs_id JOIN path p ON p.id=o.path_id
             JOIN template t ON t.id=p.template_id JOIN host h ON h.id=p.host_id
             WHERE h.origin LIKE ?1 AND t.path LIKE ?2
             GROUP BY h.origin, t.path, o.method, r.location, r.name, r.place ORDER BY COUNT(*) DESC",
        )?;
        let mut q = stmt.query(params![host_like, format!("{prefix}%")])?;
        while let Some(r) = q.next()? {
            rows.push(json!({"kind": "reflection", "host": r.get::<_, String>(0)?, "template": r.get::<_, String>(1)?,
                "method": r.get::<_, String>(2)?, "param": {"in": r.get::<_, String>(3)?, "name": r.get::<_, String>(4)?},
                "place": r.get::<_, String>(5)?, "count": r.get::<_, i64>(6)?, "ref": r.get::<_, String>(7)?}));
        }
    }
    Ok(page(rows, p.cursor, limit, clamped))
}

/// One observation's status, for diffs.
struct StatusRow {
    origin: String,
    template: String,
    method: String,
    who: String,
    status: Option<u16>,
    time: Option<i64>,
}

/// Statuses of two sides (identities, or before and after a time) per `(origin, template, method)`.
type Sides = BTreeMap<(String, String, String), (BTreeSet<u16>, BTreeSet<u16>)>;

fn statuses_by(conn: &Connection, host_like: &str) -> Result<Vec<StatusRow>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT h.origin, t.path, o.method, {DISPLAY}, o.status, o.time_ms FROM observation o
         JOIN path p ON p.id=o.path_id JOIN template t ON t.id=p.template_id JOIN host h ON h.id=p.host_id
         JOIN identity i ON i.id=o.identity_id WHERE h.origin LIKE ?1"
    ))?;
    let rows = stmt
        .query_map([host_like], |r| {
            Ok(StatusRow {
                origin: r.get(0)?,
                template: r.get(1)?,
                method: r.get(2)?,
                who: r.get(3)?,
                status: r.get(4)?,
                time: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(rows)
}

fn success(set: &BTreeSet<u16>) -> bool {
    set.iter().any(|s| (200..300).contains(s))
}

fn denied_only(set: &BTreeSet<u16>) -> bool {
    !set.is_empty() && set.iter().all(|s| matches!(s, 401 | 403))
}

/// One page of `rows` with `total` and `next_cursor`, and the limit clamp note.
fn page<T: Serialize>(
    rows: Vec<T>,
    cursor: Option<usize>,
    limit: usize,
    clamped: Option<String>,
) -> Value {
    let total = rows.len();
    let cursor = cursor.unwrap_or(0);
    let page: Vec<T> = rows.into_iter().skip(cursor).take(limit).collect();
    let next = (cursor + page.len() < total).then_some(cursor + page.len());
    let mut out = json!({"total": total, "rows": page, "next_cursor": next});
    if let Some(note) = clamped {
        out["notes"] = json!([note]);
    }
    out
}

pub fn diff(conn: &Connection, p: &DiffParams) -> Result<Value> {
    let (limit, clamped) = clamp("limit", p.limit, 100, 1000);
    let host_like = format!("%{}%", p.host.as_deref().unwrap_or(""));
    let mode = p.mode.ok_or_else(|| {
        refused(
            "needs 'mode': identity (a against b) or time (since since_ms)",
            "mode",
            vec!["identity".to_owned(), "time".to_owned()],
        )
    })?;
    let rows = match mode {
        DiffMode::Identity => diff_identity(conn, p, &host_like)?,
        DiffMode::Time => diff_time(conn, p, &host_like)?,
    };
    Ok(page(rows, p.cursor, limit, clamped))
}

/// Endpoints where identity `a` and `b` got different statuses, access-control signals first.
fn diff_identity(conn: &Connection, p: &DiffParams, host_like: &str) -> Result<Vec<Value>> {
    let missing = |param: &'static str| {
        refused(
            format!("mode identity needs '{param}' (an identity label or fingerprint)"),
            param,
            Vec::new(),
        )
    };
    let a = identity_name(conn, p.a.as_deref().ok_or_else(|| missing("a"))?, "a")?;
    let b = identity_name(conn, p.b.as_deref().ok_or_else(|| missing("b"))?, "b")?;
    let mut by: Sides = BTreeMap::new();
    for row in statuses_by(conn, host_like)? {
        let Some(status) = row.status else { continue };
        let entry = by
            .entry((row.origin, row.template, row.method))
            .or_default();
        if row.who == a {
            entry.0.insert(status);
        } else if row.who == b {
            entry.1.insert(status);
        }
    }
    let mut rows = Vec::new();
    for ((host, template, method), (sa, sb)) in by {
        let signal = match (sa.is_empty(), sb.is_empty()) {
            (true, true) => continue,
            (false, true) => "only_a",
            (true, false) => "only_b",
            _ if success(&sb) && denied_only(&sa) => "b_success_where_a_denied",
            _ if success(&sa) && denied_only(&sb) => "a_success_where_b_denied",
            _ if outcomes(&sa) != outcomes(&sb) => "differs",
            _ => continue,
        };
        rows.push(json!({"host": host, "template": template, "method": method, "a_statuses": sa, "b_statuses": sb, "signal": signal}));
    }
    rows.sort_by_key(|r| match r["signal"].as_str() {
        Some("b_success_where_a_denied" | "a_success_where_b_denied") => 0,
        Some("differs") => 1,
        _ => 2,
    });
    Ok(rows)
}

/// Status classes, with 304 counted as success: a browser's cached 304 against a 200 is no
/// access difference.
fn outcomes(statuses: &BTreeSet<u16>) -> BTreeSet<u16> {
    statuses
        .iter()
        .map(|s| if *s == 304 { 2 } else { s / 100 })
        .collect()
}

/// Endpoints first requested, or answering differently, since `since_ms`.
fn diff_time(conn: &Connection, p: &DiffParams, host_like: &str) -> Result<Vec<Value>> {
    let since = p.since_ms.ok_or_else(|| {
        refused(
            "mode time needs 'since_ms' (epoch milliseconds)",
            "since_ms",
            Vec::new(),
        )
    })?;
    // A request without a response still counts as seen: status 0, left out of the output.
    let mut by: Sides = BTreeMap::new();
    for row in statuses_by(conn, host_like)? {
        let entry = by
            .entry((row.origin, row.template, row.method))
            .or_default();
        let side = if row.time.is_some_and(|t| t >= since) {
            &mut entry.1
        } else {
            &mut entry.0
        };
        side.insert(row.status.unwrap_or(0));
    }
    let clean = |s: &BTreeSet<u16>| s.iter().copied().filter(|x| *x != 0).collect::<Vec<u16>>();
    let mut rows = Vec::new();
    for ((host, template, method), (before, after)) in by {
        let change = if before.is_empty() && !after.is_empty() {
            "new"
        } else if !after.is_empty() && before != after {
            "status_changed"
        } else {
            continue;
        };
        rows.push(
            json!({"host": host, "template": template, "method": method, "change": change,
            "before": clean(&before), "after": clean(&after)}),
        );
    }
    Ok(rows)
}
