//! Arguments and results of the `data_*` tools, shared by `raijin mcp` and `raijin data`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clap::ValueEnum;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use super::store::{UPSTREAM, manifest};
use super::{
    Entry, Filters, Kind, Library, Source, browser_name, category_matches, haystack, matches,
    norm_term, query_words,
};
use crate::mcp::error::{Code, ToolError};
use crate::util::{suggest, truncate_utf8};

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListArgs {
    /// Only this source: xss, url, bchecks, bambdas or custom.
    pub source: Option<Source>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchArgs {
    #[serde(flatten)]
    pub filters: Filters,
    /// Rows to return (default 20, max 200).
    pub limit: Option<usize>,
    /// Rows to skip (default 0); the result's `next_offset` continues.
    pub offset: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetArgs {
    /// Entry id from `data_search` (`xss:events/onload/svg`, `bchecks:<path>`, `custom:<category>/<hash>`).
    pub id: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct PayloadsArgs {
    #[serde(flatten)]
    pub filters: Filters,
    /// Host put in place of <attacker> (URL cheat sheet): one you control.
    pub attacker: Option<String>,
    /// Host put in place of <allowed> (URL cheat sheet): the one the target trusts.
    pub allowed: Option<String>,
    /// Payloads to return (default 100, max 2000).
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddArgs {
    /// payload (default), bcheck or bambda.
    pub kind: Option<Kind>,
    /// Payload file (data/payloads/<category>.json), or a subfolder for a script; letters, digits, '_' and '-'.
    pub category: Option<String>,
    /// The payload string (kind payload).
    pub payload: Option<String>,
    /// Where and why it worked (kind payload).
    pub description: Option<String>,
    /// Tags (kind payload).
    pub tags: Option<Vec<String>>,
    /// The context it fits, e.g. "attribute, double quotes" (kind payload).
    pub context: Option<String>,
    /// File name without extension (kind bcheck or bambda); letters, digits, '_' and '-'.
    pub name: Option<String>,
    /// The whole `BCheck` (starting with `metadata:`) or Bambda (kind bcheck or bambda).
    pub script: Option<String>,
    /// Replace an existing script file of that name.
    pub overwrite: Option<bool>,
    /// kind bcheck: false saves a script the `BCheck` check rejects (see `bcheck_validate`).
    pub validate: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportArgs {
    /// Id of a `BCheck` or Bambda (`data_search` with kind bcheck or bambda).
    pub id: String,
    /// Burp project to import into (default: the running one).
    pub project: Option<String>,
    /// false imports a `BCheck` the `BCheck` check rejects; Burp judges it.
    pub validate: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateArgs {
    /// Only this source: xss, url, bchecks or bambdas (default: all four).
    pub source: Option<UpdateSource>,
}

/// A source `data_update` downloads: every [`Source`] but `custom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum UpdateSource {
    Xss,
    Url,
    Bchecks,
    Bambdas,
}

impl From<UpdateSource> for Source {
    fn from(s: UpdateSource) -> Self {
        match s {
            UpdateSource::Xss => Self::Xss,
            UpdateSource::Url => Self::Url,
            UpdateSource::Bchecks => Self::Bchecks,
            UpdateSource::Bambdas => Self::Bambdas,
        }
    }
}

const SEARCH_LIMIT: usize = 20;
const SEARCH_MAX: usize = 200;
const PAYLOAD_LIMIT: usize = 100;
const PAYLOAD_MAX: usize = 2000;
/// Bytes of a payload shown in a search row.
const ROW_PAYLOAD_BYTES: usize = 300;
const DAY_MS: u64 = 24 * 3600 * 1000;

/// `requested` (else `default`) capped at `max`, and the cap when it applied.
fn clamp(requested: Option<usize>, default: usize, max: usize) -> (usize, Option<usize>) {
    let wanted = requested.unwrap_or(default);
    if wanted > max {
        (max, Some(max))
    } else {
        (wanted, None)
    }
}

fn categories<'a>(entries: impl Iterator<Item = &'a Entry>) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for e in entries {
        *out.entry(e.category.clone()).or_insert(0) += 1;
    }
    out
}

/// `upstream`'s sources with their cache state, and `custom`'s counts.
pub fn list(
    root: &Path,
    custom_dir: Option<&Path>,
    upstream: &Library,
    custom: &Library,
    now: u64,
    only: Option<Source>,
) -> Value {
    let sources: Vec<Value> = UPSTREAM
        .iter()
        .filter(|up| only.is_none_or(|s| s == up.source))
        .map(|up| match manifest(root, up.source) {
            Some(m) => {
                let mine: Vec<&Entry> = upstream
                    .entries
                    .iter()
                    .filter(|e| e.source == up.source)
                    .collect();
                json!({
                    "source": up.source,
                    "repo": up.repo,
                    "branch": up.branch,
                    "license": up.license,
                    "commit": m.commit,
                    "fetched_at_ms": m.fetched_at_ms,
                    "age_days": now.saturating_sub(m.fetched_at_ms) / DAY_MS,
                    "entries": mine.len(),
                    "categories": categories(mine.into_iter()),
                })
            }
            None => json!({"source": up.source, "repo": up.repo, "missing": true}),
        })
        .collect();
    let mut value = json!({
        "cache_dir": root.display().to_string(),
        "custom_dir": custom_dir.map(|d| d.display().to_string()),
        "sources": sources,
    });
    if only.is_none_or(|s| s == Source::Custom) {
        value["custom"] = json!({
            "entries": custom.entries.len(),
            "categories": categories(custom.entries.iter()),
        });
    }
    let warnings: Vec<&super::Warning> = upstream.warnings.iter().chain(&custom.warnings).collect();
    value["warnings"] = json!(warnings);
    value
}

/// One search row: what tells entries apart, the vector of a payload (cut), never a whole script.
fn row(e: &Entry) -> Value {
    let mut r = json!({
        "id": e.id,
        "source": e.source,
        "kind": e.kind,
        "category": e.category,
        "title": e.title,
    });
    if let Some(d) = &e.description
        && *d != e.title
    {
        r["description"] = json!(d);
    }
    if !e.tags.is_empty() {
        r["tags"] = json!(e.tags);
    }
    if !e.browsers.is_empty() {
        r["browsers"] = json!(e.browsers);
    }
    if let Some(i) = e.interaction {
        r["interaction"] = json!(i);
    }
    if let Some(c) = &e.context {
        r["context"] = json!(c);
    }
    if e.kind == Kind::Payload {
        let cut = truncate_utf8(&e.payload, ROW_PAYLOAD_BYTES);
        r["payload"] = json!(cut);
        if cut.len() < e.payload.len() {
            r["truncated"] = json!(true);
        }
    }
    r
}

/// Most categories or browsers an `invalid_enum` of a filter lists.
const MAX_ALLOWED: usize = 20;

/// `values` for `allowed`: the ones nearest `got` first, then the rest in the order given, at most
/// [`MAX_ALLOWED`]; and the nearest ones for `did_you_mean`.
fn allowed_and_near(got: &str, values: &[String]) -> (Vec<Value>, Vec<String>) {
    let near: Vec<String> = suggest(got, values.iter().map(String::as_str), 3)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut allowed: Vec<String> = near.clone();
    allowed.extend(values.iter().filter(|v| !near.contains(v)).cloned());
    allowed.truncate(MAX_ALLOWED);
    (allowed.into_iter().map(Value::String).collect(), near)
}

/// `f` checked against the entries its `source` and `kind` select, for `tool`: a category in
/// another form (`Restricted Characters`, `Filter/Proxy/HTTP/`) is read as the one entries use, a
/// source name (`xss`) as `source`, `<category>/<tag>` as both ([`category_and_tag`]), a browser
/// alias (`chromium`) as its name unless entries use the name as given (`edge`); a category or
/// browser no entry has is `invalid_enum`. Each reading is noted. Without entries (a source not
/// downloaded) nothing is checked.
fn checked_filters(
    tool: &str,
    entries: &[&Entry],
    filters: &Filters,
) -> Result<(Filters, Vec<String>), ToolError> {
    if let Some((c, source)) = source_as_category(entries, filters) {
        let as_source = Filters {
            source: Some(source),
            category: None,
            ..filters.clone()
        };
        let (f, mut notes) = checked_filters(tool, entries, &as_source)?;
        let c = c.trim();
        let note = if c.eq_ignore_ascii_case(source.as_str()) {
            format!("read 'category' \"{c}\" as 'source'")
        } else {
            format!(
                "read 'category' \"{c}\" as 'source' \"{}\"",
                source.as_str()
            )
        };
        notes.insert(0, note);
        return Ok((f, notes));
    }
    let mut f = filters.clone();
    let mut notes = Vec::new();
    let pool: Vec<&Entry> = entries
        .iter()
        .copied()
        .filter(|e| f.source.is_none_or(|s| s == e.source) && f.kind.is_none_or(|k| k == e.kind))
        .collect();
    if pool.is_empty() {
        return Ok((f, notes));
    }
    let source = f.source;
    let see = || match source {
        Some(s) => json!({"do": "data_list", "source": s}),
        None => json!({"do": "data_list"}),
    };
    if let Some(raw) = f.category.clone().filter(|c| !c.trim().is_empty()) {
        // `Filter/Proxy/HTTP/` is `Filter/Proxy/HTTP`.
        let c = raw.trim().trim_end_matches('/').to_owned();
        if let Some(e) = pool.iter().find(|e| category_matches(&e.category, &c)) {
            let depth = c.split('/').count();
            let actual = e
                .category
                .split('/')
                .take(depth)
                .collect::<Vec<_>>()
                .join("/");
            if !actual.eq_ignore_ascii_case(&c) {
                notes.push(format!("matched 'category' \"{raw}\" to \"{actual}\""));
            } else if c != raw.trim() {
                notes.push(format!(
                    "dropped the trailing '/' of 'category' \"{raw}\": read as \"{actual}\""
                ));
            }
            f.category = Some(actual);
        } else {
            let (category, tag) = category_and_tag(tool, entries, &pool, &f, &c, see())?;
            notes.push(format!(
                "read 'category' \"{raw}\" as category \"{category}\" + tag \"{tag}\""
            ));
            f.category = Some(category);
            if f.tag.as_deref().is_none_or(str::is_empty) {
                f.tag = Some(tag);
            }
        }
    }
    if let Some(b) = f.browser.clone().filter(|b| !b.trim().is_empty()) {
        let browsers: BTreeSet<String> = pool
            .iter()
            .flat_map(|e| e.browsers.iter().map(|x| x.to_lowercase()))
            .collect();
        // A name the data uses as written wins over an alias (`edge` is not `chrome`).
        let lower = b.trim().to_lowercase();
        let name = if browsers.contains(&lower) {
            lower
        } else {
            browser_name(&b)
        };
        if !browsers.contains(&name) {
            let known: Vec<String> = browsers.iter().cloned().collect();
            let (allowed, near) = allowed_and_near(&name, &known);
            let listed = if browsers.is_empty() {
                "the selected entries name no browser"
            } else {
                "'allowed' lists the browsers entries name"
            };
            return Err(ToolError::new(
                Code::InvalidEnum,
                format!("{tool}: no entry has browser \"{b}\"; {listed}."),
            )
            .param("browser")
            .got(json!(b))
            .allowed(allowed)
            .did_you_mean(near)
            .see(see()));
        }
        if name != b.trim().to_lowercase() {
            notes.push(format!("matched 'browser' \"{b}\" to \"{name}\""));
        }
        f.browser = Some(name);
    }
    Ok((f, notes))
}

/// The category of `filters` and the source it names (`category:"xss"`, `"bcheck"`: a source name,
/// singular or plural), when no source is given and no entry has that category.
fn source_as_category<'a>(entries: &[&Entry], filters: &'a Filters) -> Option<(&'a str, Source)> {
    if filters.source.is_some() {
        return None;
    }
    let c = filters.category.as_deref()?;
    let source = Source::value_variants()
        .iter()
        .copied()
        .find(|s| norm_term(s.as_str()) == norm_term(c))?;
    (!entries.iter().any(|e| category_matches(&e.category, c))).then_some((c, source))
}

/// A category `c` (`f.category` as given) no entry of `pool` has, for `tool`:
/// `<category>/.../<tag>` whose last segment is a tag of an entry in that category is read as
/// both. An entry id (`events/onload/svg`) is `invalid_arguments` with a `data_get` retry; anything
/// else `invalid_enum` with `did_you_mean` the nearest categories of every source
/// ([`nearest_categories`]), `allowed` the categories of `pool` (each source's together, the
/// nearest first), `see`, and `retry` when one category is clearly meant and the call runs with
/// it ([`category_retry`]).
fn category_and_tag(
    tool: &str,
    entries: &[&Entry],
    pool: &[&Entry],
    f: &Filters,
    c: &str,
    see: Value,
) -> Result<(String, String), ToolError> {
    let raw = f.category.as_deref().unwrap_or(c);
    if let Ok((e, _)) = find(entries, c, "data_get") {
        return Err(ToolError::new(
            Code::InvalidArguments,
            format!("{tool}: 'category' \"{raw}\" is the id of an entry; get it with data_get."),
        )
        .param("category")
        .got(json!(raw))
        .retry(json!({"do": "data_get", "id": e.id})));
    }
    if let Some((head, tail)) = c.split_once('/') {
        let tag = tail.rsplit('/').next().unwrap_or_default().trim();
        let tagged = pool.iter().find(|e| {
            category_matches(&e.category, head)
                && e.tags.iter().any(|x| x.eq_ignore_ascii_case(tag))
        });
        if let Some(e) = tagged {
            let category = e.category.split('/').next().unwrap_or_default();
            return Ok((category.to_owned(), tag.to_owned()));
        }
    }
    let every = source_categories(entries);
    let (near, clear) = nearest_categories(c, &every, 3);
    let mut cats: Vec<String> = near
        .iter()
        .filter(|n| pool.iter().any(|e| e.category == **n))
        .cloned()
        .collect();
    for cat in source_categories(pool) {
        if !cats.contains(&cat) {
            cats.push(cat);
        }
    }
    cats.truncate(MAX_ALLOWED);
    let mut error = ToolError::new(
        Code::InvalidEnum,
        format!(
            "{tool}: no entry has category \"{c}\"; 'allowed' lists categories of the selected data."
        ),
    )
    .param("category")
    .got(json!(c))
    .allowed(cats.into_iter().map(Value::String).collect());
    if clear && let Some(call) = category_retry(tool, entries, f, &near[0]) {
        error = error.retry(call);
    }
    Err(error.did_you_mean(near).see(see))
}

/// The categories of `entries` without duplicates, each source's together in [`Source`] order.
fn source_categories(entries: &[&Entry]) -> Vec<String> {
    let order = |s: Source| Source::value_variants().iter().position(|v| *v == s);
    let by_source: BTreeSet<(Option<usize>, &str)> = entries
        .iter()
        .map(|e| (order(e.source), e.category.as_str()))
        .collect();
    let mut cats: Vec<String> = Vec::new();
    for (_, cat) in by_source {
        if !cats.iter().any(|x| x == cat) {
            cats.push(cat.to_owned());
        }
    }
    cats
}

/// The words of a category or a value given for one: each piece between `-`, `_`, `/` and spaces
/// in [`norm_term`] form (`url-validation-allow-list-bypass` -> url, validation, allow, list, bypass).
fn category_words(s: &str) -> BTreeSet<String> {
    s.split(['-', '_', '/', ' '])
        .filter(|w| !w.trim().is_empty())
        .map(norm_term)
        .collect()
}

/// Up to `n` of `categories` nearest `got`, nearest first, and whether the first is clearly the one
/// meant. Ranked by the words shared with `got` ([`category_words`]) plus one when the category (or
/// its last `/` segment) starts with `got` (`waf` -> `waf_bypass_global_obj`), then by edit
/// distance ([`suggest`]'s rule, which also admits a category sharing no word). Clear: the first
/// ranks above every other and shares two points with `got` or is near it by edit distance.
fn nearest_categories(got: &str, categories: &[String], n: usize) -> (Vec<String>, bool) {
    let want = category_words(got);
    let g = crate::mcp::error::norm(got);
    let by_edit = suggest(got, categories.iter().map(String::as_str), categories.len());
    let mut ranked: Vec<(Reverse<usize>, usize, &str)> = categories
        .iter()
        .filter_map(|cat| {
            let shared = category_words(cat).intersection(&want).count();
            let normed = crate::mcp::error::norm(cat);
            let last = normed.rsplit('/').next().unwrap_or_default();
            let prefix = g.chars().count() >= 3
                && normed != g
                && (normed.starts_with(&g) || last.starts_with(&g));
            let score = shared + usize::from(prefix);
            let edit = by_edit.iter().position(|e| *e == cat.as_str());
            (score > 0 || edit.is_some())
                .then(|| (Reverse(score), edit.unwrap_or(usize::MAX), cat.as_str()))
        })
        .collect();
    ranked.sort_unstable();
    ranked.dedup_by(|a, b| a.2 == b.2);
    let clear = match ranked.as_slice() {
        [] => false,
        [(Reverse(score), edit, _), rest @ ..] => {
            let above = rest
                .first()
                .is_none_or(|(Reverse(next), _, _)| next < score);
            above && (*score >= 2 || *edit != usize::MAX)
        }
    };
    let near = ranked
        .into_iter()
        .take(n)
        .map(|(_, _, cat)| cat.to_owned())
        .collect();
    (near, clear)
}

/// `tool`'s call with filters `f` and `category`, its source set to the category's when `f` names
/// another; None unless that call selects entries in `category` and its filters check.
fn category_retry(tool: &str, entries: &[&Entry], f: &Filters, category: &str) -> Option<Value> {
    let home = entries.iter().find(|e| e.category == category)?.source;
    let fixed = Filters {
        category: Some(category.to_owned()),
        source: f.source.map(|_| home),
        ..f.clone()
    };
    // Checked only once the category is known to select entries, so this never recurses here.
    let selects = entries.iter().any(|e| {
        fixed.source.is_none_or(|s| s == e.source)
            && fixed.kind.is_none_or(|k| k == e.kind)
            && e.category == category
    });
    if !selects {
        return None;
    }
    checked_filters(tool, entries, &fixed).ok()?;
    let mut call = serde_json::Map::new();
    call.insert("do".to_owned(), json!(tool));
    if let Ok(Value::Object(filters)) = serde_json::to_value(&fixed) {
        call.extend(
            filters
                .into_iter()
                .filter(|(_, v)| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty())),
        );
    }
    Some(Value::Object(call))
}

/// `e` with `extra` (the call's arguments besides its filters) added to its `retry` call.
fn retry_with(e: ToolError, extra: &[(&str, Option<Value>)]) -> ToolError {
    let Some(Value::Object(mut call)) = e.retry.clone() else {
        return e;
    };
    if call.get("do").and_then(Value::as_str) == Some("data_get") {
        return e;
    }
    let given = extra.iter().filter_map(|(k, v)| Some((*k, v.as_ref()?)));
    for (k, v) in given {
        call.insert(k.to_owned(), v.clone());
    }
    e.retry(Value::Object(call))
}

/// Why `f` matched nothing, as notes: a tag no entry of the selected source and kind has (with the
/// closest ones), and each query word no entry contains (with how many the other words match).
fn zero_notes(entries: &[&Entry], f: &Filters) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(t) = f.tag.as_deref().filter(|t| !t.is_empty()) {
        let tags: BTreeSet<&str> = entries
            .iter()
            .filter(|e| {
                f.source.is_none_or(|s| s == e.source) && f.kind.is_none_or(|k| k == e.kind)
            })
            .flat_map(|e| e.tags.iter().map(String::as_str))
            .collect();
        if !tags.iter().any(|x| x.eq_ignore_ascii_case(t)) {
            let near = suggest(t, tags.iter().copied(), 3);
            notes.push(if near.is_empty() {
                format!("no entry has tag \"{t}\"")
            } else {
                format!("no entry has tag \"{t}\"; closest: {}", near.join(", "))
            });
        }
    }
    if let Some(q) = f.query.as_deref() {
        let unqueried = Filters {
            query: None,
            ..f.clone()
        };
        let hays: Vec<String> = entries
            .iter()
            .filter(|e| matches(e, &unqueried))
            .map(|e| haystack(e))
            .collect();
        let holds =
            |text: &str, token: &str| query_words(token).iter().all(|w| text.contains(w.as_str()));
        let (present, missing): (Vec<&str>, Vec<&str>) = q
            .split_whitespace()
            .partition(|token| hays.iter().any(|h| holds(h, token)));
        let alone = if present.is_empty() {
            String::new()
        } else {
            let n = hays
                .iter()
                .filter(|h| present.iter().all(|token| holds(h, token)))
                .count();
            format!("; \"{}\" alone matches {n}", present.join(" "))
        };
        notes.extend(
            missing
                .iter()
                .map(|m| format!("no entry contains \"{m}\"{alone}")),
        );
    }
    notes
}

/// Search rows for `args`: the target's own (`custom`) rows first, then by how many query words
/// the title holds, most first, else in entry order; notes say how filters were read and, without
/// hits, why.
pub fn search(entries: &[&Entry], args: &SearchArgs) -> Result<(Value, Vec<String>), ToolError> {
    let (filters, mut notes) =
        checked_filters("data_search", entries, &args.filters).map_err(|e| {
            retry_with(
                e,
                &[
                    ("limit", args.limit.map(|v| json!(v))),
                    ("offset", args.offset.map(|v| json!(v))),
                ],
            )
        })?;
    let (limit, clamped) = clamp(args.limit, SEARCH_LIMIT, SEARCH_MAX);
    let offset = args.offset.unwrap_or(0);
    let mut hits: Vec<&&Entry> = entries.iter().filter(|e| matches(e, &filters)).collect();
    let words = filters.query.as_deref().map_or_default(query_words);
    hits.sort_by_cached_key(|e| {
        let title = e.title.to_lowercase().replace(['-', '_'], " ");
        let in_title = words.iter().filter(|w| title.contains(w.as_str())).count();
        (e.source != Source::Custom, Reverse(in_title))
    });
    let rows: Vec<Value> = hits
        .iter()
        .skip(offset)
        .take(limit)
        .map(|e| row(e))
        .collect();
    let mut value = json!({"total": hits.len(), "offset": offset});
    if !rows.is_empty() && offset + rows.len() < hits.len() {
        value["next_offset"] = json!(offset + rows.len());
    }
    value["rows"] = json!(rows);
    if let Some(max) = clamped {
        value["limit_clamped_to"] = json!(max);
    }
    if hits.is_empty() {
        notes.extend(zero_notes(entries, &filters));
        notes.extend(without_category_note(entries, &filters));
    }
    Ok((value, notes))
}

/// For a search with a `category` and no hit: how many entries match without it, and the
/// category holding most of them (`"no parentheses" matches 19 without 'category'
/// (restricted_characters: 19)`).
fn without_category_note(entries: &[&Entry], f: &Filters) -> Option<String> {
    f.category.as_deref().filter(|c| !c.is_empty())?;
    let unfiltered = Filters {
        category: None,
        ..f.clone()
    };
    let mut by_category: BTreeMap<&str, usize> = BTreeMap::new();
    let matching = entries.iter().filter(|e| matches(e, &unfiltered));
    for e in matching {
        *by_category.entry(e.category.as_str()).or_default() += 1;
    }
    let n: usize = by_category.values().sum();
    // Most hits; on a tie the first category by name.
    let (top, k) = by_category
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))?;
    let what = match f.query.as_deref().filter(|q| !q.trim().is_empty()) {
        Some(q) => format!("\"{q}\" matches"),
        None => "the other filters match".to_owned(),
    };
    Some(format!("{what} {n} without 'category' ({top}: {k})"))
}

/// The entry `id` names, and a note when it was read leniently: in another case, or without its
/// `<source>:` prefix, when that names one entry. `tool` is the call made; only `data_get` gets a
/// `retry` with the one near id.
pub fn find<'a>(
    entries: &[&'a Entry],
    id: &str,
    tool: &str,
) -> Result<(&'a Entry, Option<String>), ToolError> {
    // An id copied from a file name, with spaces, reads as its slug.
    let slug = super::parse::id_slug(id);
    if let Some(e) = entries.iter().find(|e| e.id == id || e.id == slug) {
        return Ok((e, None));
    }
    let t = id.trim();
    if t.len() >= 2 && t.starts_with('<') && t.ends_with('>') {
        return Err(ToolError::new(
            Code::PlaceholderValue,
            format!("{tool}: 'id' is the placeholder {t:?}; take a real id from data_search"),
        )
        .param("id")
        .got(json!(id))
        .see(json!({"do": "data_search"})));
    }
    let only = |hits: Vec<&'a Entry>| match hits[..] {
        [one] => Some(one),
        _ => None,
    };
    let same = |e: &Entry, want: &str| e.id.eq_ignore_ascii_case(want);
    if let Some(e) = only(
        entries
            .iter()
            .copied()
            .filter(|e| same(e, t) || same(e, &slug))
            .collect(),
    ) {
        return Ok((
            e,
            Some(format!("matched id case-insensitively to \"{}\"", e.id)),
        ));
    }
    if let Some(e) = only(
        entries
            .iter()
            .copied()
            .filter(|e| {
                let prefix = e.source.as_str();
                same(e, &format!("{prefix}:{t}")) || same(e, &format!("{prefix}:{slug}"))
            })
            .collect(),
    ) {
        return Ok((e, Some(format!("read id as \"{}\"", e.id))));
    }
    let near: Vec<String> = suggest(id, entries.iter().map(|e| e.id.as_str()), 3)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let words = id.rsplit(['/', ':']).next().unwrap_or(id);
    let mut error = ToolError::new(Code::NotFound, format!("no data entry {id:?}"))
        .param("id")
        .got(json!(id))
        .see(json!({"do": "data_search", "query": words}));
    // Reading is safe to retry; an import of another script is not.
    if let [one] = near.as_slice()
        && tool == "data_get"
    {
        error = error.retry(json!({"do": tool, "id": one}));
    }
    Err(error.did_you_mean(near))
}

pub fn get(entries: &[&Entry], id: &str) -> Result<(Value, Option<String>), ToolError> {
    let (e, note) = find(entries, id, "data_get")?;
    serde_json::to_value(e)
        .map(|v| (v, note))
        .map_err(|e| ToolError::new(Code::Internal, e.to_string()))
}

/// The payload strings of the matching payload entries, placeholders filled, without duplicates.
pub fn payloads(
    entries: &[&Entry],
    args: &PayloadsArgs,
) -> Result<(Value, Vec<String>), ToolError> {
    if let Some(kind) = args.filters.kind.filter(|k| *k != Kind::Payload) {
        return Err(ToolError::new(
            Code::InvalidEnum,
            "data_payloads returns payload strings only; search scripts with data_search",
        )
        .param("kind")
        .got(json!(kind))
        .allowed(vec![json!("payload")]));
    }
    if let Some(source) = args
        .filters
        .source
        .filter(|s| matches!(s, Source::Bchecks | Source::Bambdas))
    {
        return Err(ToolError::new(
            Code::InvalidEnum,
            format!(
                "data_payloads returns payload strings only; {} holds scripts: search them with data_search",
                source.as_str()
            ),
        )
        .param("source")
        .got(json!(source))
        .allowed(vec![json!("xss"), json!("url"), json!("custom")])
        .see(json!({"do": "data_search", "source": source})));
    }
    let (filters, mut notes) =
        checked_filters("data_payloads", entries, &args.filters).map_err(|e| {
            retry_with(
                e,
                &[
                    ("attacker", args.attacker.as_ref().map(|v| json!(v))),
                    ("allowed", args.allowed.as_ref().map(|v| json!(v))),
                    ("limit", args.limit.map(|v| json!(v))),
                ],
            )
        })?;
    // A strict-mode client sends "" for a host it has none for: filling it in would cut payloads.
    let host = |name: &str, value: Option<&str>, notes: &mut Vec<String>| {
        let value = value.map(str::trim).filter(|v| !v.is_empty())?;
        if value.contains('/') {
            notes.push(format!("'{name}' should be a host (got {value:?})"));
        }
        Some(value.to_owned())
    };
    let attacker = host("attacker", args.attacker.as_deref(), &mut notes);
    let allowed = host("allowed", args.allowed.as_deref(), &mut notes);
    let (limit, clamped) = clamp(args.limit, PAYLOAD_LIMIT, PAYLOAD_MAX);
    let mut seen = BTreeSet::new();
    let mut all = Vec::new();
    for e in entries
        .iter()
        .filter(|e| e.kind == Kind::Payload && matches(e, &filters))
    {
        let mut p = e.payload.clone();
        if let Some(a) = &attacker {
            p = p.replace("<attacker>", a);
        }
        if let Some(a) = &allowed {
            p = p.replace("<allowed>", a);
        }
        if !p.is_empty() && seen.insert(p.clone()) {
            all.push(p);
        }
    }
    let total = all.len();
    if total == 0 {
        notes.extend(zero_notes(entries, &filters));
    }
    all.truncate(limit);
    if all
        .iter()
        .any(|p| p.contains("<attacker>") || p.contains("<allowed>"))
    {
        notes.push(
            "payloads contain <attacker>/<allowed>; pass \"attacker\":\"<host>\" and \"allowed\":\"<host>\""
                .to_owned(),
        );
    }
    let mut value = json!({"total": total, "count": all.len(), "payloads": all});
    if let Some(max) = clamped {
        value["limit_clamped_to"] = json!(max);
    }
    Ok((value, notes))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn payload(id: &str, p: &str) -> Entry {
        Entry::new(
            id.into(),
            Source::Url,
            Kind::Payload,
            "loopback".into(),
            "t".into(),
            p.into(),
            PathBuf::new(),
        )
    }

    #[test]
    fn placeholders_are_filled_or_noted() {
        let a = payload("url:a", "http://<attacker>/?<allowed>");
        let b = payload("url:b", "http://<attacker>/?<allowed>");
        let entries = [&a, &b];
        let args: PayloadsArgs =
            serde_json::from_value(json!({"attacker": "evil.example", "allowed": "good.example"}))
                .expect("args");
        let (value, notes) = payloads(&entries, &args).expect("payloads");
        assert_eq!(
            value["payloads"],
            json!(["http://evil.example/?good.example"])
        );
        assert_eq!(notes, Vec::<String>::new());
        let (_, notes) = payloads(&entries, &PayloadsArgs::default()).expect("raw");
        assert_eq!(notes.len(), 1);
        let bad = PayloadsArgs {
            filters: Filters {
                kind: Some(Kind::Bcheck),
                ..Filters::default()
            },
            ..PayloadsArgs::default()
        };
        assert_eq!(
            payloads(&entries, &bad).expect_err("kind").code,
            Code::InvalidEnum
        );
        let empty: PayloadsArgs =
            serde_json::from_value(json!({"attacker": "", "allowed": " "})).expect("args");
        let (value, notes) = payloads(&entries, &empty).expect("empty hosts");
        assert_eq!(value["payloads"], json!(["http://<attacker>/?<allowed>"]));
        assert_eq!(notes.len(), 1, "{notes:?}");
        let url: PayloadsArgs =
            serde_json::from_value(json!({"attacker": "https://evil.example/"})).expect("args");
        let (_, notes) = payloads(&entries, &url).expect("url host");
        assert!(
            notes
                .iter()
                .any(|n| n.starts_with("'attacker' should be a host")),
            "{notes:?}"
        );
        let scripts: PayloadsArgs =
            serde_json::from_value(json!({"source": "bchecks"})).expect("args");
        let e = payloads(&entries, &scripts).expect_err("scripts");
        assert_eq!(
            (e.code, e.param.as_deref()),
            (Code::InvalidEnum, Some("source"))
        );
    }

    fn search_of(entries: &[&Entry], args: Value) -> Result<(Value, Vec<String>), ToolError> {
        search(entries, &serde_json::from_value(args).expect("args"))
    }

    #[test]
    fn search_pages_and_clamps() {
        let all: Vec<Entry> = (0..5).map(|i| payload(&format!("url:{i}"), "x")).collect();
        let refs: Vec<&Entry> = all.iter().collect();
        let (v, _) = search_of(&refs, json!({"limit": 2, "offset": 2})).expect("search");
        assert_eq!(v["total"], 5);
        assert_eq!(v["next_offset"], 4);
        let (big, _) = search_of(&refs, json!({"limit": 1000})).expect("search");
        assert_eq!(big["limit_clamped_to"], 200);
        let (none, _) = search_of(&refs, json!({"limit": 0})).expect("limit 0");
        assert_eq!(none["total"], 5);
        assert!(none.get("next_offset").is_none(), "{none}");
        let missing = get(&refs, "url:9").expect_err("missing");
        assert_eq!(missing.code, Code::NotFound);
    }

    fn xss(id: &str, category: &str, title: &str, tags: &[&str]) -> Entry {
        let mut e = Entry::new(
            id.into(),
            Source::Xss,
            Kind::Payload,
            category.into(),
            title.into(),
            "<x>".into(),
            PathBuf::new(),
        );
        e.tags = tags.iter().map(|t| (*t).to_owned()).collect();
        e.browsers = vec!["chrome".into()];
        e
    }

    #[test]
    fn filters_in_another_form_are_read_or_refused_with_the_values() {
        let a = xss(
            "xss:restricted_characters/a",
            "restricted_characters",
            "no parens",
            &["a"],
        );
        let b = xss(
            "xss:events/onload/svg",
            "events",
            "onload on svg",
            &["onload", "svg"],
        );
        let refs = [&a, &b];
        let (v, notes) =
            search_of(&refs, json!({"category": "Restricted Characters"})).expect("category");
        assert_eq!(v["total"], 1);
        assert_eq!(
            notes,
            ["matched 'category' \"Restricted Characters\" to \"restricted_characters\""]
        );
        let nope = search_of(&refs, json!({"category": "nope"})).expect_err("unknown");
        assert_eq!(nope.code, Code::InvalidEnum);
        assert_eq!(
            nope.allowed,
            [json!("events"), json!("restricted_characters")]
        );
        let (v, notes) = search_of(&refs, json!({"category": "events/onload"})).expect("id");
        assert_eq!(v["total"], 1, "{notes:?}");
        let (v, notes) = search_of(&refs, json!({"browser": "chromium"})).expect("browser");
        assert_eq!(v["total"], 2);
        assert_eq!(notes, ["matched 'browser' \"chromium\" to \"chrome\""]);
        let safari = search_of(&refs, json!({"browser": "safari"})).expect_err("safari");
        assert_eq!(safari.allowed, [json!("chrome")]);
        let (v, notes) = search_of(&refs, json!({"tag": "on-load"})).expect("tag");
        assert_eq!(v["total"], 0);
        assert_eq!(notes, ["no entry has tag \"on-load\"; closest: onload"]);
        let (_, notes) = search_of(&refs, json!({"query": "svg nowhere"})).expect("query");
        assert_eq!(
            notes,
            ["no entry contains \"nowhere\"; \"svg\" alone matches 1"]
        );
    }

    #[test]
    fn title_hits_come_first() {
        let a = xss("xss:a", "c", "autoconfig actuator", &["beans"]);
        let b = xss("xss:b", "c", "beans actuator", &[]);
        let (v, _) = search_of(&[&a, &b], json!({"query": "beans actuator"})).expect("search");
        assert_eq!(v["rows"][0]["id"], "xss:b");
        assert_eq!(v["rows"][1]["id"], "xss:a");
    }

    #[test]
    fn the_title_holding_most_query_words_comes_first_and_custom_rows_lead() {
        let words = "exposed spring boot beans actuator";
        // Every row holds every word; only the titles differ.
        let mut a = xss("xss:a", "c", "autoconfig actuator", &[]);
        a.description = Some(words.to_owned());
        let mut b = xss("xss:b", "c", "spring boot beans actuator", &[]);
        b.description = Some(words.to_owned());
        let (v, _) = search_of(&[&a, &b], json!({"query": words})).expect("search");
        assert_eq!(v["rows"][0]["id"], "xss:b", "{v}");

        let mut own = xss("custom:waf/svg", "waf-bypass", "svg onload", &[]);
        own.source = Source::Custom;
        let upstream = xss("xss:events/onload/svg", "events", "svg onload", &[]);
        let (v, _) = search_of(&[&upstream, &own], json!({"query": "svg onload"})).expect("search");
        assert_eq!(v["rows"][0]["id"], "custom:waf/svg", "{v}");
    }

    #[test]
    fn a_source_category_id_or_trailing_slash_is_read_as_meant() {
        let a = xss(
            "xss:restricted_characters/a",
            "restricted_characters",
            "no parentheses",
            &[],
        );
        let b = xss(
            "xss:events/onload/svg",
            "events",
            "onload on svg",
            &["onload", "svg"],
        );
        let mut f = xss("bambdas:f", "Filter/Proxy/HTTP", "filter", &[]);
        f.source = Source::Bambdas;
        let refs = [&a, &b, &f];

        let (v, notes) = search_of(&refs, json!({"category": "xss"})).expect("source");
        assert_eq!(v["total"], 2);
        assert_eq!(notes, ["read 'category' \"xss\" as 'source'"]);

        let (slash, _) =
            search_of(&refs, json!({"category": "Filter/Proxy/HTTP/"})).expect("slash");
        let (plain, _) = search_of(&refs, json!({"category": "Filter/Proxy/HTTP"})).expect("plain");
        assert_eq!(slash["total"], plain["total"]);
        assert_eq!(slash["total"], 1);

        let id = search_of(&refs, json!({"category": "events/onload/svg"})).expect_err("id");
        assert_eq!(id.code, Code::InvalidArguments);
        assert_eq!(
            id.retry,
            Some(json!({"do": "data_get", "id": "xss:events/onload/svg"}))
        );

        let nope = search_of(&refs, json!({"category": "classic/ae1d2cc4"})).expect_err("no tag");
        assert_eq!(nope.code, Code::InvalidEnum);

        let (v, notes) = search_of(
            &refs,
            json!({"category": "events", "query": "no parentheses"}),
        )
        .expect("zero");
        assert_eq!(v["total"], 0);
        assert!(
            notes.contains(
                &"\"no parentheses\" matches 1 without 'category' (restricted_characters: 1)"
                    .to_owned()
            ),
            "{notes:?}"
        );
    }

    #[test]
    fn an_invented_category_gets_the_nearest_of_every_source() {
        let mut xss_cats: Vec<Entry> = (0..21)
            .map(|i| xss(&format!("xss:c{i:02}/a"), &format!("c{i:02}"), "t", &[]))
            .collect();
        xss_cats.push(xss("xss:waf/a", "waf_bypass_global_obj", "t", &[]));
        let mut allow = payload("url:allow", "x");
        allow.category = "domain_allow_list_bypass".into();
        let mut split = payload("url:split", "x");
        split.category = "url-spliting_unicode_characters".into();
        let mut refs: Vec<&Entry> = xss_cats.iter().collect();
        refs.extend([&allow, &split]);

        let waf = search_of(&refs, json!({"category": "waf", "limit": 5})).expect_err("waf");
        assert_eq!(waf.code, Code::InvalidEnum);
        assert_eq!(waf.did_you_mean[0], "waf_bypass_global_obj", "{waf:?}");
        assert_eq!(waf.allowed[0], json!("waf_bypass_global_obj"), "{waf:?}");
        assert_eq!(
            waf.retry,
            Some(json!({"do": "data_search", "category": "waf_bypass_global_obj", "limit": 5}))
        );

        // The source in context holds no such category: every source's categories are offered.
        let long = search_of(
            &refs,
            json!({"category": "url-validation-allow-list-bypass", "source": "xss"}),
        )
        .expect_err("long");
        assert_eq!(long.did_you_mean[0], "domain_allow_list_bypass", "{long:?}");
        assert_eq!(
            long.retry,
            Some(
                json!({"do": "data_search", "source": "url", "category": "domain_allow_list_bypass"})
            )
        );

        let vague = search_of(&refs, json!({"category": "unicode_bypass"})).expect_err("a tie");
        assert_eq!(vague.did_you_mean.len(), 3, "{vague:?}");
        assert_eq!(vague.retry, None, "one shared word each is no clear hit");
    }

    #[test]
    fn a_source_name_in_another_number_or_a_trailing_slash_is_noted() {
        let a = xss("xss:events/a", "events", "t", &[]);
        let mut check = xss("bchecks:x", "examples", "t", &[]);
        check.source = Source::Bchecks;
        check.kind = Kind::Bcheck;
        let refs = [&a, &check];
        let (v, notes) = search_of(&refs, json!({"category": "bcheck"})).expect("bcheck");
        assert_eq!(v["total"], 1);
        assert_eq!(
            notes,
            ["read 'category' \"bcheck\" as 'source' \"bchecks\""]
        );
        let (v, notes) = search_of(&refs, json!({"category": "events/"})).expect("slash");
        assert_eq!(v["total"], 1);
        assert_eq!(
            notes,
            ["dropped the trailing '/' of 'category' \"events/\": read as \"events\""]
        );
    }

    #[test]
    fn a_browser_the_data_names_is_not_read_as_an_alias() {
        let mut e = xss("xss:e", "events", "t", &[]);
        e.browsers = vec!["edge".into()];
        let c = xss("xss:c", "events", "t", &[]);
        let (v, notes) = search_of(&[&e, &c], json!({"browser": "edge"})).expect("edge");
        assert_eq!(v["total"], 1);
        assert_eq!(notes, Vec::<String>::new());
    }

    #[test]
    fn an_id_in_another_case_or_without_its_source_is_found() {
        let a = xss("xss:events/onload/svg", "events", "t", &[]);
        let refs = [&a];
        let (_, note) = find(&refs, "xss:events/onload/SVG", "data_get").expect("case");
        assert!(note.is_some());
        let (e, note) = find(&refs, "events/onload/svg", "data_get").expect("prefix");
        assert_eq!(e.id, "xss:events/onload/svg");
        assert_eq!(
            note.as_deref(),
            Some("read id as \"xss:events/onload/svg\"")
        );
        let placeholder = find(&refs, "<id>", "data_get").expect_err("placeholder");
        assert_eq!(placeholder.code, Code::PlaceholderValue);
        let near = find(&refs, "xss:events/onload/sv", "data_get").expect_err("near");
        assert_eq!(
            near.retry,
            Some(json!({"do": "data_get", "id": "xss:events/onload/svg"}))
        );
        let import = find(&refs, "xss:events/onload/sv", "data_import").expect_err("near");
        assert_eq!(
            import.retry, None,
            "an import of another script is never retried"
        );
    }
}
