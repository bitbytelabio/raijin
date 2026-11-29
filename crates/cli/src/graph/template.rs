//! Path templating: raw paths become templates (`/users/{int}`) by typed segments, by collapsing
//! high-cardinality segments, and by matching templates scripts declare.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use rusqlite::{Connection, params};

use super::params::classify;
use super::store;

/// Distinct literal siblings above which a segment becomes `{var}`.
pub const CARDINALITY_THRESHOLD: usize = 8;

const STATIC_EXT: [&str; 15] = [
    "js", "mjs", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map",
    "webp", "mp4",
];

/// Path without query and fragment, `//` collapsed, without a trailing `/` (except the root).
pub fn normalize(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut out = String::with_capacity(path.len() + 1);
    if !path.starts_with('/') {
        out.push('/');
    }
    for ch in path.chars() {
        if ch == '/' && out.ends_with('/') {
            continue;
        }
        out.push(ch);
    }
    if out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    out
}

fn segments(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A segment as its type placeholder, when it is a typed value.
fn typed(segment: &str) -> Option<&'static str> {
    if segment.starts_with('{') || is_file(segment) {
        return None;
    }
    let decoded = percent_decode(segment);
    match classify(&decoded) {
        "int" => Some("{int}"),
        "uuid" => Some("{uuid}"),
        "oid" => Some("{oid}"),
        "hash" => Some("{hash}"),
        "date" => Some("{date}"),
        "token" => Some("{token}"),
        "email" => Some("{email}"),
        _ => None,
    }
}

/// A file name (`main.8f3a2b1c.chunk.js`): hashed names stay literal and keep their extension.
fn is_file(segment: &str) -> bool {
    const FILE_EXT: [&str; 9] = [
        "json", "html", "htm", "txt", "xml", "php", "asp", "aspx", "jsp",
    ];
    segment.rsplit_once('.').is_some_and(|(_, ext)| {
        STATIC_EXT
            .iter()
            .chain(FILE_EXT.iter())
            .any(|e| e.eq_ignore_ascii_case(ext))
    })
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map_or_else(|| s.to_owned(), |(_, v)| v.into_owned())
}

/// The template of every raw path of one host: typed segments, `{var}` for segments with more
/// than [`CARDINALITY_THRESHOLD`] literal siblings, and a declared template when one fits (most
/// literal segments matching; ties to the first by name).
pub fn templatize(host_paths: &[String], declared: &[String]) -> BTreeMap<String, String> {
    let raws: Vec<String> = host_paths.iter().map(|p| normalize(p)).collect();
    let mut typed_segs: Vec<Vec<String>> = raws
        .iter()
        .map(|raw| {
            segments(raw)
                .into_iter()
                .map(|s| typed(&s).map_or(s, str::to_owned))
                .collect()
        })
        .collect();
    let all: Vec<usize> = (0..typed_segs.len()).collect();
    collapse(&mut typed_segs, &all, 0);
    let declared: Vec<(String, Vec<String>)> = {
        let mut d: Vec<String> = declared.iter().map(|p| normalize(p)).collect();
        d.sort();
        d.dedup();
        d.into_iter().map(|p| (p.clone(), segments(&p))).collect()
    };
    let mut out = BTreeMap::new();
    for (i, raw) in raws.iter().enumerate() {
        let raw_segs = segments(raw);
        let best = declared
            .iter()
            .filter(|(_, d)| d.len() == raw_segs.len())
            .filter_map(|(path, d)| {
                let mut literal = 0;
                for (ds, rs) in d.iter().zip(&raw_segs) {
                    if ds.starts_with('{') && ds.ends_with('}') {
                        continue;
                    }
                    if ds != rs {
                        return None;
                    }
                    literal += 1;
                }
                // A template of only holes (`/{id}`) would swallow every path of its depth.
                (literal > 0).then_some((literal, path))
            })
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(a.1)));
        let template = match best {
            Some((_, path)) => path.clone(),
            None => format!("/{}", typed_segs[i].join("/")),
        };
        out.insert(host_paths[i].clone(), template);
    }
    out
}

/// Merges, level by level, sibling literal segments past the threshold into `{var}` (iterative:
/// a path can have any number of segments).
fn collapse(paths: &mut [Vec<String>], members: &[usize], depth: usize) {
    let literal = |s: &str| !s.starts_with('{') && !s.contains('.');
    let mut work: Vec<(Vec<usize>, usize)> = vec![(members.to_vec(), depth)];
    while let Some((members, depth)) = work.pop() {
        let present: Vec<usize> = members
            .into_iter()
            .filter(|&i| paths[i].len() > depth)
            .collect();
        if present.is_empty() {
            continue;
        }
        let distinct: BTreeSet<&str> = present
            .iter()
            .map(|&i| paths[i][depth].as_str())
            .filter(|s| literal(s))
            .collect();
        if distinct.len() > CARDINALITY_THRESHOLD {
            for &i in &present {
                if literal(&paths[i][depth]) {
                    "{var}".clone_into(&mut paths[i][depth]);
                }
            }
        }
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for &i in &present {
            groups.entry(paths[i][depth].clone()).or_default().push(i);
        }
        work.extend(groups.into_values().map(|group| (group, depth + 1)));
    }
}

/// The kind of a template no script declared: `static` by extension, `page` when served as HTML,
/// else `api`.
pub fn path_kind(path: &str, html: bool) -> &'static str {
    let last = path.rsplit('/').next().unwrap_or_default();
    if let Some((_, ext)) = last.rsplit_once('.')
        && STATIC_EXT.iter().any(|e| e.eq_ignore_ascii_case(ext))
    {
        return "static";
    }
    if html { "page" } else { "api" }
}

/// Recomputes the templates of `host`: every raw path's template, template kinds, and drops
/// templates nothing refers to.
pub fn retemplate(conn: &Connection, host: i64) -> Result<()> {
    let mut raws: Vec<(i64, String)> = Vec::new();
    {
        let mut stmt = conn.prepare("SELECT id, raw FROM path WHERE host_id=?1")?;
        for row in stmt.query_map([host], |r| Ok((r.get(0)?, r.get(1)?)))? {
            raws.push(row?);
        }
    }
    let html: BTreeSet<i64> = {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT o.path_id FROM observation o JOIN path p ON p.id=o.path_id WHERE p.host_id=?1 AND o.mime='HTML'",
        )?;
        stmt.query_map([host], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    // Declared templates: the ones a script or page names (kind kept by kind preference).
    let mut declared: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT t.id, t.path, t.kind FROM template t WHERE t.host_id=?1 AND t.kind<>'graphql_op'
             AND EXISTS(SELECT 1 FROM declaration d WHERE d.template_id=t.id)",
        )?;
        for row in stmt.query_map([host], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (id, path, kind) = row?;
            declared.entry(path).or_default().push((id, kind));
        }
    }
    let declared_paths: Vec<String> = declared.keys().cloned().collect();
    let raw_texts: Vec<String> = raws.iter().map(|(_, r)| r.clone()).collect();
    let mapping = templatize(&raw_texts, &declared_paths);
    // Non-declared templates are page when any of their paths was served as HTML.
    let mut html_templates: BTreeSet<String> = BTreeSet::new();
    for (id, raw) in &raws {
        if html.contains(id) {
            html_templates.insert(mapping[raw].clone());
        }
    }
    let now = store::now_ms();
    let mut update =
        conn.prepare("UPDATE path SET template_id=?1 WHERE id=?2 AND template_id IS NOT ?1")?;
    for (id, raw) in &raws {
        let template = &mapping[raw];
        let is_html = html_templates.contains(template);
        let template_id = match declared.get(template) {
            Some(kinds) => pick_declared(kinds, is_html),
            None => store::template_id(conn, host, template, path_kind(template, is_html), now)?,
        };
        update.execute(params![template_id, id])?;
    }
    // A declared api template served as HTML is a page.
    for (path, kinds) in &declared {
        if html_templates.contains(path) {
            for (id, kind) in kinds {
                if kind == "api" {
                    conn.execute(
                        "UPDATE OR IGNORE template SET kind='page' WHERE id=?1",
                        [id],
                    )?;
                }
            }
        }
    }
    conn.execute(
        "DELETE FROM template WHERE host_id=?1
         AND NOT EXISTS(SELECT 1 FROM path p WHERE p.template_id=template.id)
         AND NOT EXISTS(SELECT 1 FROM declaration d WHERE d.template_id=template.id)",
        [host],
    )?;
    Ok(())
}

/// Of the declared templates sharing a path, the one a request matches: a page or client route
/// when it was served as HTML, else an api.
fn pick_declared(kinds: &[(i64, String)], html: bool) -> i64 {
    let order: &[&str] = if html {
        &["page", "client_route", "api", "static"]
    } else {
        &["api", "page", "static", "client_route"]
    };
    order
        .iter()
        .find_map(|k| kinds.iter().find(|(_, kind)| kind == k).map(|(id, _)| *id))
        .unwrap_or(kinds[0].0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(paths: &[&str], declared: &[&str]) -> BTreeMap<String, String> {
        let paths: Vec<String> = paths.iter().map(|p| (*p).to_owned()).collect();
        let declared: Vec<String> = declared.iter().map(|p| (*p).to_owned()).collect();
        templatize(&paths, &declared)
    }

    #[test]
    fn typed_segments_merge() {
        let m = map(&["/users/1", "/users/2/", "/users//3?x=1"], &[]);
        assert!(m.values().all(|t| t == "/users/{int}"), "{m:?}");
    }

    #[test]
    fn more_than_eight_slugs_become_a_variable() {
        let nine: Vec<String> = (0..9)
            .map(|i| format!("/blog/post-{}", char::from(b'a' + i)))
            .collect();
        let refs: Vec<&str> = nine.iter().map(String::as_str).collect();
        assert!(map(&refs, &[]).values().all(|t| t == "/blog/{var}"));
        let eight = &refs[..8];
        assert!(
            map(eight, &[]).iter().all(|(raw, t)| raw == t),
            "eight stay literal"
        );
    }

    #[test]
    fn files_are_never_collapsed() {
        let mut files: Vec<String> = (0..12).map(|i| format!("/static/f{i}.js")).collect();
        files.push("/static/js/main.8f3a2b1c9d0e.chunk.js".to_owned());
        let refs: Vec<&str> = files.iter().map(String::as_str).collect();
        assert!(map(&refs, &[]).iter().all(|(raw, t)| raw == t));
    }

    #[test]
    fn a_declared_template_wins() {
        let m = map(&["/users/7", "/users/me"], &["/users/{id}", "/users/me"]);
        assert_eq!(m["/users/7"], "/users/{id}");
        assert_eq!(m["/users/me"], "/users/me", "the most literal match wins");
        let m = map(&["/login", "/7"], &["/{id}"]);
        assert_eq!(
            m["/login"], "/login",
            "an all-hole template matches nothing"
        );
    }

    #[test]
    fn kinds_by_extension_and_html() {
        assert_eq!(path_kind("/a/app.JS", false), "static");
        assert_eq!(path_kind("/login", true), "page");
        assert_eq!(path_kind("/api/x", false), "api");
    }
}
