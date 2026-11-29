//! The rules a grammar cannot say: metadata fields, where actions run, declared names, request and
//! response properties, function arguments and the `v1-beta` limits. Walks the tree with
//! `Pairs::flatten` and never recurses: pest's stack guard covers parsing only.

use std::collections::HashSet;

use pest::iterators::Pair;

use crate::Report;
use crate::grammar::Rule;

/// Names Burp provides; they cannot be declared.
const RESERVED: [&str; 4] = ["base", "latest", "user_agent", "insertion_point_base_value"];
/// The functions of `function_name` in the grammar; their names cannot be declared either.
const FUNCTIONS: [&str; 10] = [
    "generate_collaborator_address",
    "random_str",
    "to_lower",
    "to_upper",
    "regex_replace",
    "base64_encode",
    "base64_decode",
    "sha256",
    "sha1",
    "md5",
];
const COLLABORATOR: &str = "generate_collaborator_address";
const RANDOM_STR_MAX: u64 = 9_999_999;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Response,
    Request,
    Host,
    Path,
    Insertion,
}

/// The names a script declares, by where they come from.
#[derive(Default)]
struct Names<'i> {
    defines: HashSet<&'i str>,
    eaches: HashSet<&'i str>,
    requests: HashSet<&'i str>,
}

/// One issue at a byte offset of the script.
pub(crate) type Pending = (usize, String);

/// The issues found, by byte offset: `lib.rs` turns all offsets into lines and columns in one
/// pass over the script, since pest's `line_col` rescans the input from the start on every call.
#[derive(Default)]
pub(crate) struct Found {
    pub(crate) errors: Vec<Pending>,
    pub(crate) warnings: Vec<Pending>,
}

fn at(pair: &Pair<'_, Rule>, message: impl Into<String>) -> Pending {
    (pair.as_span().start(), message.into())
}

/// The text of a `literal` or `template` pair without its quotes.
fn unquote<'i>(pair: &Pair<'i, Rule>) -> &'i str {
    let s = pair.as_str();
    s.get(1..s.len().saturating_sub(1)).unwrap_or_default()
}

/// Fills `report`'s summary fields; the errors and warnings come back by offset.
pub(crate) fn analyze(file: Pair<'_, Rule>, report: &mut Report) -> Found {
    let mut found = Found::default();
    let mut names = Names::default();
    let mut metadata = None;
    let mut target = None;
    let mut path_keyword = None;

    for child in file.clone().into_inner() {
        match child.as_rule() {
            Rule::metadata => metadata = Some(child),
            Rule::define_block | Rule::run_for_each => {
                let each = child.as_rule() == Rule::run_for_each;
                for decl in child.into_inner() {
                    if !matches!(decl.as_rule(), Rule::assignment | Rule::iteration) {
                        continue;
                    }
                    if let Some(name) = decl.into_inner().next() {
                        let set = if each {
                            &mut names.eaches
                        } else {
                            &mut names.defines
                        };
                        declare(&name, set, &mut found);
                    }
                }
            }
            Rule::given => {
                let Some(inner) = child
                    .into_inner()
                    .find(|p| p.as_rule() == Rule::target)
                    .and_then(|t| t.into_inner().next())
                else {
                    continue;
                };
                let (kind, text) = match inner.as_rule() {
                    Rule::kw_response => (Target::Response, "response".to_owned()),
                    Rule::kw_request => (Target::Request, "request".to_owned()),
                    Rule::kw_host => (Target::Host, "host".to_owned()),
                    Rule::kw_path => {
                        path_keyword = Some(inner.clone());
                        (Target::Path, "path".to_owned())
                    }
                    _ => {
                        let kinds: Vec<&str> = inner
                            .into_inner()
                            .filter(|p| p.as_rule() == Rule::point_kind)
                            .map(|p| p.as_str())
                            .collect();
                        let text = if kinds.is_empty() {
                            "insertion point".to_owned()
                        } else {
                            format!("{} insertion point", kinds.join(" or "))
                        };
                        (Target::Insertion, text)
                    }
                };
                target = Some(kind);
                report.given = Some(text);
            }
            _ => {}
        }
    }

    // Summary fields and request names, from the whole tree.
    for pair in file.clone().into_inner().flatten() {
        match pair.as_rule() {
            Rule::request_name => declare(&pair, &mut names.requests, &mut found),
            Rule::send_request | Rule::send_payload => report.sends_requests = true,
            Rule::call
                if pair
                    .clone()
                    .into_inner()
                    .next()
                    .is_some_and(|f| f.as_str() == COLLABORATOR) =>
            {
                report.uses_collaborator = true;
            }
            Rule::report_issue => report.reports += 1,
            _ => {}
        }
    }

    if let Some(metadata) = metadata {
        check_metadata(metadata, report, &mut found);
    }
    let v1 = report.language.as_deref() == Some("v1-beta");
    if v1 && let Some(path) = path_keyword {
        found
            .errors
            .push(at(&path, "`given path` needs `language: v2-beta`"));
    }

    for child in file.into_inner() {
        let in_each = child.as_rule() == Rule::run_for_each;
        for pair in child.into_inner().flatten() {
            match pair.as_rule() {
                Rule::send_request if target == Some(Target::Response) => found.errors.push(at(
                    &pair,
                    "`send request` cannot run in `given response`: there is no request to resend",
                )),
                Rule::send_payload if target != Some(Target::Insertion) => {
                    found.errors.push(at(&pair, "`send payload` needs `given ... insertion point`"));
                }
                Rule::and_continue if v1 => {
                    found.errors.push(at(&pair, "`report issue and continue` needs `language: v2-beta`"));
                }
                Rule::issue_name if v1 => {
                    found.errors.push(at(&pair, "`name:` in `report issue` needs `language: v2-beta`"));
                }
                Rule::kw_query_string if v1 => found.errors.push(at(&pair, "`query_string` needs `language: v2-beta`")),
                Rule::report_issue => check_issue_texts(&pair, &mut found),
                Rule::reference => check_reference(&pair, &names, target, in_each, &mut found),
                Rule::call => check_call(&pair, &mut found),
                Rule::interactions if !report.uses_collaborator => found.warnings.push(at(
                    &pair,
                    "checks Collaborator interactions, but never calls `generate_collaborator_address()`",
                )),
                _ => {}
            }
        }
    }
    found
}

/// Records a declared name; Burp's own names and the functions' cannot be declared.
fn declare<'i>(name: &Pair<'i, Rule>, set: &mut HashSet<&'i str>, found: &mut Found) {
    let text = name.as_str();
    if RESERVED.contains(&text) || FUNCTIONS.contains(&text) {
        found.errors.push(at(
            name,
            format!("`{text}` is a reserved name and cannot name a variable or request"),
        ));
    }
    set.insert(text);
}

fn check_metadata(metadata: Pair<'_, Rule>, report: &mut Report, found: &mut Found) {
    let mut keyword = None;
    let mut seen: Vec<Rule> = Vec::new();
    for field in metadata.into_inner() {
        let rule = field.as_rule();
        if rule == Rule::kw_metadata {
            keyword = Some(field);
            continue;
        }
        if seen.contains(&rule) {
            let name = format!("{rule:?}");
            let name = name.strip_prefix("meta_").unwrap_or(&name);
            found
                .errors
                .push(at(&field, format!("`{name}:` appears twice in metadata")));
            continue;
        }
        seen.push(rule);
        match rule {
            Rule::meta_language => {
                report.language = field
                    .into_inner()
                    .find(|p| p.as_rule() == Rule::language_level)
                    .map(|p| p.as_str().to_owned());
            }
            Rule::meta_name => {
                let name = field
                    .clone()
                    .into_inner()
                    .nth(1)
                    .map_or_default(|s| unquote(&s));
                if name.trim().is_empty() {
                    found.errors.push(at(&field, "`name:` is empty"));
                }
                report.name = Some(name.to_owned());
            }
            Rule::meta_tags => {
                let passive = field
                    .clone()
                    .into_inner()
                    .skip(1)
                    .any(|t| unquote(&t).trim().eq_ignore_ascii_case("passive"));
                if passive && report.sends_requests {
                    found
                        .warnings
                        .push(at(&field, "tagged `passive`, but the check sends requests"));
                }
            }
            _ => {}
        }
    }
    let Some(keyword) = keyword else { return };
    let missing = [
        (
            Rule::meta_language,
            true,
            "metadata has no `language:` (v1-beta or v2-beta)",
        ),
        (Rule::meta_name, true, "metadata has no `name:`"),
        (
            Rule::meta_description,
            false,
            "metadata has no `description:`",
        ),
        (Rule::meta_author, false, "metadata has no `author:`"),
    ];
    for (rule, error, message) in missing {
        if !seen.contains(&rule) {
            let list = if error {
                &mut found.errors
            } else {
                &mut found.warnings
            };
            list.push(at(&keyword, message));
        }
    }
}

/// `detail:` and `remediation:` at most once each in one `report issue`.
fn check_issue_texts(issue: &Pair<'_, Rule>, found: &mut Found) {
    let mut seen: Vec<&str> = Vec::new();
    let texts = issue
        .clone()
        .into_inner()
        .filter(|p| p.as_rule() == Rule::issue_text);
    for text in texts {
        let Some(keyword) = text.clone().into_inner().next() else {
            continue;
        };
        let word = keyword.as_str();
        if seen.contains(&word) {
            found.errors.push(at(
                &text,
                format!("`{word}:` appears twice in one `report issue`"),
            ));
        } else {
            seen.push(word);
        }
    }
}

fn check_reference(
    pair: &Pair<'_, Rule>,
    names: &Names<'_>,
    target: Option<Target>,
    in_each: bool,
    found: &mut Found,
) {
    let text = pair.as_str();
    let mut parts = text.split('.');
    let root = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    if root == "insertion_point_base_value" && target != Some(Target::Insertion) {
        found.errors.push(at(
            pair,
            "`insertion_point_base_value` needs `given ... insertion point`",
        ));
    }
    if in_each && names.defines.contains(root) {
        found.warnings.push(at(
            pair,
            format!(
                "`{root}` comes from `define:`: Burp loads it in `run for each:`, but check in a scan that it resolves there"
            ),
        ));
    }
    if root == "base" || root == "latest" || names.requests.contains(root) {
        if !is_property(&rest) {
            found.errors.push(at(
                pair,
                format!("`{text}` is not a property of a request or response"),
            ));
        }
    } else if names.defines.contains(root)
        || names.eaches.contains(root)
        || RESERVED.contains(&root)
    {
        if !rest.is_empty() {
            found.errors.push(at(
                pair,
                format!("`{text}`: `{root}` is a variable, not a request"),
            ));
        }
    } else {
        found.errors.push(at(
            pair,
            format!(
                "`{root}` is not defined: declare it in `define:` or `run for each:`, name a request with `called`, or use `base`, `latest`, `user_agent`"
            ),
        ));
    }
}

/// The parts after a request's name: `request`/`response` and their properties.
fn is_property(rest: &[&str]) -> bool {
    match rest {
        [] | ["request" | "response"] => true,
        ["request", p] => matches!(*p, "method" | "url" | "http_version" | "headers" | "body"),
        ["response", p] => matches!(
            *p,
            "status_code" | "headers" | "body" | "http_version" | "url"
        ),
        ["request" | "response", "url", p] => {
            matches!(*p, "protocol" | "host" | "port" | "path" | "file" | "query")
        }
        _ => false,
    }
}

fn check_call(call: &Pair<'_, Rule>, found: &mut Found) {
    let mut inner = call.clone().into_inner();
    let Some(function) = inner.next() else { return };
    let name = function.as_str();
    let arguments: Vec<Pair<'_, Rule>> = inner.collect();
    let brackets = call.as_str()[name.len()..].trim_start().starts_with('(');
    let wanted = match name {
        COLLABORATOR => 0,
        "regex_replace" => 3,
        _ => 1,
    };
    if !brackets && wanted > 0 {
        found.errors.push(at(
            call,
            format!("`{name}` needs its arguments in brackets: `{name}(...)`"),
        ));
        return;
    }
    if arguments.len() != wanted {
        let noun = if wanted == 1 { "argument" } else { "arguments" };
        found.errors.push(at(
            call,
            format!("`{name}` takes {wanted} {noun}, not {}", arguments.len()),
        ));
        return;
    }
    if name == "random_str"
        && let Some(length) = arguments.first().filter(|a| a.as_rule() == Rule::integer)
        && length
            .as_str()
            .parse::<u64>()
            .map_or(true, |n| n > RANDOM_STR_MAX)
    {
        found
            .errors
            .push(at(call, "`random_str` length must be 0 to 9999999"));
    }
}
