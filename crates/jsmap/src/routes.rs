//! Client-side routes: router configuration objects (React Router, Vue Router, Angular) and the
//! Next.js build manifest.

use oxc_ast::ast::{
    ArrayExpressionElement, AssignmentExpression, AssignmentTarget, Expression, ObjectExpression,
    ObjectPropertyKind,
};
use oxc_span::GetSpan;

use crate::chunks;
use crate::fold::{Part, ends_with_ci, js_text, key_name, property};
use crate::sinks::{Collector, Opts, keys};
use crate::{ChunkBase, ChunkRef, ChunkVia, Confidence, FindingKind, Sink};

/// Keys that, next to a string `path`, make an object a route definition.
const ROUTE_KEYS: [&str; 11] = [
    "component",
    "element",
    "Component",
    "lazy",
    "loadChildren",
    "loadComponent",
    "children",
    "redirectTo",
    "canActivate",
    "name",
    "meta",
];

/// Reports `obj` when it is a route definition and returns its full path (nested routes are
/// prefixed with it).
pub(crate) fn route_object<'a>(
    c: &mut Collector<'a, '_>,
    obj: &'a ObjectExpression<'a>,
    prefix: &str,
) -> Option<String> {
    let value = property(obj, "path")?;
    let (path, start) = match value.get_inner_expression() {
        Expression::StringLiteral(s) => (js_text(s.value), s.span.start),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => (
            t.quasis
                .first()
                .and_then(|q| q.value.cooked)
                .map_or_default(js_text),
            t.span.start,
        ),
        _ => return None,
    };
    if !keys(obj).iter().any(|k| ROUTE_KEYS.contains(&k.as_str()))
        || path.contains(char::is_whitespace)
        || path.contains("://")
    {
        return None;
    }
    c.consumed.insert(start);
    let full = join_route(prefix, &path);
    if !path.is_empty() {
        let parts = [Part::Lit(full.clone())];
        c.emit_parts(
            FindingKind::ClientRoute,
            &parts,
            start,
            None,
            Opts::default(),
            Sink::Router,
            Confidence::Medium,
        );
    }
    Some(full)
}

/// `path` under `prefix` (an absolute `path` stands alone), with `:id` as `{id}`.
fn join_route(prefix: &str, path: &str) -> String {
    let normalized: Vec<String> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(segment)
        .collect();
    let tail = normalized.join("/");
    if path.starts_with('/') || prefix.is_empty() {
        return format!("/{tail}");
    }
    let base = prefix.trim_end_matches('/');
    if tail.is_empty() {
        if base.is_empty() {
            "/".to_owned()
        } else {
            base.to_owned()
        }
    } else {
        format!("{base}/{tail}")
    }
}

fn segment(s: &str) -> String {
    if let Some(name) = s.strip_prefix(':') {
        let name: String = name
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return format!("{{{}}}", if name.is_empty() { "param" } else { &name });
    }
    // Next.js: [id], [...slug], [[...slug]]
    if s.starts_with('[') && s.ends_with(']') {
        let name = s
            .trim_matches(|c| c == '[' || c == ']')
            .trim_start_matches("...");
        return format!("{{{name}}}");
    }
    s.to_owned()
}

/// `self.__BUILD_MANIFEST = {...}` or `= function(a, b){ return {...} }("static/...", ...)`:
/// page routes and the chunks each page loads.
pub(crate) fn next_manifest<'a>(
    collector: &mut Collector<'a, '_>,
    assign: &'a AssignmentExpression<'a>,
) {
    let AssignmentTarget::StaticMemberExpression(m) = &assign.left else {
        return;
    };
    if m.property.name != "__BUILD_MANIFEST" {
        return;
    }
    let (obj, params, args): (&ObjectExpression<'a>, Vec<String>, Vec<&'a Expression<'a>>) =
        match assign.right.get_inner_expression() {
            Expression::ObjectExpression(o) => (o, Vec::new(), Vec::new()),
            Expression::CallExpression(call) => {
                let Some((o, params)) = returned_object(&call.callee) else {
                    return;
                };
                (
                    o,
                    params,
                    call.arguments
                        .iter()
                        .filter_map(|arg| arg.as_expression())
                        .collect(),
                )
            }
            _ => return,
        };
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(prop) = prop else {
            continue;
        };
        let Some(key) = key_name(&prop.key) else {
            continue;
        };
        if !key.starts_with('/') {
            continue;
        }
        let route = join_route("", &key);
        let parts = [Part::Lit(route)];
        collector.emit_parts(
            FindingKind::ClientRoute,
            &parts,
            prop.key.span().start,
            None,
            Opts::default(),
            Sink::Router,
            Confidence::High,
        );
        let Expression::ArrayExpression(files) = prop.value.get_inner_expression() else {
            continue;
        };
        for element in &files.elements {
            let text = match element {
                ArrayExpressionElement::StringLiteral(s) => Some(js_text(s.value)),
                ArrayExpressionElement::Identifier(id) => params
                    .iter()
                    .position(|n| n == id.name.as_str())
                    .and_then(|i| args.get(i))
                    .and_then(|e| match e.get_inner_expression() {
                        Expression::StringLiteral(s) => Some(js_text(s.value)),
                        _ => None,
                    }),
                _ => None,
            };
            if let Some(path) = text.filter(|t| ends_with_ci(t, ".js")) {
                collector.chunks.push(ChunkRef {
                    path,
                    base: ChunkBase::NextRoot,
                    via: ChunkVia::NextManifest,
                });
            }
        }
    }
}

/// The object literal a function expression returns, and its parameter names.
fn returned_object<'a>(
    callee: &'a Expression<'a>,
) -> Option<(&'a ObjectExpression<'a>, Vec<String>)> {
    let (names, returned) = chunks::function_return(callee)?;
    match returned.get_inner_expression() {
        Expression::ObjectExpression(o) => Some((o, names)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::join_route;

    #[test]
    fn nested_and_parameterized_routes_join() {
        assert_eq!(join_route("", "admin"), "/admin");
        assert_eq!(join_route("/admin", "users/:id"), "/admin/users/{id}");
        assert_eq!(join_route("/admin", "/other"), "/other");
        assert_eq!(join_route("/admin", ""), "/admin");
        assert_eq!(join_route("", "/blog/[...slug]"), "/blog/{slug}");
        assert_eq!(join_route("/a", "**"), "/a/**");
    }
}
