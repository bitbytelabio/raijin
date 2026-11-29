//! Scripts a bundle loads on demand: the webpack runtime's chunk-name function (`__webpack_require__.u`),
//! Vite's preload lists and dynamic imports, and Next.js chunk paths.

use std::collections::{BTreeSet, HashMap};

use oxc_ast::ast::{
    ArrayExpression, ArrayExpressionElement, ArrowFunctionBody, AssignmentExpression,
    AssignmentTarget, BindingPattern, CallExpression, Expression, ImportExpression,
    ObjectExpression, ObjectPropertyKind, Statement,
};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator};

use crate::fold::{ends_with_ci, js_text, key_name, name_of};
use crate::sinks::Collector;
use crate::{ChunkBase, ChunkRef, ChunkVia};

/// Chunk ids per runtime object evaluated at most.
const MAX_IDS: usize = 10_000;

/// What the first pass learned of webpack runtimes: ids passed to `X.e(id)` and `X.p` per object `X`.
#[derive(Default)]
pub(crate) struct WebpackHints {
    ids: HashMap<String, BTreeSet<String>>,
    public_path: HashMap<String, String>,
}

pub(crate) fn note_public_path(hints: &mut WebpackHints, a: &AssignmentExpression<'_>) {
    let AssignmentTarget::StaticMemberExpression(m) = &a.left else {
        return;
    };
    if m.property.name != "p" {
        return;
    }
    if let (Expression::Identifier(x), Expression::StringLiteral(s)) = (
        m.object.get_inner_expression(),
        a.right.get_inner_expression(),
    ) {
        hints
            .public_path
            .insert(x.name.as_str().to_owned(), js_text(s.value));
    }
}

pub(crate) fn note_chunk_id(hints: &mut WebpackHints, c: &CallExpression<'_>) {
    let Expression::StaticMemberExpression(m) = c.callee.get_inner_expression() else {
        return;
    };
    if m.property.name != "e" {
        return;
    }
    let Expression::Identifier(x) = m.object.get_inner_expression() else {
        return;
    };
    let id = match c
        .arguments
        .first()
        .and_then(|a| a.as_expression())
        .map(Expression::get_inner_expression)
    {
        Some(Expression::StringLiteral(s)) => js_text(s.value),
        Some(Expression::NumericLiteral(n)) => n
            .raw
            .map_or_else(|| n.value.to_string(), |r| r.as_str().to_owned()),
        _ => return,
    };
    let ids = hints.ids.entry(x.name.as_str().to_owned()).or_default();
    if ids.len() < MAX_IDS {
        ids.insert(id);
    }
}

/// The parameter names of a function expression and the expression it returns.
pub(crate) fn function_return<'a>(
    expr: &'a Expression<'a>,
) -> Option<(Vec<String>, &'a Expression<'a>)> {
    let (params, statements, expression) = match expr.get_inner_expression() {
        Expression::FunctionExpression(f) => {
            (&f.params, f.body.as_ref().map(|b| &b.statements), None)
        }
        Expression::ArrowFunctionExpression(f) => match &f.body {
            ArrowFunctionBody::FunctionBody(b) => (&f.params, Some(&b.statements), None),
            body => (&f.params, None, body.as_expression()),
        },
        _ => return None,
    };
    let names = params
        .items
        .iter()
        .map(|p| match &p.pattern {
            BindingPattern::BindingIdentifier(b) => b.name.as_str().to_owned(),
            _ => String::new(),
        })
        .collect();
    let returned = expression.or_else(|| {
        statements?.iter().find_map(|s| match s {
            Statement::ReturnStatement(r) => r.argument.as_ref(),
            _ => None,
        })
    })?;
    Some((names, returned))
}

/// `X.u = (id) => "static/js/" + ({..}[id] || id) + "." + {..}[id] + ".chunk.js"`: every chunk file name.
pub(crate) fn webpack_runtime<'a>(
    collector: &mut Collector<'a, '_>,
    assign: &'a AssignmentExpression<'a>,
) {
    let AssignmentTarget::StaticMemberExpression(m) = &assign.left else {
        return;
    };
    if m.property.name != "u" {
        return;
    }
    let Expression::Identifier(runtime) = m.object.get_inner_expression() else {
        return;
    };
    let Some((params, body)) = function_return(&assign.right) else {
        return;
    };
    let [param] = params.as_slice() else { return };
    let mut ids: BTreeSet<String> = collector
        .hints
        .ids
        .get(runtime.name.as_str())
        .cloned()
        .unwrap_or_default();
    indexed_keys(body, param, 0, &mut ids);
    let base = match collector
        .hints
        .public_path
        .get(runtime.name.as_str())
        .map(String::as_str)
    {
        None | Some("" | "auto") => ChunkBase::Script,
        Some(p) => ChunkBase::PublicPath(p.to_owned()),
    };
    for id in ids.iter().take(MAX_IDS) {
        if let Some(path) = eval(body, param, id, 0)
            .filter(|p| ends_with_ci(p.split('?').next().unwrap_or_default(), ".js"))
        {
            collector.chunks.push(ChunkRef {
                path,
                base: base.clone(),
                via: ChunkVia::Webpack,
            });
        }
    }
}

/// Keys of object literals indexed by `param` (`{12: "a"}[param]`) anywhere in `expr`.
fn indexed_keys(expr: &Expression<'_>, param: &str, depth: u8, out: &mut BTreeSet<String>) {
    if depth > 16 {
        return;
    }
    match expr.get_inner_expression() {
        Expression::ComputedMemberExpression(m) => {
            if let (Expression::ObjectExpression(o), Expression::Identifier(p)) = (
                m.object.get_inner_expression(),
                m.expression.get_inner_expression(),
            ) && p.name == param
            {
                out.extend(object_keys(o));
            }
        }
        Expression::BinaryExpression(b) => {
            indexed_keys(&b.left, param, depth + 1, out);
            indexed_keys(&b.right, param, depth + 1, out);
        }
        Expression::LogicalExpression(l) => {
            indexed_keys(&l.left, param, depth + 1, out);
            indexed_keys(&l.right, param, depth + 1, out);
        }
        Expression::ConditionalExpression(cond) => {
            indexed_keys(&cond.consequent, param, depth + 1, out);
            indexed_keys(&cond.alternate, param, depth + 1, out);
        }
        Expression::TemplateLiteral(t) => t
            .expressions
            .iter()
            .for_each(|e| indexed_keys(e, param, depth + 1, out)),
        _ => {}
    }
}

fn object_keys(o: &ObjectExpression<'_>) -> Vec<String> {
    o.properties
        .iter()
        .filter_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) => key_name(&p.key),
            ObjectPropertyKind::SpreadProperty(_) => None,
        })
        .collect()
}

/// `expr` evaluated with `param` bound to `id`; None for anything outside the runtime's usual shapes.
fn eval(expr: &Expression<'_>, param: &str, id: &str, depth: u8) -> Option<String> {
    if depth > 16 {
        return None;
    }
    match expr.get_inner_expression() {
        Expression::StringLiteral(s) => Some(js_text(s.value)),
        Expression::NumericLiteral(n) => Some(
            n.raw
                .map_or_else(|| n.value.to_string(), |r| r.as_str().to_owned()),
        ),
        Expression::Identifier(p) if p.name == param => Some(id.to_owned()),
        Expression::TemplateLiteral(t) => {
            let mut out = String::new();
            for (i, q) in t.quasis.iter().enumerate() {
                out.push_str(&q.value.cooked.map(js_text)?);
                if let Some(e) = t.expressions.get(i) {
                    out.push_str(&eval(e, param, id, depth + 1)?);
                }
            }
            Some(out)
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            Some(eval(&b.left, param, id, depth + 1)? + &eval(&b.right, param, id, depth + 1)?)
        }
        Expression::LogicalExpression(l)
            if matches!(l.operator, LogicalOperator::Or | LogicalOperator::Coalesce) =>
        {
            eval(&l.left, param, id, depth + 1).or_else(|| eval(&l.right, param, id, depth + 1))
        }
        Expression::ComputedMemberExpression(m) => {
            let Expression::ObjectExpression(o) = m.object.get_inner_expression() else {
                return None;
            };
            let Expression::Identifier(p) = m.expression.get_inner_expression() else {
                return None;
            };
            if p.name != param {
                return None;
            }
            o.properties.iter().find_map(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(prop)
                    if key_name(&prop.key).as_deref() == Some(id) =>
                {
                    eval(&prop.value, param, id, depth + 1)
                }
                _ => None,
            })
        }
        Expression::ConditionalExpression(cond) => {
            let Expression::BinaryExpression(test) = cond.test.get_inner_expression() else {
                return None;
            };
            let equal = match test.operator {
                BinaryOperator::StrictEquality | BinaryOperator::Equality => true,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality => false,
                _ => return None,
            };
            let other = match (
                test.left.get_inner_expression(),
                test.right.get_inner_expression(),
            ) {
                (Expression::Identifier(p), other) | (other, Expression::Identifier(p))
                    if p.name == param =>
                {
                    other
                }
                _ => return None,
            };
            let value = eval(other, param, id, depth + 1)?;
            let branch = if (value == id) == equal {
                &cond.consequent
            } else {
                &cond.alternate
            };
            eval(branch, param, id, depth + 1)
        }
        _ => None,
    }
}

/// Vite: `__vitePreload(() => import("./a.js"), ["assets/a.js", ...])` and similar preload helpers.
pub(crate) fn preload_call<'a>(c: &mut Collector<'a, '_>, call: &'a CallExpression<'a>) {
    if !name_of(&call.callee)
        .to_ascii_lowercase()
        .contains("preload")
    {
        return;
    }
    for arg in &call.arguments {
        if let Some(Expression::ArrayExpression(array)) =
            arg.as_expression().map(Expression::get_inner_expression)
        {
            for path in strings(array)
                .into_iter()
                .filter(|p| ends_with_ci(p, ".js"))
            {
                c.chunks.push(ChunkRef {
                    path: path.trim_start_matches('/').to_owned(),
                    base: ChunkBase::OriginRoot,
                    via: ChunkVia::Vite,
                });
            }
        }
    }
}

/// Vite's dependency list (`__vite__mapDeps`): an array of only `.js`/`.css` file names under `assets/`.
pub(crate) fn vite_deps<'a>(c: &mut Collector<'a, '_>, array: &'a ArrayExpression<'a>) {
    let all = strings(array);
    if all.is_empty() || all.len() != array.elements.len() {
        return;
    }
    if !all
        .iter()
        .all(|p| ends_with_ci(p, ".js") || ends_with_ci(p, ".css"))
        || !all
            .iter()
            .any(|p| p.trim_start_matches('/').starts_with("assets/"))
    {
        return;
    }
    for path in all.into_iter().filter(|p| ends_with_ci(p, ".js")) {
        c.chunks.push(ChunkRef {
            path: path.trim_start_matches('/').to_owned(),
            base: ChunkBase::OriginRoot,
            via: ChunkVia::Vite,
        });
    }
}

fn strings(array: &ArrayExpression<'_>) -> Vec<String> {
    array
        .elements
        .iter()
        .filter_map(|e| match e {
            ArrayExpressionElement::StringLiteral(s) => Some(js_text(s.value)),
            _ => None,
        })
        .collect()
}

/// `import("./chunk.js")`: relative to the importing script, or absolute.
pub(crate) fn dynamic_import<'a>(c: &mut Collector<'a, '_>, import: &'a ImportExpression<'a>) {
    let path = match import.source.get_inner_expression() {
        Expression::StringLiteral(s) => js_text(s.value),
        Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
            match t.quasis.first().and_then(|q| q.value.cooked) {
                Some(s) => js_text(s),
                None => return,
            }
        }
        _ => return,
    };
    let relative = path.starts_with("./") || path.starts_with("../");
    let absolute =
        path.starts_with('/') || path.starts_with("http://") || path.starts_with("https://");
    if !(relative || absolute) {
        return; // a bare module specifier
    }
    let base = if path.starts_with('/') {
        ChunkBase::OriginRoot
    } else {
        ChunkBase::Script
    };
    let path = if path.starts_with('/') {
        path.trim_start_matches('/').to_owned()
    } else {
        path
    };
    c.chunks.push(ChunkRef {
        path,
        base,
        via: ChunkVia::DynamicImport,
    });
}

/// Next.js chunk paths named anywhere in a script.
pub(crate) fn literal_chunk(c: &mut Collector<'_, '_>, text: &str) {
    if !ends_with_ci(text, ".js") || text.contains(char::is_whitespace) {
        return;
    }
    if text.starts_with("static/chunks/") {
        c.chunks.push(ChunkRef {
            path: text.to_owned(),
            base: ChunkBase::NextRoot,
            via: ChunkVia::NextManifest,
        });
    } else if let Some(rest) = text.strip_prefix("/_next/")
        && rest.starts_with("static/chunks/")
    {
        c.chunks.push(ChunkRef {
            path: rest.to_owned(),
            base: ChunkBase::NextRoot,
            via: ChunkVia::NextManifest,
        });
    }
}
