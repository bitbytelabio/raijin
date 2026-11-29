//! Folds a URL expression to text: literals, templates, `+`, constants and constant object
//! properties are resolved; anything else becomes a named hole rendered as `{name}`.

use std::cell::RefCell;
use std::collections::HashMap;

use oxc_ast::ast::{
    Argument, ArrayExpressionElement, BinaryExpression, CallExpression, Expression,
    IdentifierReference, ObjectExpression, ObjectPropertyKind, StaticMemberExpression,
    TemplateLiteral,
};
use oxc_semantic::{Scoping, SymbolId};
use oxc_syntax::operator::{BinaryOperator, LogicalOperator};

/// Deepest nesting folded (constants referring to constants included).
const MAX_DEPTH: u8 = 8;

/// Longest folded value kept.
pub(crate) const MAX_LEN: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Lit(String),
    Hole(String),
}

/// The text of a JavaScript string (lone surrogates replaced).
pub(crate) fn js_text(s: oxc_str::JSStr<'_>) -> String {
    match s.as_str() {
        Some(text) => text.to_owned(),
        None => s.display().to_string(),
    }
}

/// Resolves identifiers to the initializers of bindings that never change.
pub(crate) struct Resolver<'a, 's> {
    pub(crate) scoping: &'s Scoping,
    pub(crate) decls: HashMap<SymbolId, &'a Expression<'a>>,
    /// Whether a symbol is ever reassigned or redeclared, computed once per symbol.
    pub(crate) changed: RefCell<HashMap<SymbolId, bool>>,
}

impl<'a> Resolver<'a, '_> {
    /// The initializer of the single, never reassigned binding `id` refers to.
    pub(crate) fn resolve(&self, id: &IdentifierReference<'a>) -> Option<&'a Expression<'a>> {
        let reference = id.reference_id.get()?;
        let symbol = self.scoping.get_reference(reference).symbol_id()?;
        let init = *self.decls.get(&symbol)?;
        let changed = *self.changed.borrow_mut().entry(symbol).or_insert_with(|| {
            !self.scoping.symbol_redeclarations(symbol).is_empty()
                || self
                    .scoping
                    .get_resolved_references(symbol)
                    .any(oxc_semantic::Reference::is_write)
        });
        (!changed).then_some(init)
    }

    /// `expr` itself when it is an object literal, or the object literal a constant holds.
    pub(crate) fn object(&self, expr: &'a Expression<'a>) -> Option<&'a ObjectExpression<'a>> {
        match expr.get_inner_expression() {
            Expression::ObjectExpression(o) => Some(o),
            Expression::Identifier(id) => match self.resolve(id)?.get_inner_expression() {
                Expression::ObjectExpression(o) => Some(o),
                _ => None,
            },
            _ => None,
        }
    }
}

/// The static name of a property key.
pub(crate) fn key_name(key: &oxc_ast::ast::PropertyKey<'_>) -> Option<String> {
    key.static_name()
        .and_then(|n| n.as_str().map(str::to_owned))
}

/// The value of `key` in an object literal.
pub(crate) fn property<'a>(obj: &'a ObjectExpression<'a>, key: &str) -> Option<&'a Expression<'a>> {
    obj.properties.iter().rev().find_map(|p| match p {
        ObjectPropertyKind::ObjectProperty(p) if key_name(&p.key).as_deref() == Some(key) => {
            Some(&p.value)
        }
        _ => None,
    })
}

/// Name of the value an expression stands for: an identifier's name, a member's property.
pub(crate) fn name_of(expr: &Expression<'_>) -> String {
    match expr.get_inner_expression() {
        Expression::Identifier(id) => id.name.as_str().to_owned(),
        Expression::StaticMemberExpression(m) => m.property.name.as_str().to_owned(),
        Expression::CallExpression(c) => name_of(&c.callee),
        _ => "expr".to_owned(),
    }
}

pub(crate) struct Folder<'r, 'a, 's> {
    res: &'r Resolver<'a, 's>,
    /// Start offsets of the literals a fold used.
    pub(crate) consumed: Vec<u32>,
    /// Bytes and holes emitted by the current fold; past [`MAX_LEN`] the fold is abandoned, so
    /// constants that repeat each other cannot multiply into an enormous value.
    emitted: usize,
}

impl<'r, 'a, 's> Folder<'r, 'a, 's> {
    pub(crate) fn new(res: &'r Resolver<'a, 's>) -> Self {
        Folder {
            res,
            consumed: Vec::new(),
            emitted: 0,
        }
    }

    /// The parts of `expr`; empty when the value grows past [`MAX_LEN`].
    pub(crate) fn fold(&mut self, expr: &'a Expression<'a>) -> Vec<Part> {
        self.emitted = 0;
        let mut out = Vec::new();
        self.fold_into(expr, 0, &mut out);
        self.finish(out)
    }

    pub(crate) fn fold_template(&mut self, t: &'a TemplateLiteral<'a>) -> Vec<Part> {
        self.emitted = 0;
        let mut out = Vec::new();
        self.template(t, 0, &mut out);
        self.finish(out)
    }

    fn finish(&self, out: Vec<Part>) -> Vec<Part> {
        if self.over_budget() {
            Vec::new()
        } else {
            merge(out)
        }
    }

    fn over_budget(&self) -> bool {
        self.emitted > MAX_LEN
    }

    fn push(&mut self, out: &mut Vec<Part>, part: Part) {
        self.emitted += match &part {
            Part::Lit(s) | Part::Hole(s) => s.len() + 1,
        };
        if !self.over_budget() {
            out.push(part);
        }
    }

    fn fold_into(&mut self, expr: &'a Expression<'a>, depth: u8, out: &mut Vec<Part>) {
        if self.over_budget() {
            return;
        }
        if depth > MAX_DEPTH {
            self.push(out, Part::Hole("expr".to_owned()));
            return;
        }
        match expr.get_inner_expression() {
            Expression::StringLiteral(s) => {
                self.consumed.push(s.span.start);
                self.push(out, Part::Lit(js_text(s.value)));
            }
            Expression::NumericLiteral(n) => self.push(out, Part::Lit(number(n))),
            Expression::TemplateLiteral(t) => self.template(t, depth, out),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                self.binary(b, depth, out);
            }
            Expression::LogicalExpression(l)
                if matches!(l.operator, LogicalOperator::Or | LogicalOperator::Coalesce) =>
            {
                self.fold_into(&l.left, depth + 1, out);
            }
            Expression::Identifier(id) => match self.res.resolve(id) {
                Some(init) => {
                    let mut inner = Vec::new();
                    self.fold_into(init, depth + 1, &mut inner);
                    if inner == [Part::Hole("expr".to_owned())] {
                        self.push(out, Part::Hole(id.name.as_str().to_owned()));
                    } else {
                        out.extend(inner);
                    }
                }
                None => self.push(out, Part::Hole(id.name.as_str().to_owned())),
            },
            Expression::StaticMemberExpression(m) => self.member(m, depth, out),
            Expression::CallExpression(c) => self.call(c, depth, out),
            _ => self.push(out, Part::Hole("expr".to_owned())),
        }
    }

    fn template(&mut self, t: &'a TemplateLiteral<'a>, depth: u8, out: &mut Vec<Part>) {
        self.consumed.push(t.span.start);
        for (i, quasi) in t.quasis.iter().enumerate() {
            if self.over_budget() {
                return;
            }
            let text = quasi
                .value
                .cooked
                .map_or_else(|| quasi.value.raw.as_str().to_owned(), js_text);
            self.push(out, Part::Lit(text));
            if let Some(e) = t.expressions.get(i) {
                self.fold_into(e, depth + 1, out);
            }
        }
    }

    fn binary(&mut self, b: &'a BinaryExpression<'a>, depth: u8, out: &mut Vec<Part>) {
        self.fold_into(&b.left, depth + 1, out);
        self.fold_into(&b.right, depth + 1, out);
    }

    fn member(&mut self, m: &'a StaticMemberExpression<'a>, depth: u8, out: &mut Vec<Part>) {
        let prop = m.property.name.as_str();
        if let Expression::StaticMemberExpression(inner) = m.object.get_inner_expression()
            && inner.property.name == "env"
            && matches!(inner.object.get_inner_expression(), Expression::Identifier(p) if p.name == "process")
        {
            self.push(out, Part::Hole(prop.to_owned()));
            return;
        }
        match self.res.object(&m.object).and_then(|o| property(o, prop)) {
            Some(value) => {
                let mut inner = Vec::new();
                self.fold_into(value, depth + 1, &mut inner);
                if inner == [Part::Hole("expr".to_owned())] {
                    self.push(out, Part::Hole(prop.to_owned()));
                } else {
                    out.extend(inner);
                }
            }
            None => self.push(out, Part::Hole(prop.to_owned())),
        }
    }

    fn call(&mut self, c: &'a CallExpression<'a>, depth: u8, out: &mut Vec<Part>) {
        match c.callee.get_inner_expression() {
            Expression::StaticMemberExpression(m) if m.property.name == "concat" => {
                self.fold_into(&m.object, depth + 1, out);
                for arg in &c.arguments {
                    match arg.as_expression() {
                        Some(e) => self.fold_into(e, depth + 1, out),
                        None => self.push(out, Part::Hole("expr".to_owned())),
                    }
                }
            }
            Expression::StaticMemberExpression(m) if m.property.name == "join" => {
                let Expression::ArrayExpression(array) = m.object.get_inner_expression() else {
                    self.push(out, Part::Hole("expr".to_owned()));
                    return;
                };
                let separator = match c.arguments.first() {
                    None => ",".to_owned(),
                    Some(Argument::StringLiteral(s)) => js_text(s.value),
                    Some(_) => {
                        self.push(out, Part::Hole("expr".to_owned()));
                        return;
                    }
                };
                for (i, element) in array.elements.iter().enumerate() {
                    if i > 0 {
                        self.push(out, Part::Lit(separator.clone()));
                    }
                    match element {
                        ArrayExpressionElement::SpreadElement(_)
                        | ArrayExpressionElement::Elision(_) => {
                            self.push(out, Part::Hole("expr".to_owned()));
                        }
                        e => {
                            if let Some(e) = e.as_expression() {
                                self.fold_into(e, depth + 1, out);
                            }
                        }
                    }
                }
            }
            Expression::Identifier(f)
                if matches!(
                    f.name.as_str(),
                    "encodeURIComponent" | "encodeURI" | "String" | "escape"
                ) =>
            {
                let name = c
                    .arguments
                    .first()
                    .and_then(Argument::as_expression)
                    .map_or_else(|| "expr".to_owned(), name_of);
                self.push(out, Part::Hole(name));
            }
            _ => self.push(out, Part::Hole("expr".to_owned())),
        }
    }
}

fn number(n: &oxc_ast::ast::NumericLiteral<'_>) -> String {
    match n.raw {
        Some(raw) => raw.as_str().to_owned(),
        None => n.value.to_string(),
    }
}

fn merge(parts: Vec<Part>) -> Vec<Part> {
    let mut out: Vec<Part> = Vec::with_capacity(parts.len());
    for part in parts {
        match (out.last_mut(), part) {
            (_, Part::Lit(s)) if s.is_empty() => {}
            (Some(Part::Lit(prev)), Part::Lit(s)) => prev.push_str(&s),
            (_, p) => out.push(p),
        }
    }
    out
}

/// The folded value as text, and whether a leading unknown base was dropped; None when too long.
pub(crate) fn render(parts: &[Part]) -> Option<(String, bool)> {
    let mut parts = parts;
    let mut prefix_unknown = false;
    if let [Part::Hole(_), Part::Lit(next), ..] = parts
        && next.starts_with('/')
    {
        parts = &parts[1..];
        prefix_unknown = true;
    }
    let mut text = String::new();
    for part in parts {
        match part {
            Part::Lit(s) => text.push_str(s),
            Part::Hole(name) => {
                text.push('{');
                text.push_str(name);
                text.push('}');
            }
        }
        if text.len() > MAX_LEN {
            return None;
        }
    }
    Some((text, prefix_unknown))
}

/// Whether `text` ends with `suffix`, ASCII case-insensitively (file extensions).
pub(crate) fn ends_with_ci(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Whether any literal part has a letter or a slash (a value that is not all holes).
pub(crate) fn has_literal(parts: &[Part]) -> bool {
    parts.iter().any(
        |p| matches!(p, Part::Lit(s) if s.bytes().any(|b| b.is_ascii_alphanumeric() || b == b'/')),
    )
}
