//! GraphQL operations in scripts: `gql`/`graphql` tagged templates, document strings, and
//! persisted-query (APQ) objects.

use oxc_ast::ast::{Expression, ObjectExpression, ObjectPropertyKind, TaggedTemplateExpression};

use crate::GraphqlOp;
use crate::fold::{js_text, key_name, property};
use crate::sinks::Collector;

/// A persisted operation: its name, query hash and where it was found.
pub(crate) struct Persisted {
    name: String,
    hash: String,
    line: u32,
    col: u32,
}

/// Reads a `gql`/`graphql` tagged template; true when the tag was one.
pub(crate) fn tagged<'a>(c: &mut Collector<'a, '_>, t: &'a TaggedTemplateExpression<'a>) -> bool {
    let tag = match t.tag.get_inner_expression() {
        Expression::Identifier(id) => id.name.as_str(),
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        _ => return false,
    };
    if !matches!(tag, "gql" | "graphql") {
        return false;
    }
    let text: Vec<String> = t
        .quasi
        .quasis
        .iter()
        .map(|q| q.value.cooked.map_or_default(js_text))
        .collect();
    push_ops(c, &text.join(" "), t.span.start);
    true
}

/// Reads a string that holds a GraphQL document.
pub(crate) fn document_literal(c: &mut Collector<'_, '_>, text: &str, start: u32) {
    let trimmed = text.trim_start();
    let keyword = ["query", "mutation", "subscription", "fragment"]
        .iter()
        .any(|k| {
            trimmed.strip_prefix(k).is_some_and(|rest| {
                rest.starts_with(|ch: char| ch.is_whitespace() || ch == '{' || ch == '(')
            })
        });
    if keyword && trimmed.contains('{') {
        push_ops(c, trimmed, start);
    }
}

fn push_ops(c: &mut Collector<'_, '_>, text: &str, start: u32) {
    let (line, col) = c.line_col(start);
    for op in parse_document(text) {
        c.graphql.push(GraphqlOp { line, col, ..op });
    }
}

/// `{operationName: "X", extensions: {persistedQuery: {sha256Hash: "..."}}}`.
pub(crate) fn persisted_object<'a>(c: &mut Collector<'a, '_>, obj: &'a ObjectExpression<'a>) {
    let Some(Expression::StringLiteral(name)) =
        property(obj, "operationName").map(Expression::get_inner_expression)
    else {
        return;
    };
    if let Some(hash) = find_hash(obj, 0) {
        let (line, col) = c.line_col(obj.span.start);
        c.persisted.push(Persisted {
            name: js_text(name.value),
            hash,
            line,
            col,
        });
    }
}

fn find_hash(obj: &ObjectExpression<'_>, depth: u8) -> Option<String> {
    if depth > 4 {
        return None;
    }
    obj.properties.iter().find_map(|p| {
        let ObjectPropertyKind::ObjectProperty(p) = p else {
            return None;
        };
        match p.value.get_inner_expression() {
            Expression::StringLiteral(s) if key_name(&p.key).as_deref() == Some("sha256Hash") => {
                Some(js_text(s.value))
            }
            Expression::ObjectExpression(inner) => find_hash(inner, depth + 1),
            _ => None,
        }
    })
}

/// Gives each persisted hash to the operation of the same name, or adds it as a query.
pub(crate) fn attach_persisted(ops: &mut Vec<GraphqlOp>, persisted: Vec<Persisted>) {
    for p in persisted {
        if let Some(op) = ops
            .iter_mut()
            .find(|o| o.name.as_deref() == Some(p.name.as_str()))
        {
            op.persisted_hash = Some(p.hash);
            continue;
        }
        if ops
            .iter()
            .any(|o| o.persisted_hash.as_deref() == Some(p.hash.as_str()))
        {
            continue;
        }
        ops.push(GraphqlOp {
            op_type: "query".to_owned(),
            name: Some(p.name),
            variables: Vec::new(),
            fields: Vec::new(),
            persisted_hash: Some(p.hash),
            line: p.line,
            col: p.col,
        });
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Name(String),
    Punct(char),
    Spread,
    Value,
}

fn tokenize(text: &str) -> Vec<Tok> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let ch = b[i];
        match ch {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'.' if b[i..].starts_with(b"...") => {
                out.push(Tok::Spread);
                i += 3;
            }
            b'"' => {
                if b[i..].starts_with(b"\"\"\"") {
                    i += 3;
                    while i < b.len() && !b[i..].starts_with(b"\"\"\"") {
                        i += 1;
                    }
                    i += 3;
                } else {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    i += 1;
                }
                out.push(Tok::Value);
            }
            b'_' | b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                while i < b.len() && (b[i] == b'_' || b[i].is_ascii_alphanumeric()) {
                    i += 1;
                }
                out.push(Tok::Name(text[start..i].to_owned()));
            }
            b'-' | b'0'..=b'9' => {
                while i < b.len()
                    && (b[i] == b'-'
                        || b[i] == b'.'
                        || b[i] == b'+'
                        || b[i].is_ascii_alphanumeric())
                {
                    i += 1;
                }
                out.push(Tok::Value);
            }
            _ => {
                out.push(Tok::Punct(char::from(ch)));
                i += 1;
            }
        }
    }
    out
}

struct Cursor {
    toks: Vec<Tok>,
    at: usize,
}

impl Cursor {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.at)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.at).cloned();
        self.at += 1;
        t
    }

    fn eat(&mut self, ch: char) -> bool {
        if self.peek() == Some(&Tok::Punct(ch)) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    /// Skips a balanced `open ... close` group starting at the current token.
    fn skip_group(&mut self, open: char, close: char) {
        if !self.eat(open) {
            return;
        }
        let mut depth = 1;
        while depth > 0 {
            match self.next() {
                Some(Tok::Punct(c)) if c == open => depth += 1,
                Some(Tok::Punct(c)) if c == close => depth -= 1,
                None => return,
                _ => {}
            }
        }
    }

    fn skip_directives(&mut self) {
        while self.eat('@') {
            self.next();
            self.skip_group('(', ')');
        }
    }
}

/// The operations of a GraphQL document (fragments are skipped).
fn parse_document(text: &str) -> Vec<GraphqlOp> {
    let mut cur = Cursor {
        toks: tokenize(text),
        at: 0,
    };
    let mut ops = Vec::new();
    while let Some(tok) = cur.peek().cloned() {
        match tok {
            Tok::Name(kw) if matches!(kw.as_str(), "query" | "mutation" | "subscription") => {
                cur.next();
                let name = match cur.peek() {
                    Some(Tok::Name(n)) => {
                        let n = n.clone();
                        cur.next();
                        Some(n)
                    }
                    _ => None,
                };
                let variables = if cur.peek() == Some(&Tok::Punct('(')) {
                    variables(&mut cur)
                } else {
                    Vec::new()
                };
                cur.skip_directives();
                let fields = selection(&mut cur);
                ops.push(GraphqlOp {
                    op_type: kw,
                    name,
                    variables,
                    fields,
                    persisted_hash: None,
                    line: 0,
                    col: 0,
                });
            }
            Tok::Name(kw) if kw == "fragment" => {
                while let Some(t) = cur.peek() {
                    if *t == Tok::Punct('{') {
                        break;
                    }
                    cur.next();
                }
                cur.skip_group('{', '}');
            }
            Tok::Punct('{') => {
                let fields = selection(&mut cur);
                ops.push(GraphqlOp {
                    op_type: "query".to_owned(),
                    name: None,
                    variables: Vec::new(),
                    fields,
                    persisted_hash: None,
                    line: 0,
                    col: 0,
                });
            }
            _ => {
                cur.next();
            }
        }
    }
    ops
}

/// `($id: ID!, $first: Int = 10)`.
fn variables(cur: &mut Cursor) -> Vec<(String, String)> {
    let mut out = Vec::new();
    cur.eat('(');
    loop {
        match cur.next() {
            Some(Tok::Punct('$')) => {
                let Some(Tok::Name(name)) = cur.next() else {
                    continue;
                };
                cur.eat(':');
                let mut ty = String::new();
                while let Some(t) = cur.peek() {
                    match t {
                        Tok::Name(n) => ty.push_str(n),
                        Tok::Punct(c @ ('[' | ']' | '!')) => ty.push(*c),
                        _ => break,
                    }
                    cur.next();
                }
                if cur.eat('=') {
                    // Default value: up to the next variable or the end of the list.
                    let mut depth = 0;
                    while let Some(t) = cur.peek() {
                        match t {
                            Tok::Punct('[' | '{') => depth += 1,
                            Tok::Punct(']' | '}') => depth -= 1,
                            Tok::Punct('$' | ')') if depth <= 0 => break,
                            _ => {}
                        }
                        cur.next();
                    }
                }
                cur.skip_directives();
                out.push((name, ty));
            }
            Some(Tok::Punct(')')) | None => break,
            _ => {}
        }
    }
    out
}

/// Top-level field names of the selection set at the cursor.
fn selection(cur: &mut Cursor) -> Vec<String> {
    let mut fields = Vec::new();
    if !cur.eat('{') {
        return fields;
    }
    loop {
        match cur.next() {
            Some(Tok::Name(name)) => {
                let field = if cur.eat(':') {
                    match cur.next() {
                        Some(Tok::Name(real)) => real,
                        _ => name,
                    }
                } else {
                    name
                };
                cur.skip_group('(', ')');
                cur.skip_directives();
                cur.skip_group('{', '}');
                if !fields.contains(&field) {
                    fields.push(field);
                }
            }
            Some(Tok::Spread) => {
                if matches!(cur.peek(), Some(Tok::Name(n)) if n == "on") {
                    cur.next();
                    cur.next();
                }
                if matches!(cur.peek(), Some(Tok::Name(_))) {
                    cur.next();
                }
                cur.skip_directives();
                cur.skip_group('{', '}');
            }
            Some(Tok::Punct('}')) | None => break,
            _ => {}
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::parse_document;

    #[test]
    fn operations_with_variables_and_fields() {
        let ops = parse_document(
            "query GetUser($id: ID!, $n: [Int!] = [1]) @cached { user(id: $id) { name } a: viewer { id } ...F ... on Q { x } }\nfragment F on Q { y }\nmutation { logout }",
        );
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].op_type, "query");
        assert_eq!(ops[0].name.as_deref(), Some("GetUser"));
        assert_eq!(
            ops[0].variables,
            vec![
                ("id".to_owned(), "ID!".to_owned()),
                ("n".to_owned(), "[Int!]".to_owned())
            ]
        );
        assert_eq!(ops[0].fields, vec!["user".to_owned(), "viewer".to_owned()]);
        assert_eq!(ops[1].op_type, "mutation");
        assert_eq!(ops[1].fields, vec!["logout".to_owned()]);
    }
}
