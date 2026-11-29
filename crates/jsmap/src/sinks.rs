//! The main pass over a script: URLs passed to request APIs (fetch, axios, XHR, jQuery, HTTP
//! clients, URL/Request/WebSocket/EventSource, navigation, JSX links) with their methods, headers
//! and params, then every other path-like literal. Routes, chunks and GraphQL hook in here too.

use std::collections::HashSet;

use oxc_ast::ast::{
    Argument, ArrayExpression, AssignmentExpression, AssignmentTarget, BindingPattern,
    CallExpression, Expression, ImportExpression, JSXAttributeItem, JSXAttributeName,
    JSXAttributeValue, JSXOpeningElement, NewExpression, ObjectExpression, ObjectProperty,
    ObjectPropertyKind, StaticMemberExpression, StringLiteral, TaggedTemplateExpression,
    TemplateLiteral, VariableDeclarator,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk;
use oxc_span::GetSpan;

use crate::chunks::{self, WebpackHints};
use crate::fold::{self, Folder, Part, Resolver, js_text, key_name, name_of, property};
use crate::graphql::{self, Persisted};
use crate::lines::LineIndex;
use crate::routes;
use crate::{
    BodyKind, ChunkRef, Confidence, Finding, FindingKind, GraphqlOp, LiteralSpan, ScriptReport,
    Sink,
};

const HTTP_METHODS: [&str; 7] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"];

/// Request options read from an init/config object.
#[derive(Default)]
pub(crate) struct Opts<'a> {
    pub(crate) method: Option<String>,
    pub(crate) headers: Vec<String>,
    pub(crate) query: Vec<String>,
    pub(crate) body: Vec<String>,
    pub(crate) body_kind: Option<BodyKind>,
    pub(crate) url: Option<&'a Expression<'a>>,
    pub(crate) base: Option<&'a Expression<'a>>,
}

/// An `axios.create({baseURL})` result.
struct AxiosInstance<'a> {
    base: Option<&'a Expression<'a>>,
}

/// A path-like literal no sink used: reported at the end unless a sink consumed it.
struct Candidate {
    start: u32,
    value: String,
    prefix_unknown: bool,
}

pub(crate) struct Collector<'a, 'r> {
    pub(crate) res: &'r Resolver<'a, 'r>,
    lines: &'r LineIndex,
    pub(crate) hints: &'r WebpackHints,
    pub(crate) findings: Vec<Finding>,
    pub(crate) chunks: Vec<ChunkRef>,
    pub(crate) graphql: Vec<GraphqlOp>,
    pub(crate) persisted: Vec<Persisted>,
    literals: Vec<LiteralSpan>,
    pub(crate) consumed: HashSet<u32>,
    candidates: Vec<Candidate>,
    owners: Vec<Option<String>>,
    route_prefix: Vec<String>,
}

impl<'a, 'r> Collector<'a, 'r> {
    pub(crate) fn new(
        res: &'r Resolver<'a, 'r>,
        lines: &'r LineIndex,
        hints: &'r WebpackHints,
    ) -> Self {
        Collector {
            res,
            lines,
            hints,
            findings: Vec::new(),
            chunks: Vec::new(),
            graphql: Vec::new(),
            persisted: Vec::new(),
            literals: Vec::new(),
            consumed: HashSet::new(),
            candidates: Vec::new(),
            owners: Vec::new(),
            route_prefix: Vec::new(),
        }
    }

    pub(crate) fn finish(mut self) -> ScriptReport {
        for c in std::mem::take(&mut self.candidates) {
            if self.consumed.contains(&c.start) {
                continue;
            }
            let (line, col) = self.lines.line_col(c.start);
            let (value, query) = split_query(&c.value);
            self.findings.push(Finding {
                kind: FindingKind::Endpoint,
                value,
                method: None,
                headers: Vec::new(),
                query,
                body: Vec::new(),
                body_kind: None,
                sink: Sink::String,
                confidence: Confidence::Low,
                start: c.start,
                line,
                col,
                prefix_unknown: c.prefix_unknown,
            });
        }
        let mut seen = HashSet::new();
        self.findings
            .retain(|f| seen.insert((f.value.clone(), f.method.clone(), f.sink, f.start, f.kind)));
        let mut seen = HashSet::new();
        self.chunks.retain(|c| seen.insert(c.clone()));
        graphql::attach_persisted(&mut self.graphql, std::mem::take(&mut self.persisted));
        ScriptReport {
            findings: self.findings,
            chunks: self.chunks,
            graphql: self.graphql,
            literals: self.literals,
            ..ScriptReport::default()
        }
    }

    pub(crate) fn line_col(&self, offset: u32) -> (u32, u32) {
        self.lines.line_col(offset)
    }

    // --- emitting ---------------------------------------------------------------------------

    /// Folds `url` (joined to `base` unless absolute) and records the finding.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit(
        &mut self,
        kind: FindingKind,
        url: &'a Expression<'a>,
        base: Option<&'a Expression<'a>>,
        default_method: Option<&str>,
        opts: Opts<'a>,
        sink: Sink,
        confidence: Confidence,
    ) {
        let mut folder = Folder::new(self.res);
        let mut parts = folder.fold(url);
        if let Some(base) = base {
            let base_parts = folder.fold(base);
            parts = join_parts(base_parts, parts);
        }
        self.consumed.extend(folder.consumed);
        self.emit_parts(
            kind,
            &parts,
            url.span().start,
            default_method,
            opts,
            sink,
            confidence,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_parts(
        &mut self,
        kind: FindingKind,
        parts: &[Part],
        start: u32,
        default_method: Option<&str>,
        opts: Opts<'a>,
        sink: Sink,
        confidence: Confidence,
    ) {
        if !fold::has_literal(parts) {
            return;
        }
        let Some((text, prefix_unknown)) = fold::render(parts) else {
            return;
        };
        let text = text.split('#').next().unwrap_or_default().trim().to_owned();
        if !plausible_url(&text) {
            return;
        }
        let (value, mut query) = split_query(&text);
        for q in opts.query {
            if !query.contains(&q) {
                query.push(q);
            }
        }
        let (line, col) = self.lines.line_col(start);
        self.findings.push(Finding {
            kind,
            value,
            method: opts.method.or_else(|| default_method.map(str::to_owned)),
            headers: opts.headers,
            query,
            body: opts.body,
            body_kind: opts.body_kind,
            sink,
            confidence,
            start,
            line,
            col,
            prefix_unknown,
        });
    }

    // --- options -----------------------------------------------------------------------------

    fn object_keys(&self, expr: &'a Expression<'a>) -> Vec<String> {
        self.res.object(expr).map_or_default(keys)
    }

    /// Method, headers, body, params, url and baseURL of a fetch init / axios or jQuery config.
    fn read_options(&mut self, expr: Option<&'a Expression<'a>>, opts: &mut Opts<'a>) {
        let Some(obj) = expr.and_then(|e| self.res.object(e)) else {
            return;
        };
        for p in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = p else {
                continue;
            };
            let Some(key) = key_name(&p.key) else {
                continue;
            };
            match key.as_str() {
                "method" | "type" => {
                    let mut folder = Folder::new(self.res);
                    let parts = folder.fold(&p.value);
                    if let [Part::Lit(m)] = parts.as_slice() {
                        let m = m.to_ascii_uppercase();
                        if HTTP_METHODS.contains(&m.as_str()) {
                            opts.method = Some(m);
                            self.consumed.extend(folder.consumed);
                        }
                    }
                }
                "headers" => opts.headers = self.header_names(&p.value),
                "body" | "data" => self.read_body(&p.value, opts),
                "params" | "searchParams" => opts.query.extend(self.object_keys(&p.value)),
                "url" => opts.url = Some(&p.value),
                "baseURL" | "baseUrl" | "prefixUrl" => opts.base = Some(&p.value),
                _ => {}
            }
        }
    }

    fn header_names(&self, expr: &'a Expression<'a>) -> Vec<String> {
        match expr.get_inner_expression() {
            Expression::NewExpression(n) if callee_is(&n.callee, "Headers") => {
                first_arg(&n.arguments).map_or_default(|a| self.object_keys(a))
            }
            _ => self.object_keys(expr),
        }
    }

    fn read_body(&self, expr: &'a Expression<'a>, opts: &mut Opts<'a>) {
        let inner = match expr.get_inner_expression() {
            Expression::Identifier(id) => self
                .res
                .resolve(id)
                .map_or(expr, Expression::get_inner_expression),
            e => e,
        };
        match inner {
            Expression::CallExpression(c) if is_member(&c.callee, "JSON", "stringify") => {
                opts.body = first_arg(&c.arguments).map_or_default(|a| self.object_keys(a));
                opts.body_kind = Some(BodyKind::Json);
            }
            Expression::ObjectExpression(o) => {
                opts.body = keys(o);
                opts.body_kind = Some(BodyKind::Json);
            }
            Expression::NewExpression(n) if callee_is(&n.callee, "URLSearchParams") => {
                opts.body = first_arg(&n.arguments).map_or_default(|a| self.object_keys(a));
                opts.body_kind = Some(BodyKind::Form);
            }
            Expression::NewExpression(n) if callee_is(&n.callee, "FormData") => {
                opts.body_kind = Some(BodyKind::Multipart);
            }
            Expression::StringLiteral(s) => {
                let text = js_text(s.value);
                opts.body_kind = Some(form_or_text(&text, &mut opts.body));
            }
            Expression::TemplateLiteral(_) | Expression::BinaryExpression(_) => {
                opts.body_kind = Some(BodyKind::Text);
            }
            _ => {}
        }
    }

    // --- call sinks ----------------------------------------------------------------------------

    fn call(&mut self, c: &'a CallExpression<'a>) {
        let args: Vec<&'a Expression<'a>> = c
            .arguments
            .iter()
            .filter_map(Argument::as_expression)
            .collect();
        match c.callee.get_inner_expression() {
            Expression::Identifier(id) => match id.name.as_str() {
                "fetch" => self.fetch(&args),
                "axios" => self.axios_call(None, &args),
                "createElement" | "jsx" | "jsxs" | "_jsx" | "_jsxs" | "jsxDEV" => {
                    self.jsx_props(&args);
                }
                _ => {
                    if let Some(instance) = self.axios_instance(&c.callee) {
                        self.axios_call(instance.base, &args);
                    }
                }
            },
            Expression::StaticMemberExpression(m) => self.member_call(m, &args),
            _ => {}
        }
    }

    fn member_call(&mut self, m: &'a StaticMemberExpression<'a>, args: &[&'a Expression<'a>]) {
        let prop = m.property.name.as_str();
        let object = m.object.get_inner_expression();
        let object_name = last_name(object);
        if prop == "fetch"
            && matches!(
                object_name.as_deref(),
                Some("window" | "globalThis" | "self")
            )
        {
            self.fetch(args);
        } else if object_name.as_deref() == Some("axios") {
            self.axios_method(None, prop, args);
        } else if let Some(instance) = self.axios_instance(&m.object) {
            self.axios_method(instance.base, prop, args);
        } else if prop == "open" && args.len() >= 2 && xhr_method(args[0]).is_some() {
            let method = xhr_method(args[0]);
            self.consumed.insert(args[0].span().start);
            let opts = Opts {
                method,
                ..Opts::default()
            };
            self.emit(
                FindingKind::Endpoint,
                args[1],
                None,
                None,
                opts,
                Sink::Xhr,
                Confidence::High,
            );
        } else if matches!(object_name.as_deref(), Some("$" | "jQuery"))
            && matches!(prop, "ajax" | "get" | "post" | "getJSON")
        {
            self.jquery(prop, args);
        } else if matches!(prop, "assign" | "replace") && is_location(object) {
            if let Some(u) = args.first() {
                self.emit(
                    FindingKind::Endpoint,
                    u,
                    None,
                    Some("GET"),
                    Opts::default(),
                    Sink::Location,
                    Confidence::High,
                );
            }
        } else if prop == "open" && object_name.as_deref() == Some("window") {
            if let Some(u) = args.first() {
                self.emit(
                    FindingKind::Endpoint,
                    u,
                    None,
                    Some("GET"),
                    Opts::default(),
                    Sink::WindowOpen,
                    Confidence::High,
                );
            }
        } else if prop == "sendBeacon" && object_name.as_deref() == Some("navigator") {
            if let Some(u) = args.first() {
                let mut opts = Opts::default();
                if let Some(d) = args.get(1) {
                    self.read_body(d, &mut opts);
                }
                self.emit(
                    FindingKind::Endpoint,
                    u,
                    None,
                    Some("POST"),
                    opts,
                    Sink::Beacon,
                    Confidence::High,
                );
            }
        } else if matches!(prop, "createElement" | "jsx" | "jsxs") {
            self.jsx_props(args);
        } else if object_name.as_deref().is_some_and(is_client_name)
            && matches!(
                prop,
                "get" | "post" | "put" | "delete" | "patch" | "head" | "options" | "request"
            )
        {
            self.http_client(prop, args);
        }
    }

    fn fetch(&mut self, args: &[&'a Expression<'a>]) {
        let Some(&url) = args.first() else { return };
        if let Expression::NewExpression(n) = url.get_inner_expression()
            && callee_is(&n.callee, "Request")
        {
            return; // reported as the Request itself
        }
        let mut opts = Opts::default();
        self.read_options(args.get(1).copied(), &mut opts);
        self.emit(
            FindingKind::Endpoint,
            url,
            None,
            Some("GET"),
            opts,
            Sink::Fetch,
            Confidence::High,
        );
    }

    /// The instance `expr` names when it is an `axios.create({...})` result.
    fn axios_instance(&self, expr: &'a Expression<'a>) -> Option<AxiosInstance<'a>> {
        let Expression::Identifier(id) = expr.get_inner_expression() else {
            return None;
        };
        let Expression::CallExpression(c) = self.res.resolve(id)?.get_inner_expression() else {
            return None;
        };
        if !is_member(&c.callee, "axios", "create") {
            return None;
        }
        let base = first_arg(&c.arguments)
            .and_then(|cfg| self.res.object(cfg))
            .and_then(|o| property(o, "baseURL"));
        Some(AxiosInstance { base })
    }

    fn axios_call(&mut self, base: Option<&'a Expression<'a>>, args: &[&'a Expression<'a>]) {
        let Some(&first) = args.first() else { return };
        let mut opts = Opts::default();
        let url = if self.res.object(first).is_some() {
            self.read_options(Some(first), &mut opts);
            opts.url
        } else {
            self.read_options(args.get(1).copied(), &mut opts);
            Some(first)
        };
        let base = opts.base.or(base);
        if let Some(url) = url {
            self.emit(
                FindingKind::Endpoint,
                url,
                base,
                Some("GET"),
                opts,
                Sink::Axios,
                Confidence::High,
            );
        }
    }

    fn axios_method(
        &mut self,
        base: Option<&'a Expression<'a>>,
        prop: &str,
        args: &[&'a Expression<'a>],
    ) {
        let mut opts = Opts::default();
        let url = match prop {
            "get" | "delete" | "head" | "options" => {
                self.read_options(args.get(1).copied(), &mut opts);
                args.first().copied()
            }
            "post" | "put" | "patch" | "postForm" | "putForm" | "patchForm" => {
                self.read_options(args.get(2).copied(), &mut opts);
                if let Some(d) = args.get(1) {
                    self.read_body(d, &mut opts);
                }
                args.first().copied()
            }
            "request" => {
                self.read_options(args.first().copied(), &mut opts);
                opts.url
            }
            _ => return,
        };
        let method = prop.trim_end_matches("Form").to_ascii_uppercase();
        let default = if prop == "request" {
            "GET"
        } else {
            method.as_str()
        };
        let base = opts.base.or(base);
        if let Some(url) = url {
            self.emit(
                FindingKind::Endpoint,
                url,
                base,
                Some(default),
                opts,
                Sink::Axios,
                Confidence::High,
            );
        }
    }

    fn jquery(&mut self, prop: &str, args: &[&'a Expression<'a>]) {
        let Some(&first) = args.first() else { return };
        let mut opts = Opts::default();
        if prop == "ajax" {
            let url = if self.res.object(first).is_some() {
                self.read_options(Some(first), &mut opts);
                opts.url
            } else {
                self.read_options(args.get(1).copied(), &mut opts);
                Some(first)
            };
            if let Some(url) = url {
                self.emit(
                    FindingKind::Endpoint,
                    url,
                    None,
                    Some("GET"),
                    opts,
                    Sink::Jquery,
                    Confidence::High,
                );
            }
        } else {
            let method = if prop == "post" { "POST" } else { "GET" };
            if let Some(&data) = args.get(1) {
                let names = self.object_keys(data);
                if method == "POST" {
                    opts.body = names;
                    opts.body_kind = Some(BodyKind::Form);
                } else {
                    opts.query = names;
                }
            }
            self.emit(
                FindingKind::Endpoint,
                first,
                None,
                Some(method),
                opts,
                Sink::Jquery,
                Confidence::High,
            );
        }
    }

    fn http_client(&mut self, prop: &str, args: &[&'a Expression<'a>]) {
        let mut opts = Opts::default();
        let (url, method) = if prop == "request" {
            match args {
                [m, u, rest @ ..] if xhr_method(m).is_some() => {
                    self.read_options(rest.first().copied(), &mut opts);
                    (Some(*u), xhr_method(m))
                }
                [cfg, ..] if self.res.object(cfg).is_some() => {
                    self.read_options(Some(cfg), &mut opts);
                    (opts.url, None)
                }
                [u, rest @ ..] => {
                    self.read_options(rest.first().copied(), &mut opts);
                    (Some(*u), None)
                }
                [] => (None, None),
            }
        } else if matches!(prop, "post" | "put" | "patch") {
            if let Some(d) = args.get(1) {
                self.read_body(d, &mut opts);
            }
            self.read_options(args.get(2).copied(), &mut opts);
            (args.first().copied(), Some(prop.to_ascii_uppercase()))
        } else {
            self.read_options(args.get(1).copied(), &mut opts);
            (args.first().copied(), Some(prop.to_ascii_uppercase()))
        };
        if let Some(url) = url {
            if opts.method.is_none() {
                opts.method = method;
            }
            let base = opts.base;
            self.emit(
                FindingKind::Endpoint,
                url,
                base,
                Some("GET"),
                opts,
                Sink::HttpClient,
                Confidence::Medium,
            );
        }
    }

    fn jsx_props(&mut self, args: &[&'a Expression<'a>]) {
        let Some(props) = args.get(1).and_then(|p| self.res.object(p)) else {
            return;
        };
        for p in &props.properties {
            let ObjectPropertyKind::ObjectProperty(p) = p else {
                continue;
            };
            if matches!(
                key_name(&p.key).as_deref(),
                Some("href" | "action" | "src" | "to")
            ) {
                self.emit(
                    FindingKind::Endpoint,
                    &p.value,
                    None,
                    Some("GET"),
                    Opts::default(),
                    Sink::JsxAttr,
                    Confidence::Medium,
                );
            }
        }
    }

    fn new_expression(&mut self, n: &'a NewExpression<'a>) {
        let Expression::Identifier(id) = n.callee.get_inner_expression() else {
            return;
        };
        let args: Vec<&'a Expression<'a>> = n
            .arguments
            .iter()
            .filter_map(Argument::as_expression)
            .collect();
        let Some(&url) = args.first() else { return };
        match id.name.as_str() {
            "URL" => {
                let base = args
                    .get(1)
                    .copied()
                    .filter(|b| !matches!(b.get_inner_expression(), Expression::Identifier(_)));
                self.emit(
                    FindingKind::Endpoint,
                    url,
                    base,
                    None,
                    Opts::default(),
                    Sink::NewUrl,
                    Confidence::High,
                );
            }
            "Request" => {
                let mut opts = Opts::default();
                self.read_options(args.get(1).copied(), &mut opts);
                self.emit(
                    FindingKind::Endpoint,
                    url,
                    None,
                    Some("GET"),
                    opts,
                    Sink::NewRequest,
                    Confidence::High,
                );
            }
            "WebSocket" => self.emit(
                FindingKind::Endpoint,
                url,
                None,
                None,
                Opts::default(),
                Sink::WebSocket,
                Confidence::High,
            ),
            "EventSource" => {
                self.emit(
                    FindingKind::Endpoint,
                    url,
                    None,
                    Some("GET"),
                    Opts::default(),
                    Sink::EventSource,
                    Confidence::High,
                );
            }
            _ => {}
        }
    }

    fn assignment(&mut self, a: &'a AssignmentExpression<'a>) {
        let target = match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => id.name == "location",
            AssignmentTarget::StaticMemberExpression(m) => match m.property.name.as_str() {
                "href" => is_location(m.object.get_inner_expression()),
                "location" => matches!(
                    last_name(m.object.get_inner_expression()).as_deref(),
                    Some("window" | "document" | "self" | "top" | "parent" | "globalThis")
                ),
                _ => false,
            },
            _ => false,
        };
        if target {
            self.emit(
                FindingKind::Endpoint,
                &a.right,
                None,
                Some("GET"),
                Opts::default(),
                Sink::Location,
                Confidence::High,
            );
        }
    }

    fn jsx_element(&mut self, el: &'a JSXOpeningElement<'a>) {
        for item in &el.attributes {
            let JSXAttributeItem::Attribute(attr) = item else {
                continue;
            };
            let JSXAttributeName::Identifier(name) = &attr.name else {
                continue;
            };
            if !matches!(name.name.as_str(), "href" | "action" | "src" | "to") {
                continue;
            }
            match &attr.value {
                Some(JSXAttributeValue::StringLiteral(s)) => {
                    self.consumed.insert(s.span.start);
                    let parts = vec![Part::Lit(js_text(s.value))];
                    self.emit_parts(
                        FindingKind::Endpoint,
                        &parts,
                        s.span.start,
                        Some("GET"),
                        Opts::default(),
                        Sink::JsxAttr,
                        Confidence::Medium,
                    );
                }
                Some(JSXAttributeValue::ExpressionContainer(c)) => {
                    if let Some(e) = c.expression.as_expression() {
                        self.emit(
                            FindingKind::Endpoint,
                            e,
                            None,
                            Some("GET"),
                            Opts::default(),
                            Sink::JsxAttr,
                            Confidence::Medium,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    // --- literals ----------------------------------------------------------------------------

    fn owner(&self) -> Option<String> {
        self.owners.iter().rev().find_map(Clone::clone)
    }

    fn string_literal(&mut self, s: &StringLiteral<'a>) {
        self.literals.push(LiteralSpan {
            start: s.span.start,
            end: s.span.end,
            key: self.owner(),
        });
        let text = js_text(s.value);
        if path_like(&text) {
            self.candidates.push(Candidate {
                start: s.span.start,
                value: text.clone(),
                prefix_unknown: false,
            });
        }
        chunks::literal_chunk(self, &text);
        graphql::document_literal(self, &text, s.span.start);
    }

    fn template_literal(&mut self, t: &'a TemplateLiteral<'a>) {
        self.literals.push(LiteralSpan {
            start: t.span.start,
            end: t.span.end,
            key: self.owner(),
        });
        let mut folder = Folder::new(self.res);
        let parts = folder.fold_template(t);
        if let Some((text, prefix_unknown)) = fold::render(&parts)
            && path_like(&text)
        {
            self.candidates.push(Candidate {
                start: t.span.start,
                value: text,
                prefix_unknown,
            });
        }
        if t.expressions.is_empty()
            && !self.consumed.contains(&t.span.start)
            && let Some(q) = t.quasis.first()
            && let Some(text) = q.value.cooked.map(js_text)
        {
            graphql::document_literal(self, &text, t.span.start);
        }
    }
}

impl<'a> Visit<'a> for Collector<'a, '_> {
    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        let it = self.alloc(it);
        self.call(it);
        chunks::preload_call(self, it);
        self.owners.push(Some(name_of(&it.callee)));
        walk::walk_call_expression(self, it);
        self.owners.pop();
    }

    fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
        let it = self.alloc(it);
        self.new_expression(it);
        self.owners.push(Some(name_of(&it.callee)));
        walk::walk_new_expression(self, it);
        self.owners.pop();
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        let it = self.alloc(it);
        self.assignment(it);
        chunks::webpack_runtime(self, it);
        routes::next_manifest(self, it);
        let name = match &it.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.as_str().to_owned()),
            AssignmentTarget::StaticMemberExpression(m) => {
                Some(m.property.name.as_str().to_owned())
            }
            _ => None,
        };
        self.owners.push(name);
        walk::walk_assignment_expression(self, it);
        self.owners.pop();
    }

    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        let name = match &it.id {
            BindingPattern::BindingIdentifier(b) => Some(b.name.as_str().to_owned()),
            _ => None,
        };
        self.owners.push(name);
        walk::walk_variable_declarator(self, it);
        self.owners.pop();
    }

    fn visit_object_property(&mut self, it: &ObjectProperty<'a>) {
        self.owners.push(key_name(&it.key));
        walk::walk_object_property(self, it);
        self.owners.pop();
    }

    fn visit_object_expression(&mut self, it: &ObjectExpression<'a>) {
        let it = self.alloc(it);
        graphql::persisted_object(self, it);
        let prefix = self.route_prefix.last().cloned().unwrap_or_default();
        let pushed = routes::route_object(self, it, &prefix);
        if let Some(full) = &pushed {
            self.route_prefix.push(full.clone());
        }
        walk::walk_object_expression(self, it);
        if pushed.is_some() {
            self.route_prefix.pop();
        }
    }

    fn visit_array_expression(&mut self, it: &ArrayExpression<'a>) {
        chunks::vite_deps(self, self.alloc(it));
        walk::walk_array_expression(self, it);
    }

    fn visit_string_literal(&mut self, it: &StringLiteral<'a>) {
        self.string_literal(it);
    }

    fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
        let it = self.alloc(it);
        self.template_literal(it);
        walk::walk_template_literal(self, it);
    }

    fn visit_tagged_template_expression(&mut self, it: &TaggedTemplateExpression<'a>) {
        let it = self.alloc(it);
        if graphql::tagged(self, it) {
            self.consumed.insert(it.quasi.span.start);
        }
        walk::walk_tagged_template_expression(self, it);
    }

    fn visit_import_expression(&mut self, it: &ImportExpression<'a>) {
        chunks::dynamic_import(self, self.alloc(it));
        walk::walk_import_expression(self, it);
    }

    fn visit_jsx_opening_element(&mut self, it: &JSXOpeningElement<'a>) {
        let it = self.alloc(it);
        self.jsx_element(it);
        walk::walk_jsx_opening_element(self, it);
    }
}

// --- helpers ---------------------------------------------------------------------------------

pub(crate) fn keys(obj: &ObjectExpression<'_>) -> Vec<String> {
    obj.properties
        .iter()
        .filter_map(|p| match p {
            ObjectPropertyKind::ObjectProperty(p) => key_name(&p.key),
            ObjectPropertyKind::SpreadProperty(_) => None,
        })
        .collect()
}

fn first_arg<'a>(args: &'a [Argument<'a>]) -> Option<&'a Expression<'a>> {
    args.first().and_then(Argument::as_expression)
}

fn callee_is(callee: &Expression<'_>, name: &str) -> bool {
    matches!(callee.get_inner_expression(), Expression::Identifier(id) if id.name == name)
}

pub(crate) fn is_member(callee: &Expression<'_>, object: &str, prop: &str) -> bool {
    matches!(callee.get_inner_expression(), Expression::StaticMemberExpression(m)
        if m.property.name == prop && matches!(m.object.get_inner_expression(), Expression::Identifier(id) if id.name == object))
}

/// The last name of an object expression: `a` of `a`, `http` of `this.http`, `this` of `this`.
pub(crate) fn last_name(expr: &Expression<'_>) -> Option<String> {
    match expr.get_inner_expression() {
        Expression::Identifier(id) => Some(id.name.as_str().to_owned()),
        Expression::StaticMemberExpression(m) => Some(m.property.name.as_str().to_owned()),
        Expression::ThisExpression(_) => Some("this".to_owned()),
        _ => None,
    }
}

fn is_location(expr: &Expression<'_>) -> bool {
    match expr.get_inner_expression() {
        Expression::Identifier(id) => id.name == "location",
        Expression::StaticMemberExpression(m) => {
            m.property.name == "location"
                && matches!(
                    last_name(m.object.get_inner_expression()).as_deref(),
                    Some("window" | "document" | "self" | "top" | "parent" | "globalThis")
                )
        }
        _ => false,
    }
}

fn is_client_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "http" | "httpclient" | "$http" | "api" | "client"
    )
}

fn xhr_method(expr: &Expression<'_>) -> Option<String> {
    match expr.get_inner_expression() {
        Expression::StringLiteral(s) => {
            let m = js_text(s.value).to_ascii_uppercase();
            HTTP_METHODS.contains(&m.as_str()).then_some(m)
        }
        _ => None,
    }
}

/// Joins a base URL and a URL at the part level: an absolute URL keeps no base; one slash between.
fn join_parts(base: Vec<Part>, url: Vec<Part>) -> Vec<Part> {
    if let Some(Part::Lit(first)) = url.first()
        && (first.starts_with("http://")
            || first.starts_with("https://")
            || first.starts_with("//")
            || first.starts_with("ws"))
        && first.contains("://")
    {
        return url;
    }
    if base.is_empty() {
        return url;
    }
    let base_slash = matches!(base.last(), Some(Part::Lit(s)) if s.ends_with('/'));
    let url_slash = matches!(url.first(), Some(Part::Lit(s)) if s.starts_with('/'));
    let mut out = base;
    let mut url = url;
    if base_slash && url_slash {
        if let Some(Part::Lit(s)) = url.first_mut() {
            s.remove(0);
        }
    } else if !base_slash && !url_slash && !url.is_empty() {
        out.push(Part::Lit("/".to_owned()));
    }
    out.extend(url);
    let mut merged: Vec<Part> = Vec::with_capacity(out.len());
    for part in out {
        match (merged.last_mut(), part) {
            (Some(Part::Lit(prev)), Part::Lit(s)) => prev.push_str(&s),
            (_, p) => merged.push(p),
        }
    }
    merged
}

/// A value worth reporting from a sink: not an anchor, a mail/tel/script/data link, nor text.
fn plausible_url(text: &str) -> bool {
    if text.is_empty() || text.len() > fold::MAX_LEN || text.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    ![
        "#",
        "mailto:",
        "tel:",
        "javascript:",
        "data:",
        "blob:",
        "about:",
        "sms:",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
}

/// A literal that reads as an absolute path (`/` then a letter) or an http(s) URL.
fn path_like(text: &str) -> bool {
    if text.len() > fold::MAX_LEN || text.chars().any(char::is_whitespace) {
        return false;
    }
    let b = text.as_bytes();
    (b.len() > 1 && b[0] == b'/' && b[1].is_ascii_alphabetic())
        || ((text.starts_with("http://") || text.starts_with("https://")) && text.len() > 10)
}

/// Path without its query, and the query's parameter names.
pub(crate) fn split_query(text: &str) -> (String, Vec<String>) {
    let Some((path, query)) = text.split_once('?') else {
        return (text.to_owned(), Vec::new());
    };
    let mut names: Vec<String> = Vec::new();
    for pair in query.split('&') {
        let name = pair.split('=').next().unwrap_or_default();
        if !name.is_empty() && !name.starts_with('{') && !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    (path.to_owned(), names)
}

fn form_or_text(text: &str, body: &mut Vec<String>) -> BodyKind {
    let pairs: Vec<&str> = text.split('&').collect();
    if !text.is_empty()
        && pairs.iter().all(|p| {
            p.split_once('=').is_some_and(|(k, _)| {
                !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b))
            })
        })
    {
        body.extend(
            pairs
                .iter()
                .filter_map(|p| p.split_once('=').map(|(k, _)| k.to_owned())),
        );
        BodyKind::Form
    } else {
        BodyKind::Text
    }
}
