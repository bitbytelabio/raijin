//! Parsing a script and running the collectors over it.

use std::cell::RefCell;
use std::collections::HashMap;

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    AssignmentExpression, BindingPattern, CallExpression, Expression, VariableDeclarator,
};
use oxc_ast_visit::Visit;
use oxc_ast_visit::walk;
use oxc_parser::Parser;
use oxc_semantic::{SemanticBuilder, SymbolId};
use oxc_span::SourceType;

use crate::chunks::{self, WebpackHints};
use crate::fold::Resolver;
use crate::lines::LineIndex;
use crate::sinks::Collector;
use crate::{Lang, MAX_PARSE_BYTES, ParseStatus, ScriptReport, depth, fallback, sourcemap};

/// Endpoints, client routes, chunks, GraphQL operations, literals and comments of a script.
pub fn analyze_script(text: &str, lang: Lang) -> ScriptReport {
    let source_map_ref = sourcemap::reference(text);
    let mut status = ParseStatus::default();
    if text.len() <= MAX_PARSE_BYTES && !depth::too_deep(text) {
        let allocator = Allocator::default();
        // A plain script that is not valid as a module (or JSX) gets a second try as a classic script.
        let types: &[SourceType] = match lang {
            Lang::Js => &[SourceType::mjs().with_jsx(true), SourceType::script()],
            Lang::Jsx => &[SourceType::jsx()],
            Lang::Ts => &[SourceType::ts()],
            Lang::Tsx => &[SourceType::tsx()],
        };
        for &source_type in types {
            let parsed = Parser::new(&allocator, text, source_type).parse();
            if parsed.fatal_error {
                status.panicked = true;
                continue;
            }
            status.panicked = false;
            status.errors = parsed.diagnostics.errors().count();
            let program = &parsed.program;
            let semantic = SemanticBuilder::new().build(program).semantic;
            let mut pre = Pre {
                decls: HashMap::new(),
                hints: WebpackHints::default(),
            };
            pre.visit_program(program);
            let resolver = Resolver {
                scoping: semantic.scoping(),
                decls: pre.decls,
                changed: RefCell::default(),
            };
            let lines = LineIndex::new(text);
            let mut collector = Collector::new(&resolver, &lines, &pre.hints);
            collector.visit_program(program);
            let mut report = collector.finish();
            report.comments = program
                .comments
                .iter()
                .map(|c| (c.span.start, c.span.end))
                .collect();
            report.source_map_ref = source_map_ref;
            report.parse = status;
            return report;
        }
    }
    status.fallback = true;
    let mut report = fallback::scan(text);
    report.source_map_ref = source_map_ref;
    report.parse = status;
    report
}

/// First pass: the initializer of every simple binding, and what the webpack runtime names.
struct Pre<'a> {
    decls: HashMap<SymbolId, &'a Expression<'a>>,
    hints: WebpackHints,
}

impl<'a> Visit<'a> for Pre<'a> {
    fn visit_variable_declarator(&mut self, it: &VariableDeclarator<'a>) {
        if let (BindingPattern::BindingIdentifier(binding), Some(init)) = (&it.id, &it.init)
            && let Some(symbol) = binding.symbol_id.get()
        {
            self.decls.insert(symbol, self.alloc(init));
        }
        walk::walk_variable_declarator(self, it);
    }

    fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
        chunks::note_public_path(&mut self.hints, it);
        walk::walk_assignment_expression(self, it);
    }

    fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
        chunks::note_chunk_id(&mut self.hints, it);
        walk::walk_call_expression(self, it);
    }
}
