//! Links, scripts, frames and forms of an HTML page, and its inline scripts.

use std::cell::RefCell;
use std::rc::Rc;

use lol_html::html_content::Element;
use lol_html::{HandlerResult, HtmlRewriter, Settings, element, end_tag};

use crate::lines::LineIndex;
use crate::{HtmlLink, HtmlReport, LinkKind};

#[derive(Default)]
struct State {
    report: HtmlReport,
    /// Index in `report.links` of the form being read.
    form: Option<usize>,
    /// The inline script being read, with the line of its tag.
    script: Option<(String, u32)>,
}

/// What a page links to, its forms (action, method, field names) and its inline scripts.
pub fn analyze_html(text: &str) -> HtmlReport {
    let ctx = Ctx {
        state: Rc::default(),
        lines: Rc::new(LineIndex::new(text)),
    };
    let (c1, c2, c3, c4, c5, c6, c7) = (
        ctx.clone(),
        ctx.clone(),
        ctx.clone(),
        ctx.clone(),
        ctx.clone(),
        ctx.clone(),
        ctx.clone(),
    );
    let settings = Settings::new()
        .append_element_content_handler(element!("a[href]", move |el| {
            c1.push_link(el, "href", LinkKind::Href);
            Ok(())
        }))
        .append_element_content_handler(element!("link[href]", move |el| {
            c2.push_link(el, "href", LinkKind::LinkRel);
            Ok(())
        }))
        .append_element_content_handler(element!("iframe[src]", move |el| {
            c3.push_link(el, "src", LinkKind::Iframe);
            Ok(())
        }))
        .append_element_content_handler(element!("script", move |el| c4.on_script(el)))
        .append_element_content_handler(lol_html::text!("script", move |chunk| {
            if let Some((text, _)) = c5.state.borrow_mut().script.as_mut() {
                text.push_str(chunk.as_str());
            }
            Ok(())
        }))
        .append_element_content_handler(element!("form", move |el| c6.on_form(el)))
        .append_element_content_handler(element!(
            "input[name], select[name], textarea[name], button[name]",
            move |el| {
                c7.on_field(el);
                Ok(())
            }
        ));
    let mut rewriter = HtmlRewriter::new(settings, |_: &[u8]| {});
    // A page lol_html cannot finish still yields what it read before the error.
    if rewriter.write(text.as_bytes()).is_ok() {
        let _ = rewriter.end();
    }
    std::mem::take(&mut ctx.state.borrow_mut().report)
}

/// What every handler shares; end-tag handlers must be `'static`, hence the `Rc`s.
#[derive(Clone)]
struct Ctx {
    state: Rc<RefCell<State>>,
    lines: Rc<LineIndex>,
}

impl Ctx {
    fn line(&self, el: &Element<'_, '_>) -> u32 {
        let start = u32::try_from(el.source_location().bytes().start).unwrap_or(u32::MAX);
        self.lines.line_col(start).0
    }

    fn push_link(&self, el: &Element<'_, '_>, attr: &str, kind: LinkKind) {
        let Some(url) = el
            .get_attribute(attr)
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
        else {
            return;
        };
        let line = self.line(el);
        self.state.borrow_mut().report.links.push(HtmlLink {
            url,
            kind,
            method: None,
            inputs: Vec::new(),
            line,
        });
    }

    fn on_script(&self, el: &mut Element<'_, '_>) -> HandlerResult {
        if el.get_attribute("src").is_some() {
            self.push_link(el, "src", LinkKind::Script);
            return Ok(());
        }
        let ty = el
            .get_attribute("type")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(
            ty.trim(),
            "" | "module" | "text/javascript" | "application/javascript"
        ) {
            return Ok(());
        }
        self.state.borrow_mut().script = Some((String::new(), self.line(el)));
        let state = Rc::clone(&self.state);
        el.on_end_tag(end_tag!(move |_| {
            let mut st = state.borrow_mut();
            if let Some((text, line)) = st.script.take()
                && !text.trim().is_empty()
            {
                st.report.inline_scripts.push((text, line));
            }
            Ok(())
        }))
    }

    fn on_form(&self, el: &mut Element<'_, '_>) -> HandlerResult {
        let url = el
            .get_attribute("action")
            .map_or_default(|u| u.trim().to_owned());
        let method = el
            .get_attribute("method")
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty());
        let line = self.line(el);
        {
            let mut st = self.state.borrow_mut();
            st.report.links.push(HtmlLink {
                url,
                kind: LinkKind::FormAction,
                method,
                inputs: Vec::new(),
                line,
            });
            st.form = Some(st.report.links.len() - 1);
        }
        if !el.can_have_content() {
            return Ok(());
        }
        let state = Rc::clone(&self.state);
        el.on_end_tag(end_tag!(move |_| {
            state.borrow_mut().form = None;
            Ok(())
        }))
    }

    fn on_field(&self, el: &Element<'_, '_>) {
        let mut st = self.state.borrow_mut();
        if let (Some(form), Some(name)) = (st.form, el.get_attribute("name")) {
            let inputs = &mut st.report.links[form].inputs;
            if !name.is_empty() && !inputs.contains(&name) {
                inputs.push(name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::analyze_html;
    use crate::LinkKind;

    #[test]
    fn links_forms_and_inline_scripts() {
        let page = "<html><head><script src=\"/static/app.js\"></script>\n<link rel=preload href=/x.js>\n</head><body>\n<a href=\"/about\">a</a><img src=/logo.png>\n<form action=\"/login\" method=\"post\"><input name=\"user\"><input name=\"pass\" type=password><select name=role></select></form>\n<script>fetch('/api/me')</script><script type=\"application/ld+json\">{}</script></body></html>";
        let report = analyze_html(page);
        let kinds: Vec<(LinkKind, &str)> = report
            .links
            .iter()
            .map(|l| (l.kind, l.url.as_str()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (LinkKind::Script, "/static/app.js"),
                (LinkKind::LinkRel, "/x.js"),
                (LinkKind::Href, "/about"),
                (LinkKind::FormAction, "/login")
            ]
        );
        let form = &report.links[3];
        assert_eq!(form.method.as_deref(), Some("post"));
        assert_eq!(form.inputs, vec!["user", "pass", "role"]);
        assert_eq!(form.line, 5);
        assert_eq!(
            report.inline_scripts,
            vec![("fetch('/api/me')".to_owned(), 6)]
        );
    }
}
