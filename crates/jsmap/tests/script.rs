//! What `analyze_script` finds in the shapes real bundles use.

use jsmap::{BodyKind, ChunkBase, ChunkVia, Confidence, FindingKind, Lang, Sink, analyze_script};

fn sink_findings(text: &str, sink: Sink) -> Vec<jsmap::Finding> {
    analyze_script(text, Lang::Js)
        .findings
        .into_iter()
        .filter(|f| f.sink == sink)
        .collect()
}

#[test]
fn fetch_with_folded_url_method_headers_and_json_body() {
    let js = r#"const API="/api/v2"; function save(id, t, name, role) { return fetch(`${API}/users/${id}`, {method:"POST", headers:{"X-Token":t}, body: JSON.stringify({name, role})}); }"#;
    let report = analyze_script(js, Lang::Js);
    assert_eq!(
        report.findings.len(),
        1,
        "the constant and the template are one endpoint: {:?}",
        report.findings
    );
    let f = &report.findings[0];
    assert_eq!(f.value, "/api/v2/users/{id}");
    assert_eq!(f.method.as_deref(), Some("POST"));
    assert_eq!(f.headers, vec!["X-Token"]);
    assert_eq!(f.body, vec!["name", "role"]);
    assert_eq!(f.body_kind, Some(BodyKind::Json));
    assert_eq!((f.sink, f.confidence), (Sink::Fetch, Confidence::High));
    assert_eq!(f.line, 1);
}

#[test]
fn axios_instance_joins_its_base_url() {
    let found = sink_findings(
        r#"const c=axios.create({baseURL:"/svc"}); function del(i){ c.delete("/items/"+i) }"#,
        Sink::Axios,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].value, "/svc/items/{i}");
    assert_eq!(found[0].method.as_deref(), Some("DELETE"));
}

#[test]
fn a_reassigned_variable_is_not_folded() {
    let found = sink_findings(
        r#"let base = "/a"; base = "/b"; fetch(base + "/x");"#,
        Sink::Fetch,
    );
    assert_eq!(found[0].value, "/x");
    assert!(found[0].prefix_unknown);
}

#[test]
fn xhr_jquery_and_navigation_sinks() {
    let js = r#"
        var x = new XMLHttpRequest(); x.open("PUT", "/api/profile?full=1");
        $.post("/api/login", {user: u, pass: p});
        window.location.href = "/logout";
        new WebSocket("wss://chat.example.com/ws");
        this.http.get("/api/orders/" + id, {params: {page: 1}});
    "#;
    let report = analyze_script(js, Lang::Js);
    let by = |sink| {
        report
            .findings
            .iter()
            .find(|f| f.sink == sink)
            .unwrap_or_else(|| panic!("{sink:?} in {:?}", report.findings))
    };
    let xhr = by(Sink::Xhr);
    assert_eq!(
        (xhr.value.as_str(), xhr.method.as_deref(), xhr.query.clone()),
        ("/api/profile", Some("PUT"), vec!["full".to_owned()])
    );
    let jq = by(Sink::Jquery);
    assert_eq!(
        (jq.method.as_deref(), jq.body.clone(), jq.body_kind),
        (
            Some("POST"),
            vec!["user".to_owned(), "pass".to_owned()],
            Some(BodyKind::Form)
        )
    );
    assert_eq!(by(Sink::Location).value, "/logout");
    assert_eq!(by(Sink::WebSocket).value, "wss://chat.example.com/ws");
    let client = by(Sink::HttpClient);
    assert_eq!(
        (
            client.value.as_str(),
            client.query.clone(),
            client.confidence
        ),
        (
            "/api/orders/{id}",
            vec!["page".to_owned()],
            Confidence::Medium
        )
    );
}

#[test]
fn plain_path_literals_are_low_confidence_strings() {
    let found = sink_findings(
        r#"const routes = {home: "/dashboard", ext: "https://cdn.example.com/lib.js", not: "hello"};"#,
        Sink::String,
    );
    let values: Vec<&str> = found.iter().map(|f| f.value.as_str()).collect();
    assert_eq!(values, vec!["/dashboard", "https://cdn.example.com/lib.js"]);
    assert!(found.iter().all(|f| f.confidence == Confidence::Low));
}

#[test]
fn webpack_runtime_names_every_chunk() {
    let js = r#"r.u=e=>"static/js/"+({12:"admin"}[e]||e)+"."+{12:"abc1",34:"def2"}[e]+".chunk.js"; r.p="/";"#;
    let report = analyze_script(js, Lang::Js);
    let mut paths: Vec<(&str, &ChunkBase, ChunkVia)> = report
        .chunks
        .iter()
        .map(|c| (c.path.as_str(), &c.base, c.via))
        .collect();
    paths.sort_by_key(|p| p.0);
    let root = ChunkBase::PublicPath("/".to_owned());
    assert_eq!(
        paths,
        vec![
            ("static/js/34.def2.chunk.js", &root, ChunkVia::Webpack),
            ("static/js/admin.abc1.chunk.js", &root, ChunkVia::Webpack)
        ]
    );
}

#[test]
fn webpack_chunk_ids_also_come_from_require_e_calls() {
    let js = r#"n.u=function(e){return""+e+".js"}; n.e(77).then(n.bind(n, 5));"#;
    let report = analyze_script(js, Lang::Js);
    assert_eq!(
        report
            .chunks
            .iter()
            .map(|c| c.path.as_str())
            .collect::<Vec<_>>(),
        vec!["77.js"]
    );
    assert_eq!(report.chunks[0].base, ChunkBase::Script);
}

#[test]
fn vite_and_dynamic_imports() {
    let js = r#"const P = () => __vitePreload(() => import("./Page-a1.js"), ["assets/Page-a1.js","assets/Page-a1.css"]);"#;
    let report = analyze_script(js, Lang::Js);
    assert!(report.chunks.iter().any(|c| c.path == "./Page-a1.js"
        && c.via == ChunkVia::DynamicImport
        && c.base == ChunkBase::Script));
    assert!(report.chunks.iter().any(|c| c.path == "assets/Page-a1.js"
        && c.via == ChunkVia::Vite
        && c.base == ChunkBase::OriginRoot));
}

#[test]
fn nested_router_config_gives_full_client_routes() {
    let js =
        r#"const routes = [{path:"/admin",element:x,children:[{path:"users/:id",element:y}]}];"#;
    let report = analyze_script(js, Lang::Jsx);
    let routes: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::ClientRoute)
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(routes, vec!["/admin", "/admin/users/{id}"]);
    assert!(
        report.findings.iter().all(|f| f.sink == Sink::Router),
        "route paths are not also strings: {:?}",
        report.findings
    );
}

#[test]
fn next_build_manifest_routes_and_chunks() {
    let js = r#"self.__BUILD_MANIFEST=function(s,a){return{"/":[s,"static/chunks/pages/index-1.js"],"/post/[id]":[a],sortedPages:["/"]}}("static/chunks/a.js","static/chunks/pages/post/[id]-2.js");"#;
    let report = analyze_script(js, Lang::Js);
    let routes: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.kind == FindingKind::ClientRoute)
        .map(|f| f.value.as_str())
        .collect();
    assert_eq!(routes, vec!["/", "/post/{id}"]);
    let mut chunks: Vec<&str> = report
        .chunks
        .iter()
        .filter(|c| c.base == ChunkBase::NextRoot)
        .map(|c| c.path.as_str())
        .collect();
    chunks.sort_unstable();
    chunks.dedup();
    assert_eq!(
        chunks,
        vec![
            "static/chunks/a.js",
            "static/chunks/pages/index-1.js",
            "static/chunks/pages/post/[id]-2.js"
        ]
    );
}

#[test]
fn graphql_tagged_template_and_persisted_query() {
    let js = r#"const Q = gql`query GetUser($id: ID!) { user(id: $id) { name } }`;
        client.post("/graphql", {operationName: "GetUser", extensions: {persistedQuery: {version: 1, sha256Hash: "abc123"}}});"#;
    let report = analyze_script(js, Lang::Js);
    assert_eq!(report.graphql.len(), 1, "{:?}", report.graphql);
    let op = &report.graphql[0];
    assert_eq!(
        (op.op_type.as_str(), op.name.as_deref()),
        ("query", Some("GetUser"))
    );
    assert_eq!(op.variables, vec![("id".to_owned(), "ID!".to_owned())]);
    assert_eq!(op.fields, vec!["user"]);
    assert_eq!(op.persisted_hash.as_deref(), Some("abc123"));
}

#[test]
fn jsx_links_and_typescript() {
    let tsx = r#"export const Nav = (p: {id: string}) => <nav><a href="/settings">s</a><Link to={`/u/${p.id}`} /></nav>;"#;
    let found: Vec<String> = analyze_script(tsx, Lang::Tsx)
        .findings
        .into_iter()
        .filter(|f| f.sink == Sink::JsxAttr)
        .map(|f| f.value)
        .collect();
    assert_eq!(found, vec!["/settings", "/u/{id}"]);
}

#[test]
fn literals_carry_their_owner_and_comments_are_listed() {
    let report = analyze_script(
        "// note\nconst key = \"AKIAEXAMPLE\"; f({token: 'x'});",
        Lang::Js,
    );
    let keys: Vec<Option<&str>> = report.literals.iter().map(|l| l.key.as_deref()).collect();
    assert_eq!(keys, vec![Some("key"), Some("token")]);
    assert_eq!(report.comments, vec![(0, 7)]);
}

#[test]
fn unparseable_script_falls_back_to_regexes() {
    let report = analyze_script("fetch('/x/y'))))){{ var = = ;", Lang::Js);
    assert!(report.parse.fallback, "{:?}", report.parse);
    assert_eq!(
        report
            .findings
            .iter()
            .map(|f| f.value.as_str())
            .collect::<Vec<_>>(),
        vec!["/x/y"]
    );
    assert_eq!(report.findings[0].confidence, Confidence::Low);
}

#[test]
fn source_map_reference_is_reported() {
    let report = analyze_script("a();\n//# sourceMappingURL=main.js.map", Lang::Js);
    assert_eq!(report.source_map_ref.as_deref(), Some("main.js.map"));
}
