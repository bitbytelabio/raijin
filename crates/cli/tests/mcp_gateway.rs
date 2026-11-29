mod common;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CancelTaskParams, ClientCapabilities,
    ClientConfig, ElicitRequestParams, ElicitResult, ElicitationAction, GetTaskParams,
    Implementation, JsonObject, ProtocolVersion, ReadResourceRequestParams, ResourceContents,
    TaskPayload, TaskStatus,
};
use rmcp::service::{ClientLifecycleMode, ClientServiceExt, RunningService};
use rmcp::transport::{ConfigureCommandExt, TokioChildProcess};
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};
use tokio::process::Command;

fn command(fixture: &common::Fixture, args: &[&str]) -> Command {
    Command::new(env!("CARGO_BIN_EXE_raijin")).configure(|c| {
        c.args(args)
            .current_dir(fixture.root())
            .env("HOME", fixture.root())
            .env("RAIJIN_JAR", &fixture.jar);
    })
}

async fn connect(fixture: &common::Fixture) -> RunningService<RoleClient, ()> {
    ().serve(TokioChildProcess::new(command(fixture, &["mcp"])).expect("spawn raijin mcp"))
        .await
        .expect("initialize")
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &str,
    arguments: Value,
) -> CallToolResult {
    let mut params = CallToolRequestParams::new(name.to_owned());
    params.arguments = Some(serde_json::from_value::<JsonObject>(arguments).expect("object"));
    client.call_tool(params).await.expect("tools/call")
}

fn text(result: &CallToolResult) -> &str {
    result.content[0]
        .as_text()
        .map(|t| t.text.as_str())
        .expect("text content")
}

fn json_of(result: &CallToolResult) -> Value {
    serde_json::from_str(text(result)).expect("json text")
}

fn rows(result: &CallToolResult) -> usize {
    assert_ne!(result.is_error, Some(true), "{}", text(result));
    json_of(result)["rows"].as_array().map_or(0, Vec::len)
}

#[tokio::test]
async fn lean_surface_lists_guide_and_run() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    let tools: Vec<String> = client
        .list_all_tools()
        .await
        .expect("tools/list")
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    assert_eq!(tools, ["guide", "run", "browser"]);
    let info = client.peer_info().expect("server info");
    assert!(
        info.instructions
            .as_deref()
            .is_some_and(|i| i.contains("run({\"do\":\"burp_up\"})")),
        "{:?}",
        info.instructions
    );

    let overview = call(&client, "guide", json!({})).await;
    assert_ne!(overview.is_error, Some(true));
    let overview = text(&overview);
    for wanted in [
        "Burp: p1 stopped, p2 stopped",
        "Tools by domain:",
        "scope(check|include|exclude|get_config|list|remove)",
        "Playbooks",
    ] {
        assert!(overview.contains(wanted), "no {wanted:?} in:\n{overview}");
    }
    assert!(
        overview.lines().any(|l| l.starts_with("lifecycle — ")),
        "{overview}"
    );

    let http = json_of(&call(&client, "guide", json!({"topic": "http"})).await);
    assert_eq!(http["domain"], "http");
    let send = http["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .find(|t| t["name"] == "http_send_request")
        .expect("http_send_request listed");
    assert!(
        send["summary"].as_str().is_some_and(|s| !s.is_empty()),
        "{send}"
    );
    assert!(send.get("inputSchema").is_none(), "{send}");

    let bad = call(&client, "guide", json!({"topic": "nope"})).await;
    assert_eq!(bad.is_error, Some(true));
    assert_eq!(json_of(&bad)["code"], "unknown_topic", "{}", text(&bad));
    assert!(!text(&bad).contains("Tools by domain"), "{}", text(&bad));
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn run_runs_local_tools_and_reports_routing_errors() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    let listed = json_of(&call(&client, "run", json!({"do": "history_list", "limit": 2})).await);
    assert_eq!(listed["total"], 6);
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(2));
    let scoped = json_of(
        &call(
            &client,
            "run",
            json!({"do": "history_list", "project": "p2"}),
        )
        .await,
    );
    assert_eq!(scoped["total"], 2, "project selects the history project");
    let down = json_of(&call(&client, "run", json!({"do": "burp_down", "project": "p2"})).await);
    assert_eq!(
        down["stopped"][0]["project"], "p2",
        "project reaches burp_down instead of default_project: {down}"
    );

    let proxy = call(&client, "run", json!({"do": "proxy_history"})).await;
    assert_eq!(proxy.is_error, Some(true));
    assert!(
        text(&proxy).contains("no Burp running for this target"),
        "{}",
        text(&proxy)
    );

    // While Burp is down the catalog answers for names it does not know: no Burp start for a typo.
    let unknown = call(&client, "run", json!({"do": "proxy_histroy"})).await;
    assert_eq!(unknown.is_error, Some(true));
    let unknown = json_of(&unknown);
    assert_eq!(unknown["code"], "unknown_tool", "{unknown}");
    assert_eq!(unknown["did_you_mean"][0], "proxy_history", "{unknown}");

    let wrong_param = call(
        &client,
        "run",
        json!({"do": "history_list", "hostname": "x"}),
    )
    .await;
    assert_eq!(
        json_of(&wrong_param)["code"],
        "unknown_parameter",
        "{}",
        text(&wrong_param)
    );

    let prompts = client.list_all_prompts().await.expect("prompts/list");
    assert_eq!(prompts.len(), 12);

    let skills = client.list_all_skills().await.expect("skills/list");
    assert_eq!(skills.len(), 12);
    assert_eq!(skills[0].uri, "skill://overview/SKILL.md");
    assert!(
        skills.iter().all(|s| s.uri.ends_with("/SKILL.md")),
        "{skills:?}"
    );

    let resources = client.list_all_resources().await.expect("resources/list");
    assert!(
        resources
            .iter()
            .any(|r| r.uri == "skill://http-testing/references/pipeline.md"),
        "{resources:?}"
    );
    let read = client
        .read_resource(ReadResourceRequestParams::new(
            "skill://offline-history/SKILL.md",
        ))
        .await
        .expect("resources/read");
    let ResourceContents::TextResourceContents { text: body, .. } = &read.contents[0] else {
        panic!("text resource expected: {read:?}");
    };
    assert!(body.contains("# Offline history review"), "{body}");

    let file = call(
        &client,
        "guide",
        json!({"topic": "http-testing/references/pipeline.md"}),
    )
    .await;
    assert_ne!(file.is_error, Some(true), "{}", text(&file));

    let docs = call(
        &client,
        "guide",
        json!({"topic": "turbo-scripting/docs/engines.md"}),
    )
    .await;
    assert_ne!(docs.is_error, Some(true), "{}", text(&docs));
    assert!(text(&docs).contains("# Engine Types"), "{}", text(&docs));
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn bcheck_scripts_are_checked_before_import() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    let broken = "given response then\n";

    let report = call(
        &client,
        "run",
        json!({"do": "bcheck_validate", "script": broken}),
    )
    .await;
    assert_ne!(report.is_error, Some(true), "{}", text(&report));
    let report = json_of(&report);
    assert_eq!(report["valid"], false, "{report}");
    assert_eq!(report["errors"][0]["line"], 1, "{report}");
    assert!(
        report["errors"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("metadata:")),
        "{report}"
    );

    let fixture_script = include_str!("../../bcheck/tests/fixtures/valid/passive-response.bcheck");
    let good = json_of(
        &call(
            &client,
            "run",
            json!({"do": "bcheck_validate", "script": fixture_script}),
        )
        .await,
    );
    assert_eq!(good["valid"], true, "{good}");
    assert_eq!(good["given"], "response", "{good}");

    let refused = envelope(
        &call(
            &client,
            "run",
            json!({"do": "custom_check.bcheck_import", "script": broken}),
        )
        .await,
    );
    assert_eq!(refused["code"], "invalid_arguments", "{refused}");
    assert_eq!(refused["param"], "script", "{refused}");
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|e| e.contains("Nothing was imported")),
        "{refused}"
    );

    let unchecked = envelope(
        &call(
            &client,
            "run",
            json!({"do": "custom_check.bcheck_import", "script": broken, "validate": false}),
        )
        .await,
    );
    // Past the check, the import goes to Burp; an import is made only as sent, so no `retry`.
    assert_eq!(unchecked["code"], "burp_not_running", "{unchecked}");
    assert!(
        unchecked["notes"][0]
            .as_str()
            .is_some_and(|n| n.contains("validate:false")),
        "{unchecked}"
    );

    let scanner = envelope(
        &call(
            &client,
            "run",
            json!({"do": "scanner.import_bcheck", "script": broken}),
        )
        .await,
    );
    assert_eq!(scanner["code"], "invalid_arguments", "{scanner}");

    // Spellings the extension still runs as an import are checked too.
    for call_args in [
        json!({"do": "custom_check/bcheck_import", "script": broken}),
        json!({"do": "Custom-Check.BCheck-Import", "script": broken}),
        json!({"do": "custom_check", "action": "BCheck_Import ", "script": broken}),
        json!({"do": "scanner/import_bcheck", "script": broken}),
    ] {
        let refused = envelope(&call(&client, "run", call_args.clone()).await);
        assert_eq!(
            refused["code"], "invalid_arguments",
            "{call_args}: {refused}"
        );
    }
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn large_results_are_saved_to_a_file() {
    let fixture = common::target("[mcp]\ninline_limit_kb = 1\n");
    let client = connect(&fixture).await;
    let result = call(&client, "run", json!({"do": "history_list"})).await;
    assert_ne!(result.is_error, Some(true));
    let summary = json_of(&result);
    let saved = summary["saved_to"].as_str().expect("saved_to");
    let root = std::fs::canonicalize(fixture.root()).expect("canonical root");
    assert!(
        std::path::Path::new(saved).starts_with(root.join(".raijin/tool-results")),
        "{saved}"
    );
    let body: Value = serde_json::from_str(&std::fs::read_to_string(saved).expect("saved file"))
        .expect("saved json");
    assert_eq!(body["total"], 6);
    assert!(summary["preview"].as_str().expect("preview").len() <= 2048);
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn full_surface_lists_every_catalog_tool() {
    let fixture = common::target("");
    let client = ()
        .serve(
            TokioChildProcess::new(command(&fixture, &["mcp", "--surface", "full"]))
                .expect("spawn"),
        )
        .await
        .expect("initialize");
    let tools = client.list_all_tools().await.expect("tools/list");
    // guide + run + browser, the 47 catalog tools, and the CLI's own (history_*, graph_*, data_*, burp_*).
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    let local = names
        .iter()
        .filter(|n| {
            n.starts_with("history_")
                || n.starts_with("graph_")
                || n.starts_with("data_")
                || n.starts_with("burp_")
                || **n == "ask_user"
                || **n == "bcheck_validate"
        })
        .count();
    assert!(
        local > 0 && names.contains(&"history_list") && names.contains(&"data_search"),
        "a full-surface client must see the CLI's own tools: {names:?}"
    );
    assert_eq!(tools.len(), 3 + 47 + local, "{names:?}");
    let direct = call(&client, "proxy_history", json!({})).await;
    assert!(
        text(&direct).contains("no Burp running for this target"),
        "{}",
        text(&direct)
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn run_accepts_common_wrong_shapes() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    for shape in [
        json!({"do": "history_list", "arguments": "{\"limit\":2}"}),
        json!({"tool": "history_list", "limit": 2}),
        json!({"name": "history_list", "args": {"limit": 2}}),
    ] {
        assert_eq!(
            rows(&call(&client, "run", shape.clone()).await),
            2,
            "{shape}"
        );
    }
    let bad = call(
        &client,
        "run",
        json!({"do": "history_list", "arguments": "nope"}),
    )
    .await;
    assert_eq!(bad.is_error, Some(true));
    assert!(
        text(&bad).contains("must be a JSON object"),
        "{}",
        text(&bad)
    );

    // A name only spelled near `limit` is suggested; a retry comes from the synonym table only.
    let typo = json_of(&call(&client, "run", json!({"do": "history_list", "limt": 1})).await);
    assert_eq!(typo["did_you_mean"], json!(["limit"]), "{typo}");
    assert_eq!(typo["retry"], Value::Null, "{typo}");

    let legacy = call(
        &client,
        "run",
        json!({"do": "scanner_start_crawl", "urls": ["https://a"]}),
    )
    .await;
    assert!(
        text(&legacy).contains("no Burp running for this target"),
        "routed to scanner, not unknown: {}",
        text(&legacy)
    );

    // Lean surface: a Raijin tool called directly runs as run would.
    assert_eq!(
        rows(&call(&client, "history_list", json!({"limit": 2})).await),
        2
    );
    let nope = call(&client, "nope", json!({})).await;
    assert_eq!(nope.is_error, Some(true));
    assert!(
        text(&nope).contains("Run Raijin tools through run"),
        "{}",
        text(&nope)
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn guide_resolves_tools_aliases_and_actions() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    let local = json_of(&call(&client, "guide", json!({"topic": "history_list"})).await);
    assert_eq!(local["do"], "history_list");
    assert_eq!(local["domain"], "history");
    assert!(
        local["inputSchema"]["properties"]["limit"].is_object(),
        "{local}"
    );

    let alias = json_of(&call(&client, "guide", json!({"topic": "scope_list"})).await);
    assert_eq!(alias["do"], "scope");
    assert_eq!(alias["action"], "list");
    assert_eq!(alias["domain"], "settings");

    let dotted = json_of(&call(&client, "guide", json!({"topic": "scope.check"})).await);
    assert_eq!(dotted["action"], "check");

    let send = json_of(&call(&client, "guide", json!({"topic": "http_send_request"})).await);
    assert_eq!(send["annotations"]["openWorldHint"], true, "{send}");

    // `scanner` is a tool and a domain: the tool, plus the domain's other tools.
    let scanner = json_of(&call(&client, "guide", json!({"topic": "scanner"})).await);
    assert_eq!(scanner["do"], "scanner");
    assert!(
        scanner["domain_tools"]
            .as_array()
            .is_some_and(|t| t.iter().any(|t| t["name"] == "scanner_task")),
        "{scanner}"
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn batch_runs_steps_in_order_and_bails() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    let steps = json!([
        {"do": "history_list", "limit": 1},
        {"do": "proxy_history"},
        {"do": "history_list", "limit": 2}
    ]);

    let bailed = call(&client, "run", json!({"batch": steps, "bail": true})).await;
    assert_eq!(bailed.is_error, Some(true));
    let out = json_of(&bailed);
    let done = out["steps"].as_array().expect("steps");
    assert_eq!(done.len(), 2, "{out}");
    assert_eq!(done[0]["result"]["rows"].as_array().map(Vec::len), Some(1));
    assert_eq!(done[1]["ok"], false);
    assert_eq!(out["stopped_after"], 2);

    let all = call(&client, "run", json!({"batch": steps})).await;
    assert_ne!(all.is_error, Some(true));
    assert_eq!(json_of(&all)["steps"].as_array().map(Vec::len), Some(3));

    // A client that fills every property run declares still makes a single call.
    let filled = call(
        &client,
        "run",
        json!({"do": "history_list", "limit": 1, "batch": null, "bail": false}),
    )
    .await;
    assert_eq!(rows(&filled), 1);

    // An empty batch is what a strict-mode client sends for "no batch": the call then lacks "do".
    let empty = call(&client, "run", json!({"batch": []})).await;
    assert_eq!(envelope(&empty)["code"], "missing_parameter");
    assert!(
        text(&empty).contains("ignored empty 'batch'"),
        "{}",
        text(&empty)
    );
    let empty_text = call(&client, "run", json!({"batch": "[]"})).await;
    assert!(
        text(&empty_text).contains("at least one"),
        "{}",
        text(&empty_text)
    );
    let both = call(&client, "run", json!({"do": "x", "batch": [{}]})).await;
    assert!(
        text(&both).contains("either do or batch"),
        "{}",
        text(&both)
    );
    client.cancel().await.expect("close");
}

/// The second round of weak-model shapes from the 2.4.1 smoke test (Burp down).
#[tokio::test]
async fn weak_model_calls_round_two() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    // A JSON result holds its notes in `notes`, a plain-text one in a leading `note:` line.
    let has_note = |r: &CallToolResult, wanted: &str| {
        assert!(text(r).contains(wanted), "no note {wanted:?}: {}", text(r));
    };

    // A strict-mode client fills every property of run.
    let filled = call(
        &client,
        "run",
        json!({"do": "history_list", "batch": [], "bail": false, "project": "", "limit": 1}),
    )
    .await;
    assert_eq!(rows(&filled), 1);
    has_note(&filled, "ignored empty 'batch'");
    has_note(&filled, "ignored empty 'project'");

    // `guide` and `see` pasted into run.
    let guide = call(&client, "run", json!({"guide": {"topic": "util.hash"}})).await;
    assert_ne!(guide.is_error, Some(true), "{}", text(&guide));
    assert!(text(&guide).contains("util.hash"), "{}", text(&guide));
    let see = call(
        &client,
        "run",
        json!({"see": {"do": "history_list", "limit": 1}}),
    )
    .await;
    assert_eq!(rows(&see), 1);

    // A quoted name, and the whole call as JSON text in do.
    let quoted = call(&client, "run", json!({"do": "`history_list`", "limit": 1})).await;
    assert_eq!(rows(&quoted), 1);
    let nested = call(
        &client,
        "run",
        json!({"do": "{\"do\":\"history_list\",\"limit\":1}"}),
    )
    .await;
    assert_eq!(rows(&nested), 1);

    // A bad regex is an argument error on one line.
    let regex = envelope(
        &call(
            &client,
            "run",
            json!({"do": "history_search", "pattern": "[a-"}),
        )
        .await,
    );
    assert_eq!(regex["code"], "invalid_arguments", "{regex}");
    assert_eq!(regex["param"], "pattern", "{regex}");
    assert_eq!(regex["retryable"], true, "{regex}");
    assert!(
        !regex["error"].as_str().unwrap_or_default().contains('\n'),
        "{regex}"
    );

    // Suggestions by intent.
    let request = envelope(
        &call(
            &client,
            "run",
            json!({"do": "http_request", "url": "https://a.b/"}),
        )
        .await,
    );
    assert_eq!(request["did_you_mean"][0], "http_send_request", "{request}");
    let status = envelope(&call(&client, "run", json!({"do": "status"})).await);
    assert_eq!(status["did_you_mean"][0], "burp_status", "{status}");
    let findings = envelope(&call(&client, "run", json!({"do": "list_findings"})).await);
    assert_eq!(
        findings["retry"],
        json!({"do": "findings.list"}),
        "{findings}"
    );

    client.cancel().await.expect("close");
}

/// Round two, continued: guide keys, tool names and batch keys in the wrong place.
#[tokio::test]
async fn weak_model_names_round_two() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    let has_note = |r: &CallToolResult, wanted: &str| {
        assert!(text(r).contains(wanted), "no note {wanted:?}: {}", text(r));
    };

    // guide reads a misspelt key and a prefixed topic.
    let topc = call(&client, "guide", json!({"topc": "history"})).await;
    assert_ne!(topc.is_error, Some(true), "{}", text(&topc));
    has_note(&topc, "read 'topc' as 'topic'");
    let prefixed = call(
        &client,
        "guide",
        json!({"topic": "mcp__raijin__history_list"}),
    )
    .await;
    assert_ne!(prefixed.is_error, Some(true), "{}", text(&prefixed));
    assert!(
        text(&prefixed).contains("history_list"),
        "{}",
        text(&prefixed)
    );

    // The tool name in another case.
    let upper = call(&client, "Run", json!({"do": "history_list", "limit": 1})).await;
    assert_eq!(rows(&upper), 1);
    has_note(&upper, "read tool 'Run' as run");

    // `bail` inside a step is the batch's.
    let bail = call(
        &client,
        "run",
        json!({"batch": [{"do": "history_show"}, {"do": "history_list", "bail": true}]}),
    )
    .await;
    assert!(
        !text(&bail).contains("unknown_parameter"),
        "{}",
        text(&bail)
    );
    has_note(&bail, "read 'bail' from step 2 as the batch's bail");

    let both = envelope(
        &call(
            &client,
            "run",
            json!({"do": "burp_status", "batch": [{"do": "burp_status"}]}),
        )
        .await,
    );
    assert_eq!(both["param"], "batch", "{both}");
    assert!(
        both["error"]
            .as_str()
            .unwrap_or_default()
            .contains("drop \"batch\""),
        "{both}"
    );

    client.cancel().await.expect("close");
}

/// A client that sends `arguments` as a JSON string still gets its call run.
#[tokio::test]
async fn string_arguments_are_parsed() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let fixture = common::target("");
    let mut child = command(&fixture, &["mcp"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn raijin mcp");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    for message in [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "run", "arguments": "{\"do\":\"history_list\",\"limit\":1}"}}),
    ] {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .expect("write");
    }
    stdin.flush().await.expect("flush");
    let response = loop {
        let line = tokio::time::timeout(std::time::Duration::from_secs(30), lines.next_line())
            .await
            .expect("answer in time")
            .expect("read")
            .expect("a line before EOF");
        let value: Value = serde_json::from_str(&line).expect("json line");
        if value["id"] == 2 {
            break value;
        }
    };
    assert!(response.get("error").is_none(), "{response}");
    let body: Value = serde_json::from_str(
        response["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("json text");
    assert_eq!(body["rows"].as_array().map(Vec::len), Some(1), "{body}");
    assert!(
        body["notes"].as_array().is_some_and(|n| n
            .iter()
            .any(|n| n == "parsed 'arguments' from a JSON string")),
        "{body}"
    );
    drop(stdin);
    let _ = child.kill().await;
}

/// An error result: JSON with a string `code` and a boolean `retryable`.
fn envelope(result: &CallToolResult) -> Value {
    assert_eq!(result.is_error, Some(true), "{}", text(result));
    let value = json_of(result);
    assert!(value["code"].is_string(), "{value}");
    assert!(value["retryable"].is_boolean(), "{value}");
    value
}

fn notes(result: &CallToolResult) -> Vec<String> {
    serde_json::from_value(json_of(result)["notes"].clone()).unwrap_or_default()
}

#[tokio::test]
async fn weak_model_calls_get_json_errors_or_run() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    let stringly = call(&client, "run", json!({"do": "history_list", "limit": "1"})).await;
    assert_eq!(rows(&stringly), 1);
    assert_eq!(
        notes(&stringly),
        ["coerced 'limit' from string \"1\" to integer"]
    );

    let no_do = envelope(&call(&client, "run", json!({})).await);
    assert_eq!(no_do["code"], "missing_parameter");
    assert!(no_do["example"]["count"].is_number(), "{no_do}");

    let maybe = envelope(&call(&client, "run", json!({"do": "burp_down", "all": "maybe"})).await);
    assert_eq!(maybe["code"], "invalid_type");

    let show = envelope(&call(&client, "run", json!({"do": "history_show"})).await);
    assert_eq!(show["code"], "missing_parameter");

    let stringly_batch = call(
        &client,
        "run",
        json!({"batch": "[{\"do\":\"history_list\",\"limit\":1}]"}),
    )
    .await;
    let out = json_of(&stringly_batch);
    assert_eq!(out["steps"][0]["ok"], true, "{out}");
    assert_eq!(
        notes(&stringly_batch),
        ["parsed 'batch' from a JSON string"]
    );

    let cased = call(&client, "run", json!({"do": "History.List", "limit": 1})).await;
    assert_eq!(rows(&cased), 1);
    assert_eq!(notes(&cased), ["ran 'History.List' as history_list"]);

    let down = envelope(&call(&client, "run", json!({"do": "Burp-Down", "project": "p2"})).await);
    assert_eq!(down["code"], "unknown_tool");
    assert_eq!(down["did_you_mean"], json!(["burp_down"]));
    assert_eq!(down["retry"], Value::Null, "destructive: no retry");

    let filled = call(
        &client,
        "run",
        json!({"do": "history_list", "project": null, "limit": 1}),
    )
    .await;
    assert_eq!(
        rows(&filled),
        1,
        "a null optional parameter counts as unset"
    );
    assert!(
        down.get("stopped").is_none(),
        "burp_down did not run: {down}"
    );

    let topic = json_of(&call(&client, "guide", json!({"topic": "HTTP_SEND_REQUEST"})).await);
    assert_eq!(topic["do"], "http_send_request", "{topic}");

    let steps = json!([
        {"do": "history_list", "limit": 1},
        {"do": "history_show"},
        {"do": "history_list", "limit": 2}
    ]);
    let bailed = envelope(&call(&client, "run", json!({"batch": steps, "bail": true})).await);
    assert_eq!(bailed["not_run"], json!([3]));
    assert!(
        bailed["error"]
            .as_str()
            .is_some_and(|e| e.starts_with("step 2 of 3 failed")),
        "{bailed}"
    );
    assert_eq!(bailed["code"], "missing_parameter");
    client.cancel().await.expect("close");
}

/// Routing answers to weak-model calls from the 2.4.1 smoke test, with Burp down.
#[tokio::test]
async fn weak_model_calls_while_burp_is_down() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    // Burp down: a name nobody has is unknown_tool at once; a known one starts Burp in `retry`.
    let typo = envelope(
        &call(
            &client,
            "run",
            json!({"do": "scope.chek", "url": "https://a.b"}),
        )
        .await,
    );
    assert_eq!(typo["code"], "unknown_tool", "{typo}");
    assert_eq!(typo["did_you_mean"][0], "scope.check", "{typo}");
    let nope = envelope(&call(&client, "run", json!({"do": "nope_tool"})).await);
    assert_eq!(nope["code"], "unknown_tool", "{nope}");
    let hash = envelope(
        &call(
            &client,
            "run",
            json!({"do": "util.hash", "data": "x", "algorithm": "MD5"}),
        )
        .await,
    );
    assert_eq!(hash["code"], "burp_not_running", "{hash}");
    assert_eq!(
        hash["retry"],
        json!({"batch": [{"do": "burp_up"}, {"do": "util.hash", "data": "x", "algorithm": "MD5"}], "bail": true})
    );
    let shutdown = envelope(&call(&client, "run", json!({"do": "burp.shutdown"})).await);
    assert!(shutdown.get("retry").is_none(), "destructive: {shutdown}");

    // `input` holding a value is a parameter, not a wrapper.
    let input = envelope(
        &call(
            &client,
            "run",
            json!({"do": "util.hash", "input": "x", "algorithm": "MD5"}),
        )
        .await,
    );
    assert_eq!(input["code"], "burp_not_running", "{input}");

    // do=guide / do=run.
    let guide = envelope(&call(&client, "run", json!({"do": "guide", "topic": "util"})).await);
    assert!(
        guide["error"]
            .as_str()
            .is_some_and(|e| e.contains("guide is its own tool")),
        "{guide}"
    );
    assert_eq!(guide["see"], json!({"guide": {"topic": "util"}}));
    assert_eq!(
        envelope(&call(&client, "run", json!({"do": 5})).await)["code"],
        "invalid_type"
    );

    client.cancel().await.expect("close");
}

/// Batch shapes, parameter synonyms and history errors from the 2.4.1 smoke test.
#[tokio::test]
async fn weak_model_batches_synonyms_and_history_errors() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    // bail as a string still stops the batch.
    let steps = json!([{"do": "history_show"}, {"do": "burp_status"}]);
    let bailed = envelope(&call(&client, "run", json!({"batch": steps, "bail": "true"})).await);
    assert_eq!(bailed["not_run"], json!([2]), "{bailed}");
    assert_eq!(
        notes(&call(&client, "run", json!({"batch": steps, "bail": "true"})).await),
        ["coerced 'bail' from string \"true\" to boolean"]
    );
    let maybe = envelope(&call(&client, "run", json!({"batch": steps, "bail": "maybe"})).await);
    assert_eq!(maybe["code"], "invalid_type", "{maybe}");

    // Steps as names, and `steps` for `batch`.
    let named = call(
        &client,
        "run",
        json!({"steps": ["burp_status", "history_list"]}),
    )
    .await;
    let out = json_of(&named);
    assert_eq!(out["steps"][0]["ok"], true, "{out}");
    assert_eq!(out["steps"][1]["ok"], true, "{out}");
    assert_eq!(notes(&named), ["read 'steps' as 'batch'"]);

    // Synonyms: count for limit, query for pattern, read as the declared name.
    let count = call(&client, "run", json!({"do": "history_list", "count": 1})).await;
    assert_eq!(rows(&count), 1);
    assert_eq!(notes(&count), ["read 'count' as 'limit'"]);
    let query = call(
        &client,
        "run",
        json!({"do": "history_search", "query": "x"}),
    )
    .await;
    assert_ne!(query.is_error, Some(true), "{}", text(&query));
    assert_eq!(notes(&query), ["read 'query' as 'pattern'"]);

    // History errors the caller fixes.
    let bad_ref =
        envelope(&call(&client, "run", json!({"do": "history_show", "ref": "nope"})).await);
    assert_eq!(bad_ref["code"], "invalid_arguments", "{bad_ref}");
    assert_eq!(bad_ref["retryable"], true);
    let missing = envelope(
        &call(
            &client,
            "run",
            json!({"do": "history_show", "ref": "p1:999999"}),
        )
        .await,
    );
    assert_eq!(missing["code"], "not_found", "{missing}");
    let project = envelope(
        &call(
            &client,
            "run",
            json!({"do": "history_list", "project": "nope"}),
        )
        .await,
    );
    assert_eq!(project["code"], "invalid_enum", "{project}");
    assert_eq!(project["param"], "project");
    let ref_project = envelope(
        &call(
            &client,
            "run",
            json!({"do": "history_show", "ref": "nope:1"}),
        )
        .await,
    );
    assert_eq!(ref_project["code"], "not_found", "{ref_project}");
    assert_eq!(ref_project["param"], "ref", "{ref_project}");
    assert!(
        project["allowed"].as_array().is_some_and(|a| !a.is_empty()),
        "{project}"
    );

    client.cancel().await.expect("close");
}

/// `guide` answers from the 2.4.1 smoke test.
#[tokio::test]
async fn weak_model_guide_topics() {
    let fixture = common::target("");
    let client = connect(&fixture).await;

    // guide: one action, hash names, run/guide, resource paths and `name`.
    let hash_topic = json_of(&call(&client, "guide", json!({"topic": "util.hash"})).await);
    assert_eq!(hash_topic["action"], "hash");
    assert_eq!(
        hash_topic["inputSchema"]["properties"]
            .as_object()
            .map(serde_json::Map::len),
        Some(2),
        "{hash_topic}"
    );
    assert!(
        hash_topic["usage"]
            .as_str()
            .is_some_and(|u| u.starts_with("util.hash(data*: string")),
        "{hash_topic}"
    );
    assert_eq!(hash_topic["example"]["do"], "util.hash");
    assert_eq!(
        json_of(&call(&client, "guide", json!({"topic": "sha256"})).await)["action"],
        "hash"
    );
    assert_eq!(
        json_of(&call(&client, "guide", json!({"name": "history_list"})).await)["do"],
        "history_list"
    );
    let send = json_of(&call(&client, "guide", json!({"topic": "http_send_request"})).await);
    assert_eq!(
        send["example"],
        json!({"do": "http_send_request", "url": "https://example.com/"})
    );
    for topic in ["run", "skill://overview/SKILL.md", "/overview"] {
        let r = call(&client, "guide", json!({"topic": topic})).await;
        assert_ne!(r.is_error, Some(true), "{topic}: {}", text(&r));
    }

    let unknown_skill = client
        .read_resource(ReadResourceRequestParams::new("skill://nope/SKILL.md"))
        .await
        .expect_err("unknown resource");
    assert!(
        format!("{unknown_skill:?}").contains("-32002"),
        "{unknown_skill:?}"
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn modern_client_uses_server_discover() {
    let fixture = common::target("");
    let client = ()
        .serve_with_lifecycle(
            TokioChildProcess::new(command(&fixture, &["mcp"])).expect("spawn"),
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await
        .expect("server/discover");
    let tools: Vec<String> = client
        .list_all_tools()
        .await
        .expect("tools/list")
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    assert_eq!(tools, ["guide", "run", "browser"]);
    assert_eq!(
        rows(&call(&client, "run", json!({"do": "history_list", "limit": 1})).await),
        1
    );
    client.cancel().await.expect("close");
}

/// A client that shows every `ask_user` form by answering `answer` and keeps the form's schema.
#[derive(Clone)]
struct Asker {
    answer: Value,
    tasks: bool,
    seen: std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
}

impl Asker {
    fn new(answer: Value) -> Self {
        Self {
            answer,
            tasks: false,
            seen: std::sync::Arc::default(),
        }
    }
}

impl rmcp::ClientHandler for Asker {
    fn get_info(&self) -> ClientConfig {
        let capabilities = if self.tasks {
            ClientCapabilities::builder()
                .enable_elicitation()
                .enable_tasks()
                .build()
        } else {
            ClientCapabilities::builder().enable_elicitation().build()
        };
        ClientConfig::new(capabilities, Implementation::new("asker", "0"))
    }

    fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _context: rmcp::service::RequestContext<RoleClient>,
    ) -> impl Future<Output = Result<ElicitResult, rmcp::ErrorData>> + Send + '_ {
        if let ElicitRequestParams::FormElicitationParams {
            requested_schema, ..
        } = request
        {
            self.seen
                .lock()
                .expect("seen")
                .push(serde_json::to_value(requested_schema).expect("schema"));
        }
        std::future::ready(Ok(ElicitResult::new(ElicitationAction::Accept)
            .with_content(json!({"answer": self.answer}))))
    }
}

#[tokio::test]
async fn ask_user_without_elicitation_is_not_supported() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    let result = call(&client, "run", json!({"do": "ask_user", "message": "x"})).await;
    assert_eq!(result.is_error, Some(true), "{}", text(&result));
    assert_eq!(json_of(&result)["code"], "not_supported");
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn ask_user_returns_the_users_choice() {
    let fixture = common::target("");
    for modern in [false, true] {
        let asker = Asker::new(json!("b"));
        let transport = TokioChildProcess::new(command(&fixture, &["mcp"])).expect("spawn");
        let client = if modern {
            asker
                .clone()
                .serve_with_lifecycle(
                    transport,
                    ClientLifecycleMode::Discover {
                        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
                    },
                )
                .await
                .expect("server/discover")
        } else {
            asker.clone().serve(transport).await.expect("initialize")
        };
        let mut params = CallToolRequestParams::new("run");
        params.arguments = Some(
            serde_json::from_value(
                json!({"do": "ask_user", "message": "pick", "choices": ["a", "b"]}),
            )
            .expect("object"),
        );
        let result = client.call_tool(params).await.expect("tools/call");
        assert_ne!(result.is_error, Some(true), "{}", text(&result));
        assert_eq!(
            json_of(&result),
            json!({"action": "accept", "answer": "b"}),
            "modern: {modern}"
        );
        let seen = asker.seen.lock().expect("seen").clone();
        assert_eq!(seen.len(), 1, "modern: {modern}");
        assert_eq!(seen[0]["properties"]["answer"]["enum"], json!(["a", "b"]));
        client.cancel().await.expect("close");
    }
}

#[tokio::test]
async fn ask_user_refuses_a_batch() {
    let fixture = common::target("");
    let client = connect(&fixture).await;
    let result = call(
        &client,
        "run",
        json!({"batch": [{"do": "ask_user", "message": "x"}], "bail": false}),
    )
    .await;
    assert!(
        text(&result).contains("ask_user runs alone"),
        "{}",
        text(&result)
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
async fn quick_calls_stay_inline_for_task_clients() {
    let fixture = common::target("");
    let asker = Asker {
        tasks: true,
        ..Asker::new(json!(true))
    };
    let client = asker
        .serve(TokioChildProcess::new(command(&fixture, &["mcp"])).expect("spawn"))
        .await
        .expect("initialize");
    assert!(
        client
            .peer_info()
            .is_some_and(|i| i.capabilities.supports_tasks()),
        "the gateway declares tasks"
    );
    let mut params = CallToolRequestParams::new("run");
    params.arguments = Some(serde_json::from_value(json!({"do": "burp_status"})).expect("object"));
    let response = client.call_tool_once(params).await.expect("tools/call");
    assert!(
        matches!(response, CallToolResponse::Complete(_)),
        "{response:?}"
    );
    client.cancel().await.expect("close");
}

// ---- Live: a running Burp (docs/dev/test/burp-ui-live-smoke.md)

const LIVE: &str = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md";

type LiveClient = RunningService<RoleClient, Asker>;

/// `RAIJIN_LIVE_TARGET` (a target folder whose Burp runs) and `RAIJIN_LIVE_URL` (the lab URL).
fn live_env() -> (std::path::PathBuf, String) {
    let target = std::env::var_os("RAIJIN_LIVE_TARGET")
        .unwrap_or_else(|| panic!("RAIJIN_LIVE_TARGET is not set: {LIVE}"));
    let url = std::env::var("RAIJIN_LIVE_URL")
        .unwrap_or_else(|_| panic!("RAIJIN_LIVE_URL is not set: {LIVE}"));
    (target.into(), url)
}

/// `raijin mcp` in the live target, for a client with tasks; `HOME` and `RAIJIN_JAR` are inherited.
async fn live_client() -> LiveClient {
    let (target, _) = live_env();
    let asker = Asker {
        tasks: true,
        ..Asker::new(json!(true))
    };
    let command = Command::new(env!("CARGO_BIN_EXE_raijin")).configure(|c| {
        c.arg("mcp").current_dir(&target);
    });
    asker
        .serve(TokioChildProcess::new(command).expect("spawn raijin mcp"))
        .await
        .expect("initialize")
}

fn run_params(arguments: Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::new("run");
    params.arguments = Some(serde_json::from_value(arguments).expect("object"));
    params
}

/// One `run` call answered inline.
async fn live_call(client: &LiveClient, arguments: Value) -> CallToolResult {
    match client
        .call_tool_once(run_params(arguments.clone()))
        .await
        .expect("tools/call")
    {
        CallToolResponse::Complete(result) => result,
        other => panic!("{arguments} became a task: {other:?}"),
    }
}

/// Starts `arguments` as a task; its id.
async fn live_start(client: &LiveClient, arguments: Value) -> String {
    match client
        .call_tool_once(run_params(arguments.clone()))
        .await
        .expect("tools/call")
    {
        CallToolResponse::Task(created) => created.task.task_id,
        other => panic!("{arguments} was not a task: {other:?}"),
    }
}

/// Polls task `id` every 5 s until it ends, for at most `limit`; its status and, when completed,
/// its result text as JSON.
async fn live_wait(
    client: &LiveClient,
    id: &str,
    limit: std::time::Duration,
) -> (TaskStatus, Option<Value>) {
    let started = std::time::Instant::now();
    loop {
        let got = client
            .get_task(GetTaskParams::new(id))
            .await
            .expect("tasks/get");
        let status = got.task.task.status;
        if status.is_terminal() {
            let value = match got.task.payload {
                TaskPayload::Completed { result } => {
                    let result: CallToolResult =
                        serde_json::from_value(Value::Object(result)).expect("CallToolResult");
                    Some(json_of(&result))
                }
                _ => None,
            };
            return (status, value);
        }
        assert!(
            started.elapsed() < limit,
            "task {id} still {status:?} after {limit:?}"
        );
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

async fn live_task(
    client: &LiveClient,
    arguments: Value,
    limit: std::time::Duration,
) -> (TaskStatus, Option<Value>) {
    let id = live_start(client, arguments).await;
    live_wait(client, &id, limit).await
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_followed_audit_ends_by_burp_state() {
    let (_, url) = live_env();
    let client = live_client().await;
    let arguments = json!({"do": "scanner.start_audit", "urls": [url], "audit_mode": "light"});
    let limit = std::time::Duration::from_mins(15);
    let (status, value) = live_task(&client, arguments.clone(), limit).await;
    assert_eq!(status, TaskStatus::Completed, "{arguments}");
    let value = value.expect("result");
    println!("{}: status {}", arguments["do"], value["status"]);
    assert!(
        matches!(value["ended_by"].as_str(), Some("status" | "idle")),
        "{value}"
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_followed_crawl_ends_when_the_site_map_stops_growing() {
    let (_, url) = live_env();
    let client = live_client().await;
    let started = std::time::Instant::now();
    let (status, value) = live_task(
        &client,
        json!({"do": "scanner.start_crawl", "urls": [url]}),
        std::time::Duration::from_mins(30),
    )
    .await;
    assert_eq!(status, TaskStatus::Completed);
    let value = value.expect("result");
    let last = &value["status"];
    assert!(
        matches!(
            value["ended_by"].as_str(),
            Some("task_state" | "idle" | "status")
        ),
        "{value}"
    );
    assert_ne!(last["status"], json!("running"), "a made-up status: {last}");
    assert!(
        last["sitemap_new_entries"].as_i64().unwrap_or(0) > 0,
        "the crawl added nothing: {last}"
    );
    assert_ne!(last.get("request_count"), Some(&json!(0)), "{last}");
    println!(
        "crawl {}: {} s, ended_by {}, idle_ms {}, sitemap_new_entries {}, status {}",
        value["task_id"],
        started.elapsed().as_secs(),
        value["ended_by"],
        last["idle_ms"],
        last["sitemap_new_entries"],
        last["status"],
    );
    println!("check Burp: Dashboard task for {url} should be Finished; Raijin did not delete it");
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_cancelling_a_followed_turbo_run_stops_it() {
    let (_, url) = live_env();
    let host = url::Url::parse(&url)
        .expect("RAIJIN_LIVE_URL")
        .host_str()
        .expect("host")
        .to_owned();
    let client = live_client().await;
    let known: std::collections::HashSet<String> = live_runs(&client)
        .await
        .iter()
        .filter_map(|r| r["run_id"].as_str().map(str::to_owned))
        .collect();
    let script = "def queueRequests(target, wordlists):\n    engine = RequestEngine(endpoint=target.endpoint, engine=Engine.THREADED, concurrentConnections=1, requestsPerConnection=1)\n    for i in range(100000):\n        engine.queue(target.req, str(i))\n\ndef handleResponse(req, interesting):\n    table.add(req)\n";
    let task = live_start(
        &client,
        json!({
            "do": "turbo_run.start",
            "endpoint": url,
            "base_request": format!("GET /?x=%s HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            "script": script,
        }),
    )
    .await;

    // The run this task started, once it is sending.
    let started = std::time::Instant::now();
    let run = loop {
        let new = live_runs(&client)
            .await
            .into_iter()
            .find(|r| r["run_id"].as_str().is_some_and(|id| !known.contains(id)));
        if let Some(run) = &new {
            assert_eq!(
                run["status"], "running",
                "the run ended before the cancel: {run}"
            );
            if run_sent(run) > 0 {
                break run.clone();
            }
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "no new run sending requests after 30 s: {new:?}"
        );
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    };
    let run_id = run["run_id"].as_str().expect("run_id").to_owned();

    client
        .cancel_task(CancelTaskParams::new(task.clone()))
        .await
        .expect("tasks/cancel");
    let (status, _) = live_wait(&client, &task, std::time::Duration::from_secs(30)).await;
    assert_eq!(status, TaskStatus::Cancelled);

    let started = std::time::Instant::now();
    let stopped = loop {
        let run = live_run(&client, &run_id).await;
        if run["status"] != "running" {
            break run;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "the run still runs after the task was cancelled: {run}"
        );
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    };
    assert!(
        matches!(
            stopped["status"].as_str(),
            Some("exited-early" | "completed")
        ),
        "{stopped}"
    );
    let sent = run_sent(&stopped);
    assert!(
        sent < 100_000,
        "the run sent everything before the stop: {stopped}"
    );
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let later = live_run(&client, &run_id).await;
    assert_eq!(run_sent(&later), sent, "requests after the stop: {later}");
    println!(
        "run {run_id}: {} ({}), {sent} requests sent",
        stopped["status"], stopped["status_message"]
    );

    let deleted = live_call(&client, json!({"do": "turbo_run.delete", "run_id": run_id})).await;
    assert_ne!(deleted.is_error, Some(true), "{}", text(&deleted));
    client.cancel().await.expect("close");
}

/// Every Turbo run Burp knows (`turbo_run.list`), newest first.
async fn live_runs(client: &LiveClient) -> Vec<Value> {
    let runs = json_of(&live_call(client, json!({"do": "turbo_run.list"})).await);
    runs.get("runs")
        .unwrap_or(&runs)
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Turbo run `run_id` as `turbo_run.list` shows it; fails the test when it is gone.
async fn live_run(client: &LiveClient, run_id: &str) -> Value {
    live_runs(client)
        .await
        .into_iter()
        .find(|r| r["run_id"] == run_id)
        .unwrap_or_else(|| panic!("run {run_id} is not listed"))
}

/// Requests a Turbo run has sent: its results (the S3 script adds every response to the table)
/// plus those that got no response.
fn run_sent(run: &Value) -> i64 {
    run["result_count"].as_i64().unwrap_or(0) + run["fails"].as_i64().unwrap_or(0)
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_burp_ai_is_off() {
    let client = live_client().await;
    let exported = live_call(
        &client,
        json!({"do": "burp.export_user_config", "paths": ["user_options.ai"]}),
    )
    .await;
    assert_ne!(exported.is_error, Some(true), "{}", text(&exported));
    let config = json_of(&exported);
    assert_eq!(
        config["user_options"]["ai"]["enabled"],
        json!(false),
        "{config}"
    );
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_burp_agrees_with_the_bcheck_check() {
    let client = live_client().await;
    let fixtures = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../bcheck/tests/fixtures"
    ));
    let read = |dir: &str| -> Vec<(String, String)> {
        let mut files: Vec<(String, String)> = std::fs::read_dir(fixtures.join(dir))
            .expect("fixtures")
            .map(|e| {
                let path = e.expect("entry").path();
                let name = path
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned();
                (name, std::fs::read_to_string(&path).expect("fixture"))
            })
            .collect();
        files.sort();
        files
    };

    for (name, script) in read("valid") {
        let imported = live_call(
            &client,
            json!({"do": "custom_check.bcheck_import", "script": script}),
        )
        .await;
        assert_ne!(imported.is_error, Some(true), "{name}: {}", text(&imported));
        let imported = json_of(&imported);
        assert_eq!(
            imported["status"], "deployed",
            "{name}: Burp refused it: {imported}"
        );
        let removed = live_call(
            &client,
            json!({"do": "custom_check.bcheck_remove", "id": imported["id"]}),
        )
        .await;
        assert_ne!(removed.is_error, Some(true), "{name}: {}", text(&removed));
    }

    for (name, script) in read("invalid") {
        let gated = envelope(
            &live_call(
                &client,
                json!({"do": "custom_check.bcheck_import", "script": script}),
            )
            .await,
        );
        assert_eq!(gated["code"], "invalid_arguments", "{name}: {gated}");
        let burp = live_call(
            &client,
            json!({"do": "custom_check.bcheck_import", "script": script, "validate": false}),
        )
        .await;
        let refused = burp.is_error == Some(true) || json_of(&burp)["status"] != "deployed";
        assert!(
            refused,
            "{name}: Burp loaded it without errors: {}",
            text(&burp)
        );
    }

    let templates =
        json_of(&live_call(&client, json!({"do": "custom_check.bcheck_templates"})).await);
    for template in templates["templates"].as_array().expect("templates") {
        let example = template["example"].as_str().expect("example");
        let report = bcheck::check(example);
        assert!(report.valid, "{}: {:?}", template["name"], report.errors);
    }

    let definitions = [
        json!({"type": "passive_response", "match_pattern": "secret"}),
        json!({"type": "passive_request", "match_pattern": "secret"}),
        json!({"type": "insertion_point", "payloads": ["'\""], "response_match_pattern": "SQL syntax"}),
        json!({"type": "host_level", "path": "/.git/HEAD", "response_match_pattern": "ref:"}),
        json!({"type": "path_level"}),
        json!({"type": "collaborator"}),
    ];
    for mut definition in definitions {
        definition["do"] = json!("custom_check.bcheck_dry_run");
        let dry = json_of(&live_call(&client, definition.clone()).await);
        let script = dry["script"].as_str().expect("script");
        let report = bcheck::check(script);
        assert!(report.valid, "{definition}: {:?}\n{script}", report.errors);
    }
    client.cancel().await.expect("close");
}

// ---- Live: Burp internals (S9-S16)

/// `raijin mcp` in the live target for a client without tasks: every call answers inline.
async fn live_plain_client() -> LiveClient {
    let (target, _) = live_env();
    let command = Command::new(env!("CARGO_BIN_EXE_raijin")).configure(|c| {
        c.arg("mcp").current_dir(&target);
    });
    Asker::new(json!(true))
        .serve(TokioChildProcess::new(command).expect("spawn raijin mcp"))
        .await
        .expect("initialize")
}

/// A successful inline call's JSON.
async fn live_ok(client: &LiveClient, arguments: Value) -> Value {
    let result = live_call(client, arguments.clone()).await;
    assert_ne!(
        result.is_error,
        Some(true),
        "{arguments}: {}",
        text(&result)
    );
    json_of(&result)
}

/// A value unique to one test run, for names and query strings.
fn live_nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    format!("rj{nanos:x}")
}

/// The authority (`host[:port]`) of `RAIJIN_LIVE_URL`.
fn live_authority() -> String {
    let (_, url) = live_env();
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .expect("lab host")
        .to_owned()
}

const SMOKE_DOMAIN: &str = "raijin-smoke.invalid";

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_burp_internals_resolve() {
    let client = live_plain_client().await;
    let status = live_ok(&client, json!({"do": "burp.internals"})).await;
    assert_eq!(status["supported"], json!(true), "{status}");
    let failing: Vec<_> = status["anchors"]
        .as_object()
        .expect("anchors")
        .iter()
        .filter(|(_, v)| *v != "ok")
        .collect();
    assert!(failing.is_empty(), "{failing:?}");
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_cookie_jar_edit_clear_remove() {
    let client = live_plain_client().await;
    let cookies = async |client: &LiveClient| {
        live_ok(
            client,
            json!({"do": "http_state.cookie_jar_get", "domain": SMOKE_DOMAIN}),
        )
        .await["cookies"]
            .as_array()
            .expect("cookies")
            .clone()
    };
    live_ok(&client, json!({"do": "http_state.cookie_jar_set", "name": "raijin_smoke", "value": "1", "domain": SMOKE_DOMAIN})).await;
    let edited = live_ok(&client, json!({"do": "http_state.cookie_jar_edit", "name": "raijin_smoke", "domain": SMOKE_DOMAIN, "new_value": "2", "secure": true})).await;
    assert_eq!(edited["value"], "2", "{edited}");
    let jar = cookies(&client).await;
    assert!(
        jar.iter().any(|c| c["name"] == "raijin_smoke"
            && c["value"] == "2"
            && c["secure"] == json!(true)),
        "{jar:?}"
    );
    let deleted = live_ok(&client, json!({"do": "http_state.cookie_jar_delete", "name": "raijin_smoke", "domain": SMOKE_DOMAIN})).await;
    assert_eq!(deleted["method"], "removed", "{deleted}");
    assert_eq!(cookies(&client).await, Vec::<Value>::new());
    for name in ["raijin_a", "raijin_b"] {
        live_ok(&client, json!({"do": "http_state.cookie_jar_set", "name": name, "value": "1", "domain": SMOKE_DOMAIN})).await;
    }
    let cleared = live_ok(
        &client,
        json!({"do": "http_state.cookie_jar_clear", "domain": SMOKE_DOMAIN}),
    )
    .await;
    assert_eq!(cleared["removed"], json!(2), "{cleared}");
    assert_eq!(cookies(&client).await, Vec::<Value>::new());
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_bcheck_and_bambda_remove() {
    let client = live_plain_client().await;
    let nonce = live_nonce();
    let script = format!(
        "metadata:\n    language: v2-beta\n    name: \"Raijin smoke {nonce}\"\n    description: \"smoke\"\n    author: \"raijin\"\n\ngiven response then\n    if \"{nonce}\" in {{latest.response}} then\n        report issue:\n            severity: info\n            confidence: firm\n            detail: \"marker\"\n    end if\n"
    );
    let imported = live_ok(
        &client,
        json!({"do": "custom_check.bcheck_import", "script": script}),
    )
    .await;
    let listed = live_ok(&client, json!({"do": "custom_check.bcheck_list"})).await;
    let mine = listed["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == imported["id"])
        .cloned()
        .unwrap_or_else(|| panic!("not listed: {listed}"));
    assert_eq!(mine["deployed_by_raijin"], json!(true), "{mine}");
    assert!(mine["burp_id"].is_string(), "{mine}");
    let removed = live_ok(
        &client,
        json!({"do": "custom_check.bcheck_remove", "id": imported["id"]}),
    )
    .await;
    assert_eq!(removed["removed_from_burp"], json!(true), "{removed}");
    let after = live_ok(&client, json!({"do": "custom_check.bcheck_list"})).await;
    assert!(!after.to_string().contains(&nonce), "{after}");

    let bambda = live_ok(&client, json!({"do": "bambda.import", "script": "return requestResponse.hasResponse();", "name": format!("Raijin smoke {nonce}")})).await;
    let id = bambda["id"].clone();
    let listed = live_ok(&client, json!({"do": "bambda.list"})).await;
    assert!(
        listed.to_string().contains(id.as_str().expect("id")),
        "{listed}"
    );
    let removed = live_ok(&client, json!({"do": "bambda.remove", "id": id})).await;
    assert_eq!(removed["removed"], json!(true), "{removed}");
    let after = live_ok(&client, json!({"do": "bambda.list"})).await;
    assert!(!after.to_string().contains(&nonce), "{after}");
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_proxy_history_delete() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let client = live_plain_client().await;
    let listeners = live_ok(&client, json!({"do": "config.proxy_listeners_list"})).await;
    let port = listeners["listeners"]
        .as_array()
        .expect("listeners")
        .iter()
        .find(|l| l["running"] == json!(true))
        .and_then(|l| l["listener_port"].as_u64())
        .unwrap_or_else(|| panic!("no running proxy listener: {listeners}"));
    let host = live_authority();
    let nonce = live_nonce();
    let mut stream =
        tokio::net::TcpStream::connect(("127.0.0.1", u16::try_from(port).expect("port")))
            .await
            .expect("proxy listener");
    stream
        .write_all(format!("GET http://{host}/?raijin-smoke={nonce} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .expect("send");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("answer");
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let found = live_ok(
        &client,
        json!({"do": "proxy_history_search", "pattern": nonce}),
    )
    .await;
    let ids: Vec<Value> = found["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["id"].clone())
        .collect();
    assert!(!ids.is_empty(), "{found}");
    let deleted = live_ok(
        &client,
        json!({"do": "proxy_history_edit.delete", "ids": ids}),
    )
    .await;
    assert_eq!(
        deleted["deleted"].as_u64(),
        Some(ids.len() as u64),
        "{deleted}"
    );
    let again = live_ok(
        &client,
        json!({"do": "proxy_history_search", "pattern": nonce}),
    )
    .await;
    assert_eq!(again["total_matches"], json!(0), "{again}");
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_dashboard_tasks() {
    let (_, url) = live_env();
    let client = live_plain_client().await;
    let crawl = live_ok(&client, json!({"do": "scanner.start_crawl", "urls": [url]})).await;
    let id = crawl["task_id"].clone();
    let listed = live_ok(&client, json!({"do": "scanner_task.list"})).await;
    let tasks = listed["tasks"].as_array().expect("tasks");
    let mine = tasks
        .iter()
        .find(|t| t["task_id"] == id)
        .unwrap_or_else(|| panic!("{listed}"));
    assert!(mine["burp_task_id"].is_u64(), "{mine}");
    assert!(
        tasks.iter().any(|t| t["task_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("burp-"))),
        "Burp's own Dashboard tasks are listed: {listed}"
    );
    let paused = live_ok(&client, json!({"do": "scanner_task.pause", "task_id": id})).await;
    assert_eq!(paused["state"], "paused", "{paused}");
    let resumed = live_ok(&client, json!({"do": "scanner_task.resume", "task_id": id})).await;
    assert_eq!(resumed["state"], "running", "{resumed}");
    let cancelled = live_ok(&client, json!({"do": "scanner_task.cancel", "task_id": id})).await;
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");
    live_ok(&client, json!({"do": "scanner_task.delete", "task_id": id})).await;
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_issue_edit_and_delete() {
    let (_, url) = live_env();
    let client = live_plain_client().await;
    let name = format!("Raijin smoke issue {}", live_nonce());
    live_ok(&client, json!({"do": "scanner.create_issue", "name": name, "url": url, "detail": "smoke", "severity": "high", "confidence": "firm"})).await;
    let issues = async |client: &LiveClient| {
        live_ok(
            client,
            json!({"do": "sitemap.get_issues", "url_prefix": url}),
        )
        .await
        .as_array()
        .expect("issues")
        .iter()
        .filter(|i| i["name"] == name.as_str())
        .cloned()
        .collect::<Vec<_>>()
    };
    let serial = issues(&client)
        .await
        .first()
        .unwrap_or_else(|| panic!("issue not listed"))["serial"]
        .clone();
    assert!(serial.is_string(), "{serial}");
    let low = live_ok(
        &client,
        json!({"do": "issue.set_severity", "serial": serial, "severity": "LOW"}),
    )
    .await;
    assert_eq!(low["severity"], "LOW", "{low}");
    let fp = live_ok(
        &client,
        json!({"do": "issue.mark_false_positive", "serial": serial}),
    )
    .await;
    assert_eq!(fp["severity"], "FALSE_POSITIVE", "{fp}");
    let deleted = live_ok(&client, json!({"do": "issue.delete", "serial": serial})).await;
    assert_eq!(deleted["deleted"], json!(true), "{deleted}");
    assert_eq!(issues(&client).await, Vec::<Value>::new());
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_extensions_and_organizer() {
    let client = live_plain_client().await;
    let extensions = live_ok(&client, json!({"do": "burp.extensions"})).await;
    assert!(
        extensions["extensions"]
            .as_array()
            .expect("extensions")
            .iter()
            .any(|e| e["name"] == "Raijin" && e["loaded"] == json!(true)),
        "{extensions}"
    );
    let nonce = live_nonce();
    let request = format!("GET /?raijin-smoke={nonce} HTTP/1.1\r\nHost: {SMOKE_DOMAIN}\r\n\r\n");
    live_ok(&client, json!({"do": "organizer.send", "request": request, "host": SMOKE_DOMAIN, "port": 443, "use_tls": true})).await;
    let mine = async |client: &LiveClient| {
        live_ok(
            client,
            json!({"do": "organizer.get_items", "url_prefix": nonce}),
        )
        .await["items"]
            .as_array()
            .expect("items")
            .clone()
    };
    let item = mine(&client)
        .await
        .first()
        .cloned()
        .unwrap_or_else(|| panic!("not in Organizer"));
    let done = live_ok(
        &client,
        json!({"do": "organizer.set_status", "id": item["id"], "status": "DONE"}),
    )
    .await;
    assert_eq!(done["status"], "DONE", "{done}");
    assert_eq!(mine(&client).await[0]["status"], "DONE");
    let deleted = live_ok(
        &client,
        json!({"do": "organizer.delete", "ids": [item["id"]]}),
    )
    .await;
    assert_eq!(deleted["deleted"], json!(1), "{deleted}");
    assert_eq!(mine(&client).await, Vec::<Value>::new());
    client.cancel().await.expect("close");
}

#[tokio::test]
#[ignore = "needs a running Burp and an Academy lab: docs/dev/test/burp-ui-live-smoke.md"]
async fn live_sitemap_delete_and_repeater_tabs() {
    let client = live_plain_client().await;
    let nonce = live_nonce();
    let request = format!("GET /{nonce}/a HTTP/1.1\r\nHost: {SMOKE_DOMAIN}\r\n\r\n");
    live_ok(&client, json!({"do": "sitemap.add_request", "request": request, "host": SMOKE_DOMAIN, "port": 443, "use_tls": true, "response": "HTTP/1.1 200 OK\r\n\r\nx"})).await;
    let prefix = format!("https://{SMOKE_DOMAIN}/{nonce}");
    let removed = live_ok(&client, json!({"do": "sitemap.delete", "prefix": prefix})).await;
    assert_eq!(removed["deleted"], json!(1), "{removed}");
    live_ok(&client, json!({"do": "sitemap.add_request", "request": request, "host": SMOKE_DOMAIN, "port": 443, "use_tls": true, "response": "HTTP/1.1 200 OK\r\n\r\nx"})).await;
    let host = live_ok(
        &client,
        json!({"do": "sitemap.delete", "host": SMOKE_DOMAIN}),
    )
    .await;
    assert!(host["deleted"].as_u64() >= Some(1), "{host}");
    let left = live_ok(
        &client,
        json!({"do": "sitemap.query", "url_prefix": format!("https://{SMOKE_DOMAIN}/")}),
    )
    .await;
    assert_eq!(left["matched"], json!(0), "{left}");

    live_ok(&client, json!({"do": "send_to_tool.repeater", "request": request, "host": SMOKE_DOMAIN, "port": 443, "use_tls": true, "tab_name": nonce})).await;
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let tabs = live_ok(&client, json!({"do": "tabs.repeater_list"})).await;
    let tab = tabs["tabs"]
        .as_array()
        .expect("tabs")
        .iter()
        .find(|t| t["title"] == nonce.as_str())
        .unwrap_or_else(|| panic!("{tabs}"))["tab"]
        .clone();
    let got = live_ok(&client, json!({"do": "tabs.repeater_get", "tab": tab})).await;
    assert!(
        got["request"].as_str().is_some_and(|r| r.contains(&nonce)),
        "{got}"
    );
    client.cancel().await.expect("close");
}
