//! The endpoint graph through `raijin mcp`, offline from a `.burp` project.

mod common;

use rmcp::model::{CallToolRequestParams, CallToolResult, JsonObject};
use rmcp::service::RunningService;
use rmcp::transport::{ConfigureCommandExt, TokioChildProcess};
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};
use tokio::process::Command;

async fn connect(fixture: &common::Fixture) -> RunningService<RoleClient, ()> {
    let command = Command::new(env!("CARGO_BIN_EXE_raijin")).configure(|c| {
        c.arg("mcp")
            .current_dir(fixture.root())
            .env("HOME", fixture.root())
            .env("RAIJIN_JAR", &fixture.jar);
    });
    ().serve(TokioChildProcess::new(command).expect("spawn raijin mcp"))
        .await
        .expect("initialize")
}

async fn run(client: &RunningService<RoleClient, ()>, arguments: Value) -> Value {
    let mut params = CallToolRequestParams::new("run".to_owned());
    params.arguments =
        Some(serde_json::from_value::<JsonObject>(arguments.clone()).expect("object"));
    let result: CallToolResult = client.call_tool(params).await.expect("tools/call");
    let text = result.content[0]
        .as_text()
        .map(|t| t.text.as_str())
        .expect("text");
    assert_ne!(result.is_error, Some(true), "{arguments}: {text}");
    serde_json::from_str(text).expect("json")
}

#[tokio::test]
async fn an_offline_project_maps_its_scripts_identities_and_secrets() {
    let fixture = common::graph_target();
    let client = connect(&fixture).await;

    let summary = run(&client, json!({"do": "graph_summary", "project": "g1"})).await;
    assert_eq!(summary["mode"], "offline", "{summary}");
    let host = summary["hosts"]
        .as_array()
        .and_then(|h| h.iter().find(|h| h["origin"] == "https://g.test"))
        .expect("host");
    assert!(
        host["templates"].as_u64().unwrap_or_default() >= 2,
        "{summary}"
    );

    let js = run(
        &client,
        json!({"do": "graph_endpoints", "project": "g1", "source": "js"}),
    )
    .await;
    let rows = js["rows"].as_array().expect("rows");
    let users = rows
        .iter()
        .find(|r| r["template"] == "/api/v2/users/{id}")
        .unwrap_or_else(|| panic!("{js}"));
    let methods: Vec<&str> = users["methods"]
        .as_array()
        .expect("methods")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        methods.contains(&"POST") && methods.contains(&"GET"),
        "{users}"
    );
    assert!(
        users["seen_in"][0]["artifact"]
            .as_str()
            .unwrap_or_default()
            .ends_with("/static/app.js"),
        "{users}"
    );

    // The identity that got 200 against the one that got 403.
    let statuses = users["statuses"].as_object().expect("statuses");
    let who = |code: u64| {
        statuses
            .iter()
            .find(|(_, s)| s.as_array().is_some_and(|s| s.contains(&json!(code))))
            .map_or_else(|| panic!("{code} in {users}"), |(k, _)| k.clone())
    };
    let (a, b) = (who(200), who(403));
    let diff = run(
        &client,
        json!({"do": "graph_diff", "project": "g1", "mode": "identity", "a": a, "b": b}),
    )
    .await;
    let row = diff["rows"]
        .as_array()
        .and_then(|r| {
            r.iter()
                .find(|r| r["template"] == "/api/v2/users/{id}" && r["method"] == "GET")
        })
        .unwrap_or_else(|| panic!("{diff}"));
    assert_eq!(row["signal"], "a_success_where_b_denied", "{diff}");

    let secrets = run(&client, json!({"do": "graph_secrets", "project": "g1"})).await;
    let github = secrets["rows"]
        .as_array()
        .and_then(|r| {
            r.iter()
                .find(|r| r["rule_id"].as_str().unwrap_or_default().contains("github"))
        })
        .unwrap_or_else(|| panic!("{secrets}"));
    assert!(
        github["first"]["context"]
            .as_str()
            .unwrap_or_default()
            .starts_with("string:"),
        "{github}"
    );

    assert!(fixture.root().join(".raijin/graph/g1.sqlite").is_file());
}
