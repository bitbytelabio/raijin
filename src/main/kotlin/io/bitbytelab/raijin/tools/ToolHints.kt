package io.bitbytelab.raijin.tools

import io.modelcontextprotocol.kotlin.sdk.types.ToolAnnotations
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * MCP [ToolAnnotations] of every published tool. A grouped tool is classified by its most
 * consequential action: `scope` is destructive because `scope.remove` is, even though `scope.check`
 * only reads.
 */
internal object ToolHints {

    /** Never change Burp state or send traffic. */
    val READ_ONLY: Set<String> =
        setOf(
            "proxy_history",
            "proxy_history_search",
            "tabs",
            "turbo_docs",
            "util",
            "analyze",
            "traffic_feed",
        )

    /**
     * Actions of grouped tools that only read. Left out on purpose: actions that consume buffered
     * state (events.get, events.get_by_type, collaborator.poll, websocket.get_messages,
     * websocket.wait_message), since a second call does not see what the first returned.
     */
    val READ_ONLY_ACTIONS: Map<String, Set<String>> =
        mapOf(
            "ai" to setOf("status"),
            "autorize" to setOf("list_matches", "list_rules"),
            "bambda" to setOf("list", "templates"),
            "burp" to
                setOf(
                    "command_line_args",
                    "export_project_config",
                    "export_user_config",
                    "extension_info",
                    "extensions",
                    "internals",
                    "project_info",
                    "task_engine_state",
                    "version",
                ),
            "collaborator" to setOf("list_clients", "get_secret", "server_info", "default_payload"),
            "config" to setOf("match_replace_list", "proxy_listeners_list"),
            "custom_check" to
                setOf("bcheck_list", "bcheck_templates", "scancheck_list", "scancheck_templates"),
            "findings" to setOf("list"),
            "http_rule" to setOf("macro_list", "token_rule_list", "traffic_rule_list"),
            "http_state" to setOf("cookie_jar_get", "pipeline_connections"),
            "organizer" to setOf("get_items"),
            "persistence" to setOf("get", "list", "preference_get"),
            "proxy_intercept" to setOf("status", "list_held"),
            "proxy_rule" to setOf("list"),
            "scanner" to setOf("get_all_issues"),
            "scanner_task" to setOf("issues", "list", "status"),
            "scope" to setOf("check", "get_config", "list"),
            "sitemap" to setOf("get_issues", "query"),
            "turbo_run" to
                setOf("list", "result", "results", "script", "search_responses", "status"),
            "websocket" to setOf("history", "history_search", "list", "list_intercept_rules"),
        )

    /** At least one action removes, overwrites or shuts down something. */
    val DESTRUCTIVE: Set<String> =
        setOf(
            "burp",
            "config",
            "scope",
            "persistence",
            "custom_check",
            "scanner",
            "scanner_task",
            "proxy_rule",
            "proxy_intercept",
            "http_rule",
            "http_state",
            "findings",
            "events",
            "websocket",
            "collaborator",
            "turbo_run",
            "autorize",
            "jwt_keys",
            "bambda",
            "proxy_history_edit",
            "issue",
            "sitemap",
            "organizer",
        )

    /** May send traffic to targets outside Burp. */
    val OPEN_WORLD: Set<String> =
        setOf(
            "http_send_request",
            "http_send_requests_parallel",
            "http_send_request_chain",
            "http_send_raw_bytes",
            "http_send_pipeline",
            "http_fuzz",
            "http_race",
            "http_rule",
            "probe",
            "recon",
            "auth_diff",
            "autorize",
            "scanner",
            "scanner_task",
            "websocket",
            "turbo_run",
            "collaborator",
            "ai",
            "api_import_openapi",
            "traffic_fetch",
        )

    fun of(name: String): ToolAnnotations =
        ToolAnnotations(
            title = null,
            readOnlyHint = name in READ_ONLY,
            destructiveHint = name in DESTRUCTIVE,
            idempotentHint = if (name in READ_ONLY) true else null,
            openWorldHint = name in OPEN_WORLD,
        )

    /** The annotations of one [action] of the grouped [tool], judged on that action alone. */
    fun ofAction(tool: String, action: String): ToolAnnotations {
        val readOnly = tool in READ_ONLY || action in READ_ONLY_ACTIONS[tool].orEmpty()
        return ToolAnnotations(
            title = null,
            readOnlyHint = readOnly,
            destructiveHint =
                !readOnly && tool in DESTRUCTIVE && ToolNames.destructive(tool, action, null),
            idempotentHint = if (readOnly) true else null,
            openWorldHint = !readOnly && tool in OPEN_WORLD,
        )
    }

    /** [a] as the `annotations` object of `catalog/tools.json`, hints that are set only. */
    fun json(a: ToolAnnotations): JsonObject = buildJsonObject {
        a.readOnlyHint?.let { put("readOnlyHint", it) }
        a.destructiveHint?.let { put("destructiveHint", it) }
        a.idempotentHint?.let { put("idempotentHint", it) }
        a.openWorldHint?.let { put("openWorldHint", it) }
    }
}
