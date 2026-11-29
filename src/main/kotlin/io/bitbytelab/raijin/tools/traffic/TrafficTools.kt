package io.bitbytelab.raijin.tools.traffic

import io.bitbytelab.raijin.bridge.FeedItem
import io.bitbytelab.raijin.bridge.TrafficFeedBridge
import io.bitbytelab.raijin.core.EnumValidation
import io.bitbytelab.raijin.core.asClampedInt
import io.bitbytelab.raijin.core.asLongSafe
import io.bitbytelab.raijin.core.asStringList
import io.bitbytelab.raijin.core.withClampReport
import io.bitbytelab.raijin.safety.ScopeGate
import io.bitbytelab.raijin.tools.toolError
import io.bitbytelab.raijin.tools.toolJsonResult
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.ToolSchema
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/** Registers the raw traffic feed and fetch the CLI's endpoint graph (`graph_*`) is built from. */
object TrafficTools {
    private val LIMITS = 1..1000
    private val MAX_BYTES = 1_048_576..67_108_864

    fun register(server: Server, bridge: TrafficFeedBridge) {

        server.addTool(
            name = "traffic_feed",
            description =
                "Raw traffic feed of the CLI's endpoint graph: pages of exchanges (base64 request, " +
                    "response head and analyzable bodies) from proxy history (source proxy, by index), the site map " +
                    "(sitemap, by index) or the other Burp tools' traffic since the extension loaded (live, by seq; " +
                    "epoch changes on every load). Agents read the graph through graph_* instead.",
            inputSchema =
                ToolSchema(
                    properties =
                        buildJsonObject {
                            enumProp("source", TrafficFeedBridge.SOURCES, "live | proxy | sitemap")
                            putJsonObject("cursor") {
                                put("type", "integer")
                                put("minimum", 0)
                                put(
                                    "description",
                                    "Read after this seq (live) or from this index (proxy, sitemap); default 0",
                                )
                            }
                            intProp("limit", "Items per page (default 200)", LIMITS)
                            intProp(
                                "max_bytes",
                                "Page size in encoded bytes before it stops (default 16777216)",
                                MAX_BYTES,
                            )
                            enumProp(
                                "bodies",
                                FeedItem.BODIES,
                                "Response bodies sent: none | analyzable (default: scripts, pages, maps, JSON, XML, text) | all",
                            )
                        },
                    required = listOf("source"),
                ),
        ) { request ->
            try {
                val a = request.params.arguments ?: emptyMap()
                val source =
                    a.oneOf("source", TrafficFeedBridge.SOURCES)
                        ?: return@addTool toolError("Parameter 'source' is required")
                val cursor =
                    a["cursor"].let {
                        if (it == null || it is JsonNull) 0L
                        else
                            it.asLongSafe()
                                ?: throw IllegalArgumentException(
                                    "Parameter 'cursor' must be an integer",
                                )
                    }
                require(cursor >= 0) { "Parameter 'cursor' must be 0 or more" }
                val limit = a["limit"].asClampedInt("limit", LIMITS.first, LIMITS.last).getOrThrow()
                val maxBytes =
                    a["max_bytes"]
                        .asClampedInt("max_bytes", MAX_BYTES.first, MAX_BYTES.last)
                        .getOrThrow()
                val bodies = a.oneOf("bodies", FeedItem.BODIES) ?: "analyzable"
                toolJsonResult(
                    bridge
                        .feed(
                            source,
                            cursor,
                            limit?.value ?: 200,
                            (maxBytes?.value ?: 16_777_216).toLong(),
                            bodies,
                        )
                        .withClampReport("limit", limit)
                        .withClampReport("max_bytes", maxBytes),
                )
            } catch (e: Exception) {
                toolError(e.message ?: "Unknown error")
            }
        }

        server.addTool(
            name = "traffic_fetch",
            description =
                "GET each URL through Burp and return every exchange whole (base64), for the CLI's " +
                    "endpoint graph (graph_fetch: chunks and source maps it found). At most " +
                    "${TrafficFeedBridge.MAX_FETCH_URLS} URLs per call. " +
                    ScopeGate.TOOL_NOTE,
            inputSchema =
                ToolSchema(
                    properties =
                        buildJsonObject {
                            putJsonObject("urls") {
                                put("type", "array")
                                putJsonObject("items") { put("type", "string") }
                                put(
                                    "description",
                                    "URLs to GET; the first ${TrafficFeedBridge.MAX_FETCH_URLS} are used",
                                )
                            }
                        },
                    required = listOf("urls"),
                ),
        ) { request ->
            try {
                val a = request.params.arguments ?: emptyMap()
                val urls =
                    a["urls"].asStringList()
                        ?: return@addTool toolError("Parameter 'urls' (array) is required")
                if (urls.isEmpty())
                    return@addTool toolError("Parameter 'urls' must contain at least one URL")
                val result = bridge.fetch(urls.take(TrafficFeedBridge.MAX_FETCH_URLS))
                toolJsonResult(
                    if (urls.size > TrafficFeedBridge.MAX_FETCH_URLS) {
                        buildJsonObject {
                            result.forEach { (k, v) -> put(k, v) }
                            put("urls_clamped_to", TrafficFeedBridge.MAX_FETCH_URLS)
                        }
                    } else result,
                )
            } catch (e: Exception) {
                toolError(e.message ?: "Unknown error")
            }
        }
    }

    /** Optional string argument from the closed set [allowed]; null when absent or blank. */
    private fun Map<String, JsonElement>.oneOf(name: String, allowed: List<String>): String? {
        val element = this[name]
        if (element == null || element is JsonNull) return null
        val value =
            (element as? JsonPrimitive)?.contentOrNull
                ?: throw IllegalArgumentException("Parameter '$name' must be a string")
        EnumValidation.error(value, allowed.toSet(), name)?.let {
            throw IllegalArgumentException(
                it["error"]?.jsonPrimitive?.contentOrNull
                    ?: "Parameter '$name' has an invalid value",
            )
        }
        return value.trim().lowercase().ifEmpty { null }
    }

    private fun JsonObjectBuilder.intProp(name: String, description: String, range: IntRange) {
        putJsonObject(name) {
            put("type", "integer")
            put("minimum", range.first)
            put("maximum", range.last)
            put("description", description)
        }
    }

    private fun JsonObjectBuilder.enumProp(
        name: String,
        values: List<String>,
        description: String,
    ) {
        putJsonObject(name) {
            put("type", "string")
            putJsonArray("enum") { values.forEach { add(it) } }
            put("description", description)
        }
    }
}
