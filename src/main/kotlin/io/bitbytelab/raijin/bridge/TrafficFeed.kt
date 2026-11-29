package io.bitbytelab.raijin.bridge

import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * Non-proxy traffic of this Burp session (Repeater, Intruder, Scanner, extensions...), kept in a
 * bounded [TrafficRing] for the CLI's endpoint graph (`traffic_feed` source `live`). Proxy traffic
 * is not recorded: proxy history pages it durably. [epoch] changes with every extension load, so a
 * reader knows its cursor belongs to an earlier ring.
 */
class TrafficFeed {
    val epoch: String = UUID.randomUUID().toString()
    val startedEpochMs: Long = System.currentTimeMillis()

    data class Captured(
        val timeEpochMs: Long,
        val tool: String,
        val request: HttpRequest,
        val response: HttpResponse,
    )

    val ring =
        TrafficRing<Captured>(MAX_ENTRIES, MAX_BYTES) {
            it.request.toByteArray().length().toLong() + it.response.toByteArray().length().toLong()
        }

    fun record(tool: String, request: HttpRequest, response: HttpResponse) {
        ring.add(Captured(System.currentTimeMillis(), tool, request, response))
    }

    companion object {
        const val MAX_ENTRIES = 20_000
        const val MAX_BYTES = 64L shl 20
    }
}

/**
 * The JSON of one exchange in `traffic_feed` / `traffic_fetch`, read by the CLI
 * (`graph/capture.rs`).
 */
object FeedItem {
    /** Request bytes sent per item. */
    const val MAX_REQUEST_BYTES = 1 shl 20

    /** Response body bytes sent per item. */
    const val MAX_BODY_BYTES = 16 shl 20

    val BODIES: List<String> = listOf("none", "analyzable", "all")

    private val ANALYZABLE_MIME = setOf("SCRIPT", "HTML", "JSON", "XML", "PLAIN_TEXT", "YAML")
    private val ANALYZABLE_EXT = listOf(".js", ".mjs", ".cjs", ".map", ".json", ".html", ".htm")
    private val ANALYZABLE_TYPES =
        listOf("javascript", "ecmascript", "json", "html", "xml", "text/plain")

    /**
     * Whether a response is worth sending whole for analysis (scripts, pages, maps, JSON, XML,
     * text).
     */
    fun isAnalyzable(url: String, mime: String?, contentType: String?): Boolean {
        if (mime != null && mime.uppercase() in ANALYZABLE_MIME) return true
        val path = url.substringBefore('#').substringBefore('?')
        if (ANALYZABLE_EXT.any { path.endsWith(it, ignoreCase = true) }) return true
        val type = contentType?.lowercase() ?: return false
        return ANALYZABLE_TYPES.any { it in type }
    }

    fun encode(
        request: HttpRequest,
        response: HttpResponse?,
        tool: String,
        timeEpochMs: Long?,
        bodies: String,
    ): JsonObject {
        val b64 = Base64.getEncoder()
        val url = runCatching { request.url() }.getOrNull().orEmpty()
        return buildJsonObject {
            put("url", url)
            put("method", runCatching { request.method() }.getOrNull().orEmpty())
            put("tool", tool)
            timeEpochMs?.let { put("time_epoch_ms", it) }
            val raw = request.toByteArray().bytes
            if (raw.size > MAX_REQUEST_BYTES) {
                put("request_b64", b64.encodeToString(raw.copyOf(MAX_REQUEST_BYTES)))
                put("request_truncated", true)
            } else {
                put("request_b64", b64.encodeToString(raw))
            }
            put("has_response", response != null)
            if (response == null) return@buildJsonObject
            val mime = runCatching { response.mimeType().name }.getOrNull()
            val contentType = runCatching { response.headerValue("Content-Type") }.getOrNull()
            put("status", response.statusCode().toInt())
            mime?.let { put("mime", it) }
            contentType?.let { put("content_type", it) }
            val whole = response.toByteArray().bytes
            val offset = response.bodyOffset().coerceIn(0, whole.size)
            put("response_head_b64", b64.encodeToString(whole.copyOfRange(0, offset)))
            val bodyLength = whole.size - offset
            put("response_length", bodyLength)
            val digest = MessageDigest.getInstance("SHA-256")
            digest.update(whole, offset, bodyLength)
            put("response_body_sha256", digest.digest().joinToString("") { "%02x".format(it) })
            if (
                bodies == "all" || (bodies == "analyzable" && isAnalyzable(url, mime, contentType))
            ) {
                val end = offset + minOf(bodyLength, MAX_BODY_BYTES)
                put("response_body_b64", b64.encodeToString(whole.copyOfRange(offset, end)))
                if (bodyLength > MAX_BODY_BYTES) put("response_body_truncated", true)
            }
        }
    }
}
