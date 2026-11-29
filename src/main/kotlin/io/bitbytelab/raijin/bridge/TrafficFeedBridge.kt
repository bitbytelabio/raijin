package io.bitbytelab.raijin.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.ByteArray as BurpByteArray
import burp.api.montoya.http.message.requests.HttpRequest
import io.bitbytelab.raijin.safety.BoundedHttp
import io.bitbytelab.raijin.safety.RequestHygiene
import io.bitbytelab.raijin.safety.ScopeGate
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/**
 * The raw traffic feed the CLI's endpoint graph reads (`traffic_feed`), and the scope-gated fetch
 * of scripts and source maps it discovered (`traffic_fetch`).
 */
class TrafficFeedBridge(private val api: MontoyaApi) {

    val feed = TrafficFeed()
    private val scopeGate = ScopeGate(api)
    private val transport = ProbeTransport(api)

    companion object {
        val SOURCES: List<String> = listOf("live", "proxy", "sitemap")
        const val MAX_FETCH_URLS = 25

        /**
         * Encoded bytes one `traffic_fetch` returns at most; the URLs past it are listed as
         * `not_reached`.
         */
        const val MAX_FETCH_BYTES = 64L shl 20
        private const val MAX_SCOPE_WARNINGS = 20
    }

    /**
     * One page of [source] after [cursor]: `live` reads the ring by seq, `proxy` and `sitemap` read
     * Burp's lists by index. A page stops once its items pass [maxBytes] (at least one item).
     */
    fun feed(source: String, cursor: Long, limit: Int, maxBytes: Long, bodies: String): JsonObject {
        val items = ArrayList<JsonObject>()
        var bytes = 0L
        fun full() = items.isNotEmpty() && bytes > maxBytes
        fun take(item: JsonObject) {
            items += item
            bytes += item.toString().length
        }
        return when (source) {
            "live" -> {
                val page = feed.ring.read(cursor, limit)
                // Seqs evicted before this read are skipped, so a reader never asks for them again.
                var next = cursor + page.missed
                for ((seq, c) in page.entries) {
                    if (full()) break
                    val encoded =
                        FeedItem.encode(c.request, c.response, c.tool, c.timeEpochMs, bodies)
                    take(
                        buildJsonObject {
                            encoded.forEach { (k, v) -> put(k, v) }
                            put("seq", seq)
                        },
                    )
                    next = seq
                }
                page(
                    source,
                    items,
                    next,
                    more = next < page.lastSeq,
                    missed = page.missed,
                    total = null,
                )
            }
            "proxy" -> {
                val history = api.proxy().history()
                val start = cursor.coerceIn(0, history.size.toLong()).toInt()
                var index = start
                while (index < history.size && index - start < limit && !full()) {
                    val entry = history[index]
                    val response = runCatching {
                        if (entry.hasResponse()) entry.originalResponse() else null
                    }
                        .getOrNull()
                    val time = runCatching { entry.time().toInstant().toEpochMilli() }.getOrNull()
                    val encoded =
                        FeedItem.encode(entry.finalRequest(), response, "PROXY", time, bodies)
                    take(
                        buildJsonObject {
                            encoded.forEach { (k, v) -> put(k, v) }
                            runCatching { entry.id() }.getOrNull()?.let { put("id", it) }
                            put("index", index)
                        },
                    )
                    index++
                }
                page(
                    source,
                    items,
                    index.toLong(),
                    more = index < history.size,
                    missed = 0,
                    total = history.size.toLong(),
                )
            }
            "sitemap" -> {
                val map = api.siteMap().requestResponses()
                val start = cursor.coerceIn(0, map.size.toLong()).toInt()
                var index = start
                while (index < map.size && index - start < limit && !full()) {
                    val entry = map[index]
                    val response = runCatching {
                        if (entry.hasResponse()) entry.response() else null
                    }
                        .getOrNull()
                    val encoded =
                        FeedItem.encode(entry.request(), response, "SITEMAP", null, bodies)
                    take(
                        buildJsonObject {
                            encoded.forEach { (k, v) -> put(k, v) }
                            put("index", index)
                        },
                    )
                    index++
                }
                page(
                    source,
                    items,
                    index.toLong(),
                    more = index < map.size,
                    missed = 0,
                    total = map.size.toLong(),
                )
            }
            else ->
                throw IllegalArgumentException("Unknown source '$source' (live, proxy, sitemap)")
        }
    }

    private fun page(
        source: String,
        items: List<JsonObject>,
        next: Long,
        more: Boolean,
        missed: Long,
        total: Long?,
    ): JsonObject = buildJsonObject {
        put("epoch", feed.epoch)
        put("source", source)
        put("items", buildJsonArray { items.forEach { add(it) } })
        put("next_cursor", next)
        put("more", more)
        put("missed", missed)
        total?.let { put("total", it) }
    }

    /**
     * GETs each of [urls] (scope-checked per mcp_scope_mode) and returns each exchange whole, in
     * order, until the result passes [MAX_FETCH_BYTES]; the rest come back as `not_reached`.
     */
    fun fetch(urls: List<String>): JsonObject {
        val scopeWarnings = LinkedHashSet<String>()
        var sentOutOfScope = 0
        var skippedOutOfScope = 0
        var bytes = 0L
        var reached = 0
        val items = buildJsonArray {
            for (url in urls) {
                if (bytes > MAX_FETCH_BYTES) break
                reached++
                val check = scopeGate.check(url)
                if (check.blocked) {
                    skippedOutOfScope++
                    add(
                        buildJsonObject {
                            put("url", url)
                            put("skipped", "out_of_scope")
                        },
                    )
                    continue
                }
                check.warning?.let {
                    sentOutOfScope++
                    if (scopeWarnings.size < MAX_SCOPE_WARNINGS) scopeWarnings += it
                }
                val item =
                    try {
                        val seed = transport.seed(url)
                        val text = seed.request.render()
                        val request =
                            HttpRequest.httpRequest(
                                seed.service,
                                BurpByteArray.byteArray(
                                    *text.toByteArray(RequestHygiene.wireCharset(text)),
                                ),
                            )
                        val response = BoundedHttp.send(api, request)?.response()
                        if (response == null)
                            buildJsonObject {
                                put("url", url)
                                put("error", "no response")
                            }
                        else
                            FeedItem.encode(
                                request,
                                response,
                                "EXTENSIONS",
                                System.currentTimeMillis(),
                                "all",
                            )
                    } catch (e: Exception) {
                        buildJsonObject {
                            put("url", url)
                            put("error", e.message ?: "request failed")
                        }
                    }
                bytes += item.toString().length
                add(item)
            }
        }
        val warning =
            if (scopeWarnings.isEmpty()) null
            else
                "out_of_scope: $sentOutOfScope URL(s) fetched outside Burp's target scope; see scope_warnings"
        return ScopeGate.addWarning(
            buildJsonObject {
                put("items", items)
                if (reached < urls.size)
                    put("not_reached", buildJsonArray { urls.drop(reached).forEach { add(it) } })
                if (scopeWarnings.isNotEmpty())
                    put("scope_warnings", buildJsonArray { scopeWarnings.forEach { add(it) } })
                if (sentOutOfScope > 0) put(ScopeGate.SENT, sentOutOfScope)
                if (skippedOutOfScope > 0) put(ScopeGate.SKIPPED, skippedOutOfScope)
            },
            warning,
        )
    }
}
