package io.bitbytelab.raijin.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpRequestResponse
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import io.bitbytelab.raijin.bridge.internals.BurpInternals
import io.bitbytelab.raijin.bridge.internals.InternalsUnavailable
import io.bitbytelab.raijin.bridge.internals.OrganizerInternals
import io.bitbytelab.raijin.core.BodyText
import io.bitbytelab.raijin.core.HighlightColorName
import io.bitbytelab.raijin.safety.RequestHygiene
import kotlinx.serialization.json.*

class OrganizerBridge(
    private val api: MontoyaApi,
    private val internals: BurpInternals = BurpInternals(api),
) {
    /** Burp's Organizer items and table model, for status changes and deletes. */
    private val organizer = OrganizerInternals(api, internals)

    /**
     * Sends a request (and optionally a response) to Burp Suite's Organizer tool for bookmarking
     * and note-taking.
     *
     * If [response] is provided, both request and response are sent as an HttpRequestResponse pair.
     * Otherwise only the request is sent.
     *
     * @param request Raw HTTP request string.
     * @param response Optional raw HTTP response string.
     * @param host Target hostname.
     * @param port Target port number.
     * @param useTls Whether the connection uses TLS.
     * @return JSON object confirming the item was sent to the Organizer.
     */
    fun send(
        request: String,
        response: String?,
        host: String,
        port: Int,
        useTls: Boolean,
    ): JsonObject {
        val httpService = HttpService.httpService(host, port, useTls)
        val httpRequest =
            HttpRequest.httpRequest(httpService, RequestHygiene.normalizeCrlf(request))

        if (response != null) {
            val httpResponse = HttpResponse.httpResponse(response)
            val requestResponse = HttpRequestResponse.httpRequestResponse(httpRequest, httpResponse)
            api.organizer().sendToOrganizer(requestResponse)
        } else {
            api.organizer().sendToOrganizer(httpRequest)
        }

        return buildJsonObject {
            put("status", "sent_to_organizer")
            put("host", host)
            put("port", port)
            put("use_tls", useTls)
            put("has_response", response != null)
        }
    }

    /**
     * Retrieves items currently in the Organizer, with optional URL prefix filtering and result
     * limiting.
     *
     * The Montoya [burp.api.montoya.organizer.OrganizerItem] extends [HttpRequestResponse], whose
     * accessors ([HttpRequestResponse.url], [HttpRequestResponse.httpService], ...) can throw or
     * return `null` depending on how the item was stored. Each field is therefore read
     * independently and defensively so that one unreadable accessor never discards an
     * otherwise-valid item (previously every item collapsed to `{"error":"failed to read item
     * details"}`).
     *
     * @param urlPrefix Optional substring to filter items by URL (case-insensitive).
     * @param maxResults Maximum number of items to return (default 100). Negative values are
     *   rejected with a clean error object rather than leaking the raw [IllegalArgumentException]
     *   thrown by [List.take].
     * @return JSON object containing the matching Organizer items.
     */
    fun getItems(
        urlPrefix: String?,
        maxResults: Int,
        includeRequest: Boolean = false,
        includeResponse: Boolean = false,
        maxResponseLength: Int? = null,
    ): JsonObject {
        if (maxResults < 0) {
            return buildJsonObject {
                put("error", "max_results must be non-negative (got $maxResults)")
            }
        }

        val allItems = api.organizer().items()

        val filtered =
            if (urlPrefix.isNullOrEmpty()) {
                allItems
            } else {
                allItems.filter { item -> matchesUrlFilter(safeUrl(item), urlPrefix) }
            }

        val limited = filtered.take(maxResults)

        return buildJsonObject {
            put("total_items", allItems.size)
            put("filtered_items", filtered.size)
            put("returned_items", limited.size)
            putJsonArray("items") {
                for (item in limited) {
                    add(itemJson(item, includeRequest, includeResponse, maxResponseLength))
                }
            }
        }
    }

    /**
     * Sets the status of Organizer item [id] (Burp internals); returns the item as [getItems] shows
     * it.
     */
    fun setStatus(id: Int, status: String): JsonObject =
        try {
            val item =
                organizer.items(listOf(id))[id]
                    ?: return buildJsonObject {
                        put(
                            "error",
                            "No Organizer item found with id $id (use organizer_get_items to find it)",
                        )
                        put("code", "not_found")
                    }
            organizer.setStatus(listOf(item), status)
            api.organizer()
                .items()
                .firstOrNull { it.id() == id }
                ?.let { itemJson(it, false, false, null) }
                ?: buildJsonObject {
                    put("id", id)
                    put("status", status)
                }
        } catch (e: InternalsUnavailable) {
            internals.errorJson(e)
        } catch (e: Exception) {
            buildJsonObject {
                put("error", "Burp refused the Organizer status change: $e")
                put("code", "tool_failed")
            }
        }

    /** Removes Organizer items [ids] from the Organizer and the project (Burp internals). */
    fun delete(ids: List<Int>): JsonObject =
        try {
            val found = organizer.items(ids)
            if (found.isNotEmpty()) organizer.remove(found.values.toList())
            buildJsonObject {
                put("deleted", found.size)
                putJsonArray("not_found") {
                    ids.distinct().filter { it !in found }.forEach { add(it) }
                }
            }
        } catch (e: InternalsUnavailable) {
            internals.errorJson(e)
        } catch (e: Exception) {
            buildJsonObject {
                put("error", "Burp refused the Organizer delete: $e")
                put("code", "tool_failed")
            }
        }

    /** One item as [getItems] lists it. */
    private fun itemJson(
        item: burp.api.montoya.organizer.OrganizerItem,
        includeRequest: Boolean,
        includeResponse: Boolean,
        maxResponseLength: Int?,
    ): JsonObject = buildJsonObject {
        // Read every field independently: a single failing accessor must not discard the whole
        // item.
        runCatching { item.id() }.getOrNull()?.let { put("id", it) }
        runCatching { item.status()?.name }.getOrNull()?.let { put("status", it) }
        safeUrl(item)?.let { put("url", it) }
        runCatching { item.request()?.method() }.getOrNull()?.let { put("method", it) }

        val service = runCatching { item.httpService() }.getOrNull()
        if (service != null) {
            runCatching { service.host() }.getOrNull()?.let { put("host", it) }
            runCatching { service.port() }.getOrNull()?.let { put("port", it) }
            runCatching { service.secure() }.getOrNull()?.let { put("use_tls", it) }
        }

        val ann = runCatching { item.annotations() }.getOrNull()
        if (ann != null) {
            runCatching { if (ann.hasNotes()) ann.notes() else null }
                .getOrNull()
                ?.let { put("notes", it) }
            runCatching { if (ann.hasHighlightColor()) ann.highlightColor().name else null }
                .getOrNull()
                ?.let { put("highlight", it) }
        }

        val hasResponse = runCatching { item.hasResponse() }.getOrDefault(false)
        if (hasResponse) {
            val resp = runCatching { item.response() }.getOrNull()
            if (resp != null) {
                runCatching { resp.statusCode().toInt() }
                    .getOrNull()
                    ?.let { put("status_code", it) }
                runCatching { resp.body().length() }.getOrNull()?.let { put("response_length", it) }
            }
        }

        if (includeRequest) {
            val reqText = runCatching { item.request()?.toString() }.getOrNull()
            if (reqText != null) {
                val r = BodyText.render(reqText, maxResponseLength, label = "request body")
                put("request", r.text)
                if (r.binary) put("request_binary", true)
                if (r.truncated) put("request_truncated", true)
            }
        }

        if (includeResponse && hasResponse) {
            val resp = runCatching { item.response() }.getOrNull()
            if (resp != null) {
                val mime = runCatching { resp.mimeType().name }.getOrNull()
                val respText = runCatching { resp.toString() }.getOrNull()
                if (respText != null) {
                    val r = BodyText.render(respText, maxResponseLength, mime, "response body")
                    put("response", r.text)
                    if (r.binary) put("response_binary", true)
                    if (r.truncated) put("response_truncated", true)
                }
            }
        }
    }

    /**
     * Sets notes/highlight on the Organizer item with the given [id] (from [getItems]).
     * `OrganizerItem extends HttpRequestResponse`, so it exposes the same mutable `annotations()`
     * Proxy history does — Turbo's own `OrganizerProvider.setNotes` already relies on this exact
     * mutation working, so unlike [SitemapBridge.annotate] this one is not a new, unverified
     * assumption.
     */
    fun annotate(id: Int, notes: String?, highlight: String?): JsonObject {
        val canonicalHighlight =
            if (highlight != null) {
                HighlightColorName.canonical(highlight)
                    ?: return buildJsonObject {
                        put(
                            "error",
                            "Invalid highlight color: '$highlight'. Valid values: ${HighlightColorName.validValues()}",
                        )
                    }
            } else null

        val item =
            try {
                api.organizer().items().firstOrNull { it.id() == id }
            } catch (e: Exception) {
                return buildJsonObject {
                    put("error", "Failed to query Organizer items: ${e.message}")
                }
            }
                ?: return buildJsonObject {
                    put(
                        "error",
                        "No Organizer item found with id $id (use organizer_get_items to find it)",
                    )
                }

        val annotations = item.annotations()
        if (notes != null) annotations.setNotes(notes)
        if (canonicalHighlight != null)
            annotations.setHighlightColor(HighlightColor.valueOf(canonicalHighlight))

        return buildJsonObject {
            put("annotated", true)
            put("id", id)
            if (notes != null) put("notes", notes)
            if (canonicalHighlight != null) put("highlight", canonicalHighlight)
        }
    }

    /**
     * Best-effort extraction of an item's URL. Returns `null` (instead of throwing) when the
     * underlying request has no associated service or the accessor is otherwise unsupported for the
     * stored item.
     */
    private fun safeUrl(item: HttpRequestResponse): String? =
        runCatching { item.url() }.getOrNull() ?: runCatching { item.request()?.url() }.getOrNull()

    companion object {
        /**
         * Case-insensitive substring match used for the `url_prefix` filter. A `null` URL never
         * matches; an empty/blank filter matches everything. Pure — extracted so it can be
         * unit-tested without a live Montoya API.
         */
        internal fun matchesUrlFilter(url: String?, filter: String?): Boolean {
            if (filter.isNullOrEmpty()) return true
            if (url == null) return false
            return url.contains(filter, ignoreCase = true)
        }

        /**
         * Clamps a caller-supplied result limit into a safe range. Negative limits are invalid
         * (callers should surface an error); this returns the count actually applied by [List.take]
         * for a given available size. Pure — extracted for unit testing.
         */
        internal fun effectiveReturnCount(available: Int, maxResults: Int): Int {
            if (maxResults <= 0) return 0
            return minOf(available, maxResults)
        }
    }
}
