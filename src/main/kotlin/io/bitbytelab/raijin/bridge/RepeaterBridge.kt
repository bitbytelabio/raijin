package io.bitbytelab.raijin.bridge

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.requests.HttpRequest
import io.bitbytelab.raijin.bridge.internals.BurpInternals
import io.bitbytelab.raijin.bridge.internals.InternalsUnavailable
import io.bitbytelab.raijin.bridge.internals.RepeaterInternals
import io.bitbytelab.raijin.safety.RequestHygiene
import kotlinx.serialization.json.*

class RepeaterBridge(
    private val api: MontoyaApi,
    private val internals: BurpInternals = BurpInternals(api),
) {
    private val repeater = RepeaterInternals(api, internals)

    /** Repeater's tabs in tab order (Burp internals): position and title. */
    fun listTabs(): JsonObject = tabsCall {
        val tabs = repeater.tabs()
        buildJsonObject {
            put("count", tabs.size)
            putJsonArray("tabs") {
                tabs.forEachIndexed { i, t ->
                    addJsonObject {
                        put("tab", i)
                        put("title", t.title)
                    }
                }
            }
        }
    }

    /**
     * Repeater tab [index] (0-based, as [listTabs] numbers them): its title and current request.
     */
    fun getTab(index: Int): JsonObject = tabsCall {
        val tabs = repeater.tabs()
        val t =
            tabs.getOrNull(index)
                ?: return@tabsCall buildJsonObject {
                    put(
                        "error",
                        "No Repeater tab $index; there are ${tabs.size} (tabs.repeater_list)",
                    )
                    put("code", "not_found")
                }
        buildJsonObject {
            put("tab", index)
            put("title", t.title)
            put("request", repeater.request(t)?.toString(Charsets.ISO_8859_1))
        }
    }

    private fun tabsCall(block: () -> JsonObject): JsonObject =
        try {
            block()
        } catch (e: InternalsUnavailable) {
            internals.errorJson(e)
        } catch (e: Exception) {
            buildJsonObject {
                put("error", "Failed to read Repeater tabs: $e")
                put("code", "tool_failed")
            }
        }

    fun sendToRepeater(
        request: String,
        host: String,
        port: Int,
        useTls: Boolean,
        tabName: String?,
    ): JsonObject {
        val httpService = HttpService.httpService(host, port, useTls)
        // Normalize line endings so a bare-LF request doesn't fold into the HTTP/2
        // :path and land in Repeater "kettled" and unsendable (issue #7 request-line variant).
        val httpRequest =
            HttpRequest.httpRequest(httpService, RequestHygiene.normalizeCrlf(request))

        if (tabName != null) {
            api.repeater().sendToRepeater(httpRequest, tabName)
        } else {
            api.repeater().sendToRepeater(httpRequest)
        }

        return buildJsonObject {
            put("tab_name", tabName ?: "auto")
            put("status", "created")
            put("host", host)
            put("port", port)
            put("use_tls", useTls)
        }
    }
}
