package io.bitbytelab.raijin.core

import io.bitbytelab.raijin.transport.SecurityConfig
import java.net.URLEncoder

/**
 * Single source of truth for how the `raijin` CLI reaches Raijin. Used by the dashboard and the
 * Server UI tab (and mirrored in the README) so the connection details can never drift.
 *
 * Invariants:
 * 1. The CLI talks to the listeners over the JSON tool API at [API_PATH] (`/api/v1`); it is the
 *    only contract between the CLI and the extension. There is no MCP endpoint on the listeners:
 *    agents connect to `raijin mcp`.
 * 2. On loopback there is **no token**. Once remote access requires one, the CLI sends
 *    `Authorization: Bearer <token>` from the variable `[remote] token_env` names.
 */
object ConnectionInfo {
    const val PRIMARY_PORT = 9876
    const val SECONDARY_PORT = 9877
    const val DASHBOARD_PORT = 9878

    /** Path of the JSON tool API on both listeners. */
    const val API_PATH = "/api/v1"

    /** The variable a remote `raijin.toml` names for the bearer token. */
    const val TOKEN_ENV = "RAIJIN_TOKEN"

    /**
     * Where the listeners actually run: the effective bind host and the resolved ports. The
     * defaults hold until the extension publishes the real values at startup and on rebind.
     */
    data class Endpoints(
        val host: String = "127.0.0.1",
        val primaryPort: Int = PRIMARY_PORT,
        val secondaryPort: Int = SECONDARY_PORT,
        val dashboardPort: Int = DASHBOARD_PORT,
    )

    @Volatile
    var endpoints: Endpoints = Endpoints()
        private set

    fun publish(endpoints: Endpoints) {
        this.endpoints = endpoints
    }

    /** The listener's base URL for [port] on [host]: what `[remote] url` takes. */
    fun listenerUrl(port: Int, host: String = "127.0.0.1"): String =
        "http://${authority(host)}:$port"

    /** The tool API URL for [port] on [host]. */
    fun apiUrl(port: Int, host: String = "127.0.0.1"): String = listenerUrl(port, host) + API_PATH

    val primaryApiUrl: String
        get() = apiUrl(endpoints.primaryPort)

    val secondaryApiUrl: String
        get() = apiUrl(endpoints.secondaryPort)

    val dashboardUrl: String
        get() = dashboardUrlForHost()

    // Host-aware variants — every displayed endpoint reflects the interface the servers bound to.
    fun primaryApiUrlForHost(host: String): String = apiUrl(endpoints.primaryPort, host)

    fun secondaryApiUrlForHost(host: String): String = apiUrl(endpoints.secondaryPort, host)

    /**
     * The dashboard URL on [host]. A non-null [token] makes it the one-time browser link: Raijin
     * swaps the `?token=` for an HttpOnly cookie and redirects to the clean URL.
     */
    fun dashboardUrlForHost(host: String = "127.0.0.1", token: String? = null): String {
        val base = "http://${authority(host)}:${endpoints.dashboardPort}"
        return if (token == null) base
        else
            "$base/?${SecurityConfig.TOKEN_QUERY_PARAM}=${URLEncoder.encode(token, Charsets.UTF_8)}"
    }

    /**
     * The `[remote]` section of a `raijin.toml` on another machine that drives this Burp.
     * [tokenRequired] adds `token_env`.
     */
    fun remoteConfigToml(
        port: Int = endpoints.primaryPort,
        host: String = "127.0.0.1",
        tokenRequired: Boolean = false,
    ): String = buildString {
        append("[remote]\n")
        append("url = \"").append(listenerUrl(port, host)).append("\"\n")
        if (tokenRequired) append("token_env = \"").append(TOKEN_ENV).append("\"\n")
    }

    /** The shell line that sets the token for [remoteConfigToml]. */
    fun tokenExport(token: String): String = "export $TOKEN_ENV=${shellQuote(token)}"

    /** IPv6 literals bracketed, so a URL built from any bind host stays valid. */
    private fun authority(host: String): String = SecurityConfig.formatHostForAuthority(host)

    private fun shellQuote(s: String): String = "'" + s.replace("'", "'\\''") + "'"
}
