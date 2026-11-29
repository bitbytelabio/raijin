package io.bitbytelab.raijin.transport

import burp.api.montoya.logging.Logging
import io.bitbytelab.raijin.bridge.BridgeFactory
import io.bitbytelab.raijin.core.BuildInfo
import io.bitbytelab.raijin.events.EventBus
import io.bitbytelab.raijin.state.StateManager
import io.github.oshai.kotlinlogging.DirectLoggerFactory
import io.github.oshai.kotlinlogging.KotlinLoggingConfiguration
import io.github.oshai.kotlinlogging.Level
import io.ktor.server.application.*
import io.ktor.server.cio.*
import io.ktor.server.engine.*
import io.ktor.server.http.*
import io.ktor.server.routing.*
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import kotlinx.coroutines.*

/**
 * Owns the tool registry and the two listeners that serve it.
 *
 * The registry is an MCP SDK [Server] used in process only: tools and resources are registered on
 * it ([ToolRegistry], [ResourceRegistry]) and [installToolApi] calls their handlers directly. No
 * MCP transport is mounted; the JSON tool API at `/api/v1` is the only contract between the
 * `raijin` CLI and the extension, and agents connect to `raijin mcp`.
 *
 * Two listeners serve the same registry on separate ports: **primary** on [primaryPort] (default
 * 9876) and **secondary** on [secondaryPort] (default 9877).
 *
 * @param bridges All bridge instances for tool/resource registration.
 * @param eventBus Shared event bus for event-related tools/resources.
 * @param stateManager Shared state for stateful tools.
 * @param bindHost Interface address to bind the listeners to. Defaults to loopback; a non-loopback
 *   value only ever reaches here after [BindHostPolicy] confirmed the operator opted into network
 *   exposure (GitHub issue #4).
 * @param primaryPort TCP port of the primary listener (default 9876).
 * @param secondaryPort TCP port of the secondary listener (default 9877).
 * @param logging Burp Suite logging API for startup/error messages.
 */
class McpServerManager(
    private val bridges: BridgeFactory.Bridges,
    private val eventBus: EventBus,
    private val stateManager: StateManager,
    private var bindHost: String = "127.0.0.1",
    private val primaryPort: Int = 9876,
    private val secondaryPort: Int = 9877,
    private val logging: Logging,
) {
    @Volatile
    private var primaryServer:
        EmbeddedServer<CIOApplicationEngine, CIOApplicationEngine.Configuration>? =
        null
    @Volatile
    private var secondaryServer:
        EmbeddedServer<CIOApplicationEngine, CIOApplicationEngine.Configuration>? =
        null
    @Volatile private var scope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    /**
     * Guards the listener fields and [generation] between a start finishing and a stop or rebind.
     */
    private val lifecycle = Any()

    /**
     * Bumped by [stop] and [rebind]: a start that finishes under an older one stops its own
     * listener.
     */
    @Volatile private var generation = 0

    /**
     * The registry both listeners serve; built on first use and replaced after [stop] / [rebind].
     */
    @Volatile private var servedServer: Server? = null

    companion object {
        init {
            silenceSdkLogging()
        }

        /**
         * Suppresses the MCP SDK's kotlin-logging startup banner and INFO/DEBUG/WARN churn
         * (`FeatureRegistry Adding Tool...`) without dropping errors.
         */
        internal fun silenceSdkLogging() {
            System.setProperty("kotlin-logging.logStartupMessage", "false")
            KotlinLoggingConfiguration.logStartupMessage = false
            KotlinLoggingConfiguration.loggerFactory = DirectLoggerFactory
            KotlinLoggingConfiguration.direct.logLevel = Level.ERROR
        }

        /** Bound on closing the registry. */
        private const val CLOSE_TIMEOUT_MS = 3_000L

        /** How long [rebind] waits for both listeners to report they came up. */
        private const val REBIND_WAIT_MS = 10_000L

        /**
         * Largest request body the tool API accepts (a whole OpenAPI document, a big raw request).
         */
        internal const val MAX_REQUEST_BODY_BYTES = 64L * 1024 * 1024

        /**
         * Returned by `GET /api/v1/info`. Keep it short; the playbooks shipped with the raijin CLI
         * carry the detail.
         */
        internal const val SERVER_INSTRUCTIONS: String =
            "Raijin drives Burp Suite (proxy, scanner, Repeater, Turbo scripting, recon). " +
                "Grouped tools take an \"action\" argument plus that action's parameters, e.g. " +
                "scope {\"action\": \"check\", \"url\": \"https://example.com\"}; the tool description lists each action " +
                "and marks required parameters with *. Use only parameter names from the inputSchema: unknown names are rejected. " +
                "An error result says what to fix and usually carries 'usage' and 'example': correct the arguments from them " +
                "instead of resending the same call. " +
                "Playbooks ship with the raijin CLI (raijin mcp: guide and run tools). " +
                "Check scope first (scope with action=get_config / check). Outbound requests are checked " +
                "against Burp's scope per the operator's mcp_scope_mode: warn (default) sends and adds scope_warning; " +
                "enforce refuses (out_of_scope=true). Turbo, Scanner and WebSocket are advisory only."

        /**
         * What the registry holds: tools and resources (the SDK refuses either without its
         * capability).
         */
        internal fun serverCapabilities() =
            ServerCapabilities(
                tools = ServerCapabilities.Tools(listChanged = false),
                resources =
                    ServerCapabilities.Resources(
                        subscribe = false,
                        listChanged = false,
                    ),
            )
    }

    /** Creates a fresh registry with all tools and resources registered. */
    fun createMcpServer(): Server {
        val options =
            ServerOptions(capabilities = serverCapabilities()).apply {
                handlerCoroutineContext = Dispatchers.IO
            }
        val server =
            Server(
                serverInfo =
                    Implementation(
                        name = "burpsuite",
                        version = BuildInfo.VERSION,
                    ),
                options = options,
                instructions = SERVER_INSTRUCTIONS,
            )

        ToolRegistry.registerAll(server, bridges, eventBus, stateManager)
        ResourceRegistry.registerAll(server, bridges, eventBus, stateManager)

        // Wrap all tools to emit tool.called events for dashboard + native UI visibility
        ToolCallTracker.wrapAll(server, eventBus, stateManager)

        return server
    }

    /** The registry both listeners serve, built on first use. */
    private fun sharedServer(): Server =
        servedServer
            ?: synchronized(this) {
                servedServer ?: createMcpServer().also { servedServer = it }
            }

    /**
     * The REAL number of (tools, resources) registered. Asked before [start], it builds the
     * registry once and [start] then reuses it.
     */
    fun registeredCounts(): Pair<Int, Int> {
        val server = sharedServer()
        return server.tools.size to server.resources.size
    }

    /**
     * Starts both listeners asynchronously. Failures on one do not prevent the other from starting.
     * Each is hardened via [installLocalhostSecurity] (Host-header allowlist, locked CORS, and the
     * remote-access checks) and serves the tool API ([installToolApi]).
     */
    fun start() {
        startAll()
    }

    /** Starts both listeners; each result completes with whether that listener came up. */
    private fun startAll(): List<CompletableDeferred<Boolean>> {
        val server = sharedServer()
        return listOf(
            startListener("Primary API", primaryPort, server) { primaryServer = it },
            startListener("Secondary API", secondaryPort, server) { secondaryServer = it },
        )
    }

    /**
     * Launches one CIO listener on [port] and VERIFIES it actually bound.
     *
     * `start(wait = false)` returns before Ktor's CIO engine has bound the socket, and a bind
     * failure surfaces on the engine's own coroutines — not the launching one — so a plain
     * try/catch logs a false "started" while the port never opens. That is the GitHub issue #2/#3
     * symptom: the UI shows "running", 9876/9877 never listen, and there is no error. We therefore
     * actively probe the port and log a loud, actionable error if it didn't come up.
     */
    private fun startListener(
        label: String,
        port: Int,
        registry: Server,
        assign: (EmbeddedServer<CIOApplicationEngine, CIOApplicationEngine.Configuration>) -> Unit,
    ): CompletableDeferred<Boolean> {
        val listening = CompletableDeferred<Boolean>()
        val gen = generation
        scope.launch {
            var server: EmbeddedServer<CIOApplicationEngine, CIOApplicationEngine.Configuration>? =
                null
            try {
                // Pre-flight: if the port is already taken, say so plainly. The old failure text
                // blamed the build JDK, which is the wrong lead when the real cause is a clash with
                // PortSwigger's own MCP Server extension (same default port). See PortPolicy.
                if (portInUse(port)) {
                    logging.logToError(
                        PortPolicy.conflictMessage(label, bindHost, port, prefKey(port)),
                    )
                    listening.complete(false)
                    return@launch
                }
                server =
                    embeddedServer(CIO, port = port, host = bindHost) {
                        installLocalhostSecurity(listOf(port), allowedSecurityHosts())
                        // A tool call whose client went away is cancelled, not left running.
                        install(HttpRequestLifecycle) { cancelCallOnClose = true }
                        // Accept the URL with or without a trailing slash.
                        install(IgnoreTrailingSlash)
                        installToolApi(registry)
                    }
                server.start(wait = false)
                val stale =
                    synchronized(lifecycle) {
                        (gen != generation).also { if (!it) assign(server) }
                    }
                if (stale) {
                    // A stop or rebind ran while this was starting: this listener belongs to no
                    // one.
                    server.stop(0, 500)
                    listening.complete(false)
                    return@launch
                }

                val displayHost = SecurityConfig.formatHostForAuthority(bindHost)
                val up = verifyListening(port)
                listening.complete(up)
                if (!up) {
                    logging.logToError(
                        if (portInUse(port))
                            PortPolicy.conflictMessage(label, bindHost, port, prefKey(port))
                        else
                            "Raijin: $label listener reported start() but $displayHost:$port is NOT listening, " +
                                "and no other process holds the port. Look for a Ktor/CIO error earlier in this " +
                                "extension's error output.",
                    )
                }
            } catch (e: CancellationException) {
                listening.complete(false)
                throw e
            } catch (e: Exception) {
                runCatching { server?.stop(0, 0) }
                listening.complete(false)
                logging.logToError(
                    "Raijin: Failed to start $label listener on $bindHost:$port: ${e.message}",
                )
                logging.logToError("Raijin: Stack trace: ${e.stackTraceToString()}")
            }
        }
        return listening
    }

    private fun prefKey(port: Int): String =
        if (port == primaryPort) PortPolicy.PREF_SSE_PORT else PortPolicy.PREF_HTTP_PORT

    /**
     * True when something is already listening on [port], i.e. our bind is going to fail. A
     * wildcard bind is not connectable at its own address, so the probe is redirected to loopback
     * exactly as [verifyListening] does.
     */
    private fun portInUse(port: Int): Boolean =
        try {
            java.net.Socket().use {
                it.connect(
                    java.net.InetSocketAddress(BindHostPolicy.probeHost(bindHost), port),
                    300,
                )
            }
            true
        } catch (_: Exception) {
            false
        }

    /**
     * Probes the bound socket for up to ~3s to confirm the engine actually bound. A wildcard bind
     * (`0.0.0.0`/`::`) isn't connectable at that address, so [BindHostPolicy.probeHost] redirects
     * the probe to loopback — otherwise this false-negatives and logs a misleading error.
     */
    private suspend fun verifyListening(port: Int): Boolean {
        val probe = BindHostPolicy.probeHost(bindHost)
        repeat(15) {
            try {
                java.net.Socket().use { it.connect(java.net.InetSocketAddress(probe, port), 200) }
                return true
            } catch (_: Exception) {
                delay(200)
            }
        }
        return false
    }

    /**
     * Hosts accepted by the Host-header + CORS allowlist besides the loopback names
     * [installLocalhostSecurity] always accepts. When bound to a network interface (operator opted
     * in) this machine's own addresses are added so real LAN clients — whose `Host` header is the
     * concrete IP, not the wildcard — pass the check.
     */
    private fun allowedSecurityHosts(): List<String> {
        val extra =
            if (BindHostPolicy.classify(bindHost) != BindHostPolicy.Kind.LOOPBACK)
                NetworkHosts.local()
            else emptyList()
        return (listOf(bindHost) + extra).distinct()
    }

    /**
     * Gracefully stops both listeners, closes the registry and cancels the coroutine scope. Called
     * from the extension unload handler.
     */
    fun stop() {
        retireListeners().forEach { it.stop(gracePeriodMillis = 1000, timeoutMillis = 2000) }
        closeRegistry()
        scope.cancel()
        logging.logToOutput("Raijin: tool API listeners stopped")
    }

    /** Takes both listeners out of service, so a start still in flight will not install itself. */
    private fun retireListeners():
        List<EmbeddedServer<CIOApplicationEngine, CIOApplicationEngine.Configuration>> =
        synchronized(lifecycle) {
            generation++
            listOfNotNull(primaryServer, secondaryServer).also {
                primaryServer = null
                secondaryServer = null
            }
        }

    /**
     * Hot-rebinds both listeners to [newHost] WITHOUT an extension reload: a bound socket cannot
     * change address, so the listeners are stopped and reopened on the new interface. Runs on the
     * caller's thread (blocks up to a few seconds while sockets stop + rebind) — the UI calls this
     * OFF the EDT. [newHost] is the already-gated effective host (see [BindHostPolicy]). Returns
     * whether the primary port came back up. A tool call in flight is cancelled by this, exactly as
     * a reload would.
     */
    fun rebind(newHost: String): Boolean {
        retireListeners().forEach { it.stop(gracePeriodMillis = 500, timeoutMillis = 1500) }
        closeRegistry()
        scope.cancel()
        scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        bindHost = newHost
        val (primary, secondary) = startAll()
        // The starts report whether each listener came up; no second probe of the ports.
        return runBlocking {
            withTimeoutOrNull(REBIND_WAIT_MS) {
                primary.await() && (secondaryPort == primaryPort || secondary.await())
            } ?: false
        }
    }

    /** Closes the registry once its listeners are down. The next [start] builds a fresh one. */
    private fun closeRegistry() {
        val server = synchronized(this) { servedServer.also { servedServer = null } } ?: return
        try {
            runBlocking { withTimeoutOrNull(CLOSE_TIMEOUT_MS) { server.close() } }
        } catch (e: Exception) {
            logging.logToError("Raijin: closing the tool registry failed: ${e.message}")
        }
    }
}
