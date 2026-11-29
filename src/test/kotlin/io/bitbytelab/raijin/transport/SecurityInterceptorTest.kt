package io.bitbytelab.raijin.transport

import io.ktor.server.application.*
import io.ktor.server.cio.*
import io.ktor.server.engine.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * End-to-end regression tests for the transport auth interceptor, driven over raw sockets against a
 * real CIO server wired like [McpServerManager]'s listeners (same `installLocalhostSecurity`, same
 * `IgnoreTrailingSlash`, the tool API's route shape under `/api/v1`).
 *
 * They pin the Host-header allowlist (anti DNS-rebinding) and Origin lockdown: a rebound Host or a
 * foreign Origin is refused on every verb *before* any handler runs, so a web page can neither read
 * the tool list nor call a tool. On loopback there is no token — the local CLI just connects; once
 * remote access requires one, nothing runs without it.
 */
class SecurityInterceptorTest {

    /** What the stub handlers answer: seen only when a request got past the interceptor. */
    private val reached = "handler-reached"

    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    /**
     * Stands up the real interceptor + the tool API's route shape, then runs [block] against it.
     */
    private fun withServer(
        remote: RemoteAccess.Config = RemoteAccess.Config(),
        block: (Int) -> Unit,
    ) {
        val port = freePort()
        val server =
            embeddedServer(CIO, port = port, host = "127.0.0.1") {
                installLocalhostSecurity(
                    listOf(port),
                    listOf("127.0.0.1", "localhost"),
                    remoteAccess = { remote },
                )
                install(IgnoreTrailingSlash)
                routing {
                    get("/api/v1/info") { call.respondText(reached) }
                    post("/api/v1/tools/{name}") { call.respondText(reached) }
                }
            }
        server.start(wait = false)
        try {
            waitForBind(port)
            block(port)
        } finally {
            server.stop(0, 0)
        }
    }

    private fun waitForBind(port: Int) {
        repeat(60) {
            try {
                Socket().use { it.connect(InetSocketAddress("127.0.0.1", port), 200) }
                return
            } catch (_: Exception) {
                Thread.sleep(50)
            }
        }
        error("test server never bound on port $port")
    }

    /** Sends a raw request and returns whatever the server writes back (status line + any body). */
    private fun raw(port: Int, request: String, readMs: Int = 1500): String {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 2000)
            s.soTimeout = readMs
            s.getOutputStream().write(request.toByteArray())
            s.getOutputStream().flush()
            val buf = StringBuilder()
            try {
                val stream = s.getInputStream()
                val chunk = ByteArray(4096)
                while (buf.length < 4096) {
                    val n = stream.read(chunk)
                    if (n <= 0) break
                    buf.append(String(chunk, 0, n))
                }
            } catch (_: Exception) {
                /* read timeout */
            }
            return buf.toString()
        }
    }

    private fun status(response: String): Int =
        Regex("^HTTP/1\\.1 (\\d{3})").find(response)?.groupValues?.get(1)?.toInt() ?: -1

    private val call = "POST /api/v1/tools/scope HTTP/1.1"

    // ---- Host / Origin controls ---------------------------------------------

    @Test
    fun `a rebound Host never reaches a handler on any verb or path`() {
        withServer { port ->
            for (verb in listOf("GET", "OPTIONS", "POST")) {
                for (target in listOf("/api/v1/info", "/api/v1/tools/scope", "/anything")) {
                    val r =
                        raw(
                            port,
                            "$verb $target HTTP/1.1\r\nHost: evil.attacker.com\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                    assertEquals(
                        403,
                        status(r),
                        "$verb $target with a rebound Host must be refused: $r",
                    )
                    assertFalse(r.contains(reached), "$verb $target reached the handler: $r")
                }
            }
        }
    }

    @Test
    fun `a cross-origin browser request is rejected`() {
        withServer { port ->
            val r =
                raw(
                    port,
                    "$call\r\nHost: 127.0.0.1:$port\r\nOrigin: http://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
            assertEquals(403, status(r), r)
            assertFalse(r.contains(reached), r)
        }
    }

    @Test
    fun `a genuine preflight from an allowed origin passes the interceptor`() {
        withServer { port ->
            val r =
                raw(
                    port,
                    "OPTIONS /api/v1/tools/scope HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n" +
                        "Origin: http://127.0.0.1:$port\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
                )
            assertTrue(status(r) !in listOf(401, 403), "an allowed-origin preflight must pass: $r")
        }
    }

    @Test
    fun `a preflight from a foreign origin is still rejected`() {
        withServer { port ->
            val r =
                raw(
                    port,
                    "OPTIONS /api/v1/tools/scope HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n" +
                        "Origin: http://evil.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
                )
            assertEquals(403, status(r), "cross-origin must be refused: $r")
        }
    }

    @Test
    fun `a preflight with an allowed origin still fails Host check when Host is rebound`() {
        withServer { port ->
            val r =
                raw(
                    port,
                    "OPTIONS /api/v1/tools/scope HTTP/1.1\r\nHost: evil.attacker.com\r\n" +
                        "Origin: http://127.0.0.1:$port\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
                )
            assertEquals(
                403,
                status(r),
                "a rebound Host must still be refused even with an allowed-origin preflight: $r",
            )
        }
    }

    // ---- no token needed from a local client ---------------------------------

    @Test
    fun `a loopback client lists and calls tools without any credentials`() {
        withServer { port ->
            val info =
                raw(
                    port,
                    "GET /api/v1/info HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nConnection: close\r\n\r\n",
                )
            assertEquals(200, status(info), info)
            assertTrue(info.contains(reached), info)
            val called =
                raw(
                    port,
                    "$call\r\nHost: 127.0.0.1:$port\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
            assertEquals(200, status(called), called)
        }
    }

    @Test
    fun `the IPv6 loopback Host is accepted`() {
        withServer { port ->
            val r =
                raw(
                    port,
                    "$call\r\nHost: [::1]:$port\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
            assertEquals(200, status(r), r)
        }
    }

    // ---- remote access ---------------------------------------------------------

    private val token = "raw-socket-token"

    @Test
    fun `with a token required nothing runs without it`() {
        withServer(RemoteAccess.Config(authRequired = true, token = token)) { port ->
            for (request in
                listOf("GET /api/v1/info HTTP/1.1", call, "OPTIONS /api/v1/tools/scope HTTP/1.1")) {
                val r =
                    raw(
                        port,
                        "$request\r\nHost: 127.0.0.1:$port\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                assertEquals(401, status(r), "$request: $r")
                assertTrue(r.contains("WWW-Authenticate: Bearer", ignoreCase = true), r)
                assertFalse(r.contains(reached), r)
            }
        }
    }

    @Test
    fun `with a token required a preflight CORS does not answer needs it too`() {
        withServer(RemoteAccess.Config(authRequired = true, token = token)) { port ->
            // CORS answers only an OPTIONS with exactly one well-formed Origin and leaves any other
            // to the routes.
            // Each Origin below passes the allowlist (it reads past an IPv6 zone index).
            for (origins in
                listOf(
                    "Origin: http://127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n",
                    "Origin: http://[::1%25lo0]:$port\r\n",
                )) {
                val r =
                    raw(
                        port,
                        "OPTIONS /api/v1/tools/scope HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n${origins}Access-Control-Request-Method: POST\r\n" +
                            "Connection: close\r\n\r\n",
                    )
                assertEquals(401, status(r), r)
                assertTrue(r.contains("WWW-Authenticate: Bearer", ignoreCase = true), r)
            }
            val answered =
                raw(
                    port,
                    "OPTIONS /api/v1/tools/scope HTTP/1.1\r\nHost: 127.0.0.1:$port\r\nOrigin: http://127.0.0.1:$port\r\n" +
                        "Access-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
                )
            assertEquals(
                200,
                status(answered),
                "a preflight CORS answers needs no token: $answered",
            )
        }
    }

    @Test
    fun `with a token required the bearer reaches the tool`() {
        withServer(RemoteAccess.Config(authRequired = true, token = token)) { port ->
            val r =
                raw(
                    port,
                    "$call\r\nHost: 127.0.0.1:$port\r\nAuthorization: Bearer $token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
            assertEquals(200, status(r), r)
            assertTrue(r.contains(reached), r)
        }
    }

    @Test
    fun `the socket peer decides the source check and loopback always passes`() {
        withServer(RemoteAccess.Config(allowedIps = listOf("192.0.2.10"))) { port ->
            val r =
                raw(
                    port,
                    "$call\r\nHost: 127.0.0.1:$port\r\nX-Forwarded-For: 198.51.100.1\r\n" +
                        "Content-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
            assertEquals(200, status(r), r)
        }
    }
}
