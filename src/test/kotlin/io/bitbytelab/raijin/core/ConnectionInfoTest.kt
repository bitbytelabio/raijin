package io.bitbytelab.raijin.core

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The CLI reaches the listeners over /api/v1; no credentials on loopback. */
class ConnectionInfoTest {

    @Test
    fun `the api url is the tool API path on each listener`() {
        assertEquals("http://127.0.0.1:9876/api/v1", ConnectionInfo.primaryApiUrl)
        assertEquals("http://127.0.0.1:9877/api/v1", ConnectionInfo.secondaryApiUrl)
    }

    @Test
    fun `the remote config names the listener and, only when required, the token variable`() {
        assertEquals(
            "[remote]\nurl = \"http://127.0.0.1:9876\"\n",
            ConnectionInfo.remoteConfigToml(),
        )
        assertEquals(
            "[remote]\nurl = \"http://192.168.1.8:9877\"\ntoken_env = \"RAIJIN_TOKEN\"\n",
            ConnectionInfo.remoteConfigToml(
                port = 9877,
                host = "192.168.1.8",
                tokenRequired = true,
            ),
        )
    }

    @Test
    fun `the token export is shell-quoted`() {
        assertEquals("export RAIJIN_TOKEN='abc'", ConnectionInfo.tokenExport("abc"))
        assertEquals("export RAIJIN_TOKEN='a'\\''b'", ConnectionInfo.tokenExport("a'b"))
    }

    @Test
    fun `IPv6 hosts are bracketed in every URL`() {
        assertEquals("http://[::1]:9876/api/v1", ConnectionInfo.apiUrl(9876, "::1"))
        assertTrue(ConnectionInfo.remoteConfigToml(host = "::1").contains("http://[::1]:9876"))
    }

    @Test
    fun `the dashboard link with a token carries it once, URL-encoded`() {
        assertEquals("http://127.0.0.1:9878", ConnectionInfo.dashboardUrlForHost())
        assertEquals(
            "http://10.0.0.5:9878/?token=a%2Bb%2Fc%3D",
            ConnectionInfo.dashboardUrlForHost("10.0.0.5", token = "a+b/c="),
        )
    }

    @Test
    fun `published endpoints drive the displayed ports`() {
        try {
            ConnectionInfo.publish(ConnectionInfo.Endpoints("10.0.0.5", 19876, 19877, 19878))
            assertEquals(
                "http://10.0.0.5:19876/api/v1",
                ConnectionInfo.primaryApiUrlForHost("10.0.0.5"),
            )
            assertEquals("http://127.0.0.1:19877/api/v1", ConnectionInfo.secondaryApiUrl)
            assertEquals("http://10.0.0.5:19878", ConnectionInfo.dashboardUrlForHost("10.0.0.5"))
            assertTrue(ConnectionInfo.remoteConfigToml().contains(":19876\""))
        } finally {
            ConnectionInfo.publish(ConnectionInfo.Endpoints())
        }
    }
}
