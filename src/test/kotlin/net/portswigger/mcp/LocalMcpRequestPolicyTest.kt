package net.portswigger.mcp

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class LocalMcpRequestPolicyTest {
    @Test
    fun `explicit bind host is accepted without allowing arbitrary hosts`() {
        val allowed = LocalMcpRequestPolicy.allowedHosts("burp.lab.invalid")
        assertTrue(LocalMcpRequestPolicy.validHost("burp.lab.invalid:9876", 9876, allowed))
        assertTrue(LocalMcpRequestPolicy.validOrigin("http://burp.lab.invalid:9876", 9876, allowed))
        assertTrue(LocalMcpRequestPolicy.validHost("127.0.0.1:9876", 9876, allowed))
        assertFalse(LocalMcpRequestPolicy.validHost("other.lab.invalid:9876", 9876, allowed))
        assertFalse(LocalMcpRequestPolicy.validHost("burp.lab.invalid:9877", 9876, allowed))
        val ip = LocalMcpRequestPolicy.allowedHosts("192.0.2.10")
        assertTrue(LocalMcpRequestPolicy.validHost("192.0.2.10:9876", 9876, ip))
        assertEquals(setOf("localhost", "127.0.0.1"), LocalMcpRequestPolicy.allowedHosts("0.0.0.0"))
    }

    @Test
    fun `host requires an exact local authority and matching effective port`() {
        for (host in listOf("localhost:9876", "127.0.0.1:9876", "LOCALHOST:9876")) {
            assertTrue(LocalMcpRequestPolicy.validHost(host, 9876), host)
        }
        for (host in listOf("localhost", "localhost:", "localhost:nope", "localhost:9876:12",
            "localhost:9877", "localhost:65536", "localhost:0009876", "localhost:9876/path",
            "localhost.evil:9876", "user@localhost:9876", " localhost:9876", "localhost:9876\n")) {
            assertFalse(LocalMcpRequestPolicy.validHost(host, 9876), host)
        }
        assertTrue(LocalMcpRequestPolicy.validHost("localhost", 80))
    }

    @Test
    fun `origin and referer must belong to the configured local HTTP endpoint`() {
        assertTrue(LocalMcpRequestPolicy.validOrigin("http://localhost:9876", 9876))
        assertTrue(LocalMcpRequestPolicy.validReferer("http://127.0.0.1:9876/path?query=value", 9876))
        for (value in listOf("null", "https://localhost:9876", "http://localhost:9877",
            "http://user@localhost:9876", "http://localhost:9876#fragment", "http://evil.invalid:9876")) {
            assertFalse(LocalMcpRequestPolicy.validOrigin(value, 9876), value)
            assertFalse(LocalMcpRequestPolicy.validReferer(value, 9876), value)
        }
        assertFalse(LocalMcpRequestPolicy.validOrigin("http://localhost:9876/path", 9876))
        assertFalse(LocalMcpRequestPolicy.validOrigin("http://localhost:9876?query=value", 9876))
    }
}
