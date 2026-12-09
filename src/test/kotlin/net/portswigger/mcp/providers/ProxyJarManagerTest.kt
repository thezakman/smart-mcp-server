package net.portswigger.mcp.providers

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import java.security.MessageDigest

class ProxyJarManagerTest {
    @TempDir lateinit var directory: Path

    @Test
    fun `cached artifact must match bytes even when its version marker is unchanged`() {
        val bytes = "fixture jar bytes".toByteArray()
        val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        val jar = directory.resolve("mcp-proxy-all.jar")
        Files.writeString(directory.resolve("mcp-proxy-all.jar.version"), hash)
        assertFalse(proxyJarMatches(jar, hash))
        Files.write(jar, bytes)
        assertTrue(proxyJarMatches(jar, hash))
        Files.writeString(jar, "truncated")
        assertFalse(proxyJarMatches(jar, hash))
        assertFalse(proxyJarMatches(directory, hash))
    }
}
