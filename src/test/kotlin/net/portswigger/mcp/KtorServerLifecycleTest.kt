package net.portswigger.mcp

import burp.api.montoya.MontoyaApi
import io.mockk.*
import net.portswigger.mcp.config.McpConfig
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class KtorServerLifecycleTest {
    @Test
    fun `shutdown waits for accepted startup and prevents later revival`() {
        val api = mockk<MontoyaApi>(relaxed = true)
        val config = mockk<McpConfig>(relaxed = true)
        every { config.maxConcurrentRequests } returns 2
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        every { api.proxy().history() } answers {
            entered.countDown()
            check(release.await(5, TimeUnit.SECONDS))
            emptyList()
        }
        val manager = KtorServerManager(api)
        val worker = Executors.newSingleThreadExecutor()
        try {
            manager.start(config) {}
            assertTrue(entered.await(3, TimeUnit.SECONDS))
            val shutdownStarted = CountDownLatch(1)
            val shutdown = worker.submit { shutdownStarted.countDown(); manager.shutdown() }
            assertTrue(shutdownStarted.await(1, TimeUnit.SECONDS))
            // Await actual admission closure rather than sleeping or relying on thread scheduling.
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            var rejected = false
            while (!rejected && System.nanoTime() < deadline) {
                try { manager.stop {} } catch (_: IllegalStateException) { rejected = true }
                Thread.yield()
            }
            assertTrue(rejected)
            assertFalse(shutdown.isDone, "shutdown must wait behind the accepted startup")
            release.countDown()
            shutdown.get(5, TimeUnit.SECONDS)
            verify(exactly = 0) { api.burpSuite() }
            assertThrows(IllegalStateException::class.java) { manager.start(config) {} }
            manager.shutdown()
        } finally {
            release.countDown()
            manager.shutdown()
            worker.shutdownNow()
        }
    }
}
