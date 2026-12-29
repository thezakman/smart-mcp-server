package net.portswigger.mcp

import net.portswigger.mcp.config.McpConfig
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Ports for servers started by tests. Test JVMs run in parallel, and probing port 0 lets another process claim the
 * same port before the server binds it. Each JVM uses its own block below the operating system's ephemeral range.
 */
internal object TestPorts {
    private const val BLOCK_SIZE = 100
    private val base = 20_000 + (ProcessHandle.current().pid() % 120).toInt() * BLOCK_SIZE
    private val next = AtomicInteger()

    fun available(): Int = generateSequence { base + next.getAndIncrement() % BLOCK_SIZE }
        .take(BLOCK_SIZE)
        .first { port ->
            runCatching { ServerSocket(port, 1, InetAddress.getByName("127.0.0.1")).close() }.isSuccess
        }
}

/** Waits for the server thread and reports the original startup failure instead of a generic timeout. */
internal fun ServerManager.startAndAwait(config: McpConfig) {
    val started = CompletableFuture<Unit>()
    start(config) { state ->
        when (state) {
            ServerState.Running -> started.complete(Unit)
            is ServerState.Failed -> started.completeExceptionally(state.exception)
            else -> Unit
        }
    }
    started.get(20, TimeUnit.SECONDS)
}
