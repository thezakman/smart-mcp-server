package net.portswigger.mcp

import burp.api.montoya.MontoyaApi
import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.cors.routing.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.routing
import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.Implementation
import io.modelcontextprotocol.kotlin.sdk.types.ServerCapabilities
import io.modelcontextprotocol.kotlin.sdk.server.ServerOptions
import io.modelcontextprotocol.kotlin.sdk.server.mcp
import io.modelcontextprotocol.kotlin.sdk.server.mcpStreamableHttp
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.tools.SERVER_INSTRUCTIONS
import net.portswigger.mcp.tools.TrafficStore
import net.portswigger.mcp.tools.WebSocketSessionStore
import net.portswigger.mcp.tools.HistoryMetadataIndex
import net.portswigger.mcp.tools.OutboundRequestGate
import net.portswigger.mcp.tools.registerHistoryResources
import net.portswigger.mcp.tools.registerTools
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.Future

class KtorServerManager(private val api: MontoyaApi) : ServerManager {

    private var server: EmbeddedServer<*, *>? = null
    private val collaboratorSession = lazy { api.collaborator().createClient() }
    private val executor: ExecutorService = Executors.newSingleThreadExecutor()
    @Volatile private var shuttingDown = false
    private var shutdownTask: Future<*>? = null

    private fun submit(onAccepted: () -> Unit, action: () -> Unit) = synchronized(executor) {
        check(!shuttingDown) { "MCP server manager has been shut down" }
        onAccepted()
        executor.submit(action)
    }

    override fun start(config: McpConfig, callback: (ServerState) -> Unit) {
        submit({ publish(ServerState.Starting, callback) }) {
            try {
                if (shuttingDown) return@submit
                server?.stop(1000, 5000)
                server = null
                WebSocketSessionStore.closeAll()

                val listenHost = config.host
                val listenPort = config.port
                val endpointHosts = LocalMcpRequestPolicy.allowedHosts(listenHost)
                val mcpServer = Server(
                    serverInfo = Implementation(
                        "burp-suite",
                        KtorServerManager::class.java.`package`.implementationVersion ?: "development"
                    ), options = ServerOptions(
                        capabilities = ServerCapabilities(
                            tools = ServerCapabilities.Tools(listChanged = false),
                            resources = ServerCapabilities.Resources(listChanged = false, subscribe = false)
                        )
                    ), instructions = SERVER_INSTRUCTIONS
                )

                OutboundRequestGate.configure(config.maxConcurrentRequests)
                val warmupStarted = System.nanoTime()
                val existingHistory = runCatching { api.proxy().history() }.getOrNull().orEmpty()
                if (shuttingDown) return@submit
                val indexedEntries = HistoryMetadataIndex.refresh(existingHistory).size
                val warmupMillis = (System.nanoTime() - warmupStarted) / 1_000_000
                api.logging().logToOutput(
                    "Indexed $indexedEntries existing Proxy history entries in ${warmupMillis}ms"
                )

                mcpServer.registerTools(api, config, collaboratorSession)
                mcpServer.registerHistoryResources(api, config)
                RuntimeDiagnostics.updateCatalog(
                    count = mcpServer.tools.size,
                    schemaChars = mcpServer.tools.values.sumOf { Json.encodeToString(it.tool).length }
                )

                server = embeddedServer(Netty, port = listenPort, host = listenHost) {
                    install(CORS) {
                        endpointHosts.forEach { allowHost("$it:$listenPort") }

                        allowMethod(HttpMethod.Get)
                        allowMethod(HttpMethod.Post)
                        allowMethod(HttpMethod.Delete)

                        allowHeader(HttpHeaders.ContentType)
                        allowHeader(HttpHeaders.Accept)
                        allowHeader("Last-Event-ID")
                        allowHeader("Mcp-Session-Id")
                        allowHeader("MCP-Protocol-Version")

                        allowCredentials = false
                        allowNonSimpleContentTypes = true
                        maxAgeInSeconds = 3600
                    }

                    intercept(ApplicationCallPipeline.Call) {
                        val origin = call.request.header("Origin")
                        val host = call.request.header("Host")
                        val referer = call.request.header("Referer")
                        val userAgent = call.request.header("User-Agent")

                        if (origin != null && !LocalMcpRequestPolicy.validOrigin(origin, listenPort, endpointHosts)) {
                            api.logging().logToOutput("Blocked DNS rebinding attack from origin: $origin")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        } else if (isBrowserRequest(userAgent)) {
                            api.logging().logToOutput("Blocked browser request")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        if (host != null && !LocalMcpRequestPolicy.validHost(host, listenPort, endpointHosts)) {
                            api.logging().logToOutput("Blocked DNS rebinding attack from host: $host")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        if (referer != null && !LocalMcpRequestPolicy.validReferer(referer, listenPort, endpointHosts)) {
                            api.logging().logToOutput("Blocked suspicious request from referer: $referer")
                            call.respond(HttpStatusCode.Forbidden)
                            return@intercept
                        }

                        call.response.header("X-Frame-Options", "DENY")
                        call.response.header("X-Content-Type-Options", "nosniff")
                        call.response.header("Referrer-Policy", "same-origin")
                        call.response.header("Content-Security-Policy", "default-src 'none'")
                    }

                    mcpStreamableHttp(
                        path = "/mcp",
                        enableDnsRebindingProtection = true,
                        allowedHosts = endpointHosts.map { "$it:$listenPort" },
                        allowedOrigins = endpointHosts.map { "http://$it:$listenPort" }
                    ) {
                        mcpServer
                    }
                    routing {
                        mcp {
                            mcpServer
                        }
                    }
                }
                // Retain the engine before starting so a partial startup can be cleaned up on failure.
                server!!.start(wait = false)

                api.logging().logToOutput("Started MCP server on $listenHost:$listenPort")
                publish(ServerState.Running, callback)

            } catch (e: Exception) {
                val failedServer = server
                server = null
                try {
                    failedServer?.stop(0, 1000)
                } catch (cleanupError: Exception) {
                    e.addSuppressed(cleanupError)
                }
                TrafficStore.shutdown()
                WebSocketSessionStore.closeAll()
                HistoryMetadataIndex.clear()
                api.logging().logToError(e)
                publish(ServerState.Failed(e), callback)
            }
        }
    }

    override fun stop(callback: (ServerState) -> Unit) {
        submit({ publish(ServerState.Stopping, callback) }) {
            try {
                server?.stop(1000, 5000)
                server = null
                TrafficStore.shutdown()
                WebSocketSessionStore.closeAll()
                HistoryMetadataIndex.clear()
                api.logging().logToOutput("Stopped MCP server")
                publish(ServerState.Stopped, callback)
            } catch (e: Exception) {
                api.logging().logToError(e)
                publish(ServerState.Failed(e), callback)
            }
        }
    }

    override fun shutdown() {
        val task = synchronized(executor) {
            shutdownTask ?: run {
                shuttingDown = true
                executor.submit {
                    try {
                        server?.stop(1000, 5000)
                    } finally {
                        server = null
                        try {
                            TrafficStore.shutdown()
                        } finally {
                            WebSocketSessionStore.closeAll()
                            HistoryMetadataIndex.clear()
                        }
                    }
                    RuntimeDiagnostics.update(ServerState.Stopped)
                }.also {
                    shutdownTask = it
                    executor.shutdown()
                }
            }
        }
        // Shutdown is ordered after accepted start/stop tasks, so startup cannot revive
        // an unloaded extension. A timeout does not cancel the queued cleanup.
        try {
            task.get(10, TimeUnit.SECONDS)
        } catch (error: InterruptedException) {
            Thread.currentThread().interrupt()
            throw error
        }
    }

    private fun publish(state: ServerState, callback: (ServerState) -> Unit) {
        RuntimeDiagnostics.update(state)
        callback(state)
    }

    private fun isBrowserRequest(userAgent: String?): Boolean {
        if (userAgent == null) return false

        val userAgentLower = userAgent.lowercase()
        val browserIndicators = listOf(
            "mozilla/", "chrome/", "safari/", "webkit/", "gecko/", "firefox/", "edge/", "opera/", "browser"
        )

        return browserIndicators.any { userAgentLower.contains(it) }
    }

}
