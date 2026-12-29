package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.organizer.OrganizerItem
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import burp.api.montoya.scanner.audit.issues.AuditIssue
import net.portswigger.mcp.schema.ToolField
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.PAUSED
import burp.api.montoya.burpsuite.TaskExecutionEngine.TaskExecutionEngineState.RUNNING
import burp.api.montoya.collaborator.InteractionFilter
import burp.api.montoya.collaborator.CollaboratorClient
import burp.api.montoya.core.BurpSuiteEdition
import burp.api.montoya.http.HttpMode
import burp.api.montoya.http.HttpService
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.*
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.config.ToolProfile
import net.portswigger.mcp.schema.encodeHistoryItem
import net.portswigger.mcp.schema.toSerializableForm
import net.portswigger.mcp.security.DataAccessSecurity
import net.portswigger.mcp.security.DataAccessType
import net.portswigger.mcp.security.HttpRequestSecurity
import net.portswigger.mcp.security.filterConfigCredentials
import java.awt.KeyboardFocusManager
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.regex.Pattern
import javax.swing.JTextArea
import javax.swing.SwingUtilities

private suspend fun checkDataAccessOrDeny(
    accessType: DataAccessType, config: McpConfig, api: MontoyaApi, logMessage: String
): Boolean {
    val allowed = DataAccessSecurity.checkDataAccessPermission(accessType, config)
    if (!allowed) {
        api.logging().logToOutput("MCP $logMessage access denied")
        return false
    }
    api.logging().logToOutput("MCP $logMessage access granted")
    return true
}

private fun buildHttp2HeaderList(
    pseudoHeaders: Map<String, String>, headers: Map<String, String>
): List<HttpHeader> {
    val orderedPseudoHeaderNames = listOf(":scheme", ":method", ":path", ":authority")

    val fixedPseudoHeaders = LinkedHashMap<String, String>().apply {
        orderedPseudoHeaderNames.forEach { name ->
            val value = pseudoHeaders[name.removePrefix(":")] ?: pseudoHeaders[name]
            if (value != null) {
                put(name, value)
            }
        }

        pseudoHeaders.forEach { (key, value) ->
            val properKey = if (key.startsWith(":")) key else ":$key"
            if (!containsKey(properKey)) {
                put(properKey, value)
            }
        }
    }

    return (fixedPseudoHeaders + headers).map { HttpHeader.httpHeader(it.key.lowercase(), it.value) }
}

/**
 * Normalizes HTTP request line endings from MCP clients.
 *
 * MCP clients (e.g. Claude Code) often emit `\r\n` as the 4-character literal
 * sequence backslash-r-backslash-n in JSON tool parameters rather than actual
 * CR (0x0D) + LF (0x0A) bytes. The resulting text parses as a single line,
 * which strict servers (e.g. Apache-Coyote) reject with 400 Bad Request and
 * which Burp/Montoya may "repair" by injecting headers after the body
 * separator.
 *
 * Normalization is applied only to the request prelude (request line and
 * headers, up to and including the first blank line). The body is preserved
 * verbatim so that legitimate escape sequences in bodies — e.g. `\n` inside a
 * JSON string literal — and binary payloads remain byte-exact. If no blank
 * line is present, the entire content is treated as prelude.
 */
internal fun normalizeHttpContent(content: String): String {
    val preludeEnd = findPreludeEnd(content) ?: return normalizePrelude(content)
    return normalizePrelude(content.substring(0, preludeEnd)) + content.substring(preludeEnd)
}

/** Applies [normalizeHttpContent] unless the caller deliberately controls the message framing. */
internal fun prepareHttp1Content(content: String, normalizeLineEndings: Boolean): String =
    if (normalizeLineEndings) normalizeHttpContent(content) else content

private val BLANK_LINE_MARKERS = listOf(
    "\r\n\r\n",         // actual CRLF blank line
    "\n\n",              // actual LF blank line
    "\n\r\n",            // LF header ending followed by a CRLF blank line
    "\\r\\n\\r\\n",     // literal CRLF blank line
    "\\n\\n",            // literal LF blank line
)

private fun findPreludeEnd(content: String): Int? {
    var bestStart = -1
    var bestLen = 0
    for (marker in BLANK_LINE_MARKERS) {
        val idx = content.indexOf(marker)
        if (idx >= 0 && (bestStart < 0 || idx < bestStart)) {
            bestStart = idx
            bestLen = marker.length
        }
    }
    return if (bestStart < 0) null else bestStart + bestLen
}

private fun normalizePrelude(prelude: String): String = prelude
    .replace("\\r\\n", "\n")   // Literal \r\n escape sequences → LF
    .replace("\\n", "\n")      // Remaining literal \n → LF
    .replace("\\r", "")        // Remaining literal \r → remove
    .replace("\r", "")          // Actual CR → remove
    .replace("\n", "\r\n")      // All LF → proper CRLF

fun Server.registerTools(
    api: MontoyaApi,
    config: McpConfig,
    collaboratorSession: Lazy<CollaboratorClient> = lazy { api.collaborator().createClient() }
) {
    ToolAuditLog.configureDetailedLogging { config.detailedLogging }
    val fullCatalog = config.toolProfile == ToolProfile.FULL
    val readOnlyCatalog = config.toolProfile == ToolProfile.READ_ONLY
    registerEvidenceCaptureGuide()
    registerSmartHistoryTools(api, config)
    registerHistoryTriageTools(api, config)
    registerFilteredHistoryTools(
        api,
        config,
        includeLegacyHttpSearch = true,
        readOnlyMode = readOnlyCatalog
    )
    registerAdvancedTools(api, config, readOnlyMode = readOnlyCatalog)
    registerWebSocketTools(api, config, readOnlyMode = readOnlyCatalog)
    if (!readOnlyCatalog) registerUiNavigationTools(api, config)

    if (!readOnlyCatalog) mcpTool<SendHttp1Request>("Issues an HTTP/1.1 request and returns the response. Set normalizeLineEndings=false to pass the supplied text unchanged to Montoya; Burp may still transform it on the wire.", BURP_GATED_TOOL) {
        val fixedContent = prepareHttp1Content(content, normalizeLineEndings)
        val allowed = runBlocking {
            HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, fixedContent, api)
        }
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/1.1 request: $targetHostname:$targetPort")

        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        val response = OutboundRequestGate.withPermit { api.http().sendRequest(request) }
        val responseMessage = runCatching { response?.response() }.getOrNull()
        val responseText = responseMessage?.toString().orEmpty()
        val captured = TrafficStore.recordMcp(
            request,
            responseMessage,
            responseText
        )
        directExchangeResult(captured, maxMessageChars)
    }

    if (!readOnlyCatalog) mcpTool<SendHttp2Request>("Issues an HTTP/2 request and returns the response. Do NOT pass headers to the body parameter.", BURP_GATED_TOOL) {
        val http2RequestDisplay = buildString {
            pseudoHeaders.forEach { (key, value) ->
                val headerName = if (key.startsWith(":")) key else ":$key"
                appendLine("$headerName: $value")
            }
            headers.forEach { (key, value) ->
                appendLine("$key: $value")
            }
            if (requestBody.isNotBlank()) {
                appendLine()
                append(requestBody)
            }
        }

        val allowed = runBlocking {
            HttpRequestSecurity.checkHttpRequestPermission(targetHostname, targetPort, config, http2RequestDisplay, api)
        }
        if (!allowed) {
            api.logging().logToOutput("MCP HTTP request denied: $targetHostname:$targetPort")
            return@mcpTool "Send HTTP request denied by Burp Suite"
        }

        api.logging().logToOutput("MCP HTTP/2 request: $targetHostname:$targetPort")

        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)

        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        val response = OutboundRequestGate.withPermit { api.http().sendRequest(request, HttpMode.HTTP_2) }
        val responseMessage = runCatching { response?.response() }.getOrNull()
        val responseText = responseMessage?.toString().orEmpty()
        val captured = TrafficStore.recordMcp(
            request,
            responseMessage,
            responseText
        )
        directExchangeResult(captured, maxMessageChars)
    }

    if (fullCatalog) mcpUnitTool<CreateRepeaterTab>("Creates an HTTP/1.1 Repeater tab with the specified raw HTTP request and optional tab name. Make sure to use carriage returns appropriately. Prefer create_repeater_tab_http2 for modern web targets that speak HTTP/2.") {
        val fixedContent = prepareHttp1Content(content, normalizeLineEndings)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.repeater().sendToRepeater(request, tabName)
        TrafficStore.registerRepeaterTab(request, tabName)
    }

    if (fullCatalog) mcpUnitTool<CreateRepeaterTabHttp2>("Creates an HTTP/2 Repeater tab with the specified HTTP/2 request and optional tab name. Use this by default for modern web targets. Do NOT pass headers to the body parameter.") {
        val headerList = buildHttp2HeaderList(pseudoHeaders, headers)
        val request = HttpRequest.http2Request(toMontoyaService(), headerList, requestBody)
        api.repeater().sendToRepeater(request, tabName)
        TrafficStore.registerRepeaterTab(request, tabName)
    }

    if (fullCatalog) mcpUnitTool<SendToIntruder>("Sends an HTTP request to Intruder with the specified HTTP request and optional tab name. Make sure to use carriage returns appropriately.") {
        val fixedContent = prepareHttp1Content(content, normalizeLineEndings)
        val request = HttpRequest.httpRequest(toMontoyaService(), fixedContent)
        api.intruder().sendToIntruder(request, tabName)
    }

    if (fullCatalog) mcpTool<UrlEncode>("URL encodes the input string") {
        api.utilities().urlUtils().encode(content)
    }

    if (fullCatalog) mcpTool<UrlDecode>("URL decodes the input string") {
        api.utilities().urlUtils().decode(content)
    }

    if (fullCatalog) mcpTool<Base64Encode>("Base64 encodes the input string") {
        api.utilities().base64Utils().encodeToString(content)
    }

    if (fullCatalog) mcpTool<Base64Decode>("Base64 decodes the input string") {
        api.utilities().base64Utils().decode(content).toString()
    }

    if (fullCatalog) mcpTool<GenerateRandomString>("Generates a random string of specified length and character set") {
        api.utilities().randomUtils().randomString(length, characterSet)
    }

    mcpTool(
        "output_project_options",
        "Outputs current project-level configuration in JSON format. You can use this to determine the schema for available config options.",
        READ_ONLY_TOOL
    ) {
        val json = api.burpSuite().exportProjectOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    mcpTool(
        "output_user_options",
        "Outputs current user-level configuration in JSON format. You can use this to determine the schema for available config options.",
        READ_ONLY_TOOL
    ) {
        val json = api.burpSuite().exportUserOptionsAsJson()
        if (config.filterConfigCredentials) {
            filterConfigCredentials(json)
        } else {
            json
        }
    }

    if (!readOnlyCatalog) {
        val toolingDisabledMessage =
            "User has disabled configuration editing. They can enable it in the MCP tab in Burp by selecting 'Enable tools that can edit your config'"
        mcpTool<SetProjectOptions>("Sets project-level configuration in JSON format. This will be merged with existing configuration. Export it first to confirm the schema. The JSON must have a top-level 'project_options' object.", BURP_GATED_TOOL) {
            if (config.configEditingTooling) {
                api.logging().logToOutput(if (config.detailedLogging)
                    "Applying project-level configuration: " + json.take(16_000) +
                        if (json.length > 16_000) "... (truncated)" else ""
                else "Applying project-level configuration")
                api.burpSuite().importProjectOptionsFromJson(json)
                "Project configuration has been applied"
            } else {
                toolingDisabledMessage
            }
        }
        mcpTool<SetUserOptions>("Sets user-level configuration in JSON format. This will be merged with existing configuration. Export it first to confirm the schema. The JSON must have a top-level 'user_options' object.", BURP_GATED_TOOL) {
            if (config.configEditingTooling) {
                api.logging().logToOutput(if (config.detailedLogging)
                    "Applying user-level configuration: " + json.take(16_000) +
                        if (json.length > 16_000) "... (truncated)" else ""
                else "Applying user-level configuration")
                api.burpSuite().importUserOptionsFromJson(json)
                "User configuration has been applied"
            } else {
                toolingDisabledMessage
            }
        }
    }

    if (api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL) {
        mcpPaginatedTool<GetScannerIssues, AuditIssue>(
            "Displays scanner issues. count=1..100; offset must be non-negative.",
            mapper = { Json.encodeToString(it.toSerializableForm()) }
        ) { api.siteMap().issues() }

        val collaboratorClient by collaboratorSession

        if (!readOnlyCatalog) mcpTool<GenerateCollaboratorPayload>(
            "Generates a Burp Collaborator payload URL for out-of-band (OOB) testing. " +
            "Inject this payload into requests to detect server-side interactions (DNS lookups, HTTP requests, SMTP). " +
            "Optional origin fields pre-link captured evidence; later MCP, Repeater or Intruder requests containing " +
            "the payload are linked automatically with their exchange ID and Trace ID. Use get_collaborator_interactions " +
            "with the returned payloadId to check for correlated interactions.",
            behavior = OPEN_WORLD_MUTATION_TOOL
        ) {
            api.logging().logToOutput("MCP generating Collaborator payload${customData?.let { " with custom data" } ?: ""}")

            val payload = if (customData != null) {
                collaboratorClient.generatePayload(customData)
            } else {
                collaboratorClient.generatePayload()
            }

            val server = collaboratorClient.server()
            val payloadId = payload.id().toString()
            val correlation = CollaboratorCorrelationStore.register(
                payloadId = payloadId,
                payload = payload.toString(),
                customData = customData,
                originSource = originSource,
                originId = originId,
                originExchangeId = originExchangeId,
                traceId = traceId
            )
            buildJsonObject {
                put("payload", payload.toString())
                put("payloadId", payloadId)
                put("collaboratorServer", server.address())
                put("correlation", Json.encodeToJsonElement(correlation))
            }.toString()
        }

        mcpTool<GetCollaboratorInteractions>(
            "Polls Burp Collaborator for out-of-band interactions (DNS, HTTP, SMTP). " +
            "Optionally filter by payloadId from generate_collaborator_payload. " +
            "Returns interaction details plus the originating exchange and Trace ID when correlated. The MCP client survives server stop/start until extension unload; it does not include other Collaborator clients.",
            behavior = OPEN_WORLD_READ_TOOL
        ) {
            api.logging().logToOutput("MCP polling Collaborator interactions${payloadId?.let { " for payload: $it" } ?: ""}")

            val interactions = if (payloadId != null) {
                collaboratorClient.getInteractions(InteractionFilter.interactionIdFilter(payloadId))
            } else {
                collaboratorClient.getAllInteractions()
            }

            if (interactions.isEmpty()) {
                "No interactions detected"
            } else {
                buildJsonArray {
                    interactions.forEach { interaction ->
                        val details = interaction.toSerializableForm()
                        val serialized = Json.encodeToJsonElement(details)
                        add(CollaboratorCorrelationStore.correlatedInteraction(
                            interaction = serialized,
                            requestedPayloadId = payloadId,
                            interactionId = details.id,
                            customData = details.customData
                        ))
                    }
                }.toString()
            }
        }
    }

    if (fullCatalog) mcpPaginatedTool<GetProxyHttpHistory, ProxyHttpRequestResponse>(
        "Displays items within the proxy HTTP history. count=1..100; offset must be non-negative.",
        mapper = { encodeHistoryItem(it.toSerializableForm()) }
    ) {
        val allowed = runBlocking {
            checkDataAccessOrDeny(DataAccessType.HTTP_HISTORY, config, api, "HTTP history")
        }
        check(allowed) { "HTTP history access denied by Burp Suite" }
        api.proxy().history()
    }

    if (fullCatalog) mcpPaginatedTool<GetOrganizerItems, OrganizerItem>(
        "Displays items within the Organizer tab. count=1..100; offset must be non-negative.",
        mapper = { encodeHistoryItem(it.toSerializableForm()) }
    ) {
        val allowed = runBlocking {
            checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        }
        check(allowed) { "Organizer access denied by Burp Suite" }
        api.organizer().items()
    }

    if (fullCatalog) mcpPaginatedTool<GetOrganizerItemsRegex, OrganizerItem>(
        "Displays items matching a specified regex within the Organizer tab. count=1..100; offset must be non-negative.",
        mapper = { encodeHistoryItem(it.toSerializableForm()) }
    ) {
        val allowed = runBlocking {
            checkDataAccessOrDeny(DataAccessType.ORGANIZER, config, api, "Organizer")
        }
        check(allowed) { "Organizer access denied by Burp Suite" }

        val compiledRegex = Pattern.compile(regex)
        api.organizer().items { it.contains(compiledRegex) }
    }

    if (fullCatalog) mcpTool<SetTaskExecutionEngineState>("Sets the state of Burp's task execution engine (paused or unpaused)") {
        api.burpSuite().taskExecutionEngine().state = if (running) RUNNING else PAUSED

        "Task execution engine is now ${if (running) "running" else "paused"}"
    }

    if (fullCatalog) mcpTool<SetProxyInterceptState>("Enables or disables Burp Proxy Intercept") {
        if (intercepting) {
            api.proxy().enableIntercept()
        } else {
            api.proxy().disableIntercept()
        }

        "Intercept has been ${if (intercepting) "enabled" else "disabled"}"
    }

    if (fullCatalog) mcpTool("get_active_editor_contents", "Outputs the contents of the user's active message editor") {
        onSwingThread { getActiveEditor(api)?.text } ?: "<No active editor>"
    }

    if (fullCatalog) mcpTool<SetActiveEditorContents>("Sets the content of the user's active message editor") {
        onSwingThread {
            val editor = getActiveEditor(api)
            when {
                editor == null -> "<No active editor>"
                !editor.isEditable -> "<Current editor is not editable>"
                else -> {
                    editor.text = text
                    "Editor text has been set"
                }
            }
        }
    }
}

/** Swing components may only be read or changed on the event thread. A timed-out action never runs later. */
private fun <T> onSwingThread(action: () -> T): T {
    val task = FutureTask(action)
    SwingUtilities.invokeLater(task)
    return try {
        task.get(5, TimeUnit.SECONDS)
    } catch (error: ExecutionException) {
        throw error.cause ?: error
    } catch (_: TimeoutException) {
        task.cancel(false)
        error("Burp's UI did not respond within 5 seconds; inspect the editor before retrying")
    }
}

fun getActiveEditor(api: MontoyaApi): JTextArea? {
    val frame = api.userInterface().swingUtils().suiteFrame()

    val focusManager = KeyboardFocusManager.getCurrentKeyboardFocusManager()
    val permanentFocusOwner = focusManager.permanentFocusOwner

    val isInBurpWindow = generateSequence(permanentFocusOwner) { it.parent }.any { it == frame }

    return if (isInBurpWindow && permanentFocusOwner is JTextArea) {
        permanentFocusOwner
    } else {
        null
    }
}

interface HttpServiceParams {
    val targetHostname: String
    val targetPort: Int
    val usesHttps: Boolean

    fun toMontoyaService(): HttpService = HttpService.httpService(targetHostname, targetPort, usesHttps)
}

@Serializable
data class SendHttp1Request(
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    val maxMessageChars: Int = 20_000,
    @ToolField("Normalize request-line/header line endings (default true). False passes the input unchanged to Montoya; this is not a wire-byte guarantee.")
    val normalizeLineEndings: Boolean = true
) : HttpServiceParams

@Serializable
data class SendHttp2Request(
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    val maxMessageChars: Int = 20_000
) : HttpServiceParams

@Serializable
data class CreateRepeaterTab(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    @ToolField("Normalize request-line/header line endings (default true). False passes the input unchanged to Montoya; this is not a wire-byte guarantee.")
    val normalizeLineEndings: Boolean = true
) : HttpServiceParams

@Serializable
data class CreateRepeaterTabHttp2(
    val tabName: String?,
    val pseudoHeaders: Map<String, String>,
    val headers: Map<String, String>,
    val requestBody: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean
) : HttpServiceParams

@Serializable
data class SendToIntruder(
    val tabName: String?,
    val content: String,
    override val targetHostname: String,
    override val targetPort: Int,
    override val usesHttps: Boolean,
    @ToolField("Normalize request-line/header line endings (default true). False passes the input unchanged to Montoya; this is not a wire-byte guarantee.")
    val normalizeLineEndings: Boolean = true
) : HttpServiceParams

@Serializable
data class UrlEncode(val content: String)

@Serializable
data class UrlDecode(val content: String)

@Serializable
data class Base64Encode(val content: String)

@Serializable
data class Base64Decode(val content: String)

@Serializable
data class GenerateRandomString(val length: Int, val characterSet: String)

@Serializable
data class SetProjectOptions(val json: String)

@Serializable
data class SetUserOptions(val json: String)

@Serializable
data class SetTaskExecutionEngineState(val running: Boolean)

@Serializable
data class SetProxyInterceptState(val intercepting: Boolean)

@Serializable
data class SetActiveEditorContents(val text: String)

@Serializable
data class GetScannerIssues(
    @ToolField("Page size.", minimum = 1, maximum = 100)
    override val count: Int,
    @ToolField("Number of items to skip.", minimum = 0)
    override val offset: Int
) : Paginated

@Serializable
data class GetProxyHttpHistory(
    @ToolField("Page size.", minimum = 1, maximum = 100)
    override val count: Int,
    @ToolField("Number of items to skip.", minimum = 0)
    override val offset: Int
) : Paginated

@Serializable
data class GetOrganizerItems(
    @ToolField("Page size.", minimum = 1, maximum = 100)
    override val count: Int,
    @ToolField("Number of items to skip.", minimum = 0)
    override val offset: Int
) : Paginated

@Serializable
data class GetOrganizerItemsRegex(
    val regex: String,
    @ToolField("Page size.", minimum = 1, maximum = 100)
    override val count: Int,
    @ToolField("Number of items to skip.", minimum = 0)
    override val offset: Int
) : Paginated

@Serializable
data class GenerateCollaboratorPayload(
    val customData: String? = null,
    val originSource: String? = null,
    val originId: Int? = null,
    val originExchangeId: String? = null,
    val traceId: String? = null
)

@Serializable
data class GetCollaboratorInteractions(
    val payloadId: String? = null
)
