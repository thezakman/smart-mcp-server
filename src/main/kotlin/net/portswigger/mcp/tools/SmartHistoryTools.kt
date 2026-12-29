package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.core.HighlightColor
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import io.modelcontextprotocol.kotlin.sdk.server.Server
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.encodeToString
import net.portswigger.mcp.config.McpConfig
import net.portswigger.mcp.schema.ToolField
import net.portswigger.mcp.security.DataAccessSecurity
import net.portswigger.mcp.security.DataAccessType
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.Locale

private val DEFAULT_HISTORY_FIELDS = listOf(
    "id", "method", "host", "path", "statusCode", "mimeType", "requestBytes", "responseBytes", "color"
)
private val HISTORY_FIELDS = setOf(
    "id", "color", "method", "host", "path", "endpoint", "httpVersion", "statusCode", "mimeType",
    "requestBytes", "responseBytes", "parameterNames", "parameterNamesTruncated", "endpointTruncated",
    "responseStartMillis"
)
private val EXCHANGE_PARTS = setOf("SUMMARY", "REQUEST", "RESPONSE", "NOTES")
private val RANKED_SORTS = setOf("SLOWEST", "LARGEST_RESPONSE")
private val HISTORY_SORTS = setOf("NEWEST", "OLDEST") + RANKED_SORTS

internal fun Server.registerSmartHistoryTools(api: MontoyaApi, config: McpConfig) {
    fun requireAccess() {
        check(runBlocking { DataAccessSecurity.checkDataAccessPermission(DataAccessType.HTTP_HISTORY, config) }) {
            "HTTP history access denied by Burp Suite"
        }
    }

    mcpTool<SearchHttpHistory>(
        "Search the Burp Proxy HTTP history with structured filters. Returns compact projected metadata only, " +
            "including host, path, status, header, Trace ID and parsed JSON filters, with a filter-bound stable " +
            "keyset cursor and total output budget. Use get_http_exchange to fetch selected raw content.",
        behavior = READ_ONLY_TOOL
    ) {
        withHistorySearchPermit {
            validateHistoryPage(count, offset, 100)
            require(maxOutputChars in 1000..200000) { "maxOutputChars must be between 1000 and 200000" }
            require(cursor == null || offset == 0) { "offset must be 0 when cursor is provided" }
            require(fields.isNotEmpty()) { "fields must contain at least one field" }
            val unknownFields = fields.filterNot(HISTORY_FIELDS::contains)
            require(unknownFields.isEmpty()) { "Unknown fields: ${unknownFields.joinToString()}. Valid fields: ${HISTORY_FIELDS.sorted().joinToString()}" }

            val pageCursor = cursor?.let(::decodeHistoryCursor)
            val queryHash = historyQueryHash(this)
            require(pageCursor?.queryHash == null || pageCursor.queryHash == queryHash) {
                "History cursor does not match the current filters, projection or sort"
            }
            val requestedOffset = pageCursor?.offset ?: offset
            val selectedColors = parseHistoryColors(colors)
            val matcher = regex?.takeIf(String::isNotBlank)?.let(::HistoryRegex)
            val normalizedMethods = methods.map { it.uppercase(Locale.ROOT) }.toSet()
            val normalizedMimeTypes = mimeTypes.map { it.uppercase(Locale.ROOT) }.toSet()
            requireAccess()

            val normalizedSort = sort.uppercase(Locale.ROOT)
            require(normalizedSort in HISTORY_SORTS) { "sort must be NEWEST, OLDEST, SLOWEST or LARGEST_RESPONSE" }
            val selectedFields = fields.toSet()
            if (normalizedSort in RANKED_SORTS && pageCursor?.lastId != null) {
                val token = requireNotNull(pageCursor.orderToken) {
                    "Ranked history cursor uses an earlier format; restart the search without a cursor"
                }
                val order = RankedHistorySnapshots.get(token, queryHash)
                val current = api.proxy().history().asSequence().map(::IndexedHttpHistory)
                    .filter { !inScopeOnly || api.scope().isInScope(it.url) }
                    .associateBy { it.id }
                return@withHistorySearchPermit buildBudgetedSearchPage(
                    total = order.count { it in current },
                    offset = requestedOffset,
                    snapshotMaxId = pageCursor.snapshotMaxId,
                    remaining = rankedPageEntries(order, current, pageCursor.lastId).iterator(),
                    count = count,
                    maxOutputChars = maxOutputChars,
                    sort = normalizedSort,
                    queryHash = queryHash,
                    orderToken = token
                ) { entry -> historySummary(entry.item, selectedFields, omitNulls) }
            }
            var sequence = api.proxy().history().asSequence().map(::IndexedHttpHistory).filter { entry ->
                (selectedColors.isEmpty() || entry.color in selectedColors) &&
                    (!highlightedOnly || entry.color != HighlightColor.NONE) &&
                    (includeStatic || !isStaticHistoryUrl(entry.url)) &&
                    (hostContains.isNullOrBlank() || entry.host.contains(hostContains, ignoreCase = true)) &&
                    (pathPrefix.isNullOrBlank() || entry.path.startsWith(pathPrefix)) &&
                    (normalizedMethods.isEmpty() || entry.method in normalizedMethods) &&
                    (statusCodes.isEmpty() || entry.statusCode in statusCodes) &&
                    (normalizedMimeTypes.isEmpty() || entry.mimeType in normalizedMimeTypes) &&
                    (hasResponse == null || entry.hasResponse == hasResponse) &&
                    (hasParameters == null || entry.hasParameters == hasParameters) &&
                    matchesHistoryHeaders(entry.item, headerName, headerValueContains, traceId)
            }

            if (inScopeOnly) sequence = sequence.filter { api.scope().isInScope(it.url) }
            val structured = sequence.toList()
            val snapshotMaxId = pageCursor?.snapshotMaxId ?: structured.maxOfOrNull { it.id }
            var snapshot = structured.filter { snapshotMaxId == null || it.id <= snapshotMaxId }
            if (matcher != null) {
                val matchingIds = filterHttpHistory(api, snapshot.map { it.item }, false, matcher).map { it.id() }.toSet()
                snapshot = snapshot.filter { it.id in matchingIds }
            }
            if (!jsonKey.isNullOrBlank() || !jsonContains.isNullOrBlank()) {
                snapshot = snapshot.filter { matchesJsonContent(it.item, jsonKey, jsonContains) }
            }
            snapshot = when (normalizedSort) {
                "NEWEST" -> snapshot.sortedByDescending { it.id }
                "OLDEST" -> snapshot.sortedBy { it.id }
                "SLOWEST" -> snapshot.sortedWith(compareByDescending<IndexedHttpHistory> {
                    it.responseStartMillis ?: -1
                }.thenByDescending { it.id })
                "LARGEST_RESPONSE" -> snapshot.sortedWith(compareByDescending<IndexedHttpHistory> {
                    it.responseBytes.toLong()
                }.thenByDescending { it.id })
                else -> throw IllegalArgumentException("sort must be NEWEST, OLDEST, SLOWEST or LARGEST_RESPONSE")
            }

            val pageSequence = pageCursor?.lastId?.let { lastId ->
                snapshot.asSequence().filter { isAfterHistoryCursor(it, lastId, pageCursor.lastMetric, normalizedSort) }
            } ?: snapshot.asSequence().drop(requestedOffset)
            val orderToken = if (normalizedSort in RANKED_SORTS && snapshot.isNotEmpty()) {
                RankedHistorySnapshots.remember(snapshot, queryHash)
            } else null
            buildBudgetedSearchPage(
                total = snapshot.size,
                offset = requestedOffset,
                snapshotMaxId = snapshotMaxId,
                remaining = pageSequence.iterator(),
                count = count,
                maxOutputChars = maxOutputChars,
                sort = normalizedSort,
                queryHash = queryHash,
                orderToken = orderToken
            ) { entry -> historySummary(entry.item, selectedFields, omitNulls) }
        }
    }

    mcpTool<GetHttpExchange>(
        "Read selected parts of one Proxy HTTP exchange by native Burp ID. Raw captured content is unchanged by " +
            "default. The JSON result is bounded by maxOutputChars. Use a part's nextOffset to read more of it. " +
            "The complete flag indicates whether any requested part was omitted from the result.",
        behavior = READ_ONLY_TOOL
    ) {
        require(id >= 0) { "id must be a non-negative native Burp ID" }
        require(contentOffset >= 0) { "contentOffset must be non-negative" }
        require(maxOutputChars in 2000..200000) { "maxOutputChars must be between 2000 and 200000" }
        require(maxMessageChars in 256..50000) { "maxMessageChars must be between 256 and 50000" }
        val normalizedParts = parts.map { it.uppercase(Locale.ROOT) }.toSet()
        require(normalizedParts.isNotEmpty()) { "parts must contain at least one part" }
        val unknownParts = normalizedParts - EXCHANGE_PARTS
        require(unknownParts.isEmpty()) { "Unknown parts: ${unknownParts.joinToString()}. Valid parts: ${EXCHANGE_PARTS.joinToString()}" }
        val unknownFields = fields.filterNot(HISTORY_FIELDS::contains)
        require(unknownFields.isEmpty()) { "Unknown fields: ${unknownFields.joinToString()}" }
        requireAccess()

        val item = api.proxy().history().firstOrNull { it.id() == id }
            ?: error("No HTTP history item with Burp ID $id; it may have been removed")
        buildBudgetedExchange(
            item = item,
            parts = normalizedParts,
            fields = fields.toSet(),
            contentOffset = contentOffset,
            maxMessageChars = maxMessageChars,
            maxOutputChars = maxOutputChars,
            redactSecrets = redactSecrets,
            compact = compact,
            omitNulls = omitNulls
        ).toString()
    }
}

@Serializable
data class SearchHttpHistory(
    @ToolField("Maximum number of summaries to return.", minimum = 1, maximum = 100, example = "20")
    val count: Int = 20,
    @ToolField("Zero-based offset. Use cursor instead for stable subsequent pages.", minimum = 0)
    val offset: Int = 0,
    @ToolField("Opaque nextCursor returned by a previous call.")
    val cursor: String? = null,
    @ToolField("Fields to include in each result item.")
    val fields: List<String> = DEFAULT_HISTORY_FIELDS,
    @ToolField("Maximum characters for the complete JSON result.", minimum = 1000, maximum = 200000)
    val maxOutputChars: Int = 20000,
    @ToolField("Omit fields whose value is null.")
    val omitNulls: Boolean = true,
    @ToolField("Burp highlight colors. Empty selects all colors.", enumValues = ["RED", "ORANGE", "YELLOW", "GREEN", "CYAN", "BLUE", "PINK", "MAGENTA", "GRAY", "NONE"])
    val colors: List<String> = emptyList(),
    @ToolField("Return only items that have a highlight color.")
    val highlightedOnly: Boolean = false,
    @ToolField("Include common static assets.")
    val includeStatic: Boolean = false,
    @ToolField("Restrict results to the current Burp project scope.")
    val inScopeOnly: Boolean = false,
    @ToolField("Case-insensitive substring matched against the request host.")
    val hostContains: String? = null,
    @ToolField("Path prefix matched without query values.", example = "/api/")
    val pathPrefix: String? = null,
    @ToolField("HTTP methods to include.", example = "GET")
    val methods: List<String> = emptyList(),
    @ToolField("Response status codes to include.")
    val statusCodes: List<Int> = emptyList(),
    @ToolField("Burp response MIME names to include.")
    val mimeTypes: List<String> = emptyList(),
    @ToolField("Require a response when true, or require no response when false.")
    val hasResponse: Boolean? = null,
    @ToolField("Require at least one parsed request parameter when true.")
    val hasParameters: Boolean? = null,
    @ToolField("Header name matched case-insensitively across request and response headers.")
    val headerName: String? = null,
    @ToolField("Case-insensitive substring matched across request and response header values.")
    val headerValueContains: String? = null,
    @ToolField("Case-insensitive Trace ID substring matched in trace, correlation and request ID headers.")
    val traceId: String? = null,
    @ToolField("JSON key or dotted key path required in a request or response body.", example = "data.user.id")
    val jsonKey: String? = null,
    @ToolField("Case-insensitive substring required in a parsed JSON request or response body.")
    val jsonContains: String? = null,
    @ToolField("Optional bounded regex over URL, request, response and notes.")
    val regex: String? = null,
    @ToolField("Result ordering.", enumValues = ["NEWEST", "OLDEST", "SLOWEST", "LARGEST_RESPONSE"])
    val sort: String = "NEWEST"
)

@Serializable
data class GetHttpExchange(
    @ToolField("Native Burp Proxy history ID.", minimum = 0)
    val id: Int,
    @ToolField("Parts to return.", enumValues = ["SUMMARY", "REQUEST", "RESPONSE", "NOTES"])
    val parts: List<String> = listOf("SUMMARY", "REQUEST", "RESPONSE"),
    @ToolField("Summary fields to include.")
    val fields: List<String> = HISTORY_FIELDS.sorted(),
    @ToolField("Character offset used for request, response and notes.", minimum = 0)
    val contentOffset: Int = 0,
    @ToolField("Maximum characters for each message part.", minimum = 256, maximum = 50000)
    val maxMessageChars: Int = 10000,
    @ToolField("Maximum characters for the complete JSON result.", minimum = 2000, maximum = 200000)
    val maxOutputChars: Int = 30000,
    @ToolField("Explicitly mask common secrets. False preserves the original captured content.")
    val redactSecrets: Boolean = false,
    @ToolField("Compact repeated blank lines and oversized noise blocks.")
    val compact: Boolean = false,
    @ToolField("Omit null summary fields.")
    val omitNulls: Boolean = true
)

private data class HistoryPageCursor(
    val snapshotMaxId: Int?,
    val offset: Int,
    val lastId: Int? = null,
    val lastMetric: Long? = null,
    val sort: String? = null,
    val queryHash: String? = null,
    val orderToken: String? = null
)

internal fun encodeHistoryCursor(snapshotMaxId: Int?, offset: Int): String {
    val raw = "v1:${snapshotMaxId ?: -1}:$offset"
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray(StandardCharsets.UTF_8))
}

private fun decodeHistoryCursor(encoded: String): HistoryPageCursor {
    val raw = try {
        String(Base64.getUrlDecoder().decode(encoded), StandardCharsets.UTF_8)
    } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid history cursor")
    }
    val parts = raw.split(':')
    if (parts.size == 7 && (parts[0] == "v2" || parts[0] == "v3")) {
        val snapshot = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
        val offset = parts[2].toIntOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
        val lastId = parts[3].toIntOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
        val orderToken = parts[4].takeIf { parts[0] == "v3" }
        val metric = if (orderToken == null) {
            parts[4].toLongOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
        } else null
        require(snapshot >= -1 && offset >= 0) { "Invalid history cursor" }
        return HistoryPageCursor(snapshot.takeIf { it >= 0 }, offset, lastId, metric, parts[5], parts[6], orderToken)
    }
    require(parts.size == 3 && parts[0] == "v1") { "Invalid history cursor" }
    val snapshot = parts[1].toIntOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
    val offset = parts[2].toIntOrNull() ?: throw IllegalArgumentException("Invalid history cursor")
    require(snapshot >= -1 && offset >= 0) { "Invalid history cursor" }
    return HistoryPageCursor(snapshot.takeIf { it >= 0 }, offset)
}

private fun encodeStableHistoryCursor(
    snapshotMaxId: Int?, offset: Int, last: IndexedHttpHistory, sort: String, queryHash: String, orderToken: String?
): String {
    val raw = if (orderToken == null) {
        "v2:${snapshotMaxId ?: -1}:$offset:${last.id}:${historySortMetric(last, sort)}:$sort:$queryHash"
    } else {
        "v3:${snapshotMaxId ?: -1}:$offset:${last.id}:$orderToken:$sort:$queryHash"
    }
    return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.toByteArray(StandardCharsets.UTF_8))
}

internal fun buildBudgetedSearchPage(
    total: Int,
    offset: Int,
    snapshotMaxId: Int?,
    remaining: Iterator<IndexedHttpHistory>,
    count: Int,
    maxOutputChars: Int,
    sort: String,
    queryHash: String,
    orderToken: String? = null,
    summarize: (IndexedHttpHistory) -> JsonObject
): String {
    val rows = ArrayList<Pair<IndexedHttpHistory, String>>(count)
    var itemsChars = 0
    var stoppedByBudget = false
    while (rows.size < count && remaining.hasNext()) {
        val entry = remaining.next()
        val encoded = summarize(entry).toString()
        val addedChars = encoded.length + if (rows.isEmpty()) 0 else 1
        if (addedChars > maxOutputChars - itemsChars) {
            stoppedByBudget = true
            break
        }
        rows += entry to encoded
        itemsChars += addedChars
    }
    // A keyset cursor can outlive rows on earlier pages. Its offset is informational.
    val moreRows = stoppedByBudget || remaining.hasNext()
    for (returned in rows.size downTo 0) {
        val truncatedByBudget = stoppedByBudget || returned < rows.size
        require(returned > 0 || !truncatedByBudget) {
            "The first matching history item exceeds maxOutputChars; increase it or request fewer fields"
        }
        val nextCursor = if (returned > 0 && (moreRows || truncatedByBudget)) {
            require(offset <= Int.MAX_VALUE - returned) { "History cursor offset exceeds the supported range" }
            encodeStableHistoryCursor(snapshotMaxId, offset + returned, rows[returned - 1].first, sort, queryHash, orderToken)
        } else null
        val metadata = buildJsonObject {
            put("total", total)
            put("offset", offset)
            put("returned", returned)
            put("snapshotMaxId", snapshotMaxId?.let(::JsonPrimitive) ?: JsonNull)
            put("nextCursor", nextCursor?.let(::JsonPrimitive) ?: JsonNull)
            put("truncatedByBudget", truncatedByBudget)
        }
        // Rows already contain escaped JSON. Count the exact envelope before copying them into the result.
        val prefix = metadata.toString().dropLast(1) + ",\"items\":["
        if (prefix.length + itemsChars + 2 <= maxOutputChars) {
            return buildString(prefix.length + itemsChars + 2) {
                append(prefix)
                for (i in 0 until returned) {
                    if (i > 0) append(',')
                    append(rows[i].second)
                }
                append("]}")
            }
        }
        if (returned > 0) itemsChars -= rows[returned - 1].second.length + if (returned > 1) 1 else 0
    }
    error("maxOutputChars is too small for search metadata")
}

private fun historySortMetric(entry: IndexedHttpHistory, sort: String): Long = when (sort) {
    "SLOWEST" -> entry.responseStartMillis ?: -1L
    "LARGEST_RESPONSE" -> entry.responseBytes.toLong()
    else -> entry.id.toLong()
}

internal fun isAfterHistoryCursor(
    entry: IndexedHttpHistory, lastId: Int, lastMetric: Long?, sort: String
): Boolean = when (sort) {
    "NEWEST" -> entry.id < lastId
    "OLDEST" -> entry.id > lastId
    "SLOWEST", "LARGEST_RESPONSE" -> {
        val metric = historySortMetric(entry, sort)
        val boundary = lastMetric ?: Long.MIN_VALUE
        metric < boundary || (metric == boundary && entry.id < lastId)
    }
    else -> false
}

private fun historyQueryHash(args: SearchHttpHistory): String {
    val canonical = Json.encodeToString(
        args.copy(count = 0, offset = 0, cursor = null, maxOutputChars = 0)
    )
    return MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(StandardCharsets.UTF_8))
        .take(10).joinToString("") { "%02x".format(it) }
}

internal fun matchesJsonContent(
    item: ProxyHttpRequestResponse, requiredKey: String?, requiredContent: String?
): Boolean {
    fun matches(raw: String?): Boolean {
        if (raw == null) return false
        return try {
            val root = safeSmart { Json.parseToJsonElement(raw) } ?: return false
            (requiredKey.isNullOrBlank() || hasJsonPath(root, requiredKey)) &&
                (requiredContent.isNullOrBlank() || root.toString().contains(requiredContent, ignoreCase = true))
        } catch (_: StackOverflowError) {
            // Captured JSON can be nested too deeply to parse. Its text is still searchable, without the full key path.
            (requiredKey.isNullOrBlank() || raw.contains("\"${requiredKey.substringAfterLast('.')}\"", ignoreCase = true)) &&
                (requiredContent.isNullOrBlank() || raw.contains(requiredContent, ignoreCase = true))
        }
    }
    return matches(safeSmart { item.finalRequest().bodyToString() }) ||
        matches(safeSmart { item.response()?.bodyToString() })
}

private fun hasJsonPath(root: JsonElement, wanted: String): Boolean {
    val pending = ArrayDeque<Pair<String, JsonElement>>()
    pending.addLast("" to root)
    while (pending.isNotEmpty()) {
        val (path, element) = pending.removeLast()
        when (element) {
            is JsonObject -> for ((key, value) in element) {
                val next = if (path.isEmpty()) key else "$path.$key"
                if (next.equals(wanted, ignoreCase = true) || key.substringAfterLast('.').equals(wanted, ignoreCase = true)) {
                    return true
                }
                if (value is JsonObject || value is JsonArray) pending.addLast(next to value)
            }
            is JsonArray -> {
                val next = "$path[]"
                for (value in element) if (value is JsonObject || value is JsonArray) pending.addLast(next to value)
            }
            else -> Unit
        }
    }
    return false
}

internal fun buildBudgetedExchange(
    item: ProxyHttpRequestResponse,
    parts: Set<String>,
    fields: Set<String>,
    contentOffset: Int,
    maxMessageChars: Int,
    maxOutputChars: Int,
    redactSecrets: Boolean,
    compact: Boolean,
    omitNulls: Boolean
): JsonObject {
    val response = item.response()
    val id = item.id()
    val values = linkedMapOf<String, JsonElement>(
        "source" to JsonPrimitive("PROXY"),
        "id" to JsonPrimitive(id),
        "resourceUris" to buildJsonObject {
            put("request", "burp://proxy/$id/request")
            if (response != null) put("response", "burp://proxy/$id/response")
        }
    )
    if ("SUMMARY" in parts) {
        values["summary"] = historySummary(item, fields, omitNulls)
    }
    val orderedParts = listOf("REQUEST", "RESPONSE", "NOTES").filter(parts::contains)
    val omitted = mutableListOf<String>()
    require(exchangeResult(values, orderedParts).toString().length <= maxOutputChars) {
        "Exchange metadata exceeds maxOutputChars; request fewer summary fields or increase the output budget"
    }
    for ((index, part) in orderedParts.withIndex()) {
        val key = part.lowercase(Locale.ROOT)
        val pending = orderedParts.drop(index + 1)
        // Count the already accepted JSON, comma, key and colon once. Each trial only encodes its new window.
        val prefixChars = JsonObject(values).toString().length + JsonPrimitive(key).toString().length + 2
        fun valueBudget(omissions: List<String>): Int {
            val footerChars = exchangeResult(emptyMap(), omissions + pending).toString().length - 1
            return maxOutputChars - prefixChars - footerChars
        }
        val available = valueBudget(omitted)
        fun fits(value: JsonElement): Boolean = value.toString().length <= available

        val window = when {
            part == "RESPONSE" && response == null -> JsonNull.takeIf(::fits)
            !fits(JsonNull) -> null
            else -> {
                val raw = when (part) {
                    "REQUEST" -> item.finalRequest().toString()
                    "RESPONSE" -> checkNotNull(response).toString()
                    else -> item.annotations().notes().orEmpty()
                }
                val text = sanitizeHistoryText(raw, redactSecrets, compact)
                fitExchangeWindow(raw, text, contentOffset, minOf(maxMessageChars, maxOutputChars), ::fits)
            }
        }
        if (window != null) {
            values[key] = window
        } else {
            omitted += part
            val placeholder = buildJsonObject {
                put("text", "")
                put("offset", contentOffset)
                put("nextOffset", contentOffset)
                put("truncated", true)
                put("omittedByOutputBudget", true)
                put("retrieval", "Request this part alone with the same contentOffset")
            }
            if (placeholder.toString().length <= valueBudget(omitted)) values[key] = placeholder
        }
    }
    return exchangeResult(values, omitted)
}

private fun exchangeResult(values: Map<String, JsonElement>, omitted: List<String>): JsonObject =
    buildJsonObject {
        values.forEach { (key, value) -> put(key, value) }
        put("omittedParts", JsonArray(omitted.map(::JsonPrimitive)))
        put("complete", omitted.isEmpty())
    }

private fun fitExchangeWindow(
    raw: String, text: String, offset: Int, maxChars: Int, fits: (JsonObject) -> Boolean
): JsonObject? {
    val full = preparedMessageWindow(raw, text, offset, maxChars)
    if (fits(full)) return full

    var low = 1
    var high = minOf(maxChars - 1, text.length - offset.coerceAtMost(text.length))
    var best: JsonObject? = null
    while (low <= high) {
        val size = (low + high) / 2
        val candidate = preparedMessageWindow(raw, text, offset, size)
        if (fits(candidate)) {
            best = candidate
            low = size + 1
        } else {
            high = size - 1
        }
    }
    return best?.takeUnless { it["text"] == JsonPrimitive("") && it["nextOffset"] != JsonNull }
}

private inline fun <T> safeSmart(block: () -> T): T? = try {
    block()
} catch (_: Exception) {
    null
}
