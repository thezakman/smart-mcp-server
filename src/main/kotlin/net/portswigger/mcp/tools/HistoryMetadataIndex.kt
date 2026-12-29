package net.portswigger.mcp.tools

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.net.URI
import java.util.Locale
import java.util.concurrent.Semaphore

internal data class IndexedHttpHistory(
    val id: Int,
    val item: ProxyHttpRequestResponse,
    val color: HighlightColor,
    val url: String,
    val host: String,
    val path: String,
    val method: String,
    val statusCode: Int?,
    val mimeType: String?,
    val hasResponse: Boolean,
    val hasParameters: Boolean,
    val responseBytes: Int,
    val responseStartMillis: Long?
)

/** Caches metadata extraction while always retaining the newest Montoya wrapper for each native ID. */
internal object HistoryMetadataIndex {
    private data class CacheEntry(
        val indexed: IndexedHttpHistory, val request: HttpRequest, val response: HttpResponse?,
        val measuredParameters: Boolean, val measuredSize: Boolean
    )

    private val entries = LinkedHashMap<Int, CacheEntry>()
    private var refreshCount = 0L
    private var rebuiltEntries = 0L
    private var metadataCacheHits = 0L

    @Synchronized
    fun refresh(
        history: List<ProxyHttpRequestResponse>,
        measureParameters: Boolean = false,
        measureResponseSize: Boolean = false,
        measureTiming: Boolean = false
    ): List<IndexedHttpHistory> {
        refreshCount++
        val currentIds = HashSet<Int>(history.size)
        val snapshot = ArrayList<IndexedHttpHistory>(history.size)
        for (item in history) {
            val id = item.id()
            currentIds += id
            val color = item.annotations().highlightColor() ?: HighlightColor.NONE
            val request = item.finalRequest()
            val response = item.response()
            val duration = if (measureTiming) {
                safeIndex { item.timingData()?.timeBetweenRequestSentAndStartOfResponse()?.toMillis() }
            } else null
            val cached = entries[id]
            val entry = if (cached != null && cached.request === request && cached.response === response &&
                (!measureParameters || cached.measuredParameters) && (!measureResponseSize || cached.measuredSize)) {
                metadataCacheHits++
                cached.copy(indexed = cached.indexed.copy(item = item, color = color, responseStartMillis = duration))
            } else {
                rebuiltEntries++
                CacheEntry(
                    index(id, item, color, request, response, duration, measureParameters, measureResponseSize),
                    request, response, measureParameters, measureResponseSize
                )
            }
            entries[id] = entry
            snapshot += entry.indexed
        }
        entries.keys.retainAll(currentIds)
        return snapshot
    }

    @Synchronized
    fun metrics() = buildJsonObject {
        put("entries", entries.size)
        put("refreshes", refreshCount)
        put("rebuiltEntries", rebuiltEntries)
        put("metadataCacheHits", metadataCacheHits)
    }

    @Synchronized
    fun clear() {
        entries.clear()
        RankedHistorySnapshots.clear()
        refreshCount = 0
        rebuiltEntries = 0
        metadataCacheHits = 0
    }

    private fun index(
        id: Int, item: ProxyHttpRequestResponse, color: HighlightColor, request: HttpRequest, response: HttpResponse?,
        duration: Long?, measureParameters: Boolean, measureResponseSize: Boolean
    ): IndexedHttpHistory {
        val url = safeIndex { request.url() }.orEmpty()
        return IndexedHttpHistory(
            id = id,
            item = item,
            color = color,
            url = url,
            host = safeIndex { request.httpService().host() }.orEmpty(),
            path = indexedHistoryPath(url),
            method = safeIndex { request.method().uppercase(Locale.ROOT) }.orEmpty(),
            statusCode = safeIndex { response?.statusCode()?.toInt() },
            mimeType = safeIndex { response?.mimeType()?.name?.uppercase(Locale.ROOT) },
            hasResponse = response != null,
            hasParameters = measureParameters && safeIndex { request.parameters().isNotEmpty() } == true,
            responseBytes = if (measureResponseSize) safeIndex { response?.toByteArray()?.length() } ?: 0 else 0,
            responseStartMillis = duration
        )
    }
}

internal fun matchesHistoryHeaders(
    item: ProxyHttpRequestResponse, headerName: String?, headerValue: String?, traceId: String?
): Boolean {
    if (headerName.isNullOrBlank() && headerValue.isNullOrBlank() && traceId.isNullOrBlank()) return true
    val headers = safeIndex { item.finalRequest().headers() }.orEmpty() + safeIndex { item.response()?.headers() }.orEmpty()
    return (headerName.isNullOrBlank() || headers.any { safeIndex { it.name().equals(headerName, ignoreCase = true) } == true }) &&
        (headerValue.isNullOrBlank() || headers.any { safeIndex { it.value().contains(headerValue, ignoreCase = true) } == true }) &&
        (traceId.isNullOrBlank() || headers.any {
            val name = safeIndex { it.name().lowercase(Locale.ROOT) }.orEmpty()
            (name in TRACE_HEADERS || name.contains("trace") || name.contains("correlation")) &&
                safeIndex { it.value().contains(traceId, ignoreCase = true) } == true
        })
}

private val TRACE_HEADERS = setOf("traceparent", "tracestate", "x-request-id", "request-id")

internal fun indexedHistoryPath(url: String): String = try {
    URI(url).rawPath?.ifBlank { "/" } ?: "/"
} catch (_: Exception) {
    "/" + url.substringAfter("://", url).substringAfter('/', "").substringBefore('?').substringBefore('#')
}

private inline fun <T> safeIndex(block: () -> T): T? = try {
    block()
} catch (_: Exception) {
    null
}

private val HISTORY_SEARCH_PERMITS = Semaphore(2, true)

internal inline fun <T> withHistorySearchPermit(block: () -> T): T {
    if (!HISTORY_SEARCH_PERMITS.tryAcquire()) {
        throw ToolBusyException("History search capacity is busy; retry this request shortly")
    }
    return try {
        block()
    } finally {
        HISTORY_SEARCH_PERMITS.release()
    }
}
