package net.portswigger.mcp.tools

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import java.net.URI
import java.util.Locale
import java.util.concurrent.Semaphore

/**
 * Per-request view over one Proxy entry. Values are read from Montoya only when a filter or sort needs them.
 * Nothing is cached between searches: Burp returns new wrappers on every history read and can replace the
 * response behind an existing ID.
 */
internal class IndexedHttpHistory(val item: ProxyHttpRequestResponse) {
    val id: Int = item.id()
    private val request by lazy(LazyThreadSafetyMode.NONE) { item.finalRequest() }
    private val response by lazy(LazyThreadSafetyMode.NONE) { item.response() }
    val url: String by lazy(LazyThreadSafetyMode.NONE) { safeIndex { request.url() }.orEmpty() }

    val color: HighlightColor get() = item.annotations().highlightColor() ?: HighlightColor.NONE
    val host: String get() = safeIndex { request.httpService().host() }.orEmpty()
    val path: String get() = indexedHistoryPath(url)
    val method: String get() = safeIndex { request.method().uppercase(Locale.ROOT) }.orEmpty()
    val statusCode: Int? get() = safeIndex { response?.statusCode()?.toInt() }
    val mimeType: String? get() = safeIndex { response?.mimeType()?.name?.uppercase(Locale.ROOT) }
    val hasResponse: Boolean get() = response != null
    val hasParameters: Boolean get() = safeIndex { request.parameters().isNotEmpty() } == true

    // Sort metrics are compared repeatedly, so each search measures them once.
    val responseBytes: Int by lazy(LazyThreadSafetyMode.NONE) {
        safeIndex { response?.toByteArray()?.length() } ?: 0
    }
    val responseStartMillis: Long? by lazy(LazyThreadSafetyMode.NONE) {
        safeIndex { item.timingData()?.timeBetweenRequestSentAndStartOfResponse()?.toMillis() }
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

/** Scans without a regex are cheap and do not need a permit. */
internal inline fun <T> withRegexPermit(regex: HistoryRegex?, block: () -> T): T =
    if (regex == null) block() else withHistorySearchPermit(block)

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
