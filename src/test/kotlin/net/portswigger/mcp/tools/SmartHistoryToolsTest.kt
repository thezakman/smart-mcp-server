package net.portswigger.mcp.tools

import burp.api.montoya.core.HighlightColor
import burp.api.montoya.http.message.HttpHeader
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse
import burp.api.montoya.proxy.ProxyHttpRequestResponse
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class SmartHistoryToolsTest {
    private fun indexed(id: Int, latency: Long = 0, responseBytes: Int = 0) = IndexedHttpHistory(
        id = id,
        item = mockk(relaxed = true),
        color = HighlightColor.NONE,
        url = "https://example.com/$id",
        host = "example.com",
        path = "/$id",
        method = "GET",
        statusCode = 200,
        mimeType = "JSON",
        hasResponse = true,
        hasParameters = false,
        requestBytes = 10,
        responseBytes = responseBytes,
        responseStartMillis = latency,
        headerNames = emptySet(),
        headerValues = "",
        traceIds = emptySet()
    )

    @Test
    fun `keyset boundary remains stable when earlier entries disappear`() {
        assertTrue(isAfterHistoryCursor(indexed(9), 10, 10, "NEWEST"))
        assertFalse(isAfterHistoryCursor(indexed(11), 10, 10, "NEWEST"))
        assertTrue(isAfterHistoryCursor(indexed(9, latency = 99), 10, 100, "SLOWEST"))
        assertTrue(isAfterHistoryCursor(indexed(9, latency = 100), 10, 100, "SLOWEST"))
        assertFalse(isAfterHistoryCursor(indexed(11, latency = 100), 10, 100, "SLOWEST"))
    }

    @Test
    fun `history index extracts headers and trace identifiers without retaining bodies`() {
        val request = mockk<HttpRequest>(relaxed = true)
        val response = mockk<HttpResponse>(relaxed = true)
        val item = mockk<ProxyHttpRequestResponse>(relaxed = true)
        val traceHeader = mockk<HttpHeader>()
        every { traceHeader.name() } returns "traceparent"
        every { traceHeader.value() } returns "00-abc123-def456-01"
        every { request.headers() } returns listOf(traceHeader)
        every { response.headers() } returns emptyList()
        every { request.url() } returns "https://example.com/api"
        every { item.id() } returns 7
        every { item.finalRequest() } returns request
        every { item.response() } returns response
        every { item.annotations().highlightColor() } returns HighlightColor.NONE

        HistoryMetadataIndex.clear()
        val indexed = HistoryMetadataIndex.refresh(listOf(item)).single()

        assertTrue("traceparent" in indexed.headerNames)
        assertTrue(indexed.headerValues.contains("abc123"))
        assertEquals(setOf("00-abc123-def456-01"), indexed.traceIds)
    }

    @Test
    fun `JSON search matches dotted paths and scalar content`() {
        val request = mockk<HttpRequest>()
        val item = mockk<ProxyHttpRequestResponse>()
        every { request.bodyToString() } returns """{"data":{"user":{"id":42,"name":"Alice"}}}"""
        every { item.finalRequest() } returns request
        every { item.response() } returns null

        assertTrue(matchesJsonContent(item, "data.user.id", "Alice"))
        assertTrue(matchesJsonContent(item, "id", "42"))
        assertFalse(matchesJsonContent(item, "missing", null))
    }

    @Test
    fun `history projection returns only requested non-null fields`() {
        val item = mockk<ProxyHttpRequestResponse>()
        every { item.id() } returns 42
        every { item.response() } returns null

        val projected = historySummary(item, setOf("id", "statusCode"), omitNulls = true)

        assertEquals(setOf("id"), projected.keys)
        assertEquals(JsonNull, historySummary(item, setOf("statusCode"))["statusCode"])
        verify(exactly = 0) { item.finalRequest() }
    }

    @Test
    fun `path projection uses the current request and avoids parsing parameters or measuring messages`() {
        val request = mockk<HttpRequest>()
        val item = mockk<ProxyHttpRequestResponse>()
        every { item.id() } returns 42
        every { item.finalRequest() } returns request
        every { request.url() } returns "https://example.com/new%20path?value=example"

        val projected = historySummary(item, setOf("id", "path"), omitNulls = true)

        assertEquals("/new%20path", projected.getValue("path").jsonPrimitive.content)
        verify(exactly = 0) { request.parameters() }
        verify(exactly = 0) { request.toByteArray() }
        verify(exactly = 0) { item.response() }
    }

    @Test
    fun `summary and request selection never materialize unrequested message text`() {
        val request = mockk<HttpRequest>()
        val response = mockk<HttpResponse>()
        val item = mockk<ProxyHttpRequestResponse>()
        every { item.id() } returns 42
        every { item.finalRequest() } returns request
        every { item.response() } returns response
        every { request.toString() } returns "GET / HTTP/1.1\r\n\r\n"

        val summary = buildBudgetedExchange(item, setOf("SUMMARY"), setOf("id"),
            0, 256, 2000, false, false, true)
        assertEquals("42", summary.getValue("summary").jsonObject.getValue("id").jsonPrimitive.content)
        verify(exactly = 0) { item.finalRequest() }

        val requestOnly = buildBudgetedExchange(item, setOf("REQUEST"), emptySet(),
            0, 256, 2000, false, false, true)
        assertTrue("request" in requestOnly)
        assertFalse("response" in requestOnly)
        verify(exactly = 0) { response.toString() }
        verify(exactly = 0) { item.annotations() }
    }

    @Test
    fun `final history item fits at the exact escaped JSON budget and has no cursor`() {
        val row = buildJsonObject { put("path", "/" + "abc\"\\\n😀".repeat(150)) }
        fun result(budget: Int) = buildBudgetedSearchPage(
            1, 0, 42, listOf(indexed(42)).iterator(), 1, budget, "NEWEST", "query"
        ) { row }
        val full = result(20000)
        assertEquals(full, result(full.length))
        val parsed = Json.parseToJsonElement(full).jsonObject
        assertEquals(JsonNull, parsed["nextCursor"])
        assertEquals(row, parsed.getValue("items").jsonArray.single())
        assertThrows(IllegalArgumentException::class.java) { result(full.length - 1) }
    }

    @Test
    fun `keyset continues after earlier rows were removed even when offset exceeds current total`() {
        val first = buildBudgetedSearchPage(
            3, 3, 6, listOf(indexed(3), indexed(2), indexed(1)).iterator(), 2, 20000, "NEWEST", "query"
        ) { buildJsonObject { put("id", it.id) } }
        val parsed = Json.parseToJsonElement(first).jsonObject
        assertTrue(parsed.getValue("nextCursor") != JsonNull)
        assertEquals("false", parsed.getValue("truncatedByBudget").jsonPrimitive.content)
        val contents = parsed.getValue("items").jsonArray.map { it.jsonObject.getValue("id").jsonPrimitive.content }
        assertEquals(listOf("3", "2"), contents)
    }

    @Test
    fun `budget-limited page resumes from the last returned row`() {
        val encoded = buildBudgetedSearchPage(
            3, 0, 3, listOf(indexed(3), indexed(2), indexed(1)).iterator(), 3, 1000, "NEWEST", "query"
        ) { buildJsonObject { put("id", it.id); put("path", "/" + "x".repeat(600)) } }
        val result = Json.parseToJsonElement(encoded).jsonObject
        assertTrue(encoded.length <= 1000)
        assertEquals("true", result.getValue("truncatedByBudget").jsonPrimitive.content)
        assertEquals("1", result.getValue("returned").jsonPrimitive.content)
        val cursor = result.getValue("nextCursor").jsonPrimitive.content
        assertEquals("v2:3:1:3:3:NEWEST:query", String(java.util.Base64.getUrlDecoder().decode(cursor), Charsets.UTF_8))
    }

    @Test
    fun `history cursor is compact opaque text`() {
        val cursor = encodeHistoryCursor(snapshotMaxId = 321, offset = 40)

        assertTrue(cursor.isNotBlank())
        assertFalse(cursor.contains(':'))
        assertTrue(cursor.length < 40)
    }
}
