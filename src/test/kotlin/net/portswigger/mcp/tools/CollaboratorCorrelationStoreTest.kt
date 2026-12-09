package net.portswigger.mcp.tools

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class CollaboratorCorrelationStoreTest {
    private fun register(id: String) = CollaboratorCorrelationStore.register(
        id, "$id.collaborator.invalid", "same-label", null, null, null, null)

    @AfterEach
    fun cleanup() = CollaboratorCorrelationStore.clear()

    @Test
    fun `ambiguous custom labels never select an arbitrary payload`() {
        register("first"); register("second")
        assertNull(CollaboratorCorrelationStore.correlate(null, "unrelated", "{}", "same-label"))
        assertEquals("first", CollaboratorCorrelationStore.correlate(null, "first", "{}", "same-label")?.payloadId)
        assertEquals("second", CollaboratorCorrelationStore.correlate(null, "unrelated", "second.collaborator.invalid", "same-label")?.payloadId)
        assertNull(CollaboratorCorrelationStore.correlate(null, "unrelated", "first.collaborator.invalid second.collaborator.invalid", "same-label"))
    }

    @Test
    fun `unknown explicitly requested payload cannot borrow another correlation`() {
        register("first")
        assertNull(CollaboratorCorrelationStore.correlate("missing", "first", "first.collaborator.invalid", "same-label"))
        assertNull(CollaboratorCorrelationStore.correlate(null, "prefix-first-suffix", "{}", null))
    }

    @Test
    fun `trace extraction ignores body fields that resemble headers`() {
        assertNull(extractTraceId("POST / HTTP/1.1\r\nHost: example.invalid\r\n\r\nX-Request-Id: body-value"))
        assertNull(extractTraceId("POST / HTTP/1.1\nHost: example.invalid\n\ntraceparent: body-value"))
        assertEquals("header-value", extractTraceId("POST / HTTP/1.1\r\nX-Request-Id: header-value\r\n\r\nX-Request-Id: body-value"))
    }
}
