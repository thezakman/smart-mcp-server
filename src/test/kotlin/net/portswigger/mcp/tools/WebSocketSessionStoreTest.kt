package net.portswigger.mcp.tools

import burp.api.montoya.core.ByteArray as MontoyaByteArray
import burp.api.montoya.core.Registration
import burp.api.montoya.websocket.BinaryMessage
import burp.api.montoya.websocket.Direction
import burp.api.montoya.websocket.TextMessage
import burp.api.montoya.websocket.extension.ExtensionWebSocket
import burp.api.montoya.websocket.extension.ExtensionWebSocketMessageHandler
import io.mockk.every
import io.mockk.just
import io.mockk.mockk
import io.mockk.runs
import io.mockk.slot
import io.mockk.verify
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class WebSocketSessionStoreTest {
    private val socket = mockk<ExtensionWebSocket>()
    private val registration = mockk<Registration>()
    private val handler = slot<ExtensionWebSocketMessageHandler>()

    init {
        every { socket.registerMessageHandler(capture(handler)) } returns registration
        every { socket.sendTextMessage(any()) } just runs
        every { socket.sendBinaryMessage(any()) } just runs
        every { socket.close() } just runs
        every { registration.isRegistered } returns true
        every { registration.deregister() } just runs
    }

    @Test
    fun `closing detaches handler before external callbacks and is reentrant`() {
        val session = WebSocketSessionStore.add(socket, "ws://example.invalid/socket", "example.invalid", 80, false)
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        val callbackCompleted = java.util.concurrent.atomic.AtomicBoolean(false)
        every { socket.close() } answers { WebSocketSessionStore.close(session.id); Unit }
        every { registration.deregister() } answers {
            callbackCompleted.set(worker.submit<Boolean> {
                !WebSocketSessionStore.metadata(session.id).open
            }.get(1, java.util.concurrent.TimeUnit.SECONDS))
        }
        try {
            WebSocketSessionStore.close(session.id)
            assertTrue(callbackCompleted.get(), "deregistration callback must not block on the store lock")
            verify(exactly = 1) { socket.close() }
            verify(exactly = 1) { registration.deregister() }
        } finally {
            every { registration.deregister() } just runs
            worker.shutdownNow()
        }
    }

    @Test
    fun `eviction deregisters outside the store lock`() {
        repeat(32) {
            WebSocketSessionStore.add(socket, "ws://example.invalid/socket", "example.invalid", 80, false)
            handler.captured.onClose()
        }
        val worker = java.util.concurrent.Executors.newSingleThreadExecutor()
        val callbackCompleted = java.util.concurrent.atomic.AtomicBoolean(false)
        every { registration.deregister() } answers {
            callbackCompleted.set(worker.submit<Boolean> {
                WebSocketSessionStore.list().size == 32
            }.get(1, java.util.concurrent.TimeUnit.SECONDS))
        }
        try {
            WebSocketSessionStore.add(socket, "ws://example.invalid/new", "example.invalid", 80, false)
            assertTrue(callbackCompleted.get(), "eviction callback must not block on the store lock")
        } finally {
            every { registration.deregister() } just runs
            worker.shutdownNow()
        }
    }

    @Test
    fun `close during handler registration deregisters the late handler`() {
        every { socket.registerMessageHandler(any()) } answers {
            WebSocketSessionStore.close(WebSocketSessionStore.list().single().id)
            registration
        }
        val session = WebSocketSessionStore.add(socket, "ws://example.invalid/socket", "example.invalid", 80, false)
        assertFalse(session.open)
        verify(exactly = 1) { registration.deregister() }
        WebSocketSessionStore.close(session.id)
        verify(exactly = 1) { socket.close() }
        verify(exactly = 1) { registration.deregister() }
    }

    @AfterEach
    fun cleanup() = WebSocketSessionStore.closeAll()

    @Test
    fun `session records sent text and received binary with bounded metadata`() {
        val session = WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        val sent = WebSocketSessionStore.sendText(session.id, "hello")

        val binary = mockk<BinaryMessage>()
        every { binary.direction() } returns Direction.SERVER_TO_CLIENT
        val binaryPayload = mockk<MontoyaByteArray>()
        every { binaryPayload.bytes } returns byteArrayOf(1, 2, 3)
        every { binary.payload() } returns binaryPayload
        handler.captured.binaryMessageReceived(binary)

        val messages = WebSocketSessionStore.messages(session.id)
        assertEquals(2, messages.size)
        assertEquals("hello", sent.payload)
        assertEquals("AQID", messages[1].payload)
        assertEquals("BASE64", messages[1].encoding)
        assertEquals(1, WebSocketSessionStore.metadata(session.id).sentCount)
        assertEquals(1, WebSocketSessionStore.metadata(session.id).receivedCount)
    }

    @Test
    fun `remote close prevents later sends and local close is idempotent`() {
        val session = WebSocketSessionStore.add(socket, "ws://example.invalid/socket", "example.invalid", 80, false)
        handler.captured.onClose()

        assertFalse(WebSocketSessionStore.metadata(session.id).open)
        assertThrows(IllegalStateException::class.java) { WebSocketSessionStore.sendText(session.id, "late") }
        assertFalse(WebSocketSessionStore.close(session.id).open)
        assertFalse(WebSocketSessionStore.close(session.id).open)
    }

    @Test
    fun `message retention is bounded and uses stable forward ids`() {
        val session = WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        repeat(70) { index -> WebSocketSessionStore.sendText(session.id, "m$index") }

        val messages = WebSocketSessionStore.messages(session.id)
        assertEquals(64, messages.size)
        assertEquals(7, messages.first().id)
        assertEquals(70, messages.last().id)
    }

    @Test
    fun `polling keeps its position when idle and reports evicted messages`() {
        val session = WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        fun poll(after: Long?) = webSocketMessagePage(session.id, 100, after)
        assertEquals("null", poll(null)["nextAfterMessageId"].toString())
        repeat(3) { WebSocketSessionStore.sendText(session.id, "m$it") }
        assertEquals("3", poll(null)["nextAfterMessageId"].toString())

        val idle = poll(3)
        assertEquals("[]", idle["messages"].toString())
        assertEquals("3", idle["nextAfterMessageId"].toString())
        assertEquals("0", idle["missedMessages"].toString())

        repeat(70) { WebSocketSessionStore.sendText(session.id, "late$it") }
        val resumed = poll(3)
        assertEquals("73", resumed["nextAfterMessageId"].toString())
        assertEquals("6", resumed["missedMessages"].toString())
    }

    @Test
    fun `oversized received message is explicitly truncated`() {
        val session = WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        val text = mockk<TextMessage>()
        every { text.direction() } returns Direction.SERVER_TO_CLIENT
        every { text.payload() } returns "x".repeat(70_000)
        handler.captured.textMessageReceived(text)

        val message = WebSocketSessionStore.messages(session.id).single()
        assertTrue(message.truncated)
        assertEquals(70_000, message.originalBytes)
        assertEquals(65_536, message.storedBytes)
    }

    @Test
    fun `close all closes sockets deregisters handlers and clears sessions`() {
        WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        WebSocketSessionStore.closeAll()

        verify(exactly = 1) { socket.close() }
        verify(exactly = 1) { registration.deregister() }
        assertTrue(WebSocketSessionStore.list().isEmpty())
    }

    @Test
    fun `failed handler registration does not retain a phantom session`() {
        every { socket.registerMessageHandler(any()) } throws IllegalStateException("registration failed")

        assertThrows(IllegalStateException::class.java) {
            WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        }
        assertTrue(WebSocketSessionStore.list().isEmpty())
    }

    @Test
    fun `shutdown during registration deregisters the late handler`() {
        every { socket.registerMessageHandler(any()) } answers {
            WebSocketSessionStore.closeAll()
            registration
        }
        assertThrows(IllegalStateException::class.java) {
            WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        }
        verify(exactly = 1) { socket.close() }
        verify(exactly = 1) { registration.deregister() }
        assertTrue(WebSocketSessionStore.list().isEmpty())
    }

    @Test
    fun `queued callbacks after shutdown do not throw or recreate sessions`() {
        WebSocketSessionStore.add(socket, "wss://example.invalid/socket", "example.invalid", 443, true)
        val callback = handler.captured
        WebSocketSessionStore.closeAll()
        val message = mockk<TextMessage>()
        every { message.direction() } returns Direction.SERVER_TO_CLIENT
        every { message.payload() } returns "late"
        assertDoesNotThrow { callback.textMessageReceived(message) }
        assertDoesNotThrow { callback.onClose() }
        assertTrue(WebSocketSessionStore.list().isEmpty())
    }

    @Test
    fun `cleanup cannot erase sessions registered after its snapshot`() {
        WebSocketSessionStore.add(socket, "wss://example.invalid/old", "example.invalid", 443, true)
        val nextSocket = mockk<ExtensionWebSocket>(relaxed = true)
        val nextRegistration = mockk<Registration>(relaxed = true)
        every { nextSocket.registerMessageHandler(any()) } returns nextRegistration
        every { socket.close() } answers {
            WebSocketSessionStore.add(nextSocket, "wss://example.invalid/new", "example.invalid", 443, true)
        }
        WebSocketSessionStore.closeAll()
        assertEquals("wss://example.invalid/new", WebSocketSessionStore.list().single().endpoint)
        verify(exactly = 0) { nextSocket.close() }
    }
}
