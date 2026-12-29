package net.portswigger.mcp.schema

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.portswigger.mcp.tools.SelectBurpTool
import net.portswigger.mcp.tools.SelectOrganizerItem
import net.portswigger.mcp.tools.SelectRepeaterTab
import net.portswigger.mcp.tools.coerceIntegralArguments
import net.portswigger.mcp.tools.GetScannerIssues
import net.portswigger.mcp.tools.GetProxyHttpHistory
import net.portswigger.mcp.tools.GetOrganizerItems
import net.portswigger.mcp.tools.GetOrganizerItemsRegex
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

class JsonSchemaContractTest {
    @Test
    fun `raw request mode is optional across HTTP and upgrade tools`() {
        for (type in listOf(net.portswigger.mcp.tools.SendHttp1Request::class,
            net.portswigger.mcp.tools.CreateRepeaterTab::class, net.portswigger.mcp.tools.SendToIntruder::class,
            net.portswigger.mcp.tools.OpenWebSocket::class)) {
            val schema = type.asInputSchema()
            assertEquals("boolean", schema.properties!!.getValue("normalizeLineEndings").jsonObject.getValue("type").jsonPrimitive.content)
            org.junit.jupiter.api.Assertions.assertFalse(schema.required.orEmpty().contains("normalizeLineEndings"))
        }
        val defaults = Json.decodeFromString<net.portswigger.mcp.tools.SendHttp1Request>(
            """{"content":"test","targetHostname":"example.invalid","targetPort":80,"usesHttps":false}""")
        org.junit.jupiter.api.Assertions.assertTrue(defaults.normalizeLineEndings)
    }

    @Test
    fun `navigation focus is optional and defaults to no focus request`() {
        for (type in listOf(SelectBurpTool::class, SelectOrganizerItem::class, SelectRepeaterTab::class)) {
            val schema = type.asInputSchema()
            assertEquals("boolean", schema.properties!!.getValue("bringToFront").jsonObject.getValue("type").jsonPrimitive.content)
            org.junit.jupiter.api.Assertions.assertFalse(schema.required.orEmpty().contains("bringToFront"))
        }
        org.junit.jupiter.api.Assertions.assertFalse(Json.decodeFromString<SelectBurpTool>("""{"tool":"REPEATER"}""").bringToFront)
        org.junit.jupiter.api.Assertions.assertFalse(Json.decodeFromString<SelectOrganizerItem>("""{"id":1}""").bringToFront)
        org.junit.jupiter.api.Assertions.assertFalse(Json.decodeFromString<SelectRepeaterTab>("""{"tabId":"repeater-tab-1"}""").bringToFront)
        org.junit.jupiter.api.Assertions.assertTrue(Json.decodeFromString<SelectBurpTool>("""{"tool":"REPEATER","bringToFront":true}""").bringToFront)
    }

    @Test
    fun `legacy page schemas advertise their runtime bounds`() {
        for (type in listOf(GetScannerIssues::class, GetProxyHttpHistory::class,
            GetOrganizerItems::class, GetOrganizerItemsRegex::class)) {
            val properties = type.asInputSchema().properties!!
            val count = properties.getValue("count").jsonObject
            val offset = properties.getValue("offset").jsonObject
            assertEquals("1", count.getValue("minimum").jsonPrimitive.content)
            assertEquals("100", count.getValue("maximum").jsonPrimitive.content)
            assertEquals("0", offset.getValue("minimum").jsonPrimitive.content)
        }
    }

    @Serializable
    private data class LongInput(val id: Long)

    @Test
    fun `large integers and integral decimals retain their exact value`() {
        for ((raw, expected) in listOf(
            "9007199254740993" to 9007199254740993L,
            "9007199254740993.0" to 9007199254740993L,
            "9223372036854775807" to Long.MAX_VALUE,
            "-9223372036854775808.0" to Long.MIN_VALUE,
            "5e2" to 500L
        )) {
            val input = Json.parseToJsonElement("{\"id\":$raw}").jsonObject
            val normalized = coerceIntegralArguments(input, LongInput::class)
            assertEquals(expected, Json.decodeFromJsonElement(LongInput.serializer(), normalized).id, raw)
        }
    }

    @Test
    fun `fractional and overflowing integers are rejected without rounding or clamping`() {
        for (raw in listOf("1.0000000000000001", "9223372036854775808", "-9223372036854775809", "1e1000000000")) {
            val input = Json.parseToJsonElement("{\"id\":$raw}").jsonObject
            val normalized = coerceIntegralArguments(input, LongInput::class)
            assertEquals(input, normalized)
            assertThrows(SerializationException::class.java) {
                Json.decodeFromJsonElement(LongInput.serializer(), normalized)
            }
        }
    }

    @Serializable
    private data class Input(
        @ToolField("Number of items.", minimum = 1, maximum = 100, example = "20")
        val count: Int = 20,
        @ToolField("Display mode.", enumValues = ["SUMMARY", "DETAIL"])
        val mode: String
    )

    @Test
    fun `schema includes semantic field constraints`() {
        val properties = Input::class.asInputSchema().properties!!
        val count = properties["count"]!!.jsonObject
        val mode = properties["mode"]!!.jsonObject

        assertEquals("Number of items.", count["description"]!!.jsonPrimitive.content)
        assertEquals("1", count["minimum"]!!.jsonPrimitive.content)
        assertEquals("100", count["maximum"]!!.jsonPrimitive.content)
        assertEquals(listOf("SUMMARY", "DETAIL"), mode["enum"]!!.jsonArray.map { it.jsonPrimitive.content })
    }

    @Test
    fun `whole decimal values are normalized for integral inputs`() {
        val normalized = coerceIntegralArguments(
            kotlinx.serialization.json.buildJsonObject {
                put("count", kotlinx.serialization.json.JsonPrimitive(5.0))
                put("mode", kotlinx.serialization.json.JsonPrimitive("SUMMARY"))
            },
            Input::class
        )

        assertEquals("5", normalized["count"]!!.jsonPrimitive.content)
    }
}
