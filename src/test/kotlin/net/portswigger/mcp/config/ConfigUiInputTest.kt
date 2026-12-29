package net.portswigger.mcp.config

import burp.api.montoya.persistence.PersistedObject
import io.mockk.every
import io.mockk.mockk
import io.mockk.verify
import org.junit.jupiter.api.Test
import java.awt.Container
import javax.swing.JTextField
import javax.swing.SwingUtilities

class ConfigUiInputTest {
    @Test
    fun `host and port are stored without the spaces accepted by validation`() {
        val storage = mockk<PersistedObject>(relaxed = true)
        every { storage.getBoolean(any()) } returns false
        every { storage.getString(any()) } returns ""
        every { storage.getString("host") } returns "127.0.0.1"
        every { storage.getInteger(any()) } returns 9876
        SwingUtilities.invokeAndWait {
            val ui = ConfigUi(McpConfig(storage, mockk(relaxed = true)), emptyList())
            val fields = textFields(ui.component)
            fields.first { it.text == "127.0.0.1" }.text = " localhost "
            fields.first { it.text == "9876" }.text = " 9999 "
            ui.getConfig()
            ui.cleanup()
        }
        verify { storage.setString("host", "localhost") }
        verify { storage.setInteger("port", 9999) }
    }

    private fun textFields(root: Container): List<JTextField> = root.components.flatMap { child ->
        listOfNotNull(child as? JTextField) + if (child is Container) textFields(child) else emptyList()
    }
}
