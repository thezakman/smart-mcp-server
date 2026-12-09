package net.portswigger.mcp

import java.net.URI

/** Endpoint authority validation; never applies to Burp's target-bound requests. */
internal object LocalMcpRequestPolicy {
    private val loopbackHosts = setOf("localhost", "127.0.0.1")
    private val authority = Regex("^([a-zA-Z0-9.-]+)(?::([0-9]{1,5}))?$")

    fun allowedHosts(bindHost: String): Set<String> = loopbackHosts +
        listOf(bindHost.lowercase()).filter { it != "0.0.0.0" && it.isNotBlank() }

    fun validHost(host: String, port: Int, allowedHosts: Set<String> = loopbackHosts): Boolean {
        val match = authority.matchEntire(host) ?: return false
        if (match.groupValues[1].lowercase() !in allowedHosts) return false
        val actualPort = match.groupValues[2].takeIf { it.isNotEmpty() }?.toIntOrNull() ?: 80
        return actualPort in 1..65535 && actualPort == port
    }

    fun validOrigin(origin: String, port: Int, allowedHosts: Set<String> = loopbackHosts): Boolean =
        validUrl(origin, port, allowedHosts, originOnly = true)
    fun validReferer(referer: String, port: Int, allowedHosts: Set<String> = loopbackHosts): Boolean =
        validUrl(referer, port, allowedHosts, originOnly = false)

    private fun validUrl(value: String, port: Int, allowedHosts: Set<String>, originOnly: Boolean): Boolean = try {
        val uri = URI(value)
        uri.scheme.equals("http", ignoreCase = true) && uri.rawUserInfo == null &&
            uri.rawFragment == null && validHost(uri.rawAuthority.orEmpty(), port, allowedHosts) &&
            (!originOnly || (uri.rawPath.isNullOrEmpty() && uri.rawQuery == null))
    } catch (_: Exception) {
        false
    }
}
