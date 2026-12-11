package org.kysecurity.messages.core

import org.junit.Assert.assertEquals
import org.junit.Test
import java.net.URI

/**
 * Table-driven cases for [PairPayload.hostPort]. Java's URI leaves the host null for names it
 * can't parse as a server authority (such as `chat.123`), so hostPort reads the raw authority
 * then. Each row also pins which branch it takes, so a JDK change can't silently move a case.
 */
class PairPayloadHostPortTest {
    private data class Case(val url: String, val viaRawAuthority: Boolean, val expected: Pair<String, Int>?)

    private val cases = listOf(
        // Raw-authority branch: accepted.
        Case("https://chat.123", true, "chat.123" to -1),
        Case("https://chat.123:8443", true, "chat.123" to 8443),
        Case("https://CHAT.123.", true, "chat.123" to -1),
        Case("https://chat.123:", true, "chat.123" to -1),
        // Raw-authority branch: refused.
        Case("https://chat.123:0", true, null),
        Case("https://chat.123:65536", true, null),
        Case("https://u@chat.123", true, null),
        Case("https://chat.123..", true, null),
        Case("https://chat_x.123", true, null),
        Case("https://ｃhat.123", true, null),
        Case("https://chat%2E123", true, null),
        Case("https://-bad.123", true, null),
        Case("https://a.b-.123", true, null),
        Case("https://127.1", true, null),
        Case("https://0x7f.0.0.1", true, null),
        // URI-host branch.
        Case("https://10.0.0.7", false, "10.0.0.7" to -1),
        Case("https://chat.example.test.:443", false, "chat.example.test" to 443),
        Case("https://[::1]:8443", false, "[::1]" to 8443),
        Case("https://[0:0:0:0:0:0:0:1]", false, "[::1]" to -1),
        Case("https://2130706433", false, null),
        Case("https://[::ffff:1.2.3.4]", false, null),
        Case("https://[fe80::1%25eth0]", false, null),
        Case("https://chat.example.test:99999", false, null),
    )

    @Test
    fun hostPortTable() {
        for (c in cases) {
            val uri = URI(c.url)
            assertEquals("${c.url}: branch", c.viaRawAuthority, uri.host == null)
            assertEquals(c.url, c.expected, PairPayload.hostPort(uri))
        }
    }
}
