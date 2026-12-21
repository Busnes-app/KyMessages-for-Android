package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.R
import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallSnapshot
import java.io.File

/** The SFU unrostered warning: E2EE calls keep their text; any other call says the media may be received. */
class UnrosteredWarningTest {

    private fun snapshot(encryption: CallEncryption, unrostered: List<String>) = CallSnapshot(
        callId = "c", roomId = "r", myPeerId = "p_me", mode = CallMode.SFU_LIVEKIT, sfuSticky = false,
        sfuAvailable = true, migrating = false, migrationReason = "", audio = true, video = false,
        screenShare = false, protectIp = true, protectIpPending = false, startedAtMs = 0L, notice = "",
        encryption = encryption, consent = null, tiles = emptyList(), unrostered = unrostered,
    )

    private fun render(s: CallSnapshot): String? = unrosteredWarning(s)?.let { w ->
        if (w.quantity == null) "string:${w.id}:${w.args}" else "plural:${w.id}:${w.quantity}:${w.args}"
    }

    @Test
    fun anEndToEndEncryptedCallKeepsItsWarningAndEveryOtherCallGetsTheRelayOne() {
        assertNull(render(snapshot(CallEncryption.E2EE, emptyList())))
        assertNull(render(snapshot(CallEncryption.RELAY, emptyList())))
        assertEquals(
            "string:${R.string.call_unrostered}:[mallory]",
            render(snapshot(CallEncryption.E2EE, listOf("mallory"))),
        )
        for (mode in listOf(CallEncryption.RELAY, CallEncryption.TRANSIT, CallEncryption.GUESTS)) {
            assertEquals(
                "plural:${R.plurals.call_unrostered_relay}:1:[mallory, 1]",
                render(snapshot(mode, listOf("mallory"))),
            )
            assertEquals(
                "plural:${R.plurals.call_unrostered_relay}:2:[eve, mallory, 2]",
                render(snapshot(mode, listOf("eve", "mallory"))),
            )
        }
    }

    @Test
    fun theRelayTextSaysTheMediaMayBeReceivedAndClaimsNoProtection() {
        val xml = File("src/main/res/values/strings.xml").readText()
        val relay = Regex("""<plurals name="call_unrostered_relay">(.*?)</plurals>""", RegexOption.DOT_MATCHES_ALL)
            .find(xml)!!.groupValues[1]
        val items = Regex("""<item quantity="(\w+)">(.*?)</item>""").findAll(relay).associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(setOf("one", "other"), items.keys)
        for ((q, text) in items) {
            assertTrue(q, text.contains("connected to the relay"))
            assertTrue(q, text.contains("This call is not end-to-end encrypted, so they may receive its audio and video."))
            for (claim in listOf("cannot", "can't", "decrypt", "no key", "safe", "protected")) {
                assertFalse("$q must not say \"$claim\"", text.contains(claim, ignoreCase = true))
            }
        }
        assertTrue(items.getValue("other").contains("%2\$d"))
        assertTrue(
            xml.contains("""<string name="call_unrostered">Someone who is not in this call is connected to its media server: %1${'$'}s</string>"""),
        )
    }
}
