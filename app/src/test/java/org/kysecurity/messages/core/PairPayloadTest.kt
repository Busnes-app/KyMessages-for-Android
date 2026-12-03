package org.kysecurity.messages.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class PairPayloadTest {
    private val validSecret = "0123456789abcdef0123456789abcdef0123456789abcdef"
    private val validPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    @Test
    fun parsesKyMessagesJsonQrPayload() {
        val json = """{"action":"ky_pair","app_name":"KyMessages","app_url":"https://chat.example.com","secret":"$validSecret","expires":1800000000}"""
        val parsed = PairPayload.parse(json)
        assertNotNull(parsed)
        assertEquals("https://chat.example.com", parsed!!.origin)
        assertEquals("chat.example.com", parsed.host)
        assertEquals(validSecret, parsed.secret)
        assertNull(parsed.pin)
        assertEquals(1800000000L, parsed.expiresAtEpochSec)
    }

    @Test
    fun parsesJsonQrPayloadWithPin() {
        val json = """{"action":"ky_pair","app_url":"https://chat.example.com:8443/","secret":"$validSecret","pin":"$validPin"}"""
        val parsed = PairPayload.parse(json)
        assertNotNull(parsed)
        assertEquals("https://chat.example.com:8443", parsed!!.origin)
        assertEquals(validPin, parsed.pin)
    }

    @Test
    fun parsesManualPairingUriWithAndWithoutPin() {
        val uri = "kymessages://pair?host=https%3A%2F%2Fchat.example.com&secret=$validSecret"
        val parsed = PairPayload.parse(uri)
        assertNotNull(parsed)
        assertEquals("https://chat.example.com", parsed!!.origin)
        assertEquals(validSecret, parsed.secret)
        assertNull(parsed.pin)

        val pinned = "kymessages://pair?host=https%3A%2F%2Fchat.example.com&secret=$validSecret&pin=sha256%2FAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D"
        val parsedPinned = PairPayload.parse(pinned)
        assertNotNull(parsedPinned)
        assertEquals(validPin, parsedPinned!!.pin)
    }

    @Test
    fun rejectsUnsafeAndMalformedPayloads() {
        assertNull(PairPayload.parse("""{"action":"other","app_url":"https://chat.example.com","secret":"$validSecret"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"http://chat.example.com","secret":"$validSecret"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"https://user:pass@chat.example.com","secret":"$validSecret"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"https://chat.example.com/evil","secret":"$validSecret"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"https://chat.example.com","secret":"short"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"https://chat.example.com","secret":"$validSecret","extra":"no"}"""))
        assertNull(PairPayload.parse("""{"action":"ky_pair","app_url":"https://chat.example.com","secret":"$validSecret","pin":"sha256/bad"}"""))
        assertNull(PairPayload.parse("kymessages://pair?host=http%3A%2F%2F127.0.0.1%3A8080&secret=$validSecret"))
        assertNull(PairPayload.parse("kymessages://pair/extra?host=https%3A%2F%2Fchat.example.com&secret=$validSecret"))
        assertNull(PairPayload.parse("https://chat.example.com/?secret=$validSecret"))
    }

    @Test
    fun allowsLoopbackHttpOnlyWhenExplicitlyEnabledForTests() {
        val json = """{"action":"ky_pair","app_url":"http://127.0.0.1:8080","secret":"$validSecret"}"""
        assertNull(PairPayload.parse(json, allowLoopbackHttp = false))
        assertEquals("http://127.0.0.1:8080", PairPayload.parse(json, allowLoopbackHttp = true)?.origin)
    }

    @Test
    fun validatesSafeBrowserUrls() {
        assertEquals(
            "https://id.krotri.app/authorize?client_id=chat",
            PairPayload.parseSafeBrowserUrl("https://id.krotri.app/authorize?client_id=chat"),
        )
        assertNull(PairPayload.parseSafeBrowserUrl("javascript:alert(1)"))
        assertNull(PairPayload.parseSafeBrowserUrl("http://id.krotri.app/authorize"))
        assertNull(PairPayload.parseSafeBrowserUrl("https://user@id.krotri.app/authorize"))
    }
}
