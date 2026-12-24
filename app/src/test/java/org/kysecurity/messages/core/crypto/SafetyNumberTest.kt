package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

/**
 * ky-primitives' shared v1 safety number. `kt/safety-number.json` is a byte-for-byte copy of
 * ky-primitives `kt/testdata/safety-number.json`; CI compares it with the commit in `kt/safety-number.commit`.
 */
class SafetyNumberTest {
    private val vectors = JSONObject(
        javaClass.classLoader!!.getResourceAsStream("kt/safety-number.json")!!.bufferedReader(StandardCharsets.UTF_8).readText(),
    )

    @Test
    fun givesEveryUpstreamNumberFromEitherSide() {
        assertEquals(SafetyNumber.DOMAIN, vectors.getString("domain"))
        val numbers = vectors.getJSONArray("numbers")
        assertTrue(numbers.length() >= 6)
        for (i in 0 until numbers.length()) {
            val c = numbers.getJSONObject(i)
            val note = c.getString("note")
            assertEquals(note, c.getString("digits"), SafetyNumber.digits(c.getString("a"), c.getString("b"), c.getString("app")))
            assertEquals(note, c.getString("digits"), SafetyNumber.digits(c.getString("b"), c.getString("a"), c.getString("app")))
        }
    }

    @Test
    fun refusesEveryUpstreamInvalidInput() {
        val invalid = vectors.getJSONArray("invalid")
        assertTrue(invalid.length() >= 8)
        for (i in 0 until invalid.length()) {
            val c = invalid.getJSONObject(i)
            assertThrows(c.getString("note"), IllegalArgumentException::class.java) {
                SafetyNumber.digits(c.getString("a"), c.getString("b"), c.getString("app"))
            }
        }
    }

    @Test
    fun contactKeysShowTheChatNumber() {
        // The kymessages vector is what Chat web shows for the same two keys, from either side.
        val c = (0 until vectors.getJSONArray("numbers").length()).map { vectors.getJSONArray("numbers").getJSONObject(it) }
            .first { it.getString("app") == "kymessages" }
        assertEquals(c.getString("digits"), ContactKey("u_bob", c.getString("a"), c.getString("b"), false).safetyNumber)
        assertEquals(c.getString("digits"), ContactKey("u_alice", c.getString("b"), c.getString("a"), false).safetyNumber)
    }
}
