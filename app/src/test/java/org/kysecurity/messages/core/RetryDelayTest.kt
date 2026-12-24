package org.kysecurity.messages.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RetryDelayTest {
    @Test
    fun waitsDoubleUpToTheCapAndHalfOfEachIsRandom() {
        fun waits(random: Double) = RetryDelay(1_000L, 15_000L) { random }.let { d -> (0..6).map(d::forAttempt) }
        assertEquals(listOf(500L, 1_000L, 2_000L, 4_000L, 7_500L, 7_500L, 7_500L), waits(0.0))
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 8_000L, 15_000L, 15_000L, 15_000L), waits(1.0))
        assertEquals("a socket down for days", 15_000L, RetryDelay(1_000L, 15_000L) { 1.0 }.forAttempt(Int.MAX_VALUE))
    }

    @Test
    fun twoPhonesDoNotShareTheirWaits() {
        val delay = RetryDelay(1_000L, 15_000L)
        val seen = List(200) { delay.forAttempt(0) }
        assertTrue(seen.all { it in 500L..1_000L })
        assertTrue("${seen.distinct().size}", seen.distinct().size > 50)
    }
}
