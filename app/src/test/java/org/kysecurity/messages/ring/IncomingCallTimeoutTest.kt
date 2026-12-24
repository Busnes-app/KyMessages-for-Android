package org.kysecurity.messages.ring

import org.junit.Assert.assertEquals
import org.junit.Test

class IncomingCallTimeoutTest {
    @Test
    fun anIncomingCallEndsWithItsRingOrTheConfirmationWhicheverIsFirst() {
        assertEquals(45_000L, RingNotificationManager.incomingCallTimeoutMs(45_000L, null))
        assertEquals(45_000L, RingNotificationManager.incomingCallTimeoutMs(45_000L, 60_000L))
        assertEquals(5_000L, RingNotificationManager.incomingCallTimeoutMs(45_000L, 5_000L))
        for (left in listOf(0L, -5L)) {
            assertEquals("0 would mean forever", 1L, RingNotificationManager.incomingCallTimeoutMs(left, null))
            assertEquals("0 would mean forever", 1L, RingNotificationManager.incomingCallTimeoutMs(45_000L, left))
        }
    }
}
