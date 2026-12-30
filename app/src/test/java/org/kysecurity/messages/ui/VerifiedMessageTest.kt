package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.messages.core.crypto.RestoreResult

class VerifiedMessageTest {
    @Test
    fun anUnfinishedRestoreIsNotShownAsDone() {
        val done = RestoreResult(fingerprintHex = "ab", version = 1, restoredSessions = 12, finished = true)
        assertEquals("Device verified (12 sessions restored).", verifiedMessage(done))
        assertEquals(
            "Device verified. Restoring your older messages is not finished (12 sessions so far).",
            verifiedMessage(done.copy(finished = false)),
        )
    }
}
