package org.kysecurity.messages.core

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.storage.PendingLogoutEntry
import org.kysecurity.messages.storage.PendingLogoutStorage

@OptIn(ExperimentalCoroutinesApi::class)
class PendingLogoutQueueTest {
    private class MemoryStorage : PendingLogoutStorage {
        private var entries: List<PendingLogoutEntry> = emptyList()
        override fun loadAll(): List<PendingLogoutEntry> = entries
        override fun saveAll(entries: List<PendingLogoutEntry>) {
            this.entries = entries.toList()
        }
    }

    @Test
    fun retriesWithGrowingJitteredBackoffUntilServerConfirmsAndClearsEntry() = runTest {
        val storage = MemoryStorage()
        var nowMs = 1_700_000_000_000L
        var calls = 0
        val callTimes = mutableListOf<Long>()
        val jitterFactors = ArrayDeque(listOf(0.8, 1.2))
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    calls++
                    callTimes += testScheduler.currentTime
                    if (calls >= 3) LogoutAttemptOutcome.CONFIRMED else LogoutAttemptOutcome.RETRY
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs },
                backoffMs = listOf(1_000L, 2_000L, 4_000L),
                jitterFactor = { jitterFactors.removeFirstOrNull() ?: 1.0 },
            )

            queue.enqueue("https://chat.example.test", null, "tok-signout-1")
            runCurrent()
            assertEquals(1, calls)
            assertEquals(1, storage.loadAll().size)

            // First delay = 1000 * 0.8 = 800ms
            advanceTimeBy(799L)
            runCurrent()
            assertEquals(1, calls)

            advanceTimeBy(1L)
            runCurrent()
            assertEquals(2, calls)
            assertEquals(1, storage.loadAll().size)

            // Second delay = 2000 * 1.2 = 2400ms
            advanceTimeBy(2_399L)
            runCurrent()
            assertEquals(2, calls)

            advanceTimeBy(1L)
            runCurrent()
            assertEquals(3, calls)
            assertTrue("entry removed once confirmed", storage.loadAll().isEmpty())
            assertEquals(listOf(0L, 800L, 3_200L), callTimes)
        } finally {
            queueScope.cancel()
        }
    }

    @Test
    fun plain401IsNotDroppedOnFirstTryDuringOutageAndDropsOnlyAfterWindowOrExplicitCode() = runTest {
        val storage = MemoryStorage()
        var nowMs = 1_700_000_000_000L
        var nextOutcome = LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = { nextOutcome },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs },
                backoffMs = listOf(1_000L),
                plainAuthConfirmWindowMs = 60_000L,
                jitterFactor = { 1.0 },
            )

            queue.enqueue("https://chat.example.test", null, "tok-plain-401")
            runCurrent()
            assertEquals(1, storage.loadAll().size)
            assertEquals(nowMs, storage.loadAll().single().firstPlainAuthErrorAtMs)

            // An intervening 5xx/RETRY clears firstPlainAuthErrorAtMs because an outage is active.
            nextOutcome = LogoutAttemptOutcome.RETRY
            nowMs += 30_000L
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(1, storage.loadAll().size)
            assertNull(storage.loadAll().single().firstPlainAuthErrorAtMs)

            // Plain 401 again starts a fresh confirmation window.
            nextOutcome = LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
            nowMs += 1_000L
            advanceTimeBy(1_000L)
            runCurrent()
            val windowStart = storage.loadAll().single().firstPlainAuthErrorAtMs
            assertNotNull(windowStart)

            // Before window elapses -> still kept.
            nowMs = windowStart!! + 59_999L
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(1, storage.loadAll().size)

            // Once confirmation window elapses -> dropped.
            nowMs = windowStart + 60_000L
            advanceTimeBy(1_000L)
            runCurrent()
            assertTrue(storage.loadAll().isEmpty())

            // Explicit session_revoked/expired drops immediately on first try.
            nextOutcome = LogoutAttemptOutcome.EXPLICITLY_ENDED
            queue.enqueue("https://chat.example.test", null, "tok-revoked")
            runCurrent()
            assertTrue(storage.loadAll().isEmpty())
        } finally {
            queueScope.cancel()
        }
    }

    @Test
    fun mergesSameSessionAndLogsInsteadOfSilentlyEvictingWhenLimitReached() = runTest {
        val storage = MemoryStorage()
        val nowMs = 1_700_000_000_000L
        val limitAlerts = mutableListOf<Int>()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs },
                backoffMs = listOf(60_000L),
                maxEntries = 2,
                jitterFactor = { 1.0 },
                onLimitReached = { limitAlerts += it },
            )

            assertTrue(queue.enqueue("https://chat.example.test/", null, "tok-1"))
            assertTrue(queue.enqueue("https://chat.example.test", "sha256/pin", "tok-1"))
            runCurrent()
            assertEquals("same origin+token merges into one entry", 1, storage.loadAll().size)
            assertEquals("sha256/pin", storage.loadAll().single().pin)

            assertTrue(queue.enqueue("https://chat.example.test", null, "tok-2"))
            runCurrent()
            assertEquals(2, storage.loadAll().size)
            assertTrue(limitAlerts.isEmpty())

            // Third distinct token hits limit: returns false, logs explicitly, and does not evict tok-1.
            assertTrue(!queue.enqueue("https://chat.example.test", null, "tok-3"))
            runCurrent()
            assertEquals(listOf(3), limitAlerts)
            assertEquals(listOf("tok-1", "tok-2"), storage.loadAll().map { it.token })
        } finally {
            queueScope.cancel()
        }
    }

    @Test
    fun resumesPendingLogoutOnNextStartAfterProcessDeath() = runTest {
        val storage = MemoryStorage()
        val nowMs = 1_700_000_000_000L
        storage.saveAll(listOf(PendingLogoutEntry("https://chat.example.test", null, "tok-persisted", nowMs)))

        var calls = 0
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    calls++
                    LogoutAttemptOutcome.CONFIRMED
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs + 60_000L },
                jitterFactor = { 1.0 },
            )
            queue.flush()
            advanceUntilIdle()

            assertEquals(1, calls)
            assertTrue(storage.loadAll().isEmpty())
        } finally {
            queueScope.cancel()
        }
    }

    @Test
    fun dropsExpiredPendingLogoutWithoutCallingServer() = runTest {
        val storage = MemoryStorage()
        val queuedAt = 1_700_000_000_000L
        storage.saveAll(listOf(PendingLogoutEntry("https://chat.example.test", null, "tok-expired", queuedAt)))

        var calls = 0
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    calls++
                    LogoutAttemptOutcome.RETRY
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { queuedAt + PendingLogoutQueue.MAX_TOKEN_AGE_MS + 1L },
                jitterFactor = { 1.0 },
            )
            queue.flush()
            advanceUntilIdle()

            assertEquals(0, calls)
            assertTrue(storage.loadAll().isEmpty())
        } finally {
            queueScope.cancel()
        }
    }
}
