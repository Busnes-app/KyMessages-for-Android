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
    fun retriesWithGrowingBackoffUntilServerConfirmsAndClearsEntry() = runTest {
        val storage = MemoryStorage()
        var nowMs = 1_700_000_000_000L
        var calls = 0
        val callTimes = mutableListOf<Long>()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    calls++
                    callTimes += testScheduler.currentTime
                    calls >= 3
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs },
                backoffMs = listOf(1_000L, 2_000L, 4_000L),
            )

            queue.enqueue("https://chat.example.test", null, "tok-signout-1")
            runCurrent()
            assertEquals(1, calls)
            assertEquals(1, storage.loadAll().size)

            advanceTimeBy(999L)
            runCurrent()
            assertEquals(1, calls)

            advanceTimeBy(1L)
            runCurrent()
            assertEquals(2, calls)
            assertEquals(1, storage.loadAll().size)

            advanceTimeBy(1_999L)
            runCurrent()
            assertEquals(2, calls)

            advanceTimeBy(1L)
            runCurrent()
            assertEquals(3, calls)
            assertTrue("entry removed once confirmed", storage.loadAll().isEmpty())
            assertEquals(listOf(0L, 1_000L, 3_000L), callTimes)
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
                    true
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { nowMs + 60_000L },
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
                    false
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { queuedAt + PendingLogoutQueue.MAX_TOKEN_AGE_MS + 1L },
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
