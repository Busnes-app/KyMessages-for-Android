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
import org.kysecurity.messages.storage.PendingLogoutLoadResult
import org.kysecurity.messages.storage.PendingLogoutStorage

@OptIn(ExperimentalCoroutinesApi::class)
class PendingLogoutQueueTest {
    private class MemoryStorage : PendingLogoutStorage {
        private var entries: List<PendingLogoutEntry> = emptyList()
        override fun loadResult(): PendingLogoutLoadResult =
            if (entries.isEmpty()) PendingLogoutLoadResult.Empty else PendingLogoutLoadResult.Entries(entries)
        override fun saveAllChecked(entries: List<PendingLogoutEntry>): Boolean {
            this.entries = entries.toList()
            return true
        }
    }

    @Test
    fun retriesWithGrowingJitteredBackoffUntilServerConfirmsAndClearsEntry() = runTest {
        val storage = MemoryStorage()
        val baseNow = 1_700_000_000_000L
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
                clockMs = { baseNow + testScheduler.currentTime },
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
    fun plain401NeverDropsEarlyBacksOffToSixHoursAndLegacyFieldLoadsCleanly() = runTest {
        val storage = MemoryStorage()
        val baseNow = 1_700_000_000_000L
        var nextOutcome = LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
        var attempts = 0
        // Legacy entry persisted by an earlier version with firstPlainAuthErrorAtMs set must load cleanly.
        storage.saveAll(
            listOf(
                PendingLogoutEntry(
                    origin = "https://chat.example.test",
                    pin = null,
                    token = "tok-plain-401",
                    queuedAtMs = baseNow,
                    firstPlainAuthErrorAtMs = baseNow - 7L * 24 * 60 * 60 * 1000,
                ),
            ),
        )
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    attempts++
                    nextOutcome
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { baseNow + testScheduler.currentTime },
                backoffMs = listOf(1_000L, 60L * 60 * 1000),
                plainAuthBackoffMs = listOf(1_000L, 6L * 60 * 60 * 1000),
                jitterFactor = { 1.0 },
            )

            queue.flush()
            runCurrent()
            assertEquals(1, attempts)
            assertEquals("never dropped on plain 401 even with old legacy timestamp", 1, storage.loadAll().size)

            // 1s later -> second plain 401 -> backs off 6 hours!
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(2, attempts)
            assertEquals(1, storage.loadAll().size)

            // 5h 59m later -> still waiting, not noisy, still kept!
            advanceTimeBy(6L * 60 * 60 * 1000 - 1_000L)
            runCurrent()
            assertEquals(2, attempts)
            assertEquals(1, storage.loadAll().size)

            // At 6h -> retried; once server answers EXPLICITLY_ENDED, entry is removed!
            nextOutcome = LogoutAttemptOutcome.EXPLICITLY_ENDED
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(3, attempts)
            assertTrue(storage.loadAll().isEmpty())
        } finally {
            queueScope.cancel()
        }
    }

    @Test
    fun sixtyFourPlain401EntriesNeverBlockOrDelayNewSignOutAndNewEntryDeliversFirst() = runTest {
        val storage = MemoryStorage()
        val baseNow = 1_700_000_000_000L
        val oldTokens = (1..64).map { "tok-old-plain401-$it" }
        storage.saveAll(
            oldTokens.mapIndexed { idx, tok ->
                PendingLogoutEntry("https://chat.example.test", null, tok, baseNow + idx)
            },
        )
        var serverUp = false
        val deliveredOrder = mutableListOf<String>()
        val newSignOutAttempts = mutableListOf<Long>()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = { entry ->
                    if (entry.token == "tok-new-signout") {
                        newSignOutAttempts += testScheduler.currentTime
                        if (serverUp) {
                            deliveredOrder += entry.token
                            LogoutAttemptOutcome.CONFIRMED
                        } else {
                            LogoutAttemptOutcome.RETRY
                        }
                    } else {
                        if (serverUp) {
                            deliveredOrder += entry.token
                        }
                        LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
                    }
                },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { baseNow + testScheduler.currentTime },
                jitterFactor = { 1.0 },
            )

            // Push all 64 old plain-401 entries all the way to their 6-hour backoff step.
            queue.flush()
            runCurrent()
            for (step in PendingLogoutQueue.DEFAULT_PLAIN_AUTH_BACKOFF_MS.dropLast(1)) {
                advanceTimeBy(step)
                runCurrent()
            }
            assertEquals(64, storage.loadAll().size)

            // Now all 64 old entries are sleeping for 6 hours. Enqueue a brand-new sign-out while
            // the server is down -> accepted immediately (queue cap 512) and tried right away!
            val accepted = queue.enqueue("https://chat.example.test", null, "tok-new-signout")
            assertTrue("65th entry accepted without being blocked by 64 plain-401 entries", accepted)
            val enqueueTime = testScheduler.currentTime
            runCurrent()
            assertEquals("new sign-out tried immediately", listOf(enqueueTime), newSignOutAttempts)

            // 1 second later (NOT 6 hours!), new sign-out retries at its own 1s step!
            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(listOf(enqueueTime, enqueueTime + 1_000L), newSignOutAttempts)

            // Server recovers; flush(resetBackoff = true) simulates regained network -> new sign-out
            // is delivered FIRST ahead of the 64 old plain-401 entries!
            serverUp = true
            queue.flush(resetBackoff = true)
            runCurrent()
            assertTrue(deliveredOrder.isNotEmpty())
            assertEquals("new sign-out delivered FIRST", "tok-new-signout", deliveredOrder.first())
            assertTrue("new sign-out removed once confirmed", storage.loadAll().none { it.token == "tok-new-signout" })
            assertEquals("64 plain-401 entries remain without silent drop", 64, storage.loadAll().size)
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

    @Test
    fun transientlyUnreadableQueuePreservesSealedFileRefusesNewEntriesAndFlushesOnceReadableAcrossRestart() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("kymessages-logout-unreadable-").toFile()
        val queueFile = java.io.File(dir, org.kysecurity.messages.storage.PendingLogoutStore.FILENAME)
        var keystoreLocked = false
        val store = org.kysecurity.messages.storage.PendingLogoutStore(
            file = queueFile,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ ->
                if (keystoreLocked) {
                    throw java.security.KeyStoreException("DEVICE_LOCKED")
                }
                s
            },
        )
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope1 = CoroutineScope(dispatcher + SupervisorJob())
        val confirmedTokens = mutableListOf<String>()
        try {
            // 1. Seed one pending logout entry while storage is readable and server is down.
            val queue1 = PendingLogoutQueue(
                storage = store,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = scope1,
                dispatcher = dispatcher,
                backoffMs = listOf(1_000L),
                jitterFactor = { 1.0 },
            )
            assertTrue(queue1.enqueue("https://chat.example.test", null, "tok-existing-1"))
            runCurrent()
            assertTrue("sealed file exists on disk", queueFile.exists())

            // 2. Keystore locks -> loadResult returns Unreadable(permanentKeyLoss=false), file is NOT deleted,
            // and enqueue of a new logout returns false so sign-out stays in SIGNING_OUT!
            keystoreLocked = true
            val unreadable = store.loadResult()
            assertTrue(unreadable is PendingLogoutLoadResult.Unreadable)
            assertEquals(false, (unreadable as PendingLogoutLoadResult.Unreadable).permanentKeyLoss)
            assertTrue("unreadable file must NOT be deleted", queueFile.exists())
            assertEquals(false, queue1.enqueue("https://chat.example.test", null, "tok-new-2"))
            runCurrent()
            assertTrue("file still untouched after failed enqueue", queueFile.exists())
            // Advance past one retry tick while still locked -> file stays intact!
            advanceTimeBy(1_000L)
            runCurrent()
            assertTrue("file still untouched after unreadable flush tick", queueFile.exists())
        } finally {
            scope1.cancel()
        }

        // 3. Simulated restart: Keystore unlocks -> existing entry is STILL THERE and flushed to server!
        keystoreLocked = false
        val scope2 = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val loadedAfterRestart = store.loadResult() as PendingLogoutLoadResult.Entries
            assertEquals(listOf("tok-existing-1"), loadedAfterRestart.entries.map { it.token })

            val queue2 = PendingLogoutQueue(
                storage = store,
                sendLogout = { entry ->
                    confirmedTokens += entry.token
                    LogoutAttemptOutcome.CONFIRMED
                },
                scope = scope2,
                dispatcher = dispatcher,
                backoffMs = listOf(1_000L),
                jitterFactor = { 1.0 },
            )
            queue2.flush(resetBackoff = true)
            runCurrent()
            assertEquals(listOf("tok-existing-1"), confirmedTokens)
            assertEquals(PendingLogoutLoadResult.Empty, store.loadResult())
        } finally {
            scope2.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun permanentKeyLossSetsAsideQueueFileInsteadOfDeletingItAndAllowsSubsequentEnqueues() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("kymessages-logout-permloss-").toFile()
        val queueFile = java.io.File(dir, org.kysecurity.messages.storage.PendingLogoutStore.FILENAME)
        var simulateKeyMissing = false
        val store = org.kysecurity.messages.storage.PendingLogoutStore(
            file = queueFile,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ ->
                if (simulateKeyMissing) {
                    throw org.kysecurity.messages.storage.KeystoreKeyMissingException("org.kysecurity.messages.pending_logout.v1")
                }
                s
            },
        )
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            assertTrue(store.saveAllChecked(listOf(PendingLogoutEntry("https://chat.example.test", null, "tok-lost", 1_000L))))
            assertTrue(queueFile.exists())

            simulateKeyMissing = true
            val res = store.loadResult() as PendingLogoutLoadResult.Unreadable
            assertTrue("missing Keystore alias is permanent key loss", res.permanentKeyLoss)
            assertTrue("loadResult itself never deletes or moves the file", queueFile.exists())

            val queue = PendingLogoutQueue(
                storage = store,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { 123_456L },
                backoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            // Enqueue detects permanent key loss, atomically sets aside the old file, and saves the new entry.
            simulateKeyMissing = true
            // Once set aside, the new entry will be readable under a fresh key.
            var calls = 0
            val recoveringStore = org.kysecurity.messages.storage.PendingLogoutStore(
                file = queueFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ ->
                    calls++
                    if (calls == 1) {
                        throw javax.crypto.AEADBadTagException("wrong key")
                    }
                    s
                },
            )
            val queue2 = PendingLogoutQueue(
                storage = recoveringStore,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = queueScope,
                dispatcher = dispatcher,
                clockMs = { 777_000L },
                backoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            assertTrue(queue2.enqueue("https://chat.example.test", null, "tok-fresh"))
            runCurrent()
            val setAside = java.io.File(dir, "${org.kysecurity.messages.storage.PendingLogoutStore.FILENAME}.corrupt.777000")
            assertTrue("old unrecoverable file was set aside, not deleted", setAside.exists())
            assertEquals(listOf("tok-fresh"), (recoveringStore.loadResult() as PendingLogoutLoadResult.Entries).entries.map { it.token })
        } finally {
            queueScope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun failedMoveDuringSaveReportsFailureKeepingSignOutPendingThenSucceedsOnceMoveWorks() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("kymessages-logout-movefail-").toFile()
        val queueFile = java.io.File(dir, org.kysecurity.messages.storage.PendingLogoutStore.FILENAME)
        var failMove = false
        val store = org.kysecurity.messages.storage.PendingLogoutStore(
            file = queueFile,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ -> s },
            moveFile = { src, dst ->
                if (failMove) throw java.io.IOException("simulated move failure")
                org.kysecurity.messages.core.session.AtomicFileOps.moveReplacing(src, dst)
            },
        )
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = store,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = queueScope,
                dispatcher = dispatcher,
                backoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            // Seed one existing entry cleanly.
            assertTrue(queue.enqueue("https://chat.example.test", null, "tok-old"))
            runCurrent()
            val originalBytes = queueFile.readBytes()

            // Move fails once -> enqueue MUST return false and leave the original queue file untouched!
            failMove = true
            assertEquals(false, queue.enqueue("https://chat.example.test", null, "tok-second"))
            runCurrent()
            assertTrue(queueFile.readBytes().contentEquals(originalBytes))
            assertEquals(
                listOf("tok-old"),
                (store.loadResult() as PendingLogoutLoadResult.Entries).entries.map { it.token },
            )

            // Once the move works -> enqueue succeeds and both tokens are durably persisted!
            failMove = false
            assertTrue(queue.enqueue("https://chat.example.test", null, "tok-second"))
            runCurrent()
            assertEquals(
                listOf("tok-old", "tok-second"),
                (store.loadResult() as PendingLogoutLoadResult.Entries).entries.map { it.token },
            )
        } finally {
            queueScope.cancel()
            dir.deleteRecursively()
        }
    }

    @Test
    fun failedSetAsideLeavesOriginalUnreadableFileUnchangedAndRefusesOverwrite() = runTest {
        val dir = java.nio.file.Files.createTempDirectory("kymessages-logout-setasidefail-").toFile()
        val queueFile = java.io.File(dir, org.kysecurity.messages.storage.PendingLogoutStore.FILENAME)
        val originalCorruptBytes = "unreadable-sealed-bytes".toByteArray(Charsets.UTF_8)
        queueFile.writeBytes(originalCorruptBytes)

        val store = org.kysecurity.messages.storage.PendingLogoutStore(
            file = queueFile,
            sealBytes = { p, _ -> p },
            openBytes = { _, _ -> throw javax.crypto.AEADBadTagException("permanent key mismatch") },
            moveFile = { _, _ -> throw java.io.IOException("set-aside move failed") },
        )
        val dispatcher = StandardTestDispatcher(testScheduler)
        val queueScope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val queue = PendingLogoutQueue(
                storage = store,
                sendLogout = { LogoutAttemptOutcome.RETRY },
                scope = queueScope,
                dispatcher = dispatcher,
                backoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            // Set-aside fails -> enqueue MUST return false and MUST NOT overwrite or delete the original file!
            assertEquals(false, queue.enqueue("https://chat.example.test", null, "tok-new"))
            runCurrent()
            assertTrue("original unreadable file still exists", queueFile.exists())
            assertTrue("original file bytes completely unchanged", queueFile.readBytes().contentEquals(originalCorruptBytes))
        } finally {
            queueScope.cancel()
            dir.deleteRecursively()
        }
    }
}
