package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

/** A new device takes over the key backup page by page, keeps what it has, and goes on later. */
class RestoreByPagesTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private var now = 1_900_000_000_000L
    private val oldStorage = InMemoryCryptoStorage()
    private val old = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), oldStorage, clockMs = { now })
    private val recovery = old.setupIdentity().recoveryKey
    private val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage()).also { it.setupIdentity() }
    private val rooms = (10 until 45).map { "r$it" }
    private val envelopes = rooms.associateWith { bobSends(it) }
    private val fresh = InMemoryCryptoStorage()

    init {
        assertEquals(rooms.size, old.receiveToDevice().size)
        assertEquals(rooms.size, old.flushBackup())
        server.backupPageSize = 1
    }

    private fun bobSends(room: String) =
        bob.encryptRoomMessage(room, listOf("usr_alice", "usr_bob"), RoomMessageInner(room, "text", room))

    /** The next upload meets the deletion, and everything goes up again with it. */
    private fun backupIsMadeAgain() {
        server.clientFor("usr_alice").deleteBackup(1L)
        bobSends("r99")
        old.receiveToDevice()
        old.flushBackup()
        assertEquals(rooms.size + 1, server.backedUp("usr_alice"))
    }

    /** The server for the new device; [page] may change or fail its n-th answer, counted from 1. */
    private inner class Pages(
        private val real: KeyServerClient = server.clientFor("usr_alice"),
        private val page: (n: Int, answer: BackupPageResponse) -> BackupPageResponse = { _, answer -> answer },
    ) : KeyServerClient by real {
        private var asked = 0
        override fun getBackup(version: Long, afterRoom: String, afterSender: String, afterSession: String) =
            page(++asked, real.getBackup(version, afterRoom, afterSender, afterSession))
    }

    private fun offlineAt(stop: Int) = Pages { n, answer -> if (n >= stop) throw IOException("offline") else answer }

    private fun open(client: KeyServerClient = Pages(), storage: CryptoStorage = fresh) =
        CryptoEngine.open("usr_alice", client, storage, clockMs = { now })

    private fun marker() = fresh.load().backupRereading
    private fun kept() = fresh.load().inboundSessions.size
    private fun readsFrom() = server.backupReads.toList().also { server.backupReads.clear() }

    private fun assertComplete(engine: CryptoEngine) {
        assertNull(marker())
        assertFalse(engine.restoreUnfinished.value)
        for ((room, envelope) in envelopes) {
            val opened = engine.decryptRoomMessage(SealedRoomMessage("m_$room", room, "usr_bob", envelope))
            assertTrue("$room: $opened", opened is DecryptedMessageResult.Decrypted)
            opened as DecryptedMessageResult.Decrypted
            assertEquals(Triple(room, true, false), Triple(opened.inner.body, opened.restoredFromBackup, opened.authenticated))
        }
    }

    @Test
    fun aRestoreStoresAFewPagesAtATime() {
        val saved = ArrayList<Int>()
        val counting = object : CryptoStorage by fresh {
            override fun save(snapshot: CryptoSnapshot) {
                fresh.save(snapshot)
                saved += snapshot.inboundSessions.size
            }
        }
        val engine = open(storage = counting)
        val result = engine.restoreWithRecoveryKey(recovery)
        assertEquals(rooms.size to true, result.restoredSessions to result.finished)
        assertEquals(listOf(25, 35), saved.filter { it > 0 }.distinct())
        assertComplete(engine)
    }

    @Test
    fun aRestoreShowsAsRunningOnlyWhileItTakesInKeys() {
        lateinit var engine: CryptoEngine
        val shown = ArrayList<Boolean>()
        fun watching(stop: Int = Int.MAX_VALUE) = Pages { n, answer ->
            shown += engine.restoring.value
            if (n >= stop) throw IOException("offline") else answer
        }
        engine = open(watching(stop = 4))
        engine.restoreWithRecoveryKey(recovery)
        assertEquals("from the first keys on", listOf(false, true, true, true), shown)
        assertFalse("not once it stopped", engine.restoring.value)
        assertTrue(engine.restoreUnfinished.value)

        shown.clear()
        engine = open(watching())
        engine.flushBackup()
        assertEquals("not in the background", setOf(false), shown.toSet())
        assertComplete(engine)

        shown.clear()
        fresh.clear()
        engine = open(Pages { _, answer -> answer.copy(sessions = emptyList(), more = false).also { shown += engine.restoring.value } })
        engine.restoreWithRecoveryKey(recovery)
        assertEquals("not for an empty backup", listOf(false), shown)
        assertFalse(engine.restoring.value)
    }

    @Test
    fun aStoppedRestoreKeepsItsPagesAndGoesOn() {
        for (stop in 1..rooms.size) {
            fresh.clear()
            readsFrom()
            val engine = open(offlineAt(stop))
            val result = engine.restoreWithRecoveryKey(recovery)
            assertEquals("stopped at $stop", stop - 1 to false, result.restoredSessions to result.finished)
            assertTrue(engine.restoreUnfinished.value)
            assertEquals(stop - 1, kept())
            assertThrows(IOException::class.java) { engine.flushBackup() }
            assertTrue("still unfinished", engine.restoreUnfinished.value)
            readsFrom()

            val later = open()
            assertTrue("shown after a new start", later.restoreUnfinished.value)
            assertEquals(IdentityState.VERIFIED, later.identityStatus().state)
            later.flushBackup()
            assertEquals(if (stop == 1) "" else rooms[stop - 2], readsFrom().first())
            assertComplete(later)
        }
    }

    @Test
    fun aLaterCopyReceivedMeanwhileDoesNotReplaceTheOneInTheBackup() {
        val room = rooms.last()
        val engine = open(offlineAt(3))
        assertFalse(engine.restoreWithRecoveryKey(recovery).finished)
        // Bob goes on in the same session, so the new device gets it from the second message on.
        val second = bobSends(room)
        assertEquals(1, engine.receiveToDevice().size)
        assertEquals(listOf(1L), fresh.load().inboundSessions.values.filter { it.roomId == room }.map { it.firstIndex.toLong() })
        assertThrows(IOException::class.java) { engine.flushBackup() }
        assertTrue(fresh.load().backupQueue.isEmpty())
        assertEquals(listOf(0L), server.backupStartsAt("usr_alice", room))

        val later = open()
        later.flushBackup()
        assertComplete(later)
        assertTrue(later.decryptRoomMessage(SealedRoomMessage("m_2", room, "usr_bob", second)) is DecryptedMessageResult.Decrypted)
        assertEquals(listOf(0L), server.backupStartsAt("usr_alice", room))
    }

    @Test
    fun aRestoreThatEndsAtAnySaveCanBeFinished() {
        var stop = 0
        var stopped = true
        while (stopped) {
            stop++
            for (written in listOf(false, true)) {
                fresh.clear()
                var saves = 0
                stopped = false
                val dying = object : CryptoStorage by fresh {
                    private fun orStop(write: () -> Unit) {
                        if (++saves < stop) return write()
                        if (saves == stop && written) write()
                        stopped = true
                        throw IOException("stopped")
                    }

                    override fun save(snapshot: CryptoSnapshot) = orStop { fresh.save(snapshot) }
                    override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) =
                        orStop { fresh.saveBeside(snapshot, change) }
                }
                runCatching { open(storage = dying).restoreWithRecoveryKey(recovery) }
                val later = open()
                if (later.identityStatus().state == IdentityState.VERIFIED) later.flushBackup() else later.restoreWithRecoveryKey(recovery)
                assertComplete(later)
            }
        }
        assertTrue("$stop saves", stop > 5)
    }

    @Test
    fun aRestoreAskedForAgainGoesOnInTheSameBackup() {
        open(offlineAt(16)).restoreWithRecoveryKey(recovery)
        readsFrom()
        val engine = open()
        assertEquals(rooms.size - 15, engine.restoreWithRecoveryKey(recovery).restoredSessions)
        assertEquals(rooms[14], readsFrom().first())
        assertComplete(engine)
    }

    @Test
    fun anotherBackupIsReadFromTheStart() {
        open(offlineAt(16)).restoreWithRecoveryKey(recovery)
        backupIsMadeAgain()
        readsFrom()
        val later = open()
        later.flushBackup()
        assertEquals(listOf(rooms[14], "", rooms[0]), readsFrom().take(3))
        assertComplete(later)
    }

    @Test
    fun anotherBackupIsReadFromTheStartWhenAskedForAgainToo() {
        open(offlineAt(16)).restoreWithRecoveryKey(recovery)
        backupIsMadeAgain()
        readsFrom()
        val engine = open()
        engine.restoreWithRecoveryKey(recovery)
        assertEquals(listOf("", rooms[0]), readsFrom().take(2))
        assertComplete(engine)
    }

    @Test
    fun aBackupThatKeepsChangingEndsTheRun() {
        var next = 100L
        val changing = Pages { _, answer -> answer.copy(generation = next++) }
        val engine = open(changing)
        assertFalse(engine.restoreWithRecoveryKey(recovery).finished)
        assertEquals(2, readsFrom().size)
        assertTrue(engine.restoreUnfinished.value)
        assertEquals("" to 101L, marker()!!.run { afterRoom to generation })
    }

    @Test
    fun aRestoredServerIsReadFromTheStart() {
        open(offlineAt(16)).restoreWithRecoveryKey(recovery)
        server.restore++
        val later = open()
        later.identityStatus()
        assertEquals(Triple("", true, server.restore), marker()!!.run { Triple(afterRoom, restoring, restore) })
        assertTrue(later.restoreUnfinished.value)

        // A second one on the same day is answered no more, but the pages are of another backup again.
        now += 5 * 60_000L
        assertThrows(IOException::class.java) { open(offlineAt(16)).flushBackup() }
        assertEquals(rooms[14], marker()!!.afterRoom)
        server.restore++
        val last = open()
        last.identityStatus()
        assertEquals(Triple("", true, server.restore), marker()!!.run { Triple(afterRoom, restoring, restore) })
        last.identityStatus()
        readsFrom()
        last.flushBackup()
        assertEquals("", readsFrom().first())
        assertComplete(last)
    }

    @Test
    fun anotherIdentityIsReadFromTheStart() {
        open(offlineAt(16)).restoreWithRecoveryKey(recovery)
        val next = old.setupIdentity(reset = true).recoveryKey
        old.flushBackup()
        readsFrom()
        val engine = open()
        engine.restoreWithRecoveryKey(next)
        assertEquals("", readsFrom().first())
        assertEquals(2L, fresh.load().localIdentity!!.version)
        assertComplete(engine)
    }

    @Test
    fun aPlaceKeptWithOtherKeysIsNotUsed() {
        for (other in listOf<(LocalMasterIdentity) -> LocalMasterIdentity>(
            { it.copy(masterKeyBase64 = "other") },
            { it.copy(backupPublicKeyBase64 = "other") },
        )) {
            fresh.clear()
            open(offlineAt(16)).restoreWithRecoveryKey(recovery)
            assertEquals(rooms[14], marker()!!.afterRoom)
            fresh.save(fresh.load().apply { localIdentity = other(localIdentity!!) })
            readsFrom()
            val engine = open()
            engine.restoreWithRecoveryKey(recovery)
            assertEquals("", readsFrom().first())
            assertComplete(engine)
        }
    }

    @Test
    fun onlyEntriesThatOpenAreKept() {
        val swapped = Pages { _, answer ->
            answer.copy(sessions = answer.sessions.map { if (it.roomId == rooms[3]) it.copy(firstIndex = it.firstIndex + 1) else it })
        }
        assertEquals(rooms.size - 1, open(swapped).restoreWithRecoveryKey(recovery).restoredSessions)
        assertFalse(fresh.load().inboundSessions.values.any { it.roomId == rooms[3] })
    }

    @Test
    fun aPageOfAnotherVersionOrThatLeadsBackIsNotTaken() {
        val bad: List<(BackupPageResponse) -> BackupPageResponse> = listOf(
            { it.copy(version = it.version + 1) },
            { it.copy(sessions = it.sessions.map { s -> s.copy(roomId = "r00") }) },
        )
        for (change in bad) {
            fresh.clear()
            val engine = open(Pages { n, answer -> if (n == 13) change(answer) else answer })
            val result = engine.restoreWithRecoveryKey(recovery)
            assertEquals(12 to false, result.restoredSessions to result.finished)
            assertEquals(rooms[11], marker()!!.afterRoom)
            assertTrue(engine.restoreUnfinished.value)
        }
    }

    @Test
    fun whatIsStoredSaysWhereToGoOn() {
        val at = BackupRereading(3, 9, "r", "s", "i", restoring = true, generation = 4, restore = 5)
        val snap = CryptoSnapshot().apply { backupRereading = at }
        assertEquals(at, CryptoSnapshot.fromJsonString(snap.toJsonString()).backupRereading)
        // As the version before this one wrote it.
        val before = snap.toJsonString().replace(Regex("\"(restoring|generation|restore)\":(true|4|5),?"), "").replace(",}", "}")
        assertEquals(BackupRereading(3, 9, "r", "s", "i"), CryptoSnapshot.fromJsonString(before).backupRereading)
    }

    @Test
    fun signingOutForgetsAnUnfinishedRestore() {
        val engine = open(offlineAt(16))
        engine.restoreWithRecoveryKey(recovery)
        assertNotNull(marker())
        engine.clearLocalState()
        assertFalse(engine.restoreUnfinished.value)
        assertNull(marker())
        assertEquals(0, kept())
    }
}
