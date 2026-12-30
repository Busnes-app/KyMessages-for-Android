package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class FullBackupTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private val storage = InMemoryCryptoStorage()

    private fun open() = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), storage)

    private fun CryptoEngine.send(room: String) =
        encryptRoomMessage(room, listOf("usr_alice"), RoomMessageInner(room, "text", "hello"))

    @Test
    fun refusedKeysAreKeptShownAndUploadedOnceTheyFit() {
        val alice = open()
        alice.setupIdentity()
        server.backupCap = 1
        alice.send("rm_1")
        assertTrue("a key waiting for its upload is only here", storage.load().hasKeysOnlyHere)
        alice.flushBackup()
        assertFalse(alice.backupFull.value)
        assertFalse(storage.load().hasKeysOnlyHere)

        alice.send("rm_2")
        alice.flushBackup()
        assertTrue(alice.backupFull.value)
        assertTrue(storage.load().hasKeysOnlyHere)
        assertEquals(1, server.backedUp("usr_alice"))

        // A refused key is not sent again with every message.
        val before = server.backupPuts
        alice.flushBackup()
        assertEquals(before, server.backupPuts)

        // A new start still knows it, and offers the key once more.
        val again = open()
        assertTrue(again.backupFull.value)
        server.backupCap = 2
        assertEquals(1, again.flushBackup())
        assertFalse(again.backupFull.value)
        assertFalse(storage.load().hasKeysOnlyHere)
        assertEquals(2, server.backedUp("usr_alice"))
    }

    @Test
    fun aBackupThatIsStillFullIsAskedOnlyOncePerRetry() {
        val alice = open()
        alice.setupIdentity()
        server.backupCap = 0
        repeat(250) { alice.send("rm_$it") }
        alice.flushBackup()
        assertEquals(250, storage.load().backupRefused.size)

        val before = server.backupPuts
        alice.flushBackup(retryRefused = true)
        assertEquals(before + 1, server.backupPuts)
        assertEquals(250, storage.load().backupRefused.size)

        server.backupCap = Int.MAX_VALUE
        assertEquals(250, alice.flushBackup(retryRefused = true))
        assertFalse(alice.backupFull.value)
    }

    @Test
    fun aFailedUploadKeepsTheKeyWithoutCallingTheBackupFull() {
        val alice = open()
        alice.setupIdentity()
        server.failBackupPuts = true
        alice.send("rm_1")
        assertThrows(IOException::class.java) { alice.flushBackup() }
        assertFalse(alice.backupFull.value)
        assertTrue(storage.load().hasKeysOnlyHere)

        server.failBackupPuts = false
        assertEquals(1, alice.flushBackup())
        assertFalse(storage.load().hasKeysOnlyHere)
    }

    @Test
    fun aNewIdentityQueuesRefusedKeysAgain() {
        val alice = open()
        alice.setupIdentity()
        server.backupCap = 0
        alice.send("rm_1")
        alice.flushBackup()
        assertTrue(alice.backupFull.value)

        server.backupCap = Int.MAX_VALUE
        alice.setupIdentity(reset = true)
        assertFalse(alice.backupFull.value)
        assertTrue(storage.load().hasKeysOnlyHere)
        assertEquals(1, alice.flushBackup())
    }

    private fun answer(stored: Int, kept: Int = 0, vararg refused: Int) = BackupPutResponse(stored, kept, refused.isNotEmpty(), refused.toList())

    /** [n] keys that wait for their upload, without [n] messages. */
    private fun waitingKeys(n: Int) {
        val pickleKey = storage.pickleKey()
        val snap = storage.load()
        repeat(n) { i ->
            server.rooms["rm_$i"] = setOf("usr_alice", "usr_bob")
            VodozemacGroupSession.create().use { out ->
                VodozemacInboundGroupSession.fromSessionKey(out.sessionKey).use { inbound ->
                    val key = "sender\n${inbound.sessionId}"
                    snap.inboundSessions[key] = InboundRoomSession(
                        inbound.pickle(pickleKey), "rm_$i", "usr_bob", "dev", "sender", inbound.firstKnownIndex, verified = true,
                    )
                    snap.backupQueue += key
                }
            }
        }
        storage.save(snap)
    }

    @Test
    fun anAnswerThatDoesNotNameEveryKeyChangesNothing() {
        val alice = open()
        alice.setupIdentity()
        repeat(3) { alice.send("rm_$it") }
        val queued = storage.load().backupQueue.toList()
        for (wrong in listOf(answer(0), answer(2), answer(4), answer(2, 0, 3), answer(1, 0, 1, 1), answer(4, -1), answer(3, 0, 0))) {
            server.onBackupPut = { _, _ -> wrong }
            assertThrows(IOException::class.java) { alice.flushBackup() }
            assertEquals(queued, storage.load().backupQueue.toList())
            assertFalse(alice.backupFull.value)
        }
        server.onBackupPut = null
        assertEquals(3, alice.flushBackup())
        assertFalse(storage.load().hasKeysOnlyHere)
    }

    @Test
    fun anErrorInTheMiddleKeepsWhatIsUp() {
        open().setupIdentity()
        waitingKeys(3_000)
        val alice = open()
        server.onBackupPut = { put, _ -> if (put == 16) throw IOException("gone") else null }
        assertThrows(IOException::class.java) { alice.flushBackup() }
        assertEquals(1_500, server.backedUp("usr_alice"))
        assertEquals(1_500, storage.load().backupQueue.size)

        assertEquals(1_500, alice.flushBackup())
        assertEquals("nothing went up twice", 31, server.backupPuts)
        assertEquals(3_000, server.backedUp("usr_alice"))
        assertFalse(storage.load().hasKeysOnlyHere)
    }

    @Test
    fun aFullBackupEndsTheUpload() {
        open().setupIdentity()
        waitingKeys(1_000)
        server.backupCap = 150
        val alice = open()
        assertEquals(150, alice.flushBackup())
        assertEquals(2, server.backupPuts)
        assertEquals(850, storage.load().backupRefused.size)
        assertTrue(storage.load().backupQueue.isEmpty())
    }

    @Test
    fun aKeyThatImprovesDuringTheUploadGoesUpAgain() {
        val alice = open()
        alice.setupIdentity()
        alice.send("rm_1")
        server.onBackupPut = { put, _ ->
            if (put == 1) {
                // The same key, now known from an earlier message on.
                val snap = storage.load()
                val key = snap.backupQueue.single()
                snap.inboundSessions[key] = snap.inboundSessions.getValue(key).copy(firstIndex = -1L)
                storage.save(snap)
            }
            null
        }
        alice.flushBackup()
        assertEquals(2, server.backupPuts)
        assertFalse(storage.load().hasKeysOnlyHere)
    }

    @Test
    fun aDeletedBackupIsFilledAgainWithTheWholeHistory() {
        val alice = open()
        alice.setupIdentity()
        server.backupCap = 1
        alice.send("rm_1")
        alice.send("rm_2")
        alice.flushBackup()
        assertTrue(alice.backupFull.value)

        server.backupCap = Int.MAX_VALUE
        server.clientFor("usr_alice").deleteBackup(1L)
        alice.send("rm_3")
        assertEquals(3, alice.flushBackup())
        assertFalse(alice.backupFull.value)
        assertEquals(3, server.backedUp("usr_alice"))
    }

    @Test
    fun aConflictWithoutANewGenerationOrWithAnotherIdentityChangesNothing() {
        val alice = open()
        alice.setupIdentity()
        alice.send("rm_1")
        val before = storage.load().toJsonString()
        server.onBackupPut = { _, _ -> throw KeyServerConflictException("no") }
        assertThrows(KeyServerConflictException::class.java) { alice.flushBackup() }
        assertEquals(before, storage.load().toJsonString())
        server.onBackupPut = null

        // Another device made a new identity: this one's keys don't go to its backup.
        CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage()).setupIdentity(reset = true)
        assertThrows(IdentityMismatchException::class.java) { alice.flushBackup() }
        assertEquals(before, storage.load().toJsonString())
        assertEquals(0, server.backedUp("usr_alice"))
    }

    @Test
    fun aNewGenerationIsUsedOnlyWithTheUsersSignatures() {
        val alice = open()
        alice.setupIdentity()
        alice.send("rm_1")
        assertEquals(1, alice.flushBackup())
        server.clientFor("usr_alice").deleteBackup(1L)
        alice.send("rm_2")
        val signed = server.masterFor("usr_alice")!!
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage()).setupIdentity()
        val other = server.masterFor("usr_bob")!!
        val before = storage.load().toJsonString()
        mapOf(
            "no backup key signature" to signed.copy(backupSignature = ""),
            "somebody else's backup key signature" to signed.copy(backupSignature = other.backupSignature),
            "the signature of the identity on the backup key" to signed.copy(backupSignature = signed.selfSignature),
            "somebody else's backup key" to signed.copy(backupPublicKey = other.backupPublicKey, backupSignature = other.backupSignature),
            "no identity signature" to signed.copy(selfSignature = ""),
            "somebody else's identity signature" to signed.copy(selfSignature = other.selfSignature),
        ).forEach { (name, shown) ->
            server.setMasterFor("usr_alice", shown)
            assertThrows(name, IdentityMismatchException::class.java) { alice.flushBackup() }
            assertEquals(name, before, storage.load().toJsonString())
            assertEquals(name, 0, server.backedUp("usr_alice"))
        }

        // The next try with the right answer uploads the whole history.
        server.setMasterFor("usr_alice", signed)
        assertEquals(2, alice.flushBackup())
        assertEquals(1L, storage.load().localIdentity!!.backupGeneration)
        assertEquals(2, server.backedUp("usr_alice"))
    }

    @Test
    fun withoutAnAnswerAboutTheNewGenerationEverythingStaysForTheNextTry() {
        var offline = false
        val client = server.clientFor("usr_alice")
        val alice = CryptoEngine.open(
            "usr_alice",
            object : KeyServerClient by client {
                override fun getMaster() = if (offline) throw IOException("offline") else client.getMaster()
            },
            storage,
        )
        alice.setupIdentity()
        alice.send("rm_1")
        assertEquals(1, alice.flushBackup())
        client.deleteBackup(1L)
        alice.send("rm_2")
        val before = storage.load().toJsonString()
        offline = true
        assertThrows(IOException::class.java) { alice.flushBackup() }
        assertEquals(before, storage.load().toJsonString())
        offline = false
        assertEquals(2, alice.flushBackup())
        assertEquals(2, server.backedUp("usr_alice"))
    }

    @Test
    fun refusedKeysCountAsOfferedOnlyOnceTheServerAnswered() {
        val alice = open()
        alice.setupIdentity()
        server.backupCap = 0
        alice.send("rm_1")
        alice.flushBackup()

        val again = open()
        server.failBackupPuts = true
        assertThrows(IOException::class.java) { again.flushBackup() }
        server.failBackupPuts = false
        server.backupCap = 1
        assertEquals(1, again.flushBackup())
        assertFalse(again.backupFull.value)
    }

    @Test
    fun receivedKeysOfOtherRoomsWait() {
        open().setupIdentity()
        waitingKeys(3)
        val alice = open()
        var rooms = setOf("rm_1")
        alice.backupRooms = { rooms }
        assertEquals(1, alice.flushBackup())
        assertEquals(2, storage.load().backupQueue.size)
        alice.send("rm_mine")
        assertEquals("a key of one's own always goes up", 1, alice.flushBackup())
        rooms = setOf("rm_0", "rm_1", "rm_2")
        assertEquals(2, alice.flushBackup())
        assertFalse(storage.load().hasKeysOnlyHere)
    }

    @Test
    fun aRoomThatWasLeftDoesNotKeepTheBackupFull() {
        open().setupIdentity()
        waitingKeys(2)
        server.backupCap = 1
        val alice = open()
        alice.flushBackup()
        assertTrue(alice.backupFull.value)
        alice.backupRooms = { setOf("rm_0") }
        alice.flushBackup(retryRefused = true)
        assertFalse(alice.backupFull.value)
    }
}
