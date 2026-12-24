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
}
