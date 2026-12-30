package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/** The engine over the store in parts: which parts it opens, and what it does when one can't be opened. */
class CryptoEngineKeyPartsTest {
    @get:Rule val tmp = TemporaryFolder()
    private lateinit var dir: File
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private var failing = false
    private var keyPartsOpened = 0
    private val opened = ArrayList<Int>()

    @Before fun setUp() { dir = tmp.newFolder("e2ee") }

    /** Everything but the state is kept by [rest]. A new one opens the same files again. */
    private inner class Parted(private val rest: InMemoryCryptoStorage) : CryptoStorage by rest {
        private val store = PartedCryptoStore(dir, "bob", "bob", { plain, _ -> byteArrayOf(12) + plain }, { sealed, aad ->
            if ("e2ee-part/v1/bob/b" in String(aad)) {
                keyPartsOpened++
                opened += String(aad).substringAfter("e2ee-part/v1/bob/b").substringBefore('.').toInt()
                check(!failing) { "The key can't be used now." }
            }
            sealed.copyOfRange(1, sealed.size)
        })

        override fun load() = store.load()
        override fun save(snapshot: CryptoSnapshot) = store.save(snapshot)
        override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) = store.saveBeside(snapshot, change)
        override fun isCurrent(snapshot: CryptoSnapshot) = store.isCurrent(snapshot)
        override fun clear() {
            store.clear()
            rest.clear()
        }
    }

    private val rest = InMemoryCryptoStorage()
    private fun bob() = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(rest), publish = false)
    private fun alice() = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage()).also { it.setupIdentity() }

    private fun CryptoEngine.send(room: String, text: String = room) =
        encryptRoomMessage(room, listOf("usr_alice", "usr_bob"), RoomMessageInner(room, "text", text))

    private fun CryptoEngine.read(room: String, envelope: String) =
        decryptRoomMessage(SealedRoomMessage("m_$room", room, "usr_alice", envelope))

    @Test
    fun aKeyThatArrivesWhileTheStoreCannotBeReadStaysOnTheServer() {
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(rest)).setupIdentity()
        val alice = alice()
        val early = (0 until 80).associate { "early_$it" to alice.send("early_$it") }
        assertEquals(80, bob().receiveToDevice().size)
        // So many that some belong into parts that are there already.
        val late = (0 until 60).associate { "late_$it" to alice.send("late_$it") }

        failing = true
        assertThrows(CryptoStoreUnreadableException::class.java) { bob().receiveToDevice() }
        assertThrows(CryptoStoreUnreadableException::class.java) { bob().read("early_0", early.getValue("early_0")) }
        failing = false

        val parts = dir.listFiles().orEmpty().filter { ".part.b" in it.name }.associateWith { it.readBytes() }
        parts.forEach { (part, bytes) -> part.writeBytes(bytes.clone().also { it[it.size / 2]++ }) }
        assertThrows(CryptoStoreDamagedException::class.java) { bob().receiveToDevice() }
        assertThrows(CryptoStoreDamagedException::class.java) { bob().read("early_0", early.getValue("early_0")) }
        parts.forEach { (part, bytes) -> part.writeBytes(bytes) }

        val bob = bob()
        assertEquals(60, bob.receiveToDevice().size)
        for ((room, envelope) in early + late) {
            val opened = bob.read(room, envelope)
            assertTrue("$room: $opened", opened is DecryptedMessageResult.Decrypted)
        }
    }

    @Test
    fun lookingForMailAndSendingOnOpenNoRoomKeys() {
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(rest)).setupIdentity()
        val alice = alice()
        val envelopes = (0 until 40).map { alice.send("room_$it") }
        val bob = bob()
        assertEquals(40, bob.receiveToDevice().size)
        bob.send("room_0", "first")

        val again = bob()
        keyPartsOpened = 0
        assertEquals(emptyList<String>(), again.receiveToDevice())
        assertEquals("looking for mail", 0, keyPartsOpened)
        again.send("room_0", "second")
        assertEquals("sending on", 0, keyPartsOpened)
        again.read("room_1", envelopes[1])
        assertEquals("reading one message", 1, keyPartsOpened)
    }

    @Test
    fun aRestoreGoesThroughThePartsInOrder() {
        val recovery = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(rest)).setupIdentity().recoveryKey
        val alice = alice()
        repeat(200) { alice.send("room_$it") }
        assertEquals(200, bob().receiveToDevice().size)
        assertEquals(200, bob().flushBackup())
        // Two saves; the second one meets the parts of the first.
        server.backupPageSize = 4
        dir = tmp.newFolder("new")
        opened.clear()
        val fresh = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(InMemoryCryptoStorage()))
        assertEquals(200, fresh.restoreWithRecoveryKey(recovery).restoredSessions)
        assertTrue("${opened.size} opened", opened.size > 5)
        assertEquals(opened.distinct().sorted(), opened)
    }

    @Test
    fun anEngineSeesWhatAnotherOneSavedAndNeverUndoesIt() {
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), Parted(rest)).setupIdentity()
        val alice = alice()
        val first = bob()
        first.send("hello")
        first.contactKeys(listOf("usr_alice"))
        val second = bob()
        val fingerprint = second.contactKeys(listOf("usr_alice")).single().theirFingerprint
        second.markContactVerified("usr_alice", fingerprint, true)
        assertTrue(first.contactKeys(listOf("usr_alice")).single().verified)
        val envelope = alice.send("room")
        assertEquals(1, second.receiveToDevice().size)
        assertTrue(first.read("room", envelope) is DecryptedMessageResult.Decrypted)
    }
}
