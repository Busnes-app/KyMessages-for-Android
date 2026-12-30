package org.kysecurity.messages.core.chat

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoEngineInteropTest
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.RoomMessageInner
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** A new room key is in the key backup before its first message shows or is sent, unless that takes too long. */
class KeySavedFirstTest {
    private val users = listOf("usr_alice", "usr_bob")
    private val keyServer = CryptoEngineInteropTest.FakeKeyServer()
    private val aliceKeys = InMemoryCryptoStorage()
    private val alice = CryptoEngine.open("usr_alice", keyServer.clientFor("usr_alice"), aliceKeys).also { it.setupIdentity() }
    private val bob = CryptoEngine.open("usr_bob", keyServer.clientFor("usr_bob"), InMemoryCryptoStorage()).also { it.setupIdentity() }
    private val savedWhenSent = ArrayList<Int>()
    private val chatApi = object : ChatEngineTest.FakeChatServer() {
        override fun sendMessage(
            roomId: String,
            ciphertextEnvelope: String,
            replyToId: String?,
            idempotencyKey: String?,
            attachmentIds: List<String>,
        ): WireMessage {
            savedWhenSent += saved()
            return super.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds)
        }
    }
    private val release = CountDownLatch(1)
    private var reader: ChatEngine? = null

    private fun open(limitMs: Long, pauseMs: Long = NEVER) = ChatEngine(
        "usr_alice", chatApi, alice, InMemoryChatStorage(), backupPauseMs = { pauseMs }, keySaveMs = limitMs,
    ).also { reader = it }

    @After
    fun close() {
        release.countDown()
        reader?.close()
    }

    private fun saved() = keyServer.backedUp("usr_alice")
    private fun room(name: String) = chatApi.createChannel(name).id.also { chatApi.roomMembers[it] = users }

    private fun bobWrites(room: String, text: String) {
        val list = chatApi.messagesByRoom.getOrPut(room) { ArrayList() }
        list += WireMessage(
            id = "msg_$text", roomId = room, seq = list.size + 1L, senderId = "usr_bob", senderName = "Bob", encoding = "e2ee_room_v1",
            body = bob.encryptRoomMessage(room, users, RoomMessageInner(room, "text", text)), replyToId = null, createdAtMs = 1L,
            editedAtMs = null, deleted = false, attachmentIds = emptyList(), reactions = emptyList(),
        )
    }

    private fun ChatEngine.shows(room: String) = syncRoomPage(room).messages.map { it.body }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(1_000) {
            if (done()) return
            Thread.sleep(10)
        }
        fail("$what: never happened")
    }

    /** Every upload takes a moment, so that nothing is in the backup by chance. */
    private fun slowBackup() {
        keyServer.onBackupPut = { _, _ -> Thread.sleep(300); null }
    }

    @Test(timeout = 60_000)
    fun theKeyIsInTheBackupWhenTheMessageShows() {
        val chat = open(NEVER)
        val room = room("one")
        chat.syncBootstrap()
        slowBackup()
        bobWrites(room, "hello")
        assertEquals(listOf("hello"), chat.shows(room))
        assertEquals(1, saved())
        assertFalse(alice.hasUnsavedKeys)
    }

    @Test(timeout = 60_000)
    fun theKeyOfANewSessionIsInTheBackupBeforeItsFirstMessageIsSent() {
        val chat = open(NEVER)
        val room = room("one")
        chat.syncBootstrap()
        slowBackup()
        chat.sendTextMessage(room, "first")
        val puts = keyServer.backupPuts
        chat.sendTextMessage(room, "second")
        assertEquals(listOf(1, 1), savedWhenSent)
        assertEquals("a session goes up once", puts, keyServer.backupPuts)
    }

    @Test(timeout = 60_000)
    fun withoutAnAnswerTheMessageShowsAfterTheLimitAndTheNextLookIsNotHeldUp() {
        val chat = open(400L)
        val room = room("one")
        chat.syncBootstrap()
        keyServer.onBackupPut = { _, _ -> release.await(); null }
        bobWrites(room, "hello")
        val start = System.nanoTime()
        assertEquals(listOf("hello"), chat.shows(room))
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) >= 390)
        assertEquals(0, saved())
        val again = System.nanoTime()
        assertEquals(listOf("hello"), chat.shows(room))
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - again) < 390)
        release.countDown()
        waitUntil("the key is saved later") { saved() == 1 }
    }

    @Test(timeout = 60_000)
    fun afterAFailedUploadTheMessageShowsAtOnceAndTheNextNewKeyIsTriedRightAway() {
        val chat = open(NEVER)
        val rooms = List(2) { room("room $it") }
        chat.syncBootstrap()
        keyServer.failBackupPuts = true
        bobWrites(rooms[0], "hello")
        assertEquals(listOf("hello"), chat.shows(rooms[0]))
        assertEquals(0, saved())
        assertTrue("it stays queued", aliceKeys.load().hasBackupWork)

        // The pause after the failure would never end here.
        keyServer.failBackupPuts = false
        bobWrites(rooms[1], "there")
        assertEquals(listOf("there"), chat.shows(rooms[1]))
        assertEquals("with the one from before", 2, saved())
        // Showing waits for the server's answer, not for this device's note of it.
        waitUntil("nothing is left to do") { !aliceKeys.load().hasBackupWork }
    }

    @Test(timeout = 60_000)
    fun closingEndsTheWait() {
        val chat = open(NEVER)
        val room = room("one")
        chat.syncBootstrap()
        val asked = CountDownLatch(1)
        keyServer.onBackupPut = { _, _ -> asked.countDown(); release.await(); null }
        bobWrites(room, "hello")
        val t = kotlin.concurrent.thread { runCatching { chat.shows(room) } }
        assertTrue(asked.await(10, TimeUnit.SECONDS))
        // Closing also waits for the engine, so it can't be held up by the wait either.
        chat.close()
        t.join()
    }

    private companion object {
        /** Longer than any of these tests may take. */
        const val NEVER = 600_000L
    }
}
