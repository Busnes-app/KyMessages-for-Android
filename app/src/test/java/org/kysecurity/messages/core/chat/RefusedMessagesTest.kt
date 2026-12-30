package org.kysecurity.messages.core.chat

import com.sun.net.httpserver.HttpServer
import org.json.JSONArray
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.RoomMessageInner
import java.net.InetSocketAddress

/** On hosted, only end-to-end encrypted messages are taken; the messages come in as the server's own JSON. */
class RefusedMessagesTest {
    private val messages = LinkedHashMap<String, JSONObject>()

    /** Whether the server lists every message again, also those the app says it has. */
    @Volatile private var listsAgain = false

    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/api/v1/rooms/$ROOM/messages") { ex ->
            val id = ex.requestURI.path.substringAfter("/messages").trim('/')
            val answer = if (id.isEmpty()) {
                val after = Regex("(?:^|&)after=(\\d+)").find(ex.requestURI.rawQuery.orEmpty())?.groupValues?.get(1)?.toLong() ?: 0L
                JSONObject().put("messages", JSONArray(messages.values.filter { listsAgain || it.getLong("seq") > after })).put("has_more", false)
            } else {
                JSONObject().put("message", messages.getValue(id))
            }
            val bytes = answer.toString().toByteArray()
            ex.sendResponseHeaders(200, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        start()
    }

    private val http = HttpChatServerClient(
        AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
        "http://127.0.0.1:${server.address.port}",
        "token",
    )

    private var directory = emptyList<DirectoryUser>()

    private val chatApi = object : ChatEngineTest.FakeChatServer() {
        override fun listUsers() = directory
        override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int) =
            http.listMessages(roomId, beforeSeq, afterSeq, limit)
        override fun getMessage(roomId: String, messageId: String) = http.getMessage(roomId, messageId)
        override fun messageStates(roomByMessageId: Map<String, String>) = roomByMessageId.keys.mapNotNull { messages[it] }.map {
            MessageFreshness(it.getString("id"), ROOM, editedAtMs = it.optLong("edited_at"), deleted = it.optBoolean("deleted"))
        }
    }.also { it.createChannel("room") }

    private val crypto = CryptoEngine.open("usr_alice", ChatEngineTest.StubKeyServer(), InMemoryCryptoStorage())
        .also { it.setupIdentity() }
    private val storage = InMemoryChatStorage()
    private var now = System.currentTimeMillis()

    private fun engine(hosted: Boolean = true, storage: ChatStorage = this.storage) =
        ChatEngine("usr_alice", chatApi, crypto, storage, clockMs = { now }, hosted = hosted)

    @After
    fun stop() = server.stop(0)

    /** A message with something of the server's choice in every field. */
    private fun hostile(id: String = "msg_1", encoding: String? = "plain_v1", change: JSONObject.() -> Unit = {}): JSONObject =
        JSONObject().put("id", id).put("room_id", ROOM).put("seq", messages.size + 1L)
            .put("sender_id", "usr_HOSTILE").put("sender_name", "HOSTILE name")
            .put("body", "HOSTILE text").put("original_body", "HOSTILE original").put("reply_to_id", "HOSTILE-reply")
            .put("created_at", 1_700_000_000_000L)
            .put("attachments", JSONArray().put(JSONObject().put("id", "HOSTILE-file").put("filename", "HOSTILE.pdf")))
            .put("reactions", JSONArray().put(JSONObject().put("emoji", "HOSTILE").put("count", 3)))
            .apply { encoding?.let { put("encoding", it) } }
            .apply(change)
            .also { messages[id] = it }

    /** A message that is really encrypted, by the one identity this test has. */
    private fun encrypted(text: String, id: String = "msg_1", change: JSONObject.() -> Unit = {}): JSONObject {
        val body = crypto.encryptRoomMessage(ROOM, listOf("usr_alice"), RoomMessageInner(ROOM, "text", text))
        return JSONObject().put("id", id).put("room_id", ROOM).put("seq", 1L)
            .put("sender_id", "usr_alice").put("sender_name", "Alice").put("encoding", "e2ee_room_v1")
            .put("body", body).put("created_at", 1_700_000_000_000L).apply(change).also { messages[id] = it }
    }

    private fun assertNothingHostile(m: CachedMessage) {
        assertFalse(m.toString(), m.toString().contains("HOSTILE"))
        val stored = storage.load().messagesByRoom.getValue(ROOM).getValue(m.id)
        // Only the sender's ID is stored, for the name in the directory.
        assertFalse(stored.toString(), stored.copy(senderId = "").toString().contains("HOSTILE"))
    }

    private fun assertRefused(m: CachedMessage) {
        assertTrue(m.toString(), m.refused)
        assertEquals("This message was not end-to-end encrypted, so it is not shown.", m.errorReason)
        assertEquals(Triple("", "", ""), Triple(m.body, m.senderId, m.senderName))
        assertEquals("Unknown sender", SenderIdentityFormat.format(m).inlineLabel())
        assertNull(m.replyToId)
        assertNothingHostile(m)
    }

    @Test
    fun aMessageThatWasNotEncryptedLosesAllItsContent() {
        hostile("member")
        hostile("none", encoding = null)
        hostile("empty", encoding = "")
        hostile("other_case", encoding = "E2EE_ROOM_V1")
        hostile("system", encoding = "system_v1")
        hostile("bot") { put("sender_kind", "bot").put("bot", true) }
        hostile("guest") { put("sender_kind", "guest") }
        hostile("webhook") { put("webhook_id", "HOSTILE-hook") }
        hostile("edited") { put("edited_at", 1_700_000_009_000L) }
        val shown = engine().syncRoom(ROOM)
        assertEquals(messages.keys.toList(), shown.map { it.id })
        shown.forEach(::assertRefused)

        val again = engine()
        again.cachedMessages(ROOM).also { assertEquals(messages.size, it.size) }.forEach(::assertRefused)
        assertTrue(again.searchOnDevice("HOSTILE", 10).isEmpty())
        assertTrue(again.searchOnDevice("encrypted", 10).isEmpty())
    }

    @Test
    fun aDeletedMessageKeepsNothingAndIsShownAsDeleted() {
        hostile("plain") { put("deleted", true) }
        hostile("sealed", encoding = "e2ee_room_v1") { put("deleted", true) }
        for (m in engine().syncRoom(ROOM)) {
            assertEquals(DecryptState.DELETED, m.state)
            assertNull(m.errorReason)
            assertEquals("" to "", m.senderId to m.senderName)
            assertNothingHostile(m)
        }
    }

    @Test
    fun onlyTheNameInTheDirectoryStandsBesideAMessageThatIsNotShown() {
        directory = listOf(DirectoryUser("usr_HOSTILE", "bob", "Bob", "member"))
        hostile("refused")
        hostile("deleted") { put("deleted", true) }
        val engine = engine()
        engine.listDirectoryUsers()
        for (m in engine.syncRoom(ROOM)) {
            assertEquals("Bob", SenderIdentityFormat.format(m).inlineLabel())
        }
    }

    @Test
    fun aRefusedVersionNeverTakesThePlaceOfAnEncryptedOne() {
        encrypted("the real one")
        val engine = engine()
        assertEquals("the real one", engine.syncRoom(ROOM).single().body)
        for ((time, again) in listOf(0L to false, 0L to true, 1_900_000_000_000L to false, 1_900_000_000_000L to true)) {
            listsAgain = again
            hostile { put("seq", 1L).put("edited_at", time) }
            assertEquals("the real one", engine.syncRoom(ROOM).single().body)
            assertEquals("the real one", engine.searchOnDevice("real", 10).single().message.body)
            assertEquals("the real one", engine().cachedMessages(ROOM).single().body)
        }
    }

    @Test
    fun aRefusedVersionHoldsNoEncryptedOneBack() {
        // Neither by a later time of editing nor by naming another sender.
        hostile { put("seq", 1L).put("edited_at", 1_900_000_000_000L) }
        val engine = engine()
        assertRefused(engine.syncRoom(ROOM).single())
        encrypted("the real one")
        val m = engine.syncRoom(ROOM).single()
        assertEquals("the real one" to "usr_alice", m.body to m.senderId)
        assertEquals("the real one", engine().cachedMessages(ROOM).single().body)
    }

    @Test
    fun anEncryptedVersionIsFoundAlsoWhenTheServersTimesStayTheSame() {
        hostile { put("seq", 1L) }
        val engine = engine()
        repeat(2) { assertRefused(engine.syncRoom(ROOM).single()) }
        encrypted("the real one")
        // It isn't asked for at every sync.
        assertRefused(engine.syncRoom(ROOM).single())
        now += ChatEngine.FILES_REFETCH_MS
        assertEquals("the real one", engine.syncRoom(ROOM).single().body)
    }

    @Test
    fun aMessageThatWaitsForItsKeyIsNotReplacedEither() {
        listsAgain = true
        val sealed = encrypted("later")
        val body = sealed.getString("body")
        sealed.put("body", JSONObject(body).put("session_id", "not-here-yet").toString())
        val engine = engine()
        assertEquals(DecryptState.WAITING_FOR_KEY, engine.syncRoom(ROOM).single().state)
        hostile { put("seq", 1L).put("edited_at", 1_900_000_000_000L) }
        assertEquals(DecryptState.WAITING_FOR_KEY, engine.syncRoom(ROOM).single().state)
        messages["msg_1"] = sealed.put("body", body)
        assertEquals("later", engine.syncRoom(ROOM).single().body)
    }

    @Test
    fun aDeletionDoesNotNameAnotherSender() {
        listsAgain = true
        encrypted("soon gone")
        directory = listOf(DirectoryUser("usr_alice", "alice", "Alice", "member"), DirectoryUser("usr_HOSTILE", "bob", "Bob", "member"))
        val engine = engine()
        engine.listDirectoryUsers()
        engine.syncRoom(ROOM)
        hostile(encoding = "e2ee_room_v1") { put("seq", 1L).put("deleted", true) }
        val m = engine.syncRoom(ROOM).single()
        assertEquals(DecryptState.DELETED to "Alice", m.state to m.senderName)
        assertNothingHostile(m)

        // Nor beside a message that wasn't shown before.
        hostile("msg_2") { put("sender_id", "usr_alice") }
        engine.syncRoom(ROOM)
        hostile("msg_2") { put("seq", 2L).put("deleted", true) }
        assertEquals(DecryptState.DELETED to "Alice", engine.syncRoom(ROOM).last().let { it.state to it.senderName })
    }

    @Test
    fun anEntryStoredByAnEarlierVersionIsShownTheSameWay() {
        hostile()
        // What the app stored before it had this rule is what it stores on a self-hosted server.
        engine(hosted = false).syncRoom(ROOM)
        assertTrue(storage.load().messagesByRoom.getValue(ROOM).getValue("msg_1").senderName.contains("HOSTILE"))
        val m = engine().cachedMessages(ROOM).single()
        assertTrue(m.refused)
        assertFalse(m.toString(), m.toString().contains("HOSTILE"))
        // What that version stored of the server's words goes with the next sync.
        assertRefused(engine().syncRoom(ROOM).single())
        encrypted("the real one")
        assertEquals("the real one", engine().syncRoom(ROOM).single().body)
    }

    @Test
    fun aServersNameWithoutAnIdNeverStandsInThePlaceOfTheId() {
        hostile("sealed", encoding = "e2ee_room_v1") { put("sender_id", "") }
        hostile("plain") { put("sender_id", "") }
        for (hosted in listOf(true, false)) for (m in engine(hosted, InMemoryChatStorage()).syncRoom(ROOM)) {
            assertFalse(m.toString(), SenderIdentityFormat.format(m).verifiedId.contains("HOSTILE"))
        }
    }

    @Test
    fun aSelfHostedServerIsTreatedAsBefore() {
        hostile("plain")
        hostile("gone", encoding = "e2ee_room_v1") { put("deleted", true) }
        val (plain, gone) = engine(hosted = false).syncRoom(ROOM)
        assertFalse(plain.refused)
        assertEquals("Unsupported unencrypted message format.", plain.errorReason)
        assertEquals("usr_HOSTILE" to "HOSTILE name", plain.senderId to plain.senderName)
        assertEquals("usr_HOSTILE" to "HOSTILE name", gone.senderId to gone.senderName)
        assertEquals("usr_HOSTILE (HOSTILE name)", SenderIdentityFormat.format(gone).inlineLabel())
        assertEquals("", plain.body)
    }

    private companion object {
        const val ROOM = "rm_1"
    }
}
