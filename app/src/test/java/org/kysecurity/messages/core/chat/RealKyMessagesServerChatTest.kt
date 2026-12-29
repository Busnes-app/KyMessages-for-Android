package org.kysecurity.messages.core.chat

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import java.io.File
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.file.Files

/**
 * End-to-end chat, thread reply, encrypted attachment (`A256GCM-STREAM` v1), and
 * on-device search (`/api/v1/messages/state` freshness pruning) test against a real
 * `KyMessages-Native` server binary when `KYMESSAGES_SERVER_BIN` is set.
 */
class RealKyMessagesServerChatTest {

    @Test
    fun fullEncryptedChatAttachmentsAndOnDeviceSearchAgainstRealServer() {
        val binPath = System.getenv("KYMESSAGES_SERVER_BIN")?.takeIf { it.isNotBlank() }
        assumeTrue("Set KYMESSAGES_SERVER_BIN to run real KyMessages-Native chat test", binPath != null)
        val binFile = File(binPath!!)
        assertTrue("KYMESSAGES_SERVER_BIN does not exist: $binPath", binFile.isFile && binFile.canExecute())

        val port = ServerSocket(0).use { it.localPort }
        val dataDir = Files.createTempDirectory("kymessages-chat-test").toFile()
        val origin = "http://127.0.0.1:$port"
        val initPw = "TestAdminPassword-2026!"
        val nextPw = "RotatedAdminPassword-2026!"

        val pb = ProcessBuilder(binFile.absolutePath).redirectErrorStream(true)
        pb.environment().apply {
            put("KY_HOST", "127.0.0.1")
            put("KY_PORT", port.toString())
            put("KY_APP_URL", origin)
            put("KY_ENV", "development")
            put("KY_DATA_DIR", dataDir.absolutePath)
            put("KY_ADMIN_PASSWORD", initPw)
            put("KY_PUSH_ENABLED", "false")
            put("PUSH_RELAY_URL", "")
            put("APNS_RELAY_URL", "")
        }

        val proc = pb.start()
        val authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        try {
            waitForServer(authApi, origin, proc)

            val initSess = (authApi.loginWithPassword(origin, "admin", initPw.toCharArray()) as LoginOutcome.Authenticated).session
            val (pwCode, _) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/auth/change-password",
                method = "POST",
                sessionToken = initSess.sessionToken,
                body = JSONObject().put("current_password", initPw).put("new_password", nextPw).toString(),
            )
            val session = if (pwCode in 200..299) {
                (authApi.loginWithPassword(origin, "admin", nextPw.toCharArray()) as LoginOutcome.Authenticated).session
            } else {
                initSess
            }

            val keyServer = HttpKeyServerClient(authApi, origin, session.sessionToken, session.pin)
            val chatApi = JvmPatchClient(
                HttpChatServerClient(authApi, origin, session.sessionToken, session.pin),
                origin,
                session.sessionToken,
            )

            val crypto1 = CryptoEngine.open(session.user.id, keyServer, InMemoryCryptoStorage())
            val setup = crypto1.setupIdentity()
            val engine1 = ChatEngine(session.user.id, chatApi, crypto1, InMemoryChatStorage())

            val crypto2 = CryptoEngine.open(session.user.id, keyServer, InMemoryCryptoStorage())
            crypto2.restoreWithRecoveryKey(setup.recoveryKey)
            val engine2 = ChatEngine(session.user.id, chatApi, crypto2, InMemoryChatStorage())

            // Create channel, send encrypted text + thread reply + encrypted attachment.
            val room = engine1.createChannel(name = "android-chat-e2ee", topic = "E2EE tests")
            val msg1 = engine1.sendTextMessage(room.id, "First encrypted message with needleword")
            assertEquals(DecryptState.DECRYPTED, msg1.state)

            val reply = engine1.sendTextMessage(room.id, "Thread reply to first message", replyToId = msg1.id)
            assertEquals(msg1.id, reply.replyToId)

            val fileBytes = "Top secret quarterly numbers\n".repeat(300).toByteArray(Charsets.UTF_8)
            val attMsg = engine1.sendEncryptedAttachment(
                roomId = room.id,
                filename = "quarterly-report.txt",
                mimeType = "text/plain",
                plaintextBytes = fileBytes,
                caption = "Encrypted file attached",
            )
            assertEquals(1, attMsg.attachments().size)

            // Device 2 bootstraps, syncs the room, decrypts all 3 messages, and downloads/decrypts the attachment!
            val rooms2 = engine2.syncBootstrap()
            assertTrue(rooms2.any { it.id == room.id })
            val timeline2 = engine2.syncRoom(room.id)
            assertEquals(3, timeline2.size)
            assertEquals("First encrypted message with needleword", timeline2[0].body)
            assertTrue(timeline2[0].authenticated)
            // The name is the server's own field, so only a real answer shows that the app reads it.
            assertTrue(timeline2[0].senderName.isNotBlank())
            assertNotEquals(timeline2[0].senderId, timeline2[0].senderName)
            assertEquals(msg1.id, timeline2[1].replyToId)
            val attDesc2 = timeline2[2].attachments().single()
            assertEquals("quarterly-report.txt", attDesc2.name)
            val downloaded = engine2.downloadAndDecryptAttachment(attDesc2)
            assertArrayEquals(fileBytes, downloaded)

            // The server keeps the first envelope of an edited message, so its file survives two edits
            // on both devices, and a device that first sees the message after them reads it too.
            engine1.editMessage(room.id, attMsg.id, "Caption, corrected")
            val edited = engine1.editMessage(room.id, attMsg.id, "Caption, corrected twice")
            assertEquals("quarterly-report.txt", edited.attachments().single().name)
            engine1.editMessage(room.id, reply.id, "Thread reply, corrected")
            val lateEngine = ChatEngine(session.user.id, chatApi, crypto2, InMemoryChatStorage())
            for (engine in listOf(engine2, lateEngine)) {
                val timeline = engine.syncRoom(room.id)
                val after = timeline.single { it.id == attMsg.id }
                assertEquals("Caption, corrected twice", after.body)
                assertEquals(null, after.filesNote)
                assertArrayEquals(fileBytes, engine.downloadAndDecryptAttachment(after.attachments().single()))
                assertEquals("Thread reply, corrected", timeline.single { it.id == reply.id }.body)
            }

            // On-device search finds needleword on Device 2.
            val hitsBefore = engine2.searchOnDevice("needleword")
            assertEquals(1, hitsBefore.size)
            assertEquals(msg1.id, hitsBefore.single().message.id)

            // Device 1 deletes msg1 -> Device 2's on-device search prunes it via POST /api/v1/messages/state!
            engine1.deleteMessage(room.id, msg1.id)
            val hitsAfter = engine2.searchOnDevice("needleword")
            assertEquals(0, hitsAfter.size)

            // Unread notification pull returns non-negative count with zero plaintext.
            assertTrue(engine2.pollUnreadNotificationCount() >= 0)
        } finally {
            proc.destroyForcibly()
            proc.waitFor()
            dataDir.deleteRecursively()
        }
    }

    /** The JDK's `HttpURLConnection` refuses `PATCH`, which Android's takes: only that request goes another way. */
    private class JvmPatchClient(
        private val app: ChatServerClient,
        private val origin: String,
        private val token: String,
    ) : ChatServerClient by app {
        override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long): WireMessage {
            val body = editRequest(ciphertextEnvelope, expectedEditedAt)
            val request = HttpRequest.newBuilder(URI("$origin/api/v1/rooms/$roomId/messages/$messageId"))
                .method("PATCH", HttpRequest.BodyPublishers.ofString(body))
                .header("Authorization", "Bearer $token")
                .header("Content-Type", "application/json")
                .build()
            val response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString())
            assertEquals(response.body(), 200, response.statusCode())
            return app.getMessage(roomId, messageId)
        }
    }

    private fun waitForServer(authApi: AuthApi, origin: String, proc: Process) {
        val deadline = System.currentTimeMillis() + 20_000L
        var lastErr: Exception? = null
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) {
                throw IllegalStateException("KyMessages-Native exited early (${proc.exitValue()})")
            }
            try {
                authApi.fetchSettings(origin)
                return
            } catch (e: Exception) {
                lastErr = e
                Thread.sleep(150)
            }
        }
        throw IllegalStateException("Timed out waiting for KyMessages-Native at $origin", lastErr)
    }
}
