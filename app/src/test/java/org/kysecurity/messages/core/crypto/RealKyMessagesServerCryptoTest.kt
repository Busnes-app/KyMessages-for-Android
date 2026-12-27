package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.DecryptState
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.chat.InMemoryChatStorage
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.TimeUnit

/**
 * End-to-end integration test against a real `KyMessages-Native` server binary when
 * `KYMESSAGES_SERVER_BIN` is provided (e.g. in CI or local verification).
 *
 * Exercises strict `encoding/json/v2` E3/E7 endpoints:
 * - PoW password login & Bearer auth (`AuthApi`)
 * - Device key/OTK/fallback upload (`/api/v1/keys/upload`)
 * - Hybrid master identity setup (`/api/v1/keys/master`, `/api/v1/keys/devices/{id}/signature`,
 *   `/api/v1/keys/devices/list/reserve`, `/api/v1/keys/devices/list`)
 * - Recovery-key restore on device 2
 * - Post-quantum `kymessages.room_key.v2` Olm key sharing (`/api/v1/keys/claim`,
 *   `/api/v1/to-device`, `/api/v1/to-device/ack`) and `e2ee_room_v1` decryption
 * - X-Wing key backup (`/api/v1/keys/backup`) + two-device QR pairing (`/api/v1/keys/pairings*`)
 */
class RealKyMessagesServerCryptoTest {

    @Test
    fun fullCryptoFlowAgainstRealKyMessagesNativeServer() {
        val binPath = System.getenv("KYMESSAGES_SERVER_BIN")?.takeIf { it.isNotBlank() }
        assumeTrue("Set KYMESSAGES_SERVER_BIN to run real KyMessages-Native server interop test", binPath != null)
        val binFile = File(binPath!!)
        assertTrue("KYMESSAGES_SERVER_BIN does not exist: $binPath", binFile.isFile && binFile.canExecute())

        val port = ServerSocket(0).use { it.localPort }
        val dataDir = Files.createTempDirectory("kymessages-e2ee-test").toFile()
        val origin = "http://127.0.0.1:$port"
        val password = "TestAdminPassword-2026!"

        val pb = ProcessBuilder(binFile.absolutePath)
            .redirectErrorStream(true)
        pb.environment().apply {
            put("KY_HOST", "127.0.0.1")
            put("KY_PORT", port.toString())
            put("KY_APP_URL", origin)
            put("KY_ENV", "development")
            put("KY_DATA_DIR", dataDir.absolutePath)
            put("KY_ADMIN_PASSWORD", password)
            put("KY_PUSH_ENABLED", "false")
            // Never touch production push relays from throwaway test servers.
            put("PUSH_RELAY_URL", "")
            put("APNS_RELAY_URL", "")
        }

        val proc = pb.start()
        val authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        try {
            waitForServer(authApi, origin, proc)

            val initOutcome = authApi.loginWithPassword(origin, "admin", password.toCharArray())
            assertTrue("Expected direct login outcome, got $initOutcome", initOutcome is LoginOutcome.Authenticated)
            val initSession = (initOutcome as LoginOutcome.Authenticated).session
            val rotatedPassword = "RotatedAdminPassword-2026!"
            val (pwCode, pwBody) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/auth/change-password",
                method = "POST",
                sessionToken = initSession.sessionToken,
                body = JSONObject()
                    .put("current_password", password)
                    .put("new_password", rotatedPassword)
                    .toString(),
            )
            assertTrue("Initial password rotation failed ($pwCode): $pwBody", pwCode in 200..299 || pwCode == 409)
            val session = if (pwCode in 200..299) {
                val reLogin = authApi.loginWithPassword(origin, "admin", rotatedPassword.toCharArray())
                assertTrue("Re-login after password change failed: $reLogin", reLogin is LoginOutcome.Authenticated)
                (reLogin as LoginOutcome.Authenticated).session
            } else {
                initSession
            }
            val userId = session.user.id
            val keyServer = HttpKeyServerClient(authApi, origin, session.sessionToken, session.pin)

            // Create a real chat room on KyMessages-Native.
            val (roomCode, roomBody) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/v1/rooms",
                method = "POST",
                sessionToken = session.sessionToken,
                body = JSONObject().put("name", "android-e2ee-interop").put("type", "group").toString(),
            )
            assertTrue("Room create failed ($roomCode): $roomBody", roomCode in 200..299)
            val roomJson = JSONObject(roomBody)
            val roomId = roomJson.optString("id").ifBlank { roomJson.getJSONObject("room").getString("id") }

            // Device 1 sets up hybrid master identity + X-Wing backup + recovery key.
            val dev1 = CryptoEngine.open(userId, keyServer, InMemoryCryptoStorage())
            val setup = dev1.setupIdentity()
            assertEquals(IdentityState.VERIFIED, dev1.identityStatus().state)

            // Device 2 joins via recovery key.
            val dev2 = CryptoEngine.open(userId, keyServer, InMemoryCryptoStorage())
            assertEquals(IdentityState.UNVERIFIED, dev2.identityStatus().state)
            val restored2 = dev2.restoreWithRecoveryKey(setup.recoveryKey)
            assertEquals(setup.fingerprintHex, restored2.fingerprintHex)
            assertEquals(IdentityState.VERIFIED, dev2.identityStatus().state)

            // Device 1 encrypts an e2ee_room_v1 message (shares PQ room_key.v2 over Olm to Device 2)
            // and posts it to the real room.
            val ciphertextBody = dev1.encryptRoomMessage(
                roomId = roomId,
                memberUserIds = listOf(userId),
                inner = RoomMessageInner(roomId, "text", "Hello from Android to real KyMessages-Native!"),
            )
            val (msgCode, msgBody) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/v1/rooms/$roomId/messages",
                method = "POST",
                sessionToken = session.sessionToken,
                body = JSONObject()
                    .put("encoding", "e2ee_room_v1")
                    .put("body", ciphertextBody)
                    .toString(),
            )
            assertTrue("Encrypted message post failed ($msgCode): $msgBody", msgCode in 200..299)
            val msgJson = JSONObject(msgBody)
            val msgId = msgJson.optString("id").ifBlank { msgJson.getJSONObject("message").getString("id") }

            // Device 2 drains real to-device mailbox and decrypts the message authenticated.
            val receivedSessions = dev2.receiveToDevice()
            assertTrue("Expected room key in dev2 mailbox", receivedSessions.isNotEmpty())
            val dec2 = dev2.decryptRoomMessage(SealedRoomMessage(msgId, roomId, userId, ciphertextBody))
            assertTrue("Expected decrypted message, got $dec2", dec2 is DecryptedMessageResult.Decrypted)
            dec2 as DecryptedMessageResult.Decrypted
            assertEquals("Hello from Android to real KyMessages-Native!", dec2.inner.body)
            assertTrue(dec2.authenticated)
            assertFalse(dec2.restoredFromBackup)

            // Device 1 flushes X-Wing key backup to the real server.
            assertTrue("Expected backed-up session", dev1.flushBackup() >= 1)

            // Device 3 verifies via REAL server QR pairing and restores historical session from backup!
            val dev3 = CryptoEngine.open(userId, keyServer, InMemoryCryptoStorage())
            val offer = dev1.offerQrVerification()
            val join = dev3.joinQrVerification(offer.qrText)
            val peer = dev1.pollQrVerification(offer)
            assertNotNull("Expected peer on real pairing endpoint", peer)
            assertEquals(join.comparisonCode, peer!!.comparisonCode)
            dev1.approveQrVerification(offer, peer)

            val restored3 = dev3.pollAndFinishQrVerification(join)
            assertNotNull("Expected completed QR pairing on real server", restored3)
            assertEquals(setup.fingerprintHex, restored3!!.fingerprintHex)
            assertTrue("Expected backup restore on dev3", restored3.restoredSessions >= 1)

            val dec3 = dev3.decryptRoomMessage(SealedRoomMessage(msgId, roomId, userId, ciphertextBody))
            assertTrue("Expected dev3 to decrypt historical message from backup, got $dec3", dec3 is DecryptedMessageResult.Decrypted)
            dec3 as DecryptedMessageResult.Decrypted
            assertEquals("Hello from Android to real KyMessages-Native!", dec3.inner.body)
            assertTrue(dec3.restoredFromBackup)
        } finally {
            proc.destroyForcibly()
            proc.waitFor()
            dataDir.deleteRecursively()
        }
    }

    /**
     * The server goes back to a backup from before the identity was made, with the server's own
     * `invalidate-grants` step, and the app gives it back everything it had since.
     */
    @Test
    fun aRestoredRealServerGetsBackTheIdentityListAndRoomKeys() {
        val binPath = System.getenv("KYMESSAGES_SERVER_BIN")?.takeIf { it.isNotBlank() }
        assumeTrue("Set KYMESSAGES_SERVER_BIN to run real KyMessages-Native server interop test", binPath != null)
        val port = ServerSocket(0).use { it.localPort }
        val origin = "http://127.0.0.1:$port"
        val data = Files.createTempDirectory("kymessages-restore-test").toFile()
        val backup = Files.createTempDirectory("kymessages-restore-copy").toFile()
        val authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val first = "TestAdminPassword-2026!"
        val second = "RotatedAdminPassword-2026!"
        var proc: Process? = null

        fun command(vararg args: String) = ProcessBuilder(binPath, *args).redirectErrorStream(true).apply {
            environment().putAll(
                mapOf(
                    "KY_HOST" to "127.0.0.1", "KY_PORT" to port.toString(), "KY_APP_URL" to origin, "KY_ENV" to "development",
                    "KY_DATA_DIR" to data.absolutePath, "KY_ADMIN_PASSWORD" to first, "KY_PUSH_ENABLED" to "false",
                    // Never touch production push relays from throwaway test servers.
                    "PUSH_RELAY_URL" to "", "APNS_RELAY_URL" to "",
                ),
            )
        }
        fun start() {
            proc = command().redirectOutput(File("/dev/null")).start().also { waitForServer(authApi, origin, it) }
        }
        fun stop() {
            proc?.destroy()
            assertTrue("the server stops", proc?.waitFor(30, TimeUnit.SECONDS) != false)
        }
        // With the file modes: the server refuses a key file that others can read.
        fun copy(from: File, to: File) {
            to.deleteRecursively()
            assertEquals(0, ProcessBuilder("cp", "-Rp", from.absolutePath, to.absolutePath).start().waitFor())
        }
        fun signIn(password: String) = (authApi.loginWithPassword(origin, "admin", password.toCharArray()) as LoginOutcome.Authenticated).session
        try {
            start()
            val (code, answer) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/auth/change-password",
                method = "POST",
                sessionToken = signIn(first).sessionToken,
                body = JSONObject().put("current_password", first).put("new_password", second).toString(),
            )
            assertTrue("$code: $answer", code in 200..299)
            val room = signIn(second).let { HttpChatServerClient(authApi, origin, it.sessionToken, it.pin) }.createChannel("kept").id
            stop()
            copy(data, backup)

            start()
            val before = signIn(second)
            val user = before.user.id
            val phone = InMemoryCryptoStorage()
            val tablet = InMemoryCryptoStorage()
            val oldApi = HttpKeyServerClient(authApi, origin, before.sessionToken, before.pin)
            val dev1 = CryptoEngine.open(user, oldApi, phone)
            val setup = dev1.setupIdentity()
            CryptoEngine.open(user, oldApi, tablet).restoreWithRecoveryKey(setup.recoveryKey)
            assertEquals(IdentityState.VERIFIED, dev1.identityStatus().state)
            val body = dev1.encryptRoomMessage("rm_before", listOf(user), RoomMessageInner("rm_before", "text", "before"))
            assertTrue(dev1.flushBackup() >= 1)
            val had = oldApi.getMaster()
            val chats = InMemoryChatStorage()
            val oldChat = ChatEngine(user, HttpChatServerClient(authApi, origin, before.sessionToken, before.pin), dev1, chats)
            oldChat.syncBootstrap()
            val sent = oldChat.sendTextMessage(room, "sent after the backup")
            oldChat.syncRoom(room)
            stop()

            copy(backup, data)
            val step = command("invalidate-grants").start()
            val said = step.inputStream.bufferedReader().readText()
            assertEquals(said, 0, step.waitFor())

            start()
            val after = signIn(second)
            val api = HttpKeyServerClient(authApi, origin, after.sessionToken, after.pin)
            assertNull(api.getMaster().master)
            assertNotEquals(had.restore, api.getMaster().restore)
            // The server doesn't know this phone any more either: it gets new device keys at once.
            val again = CryptoEngine.open(user, api, phone)
            assertTrue(again.reregisteredNoticePending())
            assertEquals(IdentityState.VERIFIED, again.identityStatus().state)
            again.flushBackup()
            val got = api.getMaster().master!!
            assertEquals(had.master!!.masterKey to had.master!!.version, got.masterKey to got.version)
            assertEquals((had.master!!.deviceList!!.deviceIds + again.deviceId).sorted(), got.deviceList!!.deviceIds)

            // The message that the server lost stays on the phone, and the room goes on at a much higher number.
            val chat = ChatEngine(user, HttpChatServerClient(authApi, origin, after.sessionToken, after.pin), again, chats)
            chat.syncBootstrap()
            val kept = chat.syncRoom(room).single()
            assertEquals("sent after the backup" to true, kept.body to kept.lost)
            assertEquals(sent.id, chat.searchOnDevice("backup", 10).single().message.id)
            val later = chat.sendTextMessage(room, "sent after the restore")
            assertTrue("${later.seq}", later.seq > Int.MAX_VALUE)
            assertEquals(listOf(sent.id, later.id), chat.syncRoom(room).map { it.id })
            chat.deleteMessage(room, sent.id)
            assertEquals(DecryptState.DELETED, chat.cachedMessages(room).first().state)

            // A new device gets the old message back with the recovery key from before.
            val dev3 = CryptoEngine.open(user, api, InMemoryCryptoStorage())
            assertEquals(setup.fingerprintHex, dev3.restoreWithRecoveryKey(setup.recoveryKey).fingerprintHex)
            val read = dev3.decryptRoomMessage(SealedRoomMessage("msg_before", "rm_before", user, body))
            assertEquals("before", (read as DecryptedMessageResult.Decrypted).inner.body)

            // So does the tablet, and both sides go on writing to each other.
            val tabletAgain = CryptoEngine.open(user, api, tablet)
            assertEquals(IdentityState.VERIFIED, tabletAgain.identityStatus().state)
            val next = again.encryptRoomMessage("rm_before", listOf(user), RoomMessageInner("rm_before", "text", "after"))
            tabletAgain.receiveToDevice()
            val nextRead = tabletAgain.decryptRoomMessage(SealedRoomMessage("msg_after", "rm_before", user, next))
            assertTrue("$nextRead", nextRead is DecryptedMessageResult.Decrypted && nextRead.authenticated)
        } finally {
            proc?.destroyForcibly()?.waitFor()
            data.deleteRecursively()
            backup.deleteRecursively()
        }
    }

    private fun waitForServer(authApi: AuthApi, origin: String, proc: Process) {
        val deadline = System.currentTimeMillis() + 20_000L
        var lastErr: Exception? = null
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) {
                val out = proc.inputStream.bufferedReader().readText()
                throw IllegalStateException("KyMessages-Native exited early (${proc.exitValue()}):\n$out")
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
