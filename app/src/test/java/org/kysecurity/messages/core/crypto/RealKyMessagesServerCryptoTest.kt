package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.Tls
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files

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
