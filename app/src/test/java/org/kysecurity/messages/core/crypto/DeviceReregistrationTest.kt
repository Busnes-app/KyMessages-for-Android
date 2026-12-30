package org.kysecurity.messages.core.crypto

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.messages.core.AuthApiException

/**
 * Unit tests for Busnes-app/KyMessages-for-Android#23:
 * when `POST /api/v1/keys/upload` answers HTTP 404 for a previously registered device,
 * [CryptoEngine.publishKeys] replaces the forgotten device with fresh keys, uploads
 * `deviceKeys`, clears device-bound sessions, and records a dismissible user notice.
 */
class DeviceReregistrationTest {

    private class FakeUploadServer : KeyServerClient {
        val knownDevices = LinkedHashSet<String>()
        val uploads = ArrayList<KeyUploadRequest>()
        var failNextWith: AuthApiException? = null

        override fun roomMembers(roomId: String): Set<String>? = null
        override fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse {
            uploads += request
            failNextWith?.let { err ->
                failNextWith = null
                throw err
            }
            if (request.deviceKeys != null) {
                knownDevices += request.deviceId
            } else if (request.deviceId !in knownDevices) {
                throw AuthApiException(404, "Unknown device")
            }
            return KeyUploadResponse(
                oneTimeKeyCount = request.oneTimeKeys.size.coerceAtLeast(100),
                hasFallbackKey = true,
            )
        }

        override fun queryKeys(userIds: List<String>): KeyQueryBatch = error("unused")
        override fun claimKeys(devices: List<Pair<String, String>>): List<ClaimedOneTimeKey> = error("unused")
        override fun sendToDevice(deviceId: String, messages: List<OutboundToDeviceMessage>) = error("unused")
        override fun fetchToDevice(deviceId: String, after: Long): List<InboundToDeviceMessage> = error("unused")
        override fun ackToDevice(deviceId: String, ids: List<Long>) = error("unused")
        override fun deleteDevice(deviceId: String) = error("unused")
        override fun getMaster(): GetMasterResponse = error("unused")
        override fun putMaster(
            expectedVersion: Long,
            masterKey: String,
            selfSignature: String,
            backupPublicKey: String,
            backupSignature: String,
            wrappedMasterKey: String,
            wrappedBackupKey: String,
        ): Long = error("unused")

        override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) = error("unused")
        override fun reserveDeviceList(
            version: Long,
            expectedEpoch: Long,
            digest: String,
            signature: String,
        ): ReserveDeviceListResponse = error("unused")

        override fun putKeptPins(version: Long, expectedCounter: Long, counter: Long, sealed: String, signature: String): Long =
            error("unused")

        override fun putKeptDeviceList(version: Long, epoch: Long, deviceIds: List<String>, signature: String): Long =
            error("unused")

        override fun putDeviceList(
            version: Long,
            expectedEpoch: Long,
            epoch: Long,
            deviceIds: List<String>,
            signature: String,
        ): Long = error("unused")

        override fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long =
            error("unused")

        override fun getBackup(
            version: Long,
            afterRoom: String,
            afterSender: String,
            afterSession: String,
        ): BackupPageResponse = error("unused")

        override fun putBackup(
            version: Long,
            generation: Long,
            sessions: List<BackupEntryPayload>,
            signature: String,
        ): BackupPutResponse = error("unused")

        override fun deleteBackup(version: Long) = error("unused")
        override fun startPairing(deviceId: String): PairingStartResponse = error("unused")
        override fun getPairing(pairingId: String): PairingStateResponse = error("unused")
        override fun joinPairing(pairingId: String, deviceId: String, ephemeralKey: String) = error("unused")
        override fun sealPairing(pairingId: String, deviceId: String, sealed: String) = error("unused")
        override fun consumePairing(pairingId: String, deviceId: String): PairingConsumeResponse = error("unused")
        override fun deletePairing(pairingId: String, unsealedOnly: Boolean) = error("unused")
    }

    @Test
    fun `404 on keys upload for registered device rotates to fresh device and sets notice`() {
        val server = FakeUploadServer()
        val storage = InMemoryCryptoStorage()
        val engine = CryptoEngine.open(userId = "u1", server = server, storage = storage, publish = true)
        try {
            val firstDeviceId = engine.deviceId
            val firstCurve = engine.curve25519
            val firstEd = engine.ed25519
            val firstXwing = engine.xwingPublicBase64
            assertTrue(firstDeviceId in server.knownDevices)
            assertFalse(engine.reregisteredNoticePending())

            // Simulate server forgetting this device (DB restore / cleanup / #130).
            server.knownDevices.clear()
            // Seed stale device-bound sessions to verify they are cleared on rotation.
            val preSnap = storage.load()
            preSnap.olmSessions["peer-curve"] = OlmSessionEntry("stale", 1L)
            preSnap.outboundSessions["room-1"] = OutboundRoomSession("stale", 1L)
            storage.save(preSnap)

            engine.publishKeys()

            assertNotEquals(firstDeviceId, engine.deviceId)
            assertNotEquals(firstCurve, engine.curve25519)
            assertNotEquals(firstEd, engine.ed25519)
            assertNotEquals(firstXwing, engine.xwingPublicBase64)
            assertTrue(engine.deviceId in server.knownDevices)
            assertTrue(engine.reregisteredNoticePending())

            val reRegUpload = server.uploads.last()
            assertEquals(engine.deviceId, reRegUpload.deviceId)
            assertNotNull(reRegUpload.deviceKeys)

            val afterSnap = storage.load()
            assertTrue(afterSnap.registered)
            assertTrue(afterSnap.reregisteredNotice)
            assertTrue(afterSnap.olmSessions.isEmpty())
            assertTrue(afterSnap.outboundSessions.isEmpty())

            // Dismissing clears the persisted notice.
            engine.dismissReregisteredNotice()
            assertFalse(engine.reregisteredNoticePending())
            assertFalse(storage.load().reregisteredNotice)
        } finally {
            engine.close()
        }
    }

    @Test
    fun `non-404 upload failure does not rotate device or set notice`() {
        val server = FakeUploadServer()
        val storage = InMemoryCryptoStorage()
        val engine = CryptoEngine.open(userId = "u1", server = server, storage = storage, publish = true)
        try {
            val originalDeviceId = engine.deviceId
            server.failNextWith = AuthApiException(503, "Service unavailable")
            val err = assertThrows(AuthApiException::class.java) { engine.publishKeys() }
            assertEquals(503, err.statusCode)
            assertEquals(originalDeviceId, engine.deviceId)
            assertFalse(engine.reregisteredNoticePending())
        } finally {
            engine.close()
        }
    }

    @Test
    fun `404 during initial unregistered upload does not loop or rotate`() {
        val server = FakeUploadServer()
        val storage = InMemoryCryptoStorage()
        server.failNextWith = AuthApiException(404, "Endpoint missing")
        val err = assertThrows(AuthApiException::class.java) {
            CryptoEngine.open(userId = "u1", server = server, storage = storage, publish = true)
        }
        assertEquals(404, err.statusCode)
        assertEquals(1, server.uploads.size)
        assertFalse(storage.load().reregisteredNotice)
    }

    @Test
    fun `404 reregistration cross-signs and enlists replacement device so verified identity stays usable`() {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val bobStorage = InMemoryCryptoStorage()
        val alice = CryptoEngine.open(userId = "alice", server = server.clientFor("alice"), storage = aliceStorage, publish = true)
        val bob = CryptoEngine.open(userId = "bob", server = server.clientFor("bob"), storage = bobStorage, publish = true)
        try {
            alice.setupIdentity()
            bob.setupIdentity()
            assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
            val originalDeviceId = alice.deviceId

            // Server forgets only Alice's device record while keeping her master identity.
            server.forgetDevice("alice", originalDeviceId)

            alice.publishKeys()

            assertNotEquals(originalDeviceId, alice.deviceId)
            assertTrue(alice.reregisteredNoticePending())
            assertEquals(
                IdentityState.VERIFIED,
                alice.identityStatus().state,
                "replacement device must be cross-signed and enlisted in the master device list",
            )
            val deviceIds = server.masterFor("alice")?.deviceList?.deviceIds.orEmpty()
            assertTrue(alice.deviceId in deviceIds, "replacement deviceId must appear in signed device list")

            // Encrypted room send must succeed with the re-enlisted device.
            val ciphertext = alice.encryptRoomMessage(
                roomId = "room-after-reregister",
                memberUserIds = listOf("alice", "bob"),
                inner = RoomMessageInner("room-after-reregister", "text", "hello after recovery"),
            )
            assertTrue(ciphertext.isNotBlank())
            bob.receiveToDevice()
            val opened = bob.decryptRoomMessage(
                SealedRoomMessage(
                    id = "msg-after-reregister",
                    roomId = "room-after-reregister",
                    senderId = "alice",
                    body = ciphertext,
                ),
            )
            assertTrue(opened is DecryptedMessageResult.Decrypted)
            assertEquals("hello after recovery", (opened as DecryptedMessageResult.Decrypted).inner.body)
        } finally {
            alice.close()
            bob.close()
        }
    }

    @Test
    fun `interrupted cross-sign enlistment persists pending state and completes on next publishKeys`() {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val bobStorage = InMemoryCryptoStorage()
        var failPutDeviceListOnce = false
        val delegate = server.clientFor("alice")
        val flakyAliceServer = object : KeyServerClient by delegate {
            override fun putDeviceList(
                version: Long,
                expectedEpoch: Long,
                epoch: Long,
                deviceIds: List<String>,
                signature: String,
            ): Long {
                if (failPutDeviceListOnce) {
                    failPutDeviceListOnce = false
                    throw AuthApiException(503, "Temporary failure updating device list")
                }
                return delegate.putDeviceList(version, expectedEpoch, epoch, deviceIds, signature)
            }
        }
        val alice = CryptoEngine.open(userId = "alice", server = flakyAliceServer, storage = aliceStorage, publish = true)
        val bob = CryptoEngine.open(userId = "bob", server = server.clientFor("bob"), storage = bobStorage, publish = true)
        try {
            alice.setupIdentity()
            bob.setupIdentity()
            assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
            val originalDeviceId = alice.deviceId

            // Server forgets Alice's device; replacement upload succeeds, then putDeviceList fails once.
            server.forgetDevice("alice", originalDeviceId)
            failPutDeviceListOnce = true

            val firstErr = assertThrows(AuthApiException::class.java) { alice.publishKeys() }
            assertEquals(503, firstErr.statusCode)
            assertNotEquals(originalDeviceId, alice.deviceId)
            assertTrue(aliceStorage.load().registered, "replacement device upload already persisted")
            assertTrue(aliceStorage.load().pendingEnlistment, "pending enlistment must remain persisted after failure")

            // Retry publishKeys(): even though upload no longer 404s, pending enlistment must resume and finish.
            alice.publishKeys()
            assertFalse(aliceStorage.load().pendingEnlistment, "pending enlistment must clear after success")
            assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
            val deviceIds = server.masterFor("alice")?.deviceList?.deviceIds.orEmpty()
            assertTrue(alice.deviceId in deviceIds, "replacement deviceId must appear in signed device list after retry")

            val ciphertext = alice.encryptRoomMessage(
                roomId = "room-after-enlist-retry",
                memberUserIds = listOf("alice", "bob"),
                inner = RoomMessageInner("room-after-enlist-retry", "text", "hello after retry"),
            )
            assertTrue(ciphertext.isNotBlank())
            bob.receiveToDevice()
            val opened = bob.decryptRoomMessage(
                SealedRoomMessage(
                    id = "msg-after-enlist-retry",
                    roomId = "room-after-enlist-retry",
                    senderId = "alice",
                    body = ciphertext,
                ),
            )
            assertTrue(opened is DecryptedMessageResult.Decrypted)
            assertEquals("hello after retry", (opened as DecryptedMessageResult.Decrypted).inner.body)
        } finally {
            alice.close()
            bob.close()
        }
    }
}
