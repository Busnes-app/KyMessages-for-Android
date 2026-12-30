package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.AuthApiException
import java.util.concurrent.atomic.AtomicLong

/**
 * End-to-end cryptographic engine tests exercising two-user PQ `kymessages.room_key.v2` +
 * `e2ee_room_v1` messaging, replay/cross-room rejection, X-Wing key backup & recovery-key restore,
 * two-device QR verification with 6-digit comparison code, and Megolm session rotation.
 */
class CryptoEngineInteropTest {

    internal class FakeKeyServer(private val tenantId: String = "tenant_interop") {
        private val nextMailId = AtomicLong(1L)
        private val nextPairingNum = AtomicLong(1L)

        private data class StoredDevice(
            val userId: String,
            val record: DeviceKeyRecord,
            val masterVersion: Long = 0L,
            val otks: ArrayDeque<SignedKeyPayload> = ArrayDeque(),
            var fallback: SignedKeyPayload? = null,
        )

        private data class StoredPairing(
            val id: String,
            val userId: String,
            val initiatorDevice: String,
            var newDevice: String = "",
            var ephemeralKey: String = "",
            var sealed: String = "",
        )

        private val devices = LinkedHashMap<String, MutableMap<String, StoredDevice>>()
        private val masters = LinkedHashMap<String, ServerMasterIdentity>()
        private val reservations = LinkedHashMap<String, Pair<Long, String>>()
        private val backups = LinkedHashMap<String, MutableMap<String, BackupEntryPayload>>()
        private val mailboxes = LinkedHashMap<String, MutableList<InboundToDeviceMessage>>()
        private val pairings = LinkedHashMap<String, StoredPairing>()

        /** The number of the last restore from a backup, 0 for none. */
        var restore = 0L

        /** Whether a new identity is taken only after a fresh sign-in. */
        var askForSignIn = false
        var refuseKept = false
        var keptPuts = 0
        var backupPageSize = Int.MAX_VALUE
        val backupReads = ArrayList<String>()

        /** Remembers what is stored now; the answer puts the server back to it, as a restore from a backup does. */
        fun backUp(): () -> Unit {
            val devicesThen = devices.mapValues { (_, l) -> l.mapValues { it.value.copy(otks = ArrayDeque(it.value.otks)) } }
            val mastersThen = masters.toMap()
            val backupsThen = backups.mapValues { it.value.toMap() }
            return {
                devices.clear()
                devicesThen.forEach { (u, l) -> devices[u] = LinkedHashMap(l) }
                masters.clear()
                masters += mastersThen
                backups.clear()
                backupsThen.forEach { (u, b) -> backups[u] = LinkedHashMap(b) }
                reservations.clear()
                mailboxes.clear()
                restore++
            }
        }

        fun loseMaster(userId: String) {
            masters.remove(userId)
        }

        fun dropBackedUp(userId: String, room: String) {
            backups[userId]?.values?.removeAll { it.roomId == room }
        }

        val observedToDeviceTypes = ArrayList<String>()
        var failSignDeviceCount = 0
        var failDeleteDeviceCount = 0
        var forceReserveEpoch: Long? = null
        var failClaims = false
        var failBackupPuts = false

        /** How many room keys a backup takes; the rest is refused. */
        var backupCap = Int.MAX_VALUE
        @Volatile
        var backupPuts = 0

        /** Runs before a backup is taken in; what it returns is answered instead. */
        @Volatile
        var onBackupPut: ((put: Int, sent: Int) -> BackupPutResponse?)? = null
        fun backedUp(userId: String): Int = backups[userId]?.size ?: 0
        fun backupStartsAt(userId: String, room: String): List<Long> =
            backups[userId]?.values.orEmpty().filter { it.roomId == room }.map { it.firstIndex.toLong() }
        var failSends = false
        val claimedDevices = ArrayList<String>()

        /** Hands out [change]d keys for one device, as a faulty or hostile server would. */
        fun changeClaimableKeys(userId: String, deviceId: String, change: (SignedKeyPayload) -> SignedKeyPayload) {
            val sd = devices.getValue(userId).getValue(deviceId)
            val changed = sd.otks.map(change)
            sd.otks.clear()
            sd.otks.addAll(changed)
            sd.fallback = sd.fallback?.let(change)
        }

        fun forgetDevice(userId: String, deviceId: String) {
            devices[userId]?.remove(deviceId)
        }

        fun clearClaimableKeys(userId: String, deviceId: String) {
            devices[userId]?.get(deviceId)?.let { sd ->
                sd.otks.clear()
                sd.fallback = null
            }
        }

        fun masterFor(userId: String): ServerMasterIdentity? = masters[userId]

        fun setMasterFor(userId: String, master: ServerMasterIdentity) {
            masters[userId] = master
        }

        /** What waits for a device, to be changed or put in another order. */
        fun mailFor(userId: String, deviceId: String): MutableList<InboundToDeviceMessage> =
            mailboxes.getOrPut("$userId\n$deviceId") { ArrayList() }

        fun dropBackup(userId: String) {
            backups.remove(userId)
        }

        fun mailboxSize(userId: String, deviceId: String): Int =
            mailboxes["$userId\n$deviceId"]?.size ?: 0

        /** Who is in a room; every known user where nothing is set. */
        val rooms = java.util.concurrent.ConcurrentHashMap<String, Set<String>>()

        /** Rooms that can't be looked up now. */
        val brokenRooms: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
        val roomLookups: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())

        fun clientFor(userId: String): KeyServerClient = object : KeyServerClient {
            override fun roomMembers(roomId: String): Set<String>? {
                roomLookups += roomId
                if (roomId in brokenRooms) throw java.io.IOException("offline")
                return (rooms[roomId] ?: (devices.keys + masters.keys + userId)).takeIf { userId in it }
            }

            override fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse {
                val userDevs = devices.getOrPut(userId) { LinkedHashMap() }
                val existing = userDevs[request.deviceId]
                val dev = if (request.deviceKeys != null) {
                    val dk = request.deviceKeys
                    require(
                        Vodozemac.verifyEd25519(
                            dk.ed25519,
                            TrustEvaluator.deviceSelfSignedString(userId, request.deviceId, dk.curve25519, dk.ed25519),
                            dk.signature,
                        ),
                    ) { "Invalid self signature" }
                    val rec = DeviceKeyRecord(request.deviceId, dk.curve25519, dk.ed25519, dk.signature)
                    StoredDevice(userId, rec).also { userDevs[request.deviceId] = it }
                } else {
                    existing ?: throw AuthApiException(404, "Unknown device ${request.deviceId}")
                }
                for (k in request.oneTimeKeys) {
                    require(
                        Vodozemac.verifyEd25519(
                            dev.record.ed25519,
                            TrustEvaluator.oneTimeKeySignedString(userId, request.deviceId, k.keyId, k.key),
                            k.signature,
                        ),
                    )
                    dev.otks.addLast(k)
                }
                request.fallbackKey?.let { fk ->
                    require(
                        Vodozemac.verifyEd25519(
                            dev.record.ed25519,
                            TrustEvaluator.oneTimeKeySignedString(userId, request.deviceId, fk.keyId, fk.key),
                            fk.signature,
                        ),
                    )
                    dev.fallback = fk
                }
                return KeyUploadResponse(dev.otks.size, dev.fallback != null)
            }

            override fun queryKeys(userIds: List<String>): KeyQueryBatch {
                val devsOut = LinkedHashMap<String, List<DeviceKeyRecord>>()
                val mastersOut = LinkedHashMap<String, MasterKeyRecord>()
                for (uid in userIds) {
                    val m = masters[uid]
                    if (m != null) {
                        mastersOut[uid] = MasterKeyRecord(m.version, m.masterKey, m.selfSignature, m.deviceList)
                    }
                    val list = devices[uid]?.values?.map { sd ->
                        if (m != null && sd.masterVersion == m.version) {
                            sd.record
                        } else {
                            sd.record.copy(masterSignature = "", xwingKey = "")
                        }
                    }.orEmpty()
                    devsOut[uid] = list
                }
                return KeyQueryBatch(tenantId, devsOut, mastersOut)
            }

            override fun claimKeys(devices: List<Pair<String, String>>): List<ClaimedOneTimeKey> {
                if (failClaims) throw java.io.IOException("Simulated claim failure")
                val out = ArrayList<ClaimedOneTimeKey>()
                for ((uid, did) in devices) {
                    claimedDevices += did
                    val sd = this@FakeKeyServer.devices[uid]?.get(did) ?: continue
                    val otk = sd.otks.removeFirstOrNull()
                    if (otk != null) {
                        out += ClaimedOneTimeKey(uid, did, otk.keyId, otk.key, otk.signature, fallback = false)
                    } else {
                        val fb = sd.fallback ?: continue
                        out += ClaimedOneTimeKey(uid, did, fb.keyId, fb.key, fb.signature, fallback = true)
                    }
                }
                return out
            }

            override fun sendToDevice(deviceId: String, messages: List<OutboundToDeviceMessage>) {
                if (failSends) throw java.io.IOException("Simulated send failure")
                val sender = devices[userId]?.get(deviceId) ?: error("Unknown sender device")
                val m = masters[userId]
                require(m?.deviceList?.deviceIds?.contains(deviceId) == true) {
                    "Sender device $deviceId is not on its signed device list"
                }
                for (msg in messages) {
                    observedToDeviceTypes += msg.type
                    val key = "${msg.userId}\n${msg.deviceId}"
                    mailboxes.getOrPut(key) { ArrayList() }.add(
                        InboundToDeviceMessage(
                            id = nextMailId.getAndIncrement(),
                            senderUserId = userId,
                            senderDeviceId = deviceId,
                            senderKeys = sender.record,
                            type = msg.type,
                            content = msg.content,
                            sentAt = System.currentTimeMillis(),
                        ),
                    )
                }
            }

            override fun fetchToDevice(deviceId: String, after: Long): List<InboundToDeviceMessage> =
                mailboxes["$userId\n$deviceId"].orEmpty().filter { it.id > after }.take(100)

            override fun ackToDevice(deviceId: String, ids: List<Long>) {
                val idSet = ids.toSet()
                mailboxes["$userId\n$deviceId"]?.removeAll { it.id in idSet }
            }

            override fun deleteDevice(deviceId: String) {
                if (failDeleteDeviceCount > 0) {
                    failDeleteDeviceCount--
                    throw RuntimeException("Simulated deleteDevice failure")
                }
                devices[userId]?.remove(deviceId)
            }

            override fun getMaster(): GetMasterResponse = GetMasterResponse(tenantId, masters[userId], restore)

            override fun putMaster(
                expectedVersion: Long,
                masterKey: String,
                selfSignature: String,
                backupPublicKey: String,
                backupSignature: String,
                wrappedMasterKey: String,
                wrappedBackupKey: String,
            ): Long {
                if (askForSignIn) throw KeyServerStepUpException("Confirm it's you")
                val cur = masters[userId]?.version ?: 0L
                if (cur != expectedVersion) throw KeyServerConflictException("Version conflict")
                val nextVer = cur + 1L
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(masterKey))
                require(pub.verify(E2eeId.DOMAIN_MASTER, E2eeId.masterSelfMessage(tenantId, userId, pub), E2eeId.decodeBase64(selfSignature)))
                val bkBytes = E2eeId.decodeBase64(backupPublicKey)
                XWing.parsePublicKey(bkBytes)
                require(pub.verify(E2eeId.DOMAIN_BACKUP_KEY, E2eeId.backupKeyMessage(tenantId, userId, nextVer, bkBytes), E2eeId.decodeBase64(backupSignature)))
                masters[userId] = ServerMasterIdentity(
                    version = nextVer,
                    masterKey = masterKey,
                    selfSignature = selfSignature,
                    deviceList = null,
                    backupPublicKey = backupPublicKey,
                    backupSignature = backupSignature,
                    backupGeneration = 0L,
                    wrappedMasterKey = wrappedMasterKey,
                    wrappedBackupKey = wrappedBackupKey,
                    pinsCounter = 0L,
                    pinsSealed = "",
                )
                backups.remove(userId)
                return nextVer
            }

            override fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long {
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                if (m.version != version || m.pinsCounter != expectedCounter) throw KeyServerConflictException("Pins conflict")
                val next = expectedCounter + 1L
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
                val sealedBytes = E2eeId.decodeBase64(sealed)
                require(
                    pub.verify(
                        E2eeId.DOMAIN_PINS_WRITE,
                        E2eeId.pinsWriteMessage(tenantId, userId, version, next, sealedBytes),
                        E2eeId.decodeBase64(signature),
                    ),
                ) { "Invalid pins-write signature" }
                masters[userId] = m.copy(pinsCounter = next, pinsSealed = sealed)
                return next
            }

            override fun putKeptPins(version: Long, expectedCounter: Long, counter: Long, sealed: String, signature: String): Long {
                keptPuts++
                if (refuseKept) throw AuthApiException(400, "refused")
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                if (m.version != version || m.pinsCounter != expectedCounter || counter <= expectedCounter) {
                    throw KeyServerConflictException("Pins conflict")
                }
                val message = E2eeId.pinsWriteMessage(tenantId, userId, version, counter, E2eeId.decodeBase64(sealed))
                require(HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey)).verify(E2eeId.DOMAIN_PINS_WRITE, message, E2eeId.decodeBase64(signature)))
                masters[userId] = m.copy(pinsCounter = counter, pinsSealed = sealed)
                return counter
            }

            override fun putKeptDeviceList(version: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
                keptPuts++
                if (refuseKept) throw AuthApiException(400, "refused")
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                if (m.version != version || epoch <= (m.deviceList?.epoch ?: 0L)) throw KeyServerConflictException("List conflict")
                val message = E2eeId.deviceListMessage(tenantId, userId, version, epoch, deviceIds)
                require(HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey)).verify(E2eeId.DOMAIN_DEVICE_LIST, message, E2eeId.decodeBase64(signature)))
                masters[userId] = m.copy(deviceList = SignedDeviceList(epoch, deviceIds, signature))
                return epoch
            }

            override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
                if (failSignDeviceCount > 0) {
                    failSignDeviceCount--
                    throw RuntimeException("Simulated transient enlistment failure")
                }
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                if (m.version != version) throw KeyServerConflictException("Version mismatch")
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
                val sd = devices[userId]?.get(deviceId) ?: throw AuthApiException(404, "Unknown device $deviceId")
                val ok = if (!xwingKey.isNullOrEmpty()) {
                    val xw = XWing.parsePublicKey(E2eeId.decodeBase64(xwingKey))
                    pub.verify(
                        E2eeId.DOMAIN_DEVICE_V3,
                        E2eeId.deviceMessageV3(tenantId, userId, deviceId, sd.record.curve25519, sd.record.ed25519, xw.bytes),
                        E2eeId.decodeBase64(signature),
                    )
                } else {
                    pub.verify(
                        E2eeId.DOMAIN_DEVICE,
                        E2eeId.deviceMessage(tenantId, userId, deviceId, sd.record.curve25519, sd.record.ed25519),
                        E2eeId.decodeBase64(signature),
                    )
                }
                require(ok) { "Invalid device cross-signature" }
                devices[userId]!![deviceId] = sd.copy(
                    record = sd.record.copy(masterSignature = signature, xwingKey = xwingKey.orEmpty()),
                    masterVersion = version,
                )
            }

            override fun reserveDeviceList(
                version: Long,
                expectedEpoch: Long,
                digest: String,
                signature: String,
            ): ReserveDeviceListResponse {
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                val curEpoch = m.deviceList?.epoch ?: 0L
                if (m.version != version || curEpoch != expectedEpoch) throw KeyServerConflictException("Epoch conflict")
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
                require(
                    pub.verify(
                        E2eeId.DOMAIN_DEVICE_LIST_RESERVE,
                        E2eeId.deviceListReserveMessage(tenantId, userId, version, expectedEpoch, digest),
                        E2eeId.decodeBase64(signature),
                    ),
                )
                val nextEpoch = forceReserveEpoch ?: (curEpoch + 1L)
                reservations[userId] = nextEpoch to digest
                return ReserveDeviceListResponse(nextEpoch, 29_000L)
            }

            override fun putDeviceList(
                version: Long,
                expectedEpoch: Long,
                epoch: Long,
                deviceIds: List<String>,
                signature: String,
            ): Long {
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                val res = reservations[userId] ?: throw KeyServerConflictException("No reservation")
                if (res.first != epoch || res.second != E2eeId.deviceListDigest(deviceIds)) {
                    throw KeyServerConflictException("Reservation mismatch")
                }
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
                require(
                    pub.verify(
                        E2eeId.DOMAIN_DEVICE_LIST,
                        E2eeId.deviceListMessage(tenantId, userId, version, epoch, deviceIds),
                        E2eeId.decodeBase64(signature),
                    ),
                )
                masters[userId] = m.copy(deviceList = SignedDeviceList(epoch, deviceIds, signature))
                reservations.remove(userId)
                return epoch
            }

            override fun getBackup(
                version: Long,
                afterRoom: String,
                afterSender: String,
                afterSession: String,
            ): BackupPageResponse {
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                backupReads += afterRoom
                val order = compareBy<BackupEntryPayload>({ it.roomId }, { it.senderKey }, { it.sessionId })
                val after = BackupEntryPayload(afterRoom, afterSender, afterSession, 0L, "")
                val rest = backups[userId]?.values.orEmpty().filter { order.compare(it, after) > 0 }.sortedWith(order)
                return BackupPageResponse(version, m.backupGeneration, rest.take(backupPageSize), more = rest.size > backupPageSize)
            }

            override fun putBackup(
                version: Long,
                generation: Long,
                sessions: List<BackupEntryPayload>,
                signature: String,
            ): BackupPutResponse {
                backupPuts++
                if (failBackupPuts) throw java.io.IOException("offline")
                onBackupPut?.invoke(backupPuts, sessions.size)?.let { return it }
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                if (m.version != version || m.backupGeneration != generation) throw KeyServerConflictException("Backup conflict")
                val pub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
                val backupEntries = sessions.map {
                    E2eeId.BackupEntry(it.roomId, it.senderKey, it.sessionId, it.firstIndex)
                }
                val sealedBlobs = sessions.map { E2eeId.decodeBase64(it.sealed) }
                require(
                    pub.verify(
                        E2eeId.DOMAIN_BACKUP_WRITE,
                        E2eeId.backupWriteMessage(tenantId, userId, version, generation, backupEntries, sealedBlobs),
                        E2eeId.decodeBase64(signature),
                    ),
                )
                val map = backups.getOrPut(userId) { LinkedHashMap() }
                val refused = ArrayList<Int>()
                var kept = 0
                for ((i, s) in sessions.withIndex()) {
                    val key = "${s.roomId}\n${s.senderKey}\n${s.sessionId}"
                    val stored = map[key]
                    when {
                        // Like the real server: only a copy that reaches further back replaces one.
                        stored != null && s.firstIndex >= stored.firstIndex -> kept++
                        stored == null && map.size >= backupCap -> refused += i
                        else -> map[key] = s
                    }
                }
                return BackupPutResponse(sessions.size - refused.size - kept, kept, refused.isNotEmpty(), refused)
            }

            override fun deleteBackup(version: Long): Long {
                val m = masters[userId] ?: throw KeyServerConflictException("No master")
                backups.remove(userId)
                val nextGen = m.backupGeneration + 1L
                masters[userId] = m.copy(backupGeneration = nextGen)
                return nextGen
            }

            override fun startPairing(deviceId: String): PairingStartResponse {
                val idBytes = ByteArray(16) { (nextPairingNum.getAndIncrement() + it).toByte() }
                val id = E2eeId.encodeBase64Url(idBytes)
                pairings[id] = StoredPairing(id, userId, deviceId)
                return PairingStartResponse(id, System.currentTimeMillis() + 180_000L, 180_000L)
            }

            override fun getPairing(pairingId: String): PairingStateResponse {
                val p = pairings[pairingId] ?: error("Unknown pairing")
                return PairingStateResponse(
                    pairingId = p.id,
                    initiatorDevice = p.initiatorDevice,
                    newDevice = p.newDevice,
                    ephemeralKey = p.ephemeralKey,
                    sealed = p.sealed.isNotEmpty(),
                    expiresAt = System.currentTimeMillis() + 180_000L,
                    expiresInMs = 180_000L,
                )
            }

            override fun joinPairing(pairingId: String, deviceId: String, ephemeralKey: String) {
                val p = pairings[pairingId] ?: error("Unknown pairing")
                p.newDevice = deviceId
                p.ephemeralKey = ephemeralKey
            }

            override fun sealPairing(pairingId: String, deviceId: String, sealed: String) {
                val p = pairings[pairingId] ?: error("Unknown pairing")
                require(p.initiatorDevice == deviceId)
                p.sealed = sealed
            }

            override fun consumePairing(pairingId: String, deviceId: String): PairingConsumeResponse {
                val p = pairings.remove(pairingId) ?: error("Unknown pairing")
                require(p.newDevice == deviceId && p.sealed.isNotEmpty())
                return PairingConsumeResponse(p.initiatorDevice, p.sealed)
            }

            override fun deletePairing(pairingId: String, unsealedOnly: Boolean) {
                val p = pairings[pairingId] ?: return
                if (!unsealedOnly || p.sealed.isEmpty()) pairings.remove(pairingId)
            }
        }
    }

    @Test
    fun endToEndPostQuantumMessagingReplayBackupRecoveryAndQrVerification() {
        val server = FakeKeyServer()
        var now = 1_700_000_000_000L
        val clock = { now }

        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage(), clockMs = clock)
        val bob1 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage(), clockMs = clock)

        // Unverified device cannot send.
        try {
            alice1.encryptRoomMessage("rm_1", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_1", "text", "nope"))
            fail("Expected NotVerifiedException")
        } catch (_: NotVerifiedException) {
            // expected
        }

        // Alice and Bob set up post-quantum hybrid identities.
        val aliceSetup = alice1.setupIdentity()
        val bobSetup = bob1.setupIdentity()
        assertEquals(IdentityState.VERIFIED, alice1.identityStatus().state)
        assertEquals(IdentityState.VERIFIED, bob1.identityStatus().state)
        assertNotEquals(aliceSetup.fingerprintHex, bobSetup.fingerprintHex)

        // Alice encrypts a message in rm_1 -> Bob receives PQ room_key.v2 and decrypts it.
        val env1 = alice1.encryptRoomMessage(
            roomId = "rm_1",
            memberUserIds = listOf("usr_alice", "usr_bob"),
            inner = RoomMessageInner("rm_1", "text", "Hello Bob, post-quantum!"),
        )
        // Before receiving room key, Bob sees WaitingForKey.
        val waiting = bob1.decryptRoomMessage(SealedRoomMessage("msg_1", "rm_1", "usr_alice", env1))
        assertTrue(waiting is DecryptedMessageResult.WaitingForKey)

        val arrived = bob1.receiveToDevice()
        assertEquals(1, arrived.size)

        val opened = bob1.decryptRoomMessage(SealedRoomMessage("msg_1", "rm_1", "usr_alice", env1))
        assertTrue(opened is DecryptedMessageResult.Decrypted)
        opened as DecryptedMessageResult.Decrypted
        assertEquals("Hello Bob, post-quantum!", opened.inner.body)
        assertTrue(opened.authenticated)
        assertFalse(opened.restoredFromBackup)

        // Replay of the same ciphertext under another message ID is rejected.
        val replay = bob1.decryptRoomMessage(SealedRoomMessage("msg_replay", "rm_1", "usr_alice", env1))
        assertTrue(replay is DecryptedMessageResult.Failed)

        // Moving the ciphertext to another room is rejected.
        val wrongRoom = bob1.decryptRoomMessage(SealedRoomMessage("msg_xroom", "rm_other", "usr_alice", env1))
        assertTrue(wrongRoom is DecryptedMessageResult.Failed)

        // Alice flushes key backup -> Alice's second device restores via recovery key and reads msg_1.
        assertTrue(alice1.flushBackup() >= 1)
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage(), clockMs = clock)
        assertEquals(IdentityState.UNVERIFIED, alice2.identityStatus().state)

        val restored = alice2.restoreWithRecoveryKey(aliceSetup.recoveryKey)
        assertEquals(aliceSetup.fingerprintHex, restored.fingerprintHex)
        assertTrue(restored.restoredSessions >= 1)
        assertEquals(IdentityState.VERIFIED, alice2.identityStatus().state)

        val fromBackup = alice2.decryptRoomMessage(SealedRoomMessage("msg_1", "rm_1", "usr_alice", env1))
        assertTrue(fromBackup is DecryptedMessageResult.Decrypted)
        fromBackup as DecryptedMessageResult.Decrypted
        assertEquals("Hello Bob, post-quantum!", fromBackup.inner.body)
        assertTrue(fromBackup.restoredFromBackup)

        // Alice1 verifies Alice3 via QR code + 6-digit comparison code.
        val alice3 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage(), clockMs = clock)
        val offer = alice1.offerQrVerification()
        val join = alice3.joinQrVerification(offer.qrText)
        val peer = alice1.pollQrVerification(offer)
        assertNotNull(peer)
        assertEquals(join.comparisonCode, peer!!.comparisonCode)
        assertEquals(6, peer.comparisonCode.length)
        alice1.approveQrVerification(offer, peer)

        val qrRestored = alice3.pollAndFinishQrVerification(join)
        assertNotNull(qrRestored)
        assertEquals(aliceSetup.fingerprintHex, qrRestored!!.fingerprintHex)
        assertEquals(IdentityState.VERIFIED, alice3.identityStatus().state)

        // Alice3 can now send to Bob and Bob reads it authenticated!
        val envFromAlice3 = alice3.encryptRoomMessage(
            roomId = "rm_1",
            memberUserIds = listOf("usr_alice", "usr_bob"),
            inner = RoomMessageInner("rm_1", "text", "From QR-verified Android!"),
        )
        assertTrue(bob1.receiveToDevice().isNotEmpty())
        val bobReadsAlice3 = bob1.decryptRoomMessage(SealedRoomMessage("msg_2", "rm_1", "usr_alice", envFromAlice3))
        assertTrue(bobReadsAlice3 is DecryptedMessageResult.Decrypted)
        bobReadsAlice3 as DecryptedMessageResult.Decrypted
        assertEquals("From QR-verified Android!", bobReadsAlice3.inner.body)
        assertTrue(bobReadsAlice3.authenticated)

        // Session rotation after 7 days and after member leaves.
        val sidBefore = JSONObject(envFromAlice3).getString("session_id")
        now += CryptoEngine.ROTATE_AFTER_MS + 1000L
        val envAfterWeek = alice3.encryptRoomMessage(
            roomId = "rm_1",
            memberUserIds = listOf("usr_alice", "usr_bob"),
            inner = RoomMessageInner("rm_1", "text", "Next week"),
        )
        val sidAfterWeek = JSONObject(envAfterWeek).getString("session_id")
        assertNotEquals("Session must rotate after 7 days", sidBefore, sidAfterWeek)

        alice3.memberLeft("rm_1")
        val envAfterLeave = alice3.encryptRoomMessage(
            roomId = "rm_1",
            memberUserIds = listOf("usr_alice"),
            inner = RoomMessageInner("rm_1", "text", "After Bob left"),
        )
        val sidAfterLeave = JSONObject(envAfterLeave).getString("session_id")
        assertNotEquals("Session must rotate after memberLeft", sidAfterWeek, sidAfterLeave)
    }

    @Test
    fun rotatesSessionAtOneHundredMessages() {
        val server = FakeKeyServer()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        alice.setupIdentity()

        val firstEnv = alice.encryptRoomMessage("rm_rot", listOf("usr_alice"), RoomMessageInner("rm_rot", "text", "m0"))
        val firstSid = JSONObject(firstEnv).getString("session_id")
        for (i in 1 until 100) {
            val env = alice.encryptRoomMessage("rm_rot", listOf("usr_alice"), RoomMessageInner("rm_rot", "text", "m$i"))
            assertEquals("Expected same session before 100th message (index $i)", firstSid, JSONObject(env).getString("session_id"))
        }
        val env100 = alice.encryptRoomMessage("rm_rot", listOf("usr_alice"), RoomMessageInner("rm_rot", "text", "m100"))
        assertNotEquals("Expected rotation at 100th message", firstSid, JSONObject(env100).getString("session_id"))
    }

    @Test
    fun setupIdentityResumesAfterEnlistmentFailureWithoutLosingRecoveryKey() {
        val server = FakeKeyServer()
        server.failSignDeviceCount = 1
        val storage = InMemoryCryptoStorage()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), storage)

        try {
            alice.setupIdentity()
            fail("Expected simulated enlistment failure")
        } catch (_: RuntimeException) {
            // expected
        }
        // Seeds and pending setup must survive on disk; retrying completes enlistment and returns recovery key.
        assertNotNull(storage.load().pendingIdentitySetup)
        val setup = alice.setupIdentity()
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        assertEquals(null, storage.load().pendingIdentitySetup)

        // Returned recovery key must actually restore another device!
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val restored = alice2.restoreWithRecoveryKey(setup.recoveryKey)
        assertEquals(setup.fingerprintHex, restored.fingerprintHex)
    }

    /** Alice writes to Bob and Carol. Bob's device is the one the server has no usable key for. */
    private class KeylessRoom {
        val server = FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val bobStorage = InMemoryCryptoStorage()
        var alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), aliceStorage)
        val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), bobStorage)
        val carol = CryptoEngine.open("usr_carol", server.clientFor("usr_carol"), InMemoryCryptoStorage())

        init {
            listOf(alice, bob, carol).forEach { it.setupIdentity() }
        }

        fun send(text: String): String = alice.encryptRoomMessage(
            "rm_nokey",
            listOf("usr_alice", "usr_bob", "usr_carol"),
            RoomMessageInner("rm_nokey", "text", text),
        )

        fun restartAlice() {
            alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), aliceStorage)
        }

        fun bobWasAsked(): Boolean = (bob.deviceId in server.claimedDevices).also { server.claimedDevices.clear() }

        fun open(reader: CryptoEngine, env: String): DecryptedMessageResult {
            reader.receiveToDevice()
            return reader.decryptRoomMessage(SealedRoomMessage("m_${env.hashCode()}", "rm_nokey", "usr_alice", env))
        }

        fun assertReads(reader: CryptoEngine, text: String, env: String) =
            assertEquals(text, (open(reader, env) as DecryptedMessageResult.Decrypted).inner.body)

        fun assertWaits(reader: CryptoEngine, env: String) =
            assertTrue(open(reader, env) is DecryptedMessageResult.WaitingForKey)
    }

    @Test
    fun aSkippedDeviceIsTriedOnEverySendAlsoAfterARestartAndGetsTheKeyFromThereOn() = with(KeylessRoom()) {
        server.clearClaimableKeys("usr_bob", bob.deviceId)
        val sent = ArrayList<String>()
        for (n in 0..3) {
            if (n == 2) restartAlice()
            sent += send("message $n")
            assertTrue("send $n must ask for a key again", bobWasAsked())
            assertReads(carol, "message $n", sent[n])
            // Bob sees that a message is there and that its key is not.
            assertWaits(bob, sent[n])
        }

        bob.publishKeys()
        restartAlice()
        val next = send("message 4")
        assertReads(bob, "message 4", next)
        assertReads(bob, "message 5", send("message 5"))
        // The key travels from its current index on: the messages before it stay closed.
        sent.forEach { assertTrue(open(bob, it) is DecryptedMessageResult.Failed) }
        // Same session all along: skipping did not start a new one.
        assertEquals(JSONObject(sent[0]).getString("session_id"), JSONObject(next).getString("session_id"))
    }

    @Test
    fun aDeviceWhoseKeyIsBadlySignedOrUnusableIsSkippedToo() {
        val changes = listOf<(KeylessRoom, SignedKeyPayload) -> SignedKeyPayload>(
            { _, k -> k.copy(signature = E2eeId.encodeBase64(ByteArray(64))) },
            { _, k -> k.copy(signature = "not a signature") },
            { room, k ->
                // Properly signed by the device, and still no key.
                val acct = VodozemacAccount.fromPickle(room.bobStorage.load().accountPickle, room.bobStorage.pickleKey())
                try {
                    val bad = "not a key"
                    val text = TrustEvaluator.oneTimeKeySignedString("usr_bob", room.bob.deviceId, k.keyId, bad)
                    k.copy(key = bad, signature = acct.sign(text))
                } finally {
                    acct.close()
                }
            },
        )
        for (change in changes) {
            with(KeylessRoom()) {
                server.changeClaimableKeys("usr_bob", bob.deviceId) { change(this, it) }
                val first = send("first")
                assertReads(carol, "first", first)
                assertWaits(bob, first)
                server.clearClaimableKeys("usr_bob", bob.deviceId)
                bob.publishKeys()
                assertReads(bob, "second", send("second"))
            }
        }
    }

    @Test
    fun aMessageThatNoOtherPersonsDeviceCanReadIsNotSent() {
        val server = FakeKeyServer()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val recovery = alice.setupIdentity().recoveryKey
        bob.setupIdentity()
        // Alice's own second device can always be reached, and doesn't count.
        val tablet = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        tablet.restoreWithRecoveryKey(recovery)
        fun send(text: String, vararg members: String) =
            alice.encryptRoomMessage("rm_dm", members.toList(), RoomMessageInner("rm_dm", "text", text))

        server.clearClaimableKeys("usr_bob", bob.deviceId)
        repeat(2) {
            val e = org.junit.Assert.assertThrows(NoReachableDeviceException::class.java) { send("lost", "usr_alice", "usr_bob") }
            assertFalse(e.identityChanged)
        }
        assertEquals("no key was handed out for it", 0, server.mailboxSize("usr_alice", tablet.deviceId))

        bob.publishKeys()
        val env = send("repeated", "usr_alice", "usr_bob")
        bob.receiveToDevice()
        val read = bob.decryptRoomMessage(SealedRoomMessage("m1", "rm_dm", "usr_alice", env))
        assertEquals("repeated", (read as DecryptedMessageResult.Decrypted).inner.body)
        // Bob already has this session's key: no new one is needed.
        server.clearClaimableKeys("usr_bob", bob.deviceId)
        send("next", "usr_alice", "usr_bob")
        // Somebody who has no device at all, and a room of one's own.
        org.junit.Assert.assertThrows(NoReachableDeviceException::class.java) { send("lost", "usr_alice", "usr_dora") }
        send("note", "usr_alice")
    }

    @Test
    fun anIdentityChangeFoundByARefusedMessageIsThereToAccept() {
        val server = FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), aliceStorage)
        alice.setupIdentity()
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage()).setupIdentity()
        fun send() = alice.encryptRoomMessage("rm_dm", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_dm", "text", "hi"))
        send()
        // Alice has no other device that would have to be reached.
        val bobV2 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val changed = bobV2.setupIdentity(reset = true).fingerprintHex
        assertRefusedForAChangedIdentity { send() }
        assertEquals(changed, aliceStorage.load().trustState.pendingChanges.getValue("usr_bob").candidateFingerprint)
        val change = alice.identityStatus().pendingChanges.single()
        alice.acceptIdentityChange("usr_bob", change.pinnedFingerprint, change.candidateFingerprint)
        send()
        assertEquals(1, bobV2.receiveToDevice().size)
    }

    @Test
    fun aFailedClaimOrDeliveryFailsTheSendAndSkipsNobodyWhenItIsRepeated() {
        val faults = listOf<(FakeKeyServer, Boolean) -> Unit>(
            { s, on -> s.failClaims = on },
            { s, on -> s.failSends = on },
        )
        for (setFault in faults) {
            with(KeylessRoom()) {
                setFault(server, true)
                repeat(2) {
                    try {
                        send("lost")
                        fail("the send must fail")
                    } catch (_: java.io.IOException) {
                        // Expected: nobody is skipped because of a network error.
                    }
                }
                setFault(server, false)
                restartAlice()
                val env = send("repeated")
                assertReads(bob, "repeated", env)
                assertReads(carol, "repeated", env)
            }
        }
    }

    @Test
    fun backupRestoreReplacesOlderBackupPrimaryWithEarlierIndexCopy() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val setup = alice1.setupIdentity()

        // Alice1 sends index 0 and index 1 in the same session.
        val env0 = alice1.encryptRoomMessage("rm_hist", listOf("usr_alice"), RoomMessageInner("rm_hist", "text", "earliest message"))
        val env1 = alice1.encryptRoomMessage("rm_hist", listOf("usr_alice"), RoomMessageInner("rm_hist", "text", "later message"))

        // Simulate a device that only received the session starting at index 1 backing it up first.
        val aliceLate = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        aliceLate.restoreWithRecoveryKey(setup.recoveryKey)
        val env2 = alice1.encryptRoomMessage("rm_hist", listOf("usr_alice"), RoomMessageInner("rm_hist", "text", "index 2"))
        assertTrue(aliceLate.receiveToDevice().isNotEmpty())
        assertTrue(aliceLate.flushBackup() >= 1)

        // Alice3 restores when backup only covers index >= 2: cannot read env0 yet.
        val alice3 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        alice3.restoreWithRecoveryKey(setup.recoveryKey)
        assertTrue(alice3.decryptRoomMessage(SealedRoomMessage("m2", "rm_hist", "usr_alice", env2)) is DecryptedMessageResult.Decrypted)
        assertTrue(alice3.decryptRoomMessage(SealedRoomMessage("m0", "rm_hist", "usr_alice", env0)) is DecryptedMessageResult.Failed)

        // Now Alice1 uploads its index-0 copy to backup -> Alice3 restores again and can read env0 and env1!
        assertTrue(alice1.flushBackup() >= 1)
        val reRestored = alice3.restoreWithRecoveryKey(setup.recoveryKey)
        assertTrue("Expected earlier backup entry to replace backup-derived primary", reRestored.restoredSessions >= 1)
        val dec0 = alice3.decryptRoomMessage(SealedRoomMessage("m0", "rm_hist", "usr_alice", env0))
        assertTrue(dec0 is DecryptedMessageResult.Decrypted)
        assertEquals("earliest message", (dec0 as DecryptedMessageResult.Decrypted).inner.body)
        val dec1 = alice3.decryptRoomMessage(SealedRoomMessage("m1", "rm_hist", "usr_alice", env1))
        assertTrue(dec1 is DecryptedMessageResult.Decrypted)
        assertEquals("later message", (dec1 as DecryptedMessageResult.Decrypted).inner.body)
    }

    @Test
    fun recoveredAndQrVerifiedDevicesBlockSubstitutedContactPinnedOnOriginalDevice() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val bob1 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val aliceSetup = alice1.setupIdentity()
        val bobOrig = bob1.setupIdentity()

        // Alice1 pins Bob's original identity and publishes the authenticated sealed pin set.
        alice1.encryptRoomMessage("rm_pin", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_pin", "text", "hi bob"))
        val masterAfterPin = server.masterFor("usr_alice")!!
        assertEquals(1L, masterAfterPin.pinsCounter)
        assertTrue(masterAfterPin.pinsSealed.isNotBlank())

        // Alice2 recovers via recovery key; Alice3 verifies via QR from Alice1.
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        alice2.restoreWithRecoveryKey(aliceSetup.recoveryKey)

        val alice3 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val offer = alice1.offerQrVerification()
        val join = alice3.joinQrVerification(offer.qrText)
        val peer = alice1.pollQrVerification(offer)!!
        alice1.approveQrVerification(offer, peer)
        assertNotNull(alice3.pollAndFinishQrVerification(join))

        // Malicious key server substitutes Bob's master key with an imposter identity & device.
        val bobImposter = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val bobSub = bobImposter.setupIdentity(reset = true)
        assertNotEquals(bobOrig.fingerprintHex, bobSub.fingerprintHex)

        // Both recovered Alice2 and QR-verified Alice3 must block the substituted Bob and send zero room keys to him.
        assertRefusedForAChangedIdentity { alice2.encryptRoomMessage("rm_pin", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_pin", "text", "from alice2")) }
        assertEquals(0, server.mailboxSize("usr_bob", bobImposter.deviceId))
        val pending2 = alice2.identityStatus().pendingChanges
        assertEquals(1, pending2.size)
        assertEquals("usr_bob", pending2[0].userId)
        assertEquals(bobOrig.fingerprintHex, pending2[0].pinnedFingerprint)
        assertEquals(bobSub.fingerprintHex, pending2[0].candidateFingerprint)

        assertRefusedForAChangedIdentity { alice3.encryptRoomMessage("rm_pin", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_pin", "text", "from alice3")) }
        assertEquals(0, server.mailboxSize("usr_bob", bobImposter.deviceId))
        val pending3 = alice3.identityStatus().pendingChanges
        assertEquals(1, pending3.size)
        assertEquals(bobOrig.fingerprintHex, pending3[0].pinnedFingerprint)
        assertEquals(bobSub.fingerprintHex, pending3[0].candidateFingerprint)

        // Explicit acceptance updates the synced pin set and lets Alice2 communicate with Bob's new identity.
        alice2.acceptIdentityChange("usr_bob", bobOrig.fingerprintHex, bobSub.fingerprintHex)
        assertEquals(2L, server.masterFor("usr_alice")!!.pinsCounter)
        assertTrue(alice2.identityStatus().pendingChanges.isEmpty())
        alice2.encryptRoomMessage("rm_pin", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_pin", "text", "accepted"))
        assertTrue(server.mailboxSize("usr_bob", bobImposter.deviceId) > 0)
    }

    @Test
    fun recoveryRejectsRolledBackPinsCounter() {
        val server = FakeKeyServer()
        // The server refuses the newer set, too.
        server.refuseKept = true
        val aliceStorage = InMemoryCryptoStorage()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), aliceStorage)
        val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val setup = alice1.setupIdentity()
        bob.setupIdentity()

        alice1.encryptRoomMessage("rm_rb", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_rb", "text", "pin bob"))
        val currentMaster = server.masterFor("usr_alice")!!
        assertEquals(1L, currentMaster.pinsCounter)

        // Malicious server rolls pins back to counter 0 (empty pin set).
        server.setMasterFor("usr_alice", currentMaster.copy(pinsCounter = 0L, pinsSealed = ""))
        try {
            alice1.restoreWithRecoveryKey(setup.recoveryKey)
            fail("Expected pins counter rollback rejection")
        } catch (_: IdentityMismatchException) {
            // expected
        }
        assertEquals(bob.identityStatus().fingerprintHex, aliceStorage.load().trustState.pinnedMasters["usr_bob"])
    }

    @Test
    fun recoveryRejectsRolledBackOrForkedDeviceListAndPreservesHighWaterMark() {
        val server = FakeKeyServer()
        val alice1Storage = InMemoryCryptoStorage()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), alice1Storage)
        val setup = alice1.setupIdentity()

        // Enlist Alice2 at epoch 2, then snapshot that older signed list (which contains Alice2).
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        alice2.restoreWithRecoveryKey(setup.recoveryKey)
        val olderMasterEpoch2 = server.masterFor("usr_alice")!!
        val olderListEpoch2 = olderMasterEpoch2.deviceList!!
        assertEquals(2L, olderListEpoch2.epoch)
        assertTrue(alice2.deviceId in olderListEpoch2.deviceIds)

        // Publish epoch 3 removing Alice2 (signed by Alice's real master key).
        val local = alice1Storage.load().localIdentity!!
        val masterPriv = E2eeId.masterFromSeed(E2eeId.decodeBase64(local.masterSeedBase64))
        val epoch3Ids = listOf(alice1.deviceId)
        val epoch3Sig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE_LIST,
            E2eeId.deviceListMessage(local.tenantId, "usr_alice", local.version, 3L, epoch3Ids),
        )
        val epoch3List = SignedDeviceList(3L, epoch3Ids, E2eeId.encodeBase64(epoch3Sig))
        server.setMasterFor("usr_alice", olderMasterEpoch2.copy(deviceList = epoch3List))

        // Alice1 observes epoch 3 during a normal send so its high-water mark advances to epoch 3.
        alice1.encryptRoomMessage("rm_hwm", listOf("usr_alice"), RoomMessageInner("rm_hwm", "text", "after removal"))
        val markKey = "${local.tenantId}\nusr_alice\n${local.fingerprintHex}\n${local.version}"
        val markEpoch3 = alice1Storage.load().trustState.listMarks[markKey]!!
        assertEquals(3L, markEpoch3.epoch)
        assertFalse(markEpoch3.forked)

        // Malicious server serves the older validly-signed epoch 2 list (containing removed Alice2) during recovery.
        // and doesn't take the newer one back.
        server.refuseKept = true
        server.setMasterFor("usr_alice", olderMasterEpoch2)
        try {
            alice1.restoreWithRecoveryKey(setup.recoveryKey)
            fail("Expected device-list rollback rejection during recovery")
        } catch (_: IdentityMismatchException) {
            // expected
        }
        // Existing high-water mark must remain at epoch 3 (not overwritten to epoch 2).
        val markAfterRollback = alice1Storage.load().trustState.listMarks[markKey]!!
        assertEquals(3L, markAfterRollback.epoch)
        assertEquals(markEpoch3.digest, markAfterRollback.digest)
        assertFalse(markAfterRollback.forked)

        // Malicious server serves a forked epoch 3 list containing Alice2: must reject and persist forked=true.
        val forkIds = listOf(alice1.deviceId, alice2.deviceId).sorted()
        val forkSig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE_LIST,
            E2eeId.deviceListMessage(local.tenantId, "usr_alice", local.version, 3L, forkIds),
        )
        server.setMasterFor("usr_alice", olderMasterEpoch2.copy(deviceList = SignedDeviceList(3L, forkIds, E2eeId.encodeBase64(forkSig))))
        try {
            alice1.restoreWithRecoveryKey(setup.recoveryKey)
            fail("Expected device-list fork rejection during recovery")
        } catch (_: IdentityMismatchException) {
            // expected
        }
        val markAfterFork = alice1Storage.load().trustState.listMarks[markKey]!!
        assertEquals(3L, markAfterFork.epoch)
        assertTrue(markAfterFork.forked)

        // Non-monotonic reserve grant epoch on a fresh device must also be rejected.
        server.setMasterFor("usr_alice", olderMasterEpoch2.copy(deviceList = epoch3List))
        server.forceReserveEpoch = 3L
        val alice3 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        try {
            alice3.restoreWithRecoveryKey(setup.recoveryKey)
            fail("Expected non-monotonic reserved epoch rejection")
        } catch (_: IdentityMismatchException) {
            // expected
        } finally {
            server.forceReserveEpoch = null
        }
    }

    @Test
    fun qrVerificationResumesAfterTransientFailureWithoutReConsumingPairing() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val setup = alice1.setupIdentity()

        val alice2Storage = InMemoryCryptoStorage()
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), alice2Storage)
        val offer = alice1.offerQrVerification()
        val join = alice2.joinQrVerification(offer.qrText)
        val peer = alice1.pollQrVerification(offer)!!
        alice1.approveQrVerification(offer, peer)

        // Fail enlistment right after consumePairing succeeds.
        server.failSignDeviceCount = 1
        try {
            alice2.pollAndFinishQrVerification(join)
            fail("Expected simulated enlistment failure")
        } catch (_: RuntimeException) {
            // expected
        }
        // Transferred seeds must remain persisted; retrying finishes without re-consuming pairing.
        assertNotNull(alice2Storage.load().pendingQrAdoption)
        val finished = alice2.pollAndFinishQrVerification(join)
        assertNotNull(finished)
        assertEquals(setup.fingerprintHex, finished!!.fingerprintHex)
        assertEquals(null, alice2Storage.load().pendingQrAdoption)
        assertEquals(IdentityState.VERIFIED, alice2.identityStatus().state)
    }

    @Test
    fun deleteDevicePreservesLocalStateWhenServerRequestFails() {
        val server = FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), aliceStorage)
        val setup = alice.setupIdentity()

        server.failDeleteDeviceCount = 1
        try {
            alice.deleteDeviceAndClear()
            fail("Expected simulated deleteDevice failure")
        } catch (_: RuntimeException) {
            // expected
        }
        // Local identity and keys must survive failed remote deletion.
        assertEquals(setup.fingerprintHex, aliceStorage.load().localIdentity?.fingerprintHex)

        // Subsequent successful deletion clears local storage cleanly.
        alice.deleteDeviceAndClear()
        assertEquals(null, aliceStorage.load().localIdentity)
        assertEquals("", aliceStorage.load().deviceId)
    }

    @Test
    fun acceptIdentityChangePersistsReconciledBaselineWhenRefused() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val alice2Storage = InMemoryCryptoStorage()
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), alice2Storage)
        val bob1 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val aliceSetup = alice1.setupIdentity()
        val bobOrig = bob1.setupIdentity()

        // Alice1 pins Bob's original key; Alice2 restores with Bob pinned to bobOrig.
        alice1.encryptRoomMessage("rm_rec", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_rec", "text", "hi"))
        alice2.restoreWithRecoveryKey(aliceSetup.recoveryKey)

        // Bob resets to bobV2 -> Alice1 sees bobV2 (not accepted yet).
        val bob2 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val bobV2 = bob2.setupIdentity(reset = true)
        assertRefusedForAChangedIdentity { alice1.encryptRoomMessage("rm_rec", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_rec", "text", "see v2")) }

        // Bob resets again to bobV3 -> Alice2 sees bobV3 while remote pin is still bobOrig.
        val bob3 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val bobV3 = bob3.setupIdentity(reset = true)
        assertRefusedForAChangedIdentity { alice2.encryptRoomMessage("rm_rec", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_rec", "text", "see v3")) }
        assertEquals(bobOrig.fingerprintHex, alice2.identityStatus().pendingChanges.single().pinnedFingerprint)

        // Meanwhile Alice1 accepts bobV2, advancing the synced pin set to bobV2.
        alice1.acceptIdentityChange("usr_bob", bobOrig.fingerprintHex, bobV2.fingerprintHex)

        // Alice2 tries to accept bobV3 against stale bobOrig -> refused, AND reconciled bobV2 baseline is persisted!
        try {
            alice2.acceptIdentityChange("usr_bob", bobOrig.fingerprintHex, bobV3.fingerprintHex)
            fail("Expected refusal because another device already moved the pin to bobV2")
        } catch (_: IdentityMismatchException) {
            // expected
        }
        val refreshedPending = alice2.identityStatus().pendingChanges.single()
        assertEquals(bobV2.fingerprintHex, refreshedPending.pinnedFingerprint)
        assertEquals(bobV3.fingerprintHex, refreshedPending.candidateFingerprint)
        assertEquals(bobV2.fingerprintHex, alice2Storage.load().trustState.pinnedMasters["usr_bob"])

        // Now retrying against the persisted bobV2 baseline succeeds cleanly.
        alice2.acceptIdentityChange("usr_bob", bobV2.fingerprintHex, bobV3.fingerprintHex)
        assertTrue(alice2.identityStatus().pendingChanges.isEmpty())
    }

    @Test
    fun reconciledPinChangeExcludesSupersededDeviceFromSendAndReceiveAuthentication() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val bob1 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        // Someone else in the room, so that a message without Bob is still sent.
        CryptoEngine.open("usr_carol", server.clientFor("usr_carol"), InMemoryCryptoStorage()).setupIdentity()
        val aliceSetup = alice1.setupIdentity()
        val bobOrig = bob1.setupIdentity()

        // Alice1 and Alice2 both establish sessions with Bob's original identity (bobOrig).
        alice1.encryptRoomMessage("rm_sup", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_sup", "text", "init"))
        alice2.restoreWithRecoveryKey(aliceSetup.recoveryKey)
        val envBefore = alice2.encryptRoomMessage("rm_sup", listOf("usr_alice", "usr_bob", "usr_carol"), RoomMessageInner("rm_sup", "text", "before reset"))
        val sidBefore = JSONObject(envBefore).getString("session_id")
        assertTrue(bob1.receiveToDevice().isNotEmpty())
        assertEquals(0, server.mailboxSize("usr_bob", bob1.deviceId))

        // Snapshot Bob1's old master record so a malicious server can replay it later.
        val bobOrigMaster = server.masterFor("usr_bob")!!

        // Bob resets to bobV2, and Alice1 accepts bobV2 (updating Alice's synced pin set to bobV2).
        val bob2 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val bobV2 = bob2.setupIdentity(reset = true)
        assertRefusedForAChangedIdentity { alice1.encryptRoomMessage("rm_sup", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_sup", "text", "trigger change")) }
        alice1.acceptIdentityChange("usr_bob", bobOrig.fingerprintHex, bobV2.fingerprintHex)

        // Malicious server replays Bob1's superseded master identity to Alice2.
        server.setMasterFor("usr_bob", bobOrigMaster)

        // Alice2 must reconcile pins to bobV2, rotate the outbound session, and send zero room keys to Bob1.
        val envAfter = alice2.encryptRoomMessage("rm_sup", listOf("usr_alice", "usr_bob", "usr_carol"), RoomMessageInner("rm_sup", "text", "after supersession"))
        val sidAfter = JSONObject(envAfter).getString("session_id")
        assertNotEquals("Outbound Megolm session must rotate when superseded device loses trust", sidBefore, sidAfter)
        assertEquals(0, server.mailboxSize("usr_bob", bob1.deviceId))
        val pending = alice2.identityStatus().pendingChanges.single()
        assertEquals("usr_bob", pending.userId)
        assertEquals(bobV2.fingerprintHex, pending.pinnedFingerprint)
        assertEquals(bobOrig.fingerprintHex, pending.candidateFingerprint)

        // Incoming room keys from superseded Bob1 under replayed bobOrig master must NOT authenticate.
        val envFromOldBob = bob1.encryptRoomMessage("rm_sup2", listOf("usr_bob", "usr_alice"), RoomMessageInner("rm_sup2", "text", "spoofed"))
        assertTrue(alice2.receiveToDevice().isNotEmpty())
        val dec = alice2.decryptRoomMessage(SealedRoomMessage("m_old", "rm_sup2", "usr_bob", envFromOldBob))
        assertTrue(dec is DecryptedMessageResult.Decrypted)
        assertFalse("Superseded device session must not be marked authenticated", (dec as DecryptedMessageResult.Decrypted).authenticated)
    }

    @Test
    fun resetIdentityRequeuesVerifiedInboundSessionsForBackupAndRecovery() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val setup1 = alice1.setupIdentity()

        val envBeforeReset = alice1.encryptRoomMessage(
            roomId = "rm_reset",
            memberUserIds = listOf("usr_alice"),
            inner = RoomMessageInner("rm_reset", "text", "history before identity reset"),
        )
        assertEquals(1, alice1.flushBackup())

        // Reset identity to v2 (server clears old v1 backup on putMaster).
        val setup2 = alice1.setupIdentity(reset = true)
        assertEquals(setup1.version + 1L, setup2.version)
        assertNotEquals(setup1.fingerprintHex, setup2.fingerprintHex)

        // Eligible verified sessions must be requeued so flushBackup uploads them under v2.
        assertEquals(1, alice1.flushBackup())

        // A new device recovered with v2's recovery key must decrypt pre-reset history.
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val restored = alice2.restoreWithRecoveryKey(setup2.recoveryKey)
        assertEquals(setup2.fingerprintHex, restored.fingerprintHex)
        assertEquals(1, restored.restoredSessions)

        val dec = alice2.decryptRoomMessage(SealedRoomMessage("m_hist", "rm_reset", "usr_alice", envBeforeReset))
        assertTrue(dec is DecryptedMessageResult.Decrypted)
        assertEquals("history before identity reset", (dec as DecryptedMessageResult.Decrypted).inner.body)
        assertTrue(dec.restoredFromBackup)
        assertFalse(dec.authenticated)

        // Resetting again FROM the recovered device (alice2, which holds only backup-derived sessions)
        // must preserve and re-upload that history under v3 without elevating its auth status.
        val setup3 = alice2.setupIdentity(reset = true)
        assertEquals(setup2.version + 1L, setup3.version)
        assertEquals(1, alice2.flushBackup())

        val alice3 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val restored3 = alice3.restoreWithRecoveryKey(setup3.recoveryKey)
        assertEquals(1, restored3.restoredSessions)
        val dec3 = alice3.decryptRoomMessage(SealedRoomMessage("m_hist", "rm_reset", "usr_alice", envBeforeReset))
        assertTrue(dec3 is DecryptedMessageResult.Decrypted)
        assertEquals("history before identity reset", (dec3 as DecryptedMessageResult.Decrypted).inner.body)
        assertTrue(dec3.restoredFromBackup)
        assertFalse(dec3.authenticated)

        // When a separate device (alice1) resets to v4 and recovered device alice3 adopts v4,
        // alice3 must also requeue its backup-derived sessions so they upload under v4.
        val setup4 = alice1.setupIdentity(reset = true)
        assertEquals(setup3.version + 1L, setup4.version)
        alice3.restoreWithRecoveryKey(setup4.recoveryKey)
        assertEquals(1, alice3.flushBackup())

        val alice4 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val restored4 = alice4.restoreWithRecoveryKey(setup4.recoveryKey)
        assertEquals(1, restored4.restoredSessions)
        val dec4 = alice4.decryptRoomMessage(SealedRoomMessage("m_hist", "rm_reset", "usr_alice", envBeforeReset))
        assertTrue(dec4 is DecryptedMessageResult.Decrypted)
        assertEquals("history before identity reset", (dec4 as DecryptedMessageResult.Decrypted).inner.body)
        assertTrue(dec4.restoredFromBackup)
        assertFalse(dec4.authenticated)
    }

    @Test
    fun encryptIncludesOwnOtherVerifiedDevicesWhenCallerOmitsSelfUserId() {
        val server = FakeKeyServer()
        val alice1 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val alice2 = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
        val aliceSetup = alice1.setupIdentity()
        alice2.restoreWithRecoveryKey(aliceSetup.recoveryKey)
        bob.setupIdentity()

        // Caller omits usr_alice from memberUserIds; alice2 must still receive the live room key directly.
        val env = alice1.encryptRoomMessage(
            roomId = "rm_self_omit",
            memberUserIds = listOf("usr_bob"),
            inner = RoomMessageInner("rm_self_omit", "text", "visible on other own device"),
        )
        assertTrue(alice2.receiveToDevice().isNotEmpty())
        val dec = alice2.decryptRoomMessage(SealedRoomMessage("m_self", "rm_self_omit", "usr_alice", env))
        assertTrue(dec is DecryptedMessageResult.Decrypted)
        assertEquals("visible on other own device", (dec as DecryptedMessageResult.Decrypted).inner.body)
        assertTrue(dec.authenticated)
    }

    @Test
    fun decryptRoomMessagePersistsReplayIndicesIncrementallyWithoutRewritingSnapshot() {
        val server = FakeKeyServer()
        val alice = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val bobStorage = InMemoryCryptoStorage()
        val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), bobStorage)
        alice.setupIdentity()
        bob.setupIdentity()

        val envelopes = (0 until 10).map { i ->
            alice.encryptRoomMessage("rm_inc", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_inc", "text", "msg $i"))
        }
        assertTrue(bob.receiveToDevice().isNotEmpty())

        val savesBefore = bobStorage.saveCount
        val loadsBefore = bobStorage.loadCount
        for ((i, env) in envelopes.withIndex()) {
            val dec = bob.decryptRoomMessage(SealedRoomMessage("m_$i", "rm_inc", "usr_alice", env))
            assertTrue(dec is DecryptedMessageResult.Decrypted)
            assertEquals("msg $i", (dec as DecryptedMessageResult.Decrypted).inner.body)
        }
        assertEquals("Decrypting unseen messages must not rewrite the full crypto snapshot", savesBefore, bobStorage.saveCount)
        assertEquals("Decrypting cached timeline messages must not reload the full crypto snapshot", loadsBefore, bobStorage.loadCount)

        // Replay detection persists across engine reopen on the same storage.
        val bobReopened = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), bobStorage, publish = false)
        val loadsAfterReopen = bobStorage.loadCount
        val replay = bobReopened.decryptRoomMessage(SealedRoomMessage("m_replay", "rm_inc", "usr_alice", envelopes[0]))
        assertTrue("Replayed message index must be rejected after reopen", replay is DecryptedMessageResult.Failed)
        assertEquals(loadsAfterReopen, bobStorage.loadCount)
    }
}

/** Nobody but a person whose identity changed is in the room: nothing is sent, and the change is there to accept. */
internal fun assertRefusedForAChangedIdentity(send: () -> Unit) =
    assertTrue(org.junit.Assert.assertThrows(NoReachableDeviceException::class.java) { send() }.identityChanged)
