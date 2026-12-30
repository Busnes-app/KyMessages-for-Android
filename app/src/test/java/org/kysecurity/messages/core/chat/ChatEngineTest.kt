package org.kysecurity.messages.core.chat

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.crypto.BackupEntryPayload
import org.kysecurity.messages.core.crypto.BackupPageResponse
import org.kysecurity.messages.core.crypto.BackupPutResponse
import org.kysecurity.messages.core.crypto.ClaimedOneTimeKey
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoEngineInteropTest
import org.kysecurity.messages.core.crypto.DecryptedMessageResult
import org.kysecurity.messages.core.crypto.DeviceKeyRecord
import org.kysecurity.messages.core.crypto.GetMasterResponse
import org.kysecurity.messages.core.crypto.InboundToDeviceMessage
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.KeyQueryBatch
import org.kysecurity.messages.core.crypto.KeyServerClient
import org.kysecurity.messages.core.crypto.KeyUploadRequest
import org.kysecurity.messages.core.crypto.KeyUploadResponse
import org.kysecurity.messages.core.crypto.MasterKeyRecord
import org.kysecurity.messages.core.crypto.MessageVersion
import org.kysecurity.messages.core.crypto.OutboundToDeviceMessage
import org.kysecurity.messages.core.crypto.PairingConsumeResponse
import org.kysecurity.messages.core.crypto.PairingStartResponse
import org.kysecurity.messages.core.crypto.PairingStateResponse
import org.kysecurity.messages.core.crypto.ReserveDeviceListResponse
import org.kysecurity.messages.core.crypto.ServerMasterIdentity
import org.kysecurity.messages.core.crypto.RoomMessageInner
import org.kysecurity.messages.core.crypto.SealedRoomMessage
import org.kysecurity.messages.core.crypto.SignedDeviceList
import org.kysecurity.messages.core.crypto.VodozemacGroupSession
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import kotlin.concurrent.withLock

class ChatEngineTest {

    internal open class StubKeyServer : KeyServerClient {
        private var master: ServerMasterIdentity? = null
        private val devices = LinkedHashMap<String, DeviceKeyRecord>()

        override fun roomMembers(roomId: String): Set<String>? = null
        override fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse {
            request.deviceKeys?.let { dk ->
                val prev = devices[request.deviceId]
                devices[request.deviceId] = DeviceKeyRecord(
                    deviceId = request.deviceId,
                    curve25519 = dk.curve25519,
                    ed25519 = dk.ed25519,
                    signature = dk.signature,
                    masterSignature = prev?.masterSignature.orEmpty(),
                    xwingKey = prev?.xwingKey.orEmpty(),
                )
            }
            return KeyUploadResponse(
                oneTimeKeyCount = request.oneTimeKeys.size,
                hasFallbackKey = request.fallbackKey != null,
            )
        }

        override fun queryKeys(userIds: List<String>): KeyQueryBatch {
            val m = master
            val masters = if (m != null && "usr_alice" in userIds) {
                mapOf(
                    "usr_alice" to MasterKeyRecord(
                        version = m.version,
                        masterKey = m.masterKey,
                        selfSignature = m.selfSignature,
                        deviceList = m.deviceList,
                    ),
                )
            } else {
                emptyMap()
            }
            val devs = if ("usr_alice" in userIds) mapOf("usr_alice" to devices.values.toList()) else emptyMap()
            return KeyQueryBatch(tenantId = "tenant_test", devices = devs, masterKeys = masters)
        }

        override fun claimKeys(devices: List<Pair<String, String>>): List<ClaimedOneTimeKey> = emptyList()
        override fun sendToDevice(deviceId: String, messages: List<OutboundToDeviceMessage>) = Unit
        override fun fetchToDevice(deviceId: String, after: Long): List<InboundToDeviceMessage> = emptyList()
        override fun ackToDevice(deviceId: String, ids: List<Long>) = Unit
        override fun deleteDevice(deviceId: String) {
            devices.remove(deviceId)
        }

        override fun getMaster(): GetMasterResponse = GetMasterResponse(tenantId = "tenant_test", master = master)
        override fun putMaster(
            expectedVersion: Long,
            masterKey: String,
            selfSignature: String,
            backupPublicKey: String,
            backupSignature: String,
            wrappedMasterKey: String,
            wrappedBackupKey: String,
        ): Long {
            val next = expectedVersion + 1
            master = ServerMasterIdentity(
                version = next,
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
            return next
        }

        override fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long {
            val next = expectedCounter + 1
            master = master?.copy(pinsCounter = next, pinsSealed = sealed)
            return next
        }

        override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
            devices[deviceId]?.let { prev ->
                devices[deviceId] = prev.copy(
                    masterSignature = signature,
                    xwingKey = xwingKey ?: prev.xwingKey,
                )
            }
        }

        override fun reserveDeviceList(
            version: Long,
            expectedEpoch: Long,
            digest: String,
            signature: String,
        ): ReserveDeviceListResponse = ReserveDeviceListResponse(epoch = expectedEpoch + 1, expiresInMs = 30_000L)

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
        ): Long {
            master = master?.copy(deviceList = SignedDeviceList(epoch = epoch, deviceIds = deviceIds, signature = signature))
            return epoch
        }

        override fun getBackup(
            version: Long,
            afterRoom: String,
            afterSender: String,
            afterSession: String,
        ): BackupPageResponse = BackupPageResponse(version = version, generation = 0L, sessions = emptyList(), more = false)

        override fun putBackup(
            version: Long,
            generation: Long,
            sessions: List<BackupEntryPayload>,
            signature: String,
        ): BackupPutResponse = BackupPutResponse(stored = sessions.size, kept = 0, full = false, refused = emptyList())

        override fun deleteBackup(version: Long): Long = 0L
        override fun startPairing(deviceId: String): PairingStartResponse = throw UnsupportedOperationException()
        override fun getPairing(pairingId: String): PairingStateResponse = throw UnsupportedOperationException()
        override fun joinPairing(pairingId: String, deviceId: String, ephemeralKey: String) =
            throw UnsupportedOperationException()

        override fun sealPairing(pairingId: String, deviceId: String, sealed: String) =
            throw UnsupportedOperationException()

        override fun consumePairing(pairingId: String, deviceId: String): PairingConsumeResponse =
            throw UnsupportedOperationException()

        override fun deletePairing(pairingId: String, unsealedOnly: Boolean) = Unit
    }

    internal open class FakeChatServer : ChatServerClient {
        var messageReads = 0
        val rooms = LinkedHashMap<String, RoomSummary>()
        val roomMembers = LinkedHashMap<String, List<String>>()
        val messagesByRoom = LinkedHashMap<String, MutableList<WireMessage>>()
        val attachments = LinkedHashMap<String, ByteArray>()
        var markReadFailuresRemaining = 0
        val markReadCalls = ArrayList<Pair<String, Long>>()
        val sentIdempotencyKeys = ArrayList<String?>()
        private val seqCounter = AtomicInteger(0)
        private val attCounter = AtomicInteger(0)

        override fun bootstrap(): BootstrapPayload = BootstrapPayload(
            rooms = rooms.values.toList(),
            attachmentsAvailable = true,
            maxUploadBytes = 25L * 1024 * 1024,
        )

        override fun listUsers(): List<DirectoryUser> = emptyList()

        override fun listRooms(): List<RoomSummary> = rooms.values.toList()

        override fun createChannel(
            name: String,
            topic: String,
            isPrivate: Boolean,
            memberIds: List<String>,
        ): RoomSummary {
            val id = "rm_${rooms.size + 1}"
            val summary = RoomSummary(
                id = id,
                kind = "channel",
                name = name,
                topic = topic,
                isPrivate = isPrivate,
                lastSeq = 0L,
                lastReadSeq = 0L,
                unreadCount = 0,
                closed = false,
            )
            rooms[id] = summary
            roomMembers[id] = (memberIds + "usr_alice").distinct()
            return summary
        }

        override fun getOrCreateDm(targetUserId: String): RoomSummary {
            val id = "dm_${rooms.size + 1}"
            val summary = RoomSummary(
                id = id,
                kind = "dm",
                name = "dm-$targetUserId",
                topic = "",
                isPrivate = true,
                lastSeq = 0L,
                lastReadSeq = 0L,
                unreadCount = 0,
                closed = false,
            )
            rooms[id] = summary
            roomMembers[id] = listOf("usr_alice", targetUserId).distinct()
            return summary
        }

        override fun getRoom(roomId: String): RoomDetail = RoomDetail(
            room = rooms.getValue(roomId),
            memberIds = roomMembers[roomId] ?: listOf("usr_alice"),
        )

        override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int): MessagePage {
            val all = messagesByRoom[roomId].orEmpty().sortedBy { it.seq }
            val filtered = all.filter { m ->
                (beforeSeq <= 0L || m.seq < beforeSeq) && (afterSeq <= 0L || m.seq > afterSeq)
            }
            val hasMore = filtered.size > limit
            val page = when {
                !hasMore -> filtered
                afterSeq > 0L -> filtered.take(limit)
                else -> filtered.takeLast(limit)
            }
            return MessagePage(messages = page, hasMore = hasMore)
        }

        override fun getMessage(roomId: String, messageId: String): WireMessage {
            messageReads++
            return messagesByRoom[roomId].orEmpty().single { it.id == messageId }
        }

        override fun sendMessage(
            roomId: String,
            ciphertextEnvelope: String,
            replyToId: String?,
            idempotencyKey: String?,
            attachmentIds: List<String>,
        ): WireMessage {
            sentIdempotencyKeys += idempotencyKey
            val seq = seqCounter.incrementAndGet().toLong()
            val msg = WireMessage(
                id = "msg_$seq",
                roomId = roomId,
                seq = seq,
                senderId = "usr_alice",
                senderName = "Alice",
                encoding = "e2ee_room_v1",
                body = ciphertextEnvelope,
                replyToId = replyToId,
                createdAtMs = 1_700_000_000_000L + seq * 1000L,
                editedAtMs = null,
                deleted = false,
                attachmentIds = attachmentIds,
                reactions = emptyList(),
            )
            messagesByRoom.getOrPut(roomId) { ArrayList() }.add(msg)
            rooms[roomId]?.let { existing ->
                rooms[roomId] = existing.copy(lastSeq = maxOf(existing.lastSeq, seq))
            }
            return msg
        }

        override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long): WireMessage {
            val list = messagesByRoom.getValue(roomId)
            val idx = list.indexOfFirst { it.id == messageId }
            if (expectedEditedAt != (list[idx].editedAtMs ?: 0L)) {
                throw AuthApiException(409, "The message was edited meanwhile; reload it")
            }
            val updated = list[idx].copy(
                body = ciphertextEnvelope,
                // As the server: only a never edited message with attachments keeps its first envelope.
                originalBody = list[idx].originalBody
                    ?: list[idx].body.takeIf { list[idx].editedAtMs == null && list[idx].attachmentIds.isNotEmpty() },
                editedAtMs = (list[idx].editedAtMs ?: list[idx].createdAtMs) + 5000L,
            )
            list[idx] = updated
            return updated
        }

        override fun deleteMessage(roomId: String, messageId: String) {
            val list = messagesByRoom[roomId] ?: return
            val idx = list.indexOfFirst { it.id == messageId }
            if (idx >= 0) {
                list[idx] = list[idx].copy(body = "", deleted = true)
            }
        }

        override fun addReaction(roomId: String, messageId: String, emoji: String) = Unit

        override fun removeReaction(roomId: String, messageId: String, emoji: String) = Unit

        override fun markRead(roomId: String, lastReadSeq: Long) {
            markReadCalls += roomId to lastReadSeq
            if (markReadFailuresRemaining > 0) {
                markReadFailuresRemaining -= 1
                throw IllegalStateException("transient markRead failure")
            }
            rooms[roomId]?.let { existing ->
                val nextLastRead = maxOf(existing.lastReadSeq, lastReadSeq)
                val nextLastSeq = maxOf(existing.lastSeq, lastReadSeq)
                rooms[roomId] = existing.copy(
                    lastSeq = nextLastSeq,
                    lastReadSeq = nextLastRead,
                    unreadCount = if (nextLastRead >= nextLastSeq) 0 else existing.unreadCount,
                )
            }
        }

        /** Messages that a restore of the server lost. */
        val lostIds = HashSet<String>()

        override fun messageStates(roomByMessageId: Map<String, String>): List<MessageFreshness> {
            val all = messagesByRoom.values.flatten().associateBy { it.id }
            return roomByMessageId.mapNotNull { (id, roomId) ->
                all[id]?.let { m ->
                    // As the real server does: 0 for a message that was never edited.
                    MessageFreshness(id = m.id, roomId = m.roomId, editedAtMs = m.editedAtMs ?: 0L, deleted = m.deleted)
                } ?: MessageFreshness(id, roomId, editedAtMs = 0L, deleted = false, lost = true).takeIf { id in lostIds }
            }
        }

        override fun uploadEncryptedAttachment(roomId: String, ciphertext: ByteArray): String {
            val id = "att_${attCounter.incrementAndGet()}"
            attachments[id] = ciphertext
            return id
        }

        override fun downloadAttachment(attachmentId: String, maxBytes: Int): ByteArray =
            attachments.getValue(attachmentId)
    }

    @Test
    fun syncRoomPageAndLoadOlderMessagesPaginateWithBeforeSeqAndFeedSearch() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("history")
        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        for (i in 1..7) {
            val text = if (i == 1) "ancient needle alpha" else "message number $i"
            writer.sendTextMessage(room.id, text)
        }

        // Fresh reader cache with page size 3: latest page returns seq 5, 6, 7 with hasMore = true.
        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        val firstPage = reader.syncRoomPage(room.id, limit = 3)
        assertTrue(firstPage.hasMore)
        assertEquals(listOf(5L, 6L, 7L), firstPage.messages.map { it.seq })
        assertTrue(reader.searchOnDevice("ancient needle").isEmpty())

        // Second page fetches seq 2, 3, 4 (beforeSeq = 5) with hasMore = true.
        val secondPage = reader.loadOlderMessages(room.id, limit = 3)
        assertTrue(secondPage.hasMore)
        assertEquals(listOf(2L, 3L, 4L, 5L, 6L, 7L), secondPage.messages.map { it.seq })

        // Final page fetches seq 1 (beforeSeq = 2) with hasMore = false, making it searchable.
        val thirdPage = reader.loadOlderMessages(room.id, limit = 3)
        assertFalse(thirdPage.hasMore)
        assertEquals(listOf(1L, 2L, 3L, 4L, 5L, 6L, 7L), thirdPage.messages.map { it.seq })
        val hits = reader.searchOnDevice("ancient needle")
        assertEquals(1, hits.size)
        assertEquals("ancient needle alpha", hits[0].message.body)
    }

    @Test
    fun concurrentCacheUpdatesSerializeReadModifyWriteTransactions() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("concurrent")

        val baseStorage = InMemoryChatStorage()
        val slowStorage = object : ChatStorage {
            override fun load(): ChatSnapshot {
                Thread.sleep(15)
                return baseStorage.load()
            }

            override fun save(snapshot: ChatSnapshot) {
                Thread.sleep(15)
                baseStorage.save(snapshot)
            }

            override fun clear() = baseStorage.clear()
        }
        val engine = ChatEngine("usr_alice", chatApi, crypto, slowStorage)
        engine.syncBootstrap()

        // Seed an initial message on server that syncRoomPage will pull concurrently with an upload.
        val seeder = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val existing = seeder.sendTextMessage(room.id, "from server refresh")

        val startLatch = CountDownLatch(1)
        val pool = Executors.newFixedThreadPool(2)
        try {
            val f1 = pool.submit<List<CachedMessage>> {
                startLatch.await(5, TimeUnit.SECONDS)
                engine.syncRoom(room.id)
            }
            val f2 = pool.submit<CachedMessage> {
                startLatch.await(5, TimeUnit.SECONDS)
                engine.sendEncryptedAttachment(
                    roomId = room.id,
                    filename = "report.txt",
                    mimeType = "text/plain",
                    plaintextBytes = "secret attachment body".toByteArray(),
                    caption = "uploaded concurrently",
                )
            }
            startLatch.countDown()
            f1.get(15, TimeUnit.SECONDS)
            val uploaded = f2.get(15, TimeUnit.SECONDS)

            val cachedIds = engine.cachedMessages(room.id).map { it.id }.toSet()
            assertTrue("Server-synced message must survive concurrent upload save", existing.id in cachedIds)
            assertTrue("Uploaded attachment message must survive concurrent sync save", uploaded.id in cachedIds)

            val attId = uploaded.attachments().single().blob.attachmentId
            val recovered = engine.findAttachmentDescriptor(attId)
            assertNotNull("findAttachmentDescriptor must recover cached attachment by ID", recovered)
            assertEquals("report.txt", recovered!!.name)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun syncRoomRejectsMessagesFromAnotherRoomAndNeverCachesThem() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val roomA = chatApi.createChannel("room-a")
        val roomB = chatApi.createChannel("room-b")

        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val legitimateA = writer.sendTextMessage(roomA.id, "belongs in A")
        val fromRoomB = writer.sendTextMessage(roomB.id, "secret from B")

        // Malicious server injects roomB's valid encrypted wire message into roomA's listing.
        val wireFromB = chatApi.messagesByRoom.getValue(roomB.id).single { it.id == fromRoomB.id }
        chatApi.messagesByRoom.getValue(roomA.id).add(wireFromB)

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        val syncedA = reader.syncRoom(roomA.id)

        assertEquals(listOf(legitimateA.id), syncedA.map { it.id })
        assertTrue(reader.cachedMessages(roomA.id).none { it.id == fromRoomB.id })
    }

    @Test
    fun decryptedStandaloneMessageIgnoresForgedWireReplyTarget() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("reply-auth")

        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val original = writer.sendTextMessage(room.id, "earlier target")
        val standalone = writer.sendTextMessage(room.id, "standalone statement", replyToId = null)

        // Malicious server injects a forged wire replyToId on the standalone message.
        val list = chatApi.messagesByRoom.getValue(room.id)
        val idx = list.indexOfFirst { it.id == standalone.id }
        list[idx] = list[idx].copy(replyToId = original.id)

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        val synced = reader.syncRoom(room.id)
        val decStandalone = synced.single { it.id == standalone.id }

        assertEquals("standalone statement", decStandalone.body)
        assertNull("Unauthenticated wire replyToId must never be applied to a standalone message", decStandalone.replyToId)
    }

    @Test
    fun sendTextMessageRejectsMismatchedRoomInServerResponse() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val base = FakeChatServer()
        val roomA = base.createChannel("send-a")
        val roomB = base.createChannel("send-b")

        val tamperingApi = object : ChatServerClient by base {
            override fun sendMessage(
                roomId: String,
                ciphertextEnvelope: String,
                replyToId: String?,
                idempotencyKey: String?,
                attachmentIds: List<String>,
            ): WireMessage = base.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds)
                .copy(roomId = roomB.id)
        }
        val engine = ChatEngine("usr_alice", tamperingApi, crypto, InMemoryChatStorage())
        assertThrows(IllegalStateException::class.java) {
            engine.sendTextMessage(roomA.id, "should reject wrong room")
        }
        assertTrue(engine.cachedMessages(roomA.id).isEmpty())
    }

    @Test
    fun syncRoomPageCatchesUpAcrossMultiplePagesWithoutGaps() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("catchup")
        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        for (i in 1..3) {
            writer.sendTextMessage(room.id, "initial $i")
        }

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        val initial = reader.syncRoomPage(room.id, limit = 3)
        assertFalse(initial.hasMore)
        assertEquals(listOf(1L, 2L, 3L), initial.messages.map { it.seq })

        // More than one page (7 messages > limit=3) arrives before the next sync.
        for (i in 4..10) {
            writer.sendTextMessage(room.id, "later $i")
        }

        val caughtUp = reader.syncRoomPage(room.id, limit = 3)
        assertFalse(caughtUp.hasMore)
        assertEquals((1L..10L).toList(), caughtUp.messages.map { it.seq })
    }

    @Test
    fun cacheListenerFiresWhenAttachmentUploadCommits() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("observer")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        engine.syncBootstrap()

        val notifications = AtomicInteger(0)
        val unsubscribe = engine.addCacheListener { notifications.incrementAndGet() }
        try {
            val uploaded = engine.sendEncryptedAttachment(
                roomId = room.id,
                filename = "doc.txt",
                mimeType = "text/plain",
                plaintextBytes = "hello".toByteArray(),
            )
            assertTrue("Cache listener must fire after attachment upload", notifications.get() >= 1)
            assertTrue(engine.cachedMessages(room.id).any { it.id == uploaded.id })
        } finally {
            unsubscribe()
        }
    }

    @Test
    fun syncRoomPageDoesNotSkipIncomingMessagesWhenLocalSendHappensFirst() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("no-skip")

        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        remote.sendTextMessage(room.id, "msg 1")
        remote.sendTextMessage(room.id, "msg 2")
        local.syncBootstrap()
        assertEquals(listOf(1L, 2L), local.syncRoomPage(room.id, limit = 50).messages.map { it.seq })

        // Remote messages 3 and 4 arrive, then local sends message 5 before syncing.
        remote.sendTextMessage(room.id, "msg 3")
        remote.sendTextMessage(room.id, "msg 4")
        local.sendTextMessage(room.id, "local 5")

        val synced = local.syncRoomPage(room.id, limit = 50).messages
        assertEquals(listOf(1L, 2L, 3L, 4L, 5L), synced.map { it.seq })
        assertEquals(listOf("msg 1", "msg 2", "msg 3", "msg 4", "local 5"), synced.map { it.body })
    }

    @Test
    fun syncRoomPageReconcilesRemoteEditsAndDeletesForCachedMessages() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("reconcile")

        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val m1 = remote.sendTextMessage(room.id, "original body")
        val m2 = remote.sendTextMessage(room.id, "will be deleted")
        local.syncBootstrap()
        local.syncRoomPage(room.id)

        // Another device edits m1 and deletes m2 (their seq numbers stay unchanged).
        remote.editMessage(room.id, m1.id, "edited body")
        remote.deleteMessage(room.id, m2.id)

        val refreshed = local.syncRoomPage(room.id).messages.associateBy { it.id }
        assertEquals("edited body", refreshed.getValue(m1.id).body)
        assertEquals(DecryptState.DECRYPTED, refreshed.getValue(m1.id).state)
        assertEquals(DecryptState.DELETED, refreshed.getValue(m2.id).state)
        assertEquals("", refreshed.getValue(m2.id).body)
    }

    @Test
    fun syncRoomPageRetriesWaitingForKeyMessagesAfterKeyArrives() {
        val keyServer = StubKeyServer()
        val senderCrypto = CryptoEngine.open("usr_alice", keyServer, InMemoryCryptoStorage())
        senderCrypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("waiting-retry")

        val sender = ChatEngine("usr_alice", chatApi, senderCrypto, InMemoryChatStorage())
        val sent = sender.sendTextMessage(room.id, "arrived before key")

        // Reader initially has no room session key -> caches WAITING_FOR_KEY with retained envelope.
        val readerStorage = InMemoryChatStorage()
        val readerNoKey = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage(), publish = false)
        val initialReader = ChatEngine("usr_alice", chatApi, readerNoKey, readerStorage)
        initialReader.syncBootstrap()
        val firstPass = initialReader.syncRoomPage(room.id).messages.single()
        assertEquals(DecryptState.WAITING_FOR_KEY, firstPass.state)
        assertNotNull(firstPass.rawEnvelope)

        // Once the room session key is available (e.g. via to-device delivery or backup recovery),
        // the next syncRoomPage retries the waiting message and clears rawEnvelope.
        val recoveredReader = ChatEngine("usr_alice", chatApi, senderCrypto, readerStorage)
        val retried = recoveredReader.syncRoomPage(room.id).messages.single()
        assertEquals(sent.id, retried.id)
        assertEquals(DecryptState.DECRYPTED, retried.state)
        assertEquals("arrived before key", retried.body)
        assertNull(retried.rawEnvelope)
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        repeat(1_000) {
            if (done()) return
            Thread.sleep(10)
        }
        fail("$what: never happened")
    }

    private val backupUsers = listOf("usr_alice", "usr_bob")

    @Test
    fun aKeyThatArrivesIsBackedUpWithoutSendingAnything() {
        val keyServer = CryptoEngineInteropTest.FakeKeyServer()
        val (alice, bob) = backupUsers.map { user ->
            CryptoEngine.open(user, keyServer.clientFor(user), InMemoryCryptoStorage()).also { it.setupIdentity() }
        }
        val chatApi = FakeChatServer()
        val reader = ChatEngine("usr_alice", chatApi, alice, InMemoryChatStorage(), backupPauseMs = { 20L })
        fun bobWrites(room: String) = bob.encryptRoomMessage(room, backupUsers, RoomMessageInner(room, "text", "hello"))

        val first = chatApi.createChannel("first").id
        bobWrites(first)
        reader.syncBootstrap()
        waitUntil("the key goes up once the room is known") { keyServer.backedUp("usr_alice") == 1 }

        // A backup that can't be reached never stops a sync, and is tried again without one.
        val second = chatApi.createChannel("second").id
        reader.syncBootstrap()
        bobWrites(second)
        keyServer.failBackupPuts = true
        val puts = keyServer.backupPuts
        reader.syncRoomPage(second)
        waitUntil("it tries more than once") { keyServer.backupPuts > puts + 2 }
        assertEquals(1, keyServer.backedUp("usr_alice"))
        keyServer.failBackupPuts = false
        waitUntil("the key goes up by itself") { keyServer.backedUp("usr_alice") == 2 }

        // Many messages in many rooms at once: every key goes up.
        val rooms = List(8) { chatApi.createChannel("many-$it").id }
        reader.syncBootstrap()
        rooms.forEach { room -> repeat(5) { bobWrites(room) } }
        reader.syncBootstrap()
        waitUntil("every key goes up") { keyServer.backedUp("usr_alice") == 2 + rooms.size }
        reader.close()
    }

    @Test
    fun messagesLoadWhileTheBackupWaitsForTheServer() {
        val keyServer = CryptoEngineInteropTest.FakeKeyServer()
        val (alice, bob) = backupUsers.map { user ->
            CryptoEngine.open(user, keyServer.clientFor(user), InMemoryCryptoStorage()).also { it.setupIdentity() }
        }
        val asked = CountDownLatch(1)
        val release = CountDownLatch(1)
        keyServer.onBackupPut = { _, _ -> asked.countDown(); release.await(); null }
        val chatApi = FakeChatServer()
        val reader = ChatEngine("usr_alice", chatApi, alice, InMemoryChatStorage())
        val room = chatApi.createChannel("room").id
        chatApi.roomMembers[room] = backupUsers
        fun bobSends(text: String) {
            val list = chatApi.messagesByRoom.getOrPut(room) { ArrayList() }
            val body = bob.encryptRoomMessage(room, backupUsers, RoomMessageInner(room, "text", text))
            list += WireMessage(
                id = "msg_$text", roomId = room, seq = list.size + 1L, senderId = "usr_bob", senderName = "Bob", encoding = "e2ee_room_v1",
                body = body, replyToId = null, createdAtMs = 1L, editedAtMs = null, deleted = false, attachmentIds = emptyList(),
                reactions = emptyList(),
            )
        }
        try {
            bobSends("first")
            reader.syncBootstrap()
            assertTrue(asked.await(10, TimeUnit.SECONDS))
            bobSends("second")
            val bodies = AtomicReference<List<String>>()
            thread { bodies.set(reader.syncRoomPage(room).messages.map { it.body }) }
            waitUntil("the messages load") { bodies.get() != null }
            assertEquals(listOf("first", "second"), bodies.get())
            assertEquals(0, keyServer.backedUp("usr_alice"))
        } finally {
            release.countDown()
        }
        waitUntil("the backup goes on") { keyServer.backedUp("usr_alice") == 1 }
        reader.close()
    }

    @Test
    fun aMessageOpensByItselfOnceTheMembersOfItsRoomAreKnown() {
        val keyServer = CryptoEngineInteropTest.FakeKeyServer()
        val now = java.util.concurrent.atomic.AtomicLong(1_700_000_000_000L)
        val (alice, bob) = backupUsers.map { user ->
            CryptoEngine.open(user, keyServer.clientFor(user), InMemoryCryptoStorage(), clockMs = now::get).also { it.setupIdentity() }
        }
        val chatApi = FakeChatServer()
        val reader = ChatEngine("usr_alice", chatApi, alice, InMemoryChatStorage(), backupPauseMs = { 10L })
        val room = chatApi.createChannel("room").id
        keyServer.rooms[room] = backupUsers.toMutableSet()
        keyServer.brokenRooms += room
        chatApi.messagesByRoom[room] = mutableListOf(
            WireMessage(
                id = "msg_1", roomId = room, seq = 1L, senderId = "usr_bob", senderName = "Bob", encoding = "e2ee_room_v1",
                body = bob.encryptRoomMessage(room, backupUsers, RoomMessageInner(room, "text", "hello")), replyToId = null,
                createdAtMs = 1L, editedAtMs = null, deleted = false, attachmentIds = emptyList(), reactions = emptyList(),
            ),
        )
        assertEquals(DecryptState.WAITING_FOR_KEY, reader.syncRoomPage(room).messages.single().state)
        keyServer.brokenRooms.clear()
        now.addAndGet(60_000L)
        waitUntil("the message opens") { reader.cachedMessages(room).single().body == "hello" }
        reader.close()
    }

    @Test
    fun searchOnDeviceRetainsAndRefreshesEditedMessageInsteadOfDroppingFromCache() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("search-edit")

        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val msg = remote.sendTextMessage(room.id, "alpha old phrase")
        local.syncBootstrap()
        local.syncRoomPage(room.id)

        // Another device edits the message; local cache still holds the old phrase.
        remote.editMessage(room.id, msg.id, "beta updated phrase")

        // Searching for the old phrase excludes the stale hit, AND refreshes the cached message
        // in place instead of deleting it from the timeline.
        assertTrue(local.searchOnDevice("old phrase").isEmpty())
        val cached = local.cachedMessages(room.id).single { it.id == msg.id }
        assertEquals("beta updated phrase", cached.body)
        assertEquals(DecryptState.DECRYPTED, cached.state)

        // Searching for the new phrase now finds the refreshed message immediately.
        val updatedHits = local.searchOnDevice("updated phrase")
        assertEquals(1, updatedHits.size)
        assertEquals(msg.id, updatedHits[0].message.id)
    }

    @Test
    fun editMessagePreservesExistingReplyTargetAndAttachmentMetadata() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("edit-meta")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val parent = engine.sendTextMessage(room.id, "parent message")
        val withAtt = engine.sendEncryptedAttachment(
            roomId = room.id,
            filename = "spec.pdf",
            mimeType = "application/pdf",
            plaintextBytes = "pdf-bytes".toByteArray(),
            caption = "initial caption",
            replyToId = parent.id,
        )
        assertEquals(parent.id, withAtt.replyToId)
        assertEquals(1, withAtt.attachments().size)

        val edited = engine.editMessage(room.id, withAtt.id, "updated caption")
        assertEquals("updated caption", edited.body)
        assertEquals(parent.id, edited.replyToId)
        assertEquals(1, edited.attachments().size)
        assertEquals("spec.pdf", edited.attachments().single().name)
        // A second edit names the same files.
        val again = engine.editMessage(room.id, withAtt.id, "third caption")
        assertEquals("spec.pdf", again.attachments().single().name)
    }

    /** What the web client seals for a message and for its edit, in this account's own room. */
    private class WebEdit(withOriginal: Boolean = true) {
        private val cryptoStorage = InMemoryCryptoStorage()
        private val cryptoLock = ReentrantLock()
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), cryptoStorage, storageLock = cryptoLock)
            .also { it.setupIdentity() }
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("web-edit")
        val storage = InMemoryChatStorage()
        private val sender = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val sent = sender.sendEncryptedAttachment(room.id, "spec.pdf", "application/pdf", "pdf-bytes".toByteArray(), "caption")
        val first = chatApi.getMessage(room.id, sent.id).body

        /** Reads the message for the first time after the edit, so it knows only what the server gives it. */
        val engine = ChatEngine("usr_alice", chatApi, crypto, storage)

        init {
            edit("edited on the web", """{"kind":"e5","ref":"${ref()}","files":1}""".takeIf { withOriginal })
        }

        fun ref() = chatApi.sentIdempotencyKeys.last()!!

        fun original() = """{"kind":"e5","ref":"${ref()}","files":1}"""

        private var edits = 0L

        fun edit(body: String, original: String?) {
            chatApi.editMessage(room.id, sent.id, seal(body, original), chatApi.getMessage(room.id, sent.id).editedAtMs ?: 0L)
        }

        fun seal(body: String, original: String?) = crypto.encryptRoomMessage(
            room.id,
            listOf("usr_alice"),
            RoomMessageInner(room.id, "edit", body, messageId = sent.id, originalJson = original, revision = edits++),
        )

        /** An edit that doesn't say which version it is, as earlier apps sealed them. */
        fun editUnnumbered(body: String) {
            val envelope = JSONObject(seal(body, original()))
            // The backup runs beside this, so nothing else may save in between.
            cryptoLock.withLock {
                val snap = cryptoStorage.load()
                val out = snap.outboundSessions.getValue(room.id)
                val inner = JSONObject().put("room_id", room.id).put("type", "edit").put("body", body)
                    .put("message_id", sent.id).put("original", JSONObject(original()))
                VodozemacGroupSession.fromPickle(out.pickle, cryptoStorage.pickleKey()).use {
                    envelope.put("ciphertext", it.encrypt(inner.toString()))
                    snap.outboundSessions[room.id] = out.copy(pickle = it.pickle(cryptoStorage.pickleKey()))
                }
                cryptoStorage.save(snap)
            }
            chatApi.editMessage(room.id, sent.id, envelope.toString(), chatApi.getMessage(room.id, sent.id).editedAtMs ?: 0L)
        }

        /** The server's copy of the message, changed. */
        fun tamper(change: (WireMessage) -> WireMessage) {
            val list = chatApi.messagesByRoom.getValue(room.id)
            list[0] = change(list[0])
        }

        fun synced() = engine.syncRoom(room.id).single { it.id == sent.id }

        /** Changes how the reader's cache holds the message, and opens the cache in a new engine. */
        fun reopened(clock: () -> Long = System::currentTimeMillis, change: (CachedMessage) -> CachedMessage = { it }): ChatEngine {
            val snap = storage.load()
            snap.messagesByRoom.getValue(room.id).let { it[sent.id] = change(it.getValue(sent.id)) }
            storage.save(snap)
            return ChatEngine("usr_alice", chatApi, crypto, storage, clockMs = clock)
        }

        /** Twenty-one more edited messages, "newer 1" and so on, of which the cache holds only older words. */
        fun manyBehind(): List<String> {
            val ids = (1..21).map { n ->
                val id = engine.sendTextMessage(room.id, "older $n").id
                engine.editMessage(room.id, id, "newer $n").id
            }
            val snap = storage.load()
            snap.messagesByRoom.getValue(room.id).let { map ->
                for (id in ids) map[id] = map.getValue(id).copy(body = "older words", version = MessageVersion.ORIGINAL)
            }
            storage.save(snap)
            return ids
        }
    }

    @Test
    fun filesSurviveAnEditMadeOnTheWeb() {
        val w = WebEdit()
        val m = w.synced()
        assertEquals("edited on the web", m.body)
        assertNull(m.filesNote)
        val file = m.attachments().single()
        assertEquals("spec.pdf", file.name)
        assertEquals("pdf-bytes", String(w.engine.downloadAndDecryptAttachment(file)))
        // And after a restart, from the stored cache.
        val reopened = ChatEngine("usr_alice", w.chatApi, w.crypto, w.storage)
        assertEquals("spec.pdf", reopened.cachedMessages(w.room.id).single().attachments().single().name)
    }

    @Test
    fun aWithheldOrReplacedFirstEnvelopeReadsAsUnavailableAndTheTextStays() {
        val withheld = WebEdit().apply { tamper { it.copy(originalBody = null) } }.synced()
        assertEquals("edited on the web", withheld.body)
        assertEquals(MessageFiles.GONE, withheld.filesNote)
        assertTrue(withheld.attachments().isEmpty())

        // Another message of the same sender in its place is refused, and can still be read as itself.
        val w = WebEdit()
        val other = w.engine.sendEncryptedAttachment(w.room.id, "other.pdf", "application/pdf", "other".toByteArray())
        val otherEnvelope = w.chatApi.getMessage(w.room.id, other.id).body
        val reader = ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage())
        w.tamper { it.copy(originalBody = otherEnvelope) }
        val list = reader.syncRoom(w.room.id)
        assertEquals(MessageFiles.REPLACED, list.single { it.id == w.sent.id }.filesNote)
        assertTrue(list.single { it.id == w.sent.id }.attachments().isEmpty())
        assertEquals("other.pdf", list.single { it.id == other.id }.attachments().single().name)
    }

    @Test
    fun anEditThatDoesNotSayWhatItsFilesAreShowsNone() {
        val m = WebEdit(withOriginal = false).synced()
        assertEquals("edited on the web", m.body)
        assertEquals(MessageFiles.UNVERIFIED, m.filesNote)
        assertTrue(m.attachments().isEmpty())
    }

    @Test
    fun filesAppearOnceTheKeyOfTheFirstEnvelopeArrives() {
        val w = WebEdit()
        w.tamper { m ->
            val env = JSONObject(w.first).put("session_id", "not-here-yet").toString()
            m.copy(originalBody = env)
        }
        val waiting = w.synced()
        assertEquals("edited on the web", waiting.body)
        assertEquals(MessageFiles.WAITING, waiting.filesNote)
        assertTrue(waiting.attachments().isEmpty())
        // The kept envelope is tried again on the next sync without the server sending it again.
        w.storage.load().let { snap ->
            val room = snap.messagesByRoom.getValue(w.room.id)
            val cached = room.getValue(w.sent.id)
            // The key arrives: here the kept envelope names it by its real ID again.
            val kept = JSONObject(cached.rawOriginal!!).put("session_id", JSONObject(w.first).getString("session_id"))
            room[w.sent.id] = cached.copy(rawOriginal = kept.toString())
            w.storage.save(snap)
        }
        val reopened = ChatEngine("usr_alice", w.chatApi, w.crypto, w.storage)
        val m = reopened.syncRoom(w.room.id).single()
        assertNull(m.filesNote)
        assertEquals("spec.pdf", m.attachments().single().name)
    }

    @Test
    fun filesWithheldOnceAppearWhenTheServerSendsThemWithoutAskingAllTheTime() {
        val withhold = listOf<(WireMessage) -> WireMessage>(
            { it.copy(originalBody = null) },
            { it.copy(originalBody = "not an envelope") },
            { it.copy(attachmentIds = emptyList()) },
        )
        for ((n, change) in withhold.withIndex()) {
            val w = WebEdit()
            val honest = w.chatApi.getMessage(w.room.id, w.sent.id)
            w.tamper(change)
            assertTrue("$n", w.synced().filesIncomplete())
            var now = 1_000_000L
            val engine = w.reopened({ now })
            assertTrue(engine.syncRoom(w.room.id).single().attachments().isEmpty())
            w.tamper { honest }
            // Asked a moment ago: not again yet.
            assertTrue(engine.syncRoom(w.room.id).single().attachments().isEmpty())
            now += ChatEngine.FILES_REFETCH_MS
            val m = engine.syncRoom(w.room.id).single()
            assertEquals("$n", "spec.pdf", m.attachments().single().name)
            assertFalse(m.filesIncomplete())
        }
    }

    @Test
    fun aMessageThatCannotBeReadWaitsBeforeItIsAskedForAgain() {
        val w = WebEdit(withOriginal = true)
        w.tamper { it.copy(originalBody = null) }
        assertTrue(w.synced().filesIncomplete())
        var asked = 0
        val failing = object : ChatServerClient by w.chatApi {
            override fun getMessage(roomId: String, messageId: String): WireMessage {
                asked++
                throw java.io.IOException("not now")
            }
        }
        var now = 1_000_000L
        val engine = ChatEngine("usr_alice", failing, w.crypto, w.storage, clockMs = { now })
        repeat(3) { engine.syncRoom(w.room.id) }
        assertEquals(1, asked)
        now += ChatEngine.FILES_REFETCH_MS
        engine.syncRoom(w.room.id)
        assertEquals(2, asked)
    }

    @Test
    fun askingAgainNeverGivesUpAFirstEnvelopeThatStillWaitsForItsKey() {
        val w = WebEdit()
        w.tamper { it.copy(originalBody = JSONObject(w.first).put("session_id", "not-here-yet").toString()) }
        val waiting = w.synced()
        assertNotNull(waiting.rawOriginal)
        w.tamper { it.copy(originalBody = null) }
        val after = w.reopened().syncRoom(w.room.id).single()
        assertEquals(waiting.rawOriginal, after.rawOriginal)
        assertEquals(MessageFiles.WAITING, after.filesNote)
    }

    /** This envelope, naming a session whose key isn't here. */
    private fun JSONObject.waiting() = JSONObject(toString()).put("session_id", "not-here-yet").toString()

    @Test
    fun aDamagedFirstEnvelopeNeverReplacesTheOneThatWaitsForItsKey() {
        for (worse in listOf<String?>("not an envelope", """{"alg":"megolm.v1"}""", null)) {
            val w = WebEdit()
            val good = JSONObject(w.first).waiting()
            w.tamper { it.copy(originalBody = good) }
            assertEquals(good, w.synced().rawOriginal)
            // Asked again without an edit.
            w.tamper { it.copy(originalBody = worse) }
            val asked = w.reopened().syncRoom(w.room.id).single()
            assertEquals("$worse", good, asked.rawOriginal)
            assertEquals("$worse", MessageFiles.WAITING, asked.filesNote)
            // Edited again.
            w.edit("edited twice", w.original())
            w.tamper { it.copy(originalBody = worse, editedAtMs = 1_800_000_000_000L) }
            val edited = w.reopened().syncRoom(w.room.id).single()
            assertEquals("edited twice", edited.body)
            assertEquals("$worse", good, edited.rawOriginal)
            // The key arrives: here the kept envelope names it by its real ID again.
            val m = w.reopened { it.copy(rawOriginal = w.first) }.syncRoom(w.room.id).single()
            assertEquals("$worse", "spec.pdf", m.attachments().single().name)
        }
    }

    @Test
    fun aKeptFirstEnvelopeGivesWayToOneThatOpens() {
        val w = WebEdit()
        w.tamper { it.copy(originalBody = JSONObject(w.first).waiting()) }
        w.synced()
        w.tamper { it.copy(originalBody = w.first) }
        assertEquals("spec.pdf", w.reopened().syncRoom(w.room.id).single().attachments().single().name)
        // Once its key is there and it turns out to be something else, it isn't kept for ever.
        val other = WebEdit()
        other.tamper { it.copy(originalBody = JSONObject(other.first).waiting()) }
        other.synced()
        val edit = other.chatApi.getMessage(other.room.id, other.sent.id).body
        other.tamper { it.copy(originalBody = null) }
        val m = other.reopened { it.copy(rawOriginal = edit) }.syncRoom(other.room.id).single()
        assertNull(m.rawOriginal)
        assertEquals(MessageFiles.GONE, m.filesNote)
    }

    @Test
    fun filesAlreadyOpenedStayWithALaterEditThatNamesTheSameOnes() {
        for (worse in listOf<String?>("not an envelope", null)) {
            val w = WebEdit()
            assertEquals("spec.pdf", w.synced().attachments().single().name)
            w.edit("edited twice", w.original())
            w.tamper { it.copy(originalBody = worse, editedAtMs = 1_800_000_000_000L) }
            val m = w.synced()
            assertEquals("edited twice", m.body)
            assertEquals("$worse", "spec.pdf", m.attachments().single().name)
            assertNull(m.filesNote)
            // Also in what the app's own edit returns.
            val own = w.engine.editMessage(w.room.id, w.sent.id, "edited here")
            assertEquals("spec.pdf", own.attachments().single().name)
        }
        // An edit that names other files gets none of these.
        val w = WebEdit()
        w.synced()
        w.edit("another origin", """{"kind":"e5","ref":"another_ref","files":1}""")
        w.tamper { it.copy(originalBody = null, editedAtMs = 1_800_000_000_000L) }
        val m = w.synced()
        assertEquals(MessageFiles.GONE, m.filesNote)
        assertTrue(m.attachments().isEmpty())
    }

    @Test
    fun aMessageNeverChangesItsSender() {
        val keys = CryptoEngineInteropTest.FakeKeyServer()
        fun person(id: String) = CryptoEngine.open(id, keys.clientFor(id), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val alice = person("usr_alice")
        val bob = person("usr_bob")
        val chatApi = FakeChatServer()
        val storage = InMemoryChatStorage()
        val engine = ChatEngine("usr_alice", chatApi, alice, storage)
        val room = chatApi.createChannel("both", memberIds = listOf("usr_bob"))
        val sent = engine.sendEncryptedAttachment(room.id, "spec.pdf", "application/pdf", "pdf".toByteArray(), "from alice")
        engine.syncRoom(room.id)
        val before = engine.cachedMessages(room.id).single()
        val list = chatApi.messagesByRoom.getValue(room.id)
        val genuine = list.single()

        // Bob's own edit, naming the same origin, served in the place of Alice's message.
        val marker = """{"kind":"e5","ref":"${chatApi.sentIdempotencyKeys.last()}","files":1}"""
        val foreign = genuine.copy(
            senderId = "usr_bob",
            senderName = "Bob",
            body = bob.encryptRoomMessage(
                room.id,
                listOf("usr_alice", "usr_bob"),
                RoomMessageInner(room.id, "edit", "from bob", messageId = sent.id, originalJson = marker),
            ),
            editedAtMs = 1_800_000_000_000L,
        )
        list[0] = foreign
        // It is genuine: someone who doesn't know the message yet can open it.
        val reader = ChatEngine("usr_alice", chatApi, alice, InMemoryChatStorage())
        assertEquals("from bob", reader.syncRoom(room.id).single().body)

        engine.syncRoom(room.id)
        assertEquals(before, engine.cachedMessages(room.id).single())
        engine.loadOlderMessages(room.id, limit = 50, beforeSeq = 100)
        assertEquals(before, engine.cachedMessages(room.id).single())
        assertTrue(engine.searchOnDevice("alice", 10).isEmpty())
        assertEquals(before, engine.cachedMessages(room.id).single())

        // The app's own edit refuses such an answer, before it is sealed and after it was sent.
        val answering = object : ChatServerClient by chatApi {
            var edits = 0
            override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long) = foreign.also { edits++ }
        }
        val editor = ChatEngine("usr_alice", answering, alice, storage)
        assertThrows(IllegalStateException::class.java) { editor.editMessage(room.id, sent.id, "mine") }
        assertEquals(1, answering.edits)
        assertEquals(before, editor.cachedMessages(room.id).single())
        val snap = storage.load()
        snap.messagesByRoom.getValue(room.id)[sent.id] = before.copy(provenanceJson = null)
        storage.save(snap)
        val older = ChatEngine("usr_alice", answering, alice, storage)
        assertThrows(IllegalStateException::class.java) { older.editMessage(room.id, sent.id, "mine") }
        assertEquals(1, answering.edits)

        // The sender's own later edit and a deletion still arrive.
        list[0] = genuine
        engine.editMessage(room.id, sent.id, "alice again")
        assertEquals("alice again", engine.syncRoom(room.id).single().body)
        list[0] = foreign.copy(deleted = true, body = "")
        assertEquals(DecryptState.DELETED, engine.syncRoom(room.id).single().state)
    }

    @Test
    fun filesAlreadyOpenedOutlastAnEditThatWaitsOrIsDamaged() {
        for (unreadable in listOf<(String) -> String>({ JSONObject(it).waiting() }, { "damaged" })) {
            val w = WebEdit()
            w.synced()
            w.edit("edited twice", w.original())
            val sealed = w.chatApi.getMessage(w.room.id, w.sent.id).body
            w.tamper { it.copy(body = unreadable(sealed), originalBody = null, editedAtMs = 1_800_000_000_000L) }
            val hidden = w.synced()
            assertTrue(hidden.state != DecryptState.DECRYPTED)
            assertEquals(FilesView(), hidden.files())
            // Not editable while it can't be read.
            assertThrows(IllegalStateException::class.java) { w.engine.editMessage(w.room.id, w.sent.id, "lost") }
            w.tamper { it.copy(body = sealed, editedAtMs = 1_800_000_000_500L) }
            val m = w.synced()
            assertEquals("edited twice", m.body)
            assertEquals("spec.pdf", m.attachments().single().name)
        }
    }

    @Test
    fun theSameVersionOfAMessageNeverReplacesAReadableOneWithAnUnreadableOne() {
        val w = WebEdit()
        w.synced()
        w.tamper { it.copy(body = "damaged") }
        val later = w.engine.sendTextMessage(w.room.id, "later")
        w.engine.loadOlderMessages(w.room.id, limit = 50, beforeSeq = later.seq)
        val m = w.engine.cachedMessages(w.room.id).single { it.id == w.sent.id }
        assertEquals("edited on the web", m.body)
        assertEquals("spec.pdf", m.attachments().single().name)
    }

    @Test
    fun aMessageCachedByAnEarlierVersionIsFetchedAgainToBeEdited() {
        val w = WebEdit()
        w.synced()
        val old: (CachedMessage) -> CachedMessage = {
            it.copy(filesJson = null, filesNote = null, provenanceJson = null, rawOriginal = null, plainIds = null)
        }
        val edited = w.reopened(change = old).editMessage(w.room.id, w.sent.id, "edited after the update")
        assertEquals("edited after the update", edited.body)
        assertEquals("spec.pdf", edited.attachments().single().name)
        // And its files come back without an edit.
        assertEquals("spec.pdf", w.reopened(change = old).syncRoom(w.room.id).single().attachments().single().name)
        // Offline it says what is wrong, not that the message can't be edited.
        val offline = object : ChatServerClient by w.chatApi {
            override fun getMessage(roomId: String, messageId: String): WireMessage = throw java.io.IOException("offline")
        }
        w.reopened(change = old)
        val engine = ChatEngine("usr_alice", offline, w.crypto, w.storage)
        assertThrows(java.io.IOException::class.java) { engine.editMessage(w.room.id, w.sent.id, "lost") }
    }

    @Test
    fun aMessageNobodyElseCouldReadIsNotSentAndSaysWhy() {
        // The key server knows no device of Bob's.
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val chatApi = FakeChatServer()
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val dm = engine.startDm("usr_bob")
        val group = chatApi.createChannel("group", memberIds = listOf("usr_bob", "usr_carol"))
        engine.syncBootstrap()
        for ((room, who) in listOf(dm to "dm-usr_bob's devices can't", group to "Nobody else in this room can")) {
            for (send in listOf(
                { engine.sendTextMessage(room.id, "hello") },
                { engine.sendEncryptedAttachment(room.id, "a.txt", "text/plain", "x".toByteArray()) },
            )) {
                val e = assertThrows(IllegalStateException::class.java) { send() }
                assertEquals("$who receive encrypted messages right now. Try again later.", e.message)
            }
            assertTrue(chatApi.messagesByRoom[room.id].isNullOrEmpty())
            assertTrue(engine.cachedMessages(room.id).isEmpty())
        }
        // A room with only you in it is not affected.
        val own = chatApi.createChannel("own")
        assertEquals("note", engine.sendTextMessage(own.id, "note").body)
    }

    @Test
    fun aRefusedMessageNamesWhoseKeyChanged() {
        val keys = CryptoEngineInteropTest.FakeKeyServer()
        fun person(id: String) = CryptoEngine.open(id, keys.clientFor(id), InMemoryCryptoStorage())
        val crypto = person("usr_alice").also { it.setupIdentity() }
        val chatApi = object : FakeChatServer() {
            var users = listOf(DirectoryUser("usr_bob", "bob", "Bob", "member"), DirectoryUser("usr_dora", "dora", "", "member"))
            var asked = 0
            override fun listUsers() = users.also { asked++ }
        }
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val both = chatApi.createChannel("both", memberIds = listOf("usr_bob", "usr_dora"))
        val mixed = chatApi.createChannel("mixed", memberIds = listOf("usr_bob", "usr_carol"))
        engine.syncBootstrap()
        for (id in listOf("usr_bob", "usr_dora")) person(id).setupIdentity()
        engine.sendTextMessage(both.id, "hello")
        for (id in listOf("usr_bob", "usr_dora")) person(id).setupIdentity(reset = true)

        fun refusal(room: RoomSummary) = assertThrows(IllegalStateException::class.java) { engine.sendTextMessage(room.id, "lost") }.message
        // Before the app has their names, it doesn't wait for the directory to say them.
        val unnamed = "The encryption keys of people in this room changed. Check them in Settings before you send."
        assertEquals(unnamed, refusal(both))
        assertEquals(0, chatApi.asked)
        engine.listDirectoryUsers()
        assertEquals("The encryption keys of Bob, dora changed. Check them in Settings before you send.", refusal(both))
        // Carol has no device at all.
        val later = "Nobody else in this room can receive encrypted messages right now. Try again later."
        assertEquals("Bob's encryption key changed. Check it in Settings before you send. $later", refusal(mixed))
        assertEquals(1, chatApi.asked)
        // One missing name is enough to name nobody.
        chatApi.users = chatApi.users.take(1)
        engine.listDirectoryUsers()
        assertEquals(unnamed, refusal(both))
        // A name known from a message the app has is used too.
        chatApi.messagesByRoom.getValue(both.id).let {
            it += it.first().copy(id = "from_dora", seq = 50, senderId = "usr_dora", senderName = "Dora")
        }
        engine.syncRoom(both.id)
        assertEquals("The encryption keys of Bob, Dora changed. Check them in Settings before you send.", refusal(both))
        // On hosted only the directory names anybody.
        val hosted = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage(), hosted = true)
        hosted.syncBootstrap()
        hosted.syncRoom(both.id)
        hosted.listDirectoryUsers()
        assertEquals(unnamed, assertThrows(IllegalStateException::class.java) { hosted.sendTextMessage(both.id, "lost") }.message)
    }

    /** `opens` of `edit_versions.json`: whole messages, opened one after the other on one device. */
    @Test
    fun messagesOpenAsTheSharedVectorsSay() {
        val vectors = JSONObject(
            requireNotNull(javaClass.getResourceAsStream("/edits/edit_versions.json")).use { it.readBytes().toString(Charsets.UTF_8) },
        ).getJSONArray("opens")
        assertEquals(2, vectors.length())
        for (i in 0 until vectors.length()) {
            val vector = vectors.getJSONObject(i)
            val w = WebEdit()
            val template = w.chatApi.getMessage(w.room.id, w.sent.id)
            val list = w.chatApi.messagesByRoom.getValue(w.room.id)
            // One uploaded file for each message that has one.
            val files = HashMap<String, CachedMessage>()
            fun fileOf(id: String) = files.getOrPut(id) {
                w.engine.sendEncryptedAttachment(w.room.id, "$id.pdf", "application/pdf", id.toByteArray(), "")
            }
            val shapes = vector.getJSONObject("envelopes")
            val sealed = shapes.keys().asSequence().associateWith { name ->
                val e = shapes.getJSONObject(name)
                val edit = e.getString("type") == "edit"
                val inner = RoomMessageInner(
                    w.room.id, e.getString("type"), name,
                    messageId = e.optString("message").ifEmpty { null },
                    ref = e.optString("ref").ifEmpty { null },
                    filesJson = if (edit) null else if (e.getInt("files") == 0) "[]" else fileOf(name.take(2)).filesJson,
                    originalJson = e.optJSONObject("original")?.toString(),
                    // Sealed one past the version it was made from.
                    revision = if (edit) e.getLong("revision") - 1 else 0L,
                )
                w.crypto.encryptRoomMessage(w.room.id, listOf("usr_alice"), inner)
            }
            val steps = vector.getJSONArray("steps")
            for (n in 0 until steps.length()) {
                val step = steps.getJSONObject(n)
                val where = "${vector.getString("name")}, step $n"
                val name = step.getString("envelope")
                list.clear()
                list += template.copy(
                    id = step.getString("message"),
                    body = sealed.getValue(name),
                    originalBody = if (step.isNull("first")) null else sealed.getValue(step.getString("first")),
                    editedAtMs = if (shapes.getJSONObject(name).getString("type") == "edit") 1_700_000_100_000L + n else null,
                    attachmentIds = files[step.getString("message")]?.serverAttachmentIds.orEmpty(),
                )
                // Without a stored copy, so that only the version record and the indexes count.
                val m = ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage()).syncRoom(w.room.id).single()
                when (step.getString("result")) {
                    "shown" -> assertEquals(where, DecryptState.DECRYPTED to name, m.state to m.body)
                    "older" -> assertEquals(where, DecryptState.FAILED to MessageVersion.OLDER, m.state to m.errorReason)
                    "replay" -> assertEquals(where, DecryptState.FAILED to "This message is a replay of another message.", m.state to m.errorReason)
                    else -> fail(where)
                }
                when (step.optString("files")) {
                    "available" -> assertEquals(where, 1 to null, m.attachments().size to m.filesNote)
                    "not available" -> assertTrue(where, m.attachments().isEmpty() && m.filesNote != null)
                }
            }
        }
    }

    @Test
    fun anOlderVersionNeverTakesThePlaceOfANewerOne() {
        val w = WebEdit()
        val firstEdit = w.chatApi.getMessage(w.room.id, w.sent.id).body
        w.edit("edited twice", w.original())
        val secondEdit = w.chatApi.getMessage(w.room.id, w.sent.id).body
        val newest = w.synced()
        assertEquals("edited twice", newest.body)
        assertEquals(2L, newest.version.revision)

        for ((n, older) in listOf(firstEdit, w.first).withIndex()) {
            w.tamper { it.copy(body = older, editedAtMs = 1_800_000_000_000L + n) }
            assertEquals("edited twice", w.synced().body)
            val reads = w.chatApi.messageReads
            assertEquals("edited twice", w.synced().body)
            assertEquals("a refused version isn't loaded again", reads, w.chatApi.messageReads)
            assertEquals("edited twice", w.reopened().cachedMessages(w.room.id).single().body)
            // Also on a device that lost its stored messages, but not its keys.
            val m = ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage()).syncRoom(w.room.id).single()
            assertEquals(MessageVersion.OLDER, m.errorReason)
            assertEquals("", m.body)
        }
        w.tamper { it.copy(body = secondEdit) }
        assertEquals(
            "edited twice",
            ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage()).syncRoom(w.room.id).single().body,
        )
    }

    @Test
    fun aDamagedVersionLeavesNothingBehind() {
        val w = WebEdit()
        assertEquals("edited on the web", w.synced().body)
        val before = w.crypto.shownVersion(w.room.id, "usr_alice", w.sent.id)
        val good = w.chatApi.getMessage(w.room.id, w.sent.id)
        w.edit("damaged", """{"kind":"e5","ref":"short","files":1}""")
        assertEquals("This message is damaged.", w.synced().errorReason)
        assertEquals(before, w.crypto.shownVersion(w.room.id, "usr_alice", w.sent.id))
        // The version before it can still be read.
        w.tamper { good }
        assertEquals("edited on the web", ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage()).syncRoom(w.room.id).single().body)
    }

    @Test
    fun aVersionThatWaitedForItsKeyCountsLikeAnyOther() {
        val w = WebEdit()
        val edit = w.chatApi.getMessage(w.room.id, w.sent.id)
        val noKeys = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage(), publish = false)
        assertEquals(DecryptState.WAITING_FOR_KEY, ChatEngine("usr_alice", w.chatApi, noKeys, w.storage).syncRoom(w.room.id).single().state)
        // The key arrives, and a newer version was read before in another way.
        w.edit("edited twice", w.original())
        assertEquals(
            "edited twice",
            ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage()).syncRoom(w.room.id).single().body,
        )
        w.tamper { edit }
        val m = ChatEngine("usr_alice", w.chatApi, w.crypto, w.storage).syncRoom(w.room.id).single()
        assertEquals(MessageVersion.OLDER, m.errorReason)
        assertEquals("", m.body)
    }

    @Test
    fun aStoredTextOlderThanTheVersionShownIsReadAgain() {
        val w = WebEdit()
        val synced = w.synced()
        // As after a stop between the two stores, or stored by an earlier version of the app.
        val stale = { it: CachedMessage -> it.copy(body = "older words", version = MessageVersion.ORIGINAL) }
        val shown = w.reopened(change = stale).cachedMessages(w.room.id).single()
        assertEquals(MessageVersion.OLDER, shown.errorReason)
        assertEquals("", shown.body)

        val searching = w.reopened(change = stale)
        assertTrue(searching.searchOnDevice("older", 10).isEmpty())
        assertEquals("edited on the web", searching.searchOnDevice("edited", 10).single().message.body)
        // Also when only the newer text has the word.
        assertEquals("edited on the web", w.reopened(change = stale).searchOnDevice("web", 10).single().message.body)

        w.chatApi.getMessage(w.room.id, w.sent.id).let { newest ->
            w.tamper { it.copy(body = w.first) }
            val paging = w.reopened(change = stale)
            // The server has nothing newer: found neither.
            assertTrue(paging.searchOnDevice("older", 10).isEmpty())
            // The first page there is, and one before it.
            for (cursor in listOf(1L, newest.seq + 1L)) {
                val m = paging.loadOlderMessages(w.room.id, 20, cursor).messages.single()
                assertEquals(MessageVersion.OLDER, m.errorReason)
                assertEquals("", m.body)
            }
            w.tamper { newest }
        }

        val syncing = w.reopened(change = stale)
        val again = syncing.syncRoom(w.room.id).single()
        assertEquals("edited on the web", again.body)
        assertEquals(synced.version, again.version)
        assertEquals("edited on the web", syncing.cachedMessages(w.room.id).single().body)
    }

    @Test
    fun aRefusedVersionIsAskedForAgainLater() {
        val w = WebEdit()
        w.synced()
        val newest = w.chatApi.getMessage(w.room.id, w.sent.id)
        var now = 1_000_000L
        val engine = w.reopened({ now }) { it.copy(body = "older words", version = MessageVersion.ORIGINAL) }
        w.tamper { it.copy(body = w.first) }
        assertEquals(MessageVersion.OLDER, engine.syncRoom(w.room.id).single().errorReason)
        // The newest version comes with the same time.
        w.tamper { newest }
        assertEquals(MessageVersion.OLDER, engine.syncRoom(w.room.id).single().errorReason)
        now += ChatEngine.FILES_REFETCH_MS
        assertEquals("edited on the web", engine.syncRoom(w.room.id).single().body)
    }

    @Test
    fun aMessageKeptAsRefusedIsReadAgain() {
        val w = WebEdit()
        val newest = w.synced()
        // Only the refusal is stored, with the same time as the newest version or a later one.
        for (time in listOf(newest.editedAtMs!!, newest.editedAtMs!! + 60_000L)) {
            val refused = { it: CachedMessage ->
                it.copy(body = "", state = DecryptState.FAILED, errorReason = MessageVersion.OLDER, version = MessageVersion.ORIGINAL, editedAtMs = time)
            }
            assertEquals("edited on the web", w.reopened(change = refused).syncRoom(w.room.id).single().body)
            val found = w.reopened(change = refused).searchOnDevice("web", 10)
            assertEquals("edited on the web", found.single().message.body)
            assertFalse(found.incomplete)
        }
    }

    @Test
    fun aSearchSaysWhenMessagesAreStillToBeRead() {
        val w = WebEdit()
        w.synced()
        val ids = w.manyBehind()
        val engine = ChatEngine("usr_alice", w.chatApi, w.crypto, w.storage)
        // Twenty are read at a time; the last one has the word.
        engine.searchOnDevice("newer 21", 10).let {
            assertTrue(it.isEmpty())
            assertTrue(it.incomplete)
        }
        engine.searchOnDevice("newer 21", 10).let {
            assertEquals(ids.last(), it.single().message.id)
            assertFalse(it.incomplete)
        }
    }

    @Test
    fun messagesThatCannotBeReadDoNotHoldUpTheOthersInASearch() {
        val w = WebEdit()
        w.synced()
        val ids = w.manyBehind()
        val gone = ids.dropLast(1).toSet()
        var asked = 0
        val api = object : ChatServerClient by w.chatApi {
            override fun getMessage(roomId: String, messageId: String): WireMessage {
                asked++
                return if (messageId in gone) throw AuthApiException(404, "Not found") else w.chatApi.getMessage(roomId, messageId)
            }
        }
        var now = 1_000_000L
        val engine = ChatEngine("usr_alice", api, w.crypto, w.storage, clockMs = { now })
        assertTrue(engine.searchOnDevice("newer 21", 10).incomplete)
        engine.searchOnDevice("newer 21", 10).let {
            assertEquals(ids.last(), it.single().message.id)
            assertTrue(it.incomplete)
        }
        assertEquals(21, asked)
        // Pressing search again asks for none of them until a while later.
        assertTrue(engine.searchOnDevice("newer 21", 10).incomplete)
        assertEquals(21, asked)
        now += ChatEngine.FILES_REFETCH_MS
        engine.searchOnDevice("newer 21", 10)
        assertEquals(41, asked)
    }

    @Test
    fun aSearchWithoutAConnectionAsksOnlyOnce() {
        val w = WebEdit()
        w.synced()
        w.manyBehind()
        var asked = 0
        val offline = object : ChatServerClient by w.chatApi {
            override fun getMessage(roomId: String, messageId: String): WireMessage {
                asked++
                throw java.io.IOException("offline")
            }
        }
        val found = ChatEngine("usr_alice", offline, w.crypto, w.storage).searchOnDevice("newer 21", 10)
        assertTrue(found.isEmpty())
        assertTrue(found.incomplete)
        assertEquals(1, asked)
    }

    @Test
    fun aMessageLostInARestoreOfTheServerStays() {
        val w = WebEdit()
        val before = w.synced()
        val other = w.engine.sendTextMessage(w.room.id, "left out of the answer")
        val list = w.chatApi.messagesByRoom.getValue(w.room.id)
        val kept = list.single { it.id == w.sent.id }
        // The restored server has neither message. It says of one that it was lost, of the other nothing, and goes on at a much higher number.
        list.clear()
        w.chatApi.lostIds += w.sent.id
        val high = 1_800_000_000_000L
        list += kept.copy(
            id = "msg_after",
            seq = high,
            editedAtMs = null,
            originalBody = null,
            attachmentIds = emptyList(),
            body = w.crypto.encryptRoomMessage(w.room.id, listOf("usr_alice"), RoomMessageInner(w.room.id, "text", "after the restore")),
        )

        val synced = w.engine.syncRoom(w.room.id).associateBy { it.id }
        assertEquals(before.copy(lost = true), synced[w.sent.id])
        assertEquals("left out of the answer" to false, synced.getValue(other.id).let { it.body to it.lost })
        assertEquals("after the restore", synced.getValue("msg_after").body)
        val reads = w.chatApi.messageReads
        w.synced()
        assertEquals("the lost one isn't asked for", reads, w.chatApi.messageReads)

        // The mark is stored, and search still finds the message.
        val reopened = w.reopened()
        assertTrue(reopened.cachedMessages(w.room.id).single { it.id == w.sent.id }.lost)
        val hits = reopened.searchOnDevice("web", 10)
        assertEquals("edited on the web", hits.single().message.body)
        assertFalse(hits.incomplete)

        // A restore from a newer backup has it again.
        list.add(0, kept)
        assertEquals(before, w.synced())
    }

    @Test
    fun aMessageThatComesBackInAnOlderVersionIsNoLongerLost() {
        val w = WebEdit()
        w.synced()
        val older = w.chatApi.getMessage(w.room.id, w.sent.id)
        w.edit("newest words", w.original())
        val newest = w.synced()
        assertEquals("newest words", newest.body)
        val list = w.chatApi.messagesByRoom.getValue(w.room.id)
        list.clear()
        w.chatApi.lostIds += w.sent.id
        assertTrue(w.synced().lost)
        list += older
        // The search finds what the chat shows, before and after the mark is gone, and not the server's older words.
        fun found(words: String) = w.engine.searchOnDevice(words, 10).map { it.message.body }
        assertEquals(listOf("newest words"), found("newest"))
        repeat(3) { assertEquals(newest, w.synced()) }
        repeat(2) { assertEquals(listOf("newest words"), found("newest")) }
        assertEquals(emptyList<String>(), found("edited on the web"))
        // A text that is itself older than the one already shown is not found, also when the server has no newer one.
        val behind = w.reopened { it.copy(body = "words in between", version = MessageVersion.ORIGINAL) }
        assertEquals(emptyList<SearchHit>(), behind.searchOnDevice("between", 10).toList())
        w.reopened { newest }
        // Once somebody writes newer words, the old ones aren't found any more.
        w.tamper { it.copy(editedAtMs = newest.editedAtMs!! + 60_000L) }
        w.edit("latest words", w.original())
        assertEquals(emptyList<String>(), found("newest"))
        assertEquals(listOf("latest words"), found("latest"))
    }

    @Test
    fun aMessageThatComesBackWithoutItsFilesIsNoLongerLost() {
        val w = WebEdit()
        w.editUnnumbered("older words")
        val older = w.chatApi.getMessage(w.room.id, w.sent.id)
        w.editUnnumbered("newest words")
        w.tamper { it.copy(originalBody = null) }
        val list = w.chatApi.messagesByRoom.getValue(w.room.id)
        var now = 1_000_000L
        val engine = ChatEngine("usr_alice", w.chatApi, w.crypto, w.storage, clockMs = { now })
        fun synced() = engine.syncRoom(w.room.id).single().also { now += ChatEngine.FILES_REFETCH_MS }
        val newest = synced()
        assertEquals("newest words", newest.body)
        assertEquals(MessageVersion.ORIGINAL, newest.version)
        assertTrue(newest.filesIncomplete())
        list.clear()
        w.chatApi.lostIds += w.sent.id
        assertTrue(synced().lost)
        list += older
        synced().let {
            assertFalse(it.lost)
            assertEquals("newest words", it.body)
        }
        // The server's older text is looked at once and the files are asked for once, not at every sync.
        repeat(2) { assertEquals("newest words", engine.syncRoom(w.room.id).single().body) }
        val reads = w.chatApi.messageReads
        repeat(3) { assertEquals("newest words", engine.syncRoom(w.room.id).single().body) }
        assertEquals(reads, w.chatApi.messageReads)
        repeat(2) { assertEquals("newest words", engine.searchOnDevice("newest", 10).single().message.body) }
        assertEquals(emptyList<SearchHit>(), engine.searchOnDevice("older", 10).toList())
    }

    @Test
    fun aMessageThatWasNeverEditedIsNotLoadedAgain() {
        val w = WebEdit()
        val engine = ChatEngine("usr_alice", w.chatApi, w.crypto, InMemoryChatStorage())
        val plain = engine.sendTextMessage(w.room.id, "never edited")
        engine.syncRoom(w.room.id)
        val reads = w.chatApi.messageReads
        repeat(3) { assertTrue(engine.syncRoom(w.room.id).any { it.id == plain.id }) }
        assertEquals(1, engine.searchOnDevice("never edited", 10).size)
        assertEquals(reads, w.chatApi.messageReads)
    }

    /** Every answer that can still be on its way when the room list comes without the room. */
    @Test
    fun anAnswerForARoomThatIsGoneIsNotKept() {
        val calls = linkedMapOf<String, (ChatEngine, String, String) -> Unit>(
            "sync" to { e, room, _ -> assertEquals(RoomSyncPage(emptyList(), hasMore = false), e.syncRoomPage(room)) },
            "older page" to { e, room, _ -> assertEquals(RoomSyncPage(emptyList(), hasMore = false), e.loadOlderMessages(room, beforeSeq = 99L)) },
            "send" to { e, room, _ -> e.sendTextMessage(room, "words") },
            "send a file" to { e, room, _ -> e.sendEncryptedAttachment(room, "a.txt", "text/plain", "x".toByteArray()) },
            "edit" to { e, room, id -> e.editMessage(room, id, "changed words") },
            "search" to { e, _, _ -> e.searchOnDevice("secret", 10) },
        )
        for ((name, call) in calls) {
            val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage()).also { it.setupIdentity() }
            lateinit var engine: ChatEngine
            var leaveAt: String? = null
            val chatApi = object : FakeChatServer() {
                private fun <T> answer(kind: String, value: T): T {
                    if (leaveAt == kind) {
                        leaveAt = null
                        val left = LinkedHashMap(rooms)
                        rooms.clear()
                        engine.syncBootstrap()
                        rooms.putAll(left)
                    }
                    return value
                }
                override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int) =
                    answer("list", super.listMessages(roomId, beforeSeq, afterSeq, limit))
                override fun getMessage(roomId: String, messageId: String) = answer("get", super.getMessage(roomId, messageId))
                override fun sendMessage(
                    roomId: String,
                    ciphertextEnvelope: String,
                    replyToId: String?,
                    idempotencyKey: String?,
                    attachmentIds: List<String>,
                ) = answer("send", super.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds))
                override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long) =
                    answer("edit", super.editMessage(roomId, messageId, ciphertextEnvelope, expectedEditedAt))
            }
            val room = chatApi.createChannel("left")
            val storage = InMemoryChatStorage()
            engine = ChatEngine("usr_alice", chatApi, crypto, storage)
            engine.syncBootstrap()
            val sent = engine.sendTextMessage(room.id, "secret words")
            engine.syncRoom(room.id)
            if (name == "search") {
                // Edited elsewhere, so that the search loads it again.
                ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage()).editMessage(room.id, sent.id, "secret words 2")
            }
            // Something new for the answers to bring.
            ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage()).sendTextMessage(room.id, "newer words")
            leaveAt = when (name) {
                "sync", "older page" -> "list"
                "send", "send a file" -> "send"
                "edit" -> "edit"
                else -> "get"
            }
            call(engine, room.id, sent.id)
            assertNull("$name: the room list came meanwhile", leaveAt)
            val kept = storage.load()
            assertTrue(name, kept.messagesByRoom[room.id].isNullOrEmpty())
            assertNull(name, kept.syncedSeqByRoom[room.id])
            assertNull(name, kept.oldestSyncedSeqByRoom[room.id])
            assertTrue(name, engine.cachedMessages(room.id).isEmpty())
            // Back in the room, everything is there again.
            engine.syncBootstrap()
            assertTrue(name, engine.syncRoom(room.id).any { it.id == sent.id })
        }
    }

    @Test
    fun theFilesOfALostMessageAreNotAskedFor() {
        val w = WebEdit()
        w.tamper { it.copy(originalBody = null) }
        assertTrue(w.synced().filesIncomplete())
        w.chatApi.messagesByRoom.getValue(w.room.id).clear()
        w.chatApi.lostIds += w.sent.id
        var now = 1_000_000L
        val engine = w.reopened({ now })
        val reads = w.chatApi.messageReads
        repeat(3) {
            assertTrue(engine.syncRoom(w.room.id).single().lost)
            now += ChatEngine.FILES_REFETCH_MS
        }
        assertEquals(reads, w.chatApi.messageReads)
    }

    @Test
    fun aLostMessageWhoseNewestTextIsMissingIsNotAskedForInASearch() {
        val w = WebEdit()
        w.synced()
        w.chatApi.messagesByRoom.getValue(w.room.id).clear()
        w.chatApi.lostIds += w.sent.id
        val engine = w.reopened { it.copy(body = "older words", version = MessageVersion.ORIGINAL) }
        assertEquals(MessageVersion.OLDER, engine.syncRoom(w.room.id).single().errorReason)
        val reads = w.chatApi.messageReads
        assertFalse(engine.searchOnDevice("older", 10).incomplete)
        assertEquals(reads, w.chatApi.messageReads)
    }

    @Test
    fun aLostMessageCanStillBeDeletedOnThisPhone() {
        val w = WebEdit()
        w.synced()
        var status = 404
        val api = object : ChatServerClient by w.chatApi {
            override fun deleteMessage(roomId: String, messageId: String) = throw AuthApiException(status, "No")
        }
        val engine = ChatEngine("usr_alice", api, w.crypto, w.storage)
        fun delete() = runCatching { engine.deleteMessage(w.room.id, w.sent.id) }.isSuccess
        assertFalse("only a lost one", delete())
        w.chatApi.messagesByRoom.getValue(w.room.id).clear()
        w.chatApi.lostIds += w.sent.id
        engine.syncRoom(w.room.id)
        status = 503
        assertFalse("only when the server has no such message", delete())
        status = 404
        assertTrue(delete())
        assertEquals(DecryptState.DELETED, engine.syncRoom(w.room.id).single().state)
    }

    @Test
    fun aDamagedAnswerDoesNotEndTheReading() {
        val w = WebEdit()
        w.synced()
        val newest = w.chatApi.getMessage(w.room.id, w.sent.id)
        val later = newest.editedAtMs!! + 60_000L
        val unknownKey = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage()).also { it.setupIdentity() }
            .encryptRoomMessage(w.room.id, listOf("usr_alice"), RoomMessageInner(w.room.id, "edit", "?", messageId = w.sent.id, revision = 9L))
        // The right version comes back with the time of the one that doesn't open, or with its own.
        for (time in listOf(later, newest.editedAtMs)) {
            for ((search, damaged) in listOf(false to "damaged", true to "damaged", false to unknownKey, true to unknownKey)) {
                var now = 1_000_000L
                w.tamper { newest }
                val engine = w.reopened({ now }) {
                    it.copy(body = "", state = DecryptState.FAILED, errorReason = MessageVersion.OLDER, version = MessageVersion.ORIGINAL, editedAtMs = 1L)
                }
                w.tamper { it.copy(body = damaged, editedAtMs = later) }
                engine.syncRoom(w.room.id).single().let {
                    assertEquals(if (damaged == unknownKey) DecryptState.WAITING_FOR_KEY else DecryptState.FAILED, it.state)
                    assertEquals(later, it.editedAtMs)
                }
                w.tamper { newest.copy(editedAtMs = time) }
                now += ChatEngine.FILES_REFETCH_MS
                val text = if (search) {
                    engine.searchOnDevice("web", 10).single().message.body
                } else {
                    engine.syncRoom(w.room.id).single().body
                }
                assertEquals("edited on the web", text)
            }
        }
    }

    @Test
    fun aMessageServedInTheNameOfAnotherStillOpensInItsOwnPlace() {
        val keys = CryptoEngineInteropTest.FakeKeyServer()
        fun person(id: String) = CryptoEngine.open(id, keys.clientFor(id), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val alice = person("usr_alice")
        val bob = person("usr_bob")
        val chatApi = FakeChatServer()
        val engine = ChatEngine("usr_alice", chatApi, alice, InMemoryChatStorage())
        val room = chatApi.createChannel("both", memberIds = listOf("usr_bob"))
        val sent = engine.sendTextMessage(room.id, "from alice")
        val list = chatApi.messagesByRoom.getValue(room.id)
        val hers = list.single()
        val bobs = hers.copy(
            id = "msg_bob",
            seq = hers.seq + 1L,
            senderId = "usr_bob",
            senderName = "Bob",
            body = bob.encryptRoomMessage(room.id, listOf("usr_alice", "usr_bob"), RoomMessageInner(room.id, "text", "from bob")),
        )
        // Bob's message in the place of Alice's, to a sync and to an older page.
        list[0] = bobs.copy(id = hers.id, seq = hers.seq, editedAtMs = 1_800_000_000_000L)
        engine.syncRoom(room.id)
        engine.loadOlderMessages(room.id, limit = 50, beforeSeq = 100)
        assertEquals("from alice", engine.cachedMessages(room.id).single().body)

        list[0] = hers
        list += bobs
        val texts = engine.syncRoom(room.id).associate { it.id to it.body }
        assertEquals(mapOf(sent.id to "from alice", "msg_bob" to "from bob"), texts)
    }

    @Test
    fun aStoredNewerVersionStaysWhateverTimeTheServerNames() {
        val w = WebEdit()
        w.synced()
        // Stored here before, but this device's record doesn't know it.
        val engine = w.reopened { it.copy(body = "newer words", version = MessageVersion(5L, "00")) }
        w.tamper { it.copy(editedAtMs = 1_800_000_000_000L) }
        assertEquals("newer words", engine.syncRoom(w.room.id).single().body)
        assertEquals("newer words", engine.cachedMessages(w.room.id).single().body)
    }

    @Test
    fun anEditIsNumberedPastTheNewestVersionShown() {
        val w = WebEdit()
        w.edit("edited twice", w.original())
        assertEquals(2L, w.synced().version.revision)
        // Made from the first version, which has no number.
        val sealed = w.crypto.encryptRoomMessage(
            w.room.id,
            listOf("usr_alice"),
            RoomMessageInner(w.room.id, "edit", "edited again", messageId = w.sent.id, originalJson = w.original()),
        )
        w.tamper { it.copy(body = sealed, editedAtMs = 1_800_000_000_000L) }
        val m = w.synced()
        assertEquals("edited again", m.body)
        assertEquals(3L, m.version.revision)
    }

    @Test
    fun anEditNeverOverwritesOneMadeInTheMeantime() {
        val w = WebEdit()
        w.synced()
        w.edit("theirs", w.original())
        val theirs = w.chatApi.getMessage(w.room.id, w.sent.id)
        val conflict = assertThrows(EditConflictException::class.java) { w.engine.editMessage(w.room.id, w.sent.id, "mine") }
        assertEquals("theirs", conflict.current.body)
        assertEquals("theirs", w.engine.cachedMessages(w.room.id).single().body)
        assertEquals(theirs, w.chatApi.getMessage(w.room.id, w.sent.id))
        // Now that it was read, the edit is made from it.
        val mine = w.engine.editMessage(w.room.id, w.sent.id, "mine")
        assertEquals("mine", mine.body)
        assertEquals(3L, mine.version.revision)
        assertEquals("spec.pdf", mine.attachments().single().name)

        // The same words are already saved.
        w.edit("same words", w.original())
        val same = w.chatApi.getMessage(w.room.id, w.sent.id)
        assertEquals("same words", w.engine.editMessage(w.room.id, w.sent.id, " same words ").body)
        assertEquals(same, w.chatApi.getMessage(w.room.id, w.sent.id))
    }

    @Test
    fun whatTheAppSealsNamesItsFilesAsTheWebDoes() {
        val w = WebEdit()
        val text = w.engine.sendTextMessage(w.room.id, "hello")
        val textRef = w.chatApi.sentIdempotencyKeys.last()!!
        fun inner(id: String) = w.chatApi.getMessage(w.room.id, id).let {
            (w.crypto.decryptRoomMessage(SealedRoomMessage(id, w.room.id, "usr_alice", it.body)) as DecryptedMessageResult.Decrypted).inner
        }
        assertEquals("[]", inner(text.id).filesJson)
        assertEquals(textRef, inner(text.id).ref)

        w.engine.editMessage(w.room.id, text.id, "hello again")
        assertNull(inner(text.id).filesJson)
        assertEquals(Provenance.E5(textRef, 0), Provenance.parse(inner(text.id).originalJson))

        w.synced()
        w.engine.editMessage(w.room.id, w.sent.id, "edited in the app")
        assertNull("an edit never carries file keys", inner(w.sent.id).filesJson)
        assertEquals(1, (Provenance.parse(inner(w.sent.id).originalJson) as Provenance.E5).files)
    }

    @Test
    fun syncRoomPageClearsCachedUnreadCountAfterMarkRead() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("unread-clear")

        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        writer.sendTextMessage(room.id, "hello unread")
        // Simulate server bootstrap reporting 1 unread message at seq 1.
        chatApi.rooms[room.id] = chatApi.rooms.getValue(room.id).copy(lastSeq = 1L, lastReadSeq = 0L, unreadCount = 1)

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        assertEquals(1, reader.cachedRooms().single { it.id == room.id }.unreadCount)

        reader.syncRoomPage(room.id)
        val updatedRoom = reader.cachedRooms().single { it.id == room.id }
        assertEquals(0, updatedRoom.unreadCount)
        assertEquals(1L, updatedRoom.lastReadSeq)
    }

    @Test
    fun syncRoomPageRetriesFailedMarkReadOnSubsequentSync() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("unread-retry")

        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        writer.sendTextMessage(room.id, "hello transient failure")
        chatApi.rooms[room.id] = chatApi.rooms.getValue(room.id).copy(lastSeq = 1L, lastReadSeq = 0L, unreadCount = 1)
        chatApi.markReadFailuresRemaining = 1

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        assertEquals(1, reader.cachedRooms().single { it.id == room.id }.unreadCount)

        // First sync fetches seq 1 and advances syncedSeqByRoom, but markRead fails transiently.
        reader.syncRoomPage(room.id)
        val afterFailure = reader.cachedRooms().single { it.id == room.id }
        assertEquals(1, afterFailure.unreadCount)
        assertEquals(0L, afterFailure.lastReadSeq)
        assertEquals(1, chatApi.markReadCalls.size)

        // Second sync receives no new messages, yet retries markRead(seq=1) and clears unreadCount.
        reader.syncRoomPage(room.id)
        val afterRetry = reader.cachedRooms().single { it.id == room.id }
        assertEquals(0, afterRetry.unreadCount)
        assertEquals(1L, afterRetry.lastReadSeq)
        assertEquals(2, chatApi.markReadCalls.size)
        assertEquals(room.id to 1L, chatApi.markReadCalls.last())

        // Third sync with no new messages and unread already cleared does not repeat markRead.
        reader.syncRoomPage(room.id)
        assertEquals(2, chatApi.markReadCalls.size)
    }

    @Test
    fun sendEncryptedAttachmentRejectsPayloadsExceedingInMemoryUploadCap() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("cap")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val oversized = ByteArray(ChatEngine.MAX_IN_MEMORY_ATTACHMENT_BYTES + 1)
        assertThrows(IllegalArgumentException::class.java) {
            engine.sendEncryptedAttachment(
                roomId = room.id,
                filename = "huge.bin",
                mimeType = "application/octet-stream",
                plaintextBytes = oversized,
            )
        }
        assertTrue(chatApi.attachments.isEmpty())
    }

    @Test
    fun downloadAndDecryptAttachmentRejectsPayloadsExceedingInMemoryDownloadCapBeforeFetching() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val downloads = AtomicInteger(0)
        val chatApi = object : FakeChatServer() {
            override fun downloadAttachment(attachmentId: String, maxBytes: Int): ByteArray {
                downloads.incrementAndGet()
                return super.downloadAttachment(attachmentId, maxBytes)
            }
        }
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val oversizedPlaintext = ChatEngine.MAX_IN_MEMORY_ATTACHMENT_BYTES + 1
        val oversizedDescriptor = org.kysecurity.messages.core.crypto.FileAttachmentDescriptor(
            blob = org.kysecurity.messages.core.crypto.SealedBlobDescriptor(
                attachmentId = "att_huge",
                keyBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                noncePrefixBase64 = "AAAAAAAAAA==",
                chunkSize = org.kysecurity.messages.core.crypto.AttachmentCipher.DEFAULT_CHUNK_SIZE,
                sha256Hex = "0".repeat(64),
                ciphertextSize = org.kysecurity.messages.core.crypto.AttachmentCipher.ciphertextSize(oversizedPlaintext),
                plaintextSize = oversizedPlaintext,
            ),
            name = "huge.bin",
            mimeType = "application/octet-stream",
        )
        assertFalse(ChatEngine.isWithinInMemoryAttachmentLimit(oversizedDescriptor))
        assertThrows(IllegalArgumentException::class.java) {
            engine.downloadAndDecryptAttachment(oversizedDescriptor)
        }
        assertEquals(0, downloads.get())
    }

    @Test
    fun loadOlderMessagesUsesOldestSyncedBoundaryWhenLocalSendPrecededFirstSync() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("history-boundary")

        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        // Local client sends seq 1 before ever syncing the room.
        local.sendTextMessage(room.id, "local-1")
        // Remote peer sends seqs 2..10 while local has not yet synced.
        for (i in 2..10) {
            remote.sendTextMessage(room.id, "remote-$i")
        }

        // First sync with page size 4 fetches latest 4 messages (7..10) alongside cached seq 1.
        val first = local.syncRoomPage(room.id, limit = 4)
        assertTrue(first.hasMore)
        assertEquals(listOf(1L, 7L, 8L, 9L, 10L), first.messages.map { it.seq })

        // loadOlderMessages must paginate from oldest synced seq (7), NOT min cached seq (1).
        val older1 = local.loadOlderMessages(room.id, limit = 4)
        assertTrue(older1.hasMore)
        assertEquals(listOf(1L, 3L, 4L, 5L, 6L, 7L, 8L, 9L, 10L), older1.messages.map { it.seq })

        val older2 = local.loadOlderMessages(room.id, limit = 4)
        assertFalse(older2.hasMore)
        assertEquals((1L..10L).toList(), older2.messages.map { it.seq })
    }

    @Test
    fun syncRoomPageBoundsMarkReadToContiguousSyncedSeqWhenCatchupHitsPageCap() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("bounded-read")

        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        // Establish initial syncedSeq = 1.
        remote.sendTextMessage(room.id, "msg-1")
        local.syncBootstrap()
        local.syncRoomPage(room.id, limit = 2)
        assertEquals(1L, chatApi.markReadCalls.last().second)

        // 45 incoming messages (seqs 2..46) exceed MAX_CATCHUP_PAGES (20) * limit (2) = 40.
        for (i in 2..46) {
            remote.sendTextMessage(room.id, "msg-$i")
        }
        // Local client also sends seq 47, which is cached locally past the unsynced gap.
        local.sendTextMessage(room.id, "local-47")
        chatApi.rooms[room.id] = chatApi.rooms.getValue(room.id).copy(lastSeq = 47L, lastReadSeq = 1L, unreadCount = 46)
        local.syncBootstrap()

        // First catch-up fetches seqs 2..41 (40 messages); markRead must stop at 41, never 47.
        local.syncRoomPage(room.id, limit = 2)
        assertEquals(41L, chatApi.markReadCalls.last().second)
        val midRoom = local.cachedRooms().single { it.id == room.id }
        assertEquals(41L, midRoom.lastReadSeq)
        assertTrue(midRoom.unreadCount > 0)

        // Next sync fetches remaining seqs 42..47 and advances markRead to 47.
        local.syncRoomPage(room.id, limit = 2)
        assertEquals(47L, chatApi.markReadCalls.last().second)
        val finalRoom = local.cachedRooms().single { it.id == room.id }
        assertEquals(47L, finalRoom.lastReadSeq)
        assertEquals(0, finalRoom.unreadCount)
    }

    @Test
    fun syncRoomPageDoesNotResurrectMessageDeletedConcurrentlyBeforeMerge() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val fetchedLatch = CountDownLatch(1)
        val releaseMergeLatch = CountDownLatch(1)
        var pauseNextSync = false
        val chatApi = object : FakeChatServer() {
            override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int): MessagePage {
                val page = super.listMessages(roomId, beforeSeq, afterSeq, limit)
                if (pauseNextSync) {
                    pauseNextSync = false
                    fetchedLatch.countDown()
                    assertTrue("Timed out waiting for concurrent delete", releaseMergeLatch.await(5, TimeUnit.SECONDS))
                }
                return page
            }
        }
        val room = chatApi.createChannel("concurrent-delete")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val msg = engine.sendTextMessage(room.id, "ephemeral secret")
        // Pause the first sync right after listMessages returns the pre-delete wire message.
        pauseNextSync = true
        val executor = Executors.newSingleThreadExecutor()
        try {
            val syncFuture = executor.submit<RoomSyncPage> { engine.syncRoomPage(room.id) }
            assertTrue("Sync did not reach fetch pause", fetchedLatch.await(5, TimeUnit.SECONDS))

            // Delete the message concurrently before syncRoomPage acquires cacheLock to commit.
            engine.deleteMessage(room.id, msg.id)
            releaseMergeLatch.countDown()

            val page = syncFuture.get(5, TimeUnit.SECONDS)
            val afterSync = page.messages.single { it.id == msg.id }
            assertEquals(DecryptState.DELETED, afterSync.state)
            assertEquals("", afterSync.body)
            val cached = engine.cachedMessages(room.id).single { it.id == msg.id }
            assertEquals(DecryptState.DELETED, cached.state)
            assertEquals("", cached.body)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun syncBootstrapDoesNotEvictRoomCreatedConcurrently() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val fetchedLatch = CountDownLatch(1)
        val releaseBootstrapLatch = CountDownLatch(1)
        var pauseNextBootstrap = false
        val chatApi = object : FakeChatServer() {
            override fun bootstrap(): BootstrapPayload {
                val payload = super.bootstrap()
                if (pauseNextBootstrap) {
                    pauseNextBootstrap = false
                    fetchedLatch.countDown()
                    assertTrue("Timed out waiting for concurrent createChannel", releaseBootstrapLatch.await(5, TimeUnit.SECONDS))
                }
                return payload
            }
        }
        val existingRoom = chatApi.createChannel("general")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        pauseNextBootstrap = true
        val executor = Executors.newSingleThreadExecutor()
        try {
            val bootFuture = executor.submit<List<RoomSummary>> { engine.syncBootstrap() }
            assertTrue("Bootstrap did not reach fetch pause", fetchedLatch.await(5, TimeUnit.SECONDS))

            // Create a new channel and send a message while the older bootstrap response is in flight.
            val created = engine.createChannel("brand-new")
            val sent = engine.sendTextMessage(created.id, "first message")
            releaseBootstrapLatch.countDown()

            val returnedRooms = bootFuture.get(5, TimeUnit.SECONDS)
            assertTrue(returnedRooms.any { it.id == existingRoom.id })
            assertTrue(returnedRooms.any { it.id == created.id })
            assertTrue(engine.cachedRooms().any { it.id == created.id })
            assertEquals(listOf(sent.id), engine.cachedMessages(created.id).map { it.id })
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun syncBootstrapRejectsStaleOverlappingResponseAfterNewerBootstrapCommits() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val firstBootstrapFetched = CountDownLatch(1)
        val releaseFirstBootstrap = CountDownLatch(1)
        val bootstrapCallCount = AtomicInteger(0)
        val chatApi = object : FakeChatServer() {
            override fun bootstrap(): BootstrapPayload {
                val callNum = bootstrapCallCount.incrementAndGet()
                val payload = super.bootstrap()
                if (callNum == 1) {
                    firstBootstrapFetched.countDown()
                    assertTrue("Timed out waiting for second bootstrap", releaseFirstBootstrap.await(5, TimeUnit.SECONDS))
                }
                return payload
            }
        }
        val existingRoom = chatApi.createChannel("general")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val executor = Executors.newSingleThreadExecutor()
        try {
            // Start bootstrap #1 before the new channel exists.
            val staleFuture = executor.submit<List<RoomSummary>> { engine.syncBootstrap() }
            assertTrue(firstBootstrapFetched.await(5, TimeUnit.SECONDS))

            // Create channel + message, then run bootstrap #2 to completion (clearing localRoomCreations).
            val created = engine.createChannel("new-room")
            val sent = engine.sendTextMessage(created.id, "keep me")
            engine.syncBootstrap()

            // Release stale bootstrap #1; it must be rejected instead of evicting new-room.
            releaseFirstBootstrap.countDown()
            val staleResult = staleFuture.get(5, TimeUnit.SECONDS)
            assertTrue(staleResult.any { it.id == existingRoom.id })
            assertTrue(staleResult.any { it.id == created.id })
            assertTrue(engine.cachedRooms().any { it.id == created.id })
            assertEquals(listOf(sent.id), engine.cachedMessages(created.id).map { it.id })
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun syncRoomPageBoundsReconciliationBatchSizeAndRotatesOlderHistory() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val stateBatches = ArrayList<List<String>>()
        val chatApi = object : FakeChatServer() {
            override fun messageStates(roomByMessageId: Map<String, String>): List<MessageFreshness> {
                stateBatches += roomByMessageId.keys.toList()
                return super.messageStates(roomByMessageId)
            }
        }
        val room = chatApi.createChannel("large-history")
        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        val local = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        // Populate 140 messages (> MAX_RECONCILE_PER_SYNC = 100) and load all into local cache.
        val allMsgs = (1..140).map { i -> remote.sendTextMessage(room.id, "msg-$i") }
        local.syncRoomPage(room.id, limit = 50)
        local.loadOlderMessages(room.id, limit = 50)
        local.loadOlderMessages(room.id, limit = 50)
        assertEquals(140, local.cachedMessages(room.id).size)

        // Delete the very oldest message (msg-1) remotely and clear recorded state batches.
        remote.deleteMessage(room.id, allMsgs.first().id)
        stateBatches.clear()

        // First sync reconciles at most MAX_RECONCILE_PER_SYNC (100) IDs: 50 newest + 50 older.
        local.syncRoomPage(room.id, limit = 50)
        assertEquals(1, stateBatches.size)
        assertEquals(ChatEngine.MAX_RECONCILE_PER_SYNC, stateBatches.single().size)

        // Second sync rotates through the remaining older slice and reconciles msg-1 as DELETED.
        local.syncRoomPage(room.id, limit = 50)
        assertEquals(2, stateBatches.size)
        assertEquals(ChatEngine.MAX_RECONCILE_PER_SYNC, stateBatches[1].size)
        assertEquals(DecryptState.DELETED, local.cachedMessages(room.id).first { it.id == allMsgs.first().id }.state)
    }

    @Test
    fun closedEngineDoesNotWriteOverNewEngineSharingAccountStorageLock() {
        val keyServer = StubKeyServer()
        val cryptoStorage = InMemoryCryptoStorage()
        val cryptoLock = java.util.concurrent.locks.ReentrantLock()
        val oldCrypto = CryptoEngine.open("usr_alice", keyServer, cryptoStorage, publish = true, storageLock = cryptoLock)
        oldCrypto.setupIdentity()
        val sendStarted = CountDownLatch(1)
        val releaseSend = CountDownLatch(1)
        val sharedStorage = InMemoryChatStorage()
        val sharedLock = java.util.concurrent.locks.ReentrantLock()
        val chatApi = object : FakeChatServer() {
            var pauseFirstSend = true
            override fun sendMessage(
                roomId: String,
                ciphertextEnvelope: String,
                replyToId: String?,
                idempotencyKey: String?,
                attachmentIds: List<String>,
            ): WireMessage {
                val wire = super.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds)
                if (pauseFirstSend) {
                    pauseFirstSend = false
                    sendStarted.countDown()
                    assertTrue(releaseSend.await(5, TimeUnit.SECONDS))
                }
                return wire
            }
        }
        val room = chatApi.createChannel("teardown-race")
        val oldEngine = ChatEngine("usr_alice", chatApi, oldCrypto, sharedStorage, sharedLock)
        oldEngine.syncBootstrap()

        val executor = Executors.newSingleThreadExecutor()
        try {
            val inFlightSend = executor.submit<CachedMessage> {
                oldEngine.sendTextMessage(room.id, "from old engine")
            }
            assertTrue(sendStarted.await(5, TimeUnit.SECONDS))

            // Simulate sign-out tearing down oldEngine and sign-in creating newEngine for the same account.
            oldEngine.close()
            val newCrypto = CryptoEngine.open("usr_alice", keyServer, cryptoStorage, publish = false, storageLock = cryptoLock)
            val newEngine = ChatEngine("usr_alice", chatApi, newCrypto, sharedStorage, sharedLock)
            val newMsg = newEngine.sendTextMessage(room.id, "from new engine")

            // Release the old engine's blocked HTTP send; its closed fence must prevent cache writes.
            releaseSend.countDown()
            runCatching { inFlightSend.get(5, TimeUnit.SECONDS) }

            val cachedIds = newEngine.cachedMessages(room.id).map { it.id }
            assertEquals(listOf(newMsg.id), cachedIds)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun syncBootstrapAndSyncRoomPageSkipStorageReadsAndWritesWhenUnchanged() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("idle-poll")
        val remote = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        remote.sendTextMessage(room.id, "hello steady state")

        val delegate = InMemoryChatStorage()
        val loads = AtomicInteger(0)
        val saves = AtomicInteger(0)
        val countingStorage = object : ChatStorage {
            override fun load(): ChatSnapshot {
                loads.incrementAndGet()
                return delegate.load()
            }
            override fun save(snapshot: ChatSnapshot) {
                saves.incrementAndGet()
                delegate.save(snapshot)
            }
            override fun clear() = delegate.clear()
        }

        val engine = ChatEngine("usr_alice", chatApi, crypto, countingStorage)
        // Initial bootstrap + room sync populate the cache and persist once per actual change.
        engine.syncBootstrap()
        engine.syncRoomPage(room.id)
        val loadsAfterInitial = loads.get()
        val savesAfterInitial = saves.get()
        assertEquals(1, loadsAfterInitial)
        assertTrue(savesAfterInitial >= 1)

        // Repeated foreground polls with no new server changes perform zero disk reloads or saves.
        repeat(5) {
            engine.syncBootstrap()
            engine.syncRoomPage(room.id)
        }
        assertEquals(loadsAfterInitial, loads.get())
        assertEquals(savesAfterInitial, saves.get())
    }

    @Test
    fun retiredCryptoEngineDelayedPublishKeysDoesNotOverwriteNewerRatchetOrDeviceListEpoch() {
        val sharedStorage = InMemoryCryptoStorage()
        val sharedCryptoLock = java.util.concurrent.locks.ReentrantLock()
        val uploadEntered = CountDownLatch(1)
        val releaseUpload = CountDownLatch(1)
        val keyServer = object : StubKeyServer() {
            var pauseNextUpload = false
            override fun uploadKeys(request: KeyUploadRequest): KeyUploadResponse {
                if (pauseNextUpload) {
                    pauseNextUpload = false
                    uploadEntered.countDown()
                    assertTrue(releaseUpload.await(5, TimeUnit.SECONDS))
                }
                return super.uploadKeys(request)
            }
        }

        // Open initial crypto engine, publish keys, and establish verified identity.
        val oldCrypto = CryptoEngine.open(
            userId = "usr_alice",
            server = keyServer,
            storage = sharedStorage,
            publish = true,
            storageLock = sharedCryptoLock,
        )
        oldCrypto.setupIdentity()

        // Start a slow publishKeys() on oldCrypto and pause inside server.uploadKeys().
        keyServer.pauseNextUpload = true
        val executor = Executors.newSingleThreadExecutor()
        try {
            val delayedPublish = executor.submit<Throwable?> {
                try {
                    oldCrypto.publishKeys()
                    null
                } catch (t: Throwable) {
                    t
                }
            }
            assertTrue("publishKeys did not reach upload pause", uploadEntered.await(5, TimeUnit.SECONDS))

            // Simulate sign-out retiring oldCrypto and same-account sign-in opening newCrypto.
            oldCrypto.close()
            val newCrypto = CryptoEngine.open(
                userId = "usr_alice",
                server = keyServer,
                storage = sharedStorage,
                publish = false,
                storageLock = sharedCryptoLock,
            )

            // Advance persisted ratchet state & device-list high-water mark via newCrypto.
            val chatApi = FakeChatServer()
            val room = chatApi.createChannel("crypto-fence")
            val newChat = ChatEngine("usr_alice", chatApi, newCrypto, InMemoryChatStorage())
            val msg1 = newChat.sendTextMessage(room.id, "ratchet-step-1")
            val msg2 = newChat.sendTextMessage(room.id, "ratchet-step-2")
            // The background key backup saves too: let it finish before the store is changed by hand.
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (sharedStorage.load().backupQueue.isNotEmpty() && System.nanoTime() < end) Thread.sleep(5)
            assertTrue(sharedStorage.load().backupQueue.isEmpty())
            val snapBeforeDelayed = sharedStorage.load()
            val outboundBefore = snapBeforeDelayed.outboundSessions[room.id]
            assertNotNull(outboundBefore)
            // Bump persisted device-list epoch to simulate a newer revocation epoch on newCrypto.
            val elevatedEpoch = 42L
            val highWaterKey = snapBeforeDelayed.trustState.listMarks.keys.firstOrNull()
                ?: "tenant_test\nusr_alice"
            val elevatedMark = org.kysecurity.messages.core.crypto.ListHighWaterMark(
                epoch = elevatedEpoch,
                digest = "a".repeat(64),
                forked = false,
            )
            snapBeforeDelayed.trustState.listMarks[highWaterKey] = elevatedMark
            snapBeforeDelayed.trustState.pinnedMasters["usr_bob"] = "b".repeat(64)
            sharedStorage.save(snapBeforeDelayed)

            // Release oldCrypto's delayed uploadKeys(); its closed fence must abort before saving.
            releaseUpload.countDown()
            val err = delayedPublish.get(5, TimeUnit.SECONDS)
            assertTrue("Expected closed fence exception, got $err", err is IllegalStateException)

            // Persisted outbound ratchet, contact pins, and device-list high-water mark must remain intact.
            val snapAfter = sharedStorage.load()
            assertEquals(elevatedMark, snapAfter.trustState.listMarks[highWaterKey])
            assertEquals("b".repeat(64), snapAfter.trustState.pinnedMasters["usr_bob"])
            assertEquals(outboundBefore, snapAfter.outboundSessions[room.id])
            assertEquals("ratchet-step-1", msg1.body)
            assertEquals("ratchet-step-2", msg2.body)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun dmMembershipMismatchBlocksTextAttachmentAndEditBeforeKeyDistribution() {
        // The key backup checks this device's own identity in the background: only other people's keys count.
        val queriedUsers = CopyOnWriteArrayList<String>()
        val keyServer = object : StubKeyServer() {
            override fun queryKeys(userIds: List<String>): KeyQueryBatch {
                queriedUsers += userIds - "usr_alice"
                return super.queryKeys(userIds)
            }
        }
        val crypto = CryptoEngine.open("usr_alice", keyServer, InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val storage = InMemoryChatStorage()
        val engine = ChatEngine("usr_alice", chatApi, crypto, storage)

        // Start a DM bound to usr_bob and send one legitimate message while membership matches.
        val dm = engine.startDm("usr_bob")
        val inner = RoomMessageInner(dm.id, "text", "legit dm message", ref = "ref_legit_1", filesJson = "[]")
        val original = chatApi.sendMessage(dm.id, crypto.encryptRoomMessage(dm.id, listOf("usr_alice"), inner), null, "ref_legit_1", emptyList())
        engine.syncRoom(dm.id)

        // Server omits the DM during bootstrap, then re-adds the same room ID; the established
        // DM peer binding must survive both bootstrap omission and engine reopening.
        val savedDm = chatApi.rooms.remove(dm.id)!!
        engine.syncBootstrap()
        assertTrue(engine.cachedRooms().none { it.id == dm.id })
        chatApi.rooms[dm.id] = savedDm
        val reopenedEngine = ChatEngine("usr_alice", chatApi, crypto, storage)

        // Compromised server tries three membership attacks: extra member, swapped peer, and kind downgrade.
        val attacks: List<Pair<String, () -> Unit>> = listOf(
            "injected-extra-member" to {
                chatApi.rooms[dm.id] = chatApi.rooms.getValue(dm.id).copy(kind = "dm")
                chatApi.roomMembers[dm.id] = listOf("usr_alice", "usr_bob", "usr_mallory")
            },
            "swapped-peer" to {
                chatApi.rooms[dm.id] = chatApi.rooms.getValue(dm.id).copy(kind = "dm")
                chatApi.roomMembers[dm.id] = listOf("usr_alice", "usr_mallory")
            },
            "downgraded-to-channel" to {
                chatApi.rooms[dm.id] = chatApi.rooms.getValue(dm.id).copy(kind = "channel")
                chatApi.roomMembers[dm.id] = listOf("usr_alice", "usr_bob", "usr_mallory")
            },
        )
        for ((label, tamper) in attacks) {
            tamper()
            queriedUsers.clear()
            chatApi.attachments.clear()

            assertThrows("Text send must fail for $label", IllegalStateException::class.java) {
                reopenedEngine.sendTextMessage(dm.id, "should not distribute keys")
            }
            assertThrows("Attachment send must fail for $label", IllegalStateException::class.java) {
                reopenedEngine.sendEncryptedAttachment(dm.id, "secret.txt", "text/plain", "secret".toByteArray())
            }
            assertThrows("Edit must fail for $label", IllegalStateException::class.java) {
                reopenedEngine.editMessage(dm.id, original.id, "edited text")
            }
            assertTrue("No key queries allowed before DM membership check for $label", queriedUsers.isEmpty())
            assertTrue("No attachment upload allowed before DM membership check for $label", chatApi.attachments.isEmpty())
        }
    }

    @Test
    fun sendTextMessageAndAttachmentReuseCallerIdempotencyKeyAcrossRetries() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("idempotency")
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        engine.sendTextMessage(room.id, "retryable text", idempotencyKey = "ref-text-1")
        engine.sendTextMessage(room.id, "retryable text", idempotencyKey = "ref-text-1")
        engine.sendEncryptedAttachment(
            roomId = room.id,
            filename = "doc.txt",
            mimeType = "text/plain",
            plaintextBytes = "abc".toByteArray(),
            idempotencyKey = "ref-att-1",
        )
        engine.sendEncryptedAttachment(
            roomId = room.id,
            filename = "doc.txt",
            mimeType = "text/plain",
            plaintextBytes = "abc".toByteArray(),
            idempotencyKey = "ref-att-1",
        )
        assertEquals(listOf("ref-text-1", "ref-text-1", "ref-att-1", "ref-att-1"), chatApi.sentIdempotencyKeys)
    }

    @Test
    fun concurrentInitialRoomSyncsSerializeWithoutCreatingHistoryGap() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val baseApi = FakeChatServer()
        val room = baseApi.createChannel("concurrent-init-sync")
        val writer = ChatEngine("usr_alice", baseApi, crypto, InMemoryChatStorage())

        // Seed messages 1..3 before the first sync starts.
        for (i in 1..3) {
            writer.sendTextMessage(room.id, "msg-$i")
        }

        val firstFetchEntered = CountDownLatch(1)
        val allowFirstFetchToReturn = CountDownLatch(1)
        val listCalls = AtomicInteger(0)
        val gatingApi = object : ChatServerClient by baseApi {
            override fun listMessages(
                roomId: String,
                beforeSeq: Long,
                afterSeq: Long,
                limit: Int,
            ): MessagePage {
                val callNum = listCalls.incrementAndGet()
                val page = baseApi.listMessages(roomId, beforeSeq, afterSeq, limit)
                if (callNum == 1) {
                    firstFetchEntered.countDown()
                    assertTrue(allowFirstFetchToReturn.await(5, TimeUnit.SECONDS))
                }
                return page
            }
        }

        val reader = ChatEngine("usr_alice", gatingApi, crypto, InMemoryChatStorage())
        val pool = Executors.newFixedThreadPool(2)
        try {
            val firstFuture = pool.submit<RoomSyncPage> { reader.syncRoomPage(room.id, limit = 3) }
            assertTrue(firstFetchEntered.await(5, TimeUnit.SECONDS))

            // Burst of messages 4..9 arrives while the first initial sync is in flight.
            for (i in 4..9) {
                writer.sendTextMessage(room.id, "msg-$i")
            }

            // A second concurrent initial sync starts while the first is still running.
            val secondFuture = pool.submit<RoomSyncPage> { reader.syncRoomPage(room.id, limit = 3) }
            Thread.sleep(60)
            allowFirstFetchToReturn.countDown()

            firstFuture.get(5, TimeUnit.SECONDS)
            val secondResult = secondFuture.get(5, TimeUnit.SECONDS)

            // Serializing per-room sync means the first sync commits 1..3 and the second runs
            // afterSeq=3 to fetch 4..9 contiguously, leaving zero history gap.
            assertEquals((1L..9L).toList(), secondResult.messages.map { it.seq })
            assertEquals((1L..9L).toList(), reader.cachedMessages(room.id).map { it.seq })
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun searchPrunePreventsStaleInFlightFetchFromResurrectingDeletedOrPurgedMessage() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val baseApi = FakeChatServer()
        val room = baseApi.createChannel("search-resurrection")
        val writer = ChatEngine("usr_alice", baseApi, crypto, InMemoryChatStorage())

        val deletedMsg = writer.sendTextMessage(room.id, "deleted secret needle")
        val omittedMsg = writer.sendTextMessage(room.id, "omitted secret needle")
        val keptMsg = writer.sendTextMessage(room.id, "kept latest message")

        // Seed reader with seq 1..3 cached, then test both deleted and omitted messages against a
        // stale concurrent fetch that captured pre-deletion wire payloads before pruning finished.
        val staleLoadEntered = CountDownLatch(1)
        val allowStaleLoadCommit = CountDownLatch(1)
        val gatingApi = object : ChatServerClient by baseApi {
            override fun listMessages(
                roomId: String,
                beforeSeq: Long,
                afterSeq: Long,
                limit: Int,
            ): MessagePage {
                val page = baseApi.listMessages(roomId, beforeSeq, afterSeq, limit)
                if (beforeSeq > 0L) {
                    staleLoadEntered.countDown()
                    assertTrue(allowStaleLoadCommit.await(5, TimeUnit.SECONDS))
                }
                return page
            }
        }

        val reader = ChatEngine("usr_alice", gatingApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        reader.syncRoomPage(room.id, limit = 10)
        assertEquals(2, reader.searchOnDevice("secret needle").size)

        val pool = Executors.newSingleThreadExecutor()
        try {
            // Start an explicit older-page fetch that captures seq 1..2 BEFORE the deletion.
            val staleFuture = pool.submit<RoomSyncPage> {
                reader.loadOlderMessages(room.id, limit = 10, beforeSeq = keptMsg.seq)
            }
            assertTrue(staleLoadEntered.await(5, TimeUnit.SECONDS))

            // Server now marks deletedMsg deleted and says nothing of omittedMsg any more.
            baseApi.deleteMessage(room.id, deletedMsg.id)
            baseApi.messagesByRoom[room.id]?.removeIf { it.id == omittedMsg.id }

            // Search pruning runs while the stale fetch is paused before committing its cache write.
            assertTrue(reader.searchOnDevice("secret needle").isEmpty())

            // Now let the stale pre-deletion fetch commit.
            allowStaleLoadCommit.countDown()
            staleFuture.get(5, TimeUnit.SECONDS)

            val byId = reader.cachedMessages(room.id).associateBy { it.id }
            assertEquals(DecryptState.DELETED, byId.getValue(deletedMsg.id).state)
            assertEquals("", byId.getValue(deletedMsg.id).body)
            // Search doesn't show it, but nobody said that it was deleted.
            assertEquals("omitted secret needle", byId.getValue(omittedMsg.id).body)
            assertEquals(DecryptState.DECRYPTED, byId.getValue(keptMsg.id).state)
            assertTrue(reader.searchOnDevice("secret needle").isEmpty())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun metadataAndSingleRoomUpdatesUseTargetedStorageSavesWithoutFullSerialization() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val roomA = chatApi.createChannel("targeted-a")
        val roomB = chatApi.createChannel("targeted-b")

        val fullSaves = AtomicInteger(0)
        val metadataSaves = AtomicInteger(0)
        val roomSaves = ArrayList<Set<String>>()
        val backing = InMemoryChatStorage()
        val trackingStorage = object : ChatStorage {
            override fun load(): ChatSnapshot = backing.load()

            override fun save(snapshot: ChatSnapshot) {
                fullSaves.incrementAndGet()
                backing.save(snapshot)
            }

            override fun saveMetadata(snapshot: ChatSnapshot) {
                metadataSaves.incrementAndGet()
                backing.save(snapshot)
            }

            override fun saveRooms(snapshot: ChatSnapshot, dirtyRoomIds: Set<String>) {
                roomSaves += dirtyRoomIds
                backing.save(snapshot)
            }

            override fun clear() = backing.clear()
        }

        val engine = ChatEngine("usr_alice", chatApi, crypto, trackingStorage)
        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        // Metadata-only bootstrap refresh uses saveMetadata, never touching per-room history.
        engine.syncBootstrap()
        assertEquals(0, fullSaves.get())
        assertEquals(1, metadataSaves.get())
        assertTrue(roomSaves.isEmpty())

        // Remote message in roomA -> syncRoomPage saves only roomA messages + metadata markRead.
        writer.sendTextMessage(roomA.id, "hello room A")
        metadataSaves.set(0)
        roomSaves.clear()
        engine.syncRoomPage(roomA.id)
        assertEquals(0, fullSaves.get())
        assertEquals(listOf(setOf(roomA.id)), roomSaves)
        assertEquals(1, metadataSaves.get())

        // Send, edit, and delete in roomB only ever dirty roomB (never roomA, zero full saves).
        metadataSaves.set(0)
        roomSaves.clear()
        val msgB = engine.sendTextMessage(roomB.id, "hello room B")
        engine.editMessage(roomB.id, msgB.id, "edited room B")
        engine.deleteMessage(roomB.id, msgB.id)
        assertEquals(0, fullSaves.get())
        assertEquals(0, metadataSaves.get())
        assertEquals(listOf(setOf(roomB.id), setOf(roomB.id), setOf(roomB.id)), roomSaves)
    }

    @Test
    fun delayedSendResponsesDoNotOverwriteDeletionTombstone() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val baseApi = FakeChatServer()
        val room = baseApi.createChannel("delayed-send")

        var releaseResponse: CountDownLatch? = null
        var sendRecorded: CountDownLatch? = null
        val gatingApi = object : ChatServerClient by baseApi {
            override fun sendMessage(
                roomId: String,
                ciphertextEnvelope: String,
                replyToId: String?,
                idempotencyKey: String?,
                attachmentIds: List<String>,
            ): WireMessage {
                val wire = baseApi.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds)
                sendRecorded?.countDown()
                releaseResponse?.let { assertTrue(it.await(5, TimeUnit.SECONDS)) }
                return wire
            }
        }

        val engine = ChatEngine("usr_alice", gatingApi, crypto, InMemoryChatStorage())
        val pool = Executors.newSingleThreadExecutor()
        try {
            // 1) Delayed text send response arrives after sync + delete.
            val textSent = CountDownLatch(1)
            val textRelease = CountDownLatch(1)
            sendRecorded = textSent
            releaseResponse = textRelease
            val textFuture = pool.submit<CachedMessage> { engine.sendTextMessage(room.id, "ephemeral text") }
            assertTrue(textSent.await(5, TimeUnit.SECONDS))
            val textMsg = engine.syncRoomPage(room.id).messages.single()
            engine.deleteMessage(room.id, textMsg.id)
            textRelease.countDown()
            textFuture.get(5, TimeUnit.SECONDS)
            val cachedText = engine.cachedMessages(room.id).single { it.id == textMsg.id }
            assertEquals(DecryptState.DELETED, cachedText.state)
            assertEquals("", cachedText.body)

            // 2) Delayed attachment send response arrives after sync + delete.
            val attSent = CountDownLatch(1)
            val attRelease = CountDownLatch(1)
            sendRecorded = attSent
            releaseResponse = attRelease
            val attFuture = pool.submit<CachedMessage> {
                engine.sendEncryptedAttachment(room.id, "secret.txt", "text/plain", "secret".toByteArray(), caption = "cap")
            }
            assertTrue(attSent.await(5, TimeUnit.SECONDS))
            val attMsg = engine.syncRoomPage(room.id).messages.single { it.id != textMsg.id }
            engine.deleteMessage(room.id, attMsg.id)
            attRelease.countDown()
            attFuture.get(5, TimeUnit.SECONDS)
            val cachedAtt = engine.cachedMessages(room.id).single { it.id == attMsg.id }
            assertEquals(DecryptState.DELETED, cachedAtt.state)
            assertEquals("", cachedAtt.body)
            assertNull(cachedAtt.filesJson)
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun senderIdentityFormatBindsVerifiedIdAndKeepsServerDisplayNameSecondary() {
        val example = CachedMessage("m", "rm", 1, senderId = "", senderName = "", body = "")
        val spoofed = SenderIdentityFormat.format(example.copy(senderId = "usr_mallory", senderName = "Alice"))
        assertEquals("usr_mallory", spoofed.verifiedId)
        assertEquals("Alice", spoofed.unverifiedDisplayName)
        assertEquals("usr_mallory (Alice)", spoofed.inlineLabel())

        val identical = SenderIdentityFormat.format(example.copy(senderId = "usr_alice", senderName = "usr_alice"))
        assertEquals("usr_alice", identical.verifiedId)
        assertNull(identical.unverifiedDisplayName)
        assertEquals("usr_alice", identical.inlineLabel())

        val blank = SenderIdentityFormat.format(example.copy(senderId = "usr_bob", senderName = "   "))
        assertEquals("usr_bob", blank.verifiedId)
        assertNull(blank.unverifiedDisplayName)
        assertEquals("usr_bob", blank.inlineLabel())
    }

    @Test
    fun syncRoomPageWithMarkReadFalseDefersReadReceiptUntilExplicitAcknowledge() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val chatApi = FakeChatServer()
        val room = chatApi.createChannel("deferred-read")
        val writer = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())

        val m1 = writer.sendTextMessage(room.id, "first")
        val m2 = writer.sendTextMessage(room.id, "second")
        chatApi.rooms[room.id] = chatApi.rooms.getValue(room.id).copy(
            lastSeq = m2.seq,
            lastReadSeq = 0L,
            unreadCount = 2,
        )

        val reader = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        reader.syncBootstrap()
        chatApi.markReadCalls.clear()

        // Syncing with markRead = false fetches messages without clearing unread state and exposes syncedSeq.
        val page = reader.syncRoomPage(room.id, markRead = false)
        assertEquals(listOf(m1.seq, m2.seq), page.messages.map { it.seq })
        assertEquals(m2.seq, page.syncedSeq)
        assertEquals(m2.seq, reader.cachedRoomPage(room.id).syncedSeq)
        assertTrue(chatApi.markReadCalls.isEmpty())
        assertEquals(2, reader.cachedRooms().single { it.id == room.id }.unreadCount)

        // Explicit visibility-gated acknowledgement respects maxSeq and never exceeds syncedSeq.
        assertTrue(reader.markRoomReadUpToSynced(room.id, maxSeq = m1.seq))
        assertEquals(listOf(room.id to m1.seq), chatApi.markReadCalls)
        assertEquals(m1.seq, reader.cachedRooms().single { it.id == room.id }.lastReadSeq)

        // Acknowledging up to m2 (or higher) caps at syncedSeq (m2.seq) and clears unreadCount.
        chatApi.markReadFailuresRemaining = 1
        assertEquals(
            ReadAckResult.FAILED,
            reader.acknowledgeRoomReadUpToSynced(room.id, maxSeq = m2.seq + 50L),
        )
        assertEquals(2, reader.cachedRooms().single { it.id == room.id }.unreadCount)
        assertEquals(
            ReadAckResult.ACKNOWLEDGED,
            reader.acknowledgeRoomReadUpToSynced(room.id, maxSeq = m2.seq + 50L),
        )
        assertEquals(
            listOf(room.id to m1.seq, room.id to m2.seq, room.id to m2.seq),
            chatApi.markReadCalls,
        )
        assertEquals(0, reader.cachedRooms().single { it.id == room.id }.unreadCount)
        assertEquals(
            ReadAckResult.UP_TO_DATE,
            reader.acknowledgeRoomReadUpToSynced(room.id, maxSeq = m2.seq),
        )
    }

    @Test
    fun bootstrapFailureFromMissingRoomsNeverPrunesCachedRoomsOrMessages() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val inner = FakeChatServer()
        val room = inner.createChannel("general")
        var failBootstrap = false
        val chatApi = object : ChatServerClient by inner {
            override fun bootstrap(): BootstrapPayload {
                if (failBootstrap) {
                    throw org.kysecurity.messages.core.AuthApiException(
                        502,
                        "Invalid /api/v1/bootstrap response: missing rooms array",
                    )
                }
                return inner.bootstrap()
            }
        }
        val engine = ChatEngine("usr_alice", chatApi, crypto, InMemoryChatStorage())
        engine.syncBootstrap()
        val sent = engine.sendTextMessage(room.id, "must not be pruned")
        assertEquals(listOf(room.id), engine.cachedRooms().map { it.id })
        assertEquals(listOf(sent.id), engine.cachedMessages(room.id).map { it.id })

        failBootstrap = true
        assertThrows(org.kysecurity.messages.core.AuthApiException::class.java) {
            engine.syncBootstrap()
        }
        assertEquals("cached rooms survive malformed bootstrap", listOf(room.id), engine.cachedRooms().map { it.id })
        assertEquals("cached messages survive malformed bootstrap", listOf(sent.id), engine.cachedMessages(room.id).map { it.id })
    }

    @Test
    fun retryingInterruptedTextAndAttachmentSendsWithSameIdempotencyKeyPreventsDuplicates() {
        val crypto = CryptoEngine.open("usr_alice", StubKeyServer(), InMemoryCryptoStorage())
        crypto.setupIdentity()
        val inner = FakeChatServer()
        val byKey = HashMap<String, WireMessage>()
        val dedupApi = object : ChatServerClient by inner {
            override fun sendMessage(
                roomId: String,
                ciphertextEnvelope: String,
                replyToId: String?,
                idempotencyKey: String?,
                attachmentIds: List<String>,
            ): WireMessage {
                if (idempotencyKey != null) {
                    byKey[idempotencyKey]?.let { existing ->
                        inner.sentIdempotencyKeys += idempotencyKey
                        return existing
                    }
                }
                val sent = inner.sendMessage(roomId, ciphertextEnvelope, replyToId, idempotencyKey, attachmentIds)
                if (idempotencyKey != null) byKey[idempotencyKey] = sent
                return sent
            }
        }
        val room = inner.createChannel("retry-dedup")
        val engine = ChatEngine("usr_alice", dedupApi, crypto, InMemoryChatStorage())
        engine.syncBootstrap()

        val textKey = "idem-text-1"
        val firstText = engine.sendTextMessage(room.id, "hello after pause", idempotencyKey = textKey)
        val retryText = engine.sendTextMessage(room.id, "hello after pause", idempotencyKey = textKey)
        assertEquals(firstText.id, retryText.id)
        assertEquals(1, engine.cachedMessages(room.id).count { it.body == "hello after pause" })

        val attKey = "idem-att-1"
        val payload = "attachment bytes".toByteArray()
        val firstAtt = engine.sendEncryptedAttachment(
            roomId = room.id,
            filename = "doc.txt",
            mimeType = "text/plain",
            plaintextBytes = payload,
            idempotencyKey = attKey,
        )
        val retryAtt = engine.sendEncryptedAttachment(
            roomId = room.id,
            filename = "doc.txt",
            mimeType = "text/plain",
            plaintextBytes = payload,
            idempotencyKey = attKey,
        )
        assertEquals(firstAtt.id, retryAtt.id)
        assertEquals(2, engine.cachedMessages(room.id).size)
        assertEquals(listOf(textKey, textKey, attKey, attKey), inner.sentIdempotencyKeys)
    }
}
