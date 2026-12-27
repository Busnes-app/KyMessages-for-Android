package org.kysecurity.messages.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.chat.BootstrapPayload
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatCacheUnreadableException
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.ChatServerClient
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.DirectoryUser
import org.kysecurity.messages.core.chat.MessageFreshness
import org.kysecurity.messages.core.chat.MessagePage
import org.kysecurity.messages.core.chat.RoomDetail
import org.kysecurity.messages.core.chat.RoomSummary
import org.kysecurity.messages.core.chat.WireMessage
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoEngineInteropTest
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.RoomMessageInner
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.KeyStoreException

/**
 * Verifies [AndroidChatStorage] and [ChatEngine] durability guarantees against transient Keystore
 * errors, single-room read failures, permanent key loss, and uninitialized saves.
 */
class AndroidChatStorageDurabilityTest {
    private val origin = "https://chat.example.test"
    private val userId = "u-alice"

    private fun fakeChatApi(rooms: List<RoomSummary>, dmPeers: Map<String, List<String>> = emptyMap()): ChatServerClient =
        object : ChatServerClient {
            override fun bootstrap(): BootstrapPayload = BootstrapPayload(
                rooms = rooms,
                attachmentsAvailable = false,
                maxUploadBytes = 0L,
            )
            override fun listRooms(): List<RoomSummary> = rooms
            override fun listUsers(): List<DirectoryUser> = emptyList()
            override fun getRoom(roomId: String): RoomDetail {
                val room = rooms.first { it.id == roomId }
                return RoomDetail(room = room, memberIds = dmPeers[roomId] ?: listOf(userId))
            }
            override fun createChannel(name: String, topic: String, isPrivate: Boolean, memberIds: List<String>): RoomSummary =
                throw UnsupportedOperationException()
            override fun getOrCreateDm(targetUserId: String): RoomSummary = throw UnsupportedOperationException()
            override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int): MessagePage =
                MessagePage(messages = emptyList(), hasMore = false)
            override fun getMessage(roomId: String, messageId: String): WireMessage =
                throw UnsupportedOperationException()
            override fun sendMessage(
                roomId: String,
                ciphertextEnvelope: String,
                replyToId: String?,
                idempotencyKey: String?,
                attachmentIds: List<String>,
            ): WireMessage = throw UnsupportedOperationException()
            override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long): WireMessage =
                throw UnsupportedOperationException()
            override fun deleteMessage(roomId: String, messageId: String) = Unit
            override fun addReaction(roomId: String, messageId: String, emoji: String) = Unit
            override fun removeReaction(roomId: String, messageId: String, emoji: String) = Unit
            override fun markRead(roomId: String, lastReadSeq: Long) = Unit
            override fun messageStates(roomByMessageId: Map<String, String>): List<MessageFreshness> = emptyList()
            override fun uploadEncryptedAttachment(roomId: String, ciphertext: ByteArray): String =
                throw UnsupportedOperationException()
            override fun downloadAttachment(attachmentId: String, maxBytes: Int): ByteArray =
                throw UnsupportedOperationException()
        }

    private fun testCrypto(): CryptoEngine = CryptoEngine.open(
        userId = userId,
        server = CryptoEngineInteropTest.FakeKeyServer().clientFor(userId),
        storage = InMemoryCryptoStorage(),
        publish = false,
    )

    @Test
    fun transientMetaUnreadableSurvivesSyncBootstrapAndRestoresDmPinsAndRoomsAfterRestart() {
        val dir = Files.createTempDirectory("kymessages-chat-meta-lock-").toFile()
        try {
            val dmRoom = RoomSummary("dm-1", "dm", "Bob", "", true, 10L, 10L, 0, false)
            val chanRoom = RoomSummary("chan-1", "channel", "General", "", false, 5L, 5L, 0, false)
            val dmMsg = CachedMessage("m-1", "dm-1", 10L, "u-bob", "Bob", "Hello pinned DM")

            // 1. Seed a real meta.sealed + room_<hash>.sealed with a DM peer trust pin.
            val seedStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val seedSnap = seedStorage.load()
            seedSnap.rooms["dm-1"] = dmRoom
            seedSnap.rooms["chan-1"] = chanRoom
            seedSnap.dmPeerByRoom["dm-1"] = "u-bob"
            seedSnap.syncedSeqByRoom["dm-1"] = 10L
            seedSnap.messagesByRoom["dm-1"] = linkedMapOf("m-1" to dmMsg)
            seedStorage.save(seedSnap)

            // 2. Simulated restart while Keystore is temporarily locked -> meta.sealed cannot open!
            var keystoreLocked = true
            val restartedStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ ->
                    if (keystoreLocked) throw KeyStoreException("DEVICE_LOCKED")
                    s
                },
            )
            val crypto = testCrypto()
            val engine = ChatEngine(
                userId = userId,
                chatApi = fakeChatApi(listOf(dmRoom, chanRoom)),
                crypto = crypto,
                storage = restartedStorage,
            )

            // Both cachedRooms() and syncBootstrap() MUST throw ChatCacheUnreadableException and NEVER overwrite meta.sealed!
            assertThrows(ChatCacheUnreadableException::class.java) { engine.cachedRooms() }
            assertThrows(ChatCacheUnreadableException::class.java) { engine.syncBootstrap() }
            assertThrows(ChatCacheUnreadableException::class.java) { restartedStorage.saveMetadata(ChatSnapshot()) }

            // 3. Keystore unlocks -> next syncBootstrap() / load() reads meta.sealed intact with DM pins & rooms unchanged!
            keystoreLocked = false
            val roomsAfterUnlock = engine.syncBootstrap()
            assertEquals(setOf("dm-1", "chan-1"), roomsAfterUnlock.map { it.id }.toSet())
            assertEquals(listOf("Hello pinned DM"), engine.cachedMessages("dm-1").map { it.body })

            // Verify persisted meta.sealed on disk still holds the exact original DM peer trust pin!
            val reloadedOnNextRestart = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            ).load()
            assertEquals("u-bob", reloadedOnNextRestart.dmPeerByRoom["dm-1"])
            assertEquals(10L, reloadedOnNextRestart.syncedSeqByRoom["dm-1"])
            assertFalse(reloadedOnNextRestart.dmPinsResetByKeyLoss)
            crypto.close()
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun singleUnreadableRoomKeepsChatListOpenPreservesFileAndMessageRoomsEntryAndRecoversOnRestart() {
        val dir = Files.createTempDirectory("kymessages-chat-one-room-lock-").toFile()
        try {
            val r1 = RoomSummary("room-ok", "channel", "Open Room", "", false, 2L, 2L, 0, false)
            val r2 = RoomSummary("room-locked", "channel", "Locked Room", "", false, 4L, 4L, 0, false)
            val seed = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val snap = seed.load()
            snap.rooms[r1.id] = r1
            snap.rooms[r2.id] = r2
            snap.messagesByRoom[r1.id] = linkedMapOf("m1" to CachedMessage("m1", r1.id, 2L, "u-2", "Bob", "Readable"))
            snap.messagesByRoom[r2.id] = linkedMapOf("m2" to CachedMessage("m2", r2.id, 4L, "u-2", "Bob", "Preserved Secret"))
            snap.syncedSeqByRoom[r2.id] = 4L
            seed.save(snap)

            // Simulate restart where ONLY room-locked's AAD hits a transient Keystore error!
            var room2Locked = true
            val storage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, aad ->
                    val aadStr = String(aad, StandardCharsets.UTF_8)
                    if (room2Locked && aadStr.endsWith("/room-locked")) {
                        throw KeyStoreException("DEVICE_LOCKED")
                    }
                    s
                },
            )
            val crypto = testCrypto()
            val engine = ChatEngine(
                userId = userId,
                chatApi = fakeChatApi(listOf(r1, r2)),
                crypto = crypto,
                storage = storage,
            )

            // Chat list and room-ok remain fully open!
            val rooms = engine.cachedRooms()
            assertEquals(setOf("room-ok", "room-locked"), rooms.map { it.id }.toSet())
            assertEquals(listOf("Readable"), engine.cachedMessages("room-ok").map { it.body })
            assertTrue(engine.isRoomUnreadable("room-locked"))
            assertFalse(engine.isRoomUnreadable("room-ok"))

            // Opening or syncing room-locked throws ChatCacheUnreadableException without overwriting its file.
            assertThrows(ChatCacheUnreadableException::class.java) { engine.cachedRoomPage("room-locked") }
            assertThrows(ChatCacheUnreadableException::class.java) { engine.syncRoomPage("room-locked") }

            // Even after syncBootstrap() writes updated metadata, room-locked's file and message_rooms entry stay intact!
            val r1Updated = r1.copy(unreadCount = 3)
            val engineBootstrap = ChatEngine(
                userId = userId,
                chatApi = fakeChatApi(listOf(r1Updated, r2)),
                crypto = crypto,
                storage = storage,
            )
            engineBootstrap.syncBootstrap()

            // Simulated restart after Keystore unlocks -> room-locked is STILL in message_rooms with its original message!
            room2Locked = false
            val afterRestart = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            ).load()
            assertEquals(
                listOf("Preserved Secret"),
                afterRestart.messagesByRoom["room-locked"]?.values?.map { it.body },
            )
            assertEquals(4L, afterRestart.syncedSeqByRoom["room-locked"])
            crypto.close()
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun permanentKeyLossSetsAsideMetaFileMarksDmPeersUnverifiedAndFailsClosedIfSetAsideMoveFails() {
        val dir = Files.createTempDirectory("kymessages-chat-permloss-").toFile()
        try {
            val dmRoom = RoomSummary("dm-1", "dm", "Bob", "", true, 10L, 10L, 0, false)
            val seed = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val snap = seed.load()
            snap.rooms["dm-1"] = dmRoom
            snap.dmPeerByRoom["dm-1"] = "u-bob"
            seed.save(snap)

            val accountDir = File(dir, AndroidChatStorage.dirName(origin, userId))
            val metaFile = File(accountDir, "meta.sealed")
            assertTrue(metaFile.exists())

            // 1. If permanent key loss occurs AND setting aside fails -> original file stays untouched & load throws!
            val failingMoveStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { _, _ -> throw KeystoreKeyMissingException("chat.key") },
                nowMs = { 555_000L },
                moveFile = { _, _ -> throw IOException("move denied") },
            )
            assertThrows(ChatCacheUnreadableException::class.java) { failingMoveStorage.load() }
            assertTrue("meta.sealed must stay untouched when set-aside fails", metaFile.exists())

            // 2. When setting aside succeeds -> meta.sealed is renamed to meta.sealed.corrupt.<ts> (NOT deleted!),
            // and DM rooms are marked unverified until explicitly verified.
            var keyLost = true
            val permLossStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ ->
                    if (keyLost) throw KeystoreKeyMissingException("chat.key")
                    s
                },
                nowMs = { 999_000L },
            )
            val recovered = permLossStorage.load()
            assertTrue("dmPinsResetByKeyLoss flag is set", recovered.dmPinsResetByKeyLoss)
            val setAsideFile = File(accountDir, "meta.sealed.corrupt.999000")
            assertTrue("old meta.sealed set aside, not deleted", setAsideFile.exists())
            assertFalse(metaFile.exists())

            // Next bootstrap & restart: DM room is explicitly flagged as unverified (never silently trusted!).
            keyLost = false
            val crypto = testCrypto()
            val engine = ChatEngine(
                userId = userId,
                chatApi = fakeChatApi(listOf(dmRoom), mapOf("dm-1" to listOf(userId, "u-bob"))),
                crypto = crypto,
                storage = permLossStorage,
            )
            // Load runs via permLossStorage; seed dmPinsResetByKeyLoss back via save then restart.
            permLossStorage.saveMetadata(recovered)
            engine.syncBootstrap()
            assertTrue("DM room must show as unverified after permanent key loss", engine.isDmPeerUnverified("dm-1"))

            // Simulated restart persists the unverified DM flag!
            val reloadedAfterRestart = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val restartedEngine = ChatEngine(
                userId = userId,
                chatApi = fakeChatApi(listOf(dmRoom), mapOf("dm-1" to listOf(userId, "u-bob"))),
                crypto = crypto,
                storage = reloadedAfterRestart,
            )
            assertTrue("unverified DM state survives restart", restartedEngine.isDmPeerUnverified("dm-1"))
            crypto.close()
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun saveAttemptWithoutPriorLoadIsRefusedAndNeverOverwritesExistingCache() {
        val dir = Files.createTempDirectory("kymessages-chat-save-no-load-").toFile()
        try {
            val seed = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val snap = seed.load()
            snap.dmPeerByRoom["dm-1"] = "u-bob"
            seed.save(snap)

            // Fresh instance that has NEVER called load() MUST refuse save / saveMetadata / saveRooms!
            val fresh = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            assertThrows(ChatCacheUnreadableException::class.java) { fresh.save(ChatSnapshot()) }
            assertThrows(ChatCacheUnreadableException::class.java) { fresh.saveMetadata(ChatSnapshot()) }
            assertThrows(ChatCacheUnreadableException::class.java) { fresh.saveRooms(ChatSnapshot(), setOf("dm-1")) }

            // Existing cache and DM pin on disk remain completely intact!
            val loaded = fresh.load()
            assertEquals("u-bob", loaded.dmPeerByRoom["dm-1"])
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun dmRoomOmittedAfterKeyLossRemainsUnverifiedWhenReturnedLaterWithChangedPeer() {
        val dir = Files.createTempDirectory("kymessages-chat-dm-omission-").toFile()
        try {
            val dmBob = RoomSummary("dm-1", "dm", "Bob", "", true, 10L, 10L, 0, false)
            val dmOmitted = RoomSummary("dm-2", "dm", "Carol", "", true, 20L, 20L, 0, false)

            // Seed meta.sealed with two pinned DMs before permanent key loss.
            val seedStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val initial = seedStorage.load()
            initial.rooms["dm-1"] = dmBob
            initial.rooms["dm-2"] = dmOmitted
            initial.dmPeerByRoom["dm-1"] = "u-bob"
            initial.dmPeerByRoom["dm-2"] = "u-carol"
            seedStorage.save(initial)

            // Permanent key loss sets aside meta.sealed and marks dmPinsResetByKeyLoss = true.
            var keyLost = true
            val storage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ ->
                    if (keyLost) throw KeystoreKeyMissingException("chat.key")
                    s
                },
                nowMs = { 777_000L },
            )
            val recovered = storage.load()
            assertTrue(recovered.dmPinsResetByKeyLoss)
            keyLost = false
            storage.saveMetadata(recovered)

            // Mutable server fixture: initially omits dm-2, then later returns dm-2 with a changed peer!
            var serverRooms = listOf(dmBob)
            var serverPeers = mapOf("dm-1" to listOf(userId, "u-bob"))
            val dynamicApi = object : ChatServerClient by fakeChatApi(emptyList()) {
                override fun bootstrap(): BootstrapPayload = BootstrapPayload(
                    rooms = serverRooms,
                    attachmentsAvailable = false,
                    maxUploadBytes = 0L,
                )
                override fun listRooms(): List<RoomSummary> = serverRooms
                override fun getRoom(roomId: String): RoomDetail {
                    val room = serverRooms.first { it.id == roomId }
                    return RoomDetail(room = room, memberIds = serverPeers[roomId] ?: listOf(userId))
                }
                override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int): MessagePage =
                    MessagePage(messages = emptyList(), hasMore = false)
                override fun markRead(roomId: String, lastReadSeq: Long) = Unit
            }

            // Set up Bob's crypto identity so markContactVerified can verify him.
            val keyServer = CryptoEngineInteropTest.FakeKeyServer()
            val aliceCrypto = CryptoEngine.open(
                userId = userId,
                server = keyServer.clientFor(userId),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            val bobCrypto = CryptoEngine.open(
                userId = "u-bob",
                server = keyServer.clientFor("u-bob"),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            val malloryCrypto = CryptoEngine.open(
                userId = "u-mallory",
                server = keyServer.clientFor("u-mallory"),
                storage = InMemoryCryptoStorage(),
                publish = true,
            )
            aliceCrypto.setupIdentity()
            val bobFp = bobCrypto.setupIdentity().fingerprintHex
            val malloryFp = malloryCrypto.setupIdentity().fingerprintHex
            aliceCrypto.encryptRoomMessage("dm-1", listOf(userId, "u-bob"), RoomMessageInner("dm-1", "text", "pin bob"))
            aliceCrypto.encryptRoomMessage("dm-other", listOf(userId, "u-mallory"), RoomMessageInner("dm-other", "text", "pin mallory"))

            val engine = ChatEngine(
                userId = userId,
                chatApi = dynamicApi,
                crypto = aliceCrypto,
                storage = storage,
            )

            // 1. Server omits dm-2 during bootstrap; user opens Verify Keys for dm-1 and verifies Bob.
            engine.syncBootstrap()
            assertTrue(engine.isDmPeerUnverified("dm-1"))
            engine.roomContactKeys("dm-1")
            assertTrue("dm-1 stays unverified until explicitly verified", engine.isDmPeerUnverified("dm-1"))
            engine.markContactVerified("u-bob", bobFp, verified = true)
            assertFalse("verified dm-1 clears its own warning", engine.isDmPeerUnverified("dm-1"))

            // Even if Mallory is also verified earlier, dm-2 has never been verified after key loss.
            engine.markContactVerified("u-mallory", malloryFp, verified = true)

            // 2. Server now reintroduces omitted dm-2 bound to a DIFFERENT peer (u-mallory instead of u-carol).
            serverRooms = listOf(dmBob, dmOmitted)
            serverPeers = mapOf(
                "dm-1" to listOf(userId, "u-bob"),
                "dm-2" to listOf(userId, "u-mallory"),
            )
            engine.syncBootstrap()
            assertTrue(
                "omitted DM returned later must stay unverified after verifying all previously listed DMs",
                engine.isDmPeerUnverified("dm-2"),
            )
            engine.syncRoom("dm-2")
            assertTrue(
                "syncing the returned DM with a changed peer must keep dm-2 unverified",
                engine.isDmPeerUnverified("dm-2"),
            )

            // 3. Survives restart as unverified until dm-2's peer is explicitly verified while dm-2 is known.
            val restartedStorage = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val restartedEngine = ChatEngine(
                userId = userId,
                chatApi = dynamicApi,
                crypto = aliceCrypto,
                storage = restartedStorage,
            )
            assertFalse(restartedEngine.isDmPeerUnverified("dm-1"))
            assertTrue("returned DM remains unverified across restart", restartedEngine.isDmPeerUnverified("dm-2"))

            restartedEngine.roomContactKeys("dm-2")
            assertTrue("inspecting keys for returned DM keeps it unverified until confirmed", restartedEngine.isDmPeerUnverified("dm-2"))
            restartedEngine.markContactVerified("u-mallory", malloryFp, verified = true)
            assertFalse("explicitly verifying the room's peer clears that room's warning", restartedEngine.isDmPeerUnverified("dm-2"))

            aliceCrypto.close()
            bobCrypto.close()
            malloryCrypto.close()
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun recoversLegacyAtomicFileMetaBackupAndRetainsDmPins() {
        val dir = Files.createTempDirectory("kymessages-chat-bak-recover-").toFile()
        try {
            val seed = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val snap = seed.load()
            snap.rooms["dm-1"] = RoomSummary("dm-1", "dm", "Bob", "", true, 5L, 5L, 0, false)
            snap.dmPeerByRoom["dm-1"] = "u-bob"
            seed.save(snap)

            val accountDir = File(dir, AndroidChatStorage.dirName(origin, userId))
            val metaFile = File(accountDir, "meta.sealed")
            val bakFile = File(accountDir, "meta.sealed.bak")
            assertTrue(metaFile.renameTo(bakFile))
            assertFalse(metaFile.exists())
            assertTrue(bakFile.exists())

            // 1. If recovering meta.sealed.bak fails, load() throws instead of returning empty cache.
            val failingMove = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
                moveFile = { _, _ -> throw IOException("move refused") },
            )
            assertThrows(ChatCacheUnreadableException::class.java) { failingMove.load() }
            assertTrue("backup remains intact on failed recovery", bakFile.exists())

            // 2. Normal load recovers meta.sealed.bak and retains the DM peer pin.
            val recovered = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            ).load()
            assertEquals("u-bob", recovered.dmPeerByRoom["dm-1"])
            assertTrue(metaFile.exists())
            assertFalse(bakFile.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun backupWinsOverDamagedBaseFileWhileNewerValidBaseFileWinsOverOlderBackup() {
        val dir = Files.createTempDirectory("kymessages-chat-bak-both-").toFile()
        try {
            val seed = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val older = seed.load()
            older.rooms["dm-1"] = RoomSummary("dm-1", "dm", "Bob", "", true, 5L, 5L, 0, false)
            older.dmPeerByRoom["dm-1"] = "u-bob"
            seed.save(older)

            val accountDir = File(dir, AndroidChatStorage.dirName(origin, userId))
            val metaFile = File(accountDir, "meta.sealed")
            val bakFile = File(accountDir, "meta.sealed.bak")
            val olderBytes = metaFile.readBytes()

            // Case A: valid meta.sealed.bak + cut-off/damaged meta.sealed -> .bak wins, pins kept!
            bakFile.writeBytes(olderBytes)
            metaFile.writeBytes("""{"v":2,"rooms":{""".toByteArray(StandardCharsets.UTF_8))
            val fromDamaged = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            ).load()
            assertEquals("valid .bak must recover pins over damaged base file", "u-bob", fromDamaged.dmPeerByRoom["dm-1"])
            assertFalse(fromDamaged.dmPinsResetByKeyLoss)
            assertFalse(bakFile.exists())

            // Case B: newer valid meta.sealed + older leftover meta.sealed.bak -> newer valid base wins!
            fromDamaged.rooms["dm-2"] = RoomSummary("dm-2", "dm", "Carol", "", true, 7L, 7L, 0, false)
            fromDamaged.dmPeerByRoom["dm-2"] = "u-carol"
            val saver = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            saver.load()
            saver.save(fromDamaged)
            bakFile.writeBytes(olderBytes)

            val fromNewer = AndroidChatStorage(
                rootDir = dir,
                origin = origin,
                userId = userId,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            ).load()
            assertEquals("newer valid base must keep u-bob", "u-bob", fromNewer.dmPeerByRoom["dm-1"])
            assertEquals("newer valid base must NOT be rolled back to older .bak", "u-carol", fromNewer.dmPeerByRoom["dm-2"])
            assertFalse("stale .bak cleaned up once newer base succeeds", bakFile.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun storage(
        dir: File,
        moveFile: (File, File) -> Unit = org.kysecurity.messages.core.session.AtomicFileOps::moveReplacing,
        open: (ByteArray) -> ByteArray = { it },
    ) = AndroidChatStorage(
        rootDir = dir,
        origin = origin,
        userId = userId,
        sealBytes = { p, _ -> p },
        openBytes = { s, _ -> open(s) },
        nowMs = { 777_000L },
        moveFile = moveFile,
    )

    private fun withDir(block: (dir: File, meta: File, legacy: File) -> Unit) {
        val dir = Files.createTempDirectory("kymessages-chat-pins-").toFile()
        try {
            val name = AndroidChatStorage.dirName(origin, userId)
            block(dir, File(File(dir, name), "meta.sealed"), File(dir, "$name.chat.sealed"))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun seedPin(dir: File, peer: String) {
        val s = storage(dir)
        val snap = s.load()
        snap.rooms["dm-1"] = RoomSummary("dm-1", "dm", "Bob", "", true, 5L, 5L, 0, false)
        snap.dmPeerByRoom["dm-1"] = peer
        s.save(snap)
    }

    private val keyGone: (ByteArray) -> ByteArray = { throw KeystoreKeyMissingException("chat.key") }

    @Test
    fun theDmPinResetIsKnownAfterARestartWithoutAnySave() {
        for (legacyOnly in listOf(false, true)) for (damagedJson in listOf(false, true)) {
            withDir { dir, meta, legacy ->
                seedPin(dir, "u-bob")
                if (legacyOnly) assertTrue(meta.renameTo(legacy))
                val file = if (legacyOnly) legacy else meta
                if (damagedJson) file.writeText("""{"v":2,"rooms":{""")
                val first = storage(dir, open = if (damagedJson) { { it } } else keyGone)
                assertTrue(first.load().dmPinsResetByKeyLoss)
                // The process ends here, or its first save fails and the engine loads again.
                assertTrue("legacy=$legacyOnly damaged=$damagedJson", storage(dir).load().dmPinsResetByKeyLoss)
                val full = storage(dir, moveFile = { _, _ -> throw IOException("disk full") })
                val again = full.load()
                assertThrows(IOException::class.java) { full.saveMetadata(again) }
                assertTrue(full.load().dmPinsResetByKeyLoss)
            }
        }
    }

    @Test
    fun anOlderLegacyFileNeverBringsItsPinsBackAfterAReset() = withDir { dir, meta, legacy ->
        seedPin(dir, "u-old")
        val old = meta.readBytes()
        meta.delete()
        seedPin(dir, "u-bob")
        legacy.writeBytes(old)

        // The legacy file can't be moved: the metadata stays, so the next load comes back here.
        val stuck = storage(dir, moveFile = { from, to ->
            if (from == legacy) throw IOException("move denied")
            org.kysecurity.messages.core.session.AtomicFileOps.moveReplacing(from, to)
        }, open = keyGone)
        assertThrows(ChatCacheUnreadableException::class.java) { stuck.load() }
        assertTrue(meta.exists() && legacy.exists())

        assertTrue(storage(dir, open = keyGone).load().dmPinsResetByKeyLoss)
        val restarted = storage(dir).load()
        assertTrue(restarted.dmPinsResetByKeyLoss)
        assertTrue(restarted.dmPeerByRoom.isEmpty())
    }

    @Test
    fun aVerifiedWipeRemovesTheProofOfAReset() {
        for (legacyOnly in listOf(false, true)) {
            val files = Files.createTempDirectory("kymessages-chat-wipe-").toFile()
            try {
                val dir = File(files, "chat").apply { mkdirs() }
                val name = AndroidChatStorage.dirName(origin, userId)
                seedPin(dir, "u-bob")
                if (legacyOnly) assertTrue(File(dir, "$name/meta.sealed").renameTo(File(dir, "$name.chat.sealed")))
                assertTrue(storage(dir, open = keyGone).load().dmPinsResetByKeyLoss)
                val other = File(dir, "ns_$name.chat.sealed.corrupt.1").apply { writeText("another account") }
                assertTrue(AndroidChatStorage.wipeVerifiedAt(files, origin, userId, "", {}, { false }))
                assertTrue(other.exists())
                assertFalse("legacy=$legacyOnly", storage(dir).load().dmPinsResetByKeyLoss)
            } finally {
                files.deleteRecursively()
            }
        }
    }

    @Test
    fun aMetadataFileThatCannotBeReadNowIsNotReplacedByAnOlderBackup() = withDir { dir, meta, _ ->
        seedPin(dir, "u-old")
        val older = meta.readBytes()
        meta.delete()
        seedPin(dir, "u-bob")
        val current = meta.readBytes()
        val bak = File("${meta.path}.bak").apply { writeBytes(older) }

        val locked = storage(dir, open = { if (it.contentEquals(current)) throw IOException("keystore busy") else it })
        assertThrows(ChatCacheUnreadableException::class.java) { locked.load() }
        assertTrue(meta.readBytes().contentEquals(current))
        assertTrue(bak.exists())
        assertEquals("u-bob", storage(dir).load().dmPeerByRoom["dm-1"])
    }
}
