package org.kysecurity.messages.core.chat

import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallParticipantTile
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.crypto.ContactKey
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Offline, purely in-memory demo chat session and call preview factory. Never writes to disk,
 * SharedPreferences, Keystore, or network. Pure JVM; no Android imports.
 */
object DemoChat {
    const val DEMO_ORIGIN = "demo://local"
    const val DEMO_USER_ID = "demo-user"
    const val DEMO_USERNAME = "demo"
    const val DEMO_DISPLAY_NAME = "Demo User"
    const val DEMO_ROLE = "demo"
    const val DEMO_DEVICE_NAME = "This device (demo)"
    const val DEMO_FINGERPRINT = "2bd806c97f0e00af1a1fc3328fa763a9269723c8db8fac4f93af71db186d6e90"
}

class DemoChatSession(brandName: String) : ChatSession {
    override val userId: String = DemoChat.DEMO_USER_ID

    private val lock = Any()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()
    private val snapshot = ChatSnapshot()
    private var nextMessageCounter = 100L
    private var nextRoomCounter = 10L
    private val directory = listOf(
        DirectoryUser("demo-maya", "maya", "Maya Chen", "member"),
        DirectoryUser("demo-alex", "alex", "Alex Rivera", "member"),
        DirectoryUser("demo-jordan", "jordan", "Jordan Patel", "member"),
    )

    init {
        val now = System.currentTimeMillis()
        val minute = 60_000L

        val general = RoomSummary(
            id = "demo-room-general",
            kind = "channel",
            name = "general",
            topic = "Team updates and encrypted coordination",
            isPrivate = false,
            lastSeq = 3L,
            lastReadSeq = 1L,
            unreadCount = 2,
            closed = false,
        )
        val design = RoomSummary(
            id = "demo-room-design",
            kind = "channel",
            name = "product-design",
            topic = "Mobile polish and accessibility checklists",
            isPrivate = false,
            lastSeq = 2L,
            lastReadSeq = 2L,
            unreadCount = 0,
            closed = false,
        )
        val dmMaya = RoomSummary(
            id = "demo-room-dm-maya",
            kind = "dm",
            name = "Maya Chen",
            topic = "",
            isPrivate = true,
            lastSeq = 2L,
            lastReadSeq = 1L,
            unreadCount = 1,
            closed = false,
        )
        val dmAlex = RoomSummary(
            id = "demo-room-dm-alex",
            kind = "dm",
            name = "Alex Rivera",
            topic = "",
            isPrivate = true,
            lastSeq = 1L,
            lastReadSeq = 1L,
            unreadCount = 0,
            closed = false,
        )

        for (r in listOf(general, design, dmMaya, dmAlex)) {
            snapshot.rooms[r.id] = r
            snapshot.hasMoreByRoom[r.id] = false
            snapshot.syncedSeqByRoom[r.id] = r.lastSeq
            snapshot.oldestSyncedSeqByRoom[r.id] = 1L
        }
        snapshot.dmPeerByRoom[dmMaya.id] = "demo-maya"
        snapshot.dmPeerByRoom[dmAlex.id] = "demo-alex"

        snapshot.messagesByRoom[general.id] = linkedMapOf(
            "demo-msg-1" to CachedMessage(
                id = "demo-msg-1",
                roomId = general.id,
                seq = 1L,
                senderId = "demo-maya",
                senderName = "Maya Chen",
                body = "Welcome to $brandName. This offline demo runs entirely on your device with zero network requests.",
                createdAtMs = now - 42 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
            "demo-msg-2" to CachedMessage(
                id = "demo-msg-2",
                roomId = general.id,
                seq = 2L,
                senderId = "demo-alex",
                senderName = "Alex Rivera",
                body = "Messages, replies, and calls here are simulated locally so you can explore chats, on-device search, calls, and settings.",
                replyToId = "demo-msg-1",
                createdAtMs = now - 25 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
            "demo-msg-3" to CachedMessage(
                id = "demo-msg-3",
                roomId = general.id,
                seq = 3L,
                senderId = "demo-jordan",
                senderName = "Jordan Patel",
                body = "Release checklist is green across phone and tablet layouts. Tap the call icon above to preview an encrypted call.",
                createdAtMs = now - 8 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
        )

        snapshot.messagesByRoom[design.id] = linkedMapOf(
            "demo-msg-4" to CachedMessage(
                id = "demo-msg-4",
                roomId = design.id,
                seq = 1L,
                senderId = "demo-maya",
                senderName = "Maya Chen",
                body = "Checked both light and dark themes plus right-side navigation rail on tablets.",
                createdAtMs = now - 90 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
            "demo-msg-5" to CachedMessage(
                id = "demo-msg-5",
                roomId = design.id,
                seq = 2L,
                senderId = DemoChat.DEMO_USER_ID,
                senderName = DemoChat.DEMO_DISPLAY_NAME,
                body = "Looks crisp! Nothing written in demo mode is saved to disk or uploaded.",
                createdAtMs = now - 60 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
        )

        snapshot.messagesByRoom[dmMaya.id] = linkedMapOf(
            "demo-msg-6" to CachedMessage(
                id = "demo-msg-6",
                roomId = dmMaya.id,
                seq = 1L,
                senderId = "demo-maya",
                senderName = "Maya Chen",
                body = "Hey! Ready for a quick encrypted voice call when you have a minute?",
                createdAtMs = now - 15 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
            "demo-msg-7" to CachedMessage(
                id = "demo-msg-7",
                roomId = dmMaya.id,
                seq = 2L,
                senderId = "demo-maya",
                senderName = "Maya Chen",
                body = "Try searching for \"checklist\" in the Search tab to see instant on-device search.",
                createdAtMs = now - 5 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
        )

        snapshot.messagesByRoom[dmAlex.id] = linkedMapOf(
            "demo-msg-8" to CachedMessage(
                id = "demo-msg-8",
                roomId = dmAlex.id,
                seq = 1L,
                senderId = "demo-alex",
                senderName = "Alex Rivera",
                body = "Post-quantum hybrid identity verified. All sample conversations stay strictly in memory.",
                createdAtMs = now - 120 * minute,
                state = DecryptState.DECRYPTED,
                authenticated = true,
            ),
        )
    }

    override fun addCacheListener(listener: () -> Unit): () -> Unit {
        listeners += listener
        return { listeners.remove(listener) }
    }

    private fun notifyListeners() {
        for (listener in listeners) {
            runCatching { listener() }
        }
    }

    override fun cachedRooms(): List<RoomSummary> = synchronized(lock) {
        snapshot.rooms.values.toList()
    }

    override fun syncBootstrap(): List<RoomSummary> = cachedRooms()

    override fun listDirectoryUsers(): List<DirectoryUser> = directory

    // Fixed sample fingerprints (ky-primitives' safety-number vectors), held in memory only.
    private val demoKeys = linkedMapOf(
        "demo-maya" to ContactKey("demo-maya", DemoChat.DEMO_FINGERPRINT, "81b637d8fcd2c6da6359e6963113a1170de795e4b725b84d1e0b4cfd9ec58ce9", false),
        "demo-alex" to ContactKey("demo-alex", DemoChat.DEMO_FINGERPRINT, "3ee91d35918b1c87da8dc3e7895fa76a865c2acfdb1f406a706f0bc1bd5a0a69", true),
    )

    override fun roomContactKeys(roomId: String): List<RoomContactKey> = synchronized(lock) {
        val members = snapshot.dmPeerByRoom[roomId]?.let { listOf(it) } ?: directory.map { it.id }
        members.map { id -> RoomContactKey(id, directory.firstOrNull { it.id == id }?.displayName ?: id, demoKeys[id]) }
    }

    override fun markContactVerified(contactUserId: String, fingerprint: String, verified: Boolean) = synchronized(lock) {
        val k = demoKeys[contactUserId]
        require(k != null && k.theirFingerprint == fingerprint) { "This key changed; compare it again." }
        demoKeys[contactUserId] = k.copy(verified = verified)
    }

    override fun createChannel(
        name: String,
        topic: String,
        isPrivate: Boolean,
        memberIds: List<String>,
    ): RoomSummary {
        val clean = name.trim().ifBlank { "new-channel" }
        val room = synchronized(lock) {
            val id = "demo-room-${nextRoomCounter++}"
            val created = RoomSummary(
                id = id,
                kind = "channel",
                name = clean,
                topic = topic.trim(),
                isPrivate = isPrivate,
                lastSeq = 0L,
                lastReadSeq = 0L,
                unreadCount = 0,
                closed = false,
            )
            snapshot.rooms[id] = created
            snapshot.messagesByRoom[id] = LinkedHashMap()
            snapshot.hasMoreByRoom[id] = false
            snapshot.syncedSeqByRoom[id] = 0L
            snapshot.oldestSyncedSeqByRoom[id] = 0L
            created
        }
        notifyListeners()
        return room
    }

    override fun startDm(targetUserId: String): RoomSummary {
        val result = synchronized(lock) {
            val existingId = snapshot.dmPeerByRoom.entries.firstOrNull { it.value == targetUserId }?.key
            if (existingId != null) {
                return@synchronized snapshot.rooms[existingId]
                    ?: error("Demo DM room missing")
            }
            val peer = directory.firstOrNull { it.id == targetUserId }
                ?: DirectoryUser(targetUserId, targetUserId, targetUserId, "member")
            val id = "demo-room-dm-${nextRoomCounter++}"
            val created = RoomSummary(
                id = id,
                kind = "dm",
                name = peer.displayName,
                topic = "",
                isPrivate = true,
                lastSeq = 0L,
                lastReadSeq = 0L,
                unreadCount = 0,
                closed = false,
            )
            snapshot.rooms[id] = created
            snapshot.messagesByRoom[id] = LinkedHashMap()
            snapshot.hasMoreByRoom[id] = false
            snapshot.syncedSeqByRoom[id] = 0L
            snapshot.oldestSyncedSeqByRoom[id] = 0L
            snapshot.dmPeerByRoom[id] = peer.id
            created
        }
        notifyListeners()
        return result
    }

    override fun cachedMessages(roomId: String): List<CachedMessage> = synchronized(lock) {
        snapshot.messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()
    }

    override fun cachedRoomPage(roomId: String): RoomSyncPage = synchronized(lock) {
        val msgs = snapshot.messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()
        RoomSyncPage(
            messages = msgs,
            hasMore = false,
            syncedSeq = snapshot.syncedSeqByRoom[roomId] ?: (msgs.lastOrNull()?.seq ?: 0L),
        )
    }

    override fun syncRoomPage(roomId: String, limit: Int, markRead: Boolean): RoomSyncPage {
        if (markRead) acknowledgeRoomReadUpToSynced(roomId)
        return cachedRoomPage(roomId)
    }

    override fun acknowledgeRoomReadUpToSynced(roomId: String, maxSeq: Long?): ReadAckResult {
        val changed = synchronized(lock) {
            val room = snapshot.rooms[roomId] ?: return@synchronized false
            val target = maxSeq?.let { minOf(it, room.lastSeq) } ?: room.lastSeq
            if (room.unreadCount == 0 && room.lastReadSeq >= target) return@synchronized false
            snapshot.rooms[roomId] = room.copy(
                lastReadSeq = maxOf(room.lastReadSeq, target),
                unreadCount = 0,
            )
            true
        }
        if (changed) notifyListeners()
        return if (changed) ReadAckResult.ACKNOWLEDGED else ReadAckResult.UP_TO_DATE
    }

    override fun loadOlderMessages(roomId: String, limit: Int, beforeSeq: Long?): RoomSyncPage =
        cachedRoomPage(roomId)

    fun sendTextMessage(roomId: String, text: String, replyToId: String?): CachedMessage {
        val clean = text.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        val created = synchronized(lock) {
            val map = snapshot.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            val nextSeq = (snapshot.syncedSeqByRoom[roomId] ?: 0L) + 1L
            val msg = CachedMessage(
                id = "demo-msg-${nextMessageCounter++}",
                roomId = roomId,
                seq = nextSeq,
                senderId = DemoChat.DEMO_USER_ID,
                senderName = DemoChat.DEMO_DISPLAY_NAME,
                body = clean,
                replyToId = replyToId,
                createdAtMs = System.currentTimeMillis(),
                state = DecryptState.DECRYPTED,
                authenticated = true,
            )
            map[msg.id] = msg
            snapshot.syncedSeqByRoom[roomId] = nextSeq
            snapshot.rooms[roomId]?.let { r ->
                snapshot.rooms[roomId] = r.copy(lastSeq = nextSeq, lastReadSeq = nextSeq, unreadCount = 0)
            }
            msg
        }
        notifyListeners()
        return created
    }

    override fun deleteMessage(roomId: String, messageId: String) {
        val changed = synchronized(lock) {
            val map = snapshot.messagesByRoom[roomId] ?: return@synchronized false
            val existing = map[messageId] ?: return@synchronized false
            map[messageId] = existing.copy(
                body = "",
                replyToId = null,
                state = DecryptState.DELETED,
                filesJson = null,
                rawEnvelope = null,
            )
            true
        }
        if (changed) notifyListeners()
    }

    override fun searchOnDevice(query: String, limit: Int): SearchHits = synchronized(lock) {
        SearchHits(OnDeviceSearch.searchLocal(snapshot, query, limit), incomplete = false)
    }

    fun startDemoCall(roomId: String, video: Boolean): CallSnapshot {
        val room = synchronized(lock) { snapshot.rooms[roomId] }
        val peerName = if (room?.kind == "dm") room.name else "Maya Chen"
        return CallSnapshot(
            callId = "demo-call-$roomId",
            roomId = roomId,
            myPeerId = "demo-peer-self",
            mode = CallMode.P2P_MESH,
            sfuSticky = false,
            sfuAvailable = false,
            migrating = false,
            migrationReason = "",
            audio = true,
            video = video,
            screenShare = false,
            protectIp = false,
            protectIpPending = false,
            startedAtMs = System.currentTimeMillis(),
            notice = "",
            encryption = CallEncryption.E2EE,
            consent = null,
            tiles = listOf(
                CallParticipantTile(
                    id = "demo-peer-remote",
                    userId = "demo-maya",
                    displayName = peerName,
                    isLocal = false,
                    isGuest = false,
                    audio = true,
                    video = false,
                    screenShare = false,
                ),
                CallParticipantTile(
                    id = "demo-peer-self",
                    userId = DemoChat.DEMO_USER_ID,
                    displayName = DemoChat.DEMO_DISPLAY_NAME,
                    isLocal = true,
                    isGuest = false,
                    audio = true,
                    video = video,
                    screenShare = false,
                ),
            ),
        )
    }
}
