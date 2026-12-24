package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.crypto.AttachmentBlobKind
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.DecryptedMessageResult
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.core.crypto.RoomMessageInner
import org.kysecurity.messages.core.crypto.SealedRoomMessage
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class RoomSyncPage(
    val messages: List<CachedMessage>,
    val hasMore: Boolean,
    val syncedSeq: Long = 0L,
)

enum class ReadAckResult {
    UP_TO_DATE,
    ACKNOWLEDGED,
    FAILED,
}

private data class SyncWriteResult(
    val messages: List<CachedMessage>,
    val hasMore: Boolean,
    val roomSummary: RoomSummary?,
    val syncedSeq: Long,
)

/**
 * Coordinates end-to-end encrypted chat operations across [ChatServerClient], [CryptoEngine],
 * and [ChatStorage]: DMs, channels, threads, encrypted attachments, encrypted local cache,
 * on-device search with server freshness pruning, and zero-plaintext unread notification checks.
 */
class ChatEngine(
    override val userId: String,
    private val chatApi: ChatServerClient,
    val crypto: CryptoEngine,
    private val storage: ChatStorage,
    private val cacheLock: ReentrantLock = ReentrantLock(),
) : ChatSession {
    private val closed = AtomicBoolean(false)
    private var cachedSnapshot: ChatSnapshot? = null
    private val cacheListeners = CopyOnWriteArrayList<() -> Unit>()
    private val locallyDeletedMessages = ConcurrentHashMap.newKeySet<String>()
    private val roomMutationVersion = AtomicLong(0L)
    private val localRoomCreations = ConcurrentHashMap<String, Long>()
    private val bootstrapGeneration = AtomicLong(0L)
    private var lastCommittedBootstrapGen = 0L
    private val reconcileOlderCursorByRoom = ConcurrentHashMap<String, Int>()
    private val roomSyncLocks = ConcurrentHashMap<String, ReentrantLock>()

    @Volatile
    var lastBootstrapCalls: Map<String, CallState> = emptyMap()
        private set

    @Volatile
    var lastBootstrapSfuAvailable: Boolean = false
        private set

    private fun roomSyncLock(roomId: String): ReentrantLock =
        roomSyncLocks.computeIfAbsent(roomId) { ReentrantLock() }

    /**
     * Marks this engine instance closed under [cacheLock] so any in-flight blocking operation
     * still running after account teardown or sign-out can no longer write to [storage].
     */
    fun close() {
        crypto.close()
        cacheLock.withLock {
            closed.set(true)
            cachedSnapshot = null
        }
        cacheListeners.clear()
    }

    /**
     * Registers a listener invoked after any committed local cache update (sync, send, upload,
     * edit, delete, or search prune). Returns an unsubscribe callback.
     */
    override fun addCacheListener(listener: () -> Unit): () -> Unit {
        cacheListeners += listener
        return { cacheListeners.remove(listener) }
    }

    private fun notifyCacheListeners() {
        for (listener in cacheListeners) {
            runCatching { listener() }
        }
    }

    private fun <T> withCacheRead(block: (ChatSnapshot) -> T): T = cacheLock.withLock {
        val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
        block(snap)
    }

    private fun persistSnapshotLocked(snap: ChatSnapshot, dirtyRoomIds: Set<String>?) {
        try {
            when {
                dirtyRoomIds == null -> storage.save(snap)
                dirtyRoomIds.isEmpty() -> storage.saveMetadata(snap)
                else -> storage.saveRooms(snap, dirtyRoomIds)
            }
            cachedSnapshot = snap
        } catch (t: Throwable) {
            cachedSnapshot = null
            throw t
        }
    }

    private fun <T> withCacheWrite(
        dirtyRoomIds: Set<String>? = null,
        block: (ChatSnapshot) -> T,
    ): T = withConditionalCacheWrite(dirtyRoomIds) { snap -> block(snap) to true }

    private fun <T> withConditionalCacheWrite(
        dirtyRoomIds: Set<String>? = null,
        block: (ChatSnapshot) -> Pair<T, Boolean>,
    ): T {
        val (result, committed) = cacheLock.withLock {
            if (closed.get()) {
                val snap = cachedSnapshot ?: storage.load()
                block(snap).first to false
            } else {
                val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
                val (out, dirty) = block(snap)
                if (dirty) {
                    persistSnapshotLocked(snap, dirtyRoomIds)
                    out to true
                } else {
                    out to false
                }
            }
        }
        if (committed) notifyCacheListeners()
        return result
    }

    override fun syncBootstrap(): List<RoomSummary> {
        // Drain any pending to-device room keys before updating room summaries.
        runCatching { crypto.receiveToDevice() }
        val myBootstrapGen = bootstrapGeneration.incrementAndGet()
        val startedAtVersion = roomMutationVersion.get()
        val boot = chatApi.bootstrap()
        lastBootstrapCalls = boot.activeCalls
        lastBootstrapSfuAvailable = boot.sfuAvailable
        val (rooms, changed) = cacheLock.withLock {
            if (closed.get() || myBootstrapGen < lastCommittedBootstrapGen) {
                val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
                snap.rooms.values.toList() to false
            } else {
                lastCommittedBootstrapGen = myBootstrapGen
                val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
                val preservedRooms = LinkedHashMap<String, RoomSummary>()
                for ((roomId, createdVersion) in localRoomCreations.entries) {
                    if (createdVersion > startedAtVersion) {
                        snap.rooms[roomId]?.let { preservedRooms[roomId] = it }
                    }
                }
                val nextRooms = LinkedHashMap<String, RoomSummary>()
                for (r in boot.rooms) {
                    nextRooms[r.id] = r
                    localRoomCreations.remove(r.id)
                }
                for ((roomId, room) in preservedRooms) {
                    nextRooms.putIfAbsent(roomId, room)
                }
                val activeIds = nextRooms.keys.toSet()
                var dirty = snap.rooms != nextRooms
                if (dirty) {
                    snap.rooms.clear()
                    snap.rooms.putAll(nextRooms)
                }
                // Drop cached messages for rooms the user is no longer in, while preserving any
                // room created locally after this bootstrap request began.
                if (snap.messagesByRoom.keys.retainAll(activeIds)) dirty = true
                if (snap.hasMoreByRoom.keys.retainAll(activeIds)) dirty = true
                if (snap.syncedSeqByRoom.keys.retainAll(activeIds)) dirty = true
                if (snap.oldestSyncedSeqByRoom.keys.retainAll(activeIds)) dirty = true
                // Keep dmPeerByRoom trust pins intact across bootstrap refreshes so a compromised
                // server cannot clear an established DM binding by omitting and re-adding a room.
                if (snap.dmPinsResetByKeyLoss) {
                    for (r in nextRooms.values) {
                        if (r.kind == "dm" && r.id !in snap.dmPeerByRoom) {
                            if (snap.unverifiedDmRoomIds.add(r.id)) dirty = true
                        }
                    }
                }
                reconcileOlderCursorByRoom.keys.retainAll(activeIds)
                if (dirty) {
                    persistSnapshotLocked(snap, dirtyRoomIds = emptySet())
                }
                snap.rooms.values.toList() to dirty
            }
        }
        if (changed) notifyCacheListeners()
        return rooms
    }

    override fun listDirectoryUsers(): List<DirectoryUser> = chatApi.listUsers()

    override fun roomContactKeys(roomId: String): List<RoomContactKey> {
        val members = resolveVerifiedMembers(roomId).filter { it != userId }
        val names = runCatching { chatApi.listUsers().associate { it.id to it.displayName.ifBlank { it.username } } }.getOrDefault(emptyMap())
        val keys = crypto.contactKeys().associateBy { it.userId }
        return members.map { RoomContactKey(it, names[it] ?: it, keys[it]) }
    }

    private fun ensureRoomReadableLocked(snap: ChatSnapshot, roomId: String) {
        if (roomId !in snap.unreadableRoomIds) return
        if (!storage.retryUnreadableRoom(roomId, snap) || roomId in snap.unreadableRoomIds) {
            throw ChatCacheUnreadableException(
                "This conversation can't be opened at the moment. Unlock your device and try again.",
                roomId = roomId,
            )
        }
    }

    override fun isRoomUnreadable(roomId: String): Boolean = runCatching {
        withCacheRead { snap -> roomId in snap.unreadableRoomIds }
    }.getOrDefault(false)

    override fun isDmPeerUnverified(roomId: String): Boolean = runCatching {
        withCacheRead { snap ->
            val room = snap.rooms[roomId]
            val isDm = room?.kind == "dm" || roomId in snap.dmPeerByRoom || roomId in snap.unverifiedDmRoomIds
            if (!isDm) return@withCacheRead false
            roomId in snap.unverifiedDmRoomIds ||
                (snap.dmPinsResetByKeyLoss && roomId !in snap.dmPeerByRoom)
        }
    }.getOrDefault(false)

    override fun markContactVerified(contactUserId: String, fingerprint: String, verified: Boolean) {
        crypto.markContactVerified(contactUserId, fingerprint, verified)
        runCatching {
            withConditionalCacheWrite(dirtyRoomIds = emptySet()) { snap ->
                var dirty = false
                val confirmedRooms = snap.dmPeerByRoom
                    .filterValues { it == contactUserId }
                    .keys
                if (verified) {
                    for (rid in confirmedRooms) {
                        if (snap.unverifiedDmRoomIds.remove(rid)) dirty = true
                    }
                    // Keep dmPinsResetByKeyLoss set permanently after key loss so any older DM
                    // omitted by the server and reintroduced later with a different peer still
                    // requires explicit per-room peer verification.
                } else if (snap.dmPinsResetByKeyLoss) {
                    for (rid in confirmedRooms) {
                        if (snap.unverifiedDmRoomIds.add(rid)) dirty = true
                    }
                }
                Unit to dirty
            }
        }
    }

    override fun createChannel(name: String, topic: String, isPrivate: Boolean, memberIds: List<String>): RoomSummary {
        val created = chatApi.createChannel(name, topic, isPrivate, memberIds)
        withCacheWrite(dirtyRoomIds = emptySet()) { snap ->
            localRoomCreations[created.id] = roomMutationVersion.incrementAndGet()
            snap.rooms[created.id] = created
        }
        return created
    }

    override fun startDm(targetUserId: String): RoomSummary {
        require(targetUserId.isNotBlank()) { "Target user ID cannot be empty." }
        val dm = chatApi.getOrCreateDm(targetUserId)
        if (dm.kind != "dm") {
            throw IllegalStateException("Server returned non-DM room (${dm.kind}) for DM with $targetUserId.")
        }
        withCacheWrite(dirtyRoomIds = emptySet()) { snap ->
            val existingPeer = snap.dmPeerByRoom[dm.id]
            if (existingPeer != null && existingPeer != targetUserId) {
                throw IllegalStateException(
                    "Server mapped DM for $targetUserId to room ${dm.id} already bound to $existingPeer.",
                )
            }
            localRoomCreations[dm.id] = roomMutationVersion.incrementAndGet()
            snap.rooms[dm.id] = dm
            snap.dmPeerByRoom[dm.id] = targetUserId
            if (snap.dmPinsResetByKeyLoss && existingPeer == null && dm.lastSeq > 0L) {
                snap.unverifiedDmRoomIds += dm.id
            }
        }
        return dm
    }

    override fun cachedRooms(): List<RoomSummary> = withCacheRead { it.rooms.values.toList() }

    override fun cachedMessages(roomId: String): List<CachedMessage> = withCacheRead { snap ->
        ensureRoomReadableLocked(snap, roomId)
        snap.messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()
    }

    override fun cachedRoomPage(roomId: String): RoomSyncPage = withCacheRead { snap ->
        ensureRoomReadableLocked(snap, roomId)
        val msgs = snap.messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()
        val oldestBoundary = snap.oldestSyncedSeqByRoom[roomId]
            ?: (msgs.firstOrNull()?.seq ?: 0L)
        val moreOlder = snap.hasMoreByRoom[roomId] ?: (oldestBoundary > 1L)
        RoomSyncPage(
            messages = msgs,
            hasMore = moreOlder,
            syncedSeq = snap.syncedSeqByRoom[roomId] ?: 0L,
        )
    }

    /**
     * Looks up a cached [FileAttachmentDescriptor] by server [attachmentId] from the
     * Keystore-sealed local cache so UI flows can recover pending downloads across recreation
     * without placing attachment keys into saved instance state.
     */
    fun findAttachmentDescriptor(attachmentId: String): FileAttachmentDescriptor? = withCacheRead { snap ->
        snap.messagesByRoom.values
            .asSequence()
            .flatMap { it.values.asSequence() }
            .flatMap { it.attachments().asSequence() }
            .firstOrNull { it.blob.attachmentId == attachmentId }
    }

    /**
     * Pulls the latest messages for [roomId], drains pending room keys, decrypts all
     * `e2ee_room_v1` envelopes locally, and persists the encrypted cache.
     */
    fun syncRoom(roomId: String, limit: Int = 50): List<CachedMessage> =
        syncRoomPage(roomId, limit).messages

    /**
     * Pulls new messages for [roomId], reconciles edits/deletions for already-cached messages,
     * retries any `WAITING_FOR_KEY` messages after draining newly delivered room keys, and
     * reports whether older pages remain on the server.
     *
     * Uses `syncedSeqByRoom[roomId]` (the last contiguous server-sync sequence, kept separate
     * from locally sent messages) so local sends before catch-up never skip incoming messages.
     */
    override fun syncRoomPage(
        roomId: String,
        limit: Int,
        markRead: Boolean,
    ): RoomSyncPage = roomSyncLock(roomId).withLock {
        runCatching { crypto.receiveToDevice() }
        val (prevSyncedSeq, existingCached) = withCacheRead { snap ->
            ensureRoomReadableLocked(snap, roomId)
            val synced = snap.syncedSeqByRoom[roomId] ?: 0L
            val existing = snap.messagesByRoom[roomId]?.values?.toList().orEmpty()
            synced to existing
        }
        val fetched = ArrayList<WireMessage>()
        var initialHasMore: Boolean? = null
        if (prevSyncedSeq > 0L) {
            var cursor = prevSyncedSeq
            for (pageIndex in 0 until MAX_CATCHUP_PAGES) {
                val page = chatApi.listMessages(roomId = roomId, afterSeq = cursor, limit = limit)
                val matched = page.messages.filter { it.roomId == roomId }
                if (matched.isEmpty()) break
                fetched += matched
                val nextCursor = matched.maxOf { it.seq }
                if (!page.hasMore || nextCursor <= cursor) break
                cursor = nextCursor
            }
        } else {
            val page = chatApi.listMessages(roomId = roomId, limit = limit)
            fetched += page.messages.filter { it.roomId == roomId }
            initialHasMore = page.hasMore
        }
        val updates = LinkedHashMap<String, CachedMessage>()
        for (w in fetched) {
            updates[w.id] = openWireMessage(roomId, w)
        }

        // Reconcile edits/deletes for a bounded subset of previously cached non-deleted messages
        // (newest window plus a rotating slice of older history) so foreground polling stays O(1)
        // regardless of how much older history has been loaded.
        val allCandidates = existingCached
            .filter { it.state != DecryptState.DELETED && it.id !in updates }
            .sortedByDescending { it.seq }
        val toReconcile = selectBoundedReconcileSlice(roomId, allCandidates)
        if (toReconcile.isNotEmpty()) {
            val stateById = LinkedHashMap<String, MessageFreshness>()
            var stateFetchOk = true
            for (chunk in toReconcile.chunked(STATE_BATCH_SIZE)) {
                val batch = runCatching { chatApi.messageStates(chunk.map { it.id }) }.getOrNull()
                if (batch == null) {
                    stateFetchOk = false
                    break
                }
                for (entry in batch) {
                    stateById[entry.id] = entry
                }
            }
            if (stateFetchOk) {
                for (cached in toReconcile) {
                    val fresh = stateById[cached.id]
                    if (fresh == null || fresh.deleted || (fresh.roomId.isNotEmpty() && fresh.roomId != roomId)) {
                        locallyDeletedMessages += deletedKey(roomId, cached.id)
                        updates[cached.id] = cached.copy(
                            body = "",
                            replyToId = null,
                            state = DecryptState.DELETED,
                            filesJson = null,
                            rawEnvelope = null,
                        )
                    } else if (fresh.editedAtMs != null && fresh.editedAtMs != cached.editedAtMs) {
                        val refetched = runCatching { chatApi.getMessage(roomId, cached.id) }.getOrNull()
                        if (refetched != null && refetched.roomId == roomId && refetched.id == cached.id) {
                            updates[cached.id] = openWireMessage(roomId, refetched)
                        }
                    }
                }
            }
        }

        // Retry decryption for any cached WAITING_FOR_KEY messages whose envelope was retained.
        for (cached in existingCached) {
            if (cached.id in updates) continue
            if (cached.state != DecryptState.WAITING_FOR_KEY) continue
            val rawEnv = cached.rawEnvelope ?: continue
            val retried = retryWaitingMessage(roomId, cached, rawEnv)
            if (retried != null) {
                updates[cached.id] = retried
            }
        }

        val fetchedMinSeq = fetched.minOfOrNull { it.seq } ?: 0L
        val fetchedMaxSeq = fetched.maxOfOrNull { it.seq } ?: 0L
        val writeResult = withConditionalCacheWrite(
            dirtyRoomIds = if (updates.isNotEmpty()) setOf(roomId) else emptySet(),
        ) { snap ->
            var dirty = false
            val existingMap = snap.messagesByRoom[roomId]
            val map = if (updates.isNotEmpty()) {
                snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            } else {
                existingMap
            }
            if (map != null) {
                for ((id, cached) in updates) {
                    if (applyCachedUpdate(roomId, map, id, cached)) {
                        dirty = true
                    }
                }
            }
            if (initialHasMore != null && snap.hasMoreByRoom[roomId] != initialHasMore) {
                snap.hasMoreByRoom[roomId] = initialHasMore
                dirty = true
            }
            if (prevSyncedSeq == 0L && fetchedMinSeq > 0L && snap.oldestSyncedSeqByRoom[roomId] != fetchedMinSeq) {
                snap.oldestSyncedSeqByRoom[roomId] = fetchedMinSeq
                dirty = true
            }
            val currentSynced = snap.syncedSeqByRoom[roomId] ?: 0L
            val nextSynced = maxOf(currentSynced, fetchedMaxSeq)
            if (nextSynced > currentSynced) {
                snap.syncedSeqByRoom[roomId] = nextSynced
                dirty = true
            }
            val sortedMessages = map?.values?.sortedBy { it.seq }.orEmpty()
            val oldestBoundary = snap.oldestSyncedSeqByRoom[roomId]
                ?: (sortedMessages.firstOrNull()?.seq ?: 0L)
            val moreOlder = snap.hasMoreByRoom[roomId] ?: (oldestBoundary > 1L)
            SyncWriteResult(
                messages = sortedMessages,
                hasMore = moreOlder,
                roomSummary = snap.rooms[roomId],
                syncedSeq = nextSynced,
            ) to dirty
        }
        if (markRead) {
            acknowledgeReadInternal(
                roomId = roomId,
                targetReadSeq = writeResult.syncedSeq,
                roomSummary = writeResult.roomSummary,
                force = fetchedMaxSeq > 0L,
            )
        }
        RoomSyncPage(
            messages = writeResult.messages,
            hasMore = writeResult.hasMore,
            syncedSeq = writeResult.syncedSeq,
        )
    }

    /**
     * Acknowledges read progress for [roomId] up to `min(maxSeq, syncedSeqByRoom[roomId])`
     * without syncing new messages. UI callers pass `markRead = false` to [syncRoomPage] and
     * invoke this only while the conversation remains visible so navigating away or backgrounding
     * mid-sync never clears unread messages that were not displayed.
     */
    fun markRoomReadUpToSynced(roomId: String, maxSeq: Long? = null): Boolean =
        acknowledgeRoomReadUpToSynced(roomId, maxSeq) == ReadAckResult.ACKNOWLEDGED

    /**
     * Acknowledges read progress for [roomId] up to `min(maxSeq, syncedSeqByRoom[roomId])`
     * without syncing new messages, distinguishing already up-to-date state ([ReadAckResult.UP_TO_DATE]),
     * a committed server acknowledgement ([ReadAckResult.ACKNOWLEDGED]), and a transient failure
     * ([ReadAckResult.FAILED]) so visible screens can retry with backoff.
     */
    override fun acknowledgeRoomReadUpToSynced(roomId: String, maxSeq: Long?): ReadAckResult {
        val (syncedSeq, roomSummary) = withCacheRead { snap ->
            (snap.syncedSeqByRoom[roomId] ?: 0L) to snap.rooms[roomId]
        }
        val targetReadSeq = if (maxSeq != null) minOf(maxSeq, syncedSeq) else syncedSeq
        return acknowledgeReadInternal(
            roomId = roomId,
            targetReadSeq = targetReadSeq,
            roomSummary = roomSummary,
            force = false,
        )
    }

    private fun acknowledgeReadInternal(
        roomId: String,
        targetReadSeq: Long,
        roomSummary: RoomSummary?,
        force: Boolean,
    ): ReadAckResult {
        val needsMarkRead = targetReadSeq > 0L && (
            force ||
                roomSummary == null ||
                roomSummary.unreadCount > 0 ||
                targetReadSeq > roomSummary.lastReadSeq
            )
        if (!needsMarkRead) return ReadAckResult.UP_TO_DATE
        val marked = runCatching {
            chatApi.markRead(roomId, targetReadSeq)
            true
        }.getOrDefault(false)
        if (!marked) return ReadAckResult.FAILED
        withConditionalCacheWrite(dirtyRoomIds = emptySet()) { snap ->
            val room = snap.rooms[roomId]
            if (room == null) {
                Unit to false
            } else {
                val nextLastSeq = maxOf(room.lastSeq, targetReadSeq)
                val nextLastRead = maxOf(room.lastReadSeq, targetReadSeq)
                val updated = room.copy(
                    lastSeq = nextLastSeq,
                    lastReadSeq = nextLastRead,
                    unreadCount = if (nextLastRead >= nextLastSeq) 0 else room.unreadCount,
                )
                if (updated != room) {
                    snap.rooms[roomId] = updated
                    Unit to true
                } else {
                    Unit to false
                }
            }
        }
        return ReadAckResult.ACKNOWLEDGED
    }

    /**
     * Fetches the next older page for [roomId] using `beforeSeq` from the oldest contiguous
     * fetched-page boundary (or an explicit [beforeSeq] override), decrypts, and merges into the
     * local cache.
     */
    override fun loadOlderMessages(roomId: String, limit: Int, beforeSeq: Long?): RoomSyncPage =
        roomSyncLock(roomId).withLock {
            val cursor = beforeSeq ?: withCacheRead { snap ->
                snap.oldestSyncedSeqByRoom[roomId]?.takeIf { it > 0L }
                    ?: snap.messagesByRoom[roomId]?.values?.minOfOrNull { it.seq }
            }
            if (cursor == null || cursor <= 1L) {
                val (existing, synced) = withCacheWrite(dirtyRoomIds = emptySet()) { snap ->
                    snap.hasMoreByRoom[roomId] = false
                    val msgs = snap.messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()
                    msgs to (snap.syncedSeqByRoom[roomId] ?: 0L)
                }
                return@withLock RoomSyncPage(messages = existing, hasMore = false, syncedSeq = synced)
            }
            runCatching { crypto.receiveToDevice() }
            val page = chatApi.listMessages(roomId = roomId, beforeSeq = cursor, limit = limit)
            val matched = page.messages.filter { it.roomId == roomId }
            val decrypted = matched.map { it.id to openWireMessage(roomId, it) }
            val oldestFetched = matched.minOfOrNull { it.seq }
            val (merged, synced) = withCacheWrite(
                dirtyRoomIds = if (decrypted.isNotEmpty()) setOf(roomId) else emptySet(),
            ) { snap ->
                val map = snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
                for ((id, cached) in decrypted) {
                    applyCachedUpdate(roomId, map, id, cached)
                }
                if (oldestFetched != null) {
                    val prevOldest = snap.oldestSyncedSeqByRoom[roomId]
                    if (beforeSeq == null || prevOldest == null || prevOldest <= 0L || beforeSeq == prevOldest) {
                        snap.oldestSyncedSeqByRoom[roomId] = if (prevOldest == null || prevOldest <= 0L) {
                            oldestFetched
                        } else {
                            minOf(prevOldest, oldestFetched)
                        }
                    }
                }
                snap.hasMoreByRoom[roomId] = page.hasMore
                map.values.sortedBy { it.seq } to (snap.syncedSeqByRoom[roomId] ?: 0L)
            }
            RoomSyncPage(messages = merged, hasMore = page.hasMore, syncedSeq = synced)
        }

    fun sendTextMessage(
        roomId: String,
        body: String,
        replyToId: String? = null,
        idempotencyKey: String = UUID.randomUUID().toString(),
    ): CachedMessage {
        val clean = body.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        val members = resolveVerifiedMembers(roomId)
        val ref = idempotencyKey.ifBlank { UUID.randomUUID().toString() }
        val inner = RoomMessageInner(
            roomId = roomId,
            type = if (replyToId != null) "reply" else "text",
            body = clean,
            replyToId = replyToId,
            ref = ref,
        )
        val envelope = crypto.encryptRoomMessage(roomId, members, inner)
        val wire = chatApi.sendMessage(
            roomId = roomId,
            ciphertextEnvelope = envelope,
            replyToId = replyToId,
            idempotencyKey = ref,
        )
        if (wire.roomId != roomId) {
            throw IllegalStateException("Server returned a message for room ${wire.roomId}, expected $roomId.")
        }
        val cached = openWireMessage(roomId, wire)
        withConditionalCacheWrite(dirtyRoomIds = setOf(roomId)) { snap ->
            val map = snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            Unit to applyCachedUpdate(roomId, map, wire.id, cached)
        }
        runCatching { crypto.flushBackup() }
        return cached
    }

    fun sendEncryptedAttachment(
        roomId: String,
        filename: String,
        mimeType: String,
        plaintextBytes: ByteArray,
        caption: String = "",
        replyToId: String? = null,
        idempotencyKey: String = UUID.randomUUID().toString(),
    ): CachedMessage {
        val uploadLimit = minOf(AttachmentCipher.maxPlaintextBytes(), MAX_IN_MEMORY_ATTACHMENT_BYTES)
        require(plaintextBytes.size <= uploadLimit) {
            "Attachment exceeds the ${uploadLimit / (1024 * 1024)} MiB in-memory upload limit."
        }
        val members = resolveVerifiedMembers(roomId)
        val (ciphertext, rawBlob) = AttachmentCipher.encryptBlob(plaintextBytes, AttachmentBlobKind.FILE)
        val attachmentId = chatApi.uploadEncryptedAttachment(roomId, ciphertext)
        val fileDesc = FileAttachmentDescriptor(
            blob = rawBlob.copy(attachmentId = attachmentId),
            name = AttachmentCipher.cleanName(filename),
            mimeType = AttachmentCipher.cleanMime(mimeType),
        )
        val filesJson = JSONArray().put(fileDesc.toJson()).toString()
        val ref = idempotencyKey.ifBlank { UUID.randomUUID().toString() }
        val inner = RoomMessageInner(
            roomId = roomId,
            type = "attachment",
            body = caption.trim(),
            replyToId = replyToId,
            ref = ref,
            filesJson = filesJson,
        )
        val envelope = crypto.encryptRoomMessage(roomId, members, inner)
        val wire = chatApi.sendMessage(
            roomId = roomId,
            ciphertextEnvelope = envelope,
            replyToId = replyToId,
            idempotencyKey = ref,
            attachmentIds = listOf(attachmentId),
        )
        if (wire.roomId != roomId) {
            throw IllegalStateException("Server returned a message for room ${wire.roomId}, expected $roomId.")
        }
        val cached = openWireMessage(roomId, wire)
        withConditionalCacheWrite(dirtyRoomIds = setOf(roomId)) { snap ->
            val map = snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            Unit to applyCachedUpdate(roomId, map, wire.id, cached)
        }
        runCatching { crypto.flushBackup() }
        return cached
    }

    fun downloadAndDecryptAttachment(descriptor: FileAttachmentDescriptor): ByteArray {
        val downloadLimit = minOf(AttachmentCipher.maxPlaintextBytes(), MAX_IN_MEMORY_ATTACHMENT_BYTES)
        require(isWithinInMemoryAttachmentLimit(descriptor)) {
            "Attachment exceeds the ${downloadLimit / (1024 * 1024)} MiB in-memory download limit."
        }
        val ciphertext = chatApi.downloadAttachment(
            attachmentId = descriptor.blob.attachmentId,
            maxBytes = descriptor.blob.ciphertextSize + 1024,
        )
        return AttachmentCipher.decryptBlob(ciphertext, descriptor.blob, AttachmentBlobKind.FILE)
    }

    fun editMessage(roomId: String, messageId: String, newBody: String): CachedMessage {
        val clean = newBody.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        val existing = withCacheRead { snap -> snap.messagesByRoom[roomId]?.get(messageId) }
            ?: runCatching { chatApi.getMessage(roomId, messageId) }
                .getOrNull()
                ?.takeIf { it.roomId == roomId && it.id == messageId }
                ?.let { openWireMessage(roomId, it) }
        val members = resolveVerifiedMembers(roomId)
        val inner = RoomMessageInner(
            roomId = roomId,
            type = "edit",
            body = clean,
            replyToId = existing?.replyToId,
            messageId = messageId,
            filesJson = existing?.filesJson,
        )
        val envelope = crypto.encryptRoomMessage(roomId, members, inner)
        val wire = chatApi.editMessage(roomId, messageId, envelope)
        if (wire.roomId != roomId || wire.id != messageId) {
            throw IllegalStateException("Server returned an unexpected edit response for room ${wire.roomId}, message ${wire.id}.")
        }
        val cached = openWireMessage(roomId, wire)
        withCacheWrite(dirtyRoomIds = setOf(roomId)) { snap ->
            val map = snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            applyCachedUpdate(roomId, map, wire.id, cached)
        }
        return cached
    }

    /**
     * Resolves encryption recipients for [roomId] and enforces DM peer binding so a compromised
     * server cannot inject an additional recipient or swap the peer before room-key distribution.
     */
    private fun resolveVerifiedMembers(roomId: String): List<String> {
        val detail = chatApi.getRoom(roomId)
        if (detail.room.id != roomId) {
            throw IllegalStateException("Server returned room ${detail.room.id}, expected $roomId.")
        }
        val members = detail.memberIds.ifEmpty { listOf(userId) }.distinct()
        val (cachedRoom, pinnedDmPeer) = withCacheRead { snap ->
            snap.rooms[roomId] to snap.dmPeerByRoom[roomId]
        }
        val isDm = detail.room.kind == "dm" || cachedRoom?.kind == "dm" || pinnedDmPeer != null
        if (!isDm) {
            return members
        }
        if (pinnedDmPeer != null) {
            val expected = setOf(userId, pinnedDmPeer)
            if (detail.room.kind != "dm" || members.toSet() != expected) {
                throw IllegalStateException(
                    "DM membership mismatch for room $roomId: expected $expected, server reported ${members.toSet()}.",
                )
            }
            return members
        }
        if (userId !in members || members.size > 2) {
            throw IllegalStateException(
                "Invalid DM membership for room $roomId: server reported ${members.toSet()}.",
            )
        }
        val inferredPeer = members.firstOrNull { it != userId } ?: userId
        withConditionalCacheWrite(dirtyRoomIds = emptySet()) { snap ->
            if (snap.dmPeerByRoom[roomId] == null) {
                snap.dmPeerByRoom[roomId] = inferredPeer
                if (snap.dmPinsResetByKeyLoss) {
                    // Local pins were lost after permanent key loss: never silently treat the
                    // server-supplied peer as verified until the user confirms keys.
                    snap.unverifiedDmRoomIds += roomId
                }
                Unit to true
            } else {
                Unit to false
            }
        }
        return members
    }

    override fun deleteMessage(roomId: String, messageId: String) {
        chatApi.deleteMessage(roomId, messageId)
        locallyDeletedMessages += deletedKey(roomId, messageId)
        val changed = cacheLock.withLock {
            if (closed.get()) return@withLock false
            val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
            ensureRoomReadableLocked(snap, roomId)
            val existing = snap.messagesByRoom[roomId]?.get(messageId)
            if (existing != null && existing.state != DecryptState.DELETED) {
                snap.messagesByRoom[roomId]!![messageId] = existing.copy(
                    body = "",
                    replyToId = null,
                    state = DecryptState.DELETED,
                    filesJson = null,
                    rawEnvelope = null,
                )
                persistSnapshotLocked(snap, dirtyRoomIds = setOf(roomId))
                true
            } else {
                false
            }
        }
        if (changed) notifyCacheListeners()
    }

    /**
     * Runs on-device search over cached decrypted messages and validates every candidate ID
     * with `POST /api/v1/messages/state` so deleted, edited, or left-room messages never appear.
     */
    override fun searchOnDevice(query: String, limit: Int): List<SearchHit> {
        val local = withCacheRead { snap -> OnDeviceSearch.searchLocal(snap, query, limit) }
        if (local.isEmpty()) return emptyList()
        val states = chatApi.messageStates(local.map { it.message.id })
        val valid = OnDeviceSearch.pruneWithServerStates(local, states)
        val validIds = valid.map { it.message.id }.toSet()
        val stateById = states.associateBy { it.id }
        val stale = local.filter { it.message.id !in validIds }
        if (stale.isNotEmpty()) {
            val refreshed = LinkedHashMap<Pair<String, String>, CachedMessage>()
            val tombstoned = ArrayList<SearchHit>()
            val removed = ArrayList<SearchHit>()
            for (hit in stale) {
                val fresh = stateById[hit.message.id]
                if (fresh != null && fresh.deleted && (fresh.roomId.isEmpty() || fresh.roomId == hit.roomId)) {
                    tombstoned += hit
                } else if (fresh == null || (fresh.roomId.isNotEmpty() && fresh.roomId != hit.roomId)) {
                    removed += hit
                } else if (fresh.editedAtMs != null && fresh.editedAtMs != hit.message.editedAtMs) {
                    // Retain edited messages in the timeline by refetching instead of deleting them.
                    val wire = runCatching { chatApi.getMessage(hit.roomId, hit.message.id) }.getOrNull()
                    if (wire != null && wire.roomId == hit.roomId && wire.id == hit.message.id) {
                        refreshed[hit.roomId to hit.message.id] = openWireMessage(hit.roomId, wire)
                    }
                }
            }
            if (tombstoned.isNotEmpty() || removed.isNotEmpty() || refreshed.isNotEmpty()) {
                for (hit in tombstoned) {
                    locallyDeletedMessages += deletedKey(hit.roomId, hit.message.id)
                }
                for (hit in removed) {
                    locallyDeletedMessages += deletedKey(hit.roomId, hit.message.id)
                }
                val changed = cacheLock.withLock {
                    if (closed.get()) return@withLock false
                    val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
                    val dirtyRooms = LinkedHashSet<String>()
                    for (hit in tombstoned) {
                        val current = snap.messagesByRoom[hit.roomId]?.get(hit.message.id)
                        if (current != null && current.state != DecryptState.DELETED) {
                            snap.messagesByRoom[hit.roomId]!![hit.message.id] = current.copy(
                                body = "",
                                replyToId = null,
                                state = DecryptState.DELETED,
                                filesJson = null,
                                rawEnvelope = null,
                            )
                            dirtyRooms += hit.roomId
                        }
                    }
                    for (hit in removed) {
                        val current = snap.messagesByRoom[hit.roomId]?.get(hit.message.id)
                        if (current != null && current.editedAtMs == hit.message.editedAtMs) {
                            snap.messagesByRoom[hit.roomId]?.remove(hit.message.id)
                            dirtyRooms += hit.roomId
                        }
                    }
                    for ((key, updated) in refreshed) {
                        val map = snap.messagesByRoom.getOrPut(key.first) { LinkedHashMap() }
                        if (applyCachedUpdate(key.first, map, key.second, updated)) {
                            dirtyRooms += key.first
                        }
                    }
                    if (dirtyRooms.isNotEmpty()) {
                        persistSnapshotLocked(snap, dirtyRoomIds = dirtyRooms)
                    }
                    dirtyRooms.isNotEmpty()
                }
                if (changed) notifyCacheListeners()
            }
        }
        return valid
    }

    /**
     * Background notification pull returning only the aggregate unread message count with
     * zero plaintext (no room names, sender names, or message bodies).
     */
    fun pollUnreadNotificationCount(): Int {
        val rooms = chatApi.listRooms()
        return rooms.sumOf { it.unreadCount.coerceAtLeast(0) }
    }

    private fun deletedKey(roomId: String, messageId: String): String = "$roomId\n$messageId"

    private fun selectBoundedReconcileSlice(
        roomId: String,
        descendingCandidates: List<CachedMessage>,
    ): List<CachedMessage> {
        if (descendingCandidates.size <= MAX_RECONCILE_PER_SYNC) {
            reconcileOlderCursorByRoom.remove(roomId)
            return descendingCandidates
        }
        val recent = descendingCandidates.take(RECENT_RECONCILE_WINDOW)
        val older = descendingCandidates.drop(RECENT_RECONCILE_WINDOW)
        val olderBudget = MAX_RECONCILE_PER_SYNC - recent.size
        val start = (reconcileOlderCursorByRoom[roomId] ?: 0) % older.size
        val olderSlice = ArrayList<CachedMessage>(olderBudget)
        for (i in 0 until minOf(olderBudget, older.size)) {
            olderSlice += older[(start + i) % older.size]
        }
        reconcileOlderCursorByRoom[roomId] = (start + olderSlice.size) % older.size
        return recent + olderSlice
    }

    /**
     * Merges [incoming] into [map] without letting an older concurrent fetch resurrect a deleted
     * message or revert a newer edit.
     */
    private fun applyCachedUpdate(
        roomId: String,
        map: MutableMap<String, CachedMessage>,
        id: String,
        incoming: CachedMessage,
    ): Boolean {
        val existing = map[id]
        if (existing?.state == DecryptState.DELETED) return false
        if (deletedKey(roomId, id) in locallyDeletedMessages && incoming.state != DecryptState.DELETED) {
            if (existing == null) {
                map[id] = incoming.copy(
                    body = "",
                    replyToId = null,
                    state = DecryptState.DELETED,
                    filesJson = null,
                    rawEnvelope = null,
                )
                return true
            }
            return false
        }
        if (existing != null && incoming.state != DecryptState.DELETED) {
            val existingEdited = existing.editedAtMs
            val incomingEdited = incoming.editedAtMs
            if (existingEdited != null && (incomingEdited == null || incomingEdited < existingEdited)) {
                return false
            }
        }
        if (existing == incoming) return false
        map[id] = incoming
        return true
    }

    private fun openWireMessage(expectedRoomId: String, w: WireMessage): CachedMessage {
        require(w.roomId == expectedRoomId) {
            "Server returned a message for room ${w.roomId}, expected $expectedRoomId."
        }
        if (w.deleted) {
            return CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = null,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.DELETED,
            )
        }
        if (w.encoding != "e2ee_room_v1") {
            return CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = null,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = "Unsupported unencrypted message format.",
            )
        }
        return when (val dec = crypto.decryptRoomMessage(SealedRoomMessage(w.id, expectedRoomId, w.senderId, w.body))) {
            is DecryptedMessageResult.Decrypted -> CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = dec.inner.body,
                replyToId = dec.inner.replyToId,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.DECRYPTED,
                authenticated = dec.authenticated,
                restoredFromBackup = dec.restoredFromBackup,
                filesJson = dec.inner.filesJson,
                serverAttachmentIds = w.attachmentIds,
            )
            is DecryptedMessageResult.WaitingForKey -> CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = null,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.WAITING_FOR_KEY,
                errorReason = "Waiting for decryption key.",
                serverAttachmentIds = w.attachmentIds,
                rawEnvelope = w.body,
            )
            is DecryptedMessageResult.Failed -> CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = null,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = dec.reason,
            )
        }
    }

    private fun retryWaitingMessage(roomId: String, cached: CachedMessage, rawEnvelope: String): CachedMessage? {
        return when (val dec = crypto.decryptRoomMessage(SealedRoomMessage(cached.id, roomId, cached.senderId, rawEnvelope))) {
            is DecryptedMessageResult.Decrypted -> cached.copy(
                body = dec.inner.body,
                replyToId = dec.inner.replyToId,
                state = DecryptState.DECRYPTED,
                errorReason = null,
                authenticated = dec.authenticated,
                restoredFromBackup = dec.restoredFromBackup,
                filesJson = dec.inner.filesJson,
                rawEnvelope = null,
            )
            is DecryptedMessageResult.WaitingForKey -> null
            is DecryptedMessageResult.Failed -> cached.copy(
                body = "",
                replyToId = null,
                state = DecryptState.FAILED,
                errorReason = dec.reason,
                rawEnvelope = null,
            )
        }
    }

    companion object {
        private const val MAX_CATCHUP_PAGES = 20
        private const val STATE_BATCH_SIZE = 100
        internal const val MAX_RECONCILE_PER_SYNC = 100
        private const val RECENT_RECONCILE_WINDOW = 50

        /**
         * Memory-safe cap for in-memory attachment encryption, upload, download, and decryption on
         * low-RAM Android devices (bounds plaintext + ciphertext + HTTP buffer well below 256 MiB).
         */
        const val MAX_IN_MEMORY_ATTACHMENT_BYTES = 16 * 1024 * 1024

        fun isWithinInMemoryAttachmentLimit(descriptor: FileAttachmentDescriptor): Boolean {
            val limit = minOf(AttachmentCipher.maxPlaintextBytes(), MAX_IN_MEMORY_ATTACHMENT_BYTES)
            val chunkSize = descriptor.blob.chunkSize
            if (chunkSize !in AttachmentCipher.MIN_CHUNK_SIZE..AttachmentCipher.MAX_CHUNK_SIZE) return false
            val maxCiphertext = AttachmentCipher.ciphertextSize(limit, chunkSize)
            return descriptor.blob.plaintextSize in 0..limit &&
                descriptor.blob.ciphertextSize in 0..maxCiphertext
        }
    }
}
