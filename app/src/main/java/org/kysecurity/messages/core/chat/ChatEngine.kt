package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.crypto.AttachmentBlobKind
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.DecryptedMessageResult
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.core.crypto.MessageVersion
import org.kysecurity.messages.core.crypto.NoReachableDeviceException
import org.kysecurity.messages.core.crypto.RoomMembersUnknownException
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

/** The message was edited elsewhere in the meantime, so an edit wasn't saved. [current] is what it reads now. */
class EditConflictException(val current: CachedMessage, cause: Throwable) :
    IllegalStateException("This message was edited in the meantime. Look at it again before you edit it.", cause)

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
    private val clockMs: () -> Long = System::currentTimeMillis,
    backupPauseMs: (failures: Int) -> Long = KeyBackupJob::growingPause,
    /** How long messages wait at most until the key backup has their new keys. */
    private val keySaveMs: Long = 2_000L,
    /** On hosted, only end-to-end encrypted messages are taken ([isRefused]). */
    private val hosted: Boolean = false,
) : ChatSession {
    private val closed = AtomicBoolean(false)
    private var cachedSnapshot: ChatSnapshot? = null
    private val cacheListeners = CopyOnWriteArrayList<() -> Unit>()
    private val locallyDeletedMessages = ConcurrentHashMap.newKeySet<String>()
    private val roomMutationVersion = AtomicLong(0L)
    private val filesRefetchedAt = ConcurrentHashMap<String, Long>()

    /** The `edited_at` of the server's version that didn't open or was older when it was loaded again ([NOT_LOADED]: none came), and when that was. */
    private val askedAt = ConcurrentHashMap<String, Pair<Long, Long>>()
    private val localRoomCreations = ConcurrentHashMap<String, Long>()
    private val bootstrapGeneration = AtomicLong(0L)
    private var lastCommittedBootstrapGen = 0L
    private val reconcileOlderCursorByRoom = ConcurrentHashMap<String, Int>()
    private val roomSyncLocks = ConcurrentHashMap<String, ReentrantLock>()

    /** Names from the last directory answer, so that an error text never waits for the server. */
    @Volatile
    private var directoryNames: Map<String, String> = emptyMap()

    @Volatile
    var lastBootstrapCalls: Map<String, CallState> = emptyMap()
        private set

    @Volatile
    var lastBootstrapSfuAvailable: Boolean = false
        private set

    private val keyBackup = KeyBackupJob(backupPauseMs, hurry = { crypto.hasUnsavedKeys }) { crypto.flushBackup() }

    /** Only for keys that wait on the server because the members of their room couldn't be loaded. */
    private val keyReceipt = KeyBackupJob(backupPauseMs) {
        try {
            crypto.receiveToDevice()
        } finally {
            keyBackup.ask()
        }
        openWaiting()
    }

    init {
        crypto.backupRooms = { withCacheRead { it.rooms.keys.toSet() } }
    }

    private fun roomSyncLock(roomId: String): ReentrantLock =
        roomSyncLocks.computeIfAbsent(roomId) { ReentrantLock() }

    /**
     * Marks this engine instance closed under [cacheLock] so any in-flight blocking operation
     * still running after account teardown or sign-out can no longer write to [storage].
     */
    fun close() {
        keyBackup.close()
        keyReceipt.close()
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

    /**
     * Takes in the room keys that wait on the server and has them backed up, so that somebody who
     * only reads can restore those messages too. Neither ever stops a sync.
     */
    private fun receiveKeys() {
        runCatching { crypto.receiveToDevice() }.onFailure { if (it is RoomMembersUnknownException) keyReceipt.ask() }
        keyBackup.ask()
    }

    /** Opens what waited for keys that have come in meanwhile. */
    private fun openWaiting() {
        val rooms = withCacheRead { snap ->
            snap.messagesByRoom.filterValues { room -> room.values.any { it.state == DecryptState.WAITING_FOR_KEY } }.keys.toList()
        }
        for (room in rooms) runCatching { syncRoomPage(room, markRead = false) }
    }

    override fun syncBootstrap(): List<RoomSummary> {
        // Drain any pending to-device room keys before updating room summaries.
        receiveKeys()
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
        // Keys of a room that is new here had to wait for this list.
        keyBackup.ask()
        return rooms
    }

    override fun listDirectoryUsers(): List<DirectoryUser> = chatApi.listUsers().also { users ->
        directoryNames = users.associate { it.id to it.displayName.ifBlank { it.username } }
    }

    override fun roomContactKeys(roomId: String): List<RoomContactKey> {
        val members = resolveVerifiedMembers(roomId).filter { it != userId }
        val names = if (runCatching { listDirectoryUsers() }.isSuccess) directoryNames else emptyMap()
        val keys = crypto.contactKeys(members).associateBy { it.userId }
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

    /** Whether the server's room list no longer has [roomId]. Before this engine's first list nothing was taken off. */
    private fun isRoomGoneLocked(snap: ChatSnapshot, roomId: String): Boolean =
        lastCommittedBootstrapGen > 0 && roomId !in snap.rooms

    /** The kept messages of [roomId], or null when the room is gone: an answer that comes in after that isn't kept. */
    private fun roomMessagesLocked(snap: ChatSnapshot, roomId: String): MutableMap<String, CachedMessage>? =
        if (isRoomGoneLocked(snap, roomId)) null else snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }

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
    }.map(::asShown)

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
    }.let { page -> page.copy(messages = page.messages.map(::asShown)) }

    /** Whether the kept text of [m] is an older version than one this device already showed. */
    private fun isOlder(m: CachedMessage): Boolean =
        m.state == DecryptState.DECRYPTED &&
            !MessageVersion.mayShow(crypto.shownVersion(m.roomId, m.senderId, m.id), m.version)

    /** Whether the cache lacks the newest text of [m] that this device already showed: it holds an older one, or none that opens. */
    private fun isBehind(m: CachedMessage): Boolean = m.state != DecryptState.DELETED && !m.lost &&
        (m.errorReason == MessageVersion.OLDER || !MessageVersion.mayShow(crypto.shownVersion(m.roomId, m.senderId, m.id), m.version))

    /** Whether this version from the server is known to go before [held], the readable one on this phone. */
    private fun CachedMessage.isOlderThan(held: CachedMessage): Boolean =
        errorReason == MessageVersion.OLDER || isRefused(this) || (state == DecryptState.DECRYPTED && !replaces(held))

    /** [m] as it may be shown: the version record and the text are stored one after the other, so a text can be behind. */
    private fun asShown(m: CachedMessage): CachedMessage = if (isOlder(m)) {
        m.copy(body = "", replyToId = null, state = DecryptState.FAILED, errorReason = MessageVersion.OLDER, filesJson = null, plainIds = null)
    } else {
        withKnownNameOnly(m)
    }

    /** Whether [m] is a hosted message that was not end-to-end encrypted. Nothing of its content is kept. */
    private fun isRefused(m: CachedMessage): Boolean =
        hosted && m.state == DecryptState.FAILED && (m.errorReason == REFUSED || m.errorReason == UNENCRYPTED)

    /** Whether only the server says who sent [m]: nothing in it was opened. */
    private fun isUnsigned(m: CachedMessage): Boolean = hosted && (m.state == DecryptState.DELETED || isRefused(m))

    /** [m] as it may be shown: without the sender the server names beside one that [isUnsigned], only with a name from the directory. */
    private fun withKnownNameOnly(m: CachedMessage): CachedMessage = if (isUnsigned(m)) {
        m.copy(
            senderId = "",
            senderName = directoryNames[m.senderId].orEmpty(),
            nameFromDirectory = true,
            errorReason = REFUSED.takeIf { isRefused(m) },
            authenticated = false,
        )
    } else {
        m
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
        receiveKeys()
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
        // The cached copy an update was made from: such an update already says what became of its files.
        val madeFrom = HashMap<String, CachedMessage>()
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
                val batch = runCatching { chatApi.messageStates(chunk.associate { it.id to it.roomId }) }.getOrNull()
                if (batch == null) {
                    stateFetchOk = false
                    break
                }
                for (entry in batch) {
                    stateById[entry.id] = entry
                }
            }
            if (stateFetchOk) {
                var refusedLeft = MAX_REFUSED_RELOADS_PER_SYNC
                for (cached in toReconcile) {
                    // One that is left out wasn't named deleted: it goes with its room, or stays.
                    val fresh = stateById[cached.id] ?: continue
                    if (fresh.deleted || (fresh.roomId.isNotEmpty() && fresh.roomId != roomId)) {
                        locallyDeletedMessages += deletedKey(roomId, cached.id)
                        updates[cached.id] = cached.tombstone()
                    } else if (fresh.lost != cached.lost) {
                        // Lost in a restore of the server, or back after another one. The mark goes first and by itself:
                        // the server's text may be older than this one. The next check compares the texts.
                        updates[cached.id] = cached.copy(lost = fresh.lost)
                        madeFrom[cached.id] = cached
                    } else if (fresh.lost) {
                        continue
                    } else if (!fresh.isSameEditAs(cached) || isBehind(cached) || isRefused(cached)) {
                        if (askedJustNow(cached, fresh.editedAtMs ?: 0L)) continue
                        // The server's times don't say whether there is an encrypted version by now: asked for again, a few at a time.
                        if (isRefused(cached) && refusedLeft-- <= 0) continue
                        reload(cached)?.takeUnless { isRefused(it) && !isRefused(cached) }
                            ?.let { updates[cached.id] = it.keepingFilesOf(cached) }
                    }
                }
            }
        }

        // Retry any cached message that waits for a key, or whose files do.
        for (cached in existingCached) {
            if (cached.id in updates) continue
            val retried = when (cached.state) {
                DecryptState.WAITING_FOR_KEY -> cached.rawEnvelope?.let { openEnvelope(cached, it, cached.rawOriginal) }
                DecryptState.DECRYPTED -> cached.rawOriginal?.let { retryFiles(cached, it) }
                else -> null
            }
            if (retried != null && retried != cached) {
                updates[cached.id] = retried
                madeFrom[cached.id] = cached
            }
        }

        // Ask again for messages whose files were withheld or didn't open, a few at a time. Not while the mark of a lost one
        // changes: that goes by itself.
        existingCached.sortedByDescending { it.seq }
            .map { it to (updates[it.id] ?: it) }
            .filter { (cached, current) -> !cached.lost && !current.lost && current.filesIncomplete() && filesRefetchDue(current) }
            .take(MAX_FILES_REFETCH_PER_SYNC)
            .forEach { (cached, current) ->
                refetchFiles(current)?.let {
                    updates[cached.id] = it
                    if (current == cached) madeFrom[cached.id] = cached
                }
            }

        val fetchedMinSeq = fetched.minOfOrNull { it.seq } ?: 0L
        val fetchedMaxSeq = fetched.maxOfOrNull { it.seq } ?: 0L
        val writeResult = withConditionalCacheWrite(
            dirtyRoomIds = if (updates.isNotEmpty()) setOf(roomId) else emptySet(),
        ) { snap ->
            if (isRoomGoneLocked(snap, roomId)) {
                return@withConditionalCacheWrite SyncWriteResult(emptyList(), hasMore = false, roomSummary = null, syncedSeq = 0L) to false
            }
            var dirty = false
            val existingMap = snap.messagesByRoom[roomId]
            val map = if (updates.isNotEmpty()) {
                snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }
            } else {
                existingMap
            }
            if (map != null) {
                for ((id, cached) in updates) {
                    if (applyCachedUpdate(roomId, map, id, cached, madeFrom[id])) {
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
            messages = writeResult.messages.map(::asShown),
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

    /** Whether the server's version of [m], edited at [editedAtMs] if known, was asked for a moment ago and wasn't taken. */
    private fun askedJustNow(m: CachedMessage, editedAtMs: Long? = null): Boolean {
        val (edited, at) = askedAt[deletedKey(m.roomId, m.id)] ?: return false
        return (editedAtMs == null || editedAtMs == edited) && clockMs() - at in 0 until FILES_REFETCH_MS
    }

    /** The server's copy of [m] now, opened, or null when it can't be loaded. */
    private fun reload(m: CachedMessage): CachedMessage? =
        runCatching { chatApi.getMessage(m.roomId, m.id) }.getOrNull()?.let { openReloaded(m, it) }

    private fun openReloaded(m: CachedMessage, wire: WireMessage): CachedMessage? {
        if (wire.roomId != m.roomId || wire.id != m.id) return null
        val opened = openWireMessage(m.roomId, wire)
        // Neither one that doesn't open nor one that this copy goes before is asked for at every sync.
        if (opened.state != DecryptState.DECRYPTED || (m.state == DecryptState.DECRYPTED && !opened.replaces(m))) {
            askedAt[deletedKey(m.roomId, m.id)] = (wire.editedAtMs ?: 0L) to clockMs()
        }
        return opened
    }

    /**
     * Reads messages again whose newest text the cache lacks, a few at a time, so that a search looks at the newer words.
     * Returns whether some are still to be read.
     */
    private fun reloadOlderTexts(): Boolean {
        fun behind() = withCacheRead { snap -> snap.messagesByRoom.values.flatMap { it.values } }.filter(::isBehind)
        val first = behind()
        if (first.isEmpty()) return false
        for (m in first.filterNot { askedJustNow(it) }.take(MAX_OLDER_RELOADS_PER_SEARCH)) {
            val wire = try {
                chatApi.getMessage(m.roomId, m.id)
            } catch (e: Exception) {
                askedAt[deletedKey(m.roomId, m.id)] = NOT_LOADED to clockMs()
                // Only this message can't be had. After anything else the others would fail, too.
                if (e is AuthApiException && (e.statusCode == 403 || e.statusCode == 404)) continue
                break
            }
            openReloaded(m, wire)?.let(::keepOpened)
        }
        return behind().isNotEmpty()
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
                return@withLock RoomSyncPage(messages = existing.map(::asShown), hasMore = false, syncedSeq = synced)
            }
            receiveKeys()
            val page = chatApi.listMessages(roomId = roomId, beforeSeq = cursor, limit = limit)
            val matched = page.messages.filter { it.roomId == roomId }
            val decrypted = matched.map { it.id to openWireMessage(roomId, it) }
            val oldestFetched = matched.minOfOrNull { it.seq }
            withConditionalCacheWrite(
                dirtyRoomIds = if (decrypted.isNotEmpty()) setOf(roomId) else emptySet(),
            ) { snap ->
                val map = roomMessagesLocked(snap, roomId)
                    ?: return@withConditionalCacheWrite RoomSyncPage(emptyList(), hasMore = false) to false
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
                RoomSyncPage(map.values.sortedBy { it.seq }, page.hasMore, snap.syncedSeqByRoom[roomId] ?: 0L) to true
            }.let { it.copy(messages = it.messages.map(::asShown)) }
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
            filesJson = "[]",
        )
        val envelope = encryptForRoom(roomId, members, inner)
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
            val map = roomMessagesLocked(snap, roomId)
            Unit to (map != null && applyCachedUpdate(roomId, map, wire.id, cached))
        }
        keyBackup.ask()
        return withKnownNameOnly(cached)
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
        val envelope = encryptForRoom(roomId, members, inner)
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
            val map = roomMessagesLocked(snap, roomId)
            Unit to (map != null && applyCachedUpdate(roomId, map, wire.id, cached))
        }
        keyBackup.ask()
        return withKnownNameOnly(cached)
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

    /**
     * Edits a message of this user. If it was edited elsewhere since the version shown here, nothing is
     * overwritten: the message is loaded again and [EditConflictException] says what it reads now, unless
     * it already reads [newBody].
     */
    fun editMessage(roomId: String, messageId: String, newBody: String): CachedMessage {
        val clean = newBody.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        // Fetched again when the cache doesn't say what an edit must carry: an earlier version of the
        // app didn't record it, nor which version an edited text is.
        val cachedNow = withCacheRead { snap -> snap.messagesByRoom[roomId]?.get(messageId) }
        val existing = cachedNow
            ?.takeIf {
                it.state == DecryptState.DELETED ||
                    (it.state == DecryptState.DECRYPTED && it.provenanceJson != null &&
                        (it.editedAtMs == null || it.version.revision > 0L) && !isOlder(it))
            }
            ?: chatApi.getMessage(roomId, messageId)
                .takeIf { it.roomId == roomId && it.id == messageId && (cachedNow == null || it.senderId == cachedNow.senderId) }
                ?.let { openWireMessage(roomId, it) }
        // An edit names the files the message was sent with, never their keys: it goes to whoever is
        // in the room now.
        val original = existing?.takeIf { it.state == DecryptState.DECRYPTED }?.provenanceJson
            ?: throw IllegalStateException("This message cannot be edited here.")
        val members = resolveVerifiedMembers(roomId)
        val inner = RoomMessageInner(
            roomId = roomId,
            type = "edit",
            body = clean,
            replyToId = existing.replyToId,
            messageId = messageId,
            originalJson = original,
            revision = existing.version.revision,
        )
        val envelope = encryptForRoom(roomId, members, inner)
        val wire = try {
            chatApi.editMessage(roomId, messageId, envelope, existing.editedAtMs ?: 0L)
        } catch (e: AuthApiException) {
            if (e.statusCode != 409) throw e
            val opened = reload(existing)?.takeIf { it.senderId == existing.senderId } ?: throw e
            val now = keepOpened(opened)
            if (opened.state == DecryptState.DECRYPTED && opened.body == clean) return now
            throw EditConflictException(now, e)
        }
        if (wire.roomId != roomId || wire.id != messageId || wire.senderId != existing.senderId) {
            throw IllegalStateException("Server returned an unexpected edit response for room ${wire.roomId}, message ${wire.id}.")
        }
        return keepOpened(openWireMessage(roomId, wire))
    }

    /** Stores [opened] unless the cache holds better, and returns what the message reads now. */
    private fun keepOpened(opened: CachedMessage): CachedMessage =
        withConditionalCacheWrite(dirtyRoomIds = setOf(opened.roomId)) { snap ->
            val map = roomMessagesLocked(snap, opened.roomId) ?: return@withConditionalCacheWrite opened to false
            val changed = applyCachedUpdate(opened.roomId, map, opened.id, opened)
            (map[opened.id] ?: opened) to changed
        }.let(::withKnownNameOnly)

    /**
     * [CryptoEngine.encryptRoomMessage], saying in plain words when nobody else could read the message. The first
     * message of a session is ready to send once its key is saved ([awaitKeysSaved]).
     */
    private fun encryptForRoom(roomId: String, members: List<String>, inner: RoomMessageInner): String = try {
        crypto.encryptRoomMessage(roomId, members, inner).also {
            keyBackup.ask()
            awaitKeysSaved(it)
        }
    } catch (e: NoReachableDeviceException) {
        val dm = withCacheRead { snap -> snap.rooms[roomId]?.takeIf { it.kind == "dm" } }
        val name = dm?.name?.takeIf { it.isNotBlank() && it != dm.id }
        val changed = when {
            e.changedUserIds.isEmpty() -> null
            name != null -> "$name's encryption key changed. Check it in Settings before you send."
            else -> changedKeysText(e.changedUserIds)
        }
        val unreachable = when {
            e.identityChanged -> null
            name != null -> "$name's devices can't receive encrypted messages right now. Try again later."
            else -> "Nobody else in this room can receive encrypted messages right now. Try again later."
        }
        throw IllegalStateException(listOfNotNull(changed, unreachable).joinToString(" "), e)
    }

    /** Names the people whose key changed when the app already has all their names, on hosted only from the directory. It never asks the server. */
    private fun changedKeysText(userIds: List<String>): String {
        val directory = directoryNames
        val names = withCacheRead { snap ->
            userIds.map { id ->
                directory[id]?.takeIf { it.isNotBlank() }
                    ?: snap.messagesByRoom.values.asSequence().flatMap { it.values }
                        .filter { !hosted && it.senderId == id && it.senderName.isNotBlank() && it.senderName != id }
                        .maxByOrNull { it.createdAtMs }?.senderName
            }
        }
        return when {
            null in names -> "The encryption keys of people in this room changed. Check them in Settings before you send."
            names.size == 1 -> "${names.single()}'s encryption key changed. Check it in Settings before you send."
            else -> "The encryption keys of ${names.joinToString(", ")} changed. Check them in Settings before you send."
        }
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
        try {
            chatApi.deleteMessage(roomId, messageId)
        } catch (e: AuthApiException) {
            // The server has nothing left to delete of a message it lost: only this copy goes.
            val lost = withCacheRead { snap -> snap.messagesByRoom[roomId]?.get(messageId)?.lost == true }
            if (e.statusCode != 404 || !lost) throw e
        }
        locallyDeletedMessages += deletedKey(roomId, messageId)
        val changed = cacheLock.withLock {
            if (closed.get()) return@withLock false
            val snap = cachedSnapshot ?: storage.load().also { cachedSnapshot = it }
            ensureRoomReadableLocked(snap, roomId)
            val existing = snap.messagesByRoom[roomId]?.get(messageId)
            if (existing != null && existing.state != DecryptState.DELETED) {
                snap.messagesByRoom[roomId]!![messageId] = existing.tombstone()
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
     * [SearchHits.incomplete] says that some messages couldn't be looked at yet.
     */
    override fun searchOnDevice(query: String, limit: Int): SearchHits {
        val incomplete = reloadOlderTexts()
        val local = withCacheRead { snap -> OnDeviceSearch.searchLocal(snap, query, limit) }
        if (local.isEmpty()) return SearchHits(emptyList(), incomplete)
        val states = chatApi.messageStates(local.associate { it.message.id to it.roomId })
        val valid = OnDeviceSearch.pruneWithServerStates(local, states).filterNot { isOlder(it.message) }
        val validIds = valid.map { it.message.id }.toMutableSet()
        val stateById = states.associateBy { it.id }
        val stale = local.filter { it.message.id !in validIds }
        if (stale.isNotEmpty()) {
            val refreshed = LinkedHashMap<Pair<String, String>, CachedMessage>()
            val tombstoned = ArrayList<SearchHit>()
            val removed = ArrayList<SearchHit>()
            for (hit in stale) {
                // One that is left out isn't found, but only its room takes it off the phone.
                val fresh = stateById[hit.message.id] ?: continue
                if (fresh.deleted && (fresh.roomId.isEmpty() || fresh.roomId == hit.roomId)) {
                    tombstoned += hit
                } else if (fresh.roomId.isNotEmpty() && fresh.roomId != hit.roomId) {
                    removed += hit
                } else if (!fresh.lost && !fresh.isSameEditAs(hit.message)) {
                    // Retain edited messages in the timeline by refetching instead of deleting them.
                    val wire = runCatching { chatApi.getMessage(hit.roomId, hit.message.id) }.getOrNull()
                    if (wire != null && wire.roomId == hit.roomId && wire.id == hit.message.id) {
                        val opened = openWireMessage(hit.roomId, wire)
                        refreshed[hit.roomId to hit.message.id] = opened
                        // After a restore the server can have an older text than this phone: the chat keeps the newer one, so it is found.
                        if (!isOlder(hit.message) && opened.isOlderThan(hit.message)) validIds += hit.message.id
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
                            snap.messagesByRoom[hit.roomId]!![hit.message.id] = current.tombstone()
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
                        val map = roomMessagesLocked(snap, key.first) ?: continue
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
        return SearchHits(local.filter { it.message.id in validIds }, incomplete)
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
     * message, change who sent a message, revert a newer edit, or take away what this device can already open of the message.
     * An [incoming] made from [madeFrom] itself has settled the last point, unless the entry changed since.
     */
    private fun applyCachedUpdate(
        roomId: String,
        map: MutableMap<String, CachedMessage>,
        id: String,
        incoming: CachedMessage,
        madeFrom: CachedMessage? = null,
    ): Boolean {
        val existing = map[id]
        if (existing?.state == DecryptState.DELETED) return false
        if (deletedKey(roomId, id) in locallyDeletedMessages && incoming.state != DecryptState.DELETED) {
            if (existing == null) {
                map[id] = incoming.tombstone()
                return true
            }
            return false
        }
        if (existing != null && isRefused(existing) != isRefused(incoming) && incoming.state != DecryptState.DELETED) {
            // A refused version never takes the place of an encrypted one, nor holds one back: not by its time or its sender.
            if (isRefused(incoming)) return false
            map[id] = incoming
            return true
        }
        if (existing != null && incoming.state != DecryptState.DELETED) {
            if (incoming.senderId != existing.senderId) return false
            if (existing.state == DecryptState.DECRYPTED && incoming.state == DecryptState.DECRYPTED) {
                // What the versions say of themselves goes before the server's times.
                if (!incoming.replaces(existing)) return false
            } else {
                // A refused version, or one that is no longer encrypted, never replaces an opened one.
                if (existing.state == DecryptState.DECRYPTED && incoming.errorReason in NEVER_REPLACES) return false
                // The time of a version that never opened says nothing about the one that does.
                val existingEdited = existing.editedAtMs.takeUnless { incoming.state == DecryptState.DECRYPTED }
                val incomingEdited = incoming.editedAtMs
                if (existingEdited != null && (incomingEdited == null || incomingEdited < existingEdited)) {
                    return false
                }
            }
        }
        val merged = if (hosted && existing != null && incoming.state == DecryptState.DELETED) {
            // A deletion does not say anew who sent the message.
            incoming.copy(senderId = existing.senderId)
        } else if (existing == null || existing == madeFrom || incoming.state == DecryptState.DELETED) {
            incoming
        } else {
            // The same version of the message, and this time it opens worse.
            if (incoming.editedAtMs == existing.editedAtMs && openRank(incoming) < openRank(existing)) return false
            incoming.keepingFilesOf(existing)
        }
        if (existing == merged) return false
        map[id] = merged
        return true
    }

    private fun openWireMessage(expectedRoomId: String, w: WireMessage): CachedMessage {
        require(w.roomId == expectedRoomId) {
            "Server returned a message for room ${w.roomId}, expected $expectedRoomId."
        }
        // Refused before it is opened, so that it takes no ratchet index: applyCachedUpdate doesn't take it either.
        val known = withCacheRead { snap -> snap.messagesByRoom[expectedRoomId]?.get(w.id)?.takeUnless(::isRefused)?.senderId }
        val refused = hosted && w.encoding != "e2ee_room_v1"
        if (!w.deleted && !refused && known != null && known != w.senderId) {
            return CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = "This message names another sender.",
            )
        }
        if (w.deleted) {
            return CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = if (hosted) "" else w.senderName,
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
                senderName = if (hosted) "" else w.senderName,
                body = "",
                replyToId = null,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = if (hosted) REFUSED else UNENCRYPTED,
            )
        }
        return openEnvelope(
            CachedMessage(
                id = w.id,
                roomId = expectedRoomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                serverAttachmentIds = w.attachmentIds,
                serverAttachmentNames = w.attachmentNames,
            ),
            envelope = w.body,
            original = w.originalBody,
        )
    }

    /** [base] with what [envelope] holds, and the files from [original] when the envelope is an edit. */
    private fun openEnvelope(base: CachedMessage, envelope: String, original: String?): CachedMessage {
        fun failed(reason: String) = base.copy(
            body = "",
            replyToId = null,
            state = DecryptState.FAILED,
            errorReason = reason,
            rawEnvelope = null,
        )
        var opened: MessageFiles? = null
        val dec = crypto.decryptRoomMessage(SealedRoomMessage(base.id, base.roomId, base.senderId, envelope)) { inner ->
            opened = MessageFiles.of(inner, base.serverAttachmentIds) { openOriginal(base, it, original) }
            opened != null
        }
        return when (dec) {
            is DecryptedMessageResult.Decrypted -> {
                awaitKeysSaved(envelope, original)
                val files = opened ?: return failed("This message is damaged.")
                base.copy(
                    body = dec.inner.body,
                    replyToId = dec.inner.replyToId,
                    state = DecryptState.DECRYPTED,
                    errorReason = null,
                    authenticated = dec.authenticated,
                    restoredFromBackup = dec.restoredFromBackup,
                    restoredUnproven = dec.restoredFromBackup && !dec.proven,
                    rawEnvelope = null,
                    version = dec.version,
                ).withFiles(files, original).keepingOpenedFilesOf(base)
            }
            is DecryptedMessageResult.WaitingForKey -> base.copy(
                state = DecryptState.WAITING_FOR_KEY,
                errorReason = "Waiting for decryption key.",
                rawEnvelope = envelope,
                rawOriginal = original,
            )
            is DecryptedMessageResult.Failed -> failed(dec.reason)
        }
    }

    /**
     * Holds back a message until the key backup has its new key, so that it can still be read after a restore. Not
     * for long: without an answer the message shows, and the key goes up later. Never called under [cacheLock].
     */
    private fun awaitKeysSaved(vararg envelopes: String?) {
        // Opening a message can itself make its key one for the backup.
        if (crypto.hasUnsavedKeys) keyBackup.ask()
        for (envelope in envelopes) if (envelope != null) crypto.awaitKeySaved(envelope, keySaveMs)
    }

    private fun openOriginal(base: CachedMessage, prov: Provenance.E5, original: String?): DecryptedMessageResult? =
        original?.let { body ->
            crypto.decryptRoomMessage(
                SealedRoomMessage(base.id, base.roomId, base.senderId, body),
                refuse = { MessageFiles.refuseOriginal(prov, it) },
            )
        }

    /** Tries the first envelope of an already opened edit again. */
    private fun retryFiles(cached: CachedMessage, original: String): CachedMessage? {
        val prov = Provenance.parse(cached.provenanceJson) as? Provenance.E5 ?: return null
        val opened = openOriginal(cached, prov, original)
        awaitKeysSaved(original)
        return cached.withFiles(MessageFiles.fromOriginal(prov, opened), original)
    }

    private fun CachedMessage.withFiles(files: MessageFiles, original: String?) = copy(
        filesJson = files.filesJson,
        plainIds = files.plainIds,
        filesNote = files.note,
        provenanceJson = files.provenance?.toJson()?.toString(),
        rawOriginal = original.takeIf { files.retry },
    )

    private fun filesRefetchDue(cached: CachedMessage): Boolean {
        val last = filesRefetchedAt[deletedKey(cached.roomId, cached.id)] ?: return true
        return clockMs() - last !in 0 until FILES_REFETCH_MS
    }

    /** The server's current copy of [cached], or null when it can't be read. Nothing already kept is given up. */
    private fun refetchFiles(cached: CachedMessage): CachedMessage? {
        // Before the answer: a message that can't be read must not take a turn from the others at every sync.
        filesRefetchedAt[deletedKey(cached.roomId, cached.id)] = clockMs()
        val wire = runCatching { chatApi.getMessage(cached.roomId, cached.id) }.getOrNull() ?: return null
        if (wire.roomId != cached.roomId || wire.id != cached.id || wire.senderId != cached.senderId) return null
        val fresh = openWireMessage(cached.roomId, wire)
        return if (fresh.state == DecryptState.DECRYPTED) fresh.keepingFilesOf(cached) else null
    }

    private fun openRank(m: CachedMessage): Int = when (m.state) {
        DecryptState.DECRYPTED -> 2
        DecryptState.WAITING_FOR_KEY -> 1
        // Its key was there, so it says more than that one is missing.
        else -> if (m.errorReason == MessageVersion.OLDER) 1 else 0
    }

    /** This message with the files [earlier] had already opened, when it names the same ones and can't show them itself. */
    private fun CachedMessage.keepingOpenedFilesOf(earlier: CachedMessage): CachedMessage {
        if (senderId != earlier.senderId) return this
        val prov = Provenance.parse(provenanceJson) as? Provenance.E5 ?: return this
        val lost = state == DecryptState.DECRYPTED && filesJson == null
        if (!lost || earlier.filesJson == null || Provenance.parse(earlier.provenanceJson) != prov) return this
        return copy(filesJson = earlier.filesJson, filesNote = null, rawOriginal = null)
    }

    /**
     * This newer answer with what [earlier] has of the message's files wherever the answer has less: files
     * already opened, or else the first envelope that has the better chance to open. On a tie the earlier
     * envelope stays; one the server sends later still replaces it as soon as it opens.
     */
    private fun CachedMessage.keepingFilesOf(earlier: CachedMessage): CachedMessage {
        // Files belong to the sender's own message, whatever another sender's envelope names.
        if (senderId != earlier.senderId || isRefused(this)) return this
        // Before any edit the message's own envelope is the first one.
        val unedited = earlier.rawEnvelope.takeIf { earlier.editedAtMs == null }
        val first = earlier.rawOriginal ?: unedited
        if (state == DecryptState.DELETED) return this
        if (state != DecryptState.DECRYPTED) {
            // Nothing of it is shown until the message itself opens.
            return copy(
                filesJson = earlier.filesJson,
                filesNote = earlier.filesNote ?: MessageFiles.WAITING.takeIf { unedited != null },
                provenanceJson = earlier.provenanceJson,
                rawOriginal = first ?: rawOriginal,
            )
        }
        val kept = keepingOpenedFilesOf(earlier)
        val prov = Provenance.parse(kept.provenanceJson) as? Provenance.E5
        val earlierProv = Provenance.parse(earlier.provenanceJson)
        if (prov == null || kept.filesJson != null || first == null || (earlierProv != null && earlierProv != prov)) return kept
        val earlierNote = if (unedited != null) MessageFiles.WAITING else earlier.filesNote
        fun rank(note: String?) = if (note == MessageFiles.WAITING) 2 else 1
        if (kept.rawOriginal != null && rank(kept.filesNote) > rank(earlierNote)) return kept
        return kept.copy(filesNote = earlierNote ?: MessageFiles.WAITING, rawOriginal = first)
    }

    companion object {
        private const val UNENCRYPTED = "Unsupported unencrypted message format."

        /** The same words as on the web. */
        internal const val REFUSED = "This message was not end-to-end encrypted, so it is not shown."
        private val NEVER_REPLACES = setOf(UNENCRYPTED, MessageVersion.OLDER)
        private const val MAX_CATCHUP_PAGES = 20
        private const val STATE_BATCH_SIZE = 100
        internal const val MAX_RECONCILE_PER_SYNC = 100
        internal const val MAX_FILES_REFETCH_PER_SYNC = 5
        internal const val MAX_REFUSED_RELOADS_PER_SYNC = 5

        /** How long a message whose files are still unavailable isn't asked for again. */
        internal const val FILES_REFETCH_MS = 5 * 60_000L
        private const val MAX_OLDER_RELOADS_PER_SEARCH = 20

        /** In [askedAt]: the server's version couldn't be loaded. No message has this time, so a sync asks all the same. */
        private const val NOT_LOADED = -1L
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
