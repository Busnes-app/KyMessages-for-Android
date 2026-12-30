package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.core.crypto.MessageVersion
import java.io.IOException

/**
 * Thrown by [ChatStorage] when an existing sealed chat cache (`meta.sealed`, legacy cache, or a
 * single `room_<hash>.sealed` file) cannot be decrypted or read due to a transient Keystore/I/O
 * error, or when a write is attempted before a successful [ChatStorage.load].
 */
class ChatCacheUnreadableException(
    message: String,
    cause: Throwable? = null,
    val roomId: String? = null,
) : IOException(message, cause)

enum class DecryptState {
    DECRYPTED,
    WAITING_FOR_KEY,
    FAILED,
    DELETED,
}

data class CachedMessage(
    val id: String,
    val roomId: String,
    val seq: Long,
    val senderId: String,
    val senderName: String,
    val body: String,
    val replyToId: String? = null,
    val createdAtMs: Long = 0L,
    val editedAtMs: Long? = null,
    val state: DecryptState = DecryptState.DECRYPTED,
    val errorReason: String? = null,
    val authenticated: Boolean = false,
    val restoredFromBackup: Boolean = false,
    /** Whether the backup the key came from didn't have it from a checked sender either. */
    val restoredUnproven: Boolean = false,
    val filesJson: String? = null,
    val serverAttachmentIds: List<String> = emptyList(),
    val rawEnvelope: String? = null,
    /** Why the message's files can't be shown ([MessageFiles.note]). */
    val filesNote: String? = null,
    /** What an edit of this message must carry ([MessageFiles.provenance]); null: not editable. */
    val provenanceJson: String? = null,
    /** An edited message's first envelope, kept while it can still be tried again. */
    val rawOriginal: String? = null,
    /** Uploads from before encrypted files that the message vouches for ([MessageFiles.plainIds]). */
    val plainIds: List<String>? = null,
    val serverAttachmentNames: Map<String, String> = emptyMap(),
    /** Which version of the message [body] is; the original for one opened by an earlier version of the app. */
    val version: MessageVersion = MessageVersion.ORIGINAL,
    /** The server lost the message when it was restored from a backup; this copy stays ([MessageFreshness.lost]). */
    val lost: Boolean = false,
    /** Whether [senderName] is only what the directory calls the sender, or empty. Set on what is shown, never stored. */
    val nameFromDirectory: Boolean = false,
) {
    /** Whether the sender was checked, on this device or on the one whose backup the key came from. */
    val proven: Boolean get() = authenticated || (restoredFromBackup && !restoredUnproven)

    /** Whether the message was not taken because it was not end-to-end encrypted (hosted only). */
    val refused: Boolean get() = state == DecryptState.FAILED && errorReason == ChatEngine.REFUSED

    /** Whether this opened copy takes the place of [held], an opened copy of the same message (`replaces` on the web). */
    fun replaces(held: CachedMessage): Boolean = when {
        proven != held.proven -> proven
        version != held.version -> MessageVersion.mayShow(held.version, version)
        else -> (editedAtMs ?: 0L) >= (held.editedAtMs ?: 0L)
    }

    /** What stays of the message once it is deleted. */
    fun tombstone(): CachedMessage = copy(
        body = "",
        replyToId = null,
        state = DecryptState.DELETED,
        filesJson = null,
        rawEnvelope = null,
        filesNote = null,
        provenanceJson = null,
        rawOriginal = null,
        plainIds = null,
        serverAttachmentIds = emptyList(),
        serverAttachmentNames = emptyMap(),
        version = MessageVersion.ORIGINAL,
        lost = false,
    )

    /** The files that can be downloaded: those the message names and the server lists. */
    fun attachments(): List<FileAttachmentDescriptor> = files().sealed

    /** What to show of the message's files, by the rules of the web client (`attachmentView` in `MessageRow.tsx`). */
    fun files(): FilesView {
        if (state != DecryptState.DECRYPTED) return FilesView()
        val listed = serverAttachmentIds.toSet()
        filesJson?.let { raw ->
            val files = parseFiles(raw)
            val (sealed, missing) = files.partition { it.blob.attachmentId in listed }
            val named = files.flatMap { listOfNotNull(it.blob.attachmentId, it.thumbAttachmentId) }
            return FilesView(sealed = sealed, missing = missing, unnamed = (listed - named.toSet()).size)
        }
        // Shown even when the server lists nothing: that is no evidence that there is nothing.
        filesNote?.let {
            return FilesView(unreadable = it, unreadableCount = (Provenance.parse(provenanceJson) as? Provenance.E5)?.files)
        }
        val vouched = plainIds ?: return FilesView()
        val plain = vouched.filter { it in listed }
        val gone = vouched.size - plain.size
        return FilesView(
            plain = plain.map { serverAttachmentNames[it] ?: "file" },
            unnamed = (listed - vouched.toSet()).size,
            unreadable = MessageFiles.GONE.takeIf { gone > 0 },
            unreadableCount = gone.takeIf { it > 0 },
        )
    }

    /**
     * Whether asking the server for this message again can show more of its files: something was
     * withheld or didn't open, or an earlier version of the app cached it without what is needed now.
     */
    fun filesIncomplete(): Boolean {
        if (state != DecryptState.DECRYPTED) return false
        if (filesJson == null && filesNote == null && plainIds == null) return serverAttachmentIds.isNotEmpty()
        val shown = files()
        return shown.missing.isNotEmpty() || (shown.unreadable != null && shown.unreadable != MessageFiles.UNVERIFIED)
    }

    private fun parseFiles(raw: String): List<FileAttachmentDescriptor> {
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        return (0 until arr.length()).mapNotNull { arr.optJSONObject(it)?.let(AttachmentCipher::parseFileDescriptor) }
    }
}

/** A message's files as they are shown: every one the message names is in here, available or not. */
data class FilesView(
    val sealed: List<FileAttachmentDescriptor> = emptyList(),
    /** Named by the message, and not listed by the server. */
    val missing: List<FileAttachmentDescriptor> = emptyList(),
    /** Names of uploads from before encrypted files. */
    val plain: List<String> = emptyList(),
    /** How many uploads the server lists that the message doesn't name. */
    val unnamed: Int = 0,
    /** Why files can't be shown, and how many if the message says. */
    val unreadable: String? = null,
    val unreadableCount: Int? = null,
)

class ChatSnapshot(
    val rooms: MutableMap<String, RoomSummary> = LinkedHashMap(),
    val messagesByRoom: MutableMap<String, MutableMap<String, CachedMessage>> = LinkedHashMap(),
    val hasMoreByRoom: MutableMap<String, Boolean> = LinkedHashMap(),
    val syncedSeqByRoom: MutableMap<String, Long> = LinkedHashMap(),
    val oldestSyncedSeqByRoom: MutableMap<String, Long> = LinkedHashMap(),
    val dmPeerByRoom: MutableMap<String, String> = LinkedHashMap(),
    /** Rooms whose `room_<hash>.sealed` file hit a transient read/decrypt error; kept in `message_rooms` and never overwritten. */
    val unreadableRoomIds: MutableSet<String> = LinkedHashSet(),
    /** DM rooms whose peer binding must be re-verified after permanent local cache key loss. */
    val unverifiedDmRoomIds: MutableSet<String> = LinkedHashSet(),
    /** Set when `meta.sealed` was set aside due to permanent key loss so inferred DM pins are never silently trusted. */
    var dmPinsResetByKeyLoss: Boolean = false,
) {
    fun metadataToJsonString(): String {
        val roomsObj = JSONObject()
        for ((id, r) in rooms) {
            roomsObj.put(
                id,
                JSONObject()
                    .put("id", r.id)
                    .put("kind", r.kind)
                    .put("name", r.name)
                    .put("topic", r.topic)
                    .put("is_private", r.isPrivate)
                    .put("last_seq", r.lastSeq)
                    .put("last_read_seq", r.lastReadSeq)
                    .put("unread_count", r.unreadCount)
                    .put("closed", r.closed),
            )
        }
        val hasMoreObj = JSONObject()
        for ((roomId, more) in hasMoreByRoom) {
            hasMoreObj.put(roomId, more)
        }
        val syncedSeqObj = JSONObject()
        for ((roomId, seq) in syncedSeqByRoom) {
            syncedSeqObj.put(roomId, seq)
        }
        val oldestSyncedSeqObj = JSONObject()
        for ((roomId, seq) in oldestSyncedSeqByRoom) {
            oldestSyncedSeqObj.put(roomId, seq)
        }
        val dmPeersObj = JSONObject()
        for ((roomId, peerId) in dmPeerByRoom) {
            dmPeersObj.put(roomId, peerId)
        }
        val roomMessageIds = JSONArray()
        for (roomId in (messagesByRoom.keys + unreadableRoomIds).sorted()) {
            roomMessageIds.put(roomId)
        }
        val unverifiedDmArr = JSONArray()
        for (roomId in unverifiedDmRoomIds.sorted()) {
            unverifiedDmArr.put(roomId)
        }
        return JSONObject()
            .put("v", 2)
            .put("rooms", roomsObj)
            .put("has_more", hasMoreObj)
            .put("synced_seq", syncedSeqObj)
            .put("oldest_synced_seq", oldestSyncedSeqObj)
            .put("dm_peers", dmPeersObj)
            .put("message_rooms", roomMessageIds)
            .put("unverified_dm_rooms", unverifiedDmArr)
            .put("dm_pins_reset", dmPinsResetByKeyLoss)
            .toString()
    }

    fun roomMessagesToJsonString(roomId: String): String {
        val map = messagesByRoom[roomId] ?: return "[]"
        val arr = JSONArray()
        for (m in map.values.sortedBy { it.seq }) {
            arr.put(serializeMessage(m))
        }
        return arr.toString()
    }

    fun toJsonString(): String {
        val roomsObj = JSONObject()
        for ((id, r) in rooms) {
            roomsObj.put(
                id,
                JSONObject()
                    .put("id", r.id)
                    .put("kind", r.kind)
                    .put("name", r.name)
                    .put("topic", r.topic)
                    .put("is_private", r.isPrivate)
                    .put("last_seq", r.lastSeq)
                    .put("last_read_seq", r.lastReadSeq)
                    .put("unread_count", r.unreadCount)
                    .put("closed", r.closed),
            )
        }
        val msgsObj = JSONObject()
        for ((roomId, map) in messagesByRoom) {
            val arr = JSONArray()
            for (m in map.values.sortedBy { it.seq }) {
                arr.put(serializeMessage(m))
            }
            msgsObj.put(roomId, arr)
        }
        val hasMoreObj = JSONObject()
        for ((roomId, more) in hasMoreByRoom) {
            hasMoreObj.put(roomId, more)
        }
        val syncedSeqObj = JSONObject()
        for ((roomId, seq) in syncedSeqByRoom) {
            syncedSeqObj.put(roomId, seq)
        }
        val oldestSyncedSeqObj = JSONObject()
        for ((roomId, seq) in oldestSyncedSeqByRoom) {
            oldestSyncedSeqObj.put(roomId, seq)
        }
        val dmPeersObj = JSONObject()
        for ((roomId, peerId) in dmPeerByRoom) {
            dmPeersObj.put(roomId, peerId)
        }
        return JSONObject()
            .put("v", 1)
            .put("rooms", roomsObj)
            .put("messages", msgsObj)
            .put("has_more", hasMoreObj)
            .put("synced_seq", syncedSeqObj)
            .put("oldest_synced_seq", oldestSyncedSeqObj)
            .put("dm_peers", dmPeersObj)
            .toString()
    }

    companion object {
        private fun serializeMessage(m: CachedMessage): JSONObject = JSONObject()
            .put("id", m.id)
            .put("room_id", m.roomId)
            .put("seq", m.seq)
            .put("sender_id", m.senderId)
            .put("sender_name", m.senderName)
            .put("body", m.body)
            .put("reply_to_id", m.replyToId ?: JSONObject.NULL)
            .put("created_at", m.createdAtMs)
            .put("edited_at", m.editedAtMs ?: JSONObject.NULL)
            .put("state", m.state.name)
            .put("error_reason", m.errorReason ?: JSONObject.NULL)
            .put("authenticated", m.authenticated)
            .put("restored", m.restoredFromBackup)
            .apply { if (m.restoredUnproven) put("restored_unproven", true) }
            .put("files_json", m.filesJson ?: JSONObject.NULL)
            .put("server_att_ids", JSONArray(m.serverAttachmentIds))
            .put("raw_envelope", m.rawEnvelope ?: JSONObject.NULL)
            .put("files_note", m.filesNote ?: JSONObject.NULL)
            .put("provenance", m.provenanceJson ?: JSONObject.NULL)
            .put("raw_original", m.rawOriginal ?: JSONObject.NULL)
            .put("plain_ids", m.plainIds?.let { JSONArray(it) } ?: JSONObject.NULL)
            .put("server_att_names", JSONObject(m.serverAttachmentNames))
            .put("revision", m.version.revision)
            .put("revision_hash", m.version.hash)
            .put("lost", m.lost)

        fun parseRoomMessages(roomId: String, rawArray: String): MutableMap<String, CachedMessage> {
            val arr = JSONArray(rawArray)
            return parseMessageArray(roomId, arr)
        }

        private fun parseMessageArray(roomId: String, arr: JSONArray): MutableMap<String, CachedMessage> {
            val map = LinkedHashMap<String, CachedMessage>()
            for (i in 0 until arr.length()) {
                val m = arr.optJSONObject(i) ?: continue
                val id = m.optString("id", "")
                if (id.isEmpty()) continue
                val attArr = m.optJSONArray("server_att_ids")
                val attIds = ArrayList<String>()
                if (attArr != null) {
                    for (j in 0 until attArr.length()) {
                        val v = attArr.optString(j, "")
                        if (v.isNotEmpty()) attIds += v
                    }
                }
                val state = DecryptState.entries.firstOrNull { it.name == m.optString("state") }
                    ?: DecryptState.DECRYPTED
                val stored = CachedMessage(
                    id = id,
                    roomId = m.optString("room_id", roomId),
                    seq = m.optLong("seq", 0L),
                    senderId = m.optString("sender_id", ""),
                    senderName = m.optString("sender_name", ""),
                    body = m.optString("body", ""),
                    replyToId = if (m.isNull("reply_to_id")) null else m.optString("reply_to_id"),
                    createdAtMs = m.optLong("created_at", 0L),
                    editedAtMs = if (m.isNull("edited_at")) null else m.optLong("edited_at"),
                    state = state,
                    errorReason = if (m.isNull("error_reason")) null else m.optString("error_reason"),
                    authenticated = m.optBoolean("authenticated", false),
                    restoredFromBackup = m.optBoolean("restored", false),
                    restoredUnproven = m.optBoolean("restored_unproven", false),
                    filesJson = if (m.isNull("files_json")) null else m.optString("files_json"),
                    serverAttachmentIds = attIds,
                    rawEnvelope = if (m.isNull("raw_envelope")) null else m.optString("raw_envelope"),
                    filesNote = if (m.isNull("files_note")) null else m.optString("files_note"),
                    provenanceJson = if (m.isNull("provenance")) null else m.optString("provenance"),
                    rawOriginal = if (m.isNull("raw_original")) null else m.optString("raw_original"),
                    plainIds = m.optJSONArray("plain_ids")?.let { a -> (0 until a.length()).map(a::getString) },
                    serverAttachmentNames = m.optJSONObject("server_att_names")
                        ?.let { o -> o.keys().asSequence().associateWith(o::getString) }.orEmpty(),
                    version = MessageVersion(m.optLong("revision", 0L), m.optString("revision_hash", "")),
                    lost = m.optBoolean("lost", false),
                )
                // An earlier version kept file names and IDs of deleted messages.
                map[id] = if (state == DecryptState.DELETED) stored.tombstone() else stored
            }
            return map
        }

        fun fromMetadataJsonString(raw: String): Pair<ChatSnapshot, List<String>> {
            val root = JSONObject(raw)
            val snap = ChatSnapshot()
            populateMetadata(root, snap)
            val roomIds = ArrayList<String>()
            root.optJSONArray("message_rooms")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val rid = arr.optString(i, "")
                    if (rid.isNotEmpty()) roomIds += rid
                }
            }
            return snap to roomIds
        }

        private fun populateMetadata(root: JSONObject, snap: ChatSnapshot) {
            root.optJSONObject("rooms")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val id = keys.next()
                    val r = obj.optJSONObject(id) ?: continue
                    snap.rooms[id] = RoomSummary(
                        id = r.optString("id", id),
                        kind = r.optString("kind", "channel"),
                        name = r.optString("name", ""),
                        topic = r.optString("topic", ""),
                        isPrivate = r.optBoolean("is_private", false),
                        lastSeq = r.optLong("last_seq", 0L),
                        lastReadSeq = r.optLong("last_read_seq", 0L),
                        unreadCount = r.optInt("unread_count", 0),
                        closed = r.optBoolean("closed", false),
                    )
                }
            }
            root.optJSONObject("has_more")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    snap.hasMoreByRoom[roomId] = obj.optBoolean(roomId, false)
                }
            }
            root.optJSONObject("synced_seq")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    snap.syncedSeqByRoom[roomId] = obj.optLong(roomId, 0L)
                }
            }
            root.optJSONObject("oldest_synced_seq")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    snap.oldestSyncedSeqByRoom[roomId] = obj.optLong(roomId, 0L)
                }
            }
            root.optJSONObject("dm_peers")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    val peerId = obj.optString(roomId, "")
                    if (peerId.isNotEmpty()) {
                        snap.dmPeerByRoom[roomId] = peerId
                    }
                }
            }
            root.optJSONArray("unverified_dm_rooms")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val rid = arr.optString(i, "")
                    if (rid.isNotEmpty()) snap.unverifiedDmRoomIds += rid
                }
            }
            snap.dmPinsResetByKeyLoss = root.optBoolean("dm_pins_reset", false)
        }

        fun fromJsonString(raw: String): ChatSnapshot {
            val root = JSONObject(raw)
            val snap = ChatSnapshot()
            populateMetadata(root, snap)
            root.optJSONObject("messages")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    val arr = obj.optJSONArray(roomId) ?: continue
                    snap.messagesByRoom[roomId] = parseMessageArray(roomId, arr)
                }
            }
            return snap
        }
    }
}

interface ChatStorage {
    fun load(): ChatSnapshot
    fun save(snapshot: ChatSnapshot)

    /**
     * Persists only room metadata, cursors, and DM pins (plus deleting any removed room files),
     * without serializing, sorting, or hashing unchanged room message histories.
     */
    fun saveMetadata(snapshot: ChatSnapshot) = save(snapshot)

    /**
     * Persists metadata together with only the message histories in [dirtyRoomIds], avoiding
     * serialization of unrelated cached rooms while the cache lock is held.
     */
    fun saveRooms(snapshot: ChatSnapshot, dirtyRoomIds: Set<String>) = save(snapshot)

    /**
     * Retries reading a single room file that previously failed with a transient error during
     * [load]. Returns `true` if the room is now readable (or absent / permanently set aside),
     * or `false` if it is still transiently unreadable.
     */
    fun retryUnreadableRoom(roomId: String, snapshot: ChatSnapshot): Boolean = true

    fun clear()
}

class InMemoryChatStorage : ChatStorage {
    private var serialized: String? = null
    override fun load(): ChatSnapshot = serialized?.let(ChatSnapshot::fromJsonString) ?: ChatSnapshot()
    override fun save(snapshot: ChatSnapshot) {
        serialized = snapshot.toJsonString()
    }
    override fun clear() {
        serialized = null
    }
}
