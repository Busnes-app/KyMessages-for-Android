package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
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
    val filesJson: String? = null,
    val serverAttachmentIds: List<String> = emptyList(),
    val rawEnvelope: String? = null,
) {
    fun attachments(): List<FileAttachmentDescriptor> {
        val raw = filesJson ?: return emptyList()
        val arr = try {
            JSONArray(raw)
        } catch (_: Exception) {
            return emptyList()
        }
        val out = ArrayList<FileAttachmentDescriptor>()
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val parsed = AttachmentCipher.parseFileDescriptor(obj) ?: continue
            if (serverAttachmentIds.isEmpty() || parsed.blob.attachmentId in serverAttachmentIds) {
                out += parsed
            }
        }
        return out
    }
}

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
            .put("files_json", m.filesJson ?: JSONObject.NULL)
            .put("server_att_ids", JSONArray(m.serverAttachmentIds))
            .put("raw_envelope", m.rawEnvelope ?: JSONObject.NULL)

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
                map[id] = CachedMessage(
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
                    filesJson = if (m.isNull("files_json")) null else m.optString("files_json"),
                    serverAttachmentIds = attIds,
                    rawEnvelope = if (m.isNull("raw_envelope")) null else m.optString("raw_envelope"),
                )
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
