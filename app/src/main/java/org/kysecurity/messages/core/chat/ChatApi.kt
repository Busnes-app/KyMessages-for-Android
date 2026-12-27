package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.calls.CallJsonParser
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.crypto.AttachmentCipher
import java.io.IOException
import java.net.URLEncoder

data class DirectoryUser(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
)

data class RoomSummary(
    val id: String,
    val kind: String, // "channel" or "dm"
    val name: String,
    val topic: String,
    val isPrivate: Boolean,
    val lastSeq: Long,
    val lastReadSeq: Long,
    val unreadCount: Int,
    val closed: Boolean,
)

data class RoomDetail(
    val room: RoomSummary,
    val memberIds: List<String>,
)

data class WireReaction(
    val emoji: String,
    val count: Int,
    val reactedByMe: Boolean,
)

data class WireMessage(
    val id: String,
    val roomId: String,
    val seq: Long,
    val senderId: String,
    val senderName: String,
    val encoding: String,
    val body: String,
    val replyToId: String?,
    val createdAtMs: Long,
    val editedAtMs: Long?,
    val deleted: Boolean,
    val attachmentIds: List<String>,
    val reactions: List<WireReaction>,
    /** The envelope an edited message with attachments was first sent in, kept by the server. */
    val originalBody: String? = null,
    /** File names of uploads from before encrypted files, by attachment ID. The server's word. */
    val attachmentNames: Map<String, String> = emptyMap(),
)

internal fun editRequest(ciphertextEnvelope: String, expectedEditedAt: Long): String = JSONObject()
    .put("encoding", "e2ee_room_v1")
    .put("body", ciphertextEnvelope)
    .put("expected_edited_at", expectedEditedAt)
    .toString()

data class MessagePage(
    val messages: List<WireMessage>,
    val hasMore: Boolean,
)

data class MessageFreshness(
    val id: String,
    val roomId: String,
    val editedAtMs: Long?,
    val deleted: Boolean,
    /** A restore of the server from a backup lost the message; nobody deleted it. */
    val lost: Boolean = false,
) {
    /** Whether [m] is the version the server has. The server says 0 here for a message that was never edited. */
    fun isSameEditAs(m: CachedMessage): Boolean = (editedAtMs ?: 0L) == (m.editedAtMs ?: 0L)
}

data class BootstrapPayload(
    val rooms: List<RoomSummary>,
    val attachmentsAvailable: Boolean,
    val maxUploadBytes: Long,
    val activeCalls: Map<String, CallState> = emptyMap(),
    val sfuAvailable: Boolean = false,
)

interface ChatServerClient {
    fun bootstrap(): BootstrapPayload
    fun listUsers(): List<DirectoryUser>
    fun listRooms(): List<RoomSummary>
    fun getRoom(roomId: String): RoomDetail
    fun createChannel(name: String, topic: String = "", isPrivate: Boolean = false, memberIds: List<String> = emptyList()): RoomSummary
    fun getOrCreateDm(targetUserId: String): RoomSummary
    fun listMessages(roomId: String, beforeSeq: Long = 0L, afterSeq: Long = 0L, limit: Int = 50): MessagePage
    fun getMessage(roomId: String, messageId: String): WireMessage
    fun sendMessage(
        roomId: String,
        ciphertextEnvelope: String,
        replyToId: String? = null,
        idempotencyKey: String? = null,
        attachmentIds: List<String> = emptyList(),
    ): WireMessage

    /**
     * [expectedEditedAt] is the `edited_at` of the version the edit was made from, 0 if it was never
     * edited. The server answers 409 if the message was edited since.
     */
    fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long): WireMessage
    fun deleteMessage(roomId: String, messageId: String)
    fun addReaction(roomId: String, messageId: String, emoji: String)
    fun removeReaction(roomId: String, messageId: String, emoji: String)
    fun markRead(roomId: String, lastReadSeq: Long)
    /** What the server says of the messages in [roomByMessageId]; one it doesn't know, or not for this person, is left out. */
    fun messageStates(roomByMessageId: Map<String, String>): List<MessageFreshness>
    fun uploadEncryptedAttachment(roomId: String, ciphertext: ByteArray): String
    fun downloadAttachment(attachmentId: String, maxBytes: Int = AttachmentCipher.MAX_CIPHERTEXT_BYTES): ByteArray
}

/**
 * HTTP client for `KyMessages-Native` `/api/v1/` chat and attachment routes, routed
 * exclusively through [AuthApi] so every call shares [org.kysecurity.messages.core.CertFloor].
 */
class HttpChatServerClient(
    private val authApi: AuthApi,
    private val origin: String,
    private val sessionToken: String,
    private val pin: String? = null,
) : ChatServerClient {

    override fun bootstrap(): BootstrapPayload {
        val json = callObject("GET", "/api/v1/bootstrap", null)
        val roomsArray = json.optJSONArray("rooms")
            ?: throw AuthApiException(502, "Invalid /api/v1/bootstrap response: missing rooms array")
        val rooms = parseRooms(roomsArray)
        val att = json.optJSONObject("attachments")
        val rtc = json.optJSONObject("rtc")
        val callsObj = json.optJSONObject("active_calls")
        val activeCalls = LinkedHashMap<String, CallState>()
        if (callsObj != null) {
            val keys = callsObj.keys()
            while (keys.hasNext()) {
                val rid = keys.next()
                val raw = callsObj.optJSONObject(rid) ?: continue
                val state = CallJsonParser.parseCallState(raw, rid)
                if (state.active && !state.ended && state.peers.isNotEmpty()) {
                    activeCalls[rid] = state
                }
            }
        }
        return BootstrapPayload(
            rooms = rooms,
            attachmentsAvailable = att?.optBoolean("available", false) ?: false,
            maxUploadBytes = att?.optLong("max_upload_bytes", 25L * 1024 * 1024) ?: (25L * 1024 * 1024),
            activeCalls = activeCalls,
            sfuAvailable = rtc?.optBoolean("sfu_available", false) ?: false,
        )
    }

    override fun listUsers(): List<DirectoryUser> {
        val json = callObject("GET", "/api/v1/users", null)
        val arr = json.optJSONArray("users") ?: return emptyList()
        val out = ArrayList<DirectoryUser>(arr.length())
        for (i in 0 until arr.length()) {
            val u = arr.optJSONObject(i) ?: continue
            val id = u.optString("id", "")
            val username = u.optString("username", "")
            if (id.isEmpty()) continue
            out += DirectoryUser(
                id = id,
                username = username,
                displayName = u.optString("display_name", "").ifBlank { username },
                role = u.optString("role", "user"),
            )
        }
        return out
    }

    override fun listRooms(): List<RoomSummary> {
        val json = callObject("GET", "/api/v1/rooms", null)
        return parseRooms(json.optJSONArray("rooms"))
    }

    override fun getRoom(roomId: String): RoomDetail {
        val json = callObject("GET", "/api/v1/rooms/${enc(roomId)}", null)
        val roomObj = json.optJSONObject("room") ?: json
        val membersArr = json.optJSONArray("members") ?: roomObj.optJSONArray("members")
        val memberIds = ArrayList<String>()
        if (membersArr != null) {
            for (i in 0 until membersArr.length()) {
                val item = membersArr.opt(i)
                val uid = when (item) {
                    is JSONObject -> item.optString("user_id", "").ifBlank { item.optString("id", "") }
                    is String -> item
                    else -> ""
                }
                if (uid.isNotBlank()) memberIds += uid
            }
        }
        return RoomDetail(room = parseRoom(roomObj), memberIds = memberIds.distinct())
    }

    override fun createChannel(
        name: String,
        topic: String,
        isPrivate: Boolean,
        memberIds: List<String>,
    ): RoomSummary {
        val body = JSONObject()
            .put("kind", "channel")
            .put("name", name.trim())
            .put("topic", topic.trim())
            .put("is_private", isPrivate)
            .put("member_ids", JSONArray(memberIds))
        val json = callObject("POST", "/api/v1/rooms", body.toString())
        return parseRoom(json.optJSONObject("room") ?: json)
    }

    override fun getOrCreateDm(targetUserId: String): RoomSummary {
        val body = JSONObject()
            .put("kind", "dm")
            .put("dm_user_id", targetUserId)
        val json = callObject("POST", "/api/v1/rooms", body.toString())
        return parseRoom(json.optJSONObject("room") ?: json)
    }

    override fun listMessages(roomId: String, beforeSeq: Long, afterSeq: Long, limit: Int): MessagePage {
        val path = StringBuilder("/api/v1/rooms/").append(enc(roomId)).append("/messages?limit=").append(limit.coerceIn(1, 100))
        if (beforeSeq > 0L) path.append("&before=").append(beforeSeq)
        if (afterSeq > 0L) path.append("&after=").append(afterSeq)
        val json = callObject("GET", path.toString(), null)
        val arr = json.optJSONArray("messages") ?: JSONArray()
        val out = ArrayList<WireMessage>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            out += parseMessage(obj, roomId)
        }
        return MessagePage(messages = out, hasMore = json.optBoolean("has_more", false))
    }

    override fun getMessage(roomId: String, messageId: String): WireMessage {
        val json = callObject("GET", "/api/v1/rooms/${enc(roomId)}/messages/${enc(messageId)}", null)
        val msg = json.optJSONObject("message")
            ?: throw AuthApiException(0, "Server returned invalid message payload.")
        return parseMessage(msg, roomId)
    }

    override fun sendMessage(
        roomId: String,
        ciphertextEnvelope: String,
        replyToId: String?,
        idempotencyKey: String?,
        attachmentIds: List<String>,
    ): WireMessage {
        val body = JSONObject()
            .put("encoding", "e2ee_room_v1")
            .put("body", ciphertextEnvelope)
            .apply {
                if (!replyToId.isNullOrBlank()) put("reply_to_id", replyToId)
                if (!idempotencyKey.isNullOrBlank()) put("idempotency_key", idempotencyKey)
                if (attachmentIds.isNotEmpty()) put("attachment_ids", JSONArray(attachmentIds))
            }
        val json = callObject("POST", "/api/v1/rooms/${enc(roomId)}/messages", body.toString())
        return parseMessage(json.optJSONObject("message") ?: json, roomId)
    }

    override fun editMessage(roomId: String, messageId: String, ciphertextEnvelope: String, expectedEditedAt: Long): WireMessage {
        val body = editRequest(ciphertextEnvelope, expectedEditedAt)
        val json = callObject("PATCH", "/api/v1/rooms/${enc(roomId)}/messages/${enc(messageId)}", body)
        return parseMessage(json.optJSONObject("message") ?: json, roomId)
    }

    override fun deleteMessage(roomId: String, messageId: String) {
        callExpectOk("DELETE", "/api/v1/rooms/${enc(roomId)}/messages/${enc(messageId)}", null)
    }

    override fun addReaction(roomId: String, messageId: String, emoji: String) {
        callExpectOk("PUT", "/api/v1/rooms/${enc(roomId)}/messages/${enc(messageId)}/reactions/${enc(emoji)}", "{}")
    }

    override fun removeReaction(roomId: String, messageId: String, emoji: String) {
        callExpectOk("DELETE", "/api/v1/rooms/${enc(roomId)}/messages/${enc(messageId)}/reactions/${enc(emoji)}", null)
    }

    override fun markRead(roomId: String, lastReadSeq: Long) {
        val body = JSONObject().put("seq", lastReadSeq).toString()
        callExpectOk("POST", "/api/v1/rooms/${enc(roomId)}/read", body)
    }

    override fun messageStates(roomByMessageId: Map<String, String>): List<MessageFreshness> {
        val out = ArrayList<MessageFreshness>()
        for (chunk in roomByMessageId.toList().chunked(50)) {
            val body = JSONObject()
                .put("ids", JSONArray(chunk.map { it.first }))
                .put("room_ids", JSONArray(chunk.map { it.second }))
                .toString()
            val json = callObject("POST", "/api/v1/messages/state", body)
            val arr = json.optJSONArray("messages") ?: throw IOException("The server's answer about the messages can't be read.")
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                val id = item.optString("id", "")
                if (id.isEmpty()) continue
                val edited = parseTimestampMs(item.opt("edited_at"))
                val deleted = item.optBoolean("deleted", false) || !item.isNull("deleted_at")
                out += MessageFreshness(
                    id = id,
                    roomId = item.optString("room_id", ""),
                    editedAtMs = edited,
                    deleted = deleted,
                    lost = !deleted && item.optBoolean("lost", false),
                )
            }
        }
        return out
    }

    override fun uploadEncryptedAttachment(roomId: String, ciphertext: ByteArray): String {
        val (code, respBody) = authApi.sendAuthenticatedMultipartFile(
            origin = origin,
            path = "/api/v1/rooms/${enc(roomId)}/attachments?encrypted=1",
            sessionToken = sessionToken,
            partName = "file",
            filename = "encrypted.bin",
            fileBytes = ciphertext,
            pin = pin,
        )
        if (code !in 200..299) {
            throw AuthApiException(code, extractError(respBody, "Attachment upload failed ($code)"))
        }
        val json = JSONObject(respBody)
        val att = json.optJSONObject("attachment") ?: json
        val id = att.optString("id", "")
        if (id.isBlank()) throw AuthApiException(502, "Server did not return an attachment ID")
        return id
    }

    override fun downloadAttachment(attachmentId: String, maxBytes: Int): ByteArray {
        val (code, bytes) = authApi.downloadAuthenticatedBytes(
            origin = origin,
            path = "/api/v1/attachments/${enc(attachmentId)}",
            sessionToken = sessionToken,
            maxBytes = maxBytes,
            pin = pin,
        )
        if (code !in 200..299) {
            throw AuthApiException(code, "Attachment download failed ($code)")
        }
        return bytes
    }

    private fun callObject(method: String, path: String, body: String?): JSONObject {
        val raw = callExpectOk(method, path, body)
        return JSONObject(raw.ifBlank { "{}" })
    }

    private fun callExpectOk(method: String, path: String, body: String?): String {
        val (code, respBody) = authApi.sendAuthenticatedJson(
            origin = origin,
            path = path,
            method = method,
            sessionToken = sessionToken,
            body = body,
            pin = pin,
        )
        if (code in 200..299) return respBody
        throw AuthApiException(code, extractError(respBody, "Chat API returned HTTP $code"))
    }

    private fun extractError(body: String, fallback: String): String = try {
        JSONObject(body).optString("error", "").takeIf { it.isNotBlank() } ?: fallback
    } catch (_: Exception) {
        fallback
    }

    private fun parseRooms(arr: JSONArray?): List<RoomSummary> {
        if (arr == null) return emptyList()
        val out = ArrayList<RoomSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val r = arr.optJSONObject(i) ?: continue
            out += parseRoom(r)
        }
        return out
    }

    private fun parseRoom(r: JSONObject): RoomSummary = RoomSummary(
        id = r.optString("id", ""),
        kind = r.optString("kind", "channel"),
        name = r.optString("name", "").ifBlank { r.optString("id", "") },
        topic = r.optString("topic", ""),
        isPrivate = r.optBoolean("is_private", false),
        lastSeq = r.optLong("last_seq", 0L),
        lastReadSeq = r.optLong("last_read_seq", 0L),
        unreadCount = r.optInt("unread_count", 0),
        closed = !r.isNull("closed_at") && r.optString("closed_at", "").isNotBlank(),
    )

    private fun parseMessage(m: JSONObject, fallbackRoomId: String): WireMessage {
        val attIds = ArrayList<String>()
        val attNames = LinkedHashMap<String, String>()
        val attArr = m.optJSONArray("attachments")
        if (attArr != null) {
            for (i in 0 until attArr.length()) {
                val item = attArr.opt(i)
                val id = when (item) {
                    is JSONObject -> item.optString("id", "")
                    is String -> item
                    else -> ""
                }
                if (id.isBlank()) continue
                attIds += id
                (item as? JSONObject)?.optString("filename", "")?.takeIf { it.isNotBlank() }
                    ?.let { attNames[id] = AttachmentCipher.cleanName(it) }
            }
        }
        val reactions = ArrayList<WireReaction>()
        val reactArr = m.optJSONArray("reactions")
        if (reactArr != null) {
            for (i in 0 until reactArr.length()) {
                val r = reactArr.optJSONObject(i) ?: continue
                val emoji = r.optString("emoji", "")
                if (emoji.isNotEmpty()) {
                    reactions += WireReaction(
                        emoji = emoji,
                        count = r.optInt("count", 1),
                        reactedByMe = r.optBoolean("me", false) || r.optBoolean("reacted_by_me", false),
                    )
                }
            }
        }
        return WireMessage(
            id = m.optString("id", ""),
            roomId = m.optString("room_id", "").ifBlank { fallbackRoomId },
            seq = m.optLong("seq", 0L),
            senderId = m.optString("sender_id", ""),
            senderName = m.optString("sender_display_name", "")
                .ifBlank { m.optString("sender_username", "") }
                .ifBlank { m.optString("sender_id", "") },
            encoding = m.optString("encoding", ""),
            body = m.optString("body", ""),
            replyToId = m.optString("reply_to_id", "").takeIf { it.isNotBlank() && !m.isNull("reply_to_id") },
            createdAtMs = parseTimestampMs(m.opt("created_at")) ?: 0L,
            editedAtMs = parseTimestampMs(m.opt("edited_at")),
            deleted = m.optBoolean("deleted", false) || (!m.isNull("deleted_at") && m.optString("deleted_at", "").isNotBlank()),
            attachmentIds = attIds,
            reactions = reactions,
            originalBody = m.optString("original_body", "").takeIf { it.isNotEmpty() && !m.isNull("original_body") },
            attachmentNames = attNames,
        )
    }

    private fun parseTimestampMs(raw: Any?): Long? = when (raw) {
        is Number -> raw.toLong()
        is String -> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) null
            else trimmed.toLongOrNull() ?: try {
                java.time.Instant.parse(trimmed).toEpochMilli()
            } catch (_: Exception) {
                null
            }
        }
        else -> null
    }

    private fun enc(value: String): String = URLEncoder.encode(value, Charsets.UTF_8.name())
}
