package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.kysecurity.messages.core.crypto.AttachmentBlobKind
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.DecryptedMessageResult
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.core.crypto.RoomMessageInner
import org.kysecurity.messages.core.crypto.SealedRoomMessage
import java.util.UUID

/**
 * Coordinates end-to-end encrypted chat operations across [ChatServerClient], [CryptoEngine],
 * and [ChatStorage]: DMs, channels, threads, encrypted attachments, encrypted local cache,
 * on-device search with server freshness pruning, and zero-plaintext unread notification checks.
 */
class ChatEngine(
    val userId: String,
    private val chatApi: ChatServerClient,
    val crypto: CryptoEngine,
    private val storage: ChatStorage,
) {
    fun syncBootstrap(): List<RoomSummary> {
        // Drain any pending to-device room keys before updating room summaries.
        runCatching { crypto.receiveToDevice() }
        val boot = chatApi.bootstrap()
        val snap = storage.load()
        snap.rooms.clear()
        for (r in boot.rooms) {
            snap.rooms[r.id] = r
        }
        // Drop cached messages for rooms the user is no longer in.
        val activeIds = boot.rooms.map { it.id }.toSet()
        snap.messagesByRoom.keys.retainAll(activeIds)
        storage.save(snap)
        return boot.rooms
    }

    fun listDirectoryUsers(): List<DirectoryUser> = chatApi.listUsers()

    fun createChannel(name: String, topic: String = "", isPrivate: Boolean = false, memberIds: List<String> = emptyList()): RoomSummary {
        val created = chatApi.createChannel(name, topic, isPrivate, memberIds)
        val snap = storage.load()
        snap.rooms[created.id] = created
        storage.save(snap)
        return created
    }

    fun startDm(targetUserId: String): RoomSummary {
        val dm = chatApi.getOrCreateDm(targetUserId)
        val snap = storage.load()
        snap.rooms[dm.id] = dm
        storage.save(snap)
        return dm
    }

    fun cachedRooms(): List<RoomSummary> = storage.load().rooms.values.toList()

    fun cachedMessages(roomId: String): List<CachedMessage> =
        storage.load().messagesByRoom[roomId]?.values?.sortedBy { it.seq }.orEmpty()

    /**
     * Pulls the latest messages for [roomId], drains pending room keys, decrypts all
     * `e2ee_room_v1` envelopes locally, and persists the encrypted cache.
     */
    fun syncRoom(roomId: String, limit: Int = 50): List<CachedMessage> {
        runCatching { crypto.receiveToDevice() }
        val page = chatApi.listMessages(roomId = roomId, limit = limit)
        val snap = storage.load()
        val map = snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }

        for (w in page.messages) {
            val cached = openWireMessage(w)
            map[w.id] = cached
        }
        storage.save(snap)
        page.messages.maxOfOrNull { it.seq }?.takeIf { it > 0L }?.let { maxSeq ->
            runCatching { chatApi.markRead(roomId, maxSeq) }
        }
        return map.values.sortedBy { it.seq }
    }

    fun sendTextMessage(roomId: String, body: String, replyToId: String? = null): CachedMessage {
        val clean = body.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        val detail = chatApi.getRoom(roomId)
        val members = detail.memberIds.ifEmpty { listOf(userId) }
        val ref = UUID.randomUUID().toString()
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
        val cached = openWireMessage(wire)
        val snap = storage.load()
        snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }[wire.id] = cached
        storage.save(snap)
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
    ): CachedMessage {
        val (ciphertext, rawBlob) = AttachmentCipher.encryptBlob(plaintextBytes, AttachmentBlobKind.FILE)
        val attachmentId = chatApi.uploadEncryptedAttachment(roomId, ciphertext)
        val fileDesc = FileAttachmentDescriptor(
            blob = rawBlob.copy(attachmentId = attachmentId),
            name = AttachmentCipher.cleanName(filename),
            mimeType = AttachmentCipher.cleanMime(mimeType),
        )
        val filesJson = JSONArray().put(fileDesc.toJson()).toString()
        val detail = chatApi.getRoom(roomId)
        val members = detail.memberIds.ifEmpty { listOf(userId) }
        val ref = UUID.randomUUID().toString()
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
        val cached = openWireMessage(wire)
        val snap = storage.load()
        snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }[wire.id] = cached
        storage.save(snap)
        runCatching { crypto.flushBackup() }
        return cached
    }

    fun downloadAndDecryptAttachment(descriptor: FileAttachmentDescriptor): ByteArray {
        val ciphertext = chatApi.downloadAttachment(
            attachmentId = descriptor.blob.attachmentId,
            maxBytes = descriptor.blob.ciphertextSize + 1024,
        )
        return AttachmentCipher.decryptBlob(ciphertext, descriptor.blob, AttachmentBlobKind.FILE)
    }

    fun editMessage(roomId: String, messageId: String, newBody: String): CachedMessage {
        val clean = newBody.trim()
        require(clean.isNotEmpty()) { "Message cannot be empty." }
        val detail = chatApi.getRoom(roomId)
        val members = detail.memberIds.ifEmpty { listOf(userId) }
        val inner = RoomMessageInner(
            roomId = roomId,
            type = "edit",
            body = clean,
            messageId = messageId,
        )
        val envelope = crypto.encryptRoomMessage(roomId, members, inner)
        val wire = chatApi.editMessage(roomId, messageId, envelope)
        val cached = openWireMessage(wire)
        val snap = storage.load()
        snap.messagesByRoom.getOrPut(roomId) { LinkedHashMap() }[wire.id] = cached
        storage.save(snap)
        return cached
    }

    fun deleteMessage(roomId: String, messageId: String) {
        chatApi.deleteMessage(roomId, messageId)
        val snap = storage.load()
        snap.messagesByRoom[roomId]?.get(messageId)?.let { existing ->
            snap.messagesByRoom[roomId]!![messageId] = existing.copy(
                body = "",
                state = DecryptState.DELETED,
                filesJson = null,
            )
            storage.save(snap)
        }
    }

    /**
     * Runs on-device search over cached decrypted messages and validates every candidate ID
     * with `POST /api/v1/messages/state` so deleted, edited, or left-room messages never appear.
     */
    fun searchOnDevice(query: String, limit: Int = 50): List<SearchHit> {
        val snap = storage.load()
        val local = OnDeviceSearch.searchLocal(snap, query, limit)
        if (local.isEmpty()) return emptyList()
        val states = chatApi.messageStates(local.map { it.message.id })
        val valid = OnDeviceSearch.pruneWithServerStates(local, states)
        // Prune deleted or vanished hits out of the local cache too.
        val validIds = valid.map { it.message.id }.toSet()
        var dirty = false
        for (hit in local) {
            if (hit.message.id !in validIds) {
                snap.messagesByRoom[hit.roomId]?.remove(hit.message.id)
                dirty = true
            }
        }
        if (dirty) storage.save(snap)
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

    private fun openWireMessage(w: WireMessage): CachedMessage {
        if (w.deleted) {
            return CachedMessage(
                id = w.id,
                roomId = w.roomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = w.replyToId,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.DELETED,
            )
        }
        if (w.encoding != "e2ee_room_v1") {
            return CachedMessage(
                id = w.id,
                roomId = w.roomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = w.replyToId,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = "Unsupported unencrypted message format.",
            )
        }
        return when (val dec = crypto.decryptRoomMessage(SealedRoomMessage(w.id, w.roomId, w.senderId, w.body))) {
            is DecryptedMessageResult.Decrypted -> CachedMessage(
                id = w.id,
                roomId = w.roomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = dec.inner.body,
                replyToId = dec.inner.replyToId ?: w.replyToId,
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
                roomId = w.roomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = w.replyToId,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.WAITING_FOR_KEY,
                errorReason = "Waiting for decryption key.",
            )
            is DecryptedMessageResult.Failed -> CachedMessage(
                id = w.id,
                roomId = w.roomId,
                seq = w.seq,
                senderId = w.senderId,
                senderName = w.senderName,
                body = "",
                replyToId = w.replyToId,
                createdAtMs = w.createdAtMs,
                editedAtMs = w.editedAtMs,
                state = DecryptState.FAILED,
                errorReason = dec.reason,
            )
        }
    }
}
