package org.kysecurity.messages.core.chat

/**
 * UI-facing chat operations shared by the real [ChatEngine] and the offline in-memory
 * [DemoChatSession]. Pure JVM; no Android imports.
 */
interface ChatSession {
    val userId: String
    fun addCacheListener(listener: () -> Unit): () -> Unit
    fun cachedRooms(): List<RoomSummary>
    fun syncBootstrap(): List<RoomSummary>
    fun listDirectoryUsers(): List<DirectoryUser>
    fun createChannel(
        name: String,
        topic: String = "",
        isPrivate: Boolean = false,
        memberIds: List<String> = emptyList(),
    ): RoomSummary
    fun startDm(targetUserId: String): RoomSummary
    fun cachedMessages(roomId: String): List<CachedMessage>
    fun cachedRoomPage(roomId: String): RoomSyncPage
    fun syncRoomPage(roomId: String, limit: Int = 50, markRead: Boolean = true): RoomSyncPage
    fun acknowledgeRoomReadUpToSynced(roomId: String, maxSeq: Long? = null): ReadAckResult
    fun loadOlderMessages(roomId: String, limit: Int = 50, beforeSeq: Long? = null): RoomSyncPage
    fun deleteMessage(roomId: String, messageId: String)
    fun searchOnDevice(query: String, limit: Int = 50): List<SearchHit>

    /** KM-2 H3: [roomId]'s other members, each with the key to compare (null: none pinned yet). */
    fun roomContactKeys(roomId: String): List<RoomContactKey>

    /** KM-2 H3: marks a member's pinned key verified (or not), only if it is still [fingerprint]. */
    fun markContactVerified(contactUserId: String, fingerprint: String, verified: Boolean)
}

data class RoomContactKey(
    val userId: String,
    val name: String,
    val key: org.kysecurity.messages.core.crypto.ContactKey?,
)
