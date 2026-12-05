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
}
