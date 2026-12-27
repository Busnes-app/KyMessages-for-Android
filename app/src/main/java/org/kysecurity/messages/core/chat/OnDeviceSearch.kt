package org.kysecurity.messages.core.chat

data class SearchHit(
    val roomId: String,
    val roomName: String,
    val message: CachedMessage,
)

/** What a search found. [incomplete]: some messages' newest texts couldn't be looked at yet, so more may match. */
class SearchHits(hits: List<SearchHit>, val incomplete: Boolean) : List<SearchHit> by hits

/**
 * Pure on-device search over cached decrypted messages. Plaintext queries never leave the
 * device; candidate message IDs are validated against `POST /api/v1/messages/state` so
 * deleted, edited, or left-room messages are pruned before display.
 */
object OnDeviceSearch {
    fun searchLocal(snapshot: ChatSnapshot, query: String, limit: Int = 50): List<SearchHit> {
        val terms = query.trim().lowercase().split(Regex("\\s+")).filter { it.isNotEmpty() }
        if (terms.isEmpty()) return emptyList()
        val hits = ArrayList<SearchHit>()
        for ((roomId, map) in snapshot.messagesByRoom) {
            val roomName = snapshot.rooms[roomId]?.name ?: roomId
            for (msg in map.values) {
                if (msg.state != DecryptState.DECRYPTED) continue
                val haystack = buildString {
                    append(msg.body.lowercase())
                    val files = msg.files()
                    for (name in (files.sealed + files.missing).map { it.name } + files.plain) {
                        append(' ').append(name.lowercase())
                    }
                }
                if (terms.all { it in haystack }) {
                    hits += SearchHit(roomId = roomId, roomName = roomName, message = msg)
                }
            }
        }
        return hits.sortedByDescending { it.message.createdAtMs }.take(limit)
    }

    /**
     * Filters local search hits against server-reported freshness (`POST /api/v1/messages/state`):
     * removes any hit the server no longer returns (left room or purged), any deleted message,
     * and any message whose `edited_at` changed since the local cache decrypted it. A message that a
     * restore of the server lost stays: this copy is the newest there is.
     */
    fun pruneWithServerStates(
        candidates: List<SearchHit>,
        states: List<MessageFreshness>,
    ): List<SearchHit> {
        val byId = states.associateBy { it.id }
        return candidates.filter { hit ->
            val st = byId[hit.message.id] ?: return@filter false
            if (st.deleted) return@filter false
            if (st.roomId.isNotEmpty() && st.roomId != hit.roomId) return@filter false
            if (st.lost) return@filter true
            val cachedEdit = hit.message.editedAtMs ?: 0L
            val serverEdit = st.editedAtMs ?: 0L
            cachedEdit == serverEdit
        }
    }
}
