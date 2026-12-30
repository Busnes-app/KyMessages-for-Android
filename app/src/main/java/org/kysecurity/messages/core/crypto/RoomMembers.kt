package org.kysecurity.messages.core.crypto

import java.io.IOException

/** Who is in a room could not be found out just now. Says nothing about the room or a key for it. */
internal class RoomMembersUnknownException(cause: Exception? = null) :
    IOException("The members of a room could not be loaded.", cause)

/**
 * Asks the server who is in a room. After a failure a room waits before it is asked about again, longer
 * each time; the others go on.
 */
internal class RoomMembers(
    private val clockMs: () -> Long,
    private val ask: (roomId: String) -> Set<String>?,
) {
    private class Pause(val failures: Int, val fromMs: Long, val ms: Long)

    private val pauses = object : LinkedHashMap<String, Pause>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Pause>?): Boolean = size > MAX_PAUSES
    }

    /** One pass over keys: asks once per room, and stops asking after [MAX_FAILURES] failures. */
    inner class Run {
        private val known = HashMap<String, Set<String>>()
        private var failures = 0

        /** The room's members now; nobody if this user is not in it. */
        fun of(roomId: String): Set<String> {
            known[roomId]?.let { return it }
            if (failures >= MAX_FAILURES || isPaused(roomId)) throw RoomMembersUnknownException()
            val members = try {
                ask(roomId).orEmpty()
            } catch (e: Exception) {
                failures++
                pause(roomId)
                throw RoomMembersUnknownException(e)
            }
            synchronized(pauses) { pauses.remove(roomId) }
            if (known.size >= MAX_KNOWN) known.clear()
            known[roomId] = members
            return members
        }
    }

    private fun isPaused(roomId: String): Boolean = synchronized(pauses) {
        val p = pauses[roomId] ?: return false
        // A clock that was set back ends the pause.
        clockMs() - p.fromMs in 0 until p.ms
    }

    private fun pause(roomId: String) = synchronized(pauses) {
        val failures = (pauses.remove(roomId)?.failures ?: 0) + 1
        pauses[roomId] = Pause(failures, clockMs(), pauseMs(failures))
    }

    companion object {
        const val MAX_FAILURES = 5
        private const val MAX_PAUSES = 200
        private const val MAX_KNOWN = 50

        /** 5 s, doubled each time, at most 5 minutes. */
        fun pauseMs(failures: Int): Long = (5_000L shl (failures - 1).coerceIn(0, 6)).coerceAtMost(5 * 60_000L)
    }
}
