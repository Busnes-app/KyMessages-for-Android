package org.kysecurity.messages.core.chat

import org.junit.Assert.assertEquals
import org.junit.Test

class OnDeviceSearchTest {
    @Test
    fun matchesDecryptedMessagesLocallyAndPrunesDeletedOrStaleServerStates() {
        val snap = ChatSnapshot()
        snap.rooms["rm_1"] = RoomSummary("rm_1", "channel", "general", "", false, 3, 3, 0, false)
        snap.messagesByRoom["rm_1"] = linkedMapOf(
            "m1" to CachedMessage("m1", "rm_1", 1, "u1", "Alice", "Quantum migration complete", createdAtMs = 1000L),
            "m2" to CachedMessage("m2", "rm_1", 2, "u1", "Alice", "Quantum draft to delete", createdAtMs = 2000L),
            "m3" to CachedMessage("m3", "rm_1", 3, "u1", "Alice", "Quantum stale edit", createdAtMs = 3000L, editedAtMs = 3000L),
            "m4" to CachedMessage("m4", "rm_1", 4, "u1", "Alice", "Quantum left room", createdAtMs = 4000L),
        )

        val local = OnDeviceSearch.searchLocal(snap, "quantum")
        assertEquals(listOf("m4", "m3", "m2", "m1"), local.map { it.message.id })

        val serverStates = listOf(
            MessageFreshness("m1", "rm_1", editedAtMs = null, deleted = false),
            MessageFreshness("m2", "rm_1", editedAtMs = null, deleted = true),
            MessageFreshness("m3", "rm_1", editedAtMs = 9999L, deleted = false), // edited since cache
            // m4 omitted by server -> user left room or purged
        )
        val valid = OnDeviceSearch.pruneWithServerStates(local, serverStates)
        assertEquals(listOf("m1"), valid.map { it.message.id })
    }
}
