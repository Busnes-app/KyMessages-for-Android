package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.IOException

class RoomMembersTest {
    private var now = 1_000_000L
    private val asked = ArrayList<String>()
    private var broken = setOf<String>()
    private val members = RoomMembers({ now }) { room ->
        asked += room
        if (room in broken) throw IOException("offline")
        if (room == "gone") null else setOf("usr_alice", "usr_$room")
    }

    private fun RoomMembers.Run.fails(room: String) {
        assertThrows(RoomMembersUnknownException::class.java) { of(room) }
    }

    @Test
    fun aRoomIsAskedAboutOncePerRun() {
        val run = members.Run()
        repeat(3) { assertEquals(setOf("usr_alice", "usr_a"), run.of("a")) }
        repeat(3) { assertEquals(emptySet<String>(), run.of("gone")) }
        assertEquals(listOf("a", "gone"), asked)
        members.Run().of("a")
        assertEquals(listOf("a", "gone", "a"), asked)
    }

    @Test
    fun aRoomThatFailedWaitsLongerEachTimeWhileOthersGoOn() {
        broken = setOf("a")
        for (pause in listOf(5_000L, 10_000L, 20_000L, 40_000L, 80_000L, 160_000L, 300_000L, 300_000L)) {
            asked.clear()
            members.Run().fails("a")
            now += pause - 1
            val run = members.Run()
            run.fails("a")
            run.of("b")
            assertEquals("$pause", listOf("a", "b"), asked)
            now += 1
        }
        broken = emptySet()
        assertEquals(setOf("usr_alice", "usr_a"), members.Run().of("a"))
        // After a success the pauses begin anew.
        broken = setOf("a")
        members.Run().fails("a")
        now += 5_000
        broken = emptySet()
        members.Run().of("a")
    }

    @Test
    fun aClockSetBackEndsThePause() {
        broken = setOf("a")
        members.Run().fails("a")
        broken = emptySet()
        now -= 1
        members.Run().of("a")
    }

    @Test
    fun aRunStopsAskingAfterAFewFailures() {
        broken = (0 until 500).map { "r$it" }.toSet()
        val run = members.Run()
        for (room in broken) run.fails(room)
        assertEquals(RoomMembers.MAX_FAILURES, asked.size)
        // What is known already is still answered.
        val other = members.Run()
        other.of("a")
        for (room in broken) other.fails(room)
        assertEquals(setOf("usr_alice", "usr_a"), other.of("a"))
    }
}
