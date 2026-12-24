package org.kysecurity.messages.core.ring

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity

/** The ring screen against a real [RingController]: it closes with its ring and never names a caller while locked. */
@OptIn(ExperimentalCoroutinesApi::class)
class RingScreenTest {
    private val wakeA = "A".repeat(43)
    private val wakeB = "B".repeat(43)
    private val wakeEndA = "E".repeat(43)

    private inner class Fixture(private val test: TestScope) {
        var identity: SessionIdentity? = SessionIdentity("https://chat.krotri.app", "tok-1")
        var locked: Boolean? = false
        val handles = mutableMapOf<String, String>()
        private val dispatcher = StandardTestDispatcher(test.testScheduler)

        private val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                wakeA -> live("ring-a", "Alice")
                wakeB -> live("ring-b", "Bob")
                else -> RingClaimResult.FinalState("ring_end", "ring-a", "cancelled")
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
            private fun live(id: String, name: String) =
                RingClaimResult.LiveRing(id, "room-$id", "u-$id", name, false, now() + 45_000L, false)
        }
        private val platform = object : RingPlatformPort {
            override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                handles[record.ringId] = localHandle
                return true
            }
            override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) = Unit
            override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) = Unit
            override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) = Unit
            override fun cancelMissedCalls() = Unit
            override fun schedulePendingDeclineJob() = Unit
            override fun cancelPendingDeclineJob() = Unit
        }
        val controller = RingController(
            store = InMemoryRingStore(),
            sealer = object : WakeSealer {
                override fun seal(rawWakeId: String, wakeHash: String) = rawWakeId.toByteArray()
                override fun open(sealed: ByteArray, wakeHash: String) = String(sealed)
                override fun deleteKey() = Unit
            },
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity!!, 1L, null, true, port) { _, _ -> } },
            currentSessionAndEpoch = { identity?.let { it to 1L } },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = ::now,
        )
        val screen = RingScreen(controller::activeRingForHandle) { locked }
        var closed = false

        private fun now() = test.testScheduler.currentTime + 1_000L

        fun ring(wake: String) {
            controller.onWakeReceived(wake)
            test.runCurrent()
        }

        fun open(ringId: String) = screen.show(handles[ringId])

        /** What `RingActivity` runs while started. */
        fun start() {
            test.backgroundScope.launch {
                screen.awaitRingEnd(controller.endedRingEvents)
                closed = true
            }
            test.runCurrent()
        }

        fun assertClosed() {
            test.runCurrent()
            assertTrue(closed)
            assertNull(screen.record.value)
        }
    }

    private fun TestScope.showingRingA() = Fixture(this).apply {
        ring(wakeA)
        assertTrue(open("ring-a"))
        start()
        assertFalse(closed)
        assertTrue(screen.showCaller.value)
    }

    @Test
    fun `caller hanging up closes the screen`() = runTest {
        val f = showingRingA()
        f.ring(wakeEndA)
        f.assertClosed()
    }

    @Test
    fun `ring timing out closes the screen`() = runTest {
        val f = showingRingA()
        testScheduler.advanceTimeBy(45_001L)
        f.assertClosed()
    }

    @Test
    fun `sign-out closes the screen`() = runTest {
        val f = showingRingA()
        f.identity = null
        f.controller.onEpochBump(identity = null, wipeAllStorage = true)
        f.assertClosed()
    }

    @Test
    fun `session revoked closes the screen`() = runTest {
        val f = showingRingA()
        f.controller.onEpochBump(f.identity)
        f.assertClosed()
    }

    @Test
    fun `another session's wipe leaves the screen open`() = runTest {
        val f = showingRingA()
        f.controller.onEpochBump(SessionIdentity("https://other.example", "tok-2"))
        runCurrent()
        assertFalse(f.closed)
    }

    @Test
    fun `ring that ended before subscribing closes the screen`() = runTest {
        val f = Fixture(this)
        f.ring(wakeA)
        assertTrue(f.open("ring-a"))
        f.ring(wakeEndA)
        f.start()
        f.assertClosed()
    }

    @Test
    fun `another ring ending leaves the screen open`() = runTest {
        val f = showingRingA()
        f.ring(wakeB)
        assertTrue(f.controller.onDeclineByHandle(f.handles.getValue("ring-b")))
        runCurrent()
        assertFalse(f.closed)
        assertEquals("ring-a", f.screen.record.value?.ringId)
    }

    @Test
    fun `any event is enough to notice that the ring is gone`() = runTest {
        var active = true
        val record = ActiveRingRecord("r", "room", "u", "Alice", false, false, 0L, 1, 1, SessionIdentity("https://o.example", "t"), 1L)
        val screen = RingScreen({ record.takeIf { active } }) { false }
        assertTrue(screen.show("h"))
        val events = MutableSharedFlow<String>(extraBufferCapacity = 1)
        var closed = false
        backgroundScope.launch {
            screen.awaitRingEnd(events)
            closed = true
        }
        runCurrent()
        active = false
        // This ring's own event was dropped because the buffer was full.
        assertTrue(events.tryEmit("someone-else"))
        assertFalse(events.tryEmit("r"))
        runCurrent()
        assertTrue(closed)
    }

    @Test
    fun `locking while the screen shows hides the caller`() = runTest {
        val f = showingRingA()
        f.locked = true
        f.screen.refreshKeyguard()
        assertFalse(f.screen.showCaller.value)
    }

    @Test
    fun `screen off hides the caller until the next reading`() = runTest {
        val f = showingRingA()
        f.screen.hideCaller()
        assertFalse(f.screen.showCaller.value)
        f.screen.refreshKeyguard()
        assertTrue(f.screen.showCaller.value)
    }

    @Test
    fun `second ring while locked shows no caller`() = runTest {
        val f = showingRingA()
        f.ring(wakeB)
        f.locked = true
        assertTrue(f.open("ring-b"))
        assertEquals("ring-b", f.screen.record.value?.ringId)
        assertFalse(f.screen.showCaller.value)
    }

    @Test
    fun `unlocking for a ring that was replaced meanwhile answers nothing`() = runTest {
        val f = showingRingA()
        val asked = f.screen.handle!!
        f.ring(wakeB)
        assertTrue(f.open("ring-b"))

        // The unlock prompt opened for A succeeds now.
        assertFalse(f.screen.answerAfterUnlock(asked, "ring-a") { f.controller.onAnswerByHandle(it) != null })

        assertNull(f.controller.pendingAnswerSnapshot())
        assertTrue(f.screen.recheck(), "the second call stays on screen")
        assertEquals("ring-b", f.screen.record.value?.ringId)
        assertTrue(f.screen.answerAfterUnlock(f.screen.handle!!, "ring-b") { f.controller.onAnswerByHandle(it) != null })
        assertEquals("ring-b", f.controller.pendingAnswerSnapshot()?.ringId)
    }

    @Test
    fun `unknown keyguard state counts as locked`() = runTest {
        val f = Fixture(this)
        f.ring(wakeA)
        f.locked = null
        assertTrue(f.open("ring-a"))
        assertFalse(f.screen.showCaller.value)
    }

    @Test
    fun `cancelled unlock of a replaced ring does not bring it back`() = runTest {
        val f = showingRingA()
        f.ring(wakeB)
        assertTrue(f.open("ring-b"))
        f.screen.onHandleRotated("ring-a", f.controller.onUnlockCancelled("ring-a")!!)
        assertEquals("ring-b", f.screen.record.value?.ringId)
        f.screen.onHandleRotated("ring-b", f.controller.onUnlockCancelled("ring-b")!!)
        assertTrue(f.screen.recheck())
        assertEquals("ring-b", f.screen.record.value?.ringId)
    }
}
