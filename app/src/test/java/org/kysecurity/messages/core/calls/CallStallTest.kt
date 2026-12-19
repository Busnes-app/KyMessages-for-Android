package org.kysecurity.messages.core.calls

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Rotation v2 receiver stall recovery (§1.2 receiver step 4, §5.3 test 3, §5.7). */
@OptIn(ExperimentalCoroutinesApi::class)
class CallStallTest {

    private class Watch(limits: StallLimits = StallLimits(), val answer: (String) -> Boolean = { true }) {
        val hellos = ArrayList<Pair<Long, String>>()
        val events = ArrayList<CallKeyEvent>()
        var now = 0L
        val watch = StallWatch({ p -> answer(p).also { if (it) hellos += now to p } }, { events += it }, limits)

        fun run(until: Long) {
            while (now < until) {
                now += 500
                watch.tick(now)
            }
        }
    }

    @Test
    fun recoveryHellosBackOffFromFiveToFortySecondsThenStopAfterSixUnanswered() {
        val w = Watch()
        w.watch.receiveState("s", "audio", failing = true, now = 0)
        w.run(400_000)
        assertEquals(listOf(2_000L, 7_000L, 17_000L, 37_000L, 77_000L, 117_000L), w.hellos.map { it.first })
        assertEquals(listOf(CallKeyEvent.Stalled("s")), w.events)
    }

    @Test
    fun frameThatOpenAgainEndTheStallAndAnAnswerResetsTheBackoff() {
        val w = Watch()
        w.watch.receiveState("s", "audio", failing = true, now = 0)
        w.run(8_000)
        assertEquals(2, w.hellos.size)
        // A key from s opened (accepted or refused): the hello already due goes, then the interval
        // starts again from the base.
        w.watch.answered("s")
        w.run(22_000)
        assertEquals(listOf(2_000L, 7_000L, 17_000L, 22_000L), w.hellos.map { it.first })
        // Frames open again: nothing more.
        w.watch.receiveState("s", "audio", failing = false, now = w.now)
        w.run(100_000)
        assertEquals(4, w.hellos.size)
        assertTrue(w.events.isEmpty())
    }

    @Test
    fun aFailingTrackThatIsUnsubscribedGetsNoFurtherHellosAndNoStalled() {
        for (answers in listOf(true, false)) {
            val w = Watch()
            val states = ReceiveTrackStates { p, t, f -> w.watch.receiveState(p, t, f, w.now) }
            states.state("s", "sfu:TR_a", isFailing = true)
            w.run(3_000)
            assertEquals(listOf(2_000L), w.hellos.map { it.first })
            // A healthy sender answers each hello, which would reset the backoff forever.
            if (answers) w.watch.answered("s")
            states.gone("s", "sfu:TR_a")
            w.run(400_000)
            assertEquals("answers=$answers", listOf(2_000L), w.hellos.map { it.first })
            assertTrue("answers=$answers", w.events.isEmpty())
        }
    }

    @Test
    fun aTrackThatStopsOrWhoseTransportOrParticipantGoesStopsCounting() {
        val w = Watch()
        val states = ReceiveTrackStates { p, t, f -> w.watch.receiveState(p, t, f, w.now) }
        // Muted: no frames, no stall; unmuted while still failing, it counts again from then.
        states.state("m", "sfu:TR_m", isFailing = true)
        states.paused("m", "sfu:TR_m")
        w.run(10_000)
        assertTrue(w.hellos.isEmpty())
        states.resumed("m", "sfu:TR_m")
        w.run(12_500)
        assertEquals(listOf(12_000L to "m"), w.hellos)
        states.state("m", "sfu:TR_m", isFailing = false)
        // A participant leaving the media room takes its SFU tracks with it, not its P2P ones.
        states.state("p", "sfu:TR_p", isFailing = true)
        states.state("p", "p2p:r1", isFailing = true)
        states.peerGone("p") { it.startsWith("sfu:") }
        w.run(15_000)
        assertEquals(listOf(12_000L to "m", 14_500L to "p"), w.hellos)
        // The P2P link closing ends that one too; the SFU room closing ends every SFU track.
        states.peerGone("p") { it.startsWith("p2p:") }
        states.state("q", "sfu:TR_q", isFailing = true)
        states.allGone { it.startsWith("sfu:") }
        w.run(200_000)
        assertEquals(2, w.hellos.size)
        assertTrue(w.events.isEmpty())
    }

    @Test
    fun theCallWideLimitGoesRoundSoNoSenderStarves() {
        val w = Watch()
        val senders = (1..6).map { "s$it" }
        for (s in senders) w.watch.receiveState(s, "video", failing = true, now = 0)
        w.run(2_000)
        assertEquals(4, w.hellos.size)
        w.run(7_000)
        // The two left out first, in the next window, within the limit.
        val second = w.hellos.drop(4).map { it.second }
        assertEquals(4, second.size)
        assertTrue(second.take(2).toSet() == (senders - w.hellos.take(4).map { it.second }.toSet()).toSet())
        // Never more than four in any five seconds.
        for ((t, _) in w.hellos) assertTrue(w.hellos.count { it.first in t until t + 5_000 } <= 4)
    }

    @Test
    fun aRosterChangeRestartsAStoppedSender() {
        val w = Watch()
        w.watch.receiveState("s", "audio", failing = true, now = 0)
        w.run(200_000)
        assertEquals(6, w.hellos.size)
        w.watch.roster()
        w.run(201_000)
        assertEquals(7, w.hellos.size)
    }

    // --- End to end: a receiver whose key never arrived recovers by asking ---

    private fun TestScope.recoveryTime(oldReceiver: Boolean, delayMs: Long): Long {
        val net = Net(backgroundScope, StandardTestDispatcher(testScheduler), { testScheduler.currentTime })
        val a = net.add("a", "u_a", "DEV_A_000")
        val b = net.add("b", "u_b", "DEV_B_000")
        if (oldReceiver) {
            // b is an old receiver: its hellos name no rot2, so a never resends to it.
            net.rule = { m -> if (m.from == "b" && m.t == "device") { m.data.remove("caps"); Rule.Pass } else Rule.Pass }
        }
        a.keys.start()
        b.keys.start()
        runCurrent()
        net.roster(listOf("a", "b"))
        advanceTimeBy(10_000)
        runCurrent()
        var asking = false
        val base = net.rule
        net.rule = { m ->
            val r = base(m)
            when {
                // Every key a sends b (resends included) is lost, until b asks.
                m.t == "key" && m.from == "a" && m.to == "b" && !asking -> Rule.Drop
                m.t == "device" && m.from == "b" && m.data.has("have") -> {
                    asking = true
                    if (delayMs > 0) Rule.Delay(delayMs) else r
                }
                m.t == "key" && m.from == "a" && m.to == "b" && delayMs > 0 -> Rule.Delay(delayMs)
                else -> r
            }
        }
        val stall = StallWatch({ p -> b.newKeys!!.recover(p) }, { })
        b.newKeys!!.answered = { p -> stall.answered(p) }
        // a rotates for a third member b does not see; b's frames from a stop opening.
        a.keys.setMembers(mapOf("b" to "u_b", "x" to "u_x"))
        runCurrent()
        var firstFailed: Long? = null
        while (testScheduler.currentTime < 60_000 + 10_000) {
            advanceTimeBy(500)
            runCurrent()
            val now = testScheduler.currentTime
            val opens = b.sink.opens("a", a.sink.encrypt()!!)
            if (!opens && firstFailed == null) firstFailed = now - 500
            if (opens && firstFailed != null) return now - firstFailed
            stall.receiveState("a", "audio", failing = !opens, now = now)
            stall.tick(now)
        }
        error("never recovered")
    }

    @Test
    fun anOldReceiverRecoversWithinRecoveryMax() = runTest {
        val t = recoveryTime(oldReceiver = true, delayMs = 0)
        assertTrue("$t", t <= RECOVERY_MAX_MS)
    }

    @Test
    fun aRot2ReceiverWhoseResendsAreAllLostRecoversWithinRecoveryMax() = runTest {
        val t = recoveryTime(oldReceiver = false, delayMs = 0)
        assertTrue("$t", t <= RECOVERY_MAX_MS)
    }

    @Test
    fun withARelayDelayEachWayRecoveryTakesAtMostRecoveryMaxPlusTwiceTheDelay() = runTest {
        val d = 400L
        val t = recoveryTime(oldReceiver = false, delayMs = d)
        assertTrue("$t", t <= RECOVERY_MAX_MS + 2 * d)
    }
}
