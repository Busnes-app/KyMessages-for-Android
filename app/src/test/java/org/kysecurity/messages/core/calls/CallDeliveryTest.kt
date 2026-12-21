package org.kysecurity.messages.core.calls

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Rotation v2 §1.2 (the batch), §1.4 (acks, resends, key frames), §5.2 test 3 and §5.3. */
@OptIn(ExperimentalCoroutinesApi::class)
class CallDeliveryTest {

    private fun dev(p: String) = "DEV_${p.uppercase()}_000"

    private fun TestScope.call(peers: List<String>, real: Boolean = false): Net {
        val io = if (real) Dispatchers.IO else StandardTestDispatcher(testScheduler)
        val net = Net(backgroundScope, io, { testScheduler.currentTime })
        for (p in peers) net.add(p, "u_$p", dev(p))
        for (p in peers) net.parts.getValue(p).keys.start()
        runCurrent()
        net.roster(peers)
        at(10_000)
        return net
    }

    /** Steps virtual time in 10 ms ticks, so every timer fires at its own time. */
    private fun TestScope.at(ms: Long) {
        var left = ms
        while (left > 0) {
            val step = minOf(10L, left)
            advanceTimeBy(step)
            runCurrent()
            left -= step
        }
    }

    private fun TestScope.join(net: Net, peer: String, ack: Boolean = true): Long {
        if (!ack) net.rule = { m -> if (m.t == "ack") Rule.Drop else Rule.Pass }
        net.add(peer, "u_$peer", dev(peer)).keys.start()
        runCurrent()
        val t0 = testScheduler.currentTime
        net.roster(net.parts.keys.toList())
        runCurrent()
        return t0
    }

    private fun Net.part(p: String) = parts.getValue(p)
    private fun Part.keyframes(g: Int) = events.filterIsInstance<CallKeyEvent.Keyframe>().filter { it.generation == g }

    @Test
    fun theBatchSignalsEveryKeyTogetherAndSwitchesWhenItCloses() = runTest {
        val net = call(listOf("a", "b", "c", "d"))
        val a = net.part("a")
        val mark = net.log.size
        a.keys.setMembers(mapOf("b" to "u_b", "c" to "u_c"))
        runCurrent()
        val g = a.newKeys!!.currentGeneration
        val keys = net.log.drop(mark).withIndex().filter { (_, m) -> m.from == "a" && m.t == "key" }
        assertEquals(setOf("b", "c"), keys.map { it.value.to }.toSet())
        // Consecutive: nothing else from a between the batch's keys.
        val from = net.log.drop(mark).filter { it.from == "a" }
        val idx = from.indexOfFirst { it.t == "key" }
        assertEquals(listOf("key", "key"), from.drop(idx).take(2).map { it.t })
        // The switch follows the batch at the same instant.
        assertEquals(g, a.sink.sends.last())
    }

    @Test
    fun aHangingSealClosesTheBatchAtTheSealDeadline() = runTest {
        val net = call(listOf("a", "b", "c", "d"), real = true)
        val a = net.part("a")
        val release = CountDownLatch(1)
        a.sealWith = { to, _, real -> if (to == dev("d")) release.await(10, TimeUnit.SECONDS); real() }
        val before = a.sink.sends.size
        a.keys.setMembers(mapOf("b" to "u_b", "c" to "u_c", "d" to "u_d", "x" to "u_x"))
        val g = a.newKeys!!.currentGeneration
        // The seals run on real threads; give the two that do not hang time to finish.
        repeat(50) { runCurrent(); Thread.sleep(5) }
        assertEquals("no switch before the deadline", before, a.sink.sends.size)
        // The batch holds the keys already sealed: none goes out ahead of the others.
        assertTrue(net.keysSent("a", "b").none { it == g } && net.keysSent("a", "c").none { it == g })
        advanceTimeBy(1_499)
        runCurrent()
        assertEquals(before, a.sink.sends.size)
        assertTrue(net.keysSent("a", "b").none { it == g })
        advanceTimeBy(2)
        repeat(20) { runCurrent(); Thread.sleep(5) }
        assertEquals(g, a.sink.sends.last())
        assertEquals(listOf(g), net.keysSent("a", "b").filter { it == g })
        assertTrue(net.keysSent("a", "d").none { it == g })
        // The late key goes out when its seal lands, since g is still current.
        release.countDown()
        repeat(50) { runCurrent(); Thread.sleep(5) }
        assertEquals(listOf(g), net.keysSent("a", "d").filter { it == g })
    }

    @Test
    fun aFailedSealIsRetriedWithoutHoldingTheSwitchThenRecorded() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        var tries = 0
        a.sealWith = { to, _, real -> if (to == dev("c") && ++tries < 3) throw IllegalStateException("claim failed") else real() }
        val t0 = join(net, "d")
        val g = a.newKeys!!.currentGeneration
        assertEquals("switched at once", g, a.sink.sends.last())
        assertTrue(net.keysSent("a", "c").none { it == g })
        at(1_000)
        assertTrue(net.keysSent("a", "c").none { it == g })
        at(1_000)
        assertEquals(listOf(g), net.keysSent("a", "c").filter { it == g })
        assertEquals(3, tries)
        assertEquals(t0 + 2_000, testScheduler.currentTime - 0)
        assertTrue(a.errors.isEmpty())
        // Always failing: three tries, then recorded and reported, still without holding a switch.
        a.sealWith = { to, _, real -> if (to == dev("c")) throw IllegalStateException("claim failed") else real() }
        a.keys.setMembers(mapOf("b" to "u_b", "c" to "u_c"))
        runCurrent()
        val g2 = a.newKeys!!.currentGeneration
        assertEquals(g2, a.sink.sends.last())
        at(3_000)
        assertEquals(CallKeyEvent.SealFailed("c", g2), a.events.filterIsInstance<CallKeyEvent.SealFailed>().last())
        assertEquals(1, a.errors.size)
    }

    @Test
    fun aMemberWithNoHelloGetsNoKeyUntilItsHelloThenTheCurrentOne() = runTest {
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        net.trusted += "u_q/${dev("q")}"
        a.keys.setMembers(mapOf("b" to "u_b", "q" to "u_q"))
        at(10_000)
        assertTrue(net.keysSent("a", "q").isEmpty())
        a.keys.onSignal("q", CallKeyWire.Device(dev("q"), listOf(ROT2)).toJson())
        at(100)
        assertEquals(listOf(a.newKeys!!.currentGeneration), net.keysSent("a", "q"))
    }

    @Test
    fun noAckEverArrives() = runTest {
        // §5.3 test 4: switch at the batch, resends exactly at 1 s and 3 s, unacked at 7 s, and
        // exactly one key frame, at KF_DEADLINE.
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        val keyTimes = ArrayList<Long>()
        net.rule = { m ->
            if (m.from == "a" && m.to == "b" && m.t == "key") keyTimes += testScheduler.currentTime
            if (m.t == "ack") Rule.Drop else Rule.Pass
        }
        val t0 = join(net, "c")
        val g = a.newKeys!!.currentGeneration
        assertEquals(g, a.sink.sends.last())
        at(10_000)
        assertEquals(listOf(t0, t0 + 1_000, t0 + 3_000), keyTimes)
        assertEquals(1, a.keyframes(g).size)
        assertEquals(CallKeyEvent.Unacked("b", g), a.events.filterIsInstance<CallKeyEvent.Unacked>().first { it.peer == "b" })
        // Media keeps flowing to a receiver that installed the key.
        assertTrue(net.part("b").sink.opens("a", a.sink.encrypt()!!))
    }

    @Test
    fun keyFramesComeAtTheFirstAckAndOnceMoreOnlyIfTheLastAckIsLate() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        join(net, "d")
        at(10_000)
        val g = a.newKeys!!.currentGeneration
        // Every ack within 250 ms of the first: one key frame.
        assertEquals(listOf(1), a.keyframes(g).map { it.n })
        // One ack 500 ms late: a second key frame once it lands.
        net.rule = { m -> if (m.t == "ack" && m.from == "c" && m.to == "a") Rule.Delay(500) else Rule.Pass }
        a.keys.setMembers(mapOf("b" to "u_b", "c" to "u_c"))
        at(10_000)
        val g2 = a.newKeys!!.currentGeneration
        assertEquals(listOf(1, 2), a.keyframes(g2).map { it.n })
    }

    @Test
    fun aLostFirstAckThenARealOneEndsAckedAfterOneResendAndALateAckOnlyChangesTelemetry() = runTest {
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        var acks = 0
        net.rule = { m -> if (m.t == "ack" && m.to == "a" && ++acks == 1) Rule.Drop else Rule.Pass }
        join(net, "c")
        at(10_000)
        val g = a.newKeys!!.currentGeneration
        assertEquals(2, net.keysSent("a", "b").count { it == g })
        assertTrue(a.events.none { it is CallKeyEvent.Unacked && it.generation == g })
        // Delayed past UNACKED: telemetry only.
        net.rule = { m -> if (m.t == "ack" && m.from == "b" && m.to == "a") Rule.Delay(8_000) else Rule.Pass }
        a.keys.setMembers(mapOf("b" to "u_b"))
        at(10_000)
        val g2 = a.newKeys!!.currentGeneration
        assertTrue(a.events.contains(CallKeyEvent.Unacked("b", g2)))
        assertTrue(a.events.contains(CallKeyEvent.AckedLate("b", g2)))
        assertEquals(g2, a.newKeys!!.currentGeneration)
    }

    @Test
    fun aDelayedKeyOnlyDelaysItsReceiverWhichInstallsOnceAndAcksTheDuplicate() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        net.rule = { m -> if (m.t == "key" && m.from == "a" && m.to == "b") Rule.Delay(2_000) else Rule.Pass }
        join(net, "d")
        at(100)
        val g = a.newKeys!!.currentGeneration
        assertEquals(g, net.part("c").sink.installed("a"))
        assertFalse(net.part("b").sink.installed("a") == g)
        at(4_000)
        val b = net.part("b")
        assertEquals(g, b.sink.installed("a"))
        assertEquals(1, b.sink.peers.getValue("a").count { it == g })
        assertTrue(net.sent("ack", "b", "a").count { (it.wire as CallKeyWire.Ack).generation == g.toLong() } >= 1)
    }

    @Test
    fun reorderedKeysLeaveTheNewerInstalled() = runTest {
        val net = Net(backgroundScope, StandardTestDispatcher(testScheduler), { testScheduler.currentTime })
        val r = net.add("r", "u_r", dev("r"))
        net.trusted += "u_s/${dev("s")}"
        r.keys.start()
        runCurrent()
        r.keys.setMembers(mapOf("s" to "u_s"))
        r.keys.onSignal("s", CallKeyWire.Device(dev("s"), listOf(ROT2)).toJson())
        runCurrent()
        r.keys.onSignal("s", scriptedKey(dev("s"), dev("r"), 1))
        runCurrent()
        r.keys.onSignal("s", scriptedKey(dev("s"), dev("r"), 33))
        runCurrent()
        r.keys.onSignal("s", scriptedKey(dev("s"), dev("r"), 17))
        runCurrent()
        assertEquals(listOf(1, 33), r.sink.peers.getValue("s"))
        assertEquals("newer", r.events.filterIsInstance<CallKeyEvent.Refused>().single().rule)
    }

    @Test
    fun forgedDuplicateStaleFutureUnknownAndNonRot2AcksNeverMintSwitchOrSendAKey() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        net.rule = { m -> if (m.t == "ack") Rule.Drop else Rule.Pass }
        net.add("d", "u_d", dev("d")).keys.start()
        runCurrent()
        net.roster(listOf("a", "b", "c", "d"), only = listOf("a", "d"))
        runCurrent()
        val g = a.newKeys!!.currentGeneration
        val sends = a.sink.sends.size
        fun ack(from: String, gen: Int, device: String) = a.keys.onSignal(from, CallKeyWire.Ack(gen.toLong(), device).toJson())
        ack("b", g, dev("b"))
        ack("b", g, dev("b"))
        ack("d", g - 16, dev("d"))
        ack("d", g + 16, dev("d"))
        ack("b", g, "DEV_UNKNOWN1")
        ack("d", 1, dev("d"))
        ack("mallory", g, "DEV_MALLORY")
        a.keys.onSignal("c", CallKeyWire.Device(dev("c")).toJson())
        ack("c", g, dev("c"))
        at(10_000)
        assertEquals(g, a.newKeys!!.currentGeneration)
        assertEquals(sends, a.sink.sends.size)
        val members = setOf(dev("b"), dev("c"), dev("d"))
        for ((device, gen) in a.sealed) assertTrue(device in members || gen < g)
        assertTrue(a.keyframes(g).size <= 2)
        // The only effect: b's resends stopped at its first (forged) ack.
        assertEquals(1, net.keysSent("a", "b").count { it == g })
        // Stale, future and old-generation acks for d stop nothing: its resends run out, then
        // UNACKED (d also got a key for each side's hello).
        assertTrue(net.keysSent("a", "d").count { it == g } >= 3)
        assertTrue(a.events.contains(CallKeyEvent.Unacked("d", g)))
    }

    @Test
    fun aHelloNamingAnotherDeviceSupersedesTheRecordAndItsAcks() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        net.trusted += "u_b/DEV_B_NEW1"
        net.rule = { m -> if (m.t == "ack") Rule.Drop else Rule.Pass }
        net.add("d", "u_d", dev("d")).keys.start()
        runCurrent()
        net.roster(listOf("a", "b", "c", "d"), only = listOf("a", "d"))
        runCurrent()
        val g = a.newKeys!!.currentGeneration
        // Same device again (a recovery hello): its SENT state is kept, so an ack still counts.
        a.keys.onSignal("c", CallKeyWire.Device(dev("c"), listOf(ROT2), 1L).toJson())
        a.keys.onSignal("c", CallKeyWire.Ack(g.toLong(), dev("c")).toJson())
        // b's user switches device under the same peer ID: the old device's ack is ignored.
        a.keys.onSignal("b", CallKeyWire.Device("DEV_B_NEW1", listOf(ROT2)).toJson())
        runCurrent()
        a.keys.onSignal("b", CallKeyWire.Ack(g.toLong(), dev("b")).toJson())
        at(10_000)
        assertEquals(3, a.sealed.count { it.first == "DEV_B_NEW1" && it.second == g })
        assertTrue(a.events.contains(CallKeyEvent.Unacked("b", g)))
        assertTrue(a.events.none { it is CallKeyEvent.Unacked && it.peer == "c" })
    }

    @Test
    fun aForgedAckStopsResendsAndTheReceiverRecoversByAsking() = runTest {
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        val b = net.part("b")
        net.rule = { m -> if (m.t == "key" && m.to == "b") Rule.Drop else Rule.Pass }
        join(net, "c")
        val g = a.newKeys!!.currentGeneration
        a.keys.onSignal("b", CallKeyWire.Ack(g.toLong(), dev("b")).toJson())
        at(10_000)
        assertEquals(1, net.keysSent("a", "b").count { it == g })
        net.rule = { Rule.Pass }
        assertFalse(b.sink.opens("a", a.sink.encrypt()!!))
        b.newKeys!!.recover("a")
        at(100)
        assertTrue(b.sink.opens("a", a.sink.encrypt()!!))
    }
}
