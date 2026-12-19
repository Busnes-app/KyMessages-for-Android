package org.kysecurity.messages.core.calls

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** Rotation v2 §1.1, §1.3, §1.5, §1.8, §1.9 and §5.1 tests 1, 3 and 6 on Android `CallKeys`. */
@OptIn(ExperimentalCoroutinesApi::class)
class CallRotationTest {

    private fun TestScope.net() = Net(backgroundScope, StandardTestDispatcher(testScheduler), { testScheduler.currentTime })

    private fun dev(p: String) = "DEV_${p.uppercase()}_000"

    /** A settled call of [peers]: everyone started, rostered and through its first rotation's acks. */
    private fun TestScope.call(peers: List<String>, limits: RotationLimits = RotationLimits()): Net {
        val net = net()
        for (p in peers) net.add(p, "u_$p", dev(p), limits)
        for (p in peers) net.parts.getValue(p).keys.start()
        runCurrent()
        net.roster(peers)
        settle()
        return net
    }

    private fun TestScope.settle(ms: Long = 10_000L) {
        advanceTimeBy(ms)
        runCurrent()
    }

    private fun Net.part(p: String) = parts.getValue(p)

    private fun hello(p: String, rot2: Boolean = true, have: Long? = null) =
        CallKeyWire.Device(dev(p), if (rot2) listOf(ROT2) else emptyList(), have).toJson()

    @Test
    fun everyGenerationAfterTheFirstAddsSixteenAndStaysInSlotOne() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        net.add("d", "u_d", dev("d")).keys.start()
        runCurrent()
        net.roster(listOf("a", "b", "c", "d"))
        settle()
        net.roster(listOf("a", "b", "c"), only = listOf("a", "b", "c"))
        settle()
        assertEquals(listOf(1, 17, 33, 49), a.sink.sends.toList())
        for (p in listOf("b", "c")) {
            val got = net.part(p).sink.peers.getValue("a")
            assertTrue("$p installed $got", got.all { it % 16 == 1 })
            assertEquals(49, got.last())
        }
        // The frame trailer names slot 1, and only the newest key opens it.
        val frame = a.sink.encrypt()!!
        assertEquals(1, frame.last().toInt())
        assertTrue(net.part("b").sink.opensRing("a", frame))
        assertEquals(CallFrameFormat.SEND_SLOT, CallFrameFormat.sendSlot(49))
    }

    @Test
    fun theSendSlotRuleRefusesAnyOtherSlot() {
        // §5.1 test 3: RawCallKeyProvider.setSendKey goes through this, and SourceRulesTest pins that.
        for (g in listOf(1, 17, 33, 1 + 16 * 65_535)) assertEquals(1, CallFrameFormat.sendSlot(g))
        for (g in listOf(0, 2, 16, 18, 31)) {
            try {
                CallFrameFormat.sendSlot(g)
                fail("generation $g must be refused")
            } catch (_: IllegalStateException) {
                // Expected.
            }
        }
    }

    /**
     * §5.1 test 1 / §1.3 at every point of a rotation in flight: a frame captured after the
     * departure is applied (A) is never under a key the departed peer holds, and once a frame is
     * under the junk key or a new key, none is under an old one again.
     */
    @Test
    fun theDepartureBarrierHoldsAtEveryPointOfARotationInFlight() = runTest {
        val points = listOf("before the seal", "between seals", "after the batch closes", "before the switch", "after the switch")
        for (size in listOf(3, 5)) {
            for (point in points) {
                val peers = listOf("a", "c") + (1..size - 2).map { "m$it" }
                val net = call(peers)
                val a = net.part("a")
                val old = a.sink.send!!.second
                var applied = false
                fun depart() {
                    if (applied) return
                    applied = true
                    a.keys.setMembers((peers - "a" - "c").associateWith { "u_$it" })
                    // A: our cut is in effect before setMembers returns.
                    assertNull("$size/$point: no frame after A", a.sink.encrypt())
                }
                // A join starts the rotation that the departure interrupts.
                net.add("j", "u_j", dev("j")).keys.start()
                runCurrent()
                when (point) {
                    "between seals" -> {
                        var n = 0
                        a.sealWith = { _, _, real -> if (++n == 2) depart(); real() }
                    }
                    // The first key of the batch signalled, or the last one (then only the switch is left).
                    "after the batch closes", "before the switch" -> {
                        var keys = 0
                        val at = if (point == "after the batch closes") 1 else peers.size - 1
                        net.rule = { m ->
                            if (m.from == "a" && m.t == "key" && ++keys == at) depart()
                            Rule.Pass
                        }
                    }
                }
                net.roster(peers + "j", only = listOf("a"))
                if (point == "before the seal") depart()
                runCurrent()
                if (point == "after the switch") depart()
                settle()
                assertTrue("$size/$point: the departure was applied", applied)
                val log = a.sink.log.toList()
                val cut = log.lastIndexOf("suspend")
                assertTrue("$size/$point: $log", cut >= 0)
                val before = log.subList(0, cut).filter { it.startsWith("send:") }.map { it.removePrefix("send:").toInt() }
                val after = log.subList(cut + 1, log.size).filter { it.startsWith("send:") }.map { it.removePrefix("send:").toInt() }
                assertTrue("$size/$point: monotonic $log", after.all { g -> before.all { it < g } })
                assertEquals("$size/$point: ends on the newest", a.newKeys!!.currentGeneration, after.last())
                // c never applied its own departure, so it still holds every key a sent it.
                val frame = a.sink.encrypt()!!
                assertFalse("$size/$point: c reads nothing after A", net.part("c").sink.opens("a", frame))
                assertFalse(old.contentEquals(a.sink.send!!.second))
                for (m in peers - "a" - "c") assertTrue("$size/$point: $m", net.part(m).sink.opens("a", frame))
            }
        }
    }

    // --- §1.5 generation acceptance, against a scripted sender "s" ---

    private fun TestScope.receiver(limits: RotationLimits = RotationLimits(), sRot2: Boolean = true): Pair<Net, Part> {
        val net = net()
        val r = net.add("r", "u_r", dev("r"), limits)
        net.trusted += "u_s/${dev("s")}"
        r.keys.start()
        runCurrent()
        r.keys.setMembers(mapOf("s" to "u_s"))
        runCurrent()
        r.keys.onSignal("s", hello("s", sRot2))
        settle()
        return net to r
    }

    private fun TestScope.deliver(r: Part, g: Int, raw: ByteArray = ByteArray(32) { g.toByte() }) {
        r.keys.onSignal("s", scriptedKey(dev("s"), dev("r"), g, raw))
        runCurrent()
    }

    private fun Part.refused() = events.filterIsInstance<CallKeyEvent.Refused>()

    @Test
    fun theCeilingRefusesAboveGenMaxAndAcceptsAtIt() = runTest {
        val limits = RotationLimits(genMax = 993)
        val (_, r) = receiver(limits)
        deliver(r, 1009)
        assertEquals("ceiling", r.refused().single().rule)
        assertNull(r.sink.installed("s"))
        deliver(r, 993)
        assertEquals(993, r.sink.installed("s"))
        deliver(r, 1009)
        assertEquals(listOf("ceiling", "ceiling"), r.refused().map { it.rule })
        assertEquals(993, r.sink.installed("s"))
    }

    @Test
    fun aRot2SendersKeyMustBeOneModSixteenButAnOldSendersNeedNotBe() = runTest {
        val (_, r) = receiver()
        deliver(r, 18)
        assertEquals("step", r.refused().single().rule)
        assertNull(r.sink.installed("s"))
        val (_, old) = receiver(sRot2 = false)
        deliver(old, 18)
        assertEquals(18, old.sink.installed("s"))
        assertTrue(old.refused().isEmpty())
    }

    @Test
    fun onlyANewerKeyWithinTheBudgetIsTakenAndARefusedKeyChangesNothing() = runTest {
        val (net, r) = receiver()
        deliver(r, 1)
        // Budget 4 from the first key: exactly at the edge is taken.
        deliver(r, 1 + 16 * 4)
        assertEquals(65, r.sink.installed("s"))
        // Older, the same generation under another key, and one beyond the (spent) budget.
        deliver(r, 49)
        deliver(r, 65, ByteArray(32) { 9 })
        deliver(r, 81)
        assertEquals(listOf("newer", "newer", "budget"), r.refused().map { it.rule })
        assertEquals(65, r.sink.installed("s"))
        // Inert: no ack for a refused key, and the budget did not move, so one roster change
        // (+1) makes exactly the next rotation acceptable, no more.
        assertEquals(listOf(1L, 65L), net.sent("ack", "r", "s").map { (it.wire as CallKeyWire.Ack).generation })
        r.keys.setMembers(mapOf("s" to "u_s", "x" to "u_x"))
        runCurrent()
        deliver(r, 97)
        assertEquals("budget", r.refused().last().rule)
        deliver(r, 81)
        assertEquals(81, r.sink.installed("s"))
    }

    @Test
    fun aPoisonerNeverMovesNewestBeyondItsEarnedBudget() = runTest {
        val (_, r) = receiver()
        deliver(r, 1)
        var joins = 0
        var hellos = 0
        var newest = 1
        for (round in 0 until 40) {
            when (round % 3) {
                0 -> {
                    joins++
                    r.keys.setMembers(mapOf("s" to "u_s") + (0 until joins).associate { "x$it" to "u_x" })
                }
                1 -> {
                    hellos++
                    r.newKeys!!.recover("s")
                }
            }
            runCurrent()
            // The poisoner always tries the furthest jump it can name.
            for (jump in listOf(16 * 100_000, 16 * 1_000, 16 * 50, 16 * 20, 16 * 8, 16)) deliver(r, newest + jump)
            newest = r.sink.installed("s")!!
            assertTrue("newest $newest after J=$joins H=$hellos", newest - 1 <= 16 * (4 + joins + 8 * hellos))
        }
    }

    @Test
    fun aReceiverBehindByTwentyRotationsCatchesUpAfterExactlyTwoRecoveryHellos() = runTest {
        val (net, r) = receiver()
        deliver(r, 1)
        val current = 1 + 16 * 20
        val hellosSent = net.sent("device", "r", "s").size
        r.newKeys!!.recover("s")
        deliver(r, current)
        assertEquals("budget", r.refused().single().rule)
        r.newKeys!!.recover("s")
        deliver(r, current)
        assertEquals(current, r.sink.installed("s"))
        val recovery = net.sent("device", "r", "s").drop(hellosSent).map { it.wire as CallKeyWire.Device }
        assertEquals(listOf(1L, 1L), recovery.map { it.have })
    }

    @Test
    fun aSenderJumpsPastAReceiverAheadOfItRateLimitedAndCapped() = runTest {
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        val g = a.newKeys!!.currentGeneration
        // b names a generation of a's 100 above a's own.
        a.keys.onSignal("b", hello("b", have = g + 100L))
        settle(100)
        assertEquals(g + 112, a.newKeys!!.currentGeneration)
        assertEquals((g + 112) % 16, 1)
        // Within 15 s nothing more; later at most +256.
        a.keys.onSignal("b", hello("b", have = g + 10_000L))
        settle(100)
        assertEquals(g + 112, a.newKeys!!.currentGeneration)
        settle(15_000)
        val before = a.newKeys!!.currentGeneration
        a.keys.onSignal("b", hello("b", have = g + 10_000L))
        settle(100)
        assertEquals(before + 256, a.newKeys!!.currentGeneration)
        assertEquals(2, a.events.filterIsInstance<CallKeyEvent.Jump>().size)
    }

    @Test
    fun aJumpNeverGoesPastWhatAnotherMemberWillAccept() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        val c = net.part("c")
        val g = a.newKeys!!.currentGeneration
        fun cOpensA() = c.sink.opens("a", a.sink.encrypt()!!)
        // b names a generation of a's far ahead; c holds a's current key and its starting budget.
        a.keys.onSignal("b", hello("b", have = g + 16L * 100))
        settle(100)
        assertEquals("bounded by c's 4 rotations, not JUMP_MAX", g + 16 * 4, a.newKeys!!.currentGeneration)
        assertTrue(cOpensA())
        // c's budget is spent: a later claim makes no rotation, and c keeps opening a's frames.
        settle(15_000)
        a.keys.onSignal("b", hello("b", have = g + 16L * 100))
        settle(100)
        assertEquals(g + 64, a.newKeys!!.currentGeneration)
        assertEquals("budget", a.events.filterIsInstance<CallKeyEvent.JumpCapped>().last().reason)
        assertTrue(cOpensA())
        // A recovery hello from c earns it 8 rotations on both sides; a roster change earns and
        // spends one. The next claim jumps exactly as far as c will now accept.
        c.newKeys!!.recover("a")
        settle(100)
        net.roster(listOf("a", "b", "c", "x"), only = listOf("a", "b", "c"))
        settle(15_000)
        val before = a.newKeys!!.currentGeneration
        assertEquals(g + 80, before)
        a.keys.onSignal("b", hello("b", have = g + 16L * 100))
        settle(100)
        assertEquals(before + 16 * 8, a.newKeys!!.currentGeneration)
        assertTrue(cOpensA())
        assertEquals(a.sink.sends.last(), c.sink.installed("a"))
        assertTrue(c.refused().none { it.peer == "a" })
    }

    @Test
    fun hugeBudgetGrantsSaturateInsteadOfWrappingAround() = runTest {
        // Two joins at 2^30 each would wrap an Int sum negative: every key refused, every jump capped.
        val limits = RotationLimits(budgetPerRoster = (1 shl 30), budgetPerHello = Int.MAX_VALUE)
        val net = call(listOf("a", "b", "c"), limits)
        val a = net.part("a")
        val c = net.part("c")
        net.roster(listOf("a", "b", "c", "x", "y"), only = listOf("a", "b", "c"))
        settle()
        c.newKeys!!.recover("a")
        settle()
        assertEquals(a.sink.sends.last(), c.sink.installed("a"))
        val g = a.newKeys!!.currentGeneration
        a.keys.onSignal("b", hello("b", have = g + 16L * 100))
        settle(100)
        assertEquals("a full JUMP_MAX jump", g + 256, a.newKeys!!.currentGeneration)
        assertEquals(a.sink.sends.last(), c.sink.installed("a"))
        assertTrue(c.refused().none { it.peer == "a" })
        assertTrue(a.events.none { it is CallKeyEvent.JumpCapped })
    }

    @Test
    fun jumpsAddAtMostJumpTotalOverADay() = runTest {
        val net = call(listOf("a", "b"))
        val a = net.part("a")
        val start = a.newKeys!!.currentGeneration
        var asked = 0
        val day = 24 * 3600 * 1000L
        var t = 0L
        while (t < day) {
            a.keys.onSignal("b", hello("b", have = a.newKeys!!.currentGeneration + 1_000_000L))
            asked++
            settle(15_000)
            t += 15_000
        }
        val jumps = a.events.filterIsInstance<CallKeyEvent.Jump>()
        val beyondStep = jumps.sumOf { (it.to - it.from - 16).toLong() }
        assertTrue("$beyondStep", beyondStep <= 4096)
        assertTrue(a.events.any { it is CallKeyEvent.JumpCapped })
        assertTrue(a.newKeys!!.currentGeneration - start <= 4096 + 16 * jumps.size)
        assertTrue(asked > jumps.size)
    }

    @Test
    fun aSenderThatWouldPassGenMaxLeavesToRejoin() = runTest {
        val net = net()
        val a = net.add("a", "u_a", dev("a"), RotationLimits(genMax = 49))
        val b = net.add("b", "u_b", dev("b"))
        a.keys.start()
        b.keys.start()
        runCurrent()
        net.roster(listOf("a", "b"))
        settle()
        for (n in 1..2) {
            net.roster(listOf("a", "b") + (1..n).map { "x$it" }, only = listOf("a"))
            settle()
        }
        assertEquals(49, a.newKeys!!.currentGeneration)
        net.roster(listOf("a", "b", "x1", "x2", "x3"), only = listOf("a"))
        settle()
        assertEquals(1, a.restarts)
        assertEquals(CallKeyEvent.GenMax(49), a.events.filterIsInstance<CallKeyEvent.GenMax>().single())
        assertNull(a.sink.encrypt())
        assertEquals(49, a.newKeys!!.currentGeneration)
    }

    // --- §1.8 fail closed ---

    @Test
    fun aFailedOverwriteOfOurSendKeyEndsTheCall() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        a.sink.failSend = true
        net.add("d", "u_d", dev("d")).keys.start()
        runCurrent()
        net.roster(listOf("a", "b", "c", "d"), only = listOf("a"))
        settle()
        assertEquals(1, a.fatal.size)
        assertNull(a.sink.encrypt())
        val sent = net.log.size
        a.keys.onSignal("b", hello("b"))
        a.keys.setMembers(mapOf("b" to "u_b"))
        settle()
        assertEquals("a closed call sends nothing", sent, net.log.size)
    }

    @Test
    fun aFailedCutEndsTheCallBeforeAnythingIsSealed() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        val sealedBefore = a.sealed.size
        a.sink.failSuspend = true
        a.keys.setMembers(mapOf("b" to "u_b"))
        assertEquals(1, a.fatal.size)
        settle()
        assertEquals(sealedBefore, a.sealed.size)
    }

    // --- §1.9 which roster a key follows ---

    @Test
    fun aHelloFromAPeerOffTheRosterIsNeverAnsweredAndARemovedPeerGetsNothing() = runTest {
        val net = call(listOf("a", "b", "c"))
        val a = net.part("a")
        net.trusted += "u_x/${dev("x")}"
        a.keys.onSignal("x", hello("x"))
        settle()
        assertTrue(net.log.none { it.from == "a" && it.to == "x" })
        a.keys.setMembers(mapOf("b" to "u_b"))
        val removedAt = net.log.size
        a.keys.onSignal("c", hello("c"))
        a.keys.onSignal("c", CallKeyWire.Ask(listOf("zz")).toJson())
        settle()
        // No hello reply, no answer, no key: nothing at all goes to a removed peer.
        assertTrue(net.log.drop(removedAt).none { it.from == "a" && it.to == "c" })
    }

    @Test
    fun rapidRosterChangesSwitchOnlyToTheNewestAndSendEachKeyOnlyToItsRoster() = runTest {
        val all = listOf("a", "b", "c", "d", "e")
        val net = call(all)
        val a = net.part("a")
        val rosters = HashMap<Int, Set<String>>()
        val seq = listOf(
            listOf("b", "c", "d", "e"), listOf("b", "c", "d"), listOf("b", "c", "d", "e"), listOf("b", "d", "e"),
            listOf("b", "c", "d", "e"), listOf("c", "d", "e"), listOf("b", "c", "d", "e"), listOf("b", "c"),
            listOf("b", "c", "e"), listOf("b", "c", "d", "e"),
        )
        // Seals finish in a scrambled order.
        var n = 0
        a.sealWith = { _, _, real -> if (n++ % 3 == 1) throw IllegalStateException("claim failed") else real() }
        for (others in seq) {
            // Everyone still in the call applies the change too.
            net.roster(listOf("a") + others)
            rosters[a.newKeys!!.currentGeneration] = others.toSet()
            advanceTimeBy(10)
            runCurrent()
        }
        settle()
        for (m in net.sent("key", "a")) {
            val g = keyOf(m.data.getString("sealed")).generation
            val roster = rosters[g] ?: continue
            assertTrue("gen $g went to ${m.to}, not in $roster", m.to in roster)
        }
        // A switch happens under the same lock as the mint, so only to the newest generation at
        // the time: the switches only ever go up, and end on the newest.
        val switched = a.sink.sends.toList()
        val newest = a.newKeys!!.currentGeneration
        assertEquals(newest, switched.last())
        assertEquals(switched.sorted().distinct(), switched)
        // Every receiver ends installed, or recovering: a receiver that left and came back under
        // the same peer ID earned less budget than a's rotations spent, and catches up by asking.
        for (p in listOf("b", "c", "d", "e")) {
            val r = net.part(p)
            repeat(3) {
                if (r.sink.installed("a") != newest) {
                    r.newKeys!!.recover("a")
                    settle(1_000)
                }
            }
            assertEquals(p, newest, r.sink.installed("a"))
        }
    }
}
