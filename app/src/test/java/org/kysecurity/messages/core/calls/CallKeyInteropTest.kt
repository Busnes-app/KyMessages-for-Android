package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.crypto.CallKey
import java.io.File
import java.security.MessageDigest
import org.kysecurity.messages.legacy.calls.CallCrypto as LegacyCrypto
import org.kysecurity.messages.legacy.calls.CallKeys as LegacyKeys

/**
 * Rotation v2 §5.4: old and new clients, exact interop proofs. "Old" is the pinned
 * KyMessages-for-Android 9f0b3e3 `CallKeys` (`org.kysecurity.messages.legacy.calls`); "new" is
 * this tree. Frames go through the JVM cipher (the P2P model, last four keys) and a 16-slot ring
 * per sender (what the native provider holds), as the transcript's receiver says.
 */
class CallKeyInteropTest {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @After
    fun tearDown() = scope.cancel()

    private fun blob(bytes: ByteArray): String {
        val sha = MessageDigest.getInstance("SHA-1")
        sha.update("blob ${bytes.size}\u0000".toByteArray())
        return sha.digest(bytes).joinToString("") { "%02x".format(it) }
    }

    @Test
    fun theLegacyFixturesAreThe9f0b3e3Blobs() {
        // git rev-parse 9f0b3e3:<path>; unit tests run from app/.
        val pinned = mapOf(
            "CallKeys.kt.txt" to "ba9ea5f015f28a4be41c19f2babee07c95aea938",
            "RawCallKeyProvider.kt.txt" to "3dc53a0246e9d68c2938ab2ee9918c1fd7ce46ad",
        )
        for ((file, sha) in pinned) assertEquals(file, sha, blob(File("src/test/resources/calls/legacy/$file").readBytes()))
        // The compiled copy is the same file with only its package line changed.
        val compiled = File("src/test/java/org/kysecurity/messages/legacy/calls/CallKeys.kt").readText()
        val restored = compiled.replaceFirst(
            "package org.kysecurity.messages.legacy.calls\n",
            "package org.kysecurity.messages.core.calls\n",
        )
        assertEquals(pinned.getValue("CallKeys.kt.txt"), blob(restored.toByteArray()))
    }

    // --- Shared transcripts (call-key-rotation-vectors.json, the same file web replays) ---

    private fun vectors(): JSONObject = JSONObject(
        requireNotNull(javaClass.classLoader?.getResourceAsStream("calls/call-key-rotation-vectors.json")).readBytes().decodeToString(),
    )

    /**
     * One receiver (new or old CallKeys) fed the transcript's keys as a sender's sealed messages.
     * Each delivery follows a member joining, as a real rotation does, so the new receiver has
     * earned the budget an honest sender needs (§1.5).
     */
    private fun replay(legacy: Boolean, steps: List<JSONObject>, receiver: String): List<Boolean> = runBlocking {
        val sink = Rec()
        val open = { sealed: String -> keyOf(sealed) }
        val keys: AnyKeys = if (legacy) {
            val crypto = object : LegacyCrypto {
                override val deviceId = "DEV_RECEIVER"
                override fun seal(userId: String, deviceId: String, key: CallKey): String? = null
                override fun open(fromUserId: String, sealed: String) = open(sealed)
            }
            val k = LegacyKeys("call_v", "room_v", crypto, LegacyRec(sink), { _, _ -> }, { }, 10L, scope)
            object : AnyKeys {
                override fun start() = k.start()
                override fun setMembers(now: Map<String, String>) = k.setMembers(now)
                override fun onSignal(peer: String, data: Any?) = k.onSignal(peer, data)
                override fun close() = k.close()
            }
        } else {
            val crypto = object : CallCrypto {
                override val deviceId = "DEV_RECEIVER"
                override fun seal(userId: String, deviceId: String, key: CallKey): String? = null
                override fun open(fromUserId: String, sealed: String) = open(sealed)
            }
            val k = CallKeys("call_v", "room_v", crypto, sink, { _, _ -> }, { }, parentScope = scope)
            object : AnyKeys {
                override fun start() = k.start()
                override fun setMembers(now: Map<String, String>) = k.setMembers(now)
                override fun onSignal(peer: String, data: Any?) = k.onSignal(peer, data)
                override fun close() = k.close()
            }
        }
        keys.start().join()
        val members = linkedMapOf("old" to "u_old", "new" to "u_new")
        keys.setMembers(members).join()
        // A rotation v2 sender says so in its hello; an old one does not.
        keys.onSignal("new", CallKeyWire.Device("DEV_NEW_SENDER", listOf(ROT2)).toJson()).join()
        keys.onSignal("old", CallKeyWire.Device("DEV_OLD_SENDER").toJson()).join()
        var joins = 0
        val results = ArrayList<Boolean>()
        for (s in steps) {
            if (s.has("deliver")) {
                val d = s.getJSONObject("deliver")
                members["joiner${joins++}"] = "u_joiner"
                keys.setMembers(LinkedHashMap(members)).join()
                val peer = d.getString("peer")
                val before = sink.installed(peer)
                val key = CallKey("room_v", "call_v", d.getInt("generation"), d.getString("key"), emptyList())
                keys.onSignal(peer, CallKeyWire.SealedKey(sealedJson("x", "DEV_RECEIVER", key)).toJson()).join()
                val after = sink.installed(peer)
                results += after == d.getInt("generation") && after != before
            } else {
                val f = s.getJSONObject("frame")
                val data = java.util.Base64.getDecoder().decode(f.getString("data"))
                results += if (receiver == "p2p") sink.opens(f.getString("peer"), data) else sink.opensRing(f.getString("peer"), data)
            }
        }
        keys.close()
        results
    }

    @Test
    fun everySharedTranscriptGivesTheSameResultsOnNewAndOldReceivers() {
        val transcripts = vectors().getJSONArray("transcripts")
        assertEquals(10, transcripts.length())
        for (i in 0 until transcripts.length()) {
            val t = transcripts.getJSONObject(i)
            val steps = (0 until t.getJSONArray("steps").length()).map { t.getJSONArray("steps").getJSONObject(it) }
            val want = steps.map { if (it.has("deliver")) it.getBoolean("installed") else it.getBoolean("opens") }
            for (legacy in listOf(false, true)) {
                val got = replay(legacy, steps, t.getString("receiver"))
                assertEquals("${t.getString("name")} (${if (legacy) "old" else "new"} receiver)", want, got)
            }
        }
    }

    // --- Live calls of old and new clients (real threads: the pinned code seals on Dispatchers.IO) ---

    private val fast = RotationLimits(retryMs = 20L, sealDeadlineMs = 300L, ackTimeoutMs = 100L, kfDeadlineMs = 100L)

    private fun eventually(what: String, check: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000L
        while (System.currentTimeMillis() < deadline) {
            if (check()) return
            Thread.sleep(20)
        }
        throw AssertionError("never: $what")
    }

    private fun liveNet() = Net(scope, Dispatchers.IO, { System.currentTimeMillis() })

    private fun opensEachOther(net: Net, peers: List<String>) {
        for (s in peers) for (r in peers) if (s != r) {
            eventually("$r opens $s") {
                val f = net.parts.getValue(s).sink.encrypt()
                f != null && net.parts.getValue(r).sink.opens(s, f)
            }
        }
    }

    @Test
    fun aMixedCallOfOldAndNewClientsOpensEveryPairAcrossAJoinAndADeparture() {
        val net = liveNet()
        val spec = mapOf("a" to false, "b" to true, "c" to false, "d" to true)
        for ((p, legacy) in spec) net.add(p, "u_$p", "DEV_${p.uppercase()}_000", fast, legacy)
        for (p in listOf("a", "b", "c")) net.parts.getValue(p).keys.start()
        net.roster(listOf("a", "b", "c"))
        opensEachOther(net, listOf("a", "b", "c"))
        net.parts.getValue("d").keys.start()
        net.roster(listOf("a", "b", "c", "d"))
        opensEachOther(net, listOf("a", "b", "c", "d"))
        net.roster(listOf("a", "b", "d"))
        opensEachOther(net, listOf("a", "b", "d"))
        // The new senders stepped by 16 and stayed in slot 1; the old ones moved slots.
        for (p in listOf("a", "c")) assertTrue(net.parts.getValue(p).sink.sends.all { it % 16 == 1 })
        val c = net.parts.getValue("c").sink
        val frame = net.parts.getValue("a").sink.encrypt()!!
        assertTrue("c left and reads nothing new", !c.opens("a", frame))
    }

    @Test
    fun aNewReceiverNeverRefusesAnHonestOldSenderThroughFortyRosterUpdates() {
        val net = liveNet()
        net.add("old", "u_old", "DEV_OLD_000", fast, legacy = true)
        for (p in listOf("r", "s")) net.add(p, "u_$p", "DEV_${p.uppercase()}_000", fast)
        for (p in net.parts.keys) net.parts.getValue(p).keys.start()
        net.roster(listOf("old", "r", "s"))
        for (n in 1..40) {
            // Joiners that never answer: every participant rotates for each update it applies,
            // and some updates are superseded while sealing.
            val joiners = (1..(n % 5)).map { "j$it" }
            net.roster(listOf("old", "r", "s") + joiners, only = listOf("old", "r", "s"))
            if (n % 3 != 0) Thread.sleep(30)
        }
        eventually("r and s hold old's newest key") {
            val newest = net.parts.getValue("old").sink.sends.lastOrNull()
            listOf("r", "s").all { net.parts.getValue(it).sink.installed("old") == newest }
        }
        for (p in listOf("r", "s")) {
            // Messages here run on separate coroutines, so an older key can land after a newer one
            // and is dropped as `newer`; that is reordering, not a refusal of the sender.
            val refused = net.parts.getValue(p).events.filterIsInstance<CallKeyEvent.Refused>()
                .filter { it.peer == "old" && it.rule != "newer" }
            assertTrue("$p refused $refused", refused.isEmpty())
        }
    }

    @Test
    fun oldClientsIgnoreAcksCapsAndHaveAndANewSenderWithOnlyOldReceiversNeverWaitsOnAcks() {
        val net = liveNet()
        net.add("a", "u_a", "DEV_A_000", fast)
        for (p in listOf("b", "c")) net.add(p, "u_$p", "DEV_${p.uppercase()}_000", fast, legacy = true)
        for (p in net.parts.keys) net.parts.getValue(p).keys.start()
        net.roster(listOf("a", "b", "c"))
        opensEachOther(net, listOf("a", "b", "c"))
        val a = net.parts.getValue("a")
        val b = net.parts.getValue("b")
        // An old sender given `have` far ahead does not jump; it answers with its current key.
        val bSends = b.sink.sends.toList()
        runBlocking {
            b.keys.onSignal("a", CallKeyWire.Device("DEV_A_000", listOf(ROT2), 1_000_000L).toJson()).join()
            b.keys.onSignal("a", CallKeyWire.Ack(1L, "DEV_A_000").toJson()).join()
        }
        Thread.sleep(300)
        assertEquals(bSends, b.sink.sends.toList())
        assertTrue(b.errors.isEmpty())
        // Old receivers are never sent an ack by the new client, and never get a resend.
        assertTrue(net.sent("ack", "a").isEmpty())
        net.roster(listOf("a", "b"))
        opensEachOther(net, listOf("a", "b"))
        Thread.sleep(1_000)
        val g = a.newKeys!!.currentGeneration
        assertTrue(net.keysSent("a", "b").count { it == g } <= 2)
        assertTrue(a.events.none { it is CallKeyEvent.Unacked })
    }
}
