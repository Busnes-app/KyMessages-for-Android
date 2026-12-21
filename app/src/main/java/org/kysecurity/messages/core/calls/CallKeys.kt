package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.CallKey
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.E2eeId
import java.security.SecureRandom
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Olm + X-Wing boundary for call key distribution (`kymessages.call_key.v3`, spec §7).
 * [seal] returns null when the device is not on its user's signed list: it gets no key.
 */
interface CallCrypto {
    val deviceId: String
    fun seal(userId: String, deviceId: String, key: CallKey): String?
    fun open(fromUserId: String, sealed: String): CallKey
}

class CryptoEngineCallCrypto(private val engine: CryptoEngine) : CallCrypto {
    override val deviceId: String get() = engine.deviceId
    override fun seal(userId: String, deviceId: String, key: CallKey): String? =
        engine.sealCallKey(userId, deviceId, key)
    override fun open(fromUserId: String, sealed: String): CallKey =
        engine.openCallKey(fromUserId, sealed)
}

/**
 * Destination for active call keys (P2P FrameCryptor, LiveKit SFU FrameCryptor, or JVM cipher).
 * All methods must be fast and safe to invoke from any thread. [setSendKey] and [suspendSend]
 * throw when they cannot take effect; [CallKeys] then ends the call (rotation v2 §1.8).
 */
interface CallKeySink {
    fun setSendKey(index: Int, rawCallKey: ByteArray)
    fun suspendSend()
    fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray)
    fun dropPeer(peerId: String)

    /** Asks the sender for a key frame where the platform can (livekit-android cannot: PLI). */
    fun keyframe() = Unit
}

/**
 * Broadcasts every key update to all attached sinks and replays currently active send/peer keys
 * synchronously when a new sink (e.g., LiveKit SFU on escalation) attaches.
 */
class KeyFanout(vararg initial: CallKeySink) : CallKeySink {
    private val lock = ReentrantLock()
    private val sinks = LinkedHashSet<CallKeySink>().apply { addAll(initial) }
    private var currentSend: Pair<Int, ByteArray>? = null
    private val currentPeers = LinkedHashMap<String, Pair<Int, ByteArray>>()

    fun attach(sink: CallKeySink) {
        lock.withLock {
            sinks += sink
            for ((peer, entry) in currentPeers) {
                sink.setPeerKey(peer, entry.first, entry.second.copyOf())
            }
            currentSend?.let { send ->
                sink.setSendKey(send.first, send.second.copyOf())
            }
        }
    }

    fun detach(sink: CallKeySink) {
        lock.withLock { sinks -= sink }
    }

    override fun setSendKey(index: Int, rawCallKey: ByteArray) {
        val copy = rawCallKey.copyOf()
        lock.withLock {
            currentSend = index to copy
            for (s in sinks) s.setSendKey(index, copy.copyOf())
        }
    }

    override fun suspendSend() {
        lock.withLock {
            currentSend = null
            for (s in sinks) s.suspendSend()
        }
    }

    override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) {
        val copy = rawCallKey.copyOf()
        lock.withLock {
            currentPeers[peerId] = index to copy
            for (s in sinks) s.setPeerKey(peerId, index, copy.copyOf())
        }
    }

    override fun dropPeer(peerId: String) {
        lock.withLock {
            currentPeers.remove(peerId)
            for (s in sinks) s.dropPeer(peerId)
        }
    }

    override fun keyframe() {
        val all = lock.withLock { sinks.toList() }
        for (s in all) runCatching { s.keyframe() }
    }
}

/** The capability a rotation v2 client names in its hello (rotation v2 §1.4). */
const val ROT2 = "rot2"

/** Attempts per seal (the first included) before a delivery is recorded as failed. */
private const val SEAL_TRIES = 3

sealed interface CallKeyWire {
    /**
     * A hello. [caps] and [have] are rotation v2's optional fields: old clients send neither and
     * ignore both. [have] (a recovery hello only) is our newest generation from the recipient.
     */
    data class Device(val deviceId: String, val caps: List<String> = emptyList(), val have: Long? = null) : CallKeyWire
    data class SealedKey(val sealed: String) : CallKeyWire
    data class Ask(val gone: List<String>) : CallKeyWire

    /** A receiver installed [generation] from the recipient on its device [deviceId] (§1.4). */
    data class Ack(val generation: Long, val deviceId: String) : CallKeyWire

    fun toJson(): JSONObject = when (this) {
        is Device -> JSONObject().put("v", 1).put("t", "device").put("device_id", deviceId).also { o ->
            if (caps.isNotEmpty()) o.put("caps", JSONArray(caps))
            if (have != null) o.put("have", have)
        }
        is SealedKey -> JSONObject().put("v", 1).put("t", "key").put("sealed", sealed)
        is Ask -> JSONObject().put("v", 1).put("t", "ask").put("gone", JSONArray(gone))
        is Ack -> JSONObject().put("v", 1).put("t", "ack").put("generation", generation).put("device_id", deviceId)
    }

    companion object {
        private val DEVICE_ID_REGEX = Regex("^[A-Za-z0-9_-]{8,64}$")
        const val MAX_GONE = 64

        /** JavaScript's Number.MAX_SAFE_INTEGER: the web client's bound for a generation. */
        private const val MAX_SAFE = 9_007_199_254_740_991L

        private fun generationOf(raw: Any?): Long? {
            val n = when (raw) {
                is Int -> raw.toLong()
                is Long -> raw
                else -> return null
            }
            return if (n in 0..MAX_SAFE) n else null
        }

        fun parse(raw: Any?): CallKeyWire? {
            val obj = when (raw) {
                is JSONObject -> raw
                is String -> try {
                    JSONObject(raw)
                } catch (_: Exception) {
                    return null
                }
                else -> return null
            }
            val v = obj.opt("v")
            if (v !is Int && v !is Long) return null
            if ((v as Number).toInt() != 1) return null
            return when (obj.opt("t") as? String) {
                "device" -> {
                    val did = obj.opt("device_id") as? String ?: return null
                    if (!DEVICE_ID_REGEX.matches(did)) return null
                    val capsRaw = obj.opt("caps") as? JSONArray
                    val caps = if (capsRaw != null && capsRaw.length() <= 16) {
                        (0 until capsRaw.length()).mapNotNull { i -> (capsRaw.opt(i) as? String)?.takeIf { it.length <= 32 } }
                    } else {
                        emptyList()
                    }
                    Device(did, caps, generationOf(obj.opt("have")))
                }
                "key" -> {
                    val sealed = obj.opt("sealed") as? String ?: return null
                    if (sealed.isNotEmpty() && sealed.length <= 8192) SealedKey(sealed) else null
                }
                "ask" -> {
                    val arr = obj.opt("gone") as? JSONArray ?: return null
                    if (arr.length() == 0 || arr.length() > MAX_GONE) return null
                    val out = ArrayList<String>(arr.length())
                    for (i in 0 until arr.length()) {
                        val g = arr.opt(i) as? String ?: return null
                        if (g.isEmpty() || g.length > 64) return null
                        out += g
                    }
                    Ask(out)
                }
                "ack" -> {
                    val g = generationOf(obj.opt("generation")) ?: return null
                    val did = obj.opt("device_id") as? String ?: return null
                    if (DEVICE_ID_REGEX.matches(did)) Ack(g, did) else null
                }
                else -> null
            }
        }
    }
}

/**
 * Rotation v2 (`KyMessages-Native` `docs/superpowers/specs/2026-12-19-call-key-rotation-v2-design.md`).
 * Every value the spec names, the same as web `LIMITS`; tests pass lowered ones.
 */
data class RotationLimits(
    /** A sender's first key is generation 1; every later one adds this (= KEY_RING, one slot). */
    val step: Int = CallFrameFormat.KEY_RING,
    /** §1.5 rule 1, and a sender never mints above it. */
    val genMax: Int = 1 shl 20,
    val budgetStart: Int = 4,
    val budgetPerRoster: Int = 1,
    val budgetPerHello: Int = 8,
    /** A `have` jump adds at most this many generations above the sender's own. */
    val jumpMax: Int = 256,
    val jumpEveryMs: Long = 15_000L,
    /** Generations a sender adds by jumps beyond its own step, per call. */
    val jumpTotal: Int = 4096,
    val sealDeadlineMs: Long = 1_500L,
    val retryMs: Long = 1_000L,
    val ackTimeoutMs: Long = 1_000L,
    /** Sends per device per rotation, the first included. */
    val sends: Int = 3,
    val kfDeadlineMs: Long = 1_000L,
    /** The second key frame comes only this long after the first, or not at all. */
    val kfGapMs: Long = 250L,
)

/** What rotation records for telemetry: never a key, only peer IDs and generations (§5.0). */
sealed class CallKeyEvent(val kind: String) {
    data class Unacked(val peer: String, val generation: Int) : CallKeyEvent("call_key_unacked")
    data class AckedLate(val peer: String, val generation: Int) : CallKeyEvent("call_key_acked_late")
    data class SealFailed(val peer: String, val generation: Int) : CallKeyEvent("call_key_seal_failed")
    data class NoDevice(val peer: String, val generation: Int) : CallKeyEvent("call_key_no_device")

    /** [rule]: `ceiling`, `step`, `newer` or `budget`. */
    data class Refused(val peer: String, val rule: String, val generation: Int, val jump: Long) : CallKeyEvent("call_key_refused")
    data class Jump(val peer: String, val from: Int, val to: Int) : CallKeyEvent("call_key_jump")
    /** [reason]: `total` (JUMP_TOTAL spent) or `budget` (another member would refuse the jump). */
    data class JumpCapped(val peer: String, val reason: String = "total") : CallKeyEvent("call_key_jump_capped")
    data class GenMax(val generation: Int) : CallKeyEvent("call_key_gen_max")
    data class Keyframe(val generation: Int, val n: Int) : CallKeyEvent("call_key_keyframe")
    data class Stalled(val peer: String) : CallKeyEvent("call_key_stalled")
    data class MediaStalled(val peer: String) : CallKeyEvent("call_media_stalled")
}

/**
 * This participant's call key for one call (spec §7, matching `KyMessages-Native`
 * `web/src/rtc/callE2EE.ts` `CallKeys`): minted at join, sealed to each member peer's device when
 * that peer names it, and replaced whenever anyone joins or leaves, so a key reaches only the
 * peers of the roster it was minted for (§1.9), and never one its `gone` or an answer names.
 * Peers' keys are accepted only through [CallCrypto.open], and only within §1.5's bounds.
 *
 * Rotation v2: every key after the first adds 16 to the generation, so it overwrites the same slot
 * (generation % 16 = 1) and the sender's key index never moves (§1.1). A rotation seals to every
 * device in parallel, signals what is sealed in one batch when every first attempt has settled or
 * SEAL_DEADLINE passed, and switches then, without waiting for retries (§1.2). rot2 receivers ack
 * each key; the sender resends unacked keys twice (§1.4).
 *
 * A departure cuts both directions at once, under the same lock as the mint (the send barrier,
 * §1.3; on Android the native `setKey` takes effect before it returns, so B − A is zero): nothing
 * readable is sent until our replacement key is in use, and a remaining peer's frames open only
 * under a key that names the departed peers in `gone`. A sink that cannot take our key ends the
 * call ([onFatal]). Signals and events always leave outside the lock.
 */
class CallKeys(
    val callId: String,
    private val roomId: String,
    private val crypto: CallCrypto,
    private val sink: CallKeySink,
    private val sendSignal: (peerId: String, wire: CallKeyWire) -> Unit,
    private val onError: (Throwable) -> Unit,
    private val limits: RotationLimits = RotationLimits(),
    parentScope: CoroutineScope? = null,
    /** Our key can no longer reach media (the overwrite or the cut failed): leave the call (§1.8). */
    private val onFatal: ((Throwable) -> Unit)? = null,
    /** Our next generation would pass GEN_MAX: leave and join again for a fresh peer ID (§1.5). */
    private val onRestart: (() -> Unit)? = null,
    private val onEvent: (CallKeyEvent) -> Unit = {},
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val lock = ReentrantLock()
    private val random = SecureRandom()
    private val ownedScope = parentScope == null
    private val scope = parentScope ?: CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** A member peer's current device: the one its latest hello named, the only one keys go to. */
    private class DeviceRecord(val userId: String, val deviceId: String, val rot2: Boolean)

    private enum class AckState { SEALING, SENT, ACKED, UNACKED, FAILED }

    private class Ack(val deviceId: String, var state: AckState, var sends: Int = 0, var timer: Job? = null)

    /** One rotation of our key: its generation, raw key, and the acks of the rot2 devices sent it. */
    private class Rotation(val generation: Int, val raw: ByteArray) {
        /** The batch is open: seals that land now wait in [ready] (§1.2 step 3). */
        var open = true
        val ready = ArrayList<() -> Unit>()
        var switched = false
        val acks = LinkedHashMap<String, Ack>()
        var keyframes = 0
        var firstKeyframe = 0L
        var kfTimer: Job? = null
    }

    /** What a step under the lock leaves to do once the lock is released. */
    private class Out {
        val signals = ArrayList<Pair<String, CallKeyWire>>()
        val events = ArrayList<CallKeyEvent>()
        val errors = ArrayList<Throwable>()
        var fatal: Throwable? = null
        var restart = false
    }

    private var generation = 0
    private var rot: Rotation? = null
    private var gone = emptyList<String>()

    private val devices = LinkedHashMap<String, DeviceRecord>()
    private val members = LinkedHashMap<String, String>() // peerId -> userId
    // Each peer's newest accepted key, the names it has had, the generation installed, and the
    // rotations of budget left for its next key (§1.5). All cleared when the peer leaves.
    private val latest = HashMap<String, CallKey>()
    private val named = HashMap<String, MutableSet<String>>()
    private val taken = HashMap<String, Int>()
    private val budget = HashMap<String, Int>()
    // Departed peers not back as the same user (peerId -> userId, or "" if departed under two users).
    private val departed = LinkedHashMap<String, String>()
    // Early device hellos received before the roster named the peer (never answered, §1.9).
    private val early = LinkedHashMap<String, CallKeyWire.Device>()
    // `have` jumps (§1.5): when the last one was, and the generations they added beyond the step.
    private var lastJump: Long? = null
    private var jumped = 0L
    // Our mirror of each rot2 member's budget for OUR keys (§1.5): what it starts with, earns from
    // the roster updates and recovery hellos we see, and spends on each generation we mint. A
    // jump never goes past what every member other than the claimant will accept.
    private val credit = HashMap<String, Long>()
    // No key ever needs more budget than every generation up to GEN_MAX, so earnings saturate
    // here (in Long, before any narrowing). Both the budget and its mirror share the cap, so the
    // mirror stays a lower bound.
    private val budgetCap: Long = maxOf(1L, limits.genMax.toLong() / limits.step)

    private fun earn(have: Long, rotations: Long, each: Int): Long =
        minOf(budgetCap, have + minOf(rotations, budgetCap) * minOf(each.toLong(), budgetCap))
    private var closed = false

    /** Stall recovery hears here when a key from a peer opened, accepted or refused (§5.7). */
    @Volatile
    var answered: ((peerId: String) -> Unit)? = null

    /** Our current generation (tests and telemetry). */
    val currentGeneration: Int get() = lock.withLock { generation }

    private fun flush(o: Out) {
        for ((peer, wire) in o.signals) sendSignal(peer, wire)
        for (e in o.events) runCatching { onEvent(e) }
        for (e in o.errors) onError(e)
        o.fatal?.let { (onFatal ?: onError)(it) }
        if (o.restart) onRestart?.invoke()
    }

    /** Runs [block] under the lock, then sends what it queued. */
    private inline fun <T> act(block: (Out) -> T): T {
        val o = Out()
        val r = lock.withLock { block(o) }
        flush(o)
        return r
    }

    private fun hello(have: Long? = null) = CallKeyWire.Device(crypto.deviceId, listOf(ROT2), have)

    fun start(): Job {
        val batch = act { o -> mintLocked(o, suspend = false, target = null) }
        return batch?.let { launchBatch(it) } ?: scope.launch {}
    }

    /**
     * Updates the current set of remote member peers (`peerId -> userId`, excluding self and guests).
     */
    fun setMembers(now: Map<String, String>): Job {
        var batch: Pair<Rotation, List<String>>? = null
        val earlyHellos = ArrayList<Pair<String, CallKeyWire.Device>>()
        val o = Out()
        lock.withLock {
            if (closed) return scope.launch {}
            val left = LinkedHashMap<String, String>()
            for ((peer, user) in members.toList()) {
                if (now[peer] == user) continue
                forgetLocked(peer)
                left[peer] = user
            }
            val joined = now.entries.filter { (peer, _) -> peer !in members }
            for ((p, u) in left) {
                departed[p] = if (p in departed && departed[p] != u) "" else u
            }
            // §1.3 step 1: every remaining sender's keys go at once.
            if (left.isNotEmpty()) {
                for (peer in members.keys) {
                    sink.dropPeer(peer)
                    taken.remove(peer)
                }
            }
            // A peer back as the same user is entitled to any key again, so none need exclude it.
            for ((peer, user) in joined) {
                if (departed[peer] == user) departed.remove(peer)
            }
            // §1.5: every member who joins or leaves earns each remaining sender one rotation of
            // budget, since each of them mints one generation per roster update it applies.
            val changes = (left.size + joined.size).toLong()
            for (peer in budget.keys.toList()) budget[peer] = earn(budget.getValue(peer).toLong(), changes, limits.budgetPerRoster).toInt()
            for (peer in credit.keys.toList()) credit[peer] = earn(credit.getValue(peer), changes, limits.budgetPerRoster)
            if (changes > 0) {
                // Its key may already name the departure (it saw it first), or need not any more.
                for (peer in members.keys.toList()) checkLocked(o, peer)
                // Our next key goes to the peers in `now`, so it never names one of them.
                gone = (gone + left.keys).filter { it !in now }.takeLast(CallKeyWire.MAX_GONE)
                batch = mintLocked(o, suspend = left.isNotEmpty(), target = null)
            }
            if (!closed) {
                for ((peer, user) in joined) {
                    members[peer] = user
                    // Ask for the peer's key, and say where ours can go.
                    o.signals += peer to hello()
                    // Only the hellos used here go: one from a peer the roster names later still counts.
                    early.remove(peer)?.let { earlyHellos += peer to it }
                }
            }
        }
        flush(o)
        val rotation = batch?.let { launchBatch(it) }
        val hellos = earlyHellos.map { (peer, dev) -> onSignal(peer, dev.toJson()) }
        return scope.launch {
            rotation?.join()
            hellos.joinAll()
        }
    }

    /**
     * Asks a member peer for its current key again, during a key-mismatch stall of its media (the
     * caller decides that and paces it, §5.7). Earns that sender BUDGET_PER_HELLO rotations, and
     * names our newest generation from it, so a sender we are ahead of can jump past it (§1.5).
     */
    fun recover(peer: String): Boolean = act { o ->
        if (closed || peer !in members) return@act false
        budget[peer]?.let { budget[peer] = earn(it.toLong(), 1L, limits.budgetPerHello).toInt() }
        o.signals += peer to hello(latest[peer]?.generation?.toLong())
        true
    }

    fun onSignal(peer: String, data: Any?): Job {
        val wire = CallKeyWire.parse(data) ?: return scope.launch {}
        var user: String? = null
        var helloBatch: Pair<Rotation, List<String>>? = null
        var deliverTo: Boolean = false
        var answer: List<String>? = null
        act { o ->
            if (closed) return scope.launch {}
            user = members[peer]
            if (user == null) {
                if (wire is CallKeyWire.Device && early.size < 64) early[peer] = wire
                return scope.launch {}
            }
            when (wire) {
                is CallKeyWire.Device -> {
                    val jump = onHelloLocked(o, peer, user!!, wire)
                    if (jump != null) helloBatch = jump else deliverTo = true
                }
                // Our current key was minted after our last roster change and went only to members.
                is CallKeyWire.Ask -> if (wire.gone.all { it !in members }) answer = wire.gone
                is CallKeyWire.Ack -> onAckLocked(o, peer, wire)
                is CallKeyWire.SealedKey -> Unit
            }
        }
        helloBatch?.let { return launchBatch(it) }
        if (deliverTo) return scope.launch { deliver(peer, SEAL_TRIES, null, null, null) }
        answer?.let { asked -> return scope.launch { deliver(peer, SEAL_TRIES, asked, null, null) } }
        if (wire is CallKeyWire.SealedKey) {
            val fromUser = user!!
            return scope.launch { onKey(peer, fromUser, wire.sealed) }
        }
        return scope.launch {}
    }

    private suspend fun onKey(peer: String, fromUser: String, sealed: String) {
        val k = try {
            withContext(io) { crypto.open(fromUser, sealed) }
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Throwable) {
            onError(e)
            return
        }
        if (k.callId != callId || k.roomId != roomId) return
        val rawBytes = try {
            E2eeId.decodeBase64(k.key)
        } catch (_: Exception) {
            return
        }
        if (rawBytes.size != CallFrameFormat.KEY_BYTES) return
        val heard = act { o ->
            if (closed || members[peer] != fromUser) return@act false
            val newest = latest[peer]
            // The same key again (a resend, or an answer to an ask or a hello) adds to the names
            // it has had, and is acknowledged again once installed.
            if (newest != null && k.generation == newest.generation && k.key == newest.key) {
                named[peer]?.addAll(k.gone)
                if (taken[peer] == k.generation) ackLocked(o, peer, k.generation)
                checkLocked(o, peer)
                return@act true
            }
            val refused = refuseLocked(peer, k.generation, newest?.generation)
            if (refused != null) {
                // Dropped after opening: no slot, no newest, no names, no budget, no ack, no ask.
                o.events += CallKeyEvent.Refused(peer, refused, k.generation, newest?.let { k.generation.toLong() - it.generation } ?: 0L)
                return@act true
            }
            val b = budget[peer]
            budget[peer] = if (newest != null && b != null) {
                (b.toLong() - ceilDiv(k.generation.toLong() - newest.generation, limits.step.toLong())).toInt()
            } else {
                limits.budgetStart
            }
            latest[peer] = k
            named[peer] = LinkedHashSet(k.gone)
            checkLocked(o, peer)
            true
        }
        if (heard) answered?.invoke(peer)
    }

    private fun ceilDiv(a: Long, b: Long): Long = -Math.floorDiv(-a, b)

    /** §1.5: the rule a key with generation [g] from [peer] fails, if any. */
    private fun refuseLocked(peer: String, g: Int, newest: Int?): String? {
        if (g > limits.genMax) return "ceiling"
        if (devices[peer]?.rot2 == true && g % limits.step != 1) return "step"
        if (newest == null) return null
        // Only a newer key: an older one may be held by a peer that has since left, and the same
        // generation under another key is not ours to choose between.
        if (g <= newest) return "newer"
        if (g.toLong() > newest.toLong() + limits.step.toLong() * (budget[peer] ?: 0)) return "budget"
        return null
    }

    /** Records the peer's device; returns a jump rotation to launch, if its `have` asks for one. */
    private fun onHelloLocked(o: Out, peer: String, user: String, w: CallKeyWire.Device): Pair<Rotation, List<String>>? {
        val prev = devices[peer]
        // Our own hello may have reached the peer before it listened: the first one heard from a
        // peer is answered once with ours, so either side's hello is enough.
        if (prev == null) o.signals += peer to hello()
        val rot2 = ROT2 in w.caps
        // Another device under the same peer ID (the user's other device, or a reinstalled app)
        // supersedes the record: its ack state goes, and acks naming the old device are ignored.
        if (prev != null && prev.deviceId != w.deviceId) dropAckLocked(peer)
        val same = prev != null && prev.deviceId == w.deviceId && prev.rot2 == rot2 && prev.userId == user
        devices[peer] = if (same) prev!! else DeviceRecord(user, w.deviceId, rot2)
        when {
            !rot2 -> credit.remove(peer)
            !same -> credit[peer] = limits.budgetStart.toLong()
            // Only a recovery hello names `have`, and sending it earned the peer BUDGET_PER_HELLO.
            w.have != null -> credit[peer] = earn(credit[peer] ?: limits.budgetStart.toLong(), 1L, limits.budgetPerHello)
        }
        // A receiver ahead of us (§1.5 "Ahead"): jump past its newest, rate-limited and capped. The
        // jump rotation sends the new key to every member, this peer included.
        val have = w.have
        if (have != null && have > generation) {
            val target = jumpTargetLocked(o, peer, have) ?: return null
            return mintLocked(o, suspend = false, target = target)
        }
        return null
    }

    private fun jumpTargetLocked(o: Out, peer: String, have: Long): Int? {
        val step = limits.step.toLong()
        if (jumped >= limits.jumpTotal) {
            o.events += CallKeyEvent.JumpCapped(peer)
            return null
        }
        val now = nowMs()
        val last = lastJump
        if (last != null && now - last < limits.jumpEveryMs) return null
        // The smallest generation ≡ 1 (mod 16) above `have`, at most jumpMax above our own, and
        // adding at most what is left of jumpTotal beyond our own step.
        var target = Math.floorDiv(have - 1, step) * step + step + 1
        target = minOf(target, generation.toLong() + limits.jumpMax)
        target = minOf(target, generation.toLong() + step + Math.floorDiv(limits.jumpTotal - jumped, step) * step)
        // Never past what every other rot2 member will accept: STEP times the least credit.
        credit.filterKeys { it != peer }.values.minOrNull()?.let { least ->
            target = minOf(target, generation.toLong() + step * least)
        }
        if (target <= generation.toLong()) {
            o.events += CallKeyEvent.JumpCapped(peer, "budget")
            return null
        }
        lastJump = now
        jumped += target - generation - step
        o.events += CallKeyEvent.Jump(peer, generation, target.toInt())
        return target.toInt()
    }

    /**
     * Re-announces this device to every current member and re-delivers our active send key to
     * known devices after a signalling reconnection so any lost `e2ee_key` signal recovers
     * without waiting for a membership change.
     */
    fun resyncAfterReconnect(): Job {
        val knownDevices = act { o ->
            if (closed) return scope.launch {}
            for (peer in members.keys) o.signals += peer to hello()
            devices.keys.toList()
        }
        return scope.launch {
            knownDevices.map { p -> launch { deliver(p, SEAL_TRIES, null, null, null) } }.joinAll()
        }
    }

    fun close() {
        lock.withLock {
            if (closed) return
            closeLocked()
        }
        if (ownedScope) {
            scope.cancel()
        }
    }

    private fun closeLocked() {
        closed = true
        endRotationLocked()
        val peers = members.keys.toList()
        members.clear()
        devices.clear()
        latest.clear()
        named.clear()
        taken.clear()
        budget.clear()
        credit.clear()
        early.clear()
        runCatching { sink.suspendSend() }
        for (peer in peers) runCatching { sink.dropPeer(peer) }
    }

    /** Our key can no longer be written where frames are encrypted: stop everything (§1.8 rule 4). */
    private fun fatalLocked(o: Out, e: Throwable) {
        if (closed) return
        closeLocked()
        o.fatal = e
    }

    private fun forgetLocked(peer: String) {
        members.remove(peer)
        devices.remove(peer)
        latest.remove(peer)
        named.remove(peer)
        taken.remove(peer)
        budget.remove(peer)
        credit.remove(peer)
        dropAckLocked(peer)
        sink.dropPeer(peer)
    }

    /**
     * Installs the peer's newest key once it has named every departed peer, in any order; else
     * asks for up to 64 of the rest. The native install takes effect before it returns, so the
     * ack follows at once (§1.4).
     */
    private fun checkLocked(o: Out, peer: String) {
        if (closed) return
        val k = latest[peer] ?: return
        if (taken[peer] == k.generation) return
        val knownGone = named[peer] ?: emptySet()
        val missing = departed.keys.filter { it !in knownGone }
        if (missing.isNotEmpty()) {
            o.signals += peer to CallKeyWire.Ask(missing.take(CallKeyWire.MAX_GONE))
            return
        }
        try {
            sink.setPeerKey(peer, k.generation, E2eeId.decodeBase64(k.key))
        } catch (e: Throwable) {
            o.errors += e
            return
        }
        taken[peer] = k.generation
        ackLocked(o, peer, k.generation)
    }

    /** Acks [g] to a peer whose current hello named rot2: old senders never get one. */
    private fun ackLocked(o: Out, peer: String, g: Int) {
        if (closed || devices[peer]?.rot2 != true) return
        o.signals += peer to CallKeyWire.Ack(g.toLong(), crypto.deviceId)
    }

    private fun endRotationLocked() {
        val r = rot ?: return
        r.kfTimer?.cancel()
        for (a in r.acks.values) a.timer?.cancel()
        r.acks.clear()
    }

    private fun dropAckLocked(peer: String) {
        rot?.acks?.remove(peer)?.timer?.cancel()
    }

    /**
     * Mints our next generation (1, then +16, or a jump [target]) and returns it with the devices
     * to seal it for. [suspend]: a departure's cut, before anything else (§1.3).
     */
    private fun mintLocked(o: Out, suspend: Boolean, target: Int?): Pair<Rotation, List<String>>? {
        if (closed) return null
        val next = if (generation == 0) 1L else (target?.toLong() ?: (generation.toLong() + limits.step))
        if (suspend) {
            try {
                sink.suspendSend()
            } catch (e: Throwable) {
                fatalLocked(o, e)
                return null
            }
        }
        if (next > limits.genMax) {
            // Never mint above the ceiling: a fresh peer ID gives a fresh key state (§1.5).
            o.events += CallKeyEvent.GenMax(generation)
            closeLocked()
            o.restart = true
            return null
        }
        endRotationLocked()
        if (generation != 0) {
            val spent = ceilDiv(next - generation, limits.step.toLong())
            for (peer in credit.keys.toList()) credit[peer] = credit.getValue(peer) - spent
        }
        generation = next.toInt()
        val r = Rotation(generation, ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) })
        rot = r
        return r to devices.keys.toList()
    }

    /**
     * Seals for every device in parallel; the batch closes when every first attempt has settled
     * or at SEAL_DEADLINE, whichever comes first, and every key sealed so far goes out together.
     * Then the switch, without waiting for retries.
     */
    private fun launchBatch(batch: Pair<Rotation, List<String>>): Job = scope.launch {
        val (r, peers) = batch
        val firsts = peers.map { p ->
            CompletableDeferred<Unit>().also { settled -> launch { deliver(p, SEAL_TRIES, null, r, settled) } }
        }
        withTimeoutOrNull(limits.sealDeadlineMs) { firsts.awaitAll() }
        val ready = act { _ ->
            if (rot !== r || closed) return@launch
            r.open = false
            r.ready.toList().also { r.ready.clear() }
        }
        for (send in ready) send()
        act { o ->
            if (rot !== r || closed) return@act
            try {
                sink.setSendKey(r.generation, r.raw.copyOf())
            } catch (e: Throwable) {
                fatalLocked(o, e)
                return@act
            }
            r.switched = true
            // A key frame at the first valid ack, else at KF_DEADLINE (§1.4).
            if (r.acks.values.any { it.state == AckState.ACKED }) {
                keyframeLocked(o, r)
            } else {
                r.kfTimer = scope.launch {
                    delay(limits.kfDeadlineMs)
                    act { o2 -> keyframeLocked(o2, r) }
                }
            }
        }
    }

    /**
     * Seals our current key to the peer's current device and signals it. [answer]: the departed
     * peers an ask named, instead of our own `gone`. [only]: the rotation this delivery is for (a
     * newer one covers the peer itself). [settled] hears when the first attempt is done.
     */
    private suspend fun deliver(peer: String, tries: Int, answer: List<String>?, only: Rotation?, settled: CompletableDeferred<Unit>?) {
        val start = lock.withLock {
            val to = devices[peer]
            val cur = rot
            if (closed || to == null || cur == null || (only != null && cur !== only)) {
                null
            } else {
                if (to.rot2 && peer !in cur.acks) cur.acks[peer] = Ack(to.deviceId, AckState.SEALING)
                Triple(to, cur, CallKey(roomId, callId, cur.generation, E2eeId.encodeBase64(cur.raw), answer ?: gone))
            }
        }
        if (start == null) {
            settled?.complete(Unit)
            return
        }
        val (to, cur, key) = start
        // A newer key or the peer gone meanwhile (any roster change mints one): the newer delivery
        // covers it. Keys only ever follow the roster their generation was minted for (§1.9).
        fun currentLocked() = !closed && devices[peer] === to && rot === cur
        val sealed = try {
            withContext(io) { crypto.seal(to.userId, to.deviceId, key) }
        } catch (ce: CancellationException) {
            settled?.complete(Unit)
            throw ce
        } catch (e: Throwable) {
            settled?.complete(Unit)
            // Nothing else resends while the roster stands still, so a failed seal is retried.
            if (tries > 1 && lock.withLock { currentLocked() }) {
                delay(limits.retryMs)
                if (lock.withLock { currentLocked() }) deliver(peer, tries - 1, answer, cur, null)
                return
            }
            act { o ->
                if (currentLocked()) {
                    failAckLocked(o, peer, cur)
                    o.events += CallKeyEvent.SealFailed(peer, cur.generation)
                    o.errors += e
                }
            }
            return
        }
        settled?.complete(Unit)
        act { o ->
            if (!currentLocked()) return@act
            if (sealed == null) {
                // Not on its user's signed list: no key, no error, recorded (§5.2 test 3).
                failAckLocked(o, peer, cur)
                o.events += CallKeyEvent.NoDevice(peer, cur.generation)
                return@act
            }
            val send: () -> Unit = {
                act { o2 ->
                    if (currentLocked()) {
                        o2.signals += peer to CallKeyWire.SealedKey(sealed)
                        sentLocked(peer, to, cur)
                    }
                }
            }
            if (cur.open) {
                cur.ready += send
            } else {
                o.signals += peer to CallKeyWire.SealedKey(sealed)
                sentLocked(peer, to, cur)
            }
        }
    }

    private fun failAckLocked(o: Out, peer: String, r: Rotation) {
        val a = r.acks[peer] ?: return
        if (a.state == AckState.SEALING) {
            a.state = AckState.FAILED
            maybeSecondKeyframeLocked(o, r)
        }
    }

    /** A key went to a rot2 device: SENT(1), and a resend if no ack comes in time (§1.4). */
    private fun sentLocked(peer: String, to: DeviceRecord, r: Rotation) {
        val a = r.acks[peer] ?: return
        if (!to.rot2 || a.deviceId != to.deviceId || a.state != AckState.SEALING) return
        a.state = AckState.SENT
        a.sends = 1
        awaitAckLocked(peer, to, r, a)
    }

    private fun awaitAckLocked(peer: String, to: DeviceRecord, r: Rotation, a: Ack) {
        val wait = limits.ackTimeoutMs * (1L shl (a.sends - 1))
        a.timer = scope.launch {
            delay(wait)
            var resend = false
            act { o ->
                if (rot !== r || closed || a.state != AckState.SENT || devices[peer] !== to) return@act
                a.timer = null
                if (a.sends >= limits.sends) {
                    a.state = AckState.UNACKED
                    o.events += CallKeyEvent.Unacked(peer, r.generation)
                    maybeSecondKeyframeLocked(o, r)
                    return@act
                }
                resend = true
            }
            // A resend re-seals (a new Olm message for the same key), never replays the ciphertext.
            if (resend) reseal(peer, to, r, a)
        }
    }

    private suspend fun reseal(peer: String, to: DeviceRecord, r: Rotation, a: Ack) {
        val key = lock.withLock { CallKey(roomId, callId, r.generation, E2eeId.encodeBase64(r.raw), gone) }
        val sealed = try {
            withContext(io) { crypto.seal(to.userId, to.deviceId, key) }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            null
        }
        act { o ->
            if (rot !== r || closed || a.state != AckState.SENT || devices[peer] !== to) return@act
            if (sealed == null) {
                a.state = AckState.FAILED
                o.events += CallKeyEvent.SealFailed(peer, r.generation)
                maybeSecondKeyframeLocked(o, r)
                return@act
            }
            o.signals += peer to CallKeyWire.SealedKey(sealed)
            a.sends++
            awaitAckLocked(peer, to, r, a)
        }
    }

    /**
     * An ack never mints, sends or switches a key (§1.4). A valid one names our current
     * generation and the peer's current rot2 device record, which must be waiting in SENT; it
     * stops that record's resends and may ask for a key frame. Anything else is ignored.
     */
    private fun onAckLocked(o: Out, peer: String, w: CallKeyWire.Ack) {
        val r = rot ?: return
        val to = devices[peer] ?: return
        val a = r.acks[peer] ?: return
        if (!to.rot2 || w.generation != r.generation.toLong() || w.deviceId != to.deviceId || a.deviceId != to.deviceId) return
        if (a.state == AckState.UNACKED) {
            a.state = AckState.ACKED
            o.events += CallKeyEvent.AckedLate(peer, r.generation)
            return
        }
        if (a.state != AckState.SENT) return
        a.state = AckState.ACKED
        a.timer?.cancel()
        a.timer = null
        if (r.switched) keyframeLocked(o, r)
        maybeSecondKeyframeLocked(o, r)
    }

    /** The first key frame of a rotation: at the first valid ack, or at KF_DEADLINE. */
    private fun keyframeLocked(o: Out, r: Rotation) {
        if (rot !== r || closed || !r.switched || r.keyframes > 0) return
        r.kfTimer?.cancel()
        r.keyframes = 1
        r.firstKeyframe = nowMs()
        runCatching { sink.keyframe() }
        o.events += CallKeyEvent.Keyframe(r.generation, 1)
        maybeSecondKeyframeLocked(o, r)
    }

    /**
     * The second and last: once every ack-capable device is final (ACKED, UNACKED or FAILED) and
     * at least one acked, if that is more than kfGap after the first. With no ack at all there is
     * exactly one, at the deadline.
     */
    private fun maybeSecondKeyframeLocked(o: Out, r: Rotation) {
        if (rot !== r || closed || r.keyframes != 1) return
        val acks = r.acks.values
        if (acks.none { it.state == AckState.ACKED } || acks.any { it.state == AckState.SEALING || it.state == AckState.SENT }) return
        r.keyframes = 2
        if (nowMs() - r.firstKeyframe <= limits.kfGapMs) return
        runCatching { sink.keyframe() }
        o.events += CallKeyEvent.Keyframe(r.generation, 2)
    }
}
