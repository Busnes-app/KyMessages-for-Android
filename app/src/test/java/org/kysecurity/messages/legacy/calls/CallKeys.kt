package org.kysecurity.messages.legacy.calls

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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
 * All methods must be fast and safe to invoke from any thread.
 */
interface CallKeySink {
    fun setSendKey(index: Int, rawCallKey: ByteArray)
    fun suspendSend()
    fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray)
    fun dropPeer(peerId: String)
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
}

sealed interface CallKeyWire {
    data class Device(val deviceId: String) : CallKeyWire
    data class SealedKey(val sealed: String) : CallKeyWire
    data class Ask(val gone: List<String>) : CallKeyWire

    fun toJson(): JSONObject = when (this) {
        is Device -> JSONObject().put("v", 1).put("t", "device").put("device_id", deviceId)
        is SealedKey -> JSONObject().put("v", 1).put("t", "key").put("sealed", sealed)
        is Ask -> JSONObject().put("v", 1).put("t", "ask").put("gone", JSONArray(gone))
    }

    companion object {
        private val DEVICE_ID_REGEX = Regex("^[A-Za-z0-9_-]{8,64}$")
        const val MAX_GONE = 64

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
                    if (DEVICE_ID_REGEX.matches(did)) Device(did) else null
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
                else -> null
            }
        }
    }
}

/**
 * Per-call E2EE key distribution and departure barrier (spec §7, matching
 * `KyMessages-Native/web/src/rtc/callE2EE.ts` `CallKeys`).
 *
 * - Mints a fresh 256-bit key at join and on every member join/departure BEFORE any async I/O.
 * - On any departure, immediately suspends sending and drops all remaining peers' receive keys
 *   until their keys explicitly name every departed peer in `gone` (asking for missing names
 *   in batches of up to 64 via `{v:1, t:"ask", gone}`).
 * - Never downgrades or accepts `kymessages.call_key.v2` keys; errors propagate to [onError].
 */
class CallKeys(
    val callId: String,
    private val roomId: String,
    private val crypto: CallCrypto,
    private val sink: CallKeySink,
    private val sendSignal: (peerId: String, wire: CallKeyWire) -> Unit,
    private val onError: (Throwable) -> Unit,
    private val retryDelayMs: Long = 1_000L,
    parentScope: CoroutineScope? = null,
) {
    private val lock = ReentrantLock()
    private val random = SecureRandom()
    private val ownedScope = parentScope == null
    private val scope = parentScope ?: CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var generation = 0
    private var raw = ByteArray(CallFrameFormat.KEY_BYTES)
    private var gone = emptyList<String>()

    private data class PeerDevice(val userId: String, val deviceId: String)

    private val devices = LinkedHashMap<String, PeerDevice>()
    private val members = LinkedHashMap<String, String>() // peerId -> userId
    private val latest = HashMap<String, CallKey>()
    private val named = HashMap<String, MutableSet<String>>()
    private val taken = HashMap<String, Int>()
    // Departed peers not back as the same user (peerId -> userId, or "" if departed under two users).
    private val departed = LinkedHashMap<String, String>()
    // Early device hellos received before the roster named the peer.
    private val early = LinkedHashMap<String, String>()
    private var closed = false

    fun start(): Job = rotate(suspend = false)

    /**
     * Updates the current set of remote member peers (`peerId -> userId`, excluding self and guests).
     */
    fun setMembers(now: Map<String, String>): Job {
        val actions = ArrayList<() -> Job>()
        val hellosToSend = ArrayList<String>()
        val earlyHellos = ArrayList<Pair<String, String>>()
        val peersToCheck = ArrayList<String>()
        var mintedRotation: Triple<Int, ByteArray, List<String>>? = null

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
            if (left.isNotEmpty()) {
                for (peer in members.keys) {
                    sink.dropPeer(peer)
                    taken.remove(peer)
                }
            }
            for ((peer, user) in joined) {
                if (departed[peer] == user) {
                    departed.remove(peer)
                }
            }
            if (left.isNotEmpty() || joined.isNotEmpty()) {
                peersToCheck.addAll(members.keys)
                gone = (gone + left.keys).filter { it !in now }.takeLast(CallKeyWire.MAX_GONE)
                // Mint the next generation and suspend sending atomically inside the same lock
                // acquisition as departure revocation so no concurrent rotation can install a
                // superseded send key.
                mintedRotation = mintRotationLocked(suspend = left.isNotEmpty())
            }
            for ((peer, user) in joined) {
                members[peer] = user
                hellosToSend += peer
                val dev = early.remove(peer)
                if (dev != null) {
                    earlyHellos += peer to dev
                }
            }
        }

        // Emit device hellos and re-check existing peers synchronously/concurrently.
        for (peer in peersToCheck) {
            checkPeer(peer)
        }
        val rotateJob = mintedRotation?.let { (gen, rawCopy, peersNow) ->
            launchRotation(gen, rawCopy, peersNow)
        }
        for (peer in hellosToSend) {
            sendSignal(peer, CallKeyWire.Device(crypto.deviceId))
        }
        for ((peer, dev) in earlyHellos) {
            actions += { onSignal(peer, CallKeyWire.Device(dev).toJson()) }
        }
        val extraJobs = actions.map { it() }
        return scope.launch {
            rotateJob?.join()
            for (j in extraJobs) j.join()
        }
    }

    fun onSignal(peer: String, data: Any?): Job {
        val wire = CallKeyWire.parse(data) ?: return scope.launch {}
        var sendHelloBack = false
        var deliverNow = false
        var answerGone: List<String>? = null
        var openUser: String? = null
        var sealedStr: String? = null

        lock.withLock {
            if (closed) return scope.launch {}
            val user = members[peer]
            if (user == null) {
                if (wire is CallKeyWire.Device && early.size < 64) {
                    early[peer] = wire.deviceId
                }
                return scope.launch {}
            }
            when (wire) {
                is CallKeyWire.Device -> {
                    if (peer !in devices) {
                        sendHelloBack = true
                    }
                    devices[peer] = PeerDevice(userId = user, deviceId = wire.deviceId)
                    deliverNow = true
                }
                is CallKeyWire.Ask -> {
                    if (wire.gone.all { it !in members }) {
                        answerGone = wire.gone
                    }
                }
                is CallKeyWire.SealedKey -> {
                    openUser = user
                    sealedStr = wire.sealed
                }
            }
        }

        if (sendHelloBack) {
            sendSignal(peer, CallKeyWire.Device(crypto.deviceId))
        }
        if (deliverNow) {
            return scope.launch { deliver(peer, tries = 3, answer = null) }
        }
        if (answerGone != null) {
            val asked = answerGone
            return scope.launch { deliver(peer, tries = 3, answer = asked) }
        }
        if (openUser != null && sealedStr != null) {
            val fromUser = openUser
            val sealed = sealedStr
            return scope.launch {
                val opened = try {
                    withContext(Dispatchers.IO) { crypto.open(fromUser, sealed) }
                } catch (e: Throwable) {
                    onError(e)
                    return@launch
                }
                if (opened.callId != callId || opened.roomId != roomId) return@launch
                val rawBytes = try {
                    E2eeId.decodeBase64(opened.key)
                } catch (_: Exception) {
                    return@launch
                }
                if (rawBytes.size != CallFrameFormat.KEY_BYTES) return@launch

                val shouldCheck = lock.withLock {
                    if (closed || members[peer] != fromUser) return@withLock false
                    val newest = latest[peer]
                    if (newest != null &&
                        (opened.generation < newest.generation ||
                            (opened.generation == newest.generation && opened.key != newest.key))
                    ) {
                        return@withLock false
                    }
                    if (newest?.generation == opened.generation) {
                        named[peer]?.addAll(opened.gone)
                    } else {
                        latest[peer] = opened
                        named[peer] = LinkedHashSet(opened.gone)
                    }
                    true
                }
                if (shouldCheck) {
                    checkPeer(peer)
                }
            }
        }
        return scope.launch {}
    }

    /**
     * Re-announces this device to every current member and re-delivers our active send key to
     * known devices after a signalling reconnection so any lost `e2ee_key` signal recovers
     * without waiting for a membership change.
     */
    fun resyncAfterReconnect(): Job {
        val (allMembers, knownDevices) = lock.withLock {
            if (closed) return scope.launch {}
            members.keys.toList() to devices.keys.toList()
        }
        for (peer in allMembers) {
            sendSignal(peer, CallKeyWire.Device(crypto.deviceId))
        }
        return scope.launch {
            val jobs = knownDevices.map { p -> launch { deliver(p, tries = 3, answer = null) } }
            for (j in jobs) j.join()
        }
    }

    fun close() {
        lock.withLock {
            if (closed) return
            closed = true
            val peers = members.keys.toList()
            members.clear()
            devices.clear()
            latest.clear()
            named.clear()
            taken.clear()
            early.clear()
            sink.suspendSend()
            for (peer in peers) {
                sink.dropPeer(peer)
            }
        }
        if (ownedScope) {
            scope.cancel()
        }
    }

    private fun forgetLocked(peer: String) {
        members.remove(peer)
        devices.remove(peer)
        latest.remove(peer)
        named.remove(peer)
        taken.remove(peer)
        sink.dropPeer(peer)
    }

    private fun checkPeer(peer: String) {
        var missingToAsk: List<String>? = null
        lock.withLock {
            if (closed) return
            val k = latest[peer] ?: return
            if (taken[peer] == k.generation) return
            val knownGone = named[peer] ?: emptySet()
            val missing = departed.keys.filter { it !in knownGone }
            if (missing.isNotEmpty()) {
                missingToAsk = missing.take(CallKeyWire.MAX_GONE)
            } else {
                taken[peer] = k.generation
                sink.setPeerKey(peer, k.generation, E2eeId.decodeBase64(k.key))
            }
        }
        missingToAsk?.let { ask ->
            sendSignal(peer, CallKeyWire.Ask(ask))
        }
    }

    private fun mintRotationLocked(suspend: Boolean): Triple<Int, ByteArray, List<String>> {
        generation++
        raw = ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) }
        if (suspend) {
            sink.suspendSend()
        }
        return Triple(generation, raw.copyOf(), devices.keys.toList())
    }

    private fun launchRotation(gen: Int, rawCopy: ByteArray, peersNow: List<String>): Job =
        scope.launch {
            val jobs = peersNow.map { p -> launch { deliver(p, tries = 3, answer = null) } }
            for (j in jobs) j.join()
            lock.withLock {
                if (!closed && generation == gen) {
                    sink.setSendKey(gen, rawCopy)
                }
            }
        }

    private fun rotate(suspend: Boolean): Job {
        val minted = lock.withLock {
            if (closed) return scope.launch {}
            mintRotationLocked(suspend = suspend)
        }
        return launchRotation(minted.first, minted.second, minted.third)
    }

    private suspend fun deliver(peer: String, tries: Int, answer: List<String>?) {
        val (to, keyObj) = lock.withLock {
            if (closed) return
            val dev = devices[peer] ?: return
            val ck = CallKey(
                roomId = roomId,
                callId = callId,
                generation = generation,
                key = E2eeId.encodeBase64(raw),
                gone = answer ?: gone,
            )
            dev to ck
        }
        fun isCurrent(): Boolean = lock.withLock {
            !closed && devices[peer] == to && keyObj.generation == generation
        }
        try {
            val sealed = withContext(Dispatchers.IO) {
                crypto.seal(to.userId, to.deviceId, keyObj)
            }
            if (!isCurrent()) return
            if (sealed == null) {
                throw IllegalStateException("Could not claim a one-time key to encrypt the call key for a participant.")
            }
            sendSignal(peer, CallKeyWire.SealedKey(sealed))
        } catch (e: Throwable) {
            if (tries > 1 && isCurrent()) {
                delay(retryDelayMs)
                if (isCurrent()) {
                    deliver(peer, tries - 1, answer)
                    return
                }
                return
            }
            if (isCurrent()) {
                onError(e)
            }
        }
    }
}
