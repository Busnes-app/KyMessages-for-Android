package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.CallKey
import org.kysecurity.messages.core.crypto.E2eeId
import java.util.concurrent.CopyOnWriteArrayList
import org.kysecurity.messages.legacy.calls.CallCrypto as LegacyCrypto
import org.kysecurity.messages.legacy.calls.CallKeySink as LegacySinkApi
import org.kysecurity.messages.legacy.calls.CallKeys as LegacyKeys

// Rotation v2 test kit (the Android twin of KyMessages-Native `web/src/rtc/rotation.testkit.ts`):
// a fake relay and fake sealing around real CallKeys (new or the pinned 9f0b3e3 copy) over the
// real JVM frame cipher.

val PLAIN = ByteArray(40) { (it * 7 + 3).toByte() }

/**
 * A recording sink over [CallFrameCipher] (the P2P model, which keeps the last four keys per peer)
 * plus a 16-slot ring per sender (what the native provider holds: SFU and Android P2P alike).
 */
class Rec : CallKeySink {
    val cipher = CallFrameCipher()
    val log = CopyOnWriteArrayList<String>()
    val sends = CopyOnWriteArrayList<Int>()
    val peers = HashMap<String, MutableList<Int>>()
    val ring = HashMap<String, Array<ByteArray?>>()
    var send: Pair<Int, ByteArray>? = null
    var keyframes = 0
    var failSend = false
    var failSuspend = false

    override fun setSendKey(index: Int, rawCallKey: ByteArray) {
        if (failSend) throw IllegalStateException("send key overwrite failed")
        cipher.setSendKey(index, rawCallKey)
        send = index to rawCallKey.copyOf()
        sends += index
        log += "send:$index"
    }

    override fun suspendSend() {
        if (failSuspend) throw IllegalStateException("suspend failed")
        cipher.suspendSend()
        send = null
        log += "suspend"
    }

    override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) {
        cipher.setPeerKey(peerId, index, rawCallKey)
        synchronized(this) {
            peers.getOrPut(peerId) { ArrayList() } += index
            ring.getOrPut(peerId) { arrayOfNulls(CallFrameFormat.KEY_RING) }[Math.floorMod(index, CallFrameFormat.KEY_RING)] = rawCallKey.copyOf()
        }
        log += "peer:$peerId:$index"
    }

    override fun dropPeer(peerId: String) {
        cipher.dropPeer(peerId)
        synchronized(this) { ring.remove(peerId) }
        log += "drop:$peerId"
    }

    override fun keyframe() {
        keyframes++
        log += "keyframe"
    }

    fun encrypt(): ByteArray? = cipher.encryptOutgoing(CallMediaKind.AUDIO, PLAIN)

    /** Opens under the P2P cipher (last four keys). */
    fun opens(peer: String, frame: ByteArray): Boolean = cipher.decryptIncoming(peer, CallMediaKind.AUDIO, frame) != null

    /** Opens under the 16-slot ring, as the native provider would. */
    fun opensRing(peer: String, frame: ByteArray): Boolean {
        val slots = synchronized(this) { ring[peer]?.copyOf() } ?: return false
        return CallFrameFormat.openFrame({ i -> slots.getOrNull(i)?.let { CallFrameFormat.deriveFrameKey(it) } }, frame, 1) != null
    }

    fun installed(peer: String): Int? = synchronized(this) { peers[peer]?.lastOrNull() }
}

/** The pinned legacy sink API, onto a [Rec]. */
class LegacyRec(val rec: Rec) : LegacySinkApi {
    override fun setSendKey(index: Int, rawCallKey: ByteArray) = rec.setSendKey(index, rawCallKey)
    override fun suspendSend() = rec.suspendSend()
    override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) = rec.setPeerKey(peerId, index, rawCallKey)
    override fun dropPeer(peerId: String) = rec.dropPeer(peerId)
}

/** New or legacy call keys, behind one interface. */
interface AnyKeys {
    fun start(): Job
    fun setMembers(now: Map<String, String>): Job
    fun onSignal(peer: String, data: Any?): Job
    fun close()
}

/** The fake sealed form: who sealed it, for which device, and the key. Opened only by `to`. */
fun sealedJson(from: String, to: String, key: CallKey): String = JSONObject()
    .put("from", from).put("to", to)
    .put("key", JSONObject().put("room_id", key.roomId).put("call_id", key.callId).put("generation", key.generation)
        .put("key", key.key).put("gone", JSONArray(key.gone)))
    .toString()

fun keyOf(sealed: String): CallKey {
    val k = JSONObject(sealed).getJSONObject("key")
    val gone = k.getJSONArray("gone")
    return CallKey(k.getString("room_id"), k.getString("call_id"), k.getInt("generation"), k.getString("key"), (0 until gone.length()).map { gone.getString(it) })
}

/** A key message as a scripted sender's device would seal it. */
fun scriptedKey(from: String, to: String, generation: Int, raw: ByteArray = ByteArray(32) { generation.toByte() }, gone: List<String> = emptyList(), call: String = "call_1", room: String = "r1"): JSONObject =
    CallKeyWire.SealedKey(sealedJson(from, to, CallKey(room, call, generation, E2eeId.encodeBase64(raw), gone))).toJson()

class Part(val peer: String, val user: String, val device: String) {
    lateinit var keys: AnyKeys
    var newKeys: CallKeys? = null
    val sink = Rec()
    val events = CopyOnWriteArrayList<CallKeyEvent>()
    val errors = CopyOnWriteArrayList<Throwable>()
    val fatal = CopyOnWriteArrayList<Throwable>()
    var restarts = 0
    /** Each seal: recipient device and generation, in order. */
    val sealed = CopyOnWriteArrayList<Pair<String, Int>>()
    /** Replaces the fake seal (hang, fail, refuse); given the default. */
    var sealWith: ((to: String, key: CallKey, real: () -> String) -> String?)? = null
}

data class Msg(val from: String, val to: String, val data: JSONObject) {
    val wire: CallKeyWire? get() = CallKeyWire.parse(data)
    val t: String get() = data.optString("t")
}

sealed interface Rule {
    data object Pass : Rule
    data object Drop : Rule
    data class Delay(val ms: Long) : Rule
}

/**
 * The relay: each message is delivered on [scope] (so on the test scheduler), unless [rule] drops
 * or delays it. Every message is logged.
 */
class Net(
    private val scope: CoroutineScope,
    private val io: CoroutineDispatcher,
    private val now: () -> Long,
    val callId: String = "call_1",
    val roomId: String = "r1",
) {
    val parts = LinkedHashMap<String, Part>()
    val log = CopyOnWriteArrayList<Msg>()
    val trusted = HashSet<String>()
    var rule: (Msg) -> Rule = { Rule.Pass }

    fun add(peer: String, user: String, device: String, limits: RotationLimits = RotationLimits(), legacy: Boolean = false): Part {
        trusted += "$user/$device"
        val part = Part(peer, user, device)
        fun seal(to: String, toUser: String, key: CallKey): String? {
            val real = {
                part.sealed += to to key.generation
                sealedJson(device, to, key)
            }
            part.sealWith?.let { return it(to, key, real) }
            if ("$toUser/$to" !in trusted) return null
            return real()
        }
        fun open(fromUser: String, sealed: String): CallKey {
            val s = JSONObject(sealed)
            check("$fromUser/${s.getString("from")}" in trusted) { "Call key from an unverified device" }
            check(s.getString("to") == device) { "Sealed to another device" }
            return keyOf(sealed)
        }
        if (legacy) {
            val crypto = object : LegacyCrypto {
                override val deviceId = device
                override fun seal(userId: String, deviceId: String, key: CallKey) = seal(deviceId, userId, key)
                override fun open(fromUserId: String, sealed: String) = open(fromUserId, sealed)
            }
            val k = LegacyKeys(callId, roomId, crypto, LegacyRec(part.sink), { to, wire -> send(peer, to, wire.toJson()) }, { part.errors += it }, limits.retryMs, scope)
            part.keys = object : AnyKeys {
                override fun start() = k.start()
                override fun setMembers(now: Map<String, String>) = k.setMembers(now)
                override fun onSignal(peer: String, data: Any?) = k.onSignal(peer, data)
                override fun close() = k.close()
            }
        } else {
            val crypto = object : CallCrypto {
                override val deviceId = device
                override fun seal(userId: String, deviceId: String, key: CallKey) = seal(deviceId, userId, key)
                override fun open(fromUserId: String, sealed: String) = open(fromUserId, sealed)
            }
            val k = CallKeys(
                callId, roomId, crypto, part.sink, { to, wire -> send(peer, to, wire.toJson()) }, { part.errors += it },
                limits = limits, parentScope = scope,
                onFatal = { part.fatal += it }, onRestart = { part.restarts++ }, onEvent = { part.events += it },
                nowMs = now, io = io,
            )
            part.newKeys = k
            part.keys = object : AnyKeys {
                override fun start() = k.start()
                override fun setMembers(now: Map<String, String>) = k.setMembers(now)
                override fun onSignal(peer: String, data: Any?) = k.onSignal(peer, data)
                override fun close() = k.close()
            }
        }
        parts[peer] = part
        return part
    }

    fun send(from: String, to: String, data: JSONObject) {
        val m = Msg(from, to, JSONObject(data.toString()))
        log += m
        when (val r = rule(m)) {
            Rule.Drop -> return
            Rule.Pass -> scope.launch { parts[to]?.keys?.onSignal(from, m.data) }
            is Rule.Delay -> scope.launch {
                delay(r.ms)
                parts[to]?.keys?.onSignal(from, m.data)
            }
        }
    }

    /** Every listed participant ([only], default all) applies a roster of the others. */
    fun roster(peers: List<String>, only: List<String>? = null) {
        for (peer in only ?: peers) {
            val members = peers.filter { it != peer }.associateWith { parts[it]?.user ?: "u_$it" }
            parts.getValue(peer).keys.setMembers(members)
        }
    }

    fun sent(t: String, from: String? = null, to: String? = null): List<Msg> =
        log.filter { it.t == t && (from == null || it.from == from) && (to == null || it.to == to) }

    /** The generations of every key [from] signalled to [to]. */
    fun keysSent(from: String, to: String): List<Int> =
        sent("key", from, to).map { keyOf(it.data.getString("sealed")).generation }
}
