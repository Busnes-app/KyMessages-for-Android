package org.kysecurity.messages.core.calls

// Receiver stall recovery (rotation v2 §1.2 receiver step 4 and §5.7, matching `KyMessages-Native`
// `web/src/rtc/callStall.ts`): a sender whose frames do not open has a key we lack, so we ask it
// for its key again with a hello. Works with old senders too: every sender answers a member's
// hello with its current key.
//
// On Android the E2EE layer itself says so: a receiving FrameCryptor (P2P) or LiveKit's E2EE state
// (SFU) reports DECRYPTION_FAILED or MISSING_KEY while frames arrive that do not open, and OK
// again once they do. A track in that state for STALL_MS is a key-mismatch stall. A stall whose
// frames open but do not decode is outside this (web records it as `call_media_stalled`).

data class StallLimits(
    /** A track is stalled when its frames have failed to open for this long. */
    val stallMs: Long = 2_000L,
    val pollMs: Long = 500L,
    /** The first interval between recovery hellos to one sender; doubles while unanswered. */
    val helloEveryMs: Long = 5_000L,
    val helloMaxIntervalMs: Long = 40_000L,
    /** At most this many recovery hellos in any helloWindowMs, across all senders. */
    val helloCallMax: Int = 4,
    val helloWindowMs: Long = 5_000L,
    /** Stop after this many unanswered hellos to one sender. */
    val helloUnanswered: Int = 6,
)

/** RECOVERY_MAX (§1.2): the target from the first failed frame to the first that opens. */
val RECOVERY_MAX_MS: Long = StallLimits().let { it.stallMs + it.pollMs + 2_000L }

/**
 * Fed, as they happen, each sender track's receive state, and ticked every POLL_MS.
 * [hello] sends the recovery hello ([CallKeys.recover]). Not thread-safe: the caller serializes.
 */
class StallWatch(
    private val hello: (peerId: String) -> Boolean,
    private val event: (CallKeyEvent) -> Unit,
    private val limits: StallLimits = StallLimits(),
) {
    private class Sender {
        /** Track -> when its frames began failing to open. */
        val failing = HashMap<String, Long>()
        /** When this sender's current stall began (it orders the call-wide limit). */
        var stallSince: Long? = null
        var unanswered = 0
        var next = 0L
        /** The last recovery hello to this sender: the call-wide limit goes round, longest waiting first. */
        var lastHello = Long.MIN_VALUE
        var stopped = false
        var stalledRecorded = false

        fun reset() {
            unanswered = 0
            stopped = false
            stalledRecorded = false
            next = 0L
        }
    }

    private val senders = LinkedHashMap<String, Sender>()
    private val sentAt = ArrayDeque<Long>()

    private fun sender(peer: String) = senders.getOrPut(peer) { Sender() }

    /** [peer]'s [track] reports frames that do not open ([failing]) or that open again. */
    fun receiveState(peer: String, track: String, failing: Boolean, now: Long) {
        val s = sender(peer)
        if (failing) s.failing.putIfAbsent(track, now) else s.failing.remove(track)
    }

    /** A key from [peer] opened, whether accepted or refused: its hellos are answered. */
    fun answered(peer: String) {
        val s = senders[peer] ?: return
        s.unanswered = 0
        s.stopped = false
        s.stalledRecorded = false
    }

    /** A roster update restarts stopped senders, with the interval reset. */
    fun roster() {
        for (s in senders.values) s.reset()
    }

    fun forget(peer: String) {
        senders.remove(peer)
    }

    private fun stalled(s: Sender, now: Long) = s.failing.values.any { it <= now - limits.stallMs }

    /** Runs every POLL_MS. */
    fun tick(now: Long) {
        while (sentAt.isNotEmpty() && sentAt.first() <= now - limits.helloWindowMs) sentAt.removeFirst()
        val due = ArrayList<Pair<String, Sender>>()
        for ((peer, s) in senders) {
            if (!stalled(s, now)) {
                // Frames open again: a later stall starts afresh.
                if (s.stallSince != null) {
                    s.stallSince = null
                    s.reset()
                }
                continue
            }
            if (s.stallSince == null) s.stallSince = now
            if (s.stopped) continue
            if (s.unanswered >= limits.helloUnanswered) {
                if (now >= s.next) {
                    s.stopped = true
                    if (!s.stalledRecorded) event(CallKeyEvent.Stalled(peer))
                    s.stalledRecorded = true
                }
                continue
            }
            if (now >= s.next) due += peer to s
        }
        // The call-wide limit, shared in turn: the sender waiting longest for a hello first, then
        // the oldest stall.
        due.sortWith(compareBy<Pair<String, Sender>> { it.second.lastHello }.thenBy { it.second.stallSince })
        for ((peer, s) in due) {
            if (sentAt.size >= limits.helloCallMax) break
            if (!hello(peer)) continue
            sentAt.addLast(now)
            s.lastHello = now
            s.unanswered++
            s.next = now + minOf(limits.helloEveryMs * (1L shl (s.unanswered - 1)), limits.helloMaxIntervalMs)
        }
    }
}

/**
 * Each remote track's last receive state, between the media backend and [StallWatch]: a track
 * that stops (muted), goes (unsubscribed, unpublished, its participant or link gone) or loses
 * its connection reports `failing = false` to [report], so a stall never outlives its track. A
 * muted track that was failing reports failing again when it resumes, since its cryptor will not
 * repeat a state it already reported. Thread-safe.
 */
class ReceiveTrackStates(private val report: (peerId: String, trackId: String, failing: Boolean) -> Unit) {
    private val failing = HashMap<String, HashMap<String, Boolean>>()

    private fun send(changes: List<Triple<String, String, Boolean>>) {
        for ((peer, track, f) in changes) runCatching { report(peer, track, f) }
    }

    /** The track's frames fail to open ([isFailing]) or open again. */
    fun state(peer: String, track: String, isFailing: Boolean) {
        synchronized(this) { failing.getOrPut(peer) { HashMap() }[track] = isFailing }
        send(listOf(Triple(peer, track, isFailing)))
    }

    /** The sender stopped this track (muted): no frames, so no stall, but its state is kept. */
    fun paused(peer: String, track: String) = send(listOf(Triple(peer, track, false)))

    /** The track resumed: a state that was failing counts again from now. */
    fun resumed(peer: String, track: String) {
        val was = synchronized(this) { failing[peer]?.get(track) == true }
        if (was) send(listOf(Triple(peer, track, true)))
    }

    fun gone(peer: String, track: String) {
        synchronized(this) { failing[peer]?.remove(track) }
        send(listOf(Triple(peer, track, false)))
    }

    /** Every track of [peer] whose id [owns] matches (all of them by default) is gone. */
    fun peerGone(peer: String, owns: (String) -> Boolean = { true }) {
        val tracks = synchronized(this) {
            val m = failing[peer] ?: return
            m.keys.filter(owns).also { ids -> ids.forEach { m.remove(it) } }
        }
        send(tracks.map { Triple(peer, it, false) })
    }

    /** Every track whose id [owns] matches is gone (a transport closed). */
    fun allGone(owns: (String) -> Boolean) {
        val tracks = synchronized(this) {
            failing.flatMap { (peer, m) -> m.keys.filter(owns).map { peer to it } }
                .onEach { (peer, t) -> failing[peer]?.remove(t) }
        }
        send(tracks.map { (peer, t) -> Triple(peer, t, false) })
    }
}
