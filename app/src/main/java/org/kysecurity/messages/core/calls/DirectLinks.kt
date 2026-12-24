package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** The texts and limits of direct calls, word for word as in `web/src/rtc/hybridCall.ts`. */
object DirectCallTexts {
    const val CALL_LOST = "The connection to the call was lost, so the call ended."
    const val CALL_BLOCKED = "The call could not connect. The network of one of you blocks direct calls. " +
        "Try mobile data or another network, or write a message."
    const val CALL_NO_ANSWER = "The call could not connect, because the other side did not answer. " +
        "Try again, or write a message."
    const val OTHER_LEFT = "The other person left before the call was connected."
    const val VIDEO_WAITS = "The call moves to the call server first. Then your camera turns on."
    const val VIDEO_STAYS_OFF = "The call could not move to the call server, so your camera and screen stay off. The call goes on."

    const val NO_MICROPHONE = "Could not turn on the microphone"

    fun videoFull(max: Int) = "Video works with up to $max people. Continue with voice, or make the group smaller."

    fun notSent(what: String, err: Throwable): String {
        val why = err.message?.takeIf { it.isNotBlank() }?.let { ": $it" }.orEmpty()
        return "Could not turn on the $what$why"
    }
}

/** How long direct links, and what waits for them, may take. The same in every Chat app. */
data class DirectCallLimits(
    /** Without an answer for this long, a link is given up; the other side may first be asked for its microphone. */
    val answerMs: Long = 45_000L,
    /** Once answered, a link that has not connected after this long is reported to the server. */
    val connectMs: Long = 15_000L,
    /** After either: time for the server to move the call to its call server, if it has one. */
    val graceMs: Long = 5_000L,
    /** How often a guest is told that our user is still being asked about them. */
    val askingAgainMs: Long = 25_000L,
    /** How long a camera waits for the call to move to its call server. */
    val videoMoveMs: Long = 10_000L,
)

/** What the media backend tells about one direct link. [CLOSED] is the last event of a link. */
enum class DirectLinkEvent { OPENED, ANSWERED, CONNECTED, FAILED, CLOSED }

/** A person's direct link that does not work: absent from the tile once it does. */
enum class DirectLinkState { CONNECTING, FAILED }

/**
 * Follows every direct link of a call: gives it its time to be answered and to connect, reports one
 * that does not, and knows whether any of them still works.
 *
 * Events come from WebRTC's threads and the timers. [Host] is never called while [lock] is held,
 * so this lock comes last in every order.
 */
internal class DirectLinks(
    private val scope: CoroutineScope,
    private val limits: DirectCallLimits,
    private val host: Host,
) {
    interface Host {
        /** The call runs over direct links now, not only prepares them. */
        fun isDirect(): Boolean

        /** It is moving to the call server, or waits for the user's answer about that. */
        fun isMoving(): Boolean
        fun sendIceFailed()

        /** Tells the other side that this link failed. */
        fun sendFailedTo(peerId: String)

        /** Tells the server that this link was answered and never worked. */
        fun reportNeverWorked(peerId: String)

        /** A link's state on screen changed. */
        fun onLinkChanged()

        /** A link was given up: perhaps none works any more. */
        fun onLinkGivenUp()
    }

    private class Link(val peerId: String, val id: Long) {
        var answered = false
        var connected = false
        var reported = false
        var failed = false
        var timer: Job? = null

        /** Counts the timers: one that was stopped after it fired has no say any more. */
        var timerNo = 0
    }

    private val lock = Any()
    private val links = LinkedHashMap<String, Link>()
    private val closed = ArrayList<Link>()

    fun onEvent(peerId: String, linkId: Long, event: DirectLinkEvent) {
        var failedLink: Link? = null
        var changed = false
        synchronized(lock) {
            if (event == DirectLinkEvent.OPENED) {
                links.remove(peerId)?.let(::stopTimerLocked)
                val link = Link(peerId, linkId)
                links[peerId] = link
                startTimerLocked(link, limits.answerMs) { linkFailed(link, it) }
                return
            }
            // An event of a link that was replaced meanwhile says nothing about the new one.
            val link = links[peerId]?.takeIf { it.id == linkId } ?: return
            when (event) {
                DirectLinkEvent.OPENED -> Unit
                DirectLinkEvent.ANSWERED -> if (!link.answered && !link.connected) {
                    link.answered = true
                    startTimerLocked(link, limits.connectMs) { linkFailed(link, it) }
                }
                DirectLinkEvent.CONNECTED -> {
                    stopTimerLocked(link)
                    link.connected = true
                    link.failed = false
                    changed = true
                }
                DirectLinkEvent.FAILED -> failedLink = link
                DirectLinkEvent.CLOSED -> {
                    stopTimerLocked(link)
                    links.remove(peerId)
                    closed += link
                }
            }
        }
        failedLink?.let { linkFailed(it) }
        if (changed) host.onLinkChanged()
    }

    /** The other side said that this link failed. Only remembered: our own side still tries. */
    fun onReportedBy(peerId: String) = synchronized(lock) {
        // Their leaving can close the link before this older word of theirs is read.
        (links[peerId] ?: closed.lastOrNull { it.peerId == peerId })?.reported = true
    }

    private fun startTimerLocked(link: Link, afterMs: Long, action: (timerNo: Int) -> Unit) {
        stopTimerLocked(link)
        val no = link.timerNo
        link.timer = scope.launch {
            delay(afterMs)
            action(no)
        }
    }

    private fun stopTimerLocked(link: Link) {
        link.timer?.cancel()
        link.timer = null
        link.timerNo++
    }

    /** [timerNo] is null for what the link itself said. */
    private fun mayFailLocked(link: Link, timerNo: Int?) =
        links[link.peerId] === link && !link.failed && (timerNo == null || timerNo == link.timerNo)

    /** Tells the server, which may move the call, and the other side; if nothing comes, gives up. */
    private fun linkFailed(link: Link, timerNo: Int? = null) {
        val direct = host.isDirect()
        val tellThem = synchronized(lock) {
            if (!mayFailLocked(link, timerNo)) return
            // Links that are only prepared have their own time limit.
            startTimerLocked(link, limits.graceMs) { if (direct) giveUp(link, it) else linkFailed(link, it) }
            if (!direct) return
            if (link.answered) link.reported = true
            link.answered
        }
        host.sendIceFailed()
        if (tellThem) host.sendFailedTo(link.peerId)
    }

    private fun giveUp(link: Link, timerNo: Int) {
        val wait = host.isMoving() || !host.isDirect()
        val neverWorked = synchronized(lock) {
            if (!mayFailLocked(link, timerNo)) return
            if (wait) {
                startTimerLocked(link, limits.graceMs) { giveUp(link, it) }
                return
            }
            stopTimerLocked(link)
            link.failed = true
            link.answered && !link.connected
        }
        if (neverWorked) host.reportNeverWorked(link.peerId)
        host.onLinkChanged()
        host.onLinkGivenUp()
    }

    fun peers(): Set<String> = synchronized(lock) { links.keys.toSet() }

    fun state(peerId: String): DirectLinkState? = synchronized(lock) {
        val link = links[peerId]
        when {
            link == null -> null
            link.failed -> DirectLinkState.FAILED
            !link.connected -> DirectLinkState.CONNECTING
            else -> null
        }
    }

    /** Why the call is over: every one of its links was given up. Null while one may still work. */
    fun whyOver(): String? = synchronized(lock) {
        val all = links.values
        when {
            all.isEmpty() || all.any { !it.failed } -> null
            all.any { it.connected } -> DirectCallTexts.CALL_LOST
            all.any { it.answered } -> DirectCallTexts.CALL_BLOCKED
            else -> DirectCallTexts.CALL_NO_ANSWER
        }
    }

    enum class Departure {
        /** Nobody left, or a link to somebody who left had worked. */
        NONE,
        NEVER_CONNECTED,

        /** Never connected, and one of the two sides had said that the link failed. */
        BLOCKED,
    }

    /** What the links tell of those who left since the last call, by [here], the people still in the call. */
    fun takeDeparture(here: Set<String>): Departure = synchronized(lock) {
        val gone = closed.filter { it.peerId !in here }
        closed.removeAll(gone.toSet())
        when {
            gone.isEmpty() || gone.any { it.connected } -> Departure.NONE
            gone.any { it.reported } -> Departure.BLOCKED
            else -> Departure.NEVER_CONNECTED
        }
    }

    /** We closed the links ourselves: nobody left. */
    fun forgetClosed() = synchronized(lock) { closed.clear() }

    fun close() = synchronized(lock) {
        links.values.forEach { it.timer?.cancel() }
        links.clear()
        closed.clear()
    }
}
