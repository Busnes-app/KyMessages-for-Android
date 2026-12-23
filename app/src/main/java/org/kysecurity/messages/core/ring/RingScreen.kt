package org.kysecurity.messages.core.ring

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onSubscription

/**
 * What `RingActivity` shows (`2026-12-11-android-call-ringing-design.md` §5.4, §5.5): the ring
 * behind the current handle, and whether its caller may be named. Main thread only.
 *
 * [isKeyguardLocked] returns `null` when the platform can't say, which counts as locked.
 */
class RingScreen(
    private val activeRing: (handle: String) -> ActiveRingRecord?,
    private val isKeyguardLocked: () -> Boolean?,
) {
    var handle: String? = null
        private set
    private val _record = MutableStateFlow<ActiveRingRecord?>(null)
    val record: StateFlow<ActiveRingRecord?> = _record.asStateFlow()
    private val _showCaller = MutableStateFlow(false)
    /** `true` only while the last keyguard reading said unlocked. */
    val showCaller: StateFlow<Boolean> = _showCaller.asStateFlow()

    /** Shows the ring behind [newHandle]. Returns `false` if there is none, so the screen must close. */
    fun show(newHandle: String?): Boolean {
        refreshKeyguard()
        handle = newHandle
        return recheck()
    }

    /** Follows a rotated handle, unless the screen has moved on to another ring meanwhile. */
    fun onHandleRotated(ringId: String, newHandle: String) {
        if (_record.value?.ringId == ringId) show(newHandle)
    }

    /**
     * Answers the ring that was on screen when the unlock prompt opened, and only if it still is:
     * another call may have taken its place meanwhile, and that one stays unanswered.
     */
    fun answerAfterUnlock(askedHandle: String, askedRingId: String, answer: (handle: String) -> Boolean): Boolean =
        handle == askedHandle && _record.value?.ringId == askedRingId && answer(askedHandle)

    fun refreshKeyguard() {
        _showCaller.value = isKeyguardLocked() == false
    }

    /** Back to the generic title until the next [refreshKeyguard]. */
    fun hideCaller() {
        _showCaller.value = false
    }

    /** Re-reads the ring. Returns `false` once it is over. */
    fun recheck(): Boolean {
        _record.value = handle?.let(activeRing)
        return _record.value != null
    }

    /**
     * Returns once the shown ring is over. The ID in an event is only a hint to look again: `""`
     * covers every ring of a wiped session, and a full buffer may drop events. [ended] has no
     * replay, so the ring is also re-read right after subscribing.
     */
    suspend fun awaitRingEnd(ended: SharedFlow<String>) {
        ended.onSubscription { emit("") }.first { !recheck() }
    }
}
