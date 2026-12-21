package org.kysecurity.messages.core.ring

/** Pending call/ring awaiting an OS microphone/camera permission prompt. */
data class PendingCallPermission(
    val roomId: String,
    val video: Boolean,
    val ringId: String?,
)

/**
 * Single-slot guard binding an open microphone/camera permission prompt to the exact call or
 * incoming ring that launched it.
 *
 * Refuses any second call/ring answer while a prompt for another live call/ring is still open so
 * a microphone denial can never decline the wrong ring. State is plain values so `MainActivity`
 * can save and restore it across configuration changes and activity re-creation.
 */
class CallPermissionSlot {
    var current: PendingCallPermission? = null
        private set

    fun restore(saved: PendingCallPermission?, isRingCurrent: (String) -> Boolean) {
        current = if (saved?.ringId != null && !isRingCurrent(saved.ringId)) {
            null
        } else {
            saved
        }
    }

    fun hasActivePrompt(isRingCurrent: (String) -> Boolean): Boolean {
        val existing = current ?: return false
        if (existing.ringId != null && !isRingCurrent(existing.ringId)) {
            current = null
            return false
        }
        return true
    }

    /**
     * Claims the permission-prompt slot for [candidate] only when no prompt for another live call
     * or ring is currently open. Returns `false` (leaving [current] untouched) if another prompt
     * is already in flight.
     */
    fun tryAcquire(
        candidate: PendingCallPermission,
        isRingCurrent: (String) -> Boolean,
    ): Boolean {
        if (hasActivePrompt(isRingCurrent)) {
            return false
        }
        current = candidate
        return true
    }

    /**
     * Consumes the pending launch when the OS permission dialog returns, returning `null` if the
     * bound ring already ended before the user answered the prompt.
     */
    fun consumeForResult(isRingCurrent: (String) -> Boolean): PendingCallPermission? {
        val pending = current ?: return null
        current = null
        if (pending.ringId != null && !isRingCurrent(pending.ringId)) {
            return null
        }
        return pending
    }

    fun clearIfRingEnded(endedRingId: String) {
        val existing = current ?: return
        if (existing.ringId != null && (endedRingId.isEmpty() || existing.ringId == endedRingId)) {
            current = null
        }
    }

    fun setForTest(candidate: PendingCallPermission?) {
        current = candidate
    }
}
