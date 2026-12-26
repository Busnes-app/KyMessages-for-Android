package org.kysecurity.messages.core.ring

/** Pending call/ring awaiting an OS microphone/camera permission prompt. */
data class PendingCallPermission(
    val roomId: String,
    val video: Boolean,
    val ringId: String?,
    val cancelled: Boolean = false,
    /** Whose call it is. The answer never starts one for another account. */
    val account: String? = null,
    /** Hide IP was on in the call this one goes on with. */
    val protectIp: Boolean = false,
)

/**
 * Single-slot guard binding an open microphone/camera permission prompt to the exact call or
 * incoming ring that launched it.
 *
 * Once a permission dialog has been launched, the slot remains occupied until the OS permission
 * callback arrives ([consumeForResult]) or launching the dialog fails ([releaseOnLaunchFailure]).
 * If the bound ring ends while the dialog is still open, the entry is marked [PendingCallPermission.cancelled]
 * rather than cleared, preventing a second ring from claiming the slot and receiving the first
 * dialog's result.
 */
class CallPermissionSlot {
    var current: PendingCallPermission? = null
        private set

    fun restore(saved: PendingCallPermission?, isRingCurrent: (String) -> Boolean) {
        if (saved == null) {
            current = null
            return
        }
        val ended = saved.cancelled || (saved.ringId != null && !isRingCurrent(saved.ringId))
        current = if (ended) saved.copy(cancelled = true) else saved
    }

    /**
     * Returns `true` whenever a permission prompt is in flight — including after its bound ring
     * has ended — until the OS callback arrives or launch fails.
     */
    fun hasActivePrompt(): Boolean = current != null

    /**
     * Claims the permission-prompt slot for [candidate] only when no permission dialog is
     * currently open. Returns `false` (leaving [current] untouched) if a prompt is already in
     * flight.
     */
    fun tryAcquire(candidate: PendingCallPermission): Boolean {
        if (current != null) {
            return false
        }
        current = candidate
        return true
    }

    /**
     * Releases the slot immediately when launching the permission dialog throws or no dialog was
     * shown, so the slot cannot stay occupied without a pending OS callback.
     */
    fun releaseOnLaunchFailure() {
        current = null
    }

    /**
     * Consumes the pending entry when the OS permission dialog returns, freeing the slot and
     * returning `null` if the bound ring was already marked cancelled or is no longer current.
     */
    fun consumeForResult(isRingCurrent: (String) -> Boolean): PendingCallPermission? {
        val pending = current ?: return null
        current = null
        if (pending.cancelled) {
            return null
        }
        if (pending.ringId != null && !isRingCurrent(pending.ringId)) {
            return null
        }
        return pending
    }

    /**
     * Marks the in-flight entry cancelled if it belongs to [endedRingId] (or any ring when
     * [endedRingId] is blank, such as sign-out). Keeps the slot occupied until the open dialog's
     * callback arrives.
     */
    fun markRingEnded(endedRingId: String) {
        val existing = current ?: return
        if (existing.ringId != null && (endedRingId.isEmpty() || existing.ringId == endedRingId)) {
            current = existing.copy(cancelled = true)
        }
    }

    fun setForTest(candidate: PendingCallPermission?) {
        current = candidate
    }
}
