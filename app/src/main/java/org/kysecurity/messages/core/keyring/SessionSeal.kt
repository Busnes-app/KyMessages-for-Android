package org.kysecurity.messages.core.keyring

/**
 * The protective reason a session is being sealed before changing live state.
 */
enum class SealIntent {
    PAUSE,
    SIGNING_OUT,
    DENIED_ORIGIN,
    WIPE,
}

/**
 * Non-ignorable outcome of [SessionSeal.sealBeforeChange].
 *
 * Every pause, sign-out, origin denial, and wipe goes through [SessionSeal.sealBeforeChange]
 * BEFORE mutating live state and MUST branch on this sealed result.
 */
sealed interface SealOutcome {
    /**
     * Primary durable store (`SessionStore`, `WipeJournal`, or verified session removal) succeeded.
     * [fallbackMarkerLeft] is `true` if clearing an earlier fallback marker failed; callers must
     * keep retry/startup cleanup armed so the leftover marker is cleared on the next recovery.
     */
    data class SealedPrimary(val fallbackMarkerLeft: Boolean = false) : SealOutcome

    /** Primary disk write failed, but the tiny SharedPreferences fallback marker committed durably. */
    data object SealedFallback : SealOutcome

    /**
     * Both disk writes failed; the Android Keystore key for `SessionStore` was deleted so an
     * offline restart can never decrypt or reopen the old active session.
     */
    data object SealedByKeyDestruction : SealOutcome

    /**
     * Every durable seal path failed; callers must keep access sealed in `STORAGE_ERROR` and
     * never return to an active or idle state that drops the pending cleanup.
     */
    data object Failed : SealOutcome

    /** True iff an offline restart is guaranteed never to reopen the old active session. */
    val blocksRestartReopen: Boolean
        get() = this !is Failed
}

/**
 * Single protective barrier that every pause, sign-out, origin denial, and wipe goes through
 * BEFORE changing live state.
 *
 * Durability escalation order:
 * 1. [persistPrimary] — `SessionStore` save, `WipeJournal` commit, or verified session removal.
 * 2. [persistFallbackMarker] — tiny SharedPreferences `commit()` checked on startup before any
 *    session can be opened.
 * 3. [destroySessionKey] — disk-free Android Keystore key deletion for `SessionStore` so the old
 *    sealed session file can never be decrypted after a restart.
 */
object SessionSeal {
    fun sealBeforeChange(
        intent: SealIntent,
        persistPrimary: () -> Boolean,
        clearFallbackMarker: () -> Boolean = { true },
        persistFallbackMarker: () -> Boolean,
        destroySessionKey: () -> Boolean,
    ): SealOutcome {
        val primaryOk = runCatching { persistPrimary() }.getOrDefault(false)
        if (primaryOk) {
            val markerCleared = runCatching { clearFallbackMarker() }.getOrDefault(false)
            return SealOutcome.SealedPrimary(fallbackMarkerLeft = !markerCleared)
        }
        val fallbackOk = runCatching { persistFallbackMarker() }.getOrDefault(false)
        if (fallbackOk) {
            return SealOutcome.SealedFallback
        }
        val keyDestroyed = runCatching { destroySessionKey() }.getOrDefault(false)
        if (keyDestroyed) {
            return SealOutcome.SealedByKeyDestruction
        }
        return SealOutcome.Failed
    }
}
