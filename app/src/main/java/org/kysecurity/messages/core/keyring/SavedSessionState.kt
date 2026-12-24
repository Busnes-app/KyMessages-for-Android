package org.kysecurity.messages.core.keyring

/**
 * Single persisted session lifecycle state stored in `SessionStore` under `"sessionState"`.
 *
 * Transition rules (enforced centrally in `AccountSessionOwner`, `SignInController`, and
 * `KeyringLifecycle`):
 * - [ACTIVE] → [PAUSED] on a definite session-level auth rejection (`Pause` or 1st `Revoked`).
 * - [ACTIVE] / [PAUSED] → [SIGNING_OUT] on explicit user sign-out (**one-way**).
 * - [PAUSED] → [ACTIVE] only on a current-epoch valid `/api/auth/me` for the exact same user
 *   (and when a revocation marker is present, only after the second distinct endpoint also confirms
 *   the session is valid).
 * - [SIGNING_OUT] has **NO** transition back to [ACTIVE] or [PAUSED] — not through `/api/auth/me`,
 *   profile refresh, `/api/settings`, restart, or a concurrent race. It ends only when the server
 *   logout is confirmed or durably queued AND the local session file is durably removed.
 */
enum class SavedSessionState(val wireValue: String) {
    ACTIVE("active"),
    PAUSED("paused"),
    SIGNING_OUT("signing_out"),
    ;

    companion object {
        fun fromWireValue(raw: String?): SavedSessionState? = when (raw?.trim()?.lowercase()) {
            "active" -> ACTIVE
            "paused" -> PAUSED
            "signing_out" -> SIGNING_OUT
            else -> null
        }
    }
}
