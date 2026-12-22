package org.kysecurity.messages.core.session

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.storage.StoredAccount

/** High-level session access state owned exclusively by [AccountSessionOwner]. */
enum class AccessState {
    /** Signed out (no live session). */
    NONE,

    /** First sign-in awaiting initial server mode classification; no engine/content open. */
    CLASSIFYING,

    /** Session is live and authorized to open engines, UI, calls, notifications, and exports. */
    ACTIVE,

    /** Re-authentication required; keys and encrypted stores stay sealed on disk; zero content shown. */
    PAUSED,

    /** Confirmed revocation or explicit wipe in progress; blocks content and same-namespace sign-in. */
    WIPING,

    /** Unreadable session or journal file, or an unverified wipe awaiting Retry/recovery. */
    STORAGE_ERROR,
}

/**
 * Immutable, lock-free snapshot of the app's session state and monotonic access epoch.
 *
 * - [sessionId] is persisted with the session and identifies one sign-in across restarts and in
 *   the wipe journal.
 * - [accessEpoch] advances monotonically on pause, sign-out, wipe, account switch, and new
 *   sign-in — NEVER on a token refresh, profile refresh, or `/api/settings` mode notice so active
 *   calls and drafts survive those.
 */
data class SessionSnapshot(
    val sessionId: String? = null,
    val accessEpoch: Long = 0L,
    val account: StoredAccount? = null,
    val access: AccessState = AccessState.NONE,
    val pendingRevocationEndpoint: String? = null,
    val serverModeNotice: Boolean = false,
    val pausePersistPending: Boolean = false,
    val storageErrorReason: String? = null,
    val unverifiedWipeSealedAccount: AccountNamespaceKey? = null,
) {
    val isActive: Boolean
        get() = access == AccessState.ACTIVE && account != null
}

/** Identifies one isolated local store namespace (`origin`, `userId`, `storageNamespace`). */
data class AccountNamespaceKey(
    val origin: String,
    val userId: String,
    val storageNamespace: String,
) {
    companion object {
        fun of(origin: String, userId: String, storageNamespace: String = ""): AccountNamespaceKey =
            AccountNamespaceKey(
                origin = KeyringOriginPolicy.normalizeOrigin(origin),
                userId = userId,
                storageNamespace = storageNamespace.trim(),
            )

        fun of(account: StoredAccount): AccountNamespaceKey =
            of(account.origin, account.userId, account.storageNamespace)
    }
}

/**
 * Single owner of account session state, [SessionSnapshot.sessionId], and
 * [SessionSnapshot.accessEpoch] (same synchronous generation-gate pattern as Vault's
 * `VaultKeyringLifecycleGate`).
 *
 * ### Strict Acyclic Lock Order
 * 1. [transitionMutex] (suspending outer lock): startup journal drain, sign-in commit, confirmed
 *    wipe, sign-out, and storage recovery.
 * 2. [gateLock] (short synchronous monitor): reading/updating [_snapshot] and [accessEpoch] and
 *    detaching live engine references. **NEVER** held across network I/O, disk I/O, Keystore
 *    prompts, or teardown (`engine.close()`, `callManager.close()`, `ringController.onEpochBump()`,
 *    notification cancellation, or attachment export cancellation).
 * 3. Leaf locks (`RingController.lock`, engine caches, `SessionStore`, `WipeJournal`, storage
 *    files): NEVER acquire Level 1 or Level 2; `RingController` reads [snapshot] lock-free.
 */
class AccountSessionOwner {
    /** Level 1 outer suspending lock serializing multi-step lifecycle transitions. */
    val transitionMutex = Mutex()

    /** Level 2 short synchronous monitor protecting snapshot transitions and epoch checks. */
    private val gateLock = Any()

    private val _snapshot = MutableStateFlow(SessionSnapshot())

    /** Immutable, lock-free stream of the current session state and access epoch. */
    val snapshot: StateFlow<SessionSnapshot> = _snapshot.asStateFlow()

    /** Returns `true` iff the session is [AccessState.ACTIVE] in the exact [expectedEpoch]. */
    fun isActive(expectedEpoch: Long): Boolean {
        val current = _snapshot.value
        return current.access == AccessState.ACTIVE &&
            current.accessEpoch == expectedEpoch &&
            current.account != null
    }

    /** Returns `true` iff the active session belongs to `(origin, userId)`. */
    fun isActiveFor(origin: String, userId: String): Boolean {
        val current = _snapshot.value
        val acct = current.account ?: return false
        return current.access == AccessState.ACTIVE &&
            KeyringOriginPolicy.normalizeOrigin(acct.origin) == KeyringOriginPolicy.normalizeOrigin(origin) &&
            acct.userId == userId
    }

    /**
     * Request-epoch fencing rule (Security P2): a `/api/auth/me` or confirmation answer counts
     * for resuming, clearing a revocation marker, or confirming revocation ONLY when the request
     * started in the current [SessionSnapshot.accessEpoch] for the same [SessionSnapshot.sessionId].
     */
    fun isRequestEpochCurrent(sessionId: String, startAccessEpoch: Long): Boolean {
        val current = _snapshot.value
        return current.sessionId == sessionId && current.accessEpoch == startAccessEpoch
    }

    /** Runs [block] under the short Level-2 [gateLock]. Never perform I/O or teardown inside. */
    fun <T> withGate(block: (SessionSnapshot) -> T): T = synchronized(gateLock) {
        block(_snapshot.value)
    }

    /** Publishes a newly signed-in or restored session, advancing [SessionSnapshot.accessEpoch]. */
    fun publishSession(
        account: StoredAccount,
        access: AccessState,
        pausePersistPending: Boolean = false,
    ): SessionSnapshot = synchronized(gateLock) {
        val prev = _snapshot.value
        val next = SessionSnapshot(
            sessionId = account.sessionId.ifBlank { null },
            accessEpoch = prev.accessEpoch + 1L,
            account = account,
            access = access,
            pendingRevocationEndpoint = account.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            serverModeNotice = false,
            pausePersistPending = pausePersistPending,
            storageErrorReason = null,
            unverifiedWipeSealedAccount = prev.unverifiedWipeSealedAccount,
        )
        _snapshot.value = next
        next
    }

    /**
     * Updates account metadata (e.g., refreshed profile or token, or initial classification)
     * WITHOUT bumping [SessionSnapshot.accessEpoch] so active calls and drafts survive intact.
     */
    fun updateAccountInPlace(
        sessionId: String,
        promoteToActiveIfClassifying: Boolean = false,
        transform: (StoredAccount) -> StoredAccount,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        val acct = prev.account ?: return null
        if (prev.sessionId != sessionId) return null
        val updated = transform(acct)
        val nextAccess = if (promoteToActiveIfClassifying && prev.access == AccessState.CLASSIFYING) {
            AccessState.ACTIVE
        } else {
            prev.access
        }
        val next = prev.copy(
            account = updated,
            access = nextAccess,
            pendingRevocationEndpoint = updated.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
        )
        _snapshot.value = next
        next
    }

    /** Sets or clears the non-blocking server-mode notice banner WITHOUT bumping [accessEpoch]. */
    fun setServerModeNotice(sessionId: String, noticed: Boolean): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId || prev.serverModeNotice == noticed) return null
        val next = prev.copy(serverModeNotice = noticed)
        _snapshot.value = next
        next
    }

    /**
     * Marks the session [AccessState.PAUSED], bumping [SessionSnapshot.accessEpoch] so every
     * pre-pause request, engine callback, notification, ring, and attachment export is fenced off.
     *
     * Callers MUST persist the paused [updatedAccount] BEFORE calling this when disk space allows;
     * if disk persistence failed, pass `pausePersistPending = true` so the owner pauses in memory
     * immediately and retries persistence.
     */
    fun publishPaused(
        sessionId: String,
        updatedAccount: StoredAccount,
        pausePersistPending: Boolean = false,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId) return null
        if (prev.access == AccessState.WIPING || prev.access == AccessState.NONE) return null
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            account = updatedAccount,
            access = AccessState.PAUSED,
            pendingRevocationEndpoint = updatedAccount.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            pausePersistPending = pausePersistPending,
        )
        _snapshot.value = next
        next
    }

    /** Clears [SessionSnapshot.pausePersistPending] once a background retry saves the pause durably. */
    fun markPausePersisted(sessionId: String): Boolean = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId || !prev.pausePersistPending) return false
        _snapshot.value = prev.copy(pausePersistPending = false)
        true
    }

    /**
     * Resumes from [AccessState.PAUSED] to [AccessState.ACTIVE] ONLY if the request started in
     * [startAccessEpoch] for [sessionId]. Callers MUST persist [resumedAccount] BEFORE calling.
     */
    fun publishResumedIfCurrent(
        sessionId: String,
        startAccessEpoch: Long,
        resumedAccount: StoredAccount,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId || prev.accessEpoch != startAccessEpoch) return null
        if (prev.access != AccessState.PAUSED) return null
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            account = resumedAccount.copy(reauthRequired = false, pendingRevocationEndpoint = null),
            access = AccessState.ACTIVE,
            pendingRevocationEndpoint = null,
            pausePersistPending = false,
        )
        _snapshot.value = next
        next
    }

    /**
     * Transitions [sessionId] into [AccessState.WIPING] and bumps [SessionSnapshot.accessEpoch].
     * Caller MUST perform all teardown strictly AFTER this returns (outside [gateLock]).
     */
    fun beginWiping(sessionId: String): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId) return null
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            access = AccessState.WIPING,
            pausePersistPending = false,
        )
        _snapshot.value = next
        next
    }

    /**
     * Finishes sign-out or wipe to [AccessState.NONE] ONLY if [sessionId] still matches (or if
     * [sessionId] is null when clearing from an empty/error state), so an older wipe never clears
     * a newer replacement session.
     */
    fun finishToNone(sessionId: String?): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (sessionId != null && prev.sessionId != sessionId) return null
        val next = SessionSnapshot(
            sessionId = null,
            accessEpoch = prev.accessEpoch + 1L,
            account = null,
            access = AccessState.NONE,
            pendingRevocationEndpoint = null,
            serverModeNotice = false,
            pausePersistPending = false,
            storageErrorReason = null,
            unverifiedWipeSealedAccount = prev.unverifiedWipeSealedAccount,
        )
        _snapshot.value = next
        next
    }

    /** Enters [AccessState.STORAGE_ERROR] without deleting any stores. */
    fun publishStorageError(
        reason: String,
        sealedAccount: AccountNamespaceKey? = null,
        onlyIfSessionMatches: String? = null,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (onlyIfSessionMatches != null && prev.sessionId != onlyIfSessionMatches) return null
        val next = SessionSnapshot(
            sessionId = null,
            accessEpoch = prev.accessEpoch + 1L,
            account = null,
            access = AccessState.STORAGE_ERROR,
            pendingRevocationEndpoint = null,
            serverModeNotice = false,
            pausePersistPending = false,
            storageErrorReason = reason,
            unverifiedWipeSealedAccount = sealedAccount ?: prev.unverifiedWipeSealedAccount,
        )
        _snapshot.value = next
        next
    }

    /** Records or clears the account sealed by an unverified wipe without affecting other accounts. */
    fun setUnverifiedWipeSealedAccount(sealedAccount: AccountNamespaceKey?) = synchronized(gateLock) {
        val prev = _snapshot.value
        _snapshot.value = prev.copy(unverifiedWipeSealedAccount = sealedAccount)
    }
}
