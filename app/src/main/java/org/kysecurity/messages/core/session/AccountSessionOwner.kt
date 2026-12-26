package org.kysecurity.messages.core.session

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.storage.StoredAccount

/** High-level session access state owned exclusively by [AccountSessionOwner]. */
enum class AccessState {
    /** Signed out (no live session). */
    NONE,

    /** First sign-in awaiting initial server mode classification (or hosted unlock); no engine/content open. */
    CLASSIFYING,

    /** Session is live and authorized to open engines, UI, calls, notifications, and exports. */
    ACTIVE,

    /** Re-authentication required; keys and encrypted stores stay sealed on disk; zero content shown. */
    PAUSED,

    /**
     * Explicit user sign-out in progress (**one-way**): access blocked, zero content shown.
     * Cannot transition back to [ACTIVE], [PAUSED], or [CLASSIFYING] via `/api/auth/me`, refresh,
     * `/api/settings`, restart, or race. Ends only when server logout is confirmed or durably
     * queued AND the local session file is durably deleted.
     */
    SIGNING_OUT,

    /** Confirmed revocation or explicit wipe in progress; blocks content and same-namespace sign-in. */
    WIPING,

    /** Unreadable session or journal file, or an unverified wipe awaiting Retry/recovery. */
    STORAGE_ERROR,
}

/**
 * Single authoritative transition table for [AccessState] and [SavedSessionState].
 * Every state transition in [AccountSessionOwner] validates against this table.
 */
object SessionStateTransitions {
    private val ALLOWED_ACCESS_TRANSITIONS: Map<AccessState, Set<AccessState>> = mapOf(
        AccessState.NONE to setOf(
            AccessState.NONE,
            AccessState.CLASSIFYING,
            AccessState.ACTIVE,
            AccessState.PAUSED,
            AccessState.SIGNING_OUT,
            AccessState.STORAGE_ERROR,
        ),
        AccessState.CLASSIFYING to setOf(
            AccessState.CLASSIFYING,
            AccessState.ACTIVE,
            AccessState.PAUSED,
            AccessState.SIGNING_OUT,
            AccessState.WIPING,
            AccessState.NONE,
            AccessState.STORAGE_ERROR,
        ),
        AccessState.ACTIVE to setOf(
            AccessState.ACTIVE,
            AccessState.CLASSIFYING, // hosted relock / replacement sign-in
            AccessState.PAUSED,
            AccessState.SIGNING_OUT,
            AccessState.WIPING,
            AccessState.NONE,
            AccessState.STORAGE_ERROR,
        ),
        AccessState.PAUSED to setOf(
            AccessState.PAUSED,
            AccessState.ACTIVE, // same-user current-epoch resume (and 2nd endpoint valid if marker existed)
            AccessState.CLASSIFYING, // hosted re-unlock / replacement sign-in
            AccessState.SIGNING_OUT,
            AccessState.WIPING,
            AccessState.NONE,
            AccessState.STORAGE_ERROR,
        ),
        // One-way: SIGNING_OUT can NEVER return to ACTIVE, PAUSED, or CLASSIFYING!
        AccessState.SIGNING_OUT to setOf(
            AccessState.SIGNING_OUT,
            AccessState.WIPING,
            AccessState.NONE,
            AccessState.STORAGE_ERROR,
        ),
        AccessState.WIPING to setOf(
            AccessState.WIPING,
            AccessState.NONE,
            AccessState.STORAGE_ERROR,
        ),
        AccessState.STORAGE_ERROR to setOf(
            AccessState.STORAGE_ERROR,
            AccessState.NONE, // ONLY on confirmed Empty reload or explicit set-aside recovery
            AccessState.CLASSIFYING,
            AccessState.ACTIVE,
            AccessState.PAUSED,
            AccessState.SIGNING_OUT,
        ),
    )

    /** Returns `true` iff transitioning from [from] to [to] for the same live session is allowed. */
    fun isAllowedAccessTransition(from: AccessState, to: AccessState): Boolean =
        to in ALLOWED_ACCESS_TRANSITIONS[from].orEmpty()

    /** Returns `true` iff transitioning persisted [SavedSessionState] from [from] to [to] is allowed. */
    fun isAllowedSavedTransition(from: SavedSessionState, to: SavedSessionState): Boolean = when (from) {
        SavedSessionState.ACTIVE -> true
        SavedSessionState.PAUSED -> true
        SavedSessionState.SIGNING_OUT -> to == SavedSessionState.SIGNING_OUT
    }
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
    val signingOutPersistPending: Boolean = false,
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
 * 2. `SignInController.sessionPersistenceLock`: serializes `(sessionId, accessEpoch)` verification,
 *    `SessionStore` writes, and [AccountSessionOwner] publication. Never held across network I/O
 *    or teardown.
 * 3. [gateLock] (short synchronous monitor): reading/updating [_snapshot] and [accessEpoch] and
 *    detaching live engine references. **NEVER** held across network I/O, disk I/O, Keystore
 *    prompts, or teardown (`engine.close()`, `callManager.close()`, `ringController.onEpochBump()`,
 *    notification cancellation, or attachment export cancellation).
 * 4. Leaf locks (`RingController.lock`, engine caches, `SessionStore`, `WipeJournal`, storage
 *    files): NEVER acquire Levels 1–3; `RingController` reads [snapshot] lock-free.
 */
class AccountSessionOwner {
    /** Level 1 outer suspending lock serializing multi-step lifecycle transitions. */
    val transitionMutex = Mutex()

    /** Level 2 synchronous persistence lock serializing session writes, clears, and journal wipes. */
    val persistenceLock = Any()

    /** Level 3 short synchronous monitor protecting snapshot transitions and epoch checks. */
    private val gateLock = Any()

    /**
     * Sign-outs of which nothing could be written: neither the session file, nor a marker, nor the
     * Keystore key deletion. Kept here because recovery replaces the controller and the lifecycle.
     *
     * Limit: it lasts as long as the process. If that ends before any of the three succeeds, nothing
     * on the device knows about the sign-out, and the saved session opens again.
     */
    private val pendingSignOuts = java.util.concurrent.ConcurrentHashMap<String, java.util.Optional<StoredAccount>>()

    /** [account]: the ordinary session to end; the keyring lifecycle keeps a hosted one itself. */
    fun recordPendingSignOut(sessionId: String, account: StoredAccount? = null) {
        if (sessionId.isBlank()) return
        pendingSignOuts[sessionId] = java.util.Optional.ofNullable(account)
        forgetUnsavedPause(sessionId) // a sign-out counts more, and nothing may be saved over it
    }

    fun isSignOutPending(sessionId: String): Boolean = pendingSignOuts.containsKey(sessionId)

    /** The ordinary session whose sign-out is not on disk yet. Its server logout is still owed. */
    fun pendingSignOutAccount(): StoredAccount? = pendingSignOuts.values.firstNotNullOfOrNull { it.orElse(null) }

    fun hasPendingSignOut(): Boolean = pendingSignOuts.isNotEmpty()

    /** A sign-out has begun and is not finished yet: no new session may be saved over it. */
    fun hasUnfinishedSignOut(): Boolean =
        hasPendingSignOut() || snapshot.value.access == AccessState.SIGNING_OUT

    /**
     * This start could not open the saved session, or the list of removals that says whether it may be
     * opened. Kept from that one read, whatever a later one says: only [StartupSessionLoader] clears it,
     * once the session was opened, is gone, or was set aside because the person asked to sign in again.
     */
    @Volatile
    var savedSessionUnread: Boolean = false
        internal set

    /** "Remove from this phone" was asked for and isn't finished: it would take a new session with it. */
    @Volatile
    var removalUnfinished: Boolean = false
        internal set

    /** Why no new session may be saved now, or null: it would replace one that is not dealt with yet. */
    fun newSessionRefusal(): String? = when {
        hasUnfinishedSignOut() -> KeyringLifecycle.SIGN_OUT_PENDING_REASON
        removalUnfinished -> StartupSessionLoader.REMOVAL_UNFINISHED_REASON
        savedSessionUnread -> StartupSessionLoader.SESSION_UNREADABLE_REASON
        else -> null
    }

    /** The sign-out of [sessionId] is on disk now, or done. Null: no session is saved any more. */
    fun clearPendingSignOut(sessionId: String?) {
        if (sessionId == null) {
            pendingSignOuts.clear()
            unsavedPauses.clear()
            unsavedDenials.clear()
        } else {
            pendingSignOuts.remove(sessionId)
            forgetUnsavedPause(sessionId)
        }
    }

    /**
     * Pauses that are not in the session file yet, by session ID, with the revocation still to be confirmed.
     * Recovery restores such a session only as paused. Lasts as long as the process, like [pendingSignOuts].
     */
    private val unsavedPauses = java.util.concurrent.ConcurrentHashMap<String, StoredAccount>()

    fun keepUnsavedPause(account: StoredAccount) {
        if (account.sessionId.isNotBlank() && !isSignOutPending(account.sessionId)) unsavedPauses[account.sessionId] = account
    }

    fun unsavedPause(sessionId: String): StoredAccount? = unsavedPauses[sessionId]

    fun unsavedPauses(): List<StoredAccount> = unsavedPauses.values.toList()

    /** The pause is saved, the server confirmed the same person, or the session is gone. */
    fun forgetUnsavedPause(sessionId: String) {
        unsavedPauses.remove(sessionId)
    }

    /** Sessions of a server this app may not use that could be neither deleted nor marked. */
    private val unsavedDenials = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    fun keepUnsavedDenial(sessionId: String) {
        if (sessionId.isNotBlank()) unsavedDenials += sessionId
    }

    fun isDenialUnsaved(sessionId: String): Boolean = sessionId in unsavedDenials

    fun forgetUnsavedDenial(sessionId: String) {
        unsavedDenials -= sessionId
    }

    /**
     * Confirmed removals of which nothing could be written and that are not finished yet, by session ID.
     * The next recovery, unlock or sign-in to the same account works them off.
     */
    private val unrecordedWipes = java.util.concurrent.ConcurrentHashMap<String, WipeJournalEntry>()

    fun keepUnrecordedWipe(entry: WipeJournalEntry) {
        if (entry.sessionId.isNotBlank()) unrecordedWipes[entry.sessionId] = entry.copy(confirmed = true)
    }

    fun unrecordedWipes(): List<WipeJournalEntry> = unrecordedWipes.values.toList()

    /** That removal is on disk now, or done. */
    fun forgetUnrecordedWipe(sessionId: String) {
        unrecordedWipes.remove(sessionId)
    }

    private val _snapshot = MutableStateFlow(SessionSnapshot())

    /** Immutable, lock-free stream of the current session state and access epoch. */
    val snapshot: StateFlow<SessionSnapshot> = _snapshot.asStateFlow()

    /**
     * Whether the server's confirmation of the hosted session still counts, read from the phone's
     * clock on each call. Must take no lock.
     */
    @Volatile
    var hostedConfirmed: () -> Boolean = { true }

    /**
     * The state right now, for every check that opens something. [snapshot] can lag behind the
     * 24-hour limit, because no timer runs while the phone sleeps.
     */
    fun current(): SessionSnapshot {
        val snap = _snapshot.value
        val expired = snap.isActive && snap.account?.hostedKeyring == true && !hostedConfirmed()
        return if (expired) snap.copy(access = AccessState.CLASSIFYING) else snap
    }

    /** Returns `true` iff the session is [AccessState.ACTIVE] in the exact [expectedEpoch]. */
    fun isActive(expectedEpoch: Long): Boolean {
        val current = current()
        return current.access == AccessState.ACTIVE &&
            current.accessEpoch == expectedEpoch &&
            current.account != null
    }

    /** Returns `true` iff the active session belongs to `(origin, userId)`. */
    fun isActiveFor(origin: String, userId: String): Boolean {
        val current = current()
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

    /** Runs [block] under the short [gateLock]. Never perform I/O or teardown inside. */
    fun <T> withGate(block: (SessionSnapshot) -> T): T = synchronized(gateLock) {
        block(_snapshot.value)
    }

    /**
     * Publishes a newly signed-in or restored session, advancing [SessionSnapshot.accessEpoch].
     * Never allows a session that is already in [AccessState.SIGNING_OUT] to transition back to
     * [AccessState.ACTIVE], [AccessState.PAUSED], or [AccessState.CLASSIFYING].
     */
    fun publishSession(
        account: StoredAccount,
        access: AccessState,
        pausePersistPending: Boolean = false,
        signingOutPersistPending: Boolean = false,
    ): SessionSnapshot = synchronized(gateLock) {
        val prev = _snapshot.value
        val nextSessionId = account.sessionId.ifBlank { null }
        val effectiveAccess = if (account.sessionState == SavedSessionState.SIGNING_OUT) {
            AccessState.SIGNING_OUT
        } else {
            access
        }
        // If the same session is already SIGNING_OUT, never allow downgrading back out of SIGNING_OUT.
        if (prev.access == AccessState.SIGNING_OUT &&
            prev.sessionId != null &&
            prev.sessionId == nextSessionId &&
            !SessionStateTransitions.isAllowedAccessTransition(prev.access, effectiveAccess)
        ) {
            return@synchronized prev
        }
        val next = SessionSnapshot(
            sessionId = nextSessionId,
            accessEpoch = prev.accessEpoch + 1L,
            account = account,
            access = effectiveAccess,
            pendingRevocationEndpoint = account.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            serverModeNotice = false,
            pausePersistPending = pausePersistPending && effectiveAccess == AccessState.PAUSED,
            signingOutPersistPending = signingOutPersistPending && effectiveAccess == AccessState.SIGNING_OUT,
            storageErrorReason = null,
            unverifiedWipeSealedAccount = prev.unverifiedWipeSealedAccount,
        )
        _snapshot.value = next
        next
    }

    /**
     * Updates account metadata (e.g., refreshed profile or token, or initial classification)
     * WITHOUT bumping [SessionSnapshot.accessEpoch] so active calls and drafts survive intact.
     * Refuses any update while in [AccessState.SIGNING_OUT], [AccessState.WIPING], or [AccessState.NONE].
     */
    fun updateAccountInPlace(
        sessionId: String,
        promoteToActiveIfClassifying: Boolean = false,
        transform: (StoredAccount) -> StoredAccount,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        val acct = prev.account ?: return null
        if (prev.sessionId != sessionId) return null
        if (prev.access == AccessState.SIGNING_OUT ||
            prev.access == AccessState.WIPING ||
            prev.access == AccessState.NONE ||
            prev.access == AccessState.STORAGE_ERROR ||
            acct.sessionState == SavedSessionState.SIGNING_OUT
        ) {
            return null
        }
        val updated = transform(acct)
        if (!SessionStateTransitions.isAllowedSavedTransition(acct.sessionState, updated.sessionState)) {
            return null
        }
        val nextAccess = if (promoteToActiveIfClassifying &&
            prev.access == AccessState.CLASSIFYING &&
            updated.sessionState == SavedSessionState.ACTIVE
        ) {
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
        if (prev.access == AccessState.SIGNING_OUT || prev.access == AccessState.WIPING) return null
        val next = prev.copy(serverModeNotice = noticed)
        _snapshot.value = next
        next
    }

    /**
     * Marks the session [AccessState.PAUSED], bumping [SessionSnapshot.accessEpoch] so every
     * pre-pause request, engine callback, notification, ring, and attachment export is fenced off.
     * Refuses if the session is already [AccessState.SIGNING_OUT], [AccessState.WIPING], or [AccessState.NONE].
     */
    fun publishPaused(
        sessionId: String,
        updatedAccount: StoredAccount,
        pausePersistPending: Boolean = false,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId) return null
        if (!SessionStateTransitions.isAllowedAccessTransition(prev.access, AccessState.PAUSED)) return null
        if (prev.account?.sessionState == SavedSessionState.SIGNING_OUT) return null
        val pausedAccount = updatedAccount.copy(
            sessionState = SavedSessionState.PAUSED,
            reauthRequired = true,
        )
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            account = pausedAccount,
            access = AccessState.PAUSED,
            pendingRevocationEndpoint = pausedAccount.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            pausePersistPending = pausePersistPending,
        )
        _snapshot.value = next
        next
    }

    /**
     * One-way transition into [AccessState.SIGNING_OUT], bumping [SessionSnapshot.accessEpoch].
     * Once entered, no `/api/auth/me`, refresh, settings answer, or restart can return this session
     * to [AccessState.ACTIVE] or [AccessState.PAUSED].
     */
    fun publishSigningOut(
        sessionId: String,
        updatedAccount: StoredAccount,
        signingOutPersistPending: Boolean = false,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId) return null
        if (!SessionStateTransitions.isAllowedAccessTransition(prev.access, AccessState.SIGNING_OUT)) return null
        val signingOutAccount = updatedAccount.copy(
            sessionState = SavedSessionState.SIGNING_OUT,
            reauthRequired = true,
        )
        val nextEpoch = if (prev.access == AccessState.SIGNING_OUT) prev.accessEpoch else prev.accessEpoch + 1L
        val next = prev.copy(
            accessEpoch = nextEpoch,
            account = signingOutAccount,
            access = AccessState.SIGNING_OUT,
            pendingRevocationEndpoint = signingOutAccount.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            pausePersistPending = false,
            signingOutPersistPending = signingOutPersistPending,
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

    /** Clears [SessionSnapshot.signingOutPersistPending] once a background retry saves `signing_out`. */
    fun markSigningOutPersisted(sessionId: String): Boolean = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId || !prev.signingOutPersistPending) return false
        _snapshot.value = prev.copy(signingOutPersistPending = false)
        true
    }

    /**
     * Resumes from [AccessState.PAUSED] to [AccessState.ACTIVE] ONLY if the request started in
     * [startAccessEpoch] for [sessionId]. Never resumes from [AccessState.SIGNING_OUT].
     */
    fun publishResumedIfCurrent(
        sessionId: String,
        startAccessEpoch: Long,
        resumedAccount: StoredAccount,
    ): SessionSnapshot? = synchronized(gateLock) {
        val prev = _snapshot.value
        if (prev.sessionId != sessionId || prev.accessEpoch != startAccessEpoch) return null
        if (prev.access != AccessState.PAUSED) return null
        if (prev.account?.sessionState == SavedSessionState.SIGNING_OUT) return null
        val activeAccount = resumedAccount.copy(
            sessionState = SavedSessionState.ACTIVE,
            pauseReason = null,
            reauthRequired = false,
            pendingRevocationEndpoint = null,
        )
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            account = activeAccount,
            access = AccessState.ACTIVE,
            pendingRevocationEndpoint = null,
            pausePersistPending = false,
            signingOutPersistPending = false,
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
        if (!SessionStateTransitions.isAllowedAccessTransition(prev.access, AccessState.WIPING)) return null
        val next = prev.copy(
            accessEpoch = prev.accessEpoch + 1L,
            access = AccessState.WIPING,
            pausePersistPending = false,
            signingOutPersistPending = false,
        )
        _snapshot.value = next
        next
    }

    /**
     * Finishes sign-out, wipe, or confirmed-empty recovery to [AccessState.NONE] ONLY if
     * [sessionId] still matches (or if [sessionId] is null when clearing from an empty/error state),
     * so an older wipe never clears a newer replacement session.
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
            signingOutPersistPending = false,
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
            signingOutPersistPending = false,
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
