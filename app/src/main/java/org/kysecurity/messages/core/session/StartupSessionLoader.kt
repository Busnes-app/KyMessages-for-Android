package org.kysecurity.messages.core.session

import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.storage.SessionLoadResult
import org.kysecurity.messages.storage.StoredAccount

/**
 * Typed result of loading the startup session after draining [WipeJournal].
 *
 * Replaces nullable `StoredAccount?` so a locked Keystore, corrupt session/journal, unverified
 * wipe, or build-rejected session (e.g., production session on a staging build) can NEVER be
 * mistaken for an absent session (`Empty`).
 */
sealed interface StartupAccountLoadResult {
    /** Journal drained cleanly AND the session file is genuinely absent. */
    data object Empty : StartupAccountLoadResult

    /** Journal drained cleanly AND the saved session loaded and is restorable in this build. */
    data class Restored(val account: StoredAccount) : StartupAccountLoadResult

    /** A valid session file exists on disk, but is rejected for this build (e.g., prod session in staging). */
    data class RejectedForBuild(val reason: String) : StartupAccountLoadResult

    /** The wipe journal file on disk is unreadable. */
    data class JournalUnreadable(val reason: String) : StartupAccountLoadResult

    /** The session file exists on disk but cannot be read or decrypted (e.g., Keystore locked). */
    data class SessionUnreadable(val reason: String) : StartupAccountLoadResult

    /** A committed wipe for the loaded account's namespace could not be verified or removed. */
    data class UnverifiedWipe(
        val reason: String,
        val sealedAccount: AccountNamespaceKey,
    ) : StartupAccountLoadResult

    /** A legacy session file could not durably save its newly minted session ID; stays sealed until retry succeeds. */
    data class MigrationSaveFailed(
        val reason: String,
        val sealedAccount: AccountNamespaceKey,
    ) : StartupAccountLoadResult
}

/**
 * Pure, testable coordinator for startup journal drain, session loading, and storage-error retry.
 *
 * Invariant: [AccountSessionOwner.finishToNone] is called ONLY when the reload genuinely returns
 * [StartupAccountLoadResult.Empty] — never when the Keystore is locked, the session or journal is
 * unreadable, a wipe is unverified, or a saved session belongs to another build environment.
 */
object StartupSessionLoader {
    const val JOURNAL_UNREADABLE_REASON =
        "Could not read local cleanup journal. Tap Retry or Sign in again."
    const val SESSION_UNREADABLE_REASON =
        "Could not read saved session. Unlock your device and tap Retry, or Sign in again."
    const val UNVERIFIED_WIPE_REASON =
        "Could not verify local data cleanup. Unlock your device and tap Retry."
    const val SESSION_MIGRATION_FAILED_REASON =
        "Could not save migrated session ID to storage. Free space or unlock your device and tap Retry."
    const val REMOVAL_UNFINISHED_REASON =
        "Not all of this app's data is deleted yet. Unlock your device and tap Retry."
    const val REMOVAL_NOT_SAVED_REASON =
        "Nothing was deleted, because the removal could not be saved. Free some space, then try again."
    const val REJECTED_FOR_BUILD_REASON =
        "A session for another server environment is saved on this device and cannot be opened in this build."

    /**
     * Deletes the saved session file only if it matches [sessionId], and invokes [onMatchedCleared]
     * ONLY after matching deletion succeeds (or when [sessionId] matches the live session while the
     * file is already absent). A stale [sessionId] belonging to another session never triggers
     * runtime teardown or draft clearing for the live signed-in account.
     */
    fun clearSessionIfMatchesGuarded(
        sessionId: String,
        peekStoredSession: () -> SessionLoadResult,
        liveSessionId: () -> String?,
        clearFileIfMatches: (String) -> Boolean,
        onMatchedCleared: (StoredAccount?) -> Unit,
    ): Boolean {
        val peeked = peekStoredSession()
        val fileAccount = (peeked as? SessionLoadResult.Loaded)?.account
        val fileMatched = fileAccount?.sessionId == sessionId
        val liveMatched = liveSessionId() == sessionId
        val cleared = clearFileIfMatches(sessionId)
        if (cleared && (fileMatched || liveMatched)) {
            onMatchedCleared(fileAccount)
        }
        return cleared
    }

    /** Drains a pending vault-only wipe; returns `true` iff none was pending or wipe + marker clear both succeeded. */
    fun drainPendingVaultWipe(
        isVaultWipePending: () -> Boolean,
        wipeHostedVaultVerified: () -> Boolean,
        clearVaultWipePending: () -> Boolean,
    ): Boolean {
        if (!isVaultWipePending()) return true
        val vaultCleared = runCatching { wipeHostedVaultVerified() }.getOrDefault(false)
        return vaultCleared && runCatching { clearVaultWipePending() }.getOrDefault(false)
    }

    fun loadAfterJournalDrain(
        sessionOwner: AccountSessionOwner,
        wipeJournal: WipeJournal,
        clearSessionIfMatches: (String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck,
        loadSessionResult: () -> SessionLoadResult,
        restorableForBuild: (StoredAccount) -> StoredAccount?,
        isPausePersistPending: (String) -> Boolean,
        isSigningOutPersistPending: (String) -> Boolean,
        clearPausePersistPending: (String) -> Boolean = { true },
        clearSigningOutPersistPending: (String) -> Boolean = { true },
        isDeniedPersistPending: (String) -> Boolean = { false },
        clearDeniedPersistPending: (String) -> Boolean = { true },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (String) -> Boolean = { true },
        isVaultWipePending: () -> Boolean = { false },
        wipeHostedVaultVerified: () -> Boolean = { true },
        clearVaultWipePending: () -> Boolean = { true },
        finishRemoval: () -> Boolean = { true },
    ): StartupAccountLoadResult {
        // First of all: a recorded removal also takes the journal and the session read below.
        val removed = synchronized(sessionOwner.persistenceLock) {
            finishRemoval().also { sessionOwner.removalUnfinished = !it }
        }
        if (!removed) {
            val everyone = AccountNamespaceKey.of("", "", "")
            sessionOwner.publishStorageError(reason = REMOVAL_UNFINISHED_REASON, sealedAccount = everyone)
            return StartupAccountLoadResult.UnverifiedWipe(REMOVAL_UNFINISHED_REASON, everyone)
        }
        val drain = WipeJournalExecutor.drainOnStartup(
            journal = wipeJournal,
            clearSessionIfMatches = clearSessionIfMatches,
            wipeStoresVerified = wipeStoresVerified,
            inspectStoredSession = inspectStoredSession,
            loadFallbackPendingWipes = { loadFallbackPendingWipes() + sessionOwner.unrecordedWipes() },
            clearFallbackPendingWipe = { sid ->
                clearFallbackPendingWipe(sid).also { if (it) sessionOwner.forgetUnrecordedWipe(sid) }
            },
            persistenceLock = sessionOwner.persistenceLock,
        )
        if (drain is WipeDrainResult.JournalUnreadable) {
            sessionOwner.savedSessionUnread = true
            sessionOwner.publishStorageError(
                reason = JOURNAL_UNREADABLE_REASON,
                sealedAccount = null,
            )
            return StartupAccountLoadResult.JournalUnreadable(JOURNAL_UNREADABLE_REASON)
        }
        val remaining = (drain as WipeDrainResult.Completed).remainingCommitted
        sessionOwner.setUnverifiedWipeSealedAccount(remaining.firstOrNull()?.namespaceKey)

        if (!drainPendingVaultWipe(isVaultWipePending, wipeHostedVaultVerified, clearVaultWipePending)) {
            val sealedNs = sessionOwner.snapshot.value.unverifiedWipeSealedAccount
                ?: AccountNamespaceKey.of("", "", "")
            sessionOwner.publishStorageError(
                reason = UNVERIFIED_WIPE_REASON,
                sealedAccount = sealedNs,
            )
            return StartupAccountLoadResult.UnverifiedWipe(UNVERIFIED_WIPE_REASON, sealedNs)
        }

        return when (val loaded = loadSessionResult()) {
            SessionLoadResult.Empty -> StartupAccountLoadResult.Empty
            is SessionLoadResult.Unreadable -> {
                sessionOwner.savedSessionUnread = true
                sessionOwner.publishStorageError(
                    reason = SESSION_UNREADABLE_REASON,
                    sealedAccount = null,
                )
                StartupAccountLoadResult.SessionUnreadable(SESSION_UNREADABLE_REASON)
            }
            is SessionLoadResult.Loaded -> {
                val restorable = restorableForBuild(loaded.account)
                if (restorable == null) {
                    return StartupAccountLoadResult.RejectedForBuild(REJECTED_FOR_BUILD_REASON)
                }
                val nsKey = AccountNamespaceKey.of(restorable)
                if (remaining.any { it.namespaceKey == nsKey }) {
                    sessionOwner.publishStorageError(
                        reason = UNVERIFIED_WIPE_REASON,
                        sealedAccount = nsKey,
                    )
                    return StartupAccountLoadResult.UnverifiedWipe(UNVERIFIED_WIPE_REASON, nsKey)
                }
                // Never publish an account whose minted session ID failed to persist durably on disk.
                if (!loaded.persisted || restorable.sessionId.isBlank()) {
                    sessionOwner.publishStorageError(
                        reason = SESSION_MIGRATION_FAILED_REASON,
                        sealedAccount = nsKey,
                    )
                    return StartupAccountLoadResult.MigrationSaveFailed(SESSION_MIGRATION_FAILED_REASON, nsKey)
                }
                if (isDeniedPersistPending(restorable.sessionId) || sessionOwner.isDenialUnsaved(restorable.sessionId)) {
                    val cleared = runCatching { clearSessionIfMatches(restorable.sessionId) }.getOrDefault(false)
                    val markerCleared = if (cleared) clearDeniedPersistPending(restorable.sessionId) else false
                    if (cleared && markerCleared) {
                        return StartupAccountLoadResult.Empty
                    }
                    sessionOwner.publishStorageError(
                        reason = UNVERIFIED_WIPE_REASON,
                        sealedAccount = nsKey,
                    )
                    return StartupAccountLoadResult.UnverifiedWipe(UNVERIFIED_WIPE_REASON, nsKey)
                }
                // Clear any leftover redundant fallback markers once the primary SessionStore file
                // already durably records the protective state.
                val signingOutMarkerPresent = isSigningOutPersistPending(restorable.sessionId) ||
                    sessionOwner.isSignOutPending(restorable.sessionId)
                if (restorable.sessionState == SavedSessionState.SIGNING_OUT && signingOutMarkerPresent) {
                    val clearedRedundant = clearSigningOutPersistPending(restorable.sessionId)
                    if (!clearedRedundant) {
                        // Safe: session restores as SIGNING_OUT and retries clearing the marker.
                    }
                }
                val pauseMarkerPresent = isPausePersistPending(restorable.sessionId)
                if (restorable.sessionState == SavedSessionState.PAUSED && pauseMarkerPresent) {
                    val clearedRedundant = clearPausePersistPending(restorable.sessionId)
                    if (!clearedRedundant) {
                        // Safe: session restores as PAUSED and retries clearing the marker.
                    }
                }
                val unsavedPause = sessionOwner.unsavedPause(restorable.sessionId)
                val pendingRevocation = restorable.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                    ?: unsavedPause?.pendingRevocationEndpoint
                val effective = when {
                    restorable.sessionState == SavedSessionState.SIGNING_OUT ||
                        signingOutMarkerPresent ->
                        restorable.copy(
                            sessionState = SavedSessionState.SIGNING_OUT,
                            reauthRequired = true,
                        )
                    restorable.sessionState == SavedSessionState.PAUSED ||
                        restorable.reauthRequired ||
                        !restorable.pendingRevocationEndpoint.isNullOrBlank() ||
                        pauseMarkerPresent || unsavedPause != null ->
                        restorable.copy(
                            sessionState = SavedSessionState.PAUSED,
                            reauthRequired = true,
                            pendingRevocationEndpoint = pendingRevocation,
                            pauseReason = unsavedPause?.pauseReason ?: restorable.pauseReason,
                        )
                    else -> restorable
                }
                // Known from a marker or this process only: kept until the file has it.
                if (effective.sessionState == SavedSessionState.PAUSED && effective != restorable) {
                    sessionOwner.keepUnsavedPause(effective)
                }
                StartupAccountLoadResult.Restored(effective)
            }
        }
    }

    /**
     * Retries draining unverified wipes and recovering from [AccessState.STORAGE_ERROR].
     * Calls [AccountSessionOwner.finishToNone] ONLY when [loadAfterJournalDrain] returns
     * [StartupAccountLoadResult.Empty]. Outside [AccessState.STORAGE_ERROR], as on every device
     * unlock, it only finishes pending wipes: the live session is neither read nor restored.
     * [onSignedOut] runs just before nobody is signed in: whatever still holds the old account must let go.
     */
    fun retryRecovery(
        sessionOwner: AccountSessionOwner,
        wipeJournal: WipeJournal,
        clearSessionIfMatches: (String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck,
        loadSessionResult: () -> SessionLoadResult,
        restorableForBuild: (StoredAccount) -> StoredAccount?,
        isPausePersistPending: (String) -> Boolean,
        isSigningOutPersistPending: (String) -> Boolean,
        clearPausePersistPending: (String) -> Boolean = { true },
        clearSigningOutPersistPending: (String) -> Boolean = { true },
        isDeniedPersistPending: (String) -> Boolean = { false },
        clearDeniedPersistPending: (String) -> Boolean = { true },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (String) -> Boolean = { true },
        isVaultWipePending: () -> Boolean = { false },
        wipeHostedVaultVerified: () -> Boolean = { true },
        clearVaultWipePending: () -> Boolean = { true },
        finishRemoval: () -> Boolean = { true },
        onSignedOut: () -> Unit,
        onRestored: (StoredAccount) -> Unit,
    ): StartupAccountLoadResult {
        val snapBefore = sessionOwner.snapshot.value
        val recovering = snapBefore.access == AccessState.STORAGE_ERROR
        val result = loadAfterJournalDrain(
            sessionOwner = sessionOwner,
            wipeJournal = wipeJournal,
            clearSessionIfMatches = clearSessionIfMatches,
            wipeStoresVerified = wipeStoresVerified,
            inspectStoredSession = inspectStoredSession,
            // A session that is open isn't read again: one failed read would close it.
            loadSessionResult = { if (recovering) loadSessionResult() else SessionLoadResult.Empty },
            restorableForBuild = restorableForBuild,
            isPausePersistPending = isPausePersistPending,
            isSigningOutPersistPending = isSigningOutPersistPending,
            clearPausePersistPending = clearPausePersistPending,
            clearSigningOutPersistPending = clearSigningOutPersistPending,
            isDeniedPersistPending = isDeniedPersistPending,
            clearDeniedPersistPending = clearDeniedPersistPending,
            loadFallbackPendingWipes = loadFallbackPendingWipes,
            clearFallbackPendingWipe = clearFallbackPendingWipe,
            isVaultWipePending = isVaultWipePending,
            wipeHostedVaultVerified = wipeHostedVaultVerified,
            clearVaultWipePending = clearVaultWipePending,
            finishRemoval = finishRemoval,
        )
        if (!recovering) return result
        if (result !is StartupAccountLoadResult.JournalUnreadable && result !is StartupAccountLoadResult.SessionUnreadable) {
            sessionOwner.savedSessionUnread = false
        }
        when (result) {
            StartupAccountLoadResult.Empty -> {
                val signingOut = sessionOwner.pendingSignOutAccount()
                if (signingOut != null) {
                    // Its file is gone, but the server still has to hear of the sign-out.
                    if (sessionOwner.snapshot.value.access == AccessState.STORAGE_ERROR) onRestored(signingOut)
                    return result
                }
                sessionOwner.clearPendingSignOut(null)
                if (sessionOwner.snapshot.value.unverifiedWipeSealedAccount == null) {
                    onSignedOut()
                    sessionOwner.finishToNone(null)
                }
            }
            is StartupAccountLoadResult.Restored -> {
                // A sign-in may have ended the error meanwhile.
                if (sessionOwner.snapshot.value.access == AccessState.STORAGE_ERROR) onRestored(result.account)
            }
            is StartupAccountLoadResult.RejectedForBuild -> {
                // Saved session belongs to another environment: stay in STORAGE_ERROR instead of
                // clearing to NONE so a new sign-in cannot silently overwrite it.
                sessionOwner.publishStorageError(reason = result.reason, sealedAccount = null)
            }
            is StartupAccountLoadResult.JournalUnreadable,
            is StartupAccountLoadResult.SessionUnreadable,
            is StartupAccountLoadResult.UnverifiedWipe,
            is StartupAccountLoadResult.MigrationSaveFailed,
            -> Unit // Already published STORAGE_ERROR inside loadAfterJournalDrain; NEVER call finishToNone!
        }
        return result
    }

    /**
     * The person chose "Sign in again" on the recovery screen. What still can't be read is set aside, never
     * deleted. [retry] is [retryRecovery]: a session that opens by now is used, never replaced. Its
     * argument is true if the list of removals had to be set aside: it may have named that session, so the
     * session then only comes back paused, until the server confirms it. [onSignedOut]: as in [retryRecovery],
     * called without [AccountSessionOwner.persistenceLock].
     */
    fun recoverForSignIn(
        sessionOwner: AccountSessionOwner,
        wipeJournal: WipeJournal,
        setSessionAside: () -> Boolean,
        onSignedOut: () -> Unit,
        retry: (paused: Boolean) -> StartupAccountLoadResult,
    ) {
        if (sessionOwner.snapshot.value.access != AccessState.STORAGE_ERROR) return
        val journalLost = wipeJournal.loadResult() is WipeJournalLoadResult.Unreadable
        if (journalLost && wipeJournal.setAsideCorrupt() == null) return
        val signIn = when (retry(journalLost)) {
            is StartupAccountLoadResult.SessionUnreadable -> setSessionAside()
            is StartupAccountLoadResult.RejectedForBuild -> true
            else -> false
        }
        if (!signIn) return
        if (!sessionOwner.hasUnfinishedSignOut()) onSignedOut()
        synchronized(sessionOwner.persistenceLock) {
            sessionOwner.savedSessionUnread = false
            if (!sessionOwner.hasUnfinishedSignOut()) sessionOwner.finishToNone(null)
        }
    }

    /**
     * The person chose "Remove from this phone" on the recovery screen and confirmed it. A session that
     * opens by now is kept: only one that still can't be opened is deleted, with everything else. [record]
     * comes before anything is deleted; then [retry], which is [retryRecovery], does it and goes on with it
     * until nothing is left.
     */
    fun removeEverything(
        sessionOwner: AccountSessionOwner,
        record: () -> Boolean,
        retry: () -> StartupAccountLoadResult,
    ) {
        if (sessionOwner.snapshot.value.access != AccessState.STORAGE_ERROR) return
        when (retry()) {
            is StartupAccountLoadResult.SessionUnreadable,
            is StartupAccountLoadResult.JournalUnreadable,
            is StartupAccountLoadResult.RejectedForBuild,
            -> Unit
            else -> return
        }
        val recorded = synchronized(sessionOwner.persistenceLock) {
            // A sign-out can have begun meanwhile; its server logout is still owed.
            if (sessionOwner.hasUnfinishedSignOut()) return
            record().also { sessionOwner.removalUnfinished = it }
        }
        if (recorded) retry() else sessionOwner.publishStorageError(reason = REMOVAL_NOT_SAVED_REASON)
    }
}
