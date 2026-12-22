package org.kysecurity.messages

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.AuthenticatedRejection
import org.kysecurity.messages.core.DeniedOriginException
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.ManualPairRejection
import org.kysecurity.messages.core.ManualPairRoute
import org.kysecurity.messages.core.ManualPairRouter
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.ReviewExchangeResult
import org.kysecurity.messages.core.ReviewFailure
import org.kysecurity.messages.core.ReviewPairing
import org.kysecurity.messages.core.SessionCheckStatus
import org.kysecurity.messages.core.SignedInSession
import org.kysecurity.messages.core.VerifiedPairing
import org.kysecurity.messages.core.chat.DemoChat
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.core.session.AccountNamespaceKey
import org.kysecurity.messages.core.session.AccountSessionOwner
import org.kysecurity.messages.core.session.StoredSessionCheck
import org.kysecurity.messages.core.session.WipeJournal
import org.kysecurity.messages.core.session.WipeJournalEntry
import org.kysecurity.messages.core.session.WipeJournalExecutor
import org.kysecurity.messages.core.session.WipeStage
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.util.UUID
import java.util.concurrent.ThreadLocalRandom

data class PendingMfa(
    val origin: String,
    val pin: String?,
    val mfaToken: String,
)

/**
 * Owns hosted keyring sessions: the app's keyring lifecycle. Every hosted session write and
 * every authenticated 401/403 goes there; this controller never touches a hosted session itself.
 */
interface HostedSessionOwner {
    fun onRejection(rejection: AuthenticatedRejection)
    fun signOut()
    fun triggerSessionCheck() {}

    /** A hosted session obtained another way (QR pairing). */
    fun adopt(account: StoredAccount)
}

/**
 * Application-scoped authentication coordinator so in-flight network requests and Keystore
 * persistence survive Activity recreation (rotation, font-size changes, backgrounding).
 */
class SignInController(
    private val authApi: AuthApi,
    private val loadSession: () -> StoredAccount?,
    private val saveSession: (StoredAccount) -> Unit,
    private val clearSession: () -> Unit,
    private val clearDemoState: () -> Unit = {},
    private val enqueueServerLogout: ((origin: String, pin: String?, token: String) -> Unit)? = null,
    private val onOrdinaryPaused: (StoredAccount) -> Unit = {},
    private val wipeOrdinaryLocalStores: (StoredAccount) -> Unit = {},
    private val onBeforeAccountChange: (previous: StoredAccount?, next: StoredAccount?) -> Unit = { _, _ -> },
    private val hosted: HostedSessionOwner? = null,
    private val isHostedKeyringOrigin: (String) -> Boolean = { false },
    private val isAppLinkVerified: (String) -> Boolean = { false },
    /**
     * The server's mode from its public settings. A keyring server's session must never get an
     * ordinary engine, and a denied one is never saved or published.
     */
    private val advertisesKeyring: (origin: String, pin: String?) -> ServerMode = { _, _ -> ServerMode.ORDINARY },
    private val reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
    private val reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    private val allowLoopbackReviewHttp: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val sessionPaths: Set<String> = DEFAULT_SESSION_PATHS,
    private val confirmationBackoffMs: List<Long> = DEFAULT_CONFIRMATION_BACKOFF_MS,
    private val jitterFactor: () -> Double = { ThreadLocalRandom.current().nextDouble(0.75, 1.25) },
    val sessionOwner: AccountSessionOwner = AccountSessionOwner(),
    private val wipeJournal: WipeJournal? = null,
    private val saveSessionChecked: (StoredAccount) -> Boolean = { acct ->
        runCatching { saveSession(acct); true }.getOrDefault(false)
    },
    private val clearSessionIfMatches: (String) -> Boolean = { _ ->
        runCatching { clearSession(); true }.getOrDefault(false)
    },
    private val wipeOrdinaryLocalStoresVerified: (StoredAccount) -> Boolean = { acct ->
        runCatching { wipeOrdinaryLocalStores(acct); true }.getOrDefault(false)
    },
    private val markPausePersistPending: (String) -> Boolean = { false },
    private val clearPausePersistPending: (String) -> Unit = {},
    private val inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val mintSessionId: () -> String = { UUID.randomUUID().toString() },
) {
    // Offline start: keep last confirmed mode (keyringClassified) from SessionStore so an offline
    // restart opens cached ordinary chats; a stored pause always wins over cached chats.
    private val initialRestored: StoredAccount? = loadSession()?.let { acct ->
        if (acct.authMode != AuthMode.DEMO && acct.sessionId.isBlank()) {
            acct.copy(sessionId = mintSessionId())
        } else {
            acct
        }
    }
    private val _account = MutableStateFlow(initialRestored)
    val account: StateFlow<StoredAccount?> = _account.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    private val _awaitingSsoPair = MutableStateFlow(false)
    val awaitingSsoPair: StateFlow<Boolean> = _awaitingSsoPair.asStateFlow()

    private val _pendingMfa = MutableStateFlow<PendingMfa?>(null)
    val pendingMfa: StateFlow<PendingMfa?> = _pendingMfa.asStateFlow()

    @Volatile
    private var pendingPairing: Pair<PairPayload, VerifiedPairing>? = null

    /** Restored-session checks run one at a time. */
    private val validation = Mutex()
    private val stateLock = Any()
    private var ordinaryConfirmJob: Job? = null
    private var ordinaryProbeJob: Job? = null
    private var pausePersistRetryJob: Job? = null
    private var ordinaryConfirmAttempt = 0

    init {
        authApi.onAuthenticatedRejection = { rejection ->
            hosted?.onRejection(rejection)
            onOrdinaryRejection(rejection)
        }
        val restored = _account.value
        if (restored != null) {
            val initialAccess = when {
                restored.authMode == AuthMode.DEMO -> AccessState.ACTIVE
                restored.reauthRequired || !restored.pendingRevocationEndpoint.isNullOrBlank() -> AccessState.PAUSED
                restored.hostedKeyring -> AccessState.CLASSIFYING
                restored.keyringClassified -> AccessState.ACTIVE
                else -> AccessState.CLASSIFYING
            }
            sessionOwner.publishSession(restored, initialAccess)
            onBeforeAccountChange(null, restored)
            if (!restored.hostedKeyring && restored.authMode != AuthMode.DEMO &&
                initialAccess == AccessState.PAUSED
            ) {
                onOrdinaryPaused(restored)
            }
            validateRestoredSession()
        }
    }

    /** Called only by the keyring lifecycle, which owns hosted sessions. */
    fun publishHostedAccount(account: StoredAccount?, hostedReady: Boolean = false) {
        val previous = synchronized(stateLock) {
            val prev = _account.value
            if (!sameAccountOwner(prev, account) || prev?.sessionId != account?.sessionId) {
                cancelOrdinaryBackgroundLocked()
            }
            prev
        }
        if (account != null) {
            val effective = if (account.sessionId.isBlank()) account.copy(sessionId = mintSessionId()) else account
            val nextAccess = when {
                effective.reauthRequired || !effective.pendingRevocationEndpoint.isNullOrBlank() -> AccessState.PAUSED
                hostedReady -> AccessState.ACTIVE
                else -> AccessState.CLASSIFYING
            }
            val currentSnap = sessionOwner.snapshot.value
            if (currentSnap.sessionId == effective.sessionId && currentSnap.access == nextAccess) {
                // Token/profile update for the same live session: keep accessEpoch unchanged!
                sessionOwner.updateAccountInPlace(effective.sessionId) { effective }
            } else if (nextAccess == AccessState.PAUSED && currentSnap.sessionId == effective.sessionId) {
                sessionOwner.publishPaused(effective.sessionId, effective)
            } else {
                sessionOwner.publishSession(effective, nextAccess)
            }
            onBeforeAccountChange(previous, effective)
            _pendingMfa.value = null
            _awaitingSsoPair.value = false
            _error.value = null
            _account.value = effective
        } else {
            onBeforeAccountChange(previous, null)
            sessionOwner.finishToNone(previous?.sessionId)
            _account.value = null
        }
    }

    /** Marks the active hosted session inactive (locked/unlocking) when `KeyringLifecycle` leaves Ready. */
    fun markHostedInactive() {
        val snap = sessionOwner.snapshot.value
        val acct = snap.account ?: return
        if (!acct.hostedKeyring) return
        if (snap.access == AccessState.ACTIVE) {
            val nextAccess = if (acct.reauthRequired || !acct.pendingRevocationEndpoint.isNullOrBlank()) {
                AccessState.PAUSED
            } else {
                AccessState.CLASSIFYING
            }
            if (nextAccess == AccessState.PAUSED) {
                sessionOwner.publishPaused(acct.sessionId, acct)
            } else {
                sessionOwner.publishSession(acct, AccessState.CLASSIFYING)
            }
        }
    }

    /** Triggered by a WebSocket `auth.revoked` frame: starts HTTP checks without pausing or wiping. */
    fun triggerSessionCheck() {
        val cur = _account.value ?: return
        if (cur.authMode == AuthMode.DEMO) return
        if (cur.hostedKeyring) {
            hosted?.triggerSessionCheck()
        } else {
            validateRestoredSession()
        }
    }

    /** Retries persisting an in-memory pause when storage was previously full. */
    fun retryPendingPausePersistence() {
        val snap = sessionOwner.snapshot.value
        val acct = snap.account ?: return
        if (!snap.pausePersistPending || snap.access != AccessState.PAUSED) return
        scope.launch(ioDispatcher) {
            if (saveSessionChecked(acct)) {
                clearPausePersistPending(acct.sessionId)
                sessionOwner.markPausePersisted(acct.sessionId)
            }
        }
    }

    /**
     * Validates a restored self-hosted session against `/api/auth/me` (or resumes pending
     * two-endpoint revocation confirmation when a revocation marker was persisted).
     */
    fun validateRestoredSession() {
        val restored = _account.value ?: return
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring) return
        if (restored.sessionToken.isBlank()) {
            synchronized(stateLock) {
                cancelOrdinaryBackgroundLocked()
            }
            onBeforeAccountChange(restored, null)
            runCatching { clearSessionIfMatches(restored.sessionId) }
            sessionOwner.finishToNone(restored.sessionId)
            _account.value = null
            return
        }
        scope.launch(ioDispatcher) { validation.withLock { validateNow() } }
    }

    private suspend fun validateNow() {
        val startSnap = sessionOwner.snapshot.value
        val restored = startSnap.account ?: return
        val sessionId = startSnap.sessionId ?: return
        val startEpoch = startSnap.accessEpoch
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring || restored.sessionToken.isBlank()) return

        var current = restored
        when (advertisesKeyring(current.origin, current.pin)) {
            ServerMode.KEYRING -> {
                if (current.keyringClassified) {
                    // Mode change never deletes or hides confirmed ordinary chats: keep the last
                    // confirmed mode and surface a non-blocking banner with a Sign in button.
                    sessionOwner.setServerModeNotice(sessionId, noticed = true)
                } else {
                    // Unclassified first-time session on a keyring origin: hand off to hosted
                    // lifecycle in its own namespace without deleting any ordinary stores.
                    if (hosted != null) {
                        onBeforeAccountChange(current, current.copy(hostedKeyring = true))
                        hosted.adopt(current.copy(hostedKeyring = true))
                    } else {
                        sessionOwner.setServerModeNotice(sessionId, noticed = true)
                    }
                    return
                }
            }
            ServerMode.DENIED -> {
                if (!sessionOwner.isRequestEpochCurrent(sessionId, startEpoch)) return
                synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
                onBeforeAccountChange(restored, null)
                runCatching { clearSessionIfMatches(sessionId) }
                sessionOwner.finishToNone(sessionId)
                _account.value = null
                return
            }
            ServerMode.ORDINARY -> {
                sessionOwner.setServerModeNotice(sessionId, noticed = false)
                if (!current.keyringClassified) {
                    current = current.copy(keyringClassified = true)
                    if (sessionOwner.isRequestEpochCurrent(sessionId, startEpoch)) {
                        // Best-effort persistence of the confirmed mode flag; if full disk prevents
                        // saving, the session still opens for this run and re-checks on next start.
                        saveSessionChecked(current)
                        sessionOwner.updateAccountInPlace(
                            sessionId = sessionId,
                            promoteToActiveIfClassifying = !current.reauthRequired && current.pendingRevocationEndpoint.isNullOrBlank(),
                        ) { it.copy(keyringClassified = true) }
                        _account.value = sessionOwner.snapshot.value.account
                    }
                }
            }
            ServerMode.UNKNOWN -> Unit
        }

        val liveSnapAfterMode = sessionOwner.snapshot.value
        if (liveSnapAfterMode.sessionId != sessionId) return
        current = liveSnapAfterMode.account ?: return
        val meStartEpoch = liveSnapAfterMode.accessEpoch

        val pendingFrom = current.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
        if (pendingFrom != null) {
            val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = pendingFrom) ?: return
            val pausedAcct = pausedSnap.account ?: return
            launchOrdinaryConfirmation(
                sessionId = sessionId,
                startAccessEpoch = pausedSnap.accessEpoch,
                account = pausedAcct,
                confirmPath = confirmPathFor(pendingFrom),
                delayMs = 0L,
                resetAttempt = true,
            )
            return
        }

        try {
            val profile = authApi.fetchMe(current.origin, current.sessionToken, current.pin, notifyRejection = false)
            if (profile.id.isBlank() || (current.userId.isNotBlank() && profile.id != current.userId)) {
                return
            }
            // Request-epoch fence (Security P2): an answer started before a pause can NEVER end it.
            if (!sessionOwner.isRequestEpochCurrent(sessionId, meStartEpoch)) return
            val latest = sessionOwner.snapshot.value.account ?: return
            val refreshed = latest.copy(
                userId = profile.id,
                username = profile.username,
                displayName = profile.displayName,
                role = profile.role,
                orgId = profile.orgId,
                reauthRequired = false,
                pendingRevocationEndpoint = null,
            )
            if (sessionOwner.snapshot.value.access == AccessState.PAUSED) {
                if (saveSessionChecked(refreshed)) {
                    clearPausePersistPending(sessionId)
                    val resumedSnap = sessionOwner.publishResumedIfCurrent(sessionId, meStartEpoch, refreshed)
                    if (resumedSnap != null) {
                        _account.value = resumedSnap.account
                        _error.value = null
                    }
                }
            } else {
                if (refreshed != latest) {
                    // Best-effort profile metadata refresh; failure leaves the previous persisted
                    // session intact on disk without affecting auth state.
                    saveSessionChecked(refreshed)
                }
                val updated = sessionOwner.updateAccountInPlace(sessionId) { refreshed }
                if (updated != null) {
                    _account.value = updated.account
                    _error.value = null
                }
            }
        } catch (e: AuthApiException) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, meStartEpoch)) return
            when (val classified = e.classification) {
                is ClassifiedAuthResponse.Revoked -> {
                    val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = PATH_ME) ?: return
                    val pausedAcct = pausedSnap.account ?: return
                    launchOrdinaryConfirmation(
                        sessionId = sessionId,
                        startAccessEpoch = pausedSnap.accessEpoch,
                        account = pausedAcct,
                        confirmPath = PATH_SUITE_APPS,
                        delayMs = 0L,
                        resetAttempt = true,
                    )
                }
                is ClassifiedAuthResponse.Pause -> {
                    pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = null)
                }
                ClassifiedAuthResponse.NonSessionForbidden,
                ClassifiedAuthResponse.Outage,
                -> Unit
            }
        } catch (_: Exception) {
            // Preserve restored session on offline or transient server errors.
        }
    }

    /** Handles strict classified rejections for ordinary sessions. */
    private fun onOrdinaryRejection(rejection: AuthenticatedRejection) {
        val classified = rejection.classification
        if (classified !is ClassifiedAuthResponse.Revoked && classified !is ClassifiedAuthResponse.Pause) return
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(rejection.origin)
        val triggerPath = normalizePath(rejection.path)

        val snap = sessionOwner.snapshot.value
        val current = snap.account ?: return
        val sessionId = snap.sessionId ?: return
        if (current.hostedKeyring || current.authMode == AuthMode.DEMO) return
        if (KeyringOriginPolicy.normalizeOrigin(current.origin) != normOrigin ||
            current.sessionToken != rejection.bearerToken
        ) {
            return
        }

        when (classified) {
            is ClassifiedAuthResponse.Revoked -> {
                val existingPending = current.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (existingPending != null && normalizePath(existingPending) != triggerPath) {
                    // Two distinct HTTP endpoints returned explicit revocation codes.
                    scope.launch(ioDispatcher) {
                        wipeRevokedOrdinaryAccount(sessionId, snap.accessEpoch, current)
                    }
                    return
                }
                val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = triggerPath) ?: return
                val pausedAcct = pausedSnap.account ?: return
                val confirmPath = confirmPathFor(triggerPath)
                val alreadyConfirming = synchronized(stateLock) { ordinaryConfirmJob?.isActive == true }
                if (!alreadyConfirming) {
                    launchOrdinaryConfirmation(
                        sessionId = sessionId,
                        startAccessEpoch = pausedSnap.accessEpoch,
                        account = pausedAcct,
                        confirmPath = confirmPath,
                        delayMs = 0L,
                        resetAttempt = true,
                    )
                }
            }
            is ClassifiedAuthResponse.Pause -> {
                val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = null) ?: return
                val pausedAcct = pausedSnap.account ?: return
                if (classified.code == null && pausedAcct.pendingRevocationEndpoint.isNullOrBlank()) {
                    launchOrdinaryProbe(
                        sessionId = sessionId,
                        startAccessEpoch = pausedSnap.accessEpoch,
                        account = pausedAcct,
                        probePath = confirmPathFor(triggerPath),
                    )
                }
            }
            ClassifiedAuthResponse.NonSessionForbidden,
            ClassifiedAuthResponse.Outage,
            -> Unit
        }
    }

    private fun pauseOrdinaryAccount(
        sessionId: String,
        account: StoredAccount,
        pendingRevocationFrom: String?,
    ): org.kysecurity.messages.core.session.SessionSnapshot? {
        val currentSnap = sessionOwner.snapshot.value
        val live = currentSnap.account ?: return null
        if (currentSnap.sessionId != sessionId || !sameSession(live, account)) return null
        val mergedPending = live.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
            ?: pendingRevocationFrom?.let(::normalizePath)
        val alreadyPausedWithSamePending =
            currentSnap.access == AccessState.PAUSED && live.pendingRevocationEndpoint == mergedPending
        if (alreadyPausedWithSamePending) {
            return currentSnap
        }
        val updated = live.copy(
            reauthRequired = true,
            pendingRevocationEndpoint = mergedPending,
        )
        // Persist BEFORE publishing PAUSED; if disk is full, still pause in memory and retry persistence.
        val saved = saveSessionChecked(updated)
        if (!saved) {
            markPausePersistPending(sessionId)
        } else {
            clearPausePersistPending(sessionId)
        }
        val published = sessionOwner.publishPaused(
            sessionId = sessionId,
            updatedAccount = updated,
            pausePersistPending = !saved,
        ) ?: return null
        _account.value = published.account
        _error.value = PAUSED_REAUTH_REASON
        onOrdinaryPaused(updated)
        if (!saved) {
            schedulePausePersistRetry(sessionId, published.accessEpoch)
        }
        return published
    }

    private fun schedulePausePersistRetry(sessionId: String, pauseEpoch: Long) {
        synchronized(stateLock) {
            if (pausePersistRetryJob?.isActive == true) return
            pausePersistRetryJob = scope.launch(ioDispatcher) {
                for (delayMs in confirmationBackoffMs) {
                    delay(jitteredDelay(delayMs))
                    val snap = sessionOwner.snapshot.value
                    val acct = snap.account ?: return@launch
                    if (snap.sessionId != sessionId || snap.accessEpoch != pauseEpoch || !snap.pausePersistPending) {
                        return@launch
                    }
                    if (saveSessionChecked(acct)) {
                        clearPausePersistPending(sessionId)
                        sessionOwner.markPausePersisted(sessionId)
                        return@launch
                    }
                }
            }
        }
    }

    private fun launchOrdinaryProbe(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        probePath: String,
    ) {
        synchronized(stateLock) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch) || ordinaryProbeJob?.isActive == true) return
            ordinaryProbeJob = scope.launch(ioDispatcher) {
                val status = try {
                    authApi.checkSessionStatus(
                        origin = account.origin,
                        sessionToken = account.sessionToken,
                        pin = account.pin,
                        path = probePath,
                        expectedUserId = account.userId.ifBlank { null },
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    SessionCheckStatus.TRANSIENT_ERROR
                }
                handleOrdinaryProbeResult(sessionId, startAccessEpoch, account, probePath, status)
            }
        }
    }

    private suspend fun handleOrdinaryProbeResult(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        probePath: String,
        status: SessionCheckStatus,
    ) {
        synchronized(stateLock) { ordinaryProbeJob = null }
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
        val live = sessionOwner.snapshot.value.account ?: return
        if (!sameSession(live, account)) return
        when (status) {
            SessionCheckStatus.REVOKED -> {
                val existingPending = live.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (existingPending != null && normalizePath(existingPending) != normalizePath(probePath)) {
                    wipeRevokedOrdinaryAccount(sessionId, startAccessEpoch, live)
                    return
                }
                val pausedSnap = pauseOrdinaryAccount(sessionId, live, pendingRevocationFrom = probePath) ?: return
                val pausedAcct = pausedSnap.account ?: return
                launchOrdinaryConfirmation(
                    sessionId = sessionId,
                    startAccessEpoch = pausedSnap.accessEpoch,
                    account = pausedAcct,
                    confirmPath = otherConfirmPath(probePath),
                    delayMs = 0L,
                    resetAttempt = true,
                )
            }
            SessionCheckStatus.VALID -> {
                if (live.reauthRequired && live.pendingRevocationEndpoint.isNullOrBlank()) {
                    tryResumeOrdinaryFromMe(sessionId, startAccessEpoch, live)
                }
            }
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.EXPIRED,
            SessionCheckStatus.TRANSIENT_ERROR,
            -> Unit
        }
    }

    private fun launchOrdinaryConfirmation(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        confirmPath: String,
        delayMs: Long,
        resetAttempt: Boolean = false,
    ) {
        synchronized(stateLock) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
            ordinaryConfirmJob?.cancel()
            if (resetAttempt) ordinaryConfirmAttempt = 0
            ordinaryConfirmJob = scope.launch(ioDispatcher) {
                if (delayMs > 0L) delay(delayMs)
                if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return@launch
                val status = try {
                    authApi.checkSessionStatus(
                        origin = account.origin,
                        sessionToken = account.sessionToken,
                        pin = account.pin,
                        path = confirmPath,
                        expectedUserId = account.userId.ifBlank { null },
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    SessionCheckStatus.TRANSIENT_ERROR
                }
                handleOrdinaryConfirmResult(sessionId, startAccessEpoch, account, confirmPath, status)
            }
        }
    }

    private suspend fun handleOrdinaryConfirmResult(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        confirmPath: String,
        status: SessionCheckStatus,
    ) {
        synchronized(stateLock) { ordinaryConfirmJob = null }
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
        val live = sessionOwner.snapshot.value.account ?: return
        if (!sameSession(live, account)) return
        when (status) {
            SessionCheckStatus.REVOKED -> {
                wipeRevokedOrdinaryAccount(sessionId, startAccessEpoch, live)
            }
            SessionCheckStatus.VALID -> {
                if (!tryResumeOrdinaryFromMe(sessionId, startAccessEpoch, live)) {
                    if (sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) {
                        scheduleNextOrdinaryConfirmation(sessionId, startAccessEpoch, live, confirmPath)
                    }
                }
            }
            SessionCheckStatus.TRANSIENT_ERROR,
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.EXPIRED,
            -> {
                scheduleNextOrdinaryConfirmation(sessionId, startAccessEpoch, live, confirmPath)
            }
        }
    }

    private suspend fun tryResumeOrdinaryFromMe(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
    ): Boolean {
        return try {
            val profile = authApi.fetchMe(account.origin, account.sessionToken, account.pin, notifyRejection = false)
            if (profile.id.isBlank() || (account.userId.isNotBlank() && profile.id != account.userId)) {
                return false
            }
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return false
            val cur = sessionOwner.snapshot.value.account ?: return false
            if (!sameSession(cur, account)) return false
            val resumed = cur.copy(
                userId = profile.id,
                username = profile.username,
                displayName = profile.displayName,
                role = profile.role,
                orgId = profile.orgId,
                reauthRequired = false,
                pendingRevocationEndpoint = null,
            )
            // Persist BEFORE publishing ACTIVE.
            if (!saveSessionChecked(resumed)) return false
            clearPausePersistPending(sessionId)
            val published = sessionOwner.publishResumedIfCurrent(sessionId, startAccessEpoch, resumed)
                ?: return false
            synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
            _account.value = published.account
            _error.value = null
            true
        } catch (e: AuthApiException) {
            if (e.classification is ClassifiedAuthResponse.Revoked &&
                sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)
            ) {
                val pending = account.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (pending != null && normalizePath(pending) != PATH_ME) {
                    wipeRevokedOrdinaryAccount(sessionId, startAccessEpoch, account)
                }
            }
            false
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    private fun scheduleNextOrdinaryConfirmation(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        confirmPath: String,
    ) {
        val nextDelay = synchronized(stateLock) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
            val baseDelay = confirmationBackoffMs
                .getOrElse(ordinaryConfirmAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
            ordinaryConfirmAttempt++
            jitteredDelay(baseDelay)
        }
        launchOrdinaryConfirmation(sessionId, startAccessEpoch, account, confirmPath, delayMs = nextDelay, resetAttempt = false)
    }

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    private suspend fun wipeRevokedOrdinaryAccount(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
    ) {
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
        val journal = wipeJournal
        val teardown = {
            synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
            _awaitingSsoPair.value = false
            _pendingMfa.value = null
            pendingPairing = null
            _error.value = null
            onBeforeAccountChange(account, null)
            onOrdinaryPaused(account)
        }
        if (journal != null) {
            val entry = WipeJournalEntry(
                sessionId = sessionId,
                origin = account.origin,
                userId = account.userId,
                storageNamespace = account.storageNamespace,
                hostedKeyring = false,
                stage = WipeStage.INTENDED,
                reason = "confirmed_revocation",
                createdAtMs = nowMs(),
            )
            WipeJournalExecutor.executeJournaledWipe(
                owner = sessionOwner,
                journal = journal,
                entry = entry,
                teardownOutsideGate = teardown,
                clearSessionIfMatches = { sid ->
                    clearPausePersistPending(sid)
                    clearSessionIfMatches(sid)
                },
                wipeStoresVerified = { wipeOrdinaryLocalStoresVerified(account) },
                inspectStoredSession = inspectStoredSession,
            )
            if (sessionOwner.snapshot.value.account == null) {
                _account.value = null
            }
        } else {
            sessionOwner.transitionMutex.withLock {
                if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return@withLock
                if (sessionOwner.beginWiping(sessionId) == null) return@withLock
                teardown()
                clearPausePersistPending(sessionId)
                runCatching { clearSessionIfMatches(sessionId) }
                runCatching { wipeOrdinaryLocalStoresVerified(account) }
                sessionOwner.finishToNone(sessionId)
                _account.value = null
            }
        }
    }

    private fun cancelOrdinaryBackgroundLocked() {
        ordinaryConfirmJob?.cancel()
        ordinaryConfirmJob = null
        ordinaryProbeJob?.cancel()
        ordinaryProbeJob = null
        pausePersistRetryJob?.cancel()
        pausePersistRetryJob = null
        ordinaryConfirmAttempt = 0
    }

    fun clearError() {
        _error.value = null
    }

    fun cancelMfa() {
        _pendingMfa.value = null
        _error.value = null
    }

    fun markBrowserSsoOpened() {
        _error.value = null
        _pendingMfa.value = null
        _awaitingSsoPair.value = true
    }

    fun signInWithPassword(origin: String, username: String, password: CharArray) {
        if (_busy.value) {
            password.fill('\u0000')
            return
        }
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                when (val outcome = authApi.loginWithPassword(origin, username, password)) {
                    is LoginOutcome.Authenticated -> commitSession(outcome.session)
                    is LoginOutcome.MfaRequired -> {
                        _pendingMfa.value = PendingMfa(
                            origin = outcome.origin,
                            pin = outcome.pin,
                            mfaToken = outcome.mfaToken,
                        )
                    }
                }
            } catch (e: Exception) {
                _error.value = e.message ?: "Sign-in failed."
            } finally {
                password.fill('\u0000')
                _busy.value = false
            }
        }
    }

    fun submitMfa(code: String, isRecoveryCode: Boolean) {
        val mfa = _pendingMfa.value ?: return
        if (_busy.value) return
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                val session = authApi.verifyMfa(
                    origin = mfa.origin,
                    mfaToken = mfa.mfaToken,
                    code = code,
                    isRecoveryCode = isRecoveryCode,
                    pin = mfa.pin,
                )
                commitSession(session)
            } catch (e: Exception) {
                // KyMessages consumes the MFA challenge on any attempt; return to password step.
                _pendingMfa.value = null
                _error.value = e.message ?: "Verification failed. Please sign in again."
            } finally {
                _busy.value = false
            }
        }
    }

    fun enterDemo() {
        if (_busy.value) return
        _error.value = null
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        pendingPairing = null
        val demo = StoredAccount(
            origin = DemoChat.DEMO_ORIGIN,
            pin = null,
            authMode = AuthMode.DEMO,
            userId = DemoChat.DEMO_USER_ID,
            username = DemoChat.DEMO_USERNAME,
            displayName = DemoChat.DEMO_DISPLAY_NAME,
            role = DemoChat.DEMO_ROLE,
            orgId = "",
            sessionToken = "",
            deviceName = DemoChat.DEMO_DEVICE_NAME,
            sessionId = mintSessionId(),
        )
        val previous = synchronized(stateLock) {
            cancelOrdinaryBackgroundLocked()
            _account.value
        }
        onBeforeAccountChange(previous, demo)
        clearDemoState()
        sessionOwner.publishSession(demo, AccessState.ACTIVE)
        _account.value = demo
    }

    fun submitManualPairing(raw: String, deviceName: String = "Android") {
        if (_busy.value) return
        when (val route = ManualPairRouter.route(raw, reviewPairUrl, reviewAppOrigin, allowLoopbackReviewHttp)) {
            is ManualPairRoute.Rejected -> {
                _error.value = when (route.reason) {
                    ManualPairRejection.EMPTY -> "Enter a pairing code or link."
                    ManualPairRejection.MALFORMED_REVIEW_CODE ->
                        "Pairing code must start with KR- followed by at least 20 valid characters."
                    ManualPairRejection.REVIEW_UNAVAILABLE ->
                        "Review pairing codes are not supported in this build."
                    ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE ->
                        "Enter a KR- review code to pair with the demo server."
                    ManualPairRejection.INVALID_PAIR_PAYLOAD ->
                        "Enter a valid HTTPS pairing QR payload or kymessages://pair link."
                }
            }
            is ManualPairRoute.Normal -> pairDevice(route.payload, deviceName)
            is ManualPairRoute.Review -> pairWithReviewCode(route, deviceName)
        }
    }

    private fun pairWithReviewCode(route: ManualPairRoute.Review, deviceName: String) {
        if (_busy.value) return
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                when (val exchanged = ReviewPairing.exchange(route, authApi, allowLoopbackReviewHttp)) {
                    is ReviewExchangeResult.Failed -> {
                        _error.value = when (exchanged.reason) {
                            ReviewFailure.INVALID_CODE -> "Pairing code was not recognized or has expired."
                            ReviewFailure.ORIGIN_MISMATCH -> "Server returned an unexpected pairing target."
                            ReviewFailure.INVALID_RESPONSE -> "Server returned an invalid pairing response."
                            ReviewFailure.UNREACHABLE -> "Could not reach the pairing service. Try again."
                        }
                    }
                    is ReviewExchangeResult.Ready -> {
                        val payload = exchanged.payload
                        val verified = authApi.verifyPairing(payload, deviceName).also {
                            pendingPairing = payload to it
                        }
                        val session = authApi.completePairing(verified)
                        commitSession(session)
                        pendingPairing = null
                    }
                }
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
                _busy.value = false
            }
        }
    }

    fun pairDevice(payload: PairPayload, deviceName: String = "Android") {
        if (_busy.value) return
        _busy.value = true
        _error.value = null
        scope.launch(ioDispatcher) {
            try {
                // Reuse the already-issued session token if /api/auth/me failed on a prior attempt
                // so a single-use pairing secret is never lost to a transient profile fetch error.
                val cached = pendingPairing?.takeIf { it.first == payload }?.second
                val verified = cached ?: authApi.verifyPairing(payload, deviceName).also {
                    pendingPairing = payload to it
                }
                val session = authApi.completePairing(verified)
                commitSession(session)
                pendingPairing = null
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
                _busy.value = false
            }
        }
    }

    /**
     * Explicit sign-out. Hosted keyring accounts delegate to [HostedSessionOwner.signOut] (Tier 1
     * wipe). Ordinary accounts clear the session token and queue a server logout while preserving
     * encrypted local chat/crypto stores on disk so history remains readable on re-sign-in.
     */
    fun signOut() {
        val previous = synchronized(stateLock) {
            cancelOrdinaryBackgroundLocked()
            _account.value
        }
        _awaitingSsoPair.value = false
        _pendingMfa.value = null
        pendingPairing = null
        _error.value = null
        if (previous?.hostedKeyring == true && hosted != null) {
            hosted.signOut()
            return
        }
        if (previous == null) hosted?.signOut()
        onBeforeAccountChange(previous, null)
        if (previous?.authMode == AuthMode.DEMO) {
            clearDemoState()
            sessionOwner.finishToNone(previous.sessionId)
            _account.value = null
            return
        }
        if (previous != null) {
            clearPausePersistPending(previous.sessionId)
            runCatching { clearSessionIfMatches(previous.sessionId) }
            sessionOwner.finishToNone(previous.sessionId)
        } else {
            runCatching { clearSession() }
            sessionOwner.finishToNone(null)
        }
        _account.value = null
        if (previous != null && previous.sessionToken.isNotEmpty()) {
            val enqueuer = enqueueServerLogout
            if (enqueuer != null) {
                enqueuer(previous.origin, previous.pin, previous.sessionToken)
            } else {
                scope.launch(ioDispatcher) {
                    runCatching {
                        authApi.logout(previous.origin, previous.sessionToken, previous.pin)
                    }
                }
            }
        }
    }

    private fun commitSession(session: SignedInSession) {
        val pinned = session.paired && isHostedKeyringOrigin(session.origin)
        val mode = if (pinned) ServerMode.KEYRING else advertisesKeyring(session.origin, session.pin)
        if (mode == ServerMode.DENIED) {
            pendingPairing = null
            runCatching { authApi.logout(session.origin, session.sessionToken, session.pin) }
            throw DeniedOriginException()
        }
        val hostedKeyring = mode == ServerMode.KEYRING
        val unverifiedBuild = pinned && !isAppLinkVerified(session.origin)
        val namespace = if (hostedKeyring) SessionStore.HOSTED_STORAGE_NAMESPACE else ""
        val namespaceKey = AccountNamespaceKey.of(session.origin, session.user.id, namespace)
        // If an earlier confirmed wipe for this exact namespace failed verification, finish & verify it
        // before opening stores for the same user; other accounts are never blocked.
        val journal = wipeJournal
        if (journal != null) {
            val clean = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = journal,
                key = namespaceKey,
                wipeStoresVerified = { entry ->
                    wipeOrdinaryLocalStoresVerified(
                        StoredAccount(
                            origin = entry.origin,
                            pin = null,
                            authMode = AuthMode.SESSION,
                            userId = entry.userId,
                            username = "",
                            displayName = "",
                            role = "",
                            orgId = "",
                            sessionToken = "",
                            deviceName = "",
                            hostedKeyring = entry.hostedKeyring,
                            sessionId = entry.sessionId,
                            storageNamespace = entry.storageNamespace,
                        ),
                    )
                },
                inspectStoredSession = inspectStoredSession,
            )
            if (!clean) {
                sessionOwner.publishStorageError(
                    reason = "Previous local data cleanup for this account could not be completed. Unlock your device, free space, and tap Retry.",
                    sealedAccount = namespaceKey,
                )
                throw IllegalStateException("Previous local data cleanup for this account is still pending. Unlock your device and try again.")
            }
        }
        // Always mint a fresh sessionId — never reuse an old session ID.
        val stored = StoredAccount(
            origin = session.origin,
            pin = session.pin,
            authMode = if (session.paired) AuthMode.PAIRED_DEVICE else AuthMode.SESSION,
            userId = session.user.id,
            username = session.user.username,
            displayName = session.user.displayName,
            role = session.user.role,
            orgId = session.user.orgId,
            sessionToken = session.sessionToken,
            deviceName = session.deviceName,
            hostedKeyring = hostedKeyring,
            keyringUnverifiedBuild = unverifiedBuild,
            keyringState = if (unverifiedBuild) "locked" else session.user.keyringState.orEmpty(),
            keyringClassified = mode != ServerMode.UNKNOWN,
            reauthRequired = false,
            pendingRevocationEndpoint = null,
            sessionId = mintSessionId(),
            storageNamespace = namespace,
        )
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        val previous = synchronized(stateLock) {
            cancelOrdinaryBackgroundLocked()
            _account.value
        }
        if (hostedKeyring && hosted != null) {
            onBeforeAccountChange(previous, stored)
            hosted.adopt(stored)
            return
        }
        onBeforeAccountChange(previous, stored)
        // Persist BEFORE publishing to the owner/UI so observers never read stale disk state.
        saveSession(stored)
        val nextAccess = if (stored.keyringClassified) AccessState.ACTIVE else AccessState.CLASSIFYING
        sessionOwner.publishSession(stored, nextAccess)
        _account.value = stored
    }

    private fun sameSession(a: StoredAccount?, b: StoredAccount?): Boolean {
        if (a == null || b == null) return false
        return KeyringOriginPolicy.normalizeOrigin(a.origin) == KeyringOriginPolicy.normalizeOrigin(b.origin) &&
            a.sessionToken == b.sessionToken
    }

    private fun sameAccountOwner(a: StoredAccount?, b: StoredAccount?): Boolean {
        if (a == null || b == null) return a == b
        return KeyringOriginPolicy.normalizeOrigin(a.origin) == KeyringOriginPolicy.normalizeOrigin(b.origin) &&
            a.userId == b.userId
    }

    private fun normalizePath(path: String): String {
        val trimmed = path.trim().substringBefore('?').trimEnd('/')
        return if (trimmed.isEmpty()) "/" else if (trimmed.startsWith("/")) trimmed else "/$trimmed"
    }

    private fun confirmPathFor(triggerPath: String): String =
        if (normalizePath(triggerPath) == PATH_SUITE_APPS) PATH_ME else PATH_SUITE_APPS

    private fun otherConfirmPath(path: String): String =
        if (normalizePath(path) == PATH_SUITE_APPS) PATH_ME else PATH_SUITE_APPS

    companion object {
        const val PAUSED_REAUTH_REASON = "Syncing is paused. Sign in again to continue."
        private const val PATH_SUITE_APPS = "/api/v1/suite/apps"
        private const val PATH_ME = "/api/auth/me"
        val DEFAULT_SESSION_PATHS = setOf(
            PATH_SUITE_APPS,
            PATH_ME,
            "/api/auth/sso/keyring-binding",
        )
        val DEFAULT_CONFIRMATION_BACKOFF_MS: List<Long> = listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L)
    }
}
