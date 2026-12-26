package org.kysecurity.messages

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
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
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.SealIntent
import org.kysecurity.messages.core.keyring.SealOutcome
import org.kysecurity.messages.core.keyring.SessionSeal
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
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

    /** A hosted session obtained another way (QR pairing or mode flip). */
    fun adopt(account: StoredAccount)

    /**
     * Adopts [account] only if [canCommit] still holds when the hosted lifecycle saves it, and
     * calls [onRefused] otherwise, or if it can't be saved. That gets the reason, null if [canCommit] failed.
     */
    fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit = {}) {
        if (canCommit()) adopt(account) else onRefused(null)
    }

    /** False while the person is in the middle of a sign-in, which adopting a session would end. */
    fun canTakeOver(): Boolean = true
}

/**
 * The server wants keyring sign-in now, but the hosted lifecycle could not take the session over, for example
 * because the storage is full. The ordinary engine stays closed, and the hand-over is tried again.
 */
data class HandOverRefusal(val sessionId: String, val accessEpoch: Long, val reason: String) {
    /** False once the session was taken over, signed out, paused or replaced. */
    fun appliesTo(snapshot: org.kysecurity.messages.core.session.SessionSnapshot): Boolean =
        snapshot.sessionId == sessionId && snapshot.accessEpoch == accessEpoch && snapshot.account?.hostedKeyring == false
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
    private val enqueueServerLogout: ((origin: String, pin: String?, token: String) -> Boolean)? = null,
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
    scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val sessionPaths: Set<String> = DEFAULT_SESSION_PATHS,
    private val confirmationBackoffMs: List<Long> = DEFAULT_CONFIRMATION_BACKOFF_MS,
    private val jitterFactor: () -> Double = { ThreadLocalRandom.current().nextDouble(0.75, 1.25) },
    private val orgRecheckBackoffMs: List<Long> = AuthResponseClassifier.ORG_RECHECK_BACKOFF_MS,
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
    /** Deletes everything a journal entry names, for a hosted one also its cached key. */
    private val wipeJournalEntryStoresVerified: (WipeJournalEntry) -> Boolean = { entry ->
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
    private val markPausePersistPending: (String) -> Boolean = { false },
    private val clearPausePersistPending: (String) -> Boolean = { true },
    private val markSigningOutPersistPending: (String) -> Boolean = { false },
    private val clearSigningOutPersistPending: (String) -> Boolean = { true },
    private val markDeniedPersistPending: (String) -> Boolean = { false },
    private val clearDeniedPersistPending: (String) -> Boolean = { true },
    private val markWipePersistPending: (WipeJournalEntry) -> Boolean = { false },
    private val clearWipePersistPending: (String) -> Boolean = { true },
    /** Everything of an account whose access ended is verified gone, and no account is open. */
    private val onEndedAccountErased: () -> Unit = {},
    private val loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
    private val destroySessionKey: () -> Boolean = { false },
    /** Deletes the session file after [destroySessionKey]: nobody can read it any more. */
    private val discardSessionWithoutKey: () -> Boolean = { false },
    private val inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    /** Must count while the phone sleeps, which this default does not do on a phone. */
    private val elapsedMs: () -> Long = { System.nanoTime() / 1_000_000 },
    private val mintSessionId: () -> String = { UUID.randomUUID().toString() },
) {
    /** This controller's own jobs; [retire] ends them without touching the caller's scope. */
    private val scope = CoroutineScope(scope.coroutineContext + SupervisorJob(scope.coroutineContext[Job]))

    /** Set under [sessionPersistenceLock], so a write is either finished before it or never made. */
    @Volatile
    private var retired = false

    // Owner decision (10 Dec 2026, "Yes, fail closed"): every restored ordinary session starts
    // unclassified in memory (no ordinary engine, no ordinary stores opened) until this start's
    // /api/settings check succeeds, whatever was stored on disk. Stored PAUSED / SIGNING_OUT
    // states still win immediately.
    private val initialRestored: StoredAccount? = loadSession()?.let { acct ->
        val withSid = if (acct.authMode != AuthMode.DEMO && acct.sessionId.isBlank()) {
            acct.copy(sessionId = mintSessionId())
        } else {
            acct
        }
        if (withSid.authMode != AuthMode.DEMO && !withSid.hostedKeyring) {
            withSid.copy(keyringClassified = false)
        } else {
            withSid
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

    private val _handOverRefusal = MutableStateFlow<HandOverRefusal?>(null)

    /** Counts only while it [HandOverRefusal.appliesTo] the current snapshot. */
    val handOverRefusal: StateFlow<HandOverRefusal?> = _handOverRefusal.asStateFlow()

    private val _pendingMfa = MutableStateFlow<PendingMfa?>(null)
    val pendingMfa: StateFlow<PendingMfa?> = _pendingMfa.asStateFlow()

    @Volatile
    private var pendingPairing: Pair<PairPayload, VerifiedPairing>? = null // written under stateLock; see takePendingPairing

    /** Restored-session checks run one at a time. */
    private val validation = Mutex()
    private val stateLock = Any()
    /**
     * Single lifecycle persistence lock serializing `(sessionId, accessEpoch)` verification,
     * `SessionStore` writes, journal wipes, and `sessionOwner` publication for every ordinary
     * pause, resume, metadata update, sign-out, and sign-in commit. Never held across network
     * calls or teardown. Shared with [AccountSessionOwner.persistenceLock] so journal drains and
     * replacement sign-ins cannot interleave.
     */
    private val sessionPersistenceLock: Any get() = sessionOwner.persistenceLock

    /** A finished job clears its field only if it is still the one in it: a cancelled request goes on to its answer. */
    private var ordinaryConfirmJob: Job? = null
    private var ordinaryProbeJob: Job? = null
    private var orgRecheckJob: Job? = null

    /** The one [validateRestoredSession] under way, for this session and access epoch. */
    private var validationJob: Job? = null
    private var validationFor: Triple<String?, Long, Long>? = null

    /**
     * Verified refusals so far, also those during a pause; it goes up under [sessionPersistenceLock].
     * A check ends a pause only if none came since it was sent.
     */
    @Volatile
    private var ordinaryRefusals = 0L

    /** The access epoch each job asks for. In a later one its answer no longer counts, so it isn't "already asking". */
    private var ordinaryConfirmEpoch = -1L

    /** [ordinaryRefusals] when [ordinaryConfirmJob] was sent. */
    private var ordinaryConfirmRefusals = 0L

    /** [ordinaryConfirmJob] waits for its next try and has sent nothing yet. */
    private var ordinaryConfirmWaits = false

    /** The latest confirmation. The answer of an earlier one counts only if it says revoked. */
    private var ordinaryConfirmId = 0L
    private var ordinaryProbeEpoch = -1L
    private var pausePersistRetryJob: Job? = null
    private var handOverRetryJob: Job? = null
    private var ordinarySignOutJob: Job? = null

    /** Checks that have sent a request or are about to; one that waits for its next try isn't here. */
    private val runningChecks = java.util.concurrent.CopyOnWriteArrayList<Job>()
    private var ordinaryConfirmAttempt = 0
    private var ordinarySignOutAttempt = 0
    private val settledServerLogoutSessions = HashSet<String>()

    internal var beforeOrdinarySessionSaveLockForTest: (() -> Unit)? = null

    /** Asks the server about an ordinary session and waits for the answers, also for a second endpoint's. */
    suspend fun checkAccess() {
        validateRestoredSession()
        awaitChecks()
    }

    /** Suspends until no check is under way. */
    internal suspend fun awaitChecks() {
        while (true) {
            // One that was cancelled may still wait for its answer.
            val running = runningChecks.filter { !it.isCompleted }
            if (running.isEmpty()) break
            running.forEach { it.join() }
        }
    }

    /** The ordinary session the server last confirmed, and when. Kept for this process only. */
    @Volatile
    private var ordinaryConfirmed: Pair<String, Long>? = null

    /** Whether an ordinary session is open whose last confirmation is old enough to ask again. */
    fun isCheckDue(): Boolean {
        val snap = sessionOwner.snapshot.value
        val account = snap.account ?: return false
        if (!snap.isActive || account.hostedKeyring || account.authMode == AuthMode.DEMO) return false
        val (sessionId, at) = ordinaryConfirmed ?: return true
        return sessionId != snap.sessionId || elapsedMs() - at >= KeyringLifecycle.CONFIRM_EVERY_MS
    }

    /** Asks the server if that is due and waits for the answer to be acted on, a few seconds at most. */
    suspend fun awaitDueCheck() {
        if (isCheckDue()) withTimeoutOrNull(KeyringLifecycle.SCREEN_WAIT_MS) { checkAccess() }
    }

    private fun trackCheck(job: Job) {
        runningChecks.add(job)
        job.invokeOnCompletion { runningChecks.remove(job) }
    }

    init {
        authApi.onAuthenticatedRejection = { rejection ->
            hosted?.onRejection(rejection)
            onOrdinaryRejection(rejection)
        }
        authApi.onUnusableSession = { origin, pin, token -> endSession(origin, pin, token) }
        val restored = _account.value
        if (restored != null) {
            val initialAccess = when {
                restored.authMode == AuthMode.DEMO -> AccessState.ACTIVE
                restored.sessionState == SavedSessionState.SIGNING_OUT -> AccessState.SIGNING_OUT
                restored.sessionState == SavedSessionState.PAUSED ||
                    restored.reauthRequired ||
                    !restored.pendingRevocationEndpoint.isNullOrBlank() -> AccessState.PAUSED
                else -> AccessState.CLASSIFYING
            }
            sessionOwner.publishSession(
                restored,
                initialAccess,
                pausePersistPending = sessionOwner.unsavedPause(restored.sessionId) != null,
                signingOutPersistPending = sessionOwner.isSignOutPending(restored.sessionId),
            )
            onBeforeAccountChange(null, restored)
            if (!restored.hostedKeyring && restored.authMode != AuthMode.DEMO) {
                when (initialAccess) {
                    AccessState.SIGNING_OUT -> {
                        _error.value = SIGN_OUT_PENDING_REASON
                        onOrdinaryPaused(restored)
                        launchOrdinarySignOutRetry(restored, delayMs = 0L, resetAttempt = true)
                    }
                    AccessState.PAUSED -> {
                        onOrdinaryPaused(restored)
                        validateRestoredSession()
                    }
                    else -> validateRestoredSession()
                }
            }
        }
        if (sessionOwner.unsavedPauses().isNotEmpty()) schedulePausePersistRetry()
    }

    /**
     * Ends this controller before another one takes its place: its checks and retries stop, and an
     * answer that is still on its way writes nothing. An unfinished sign-out stays with
     * [sessionOwner], and the next controller finishes it.
     */
    fun retire() {
        synchronized(sessionPersistenceLock) {
            retired = true
            synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
        }
        dropPendingPairing()
        scope.cancel()
    }

    /** Runs [block] under [sessionPersistenceLock], or returns [ifRetired] once [retire] was called. */
    private inline fun <T> persistUnlessRetired(ifRetired: T, block: () -> T): T =
        synchronized(sessionPersistenceLock) { if (retired) ifRetired else block() }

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
            if (previous?.sessionId != account.sessionId) dropPendingPairing()
            val effective = if (account.sessionId.isBlank()) account.copy(sessionId = mintSessionId()) else account
            val nextAccess = when {
                effective.sessionState == SavedSessionState.SIGNING_OUT -> AccessState.SIGNING_OUT
                effective.sessionState == SavedSessionState.PAUSED ||
                    effective.reauthRequired ||
                    !effective.pendingRevocationEndpoint.isNullOrBlank() -> AccessState.PAUSED
                hostedReady -> AccessState.ACTIVE
                else -> AccessState.CLASSIFYING
            }
            val currentSnap = sessionOwner.snapshot.value
            if (nextAccess == AccessState.SIGNING_OUT && currentSnap.sessionId == effective.sessionId) {
                sessionOwner.publishSigningOut(effective.sessionId, effective)
            } else if (currentSnap.sessionId == effective.sessionId && currentSnap.access == nextAccess &&
                currentSnap.account?.hostedKeyring == true
            ) {
                // Token/profile update for the same live session: keep accessEpoch unchanged! A session handed
                // over by this controller gets a new one, so no answer asked for before still counts here.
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
            // Nothing hosted was open: this neither ends an ordinary sign-out that is still owed nor
            // decides about a saved session that could not be opened.
            if (previous == null && (sessionOwner.pendingSignOutAccount() != null || sessionOwner.savedSessionUnread)) return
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
        if (snap.access == AccessState.SIGNING_OUT || acct.sessionState == SavedSessionState.SIGNING_OUT) {
            return
        }
        if (snap.access == AccessState.ACTIVE) {
            val nextAccess = if (acct.sessionState == SavedSessionState.PAUSED ||
                acct.reauthRequired ||
                !acct.pendingRevocationEndpoint.isNullOrBlank()
            ) {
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
        if (cur.sessionState == SavedSessionState.SIGNING_OUT ||
            sessionOwner.snapshot.value.access == AccessState.SIGNING_OUT
        ) {
            return
        }
        if (cur.hostedKeyring) {
            hosted?.triggerSessionCheck()
        } else {
            validateRestoredSession()
        }
    }

    /** Retries an unfinished `SIGNING_OUT` transition (e.g., on Retry button, app resume, or unlock). */
    fun retryPendingSignOut() {
        if (retired) return
        val snap = sessionOwner.snapshot.value
        val failedSeal = sessionOwner.pendingSignOutAccount()
        if (snap.access == AccessState.STORAGE_ERROR && failedSeal != null) {
            launchOrdinarySignOutSealRetry(failedSeal, delayMs = 0L, resetAttempt = true)
            return
        }
        val acct = snap.account ?: return
        if (snap.access != AccessState.SIGNING_OUT && acct.sessionState != SavedSessionState.SIGNING_OUT) return
        if (acct.hostedKeyring) {
            hosted?.signOut()
        } else {
            launchOrdinarySignOutRetry(acct, delayMs = 0L, resetAttempt = true)
        }
    }

    /** Retries persisting an in-memory pause when storage was previously full. */
    fun retryPendingPausePersistence() {
        if (sessionOwner.unsavedPauses().isEmpty() && !sessionOwner.snapshot.value.pausePersistPending) return
        scope.launch(ioDispatcher) { savePendingPauses() }
    }

    /** Tries to save every pause that is not in the session file yet. True once there is none left. */
    private fun savePendingPauses(): Boolean = persistUnlessRetired(true) {
        val keptSaved = sessionOwner.unsavedPauses().count { !saveKeptPause(it) } == 0
        val snap = sessionOwner.snapshot.value
        val live = snap.account
        val allSaved = keptSaved &&
            if (live != null && snap.access == AccessState.PAUSED && snap.pausePersistPending) {
                (saveSessionChecked(live) && clearPausePersistPending(live.sessionId))
                    .also { if (it) sessionOwner.markPausePersisted(live.sessionId) }
            } else {
                true
            }
        // Under the lock, so a pause that is kept right after this starts a new job.
        if (allSaved) synchronized(stateLock) { pausePersistRetryJob = null }
        allSaved
    }

    /** Only over the file of the same session, never over a sign-out. True once nothing is left to save. */
    private fun saveKeptPause(kept: StoredAccount): Boolean {
        val sessionId = kept.sessionId
        val snap = sessionOwner.snapshot.value
        val live = snap.account?.takeIf { snap.sessionId == sessionId }
        val ended = live != null && (snap.access == AccessState.SIGNING_OUT || snap.access == AccessState.WIPING)
        val stored = inspectStoredSession()
        if (stored is StoredSessionCheck.Unreadable) return false
        if (ended || (stored as? StoredSessionCheck.Present)?.sessionId != sessionId) {
            sessionOwner.forgetUnsavedPause(sessionId)
            return true
        }
        val paused = live?.takeIf { it.sessionState == SavedSessionState.PAUSED } ?: kept
        val outcome = SessionSeal.sealBeforeChange(
            intent = SealIntent.PAUSE,
            persistPrimary = { saveSessionChecked(paused) },
            clearFallbackMarker = { clearPausePersistPending(sessionId) },
            persistFallbackMarker = { markPausePersistPending(sessionId) },
            destroySessionKey = destroySessionKey,
        )
        if (outcome is SealOutcome.Failed || outcome is SealOutcome.SealedFallback) return false
        sessionOwner.forgetUnsavedPause(sessionId)
        if (outcome is SealOutcome.SealedPrimary && !outcome.fallbackMarkerLeft) sessionOwner.markPausePersisted(sessionId)
        return true
    }

    /**
     * Validates a restored self-hosted session against `/api/auth/me` (or resumes pending
     * two-endpoint revocation confirmation when a revocation marker was persisted).
     */
    fun validateRestoredSession() {
        val restored = _account.value ?: return
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring) return
        if (restored.sessionState == SavedSessionState.SIGNING_OUT ||
            sessionOwner.snapshot.value.access == AccessState.SIGNING_OUT
        ) {
            retryPendingSignOut()
            return
        }
        if (_handOverRefusal.value?.appliesTo(sessionOwner.snapshot.value) == true) {
            // The server's answer is known: only the hand-over is missing.
            scope.launch(ioDispatcher) { retryHandOver(attempt = 0) }
            return
        }
        if (restored.sessionToken.isBlank()) {
            synchronized(stateLock) {
                cancelOrdinaryBackgroundLocked()
            }
            onBeforeAccountChange(restored, null)
            val cleared = persistUnlessRetired(null) {
                runCatching { clearSessionIfMatches(restored.sessionId) }.getOrDefault(false).also {
                    if (it) sessionOwner.finishToNone(restored.sessionId)
                }
            } ?: return
            if (cleared) {
                _account.value = null
            } else {
                enterOrdinarySigningOut(restored)
            }
            return
        }
        val snap = sessionOwner.snapshot.value
        val job = synchronized(stateLock) {
            // The timer and every tap on "Try again" share one. After a refusal or a new sign-in its
            // answer would be dropped, so then a new one takes its place.
            val wanted = Triple(snap.sessionId, snap.accessEpoch, ordinaryRefusals)
            if (validationJob?.isActive == true && validationFor == wanted) return
            validationJob?.cancel()
            validationFor = wanted
            scope.launch(ioDispatcher, CoroutineStart.LAZY) { validation.withLock { validateNow(snap.sessionId) } }
                .also { validationJob = it }
        }
        trackCheck(job)
        job.start()
    }

    /** Only for the session it was asked for: another account may have signed in since. */
    private suspend fun validateNow(askedFor: String?) {
        val startSnap = sessionOwner.snapshot.value
        if (startSnap.sessionId != askedFor) return
        val restored = startSnap.account ?: return
        val sessionId = startSnap.sessionId ?: return
        val startEpoch = startSnap.accessEpoch
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring || restored.sessionToken.isBlank()) return
        if (startSnap.access == AccessState.SIGNING_OUT || restored.sessionState == SavedSessionState.SIGNING_OUT) {
            launchOrdinarySignOutRetry(restored, delayMs = 0L, resetAttempt = false)
            return
        }

        recheckWhileOrgInactive(sessionId)

        var current = restored
        val detectedMode = advertisesKeyring(current.origin, current.pin)
        when (detectedMode) {
            ServerMode.KEYRING -> {
                // A revocation still to be confirmed comes first; a valid answer hands over afterwards.
                if (current.pendingRevocationEndpoint.isNullOrBlank()) {
                    handOverOrdinaryToKeyring(sessionId, startEpoch, current)
                    return
                }
            }
            ServerMode.DENIED -> {
                clearDeniedOrdinarySession(sessionId, startEpoch, restored)
                return
            }
            ServerMode.ORDINARY -> {
                sessionOwner.setServerModeNotice(sessionId, noticed = false)
            }
            ServerMode.UNKNOWN -> Unit
        }

        val liveSnapAfterMode = sessionOwner.snapshot.value
        if (liveSnapAfterMode.sessionId != sessionId) return
        current = liveSnapAfterMode.account ?: return
        val meStartEpoch = liveSnapAfterMode.accessEpoch

        val pendingFrom = current.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
        if (pendingFrom != null) {
            val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = pendingFrom, refused = false) ?: return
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
        if (detectedMode == ServerMode.KEYRING) {
            // Confirmed meanwhile.
            handOverOrdinaryToKeyring(sessionId, meStartEpoch, current)
            return
        }

        val seen = ordinaryRefusals
        // The answer below decides whether the session opens. An outage is no refusal, so it opens
        // then too; a refusal pauses it without ever having been active.
        fun openIfOrdinary() {
            if (detectedMode != ServerMode.ORDINARY || current.keyringClassified) return
            commitOrdinarySessionUpdateIfCurrent(
                sessionId = sessionId,
                startAccessEpoch = meStartEpoch,
                allowResumeFromPaused = false,
                clearPendingRevocation = false,
                promoteToActiveIfClassifying = true,
                requireSaveSuccess = false,
            ) { it.copy(keyringClassified = true) }
        }
        try {
            val profile = authApi.fetchMe(current.origin, current.sessionToken, current.pin, notifyRejection = false)
            if (profile.id.isBlank()) {
                openIfOrdinary()
                return
            }
            if (current.userId.isNotBlank() && profile.id != current.userId) {
                // The sign-in belongs to somebody else now: what this user keeps here stays closed.
                if (sessionOwner.isRequestEpochCurrent(sessionId, meStartEpoch)) {
                    pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = null)
                }
                return
            }
            // Request-epoch fence (Security P2): an answer started before a pause can NEVER end it
            // or overwrite a pause on disk. Check, save, and state publication run atomically under
            // sessionPersistenceLock inside commitOrdinarySessionUpdateIfCurrent.
            if (!sessionOwner.isRequestEpochCurrent(sessionId, meStartEpoch)) return
            beforeOrdinarySessionSaveLockForTest?.invoke()
            val committed = commitOrdinarySessionUpdateIfCurrent(
                sessionId = sessionId,
                startAccessEpoch = meStartEpoch,
                allowResumeFromPaused = detectedMode == ServerMode.ORDINARY || current.keyringClassified,
                clearPendingRevocation = false,
                promoteToActiveIfClassifying = detectedMode == ServerMode.ORDINARY,
                requireSaveSuccess = true,
                refusalsSeen = seen,
            ) { latest ->
                latest.copy(
                    userId = profile.id,
                    username = profile.username,
                    displayName = profile.displayName,
                    role = profile.role,
                    orgId = profile.orgId,
                    keyringClassified = latest.keyringClassified || detectedMode == ServerMode.ORDINARY,
                    reauthRequired = false,
                    pendingRevocationEndpoint = null,
                    sessionState = SavedSessionState.ACTIVE,
                    pauseReason = null,
                )
            }
            if (committed == null) {
                // The profile could not be saved (a full disk); that doesn't keep the session closed.
                openIfOrdinary()
            } else if (committed.access == AccessState.ACTIVE) {
                ordinaryConfirmed = sessionId to elapsedMs()
                cancelOrdinaryBackgroundIfCurrent(sessionId, committed.accessEpoch)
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
                    pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = null, pauseReason = classified.code)
                }
                ClassifiedAuthResponse.NonSessionForbidden,
                ClassifiedAuthResponse.Outage,
                -> openIfOrdinary()
            }
        } catch (_: Exception) {
            // Preserve restored session on offline or transient server errors.
            openIfOrdinary()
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
        if (snap.access == AccessState.SIGNING_OUT || current.sessionState == SavedSessionState.SIGNING_OUT) return
        if (KeyringOriginPolicy.normalizeOrigin(current.origin) != normOrigin ||
            current.sessionToken != rejection.bearerToken
        ) {
            return
        }

        when (classified) {
            is ClassifiedAuthResponse.Revoked -> {
                if (confirmsRevocation(current, triggerPath)) {
                    val closedEpoch = closeForRemoval(sessionId, snap.accessEpoch)
                    if (closedEpoch != null) {
                        scope.launch(ioDispatcher) {
                            wipeRevokedOrdinaryAccount(sessionId, closedEpoch, current)
                        }.also(::trackCheck)
                        return
                    }
                    // The session changed just now, so the first answer no longer counts: this one is the first.
                }
                val pausedSnap = pauseOrdinaryAccount(sessionId, current, pendingRevocationFrom = triggerPath) ?: return
                val pausedAcct = pausedSnap.account ?: return
                val confirmPath = confirmPathFor(pausedAcct.pendingRevocationEndpoint ?: triggerPath)
                val alreadyConfirming = synchronized(stateLock) {
                    ordinaryConfirmJob?.isActive == true && ordinaryConfirmEpoch == pausedSnap.accessEpoch
                }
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
                val pausedSnap = pauseOrdinaryAccount(
                    sessionId,
                    current,
                    pendingRevocationFrom = null,
                    pauseReason = classified.code,
                ) ?: return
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

    /**
     * Single serialized function through which every ordinary session pause goes. Checks
     * `(sessionId, sameSession)`, persists `reauthRequired = true` (+ optional revocation marker),
     * and publishes [AccessState.PAUSED] atomically under [sessionPersistenceLock] so an outdated
     * `/api/auth/me` save can never overwrite a pause on disk. Teardown runs strictly outside locks.
     */
    private fun pauseOrdinaryAccount(
        sessionId: String,
        account: StoredAccount,
        pendingRevocationFrom: String?,
        pauseReason: String? = null,
        /** False when no answer of the server is behind this. */
        refused: Boolean = true,
        /** The access epoch the refused request was sent in, when only that one may be paused by it. */
        askedInEpoch: Long? = null,
    ): org.kysecurity.messages.core.session.SessionSnapshot? {
        val (published, saved, updatedAccount) = synchronized(sessionPersistenceLock) {
            if (retired) return null
            val currentSnap = sessionOwner.snapshot.value
            val live = currentSnap.account ?: return null
            if (currentSnap.sessionId != sessionId || !sameSession(live, account)) return null
            if (askedInEpoch != null && currentSnap.accessEpoch != askedInEpoch) return null
            if (currentSnap.access == AccessState.SIGNING_OUT || live.sessionState == SavedSessionState.SIGNING_OUT) {
                return null
            }
            if (refused) ordinaryRefusals++
            val mergedPending = live.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                ?: pendingRevocationFrom?.let(::normalizePath)
            val reason = AuthResponseClassifier.pauseReasonAfter(
                previous = live.pauseReason,
                answered = pauseReason,
                revocationPending = mergedPending != null,
            )
            val orgInactive = reason == AuthResponseClassifier.ORG_NOT_ACTIVE
            val errorMessage = if (orgInactive) KeyringLifecycle.ORG_INACTIVE_REASON else PAUSED_REAUTH_REASON
            val alreadyPausedTheSameWay = currentSnap.access == AccessState.PAUSED &&
                live.pendingRevocationEndpoint == mergedPending && orgInactive == orgInactive(live)
            if (alreadyPausedTheSameWay) {
                if (_error.value != errorMessage) _error.value = errorMessage
                if (sessionOwner.unsavedPause(sessionId) != null && !savePendingPauses()) schedulePausePersistRetry()
                return currentSnap
            }
            val updated = live.copy(
                reauthRequired = true,
                pendingRevocationEndpoint = mergedPending,
                sessionState = SavedSessionState.PAUSED,
                pauseReason = reason ?: if (mergedPending != null) "revocation_pending" else "reauth_required",
            )
            // Seal durably BEFORE publishing PAUSED: SessionStore -> fallback marker -> Keystore key deletion.
            val sealOutcome = SessionSeal.sealBeforeChange(
                intent = SealIntent.PAUSE,
                persistPrimary = { saveSessionChecked(updated) },
                clearFallbackMarker = { clearPausePersistPending(sessionId) },
                persistFallbackMarker = { markPausePersistPending(sessionId) },
                destroySessionKey = destroySessionKey,
            )
            val persistedOk = sealOutcome is SealOutcome.SealedPrimary && !sealOutcome.fallbackMarkerLeft
            // The marker names no revocation still to be confirmed, so the pause is kept until the file has it.
            if (sealOutcome is SealOutcome.Failed || sealOutcome is SealOutcome.SealedFallback) {
                sessionOwner.keepUnsavedPause(updated)
            } else {
                sessionOwner.forgetUnsavedPause(sessionId)
            }
            val nextSnap = if (sealOutcome is SealOutcome.Failed) {
                sessionOwner.publishStorageError(
                    reason = PAUSE_SEAL_FAILED_REASON,
                    sealedAccount = AccountNamespaceKey.of(updated),
                    onlyIfSessionMatches = sessionId,
                )
                sessionOwner.snapshot.value
            } else {
                sessionOwner.publishPaused(
                    sessionId = sessionId,
                    updatedAccount = updated,
                    pausePersistPending = !persistedOk,
                ) ?: return null
            }
            _account.value = nextSnap.account ?: updated
            _error.value = errorMessage
            Triple(nextSnap, persistedOk, updated)
        }
        onOrdinaryPaused(updatedAccount)
        if (!saved) {
            schedulePausePersistRetry()
        }
        recheckWhileOrgInactive(sessionId)
        return published
    }

    private fun orgInactive(account: StoredAccount?): Boolean =
        account?.pauseReason == AuthResponseClassifier.ORG_NOT_ACTIVE

    /** Asks again with growing waits, so access returns by itself once the organization is active. */
    private fun recheckWhileOrgInactive(sessionId: String) {
        fun waiting() = sessionOwner.snapshot.value.let {
            it.sessionId == sessionId && it.access == AccessState.PAUSED && orgInactive(it.account)
        }
        synchronized(stateLock) {
            if (!waiting() || orgRecheckJob?.isActive == true) return
            orgRecheckJob = scope.launch(ioDispatcher) {
                var attempt = 0
                while (true) {
                    delay(jitteredDelay(orgRecheckBackoffMs.getOrElse(attempt++) { orgRecheckBackoffMs.last() }))
                    if (!waiting()) return@launch
                    validateRestoredSession()
                }
            }
        }
    }

    /**
     * Single serialized function through which every ordinary resume, profile metadata save, and
     * initial mode-classification save goes. Checks `(sessionId, startAccessEpoch)` and pending
     * revocation state, persists to `SessionStore`, and publishes the updated snapshot atomically
     * under [sessionPersistenceLock], refusing any outdated save before it reaches `SessionStore`.
     */
    private fun commitOrdinarySessionUpdateIfCurrent(
        sessionId: String,
        startAccessEpoch: Long,
        allowResumeFromPaused: Boolean,
        clearPendingRevocation: Boolean,
        promoteToActiveIfClassifying: Boolean,
        requireSaveSuccess: Boolean,
        /** [ordinaryRefusals] when the check behind this was sent; needed to end a pause. */
        refusalsSeen: Long? = null,
        transform: (StoredAccount) -> StoredAccount,
    ): org.kysecurity.messages.core.session.SessionSnapshot? = persistUnlessRetired(null) {
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return@persistUnlessRetired null
        val snap = sessionOwner.snapshot.value
        val latest = snap.account ?: return@persistUnlessRetired null
        if (snap.access == AccessState.SIGNING_OUT ||
            snap.access == AccessState.WIPING ||
            snap.access == AccessState.NONE ||
            snap.access == AccessState.STORAGE_ERROR ||
            latest.sessionState == SavedSessionState.SIGNING_OUT
        ) {
            return@persistUnlessRetired null
        }
        if (snap.access == AccessState.PAUSED) {
            if (!allowResumeFromPaused) return@persistUnlessRetired null
            if (refusalsSeen != ordinaryRefusals) return@persistUnlessRetired null
            if (!clearPendingRevocation && !latest.pendingRevocationEndpoint.isNullOrBlank()) {
                return@persistUnlessRetired null
            }
            val resumed = transform(latest)
            if (!saveSessionChecked(resumed)) return@persistUnlessRetired null
            sessionOwner.forgetUnsavedPause(sessionId)
            if (!clearPausePersistPending(sessionId)) return@persistUnlessRetired null
            val published = sessionOwner.publishResumedIfCurrent(sessionId, startAccessEpoch, resumed)
                ?: return@persistUnlessRetired null
            _account.value = published.account
            _error.value = null
            return@persistUnlessRetired published
        }
        val updated = transform(latest)
        if (updated != latest) {
            val saved = saveSessionChecked(updated)
            if (requireSaveSuccess && !saved) return@persistUnlessRetired null
        }
        val published = sessionOwner.updateAccountInPlace(
            sessionId = sessionId,
            promoteToActiveIfClassifying = promoteToActiveIfClassifying &&
                !updated.reauthRequired &&
                updated.pendingRevocationEndpoint.isNullOrBlank(),
        ) { updated } ?: return@persistUnlessRetired null
        _account.value = published.account
        if (published.access == AccessState.ACTIVE) {
            _error.value = null
        }
        published
    }

    /** Goes on until the pause is saved or no longer counts. Also called by the keyring lifecycle's port. */
    fun schedulePausePersistRetry() {
        synchronized(stateLock) {
            if (pausePersistRetryJob?.isActive == true) return
            pausePersistRetryJob = scope.launch(ioDispatcher) {
                var attempt = 0
                do {
                    delay(jitteredDelay(confirmationBackoffMs.getOrElse(attempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }))
                    attempt++
                } while (!savePendingPauses())
            }
        }
    }

    /**
     * For a refusal that changes nothing else; [pauseOrdinaryAccount] counts its own. A late one,
     * for a session or a pause that is over, says nothing about the present one.
     */
    private fun noteOrdinaryRefusal(sessionId: String, startAccessEpoch: Long) = synchronized(sessionPersistenceLock) {
        if (sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) ordinaryRefusals++
    }

    private fun launchOrdinaryProbe(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        probePath: String,
    ) {
        synchronized(stateLock) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
            if (ordinaryProbeJob?.isActive == true && ordinaryProbeEpoch == startAccessEpoch) return
            ordinaryProbeJob?.cancel()
            ordinaryProbeEpoch = startAccessEpoch
            ordinaryProbeJob = scope.launch(ioDispatcher, CoroutineStart.LAZY) {
                val seen = ordinaryRefusals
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
                handleOrdinaryProbeResult(sessionId, startAccessEpoch, account, probePath, status, seen)
            }.also {
                trackCheck(it)
                it.start()
            }
        }
    }

    private suspend fun handleOrdinaryProbeResult(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        probePath: String,
        status: SessionCheckStatus,
        seen: Long,
    ) {
        val own = currentCoroutineContext()[Job]
        synchronized(stateLock) { if (ordinaryProbeJob === own) ordinaryProbeJob = null }
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
        val live = sessionOwner.snapshot.value.account ?: return
        if (!sameSession(live, account)) return
        when (status) {
            SessionCheckStatus.REVOKED -> {
                if (confirmsRevocation(live, probePath)) {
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
                    tryResumeOrdinaryFromMe(sessionId, startAccessEpoch, live, seen)
                }
            }
            SessionCheckStatus.ORG_NOT_ACTIVE -> pauseOrdinaryAccount(
                sessionId,
                live,
                pendingRevocationFrom = null,
                pauseReason = AuthResponseClassifier.ORG_NOT_ACTIVE,
                askedInEpoch = startAccessEpoch,
            )
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.EXPIRED,
            -> noteOrdinaryRefusal(sessionId, startAccessEpoch)
            SessionCheckStatus.TRANSIENT_ERROR -> Unit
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
            // One that is asking already is left to finish, unless its answer would no longer count.
            if (delayMs <= 0L && ordinaryConfirmJob?.isActive == true && !ordinaryConfirmWaits &&
                ordinaryConfirmEpoch == startAccessEpoch && ordinaryConfirmRefusals == ordinaryRefusals
            ) return
            ordinaryConfirmJob?.cancel()
            if (resetAttempt) ordinaryConfirmAttempt = 0
            ordinaryConfirmEpoch = startAccessEpoch
            ordinaryConfirmRefusals = ordinaryRefusals
            ordinaryConfirmWaits = delayMs > 0L
            val id = ++ordinaryConfirmId
            ordinaryConfirmJob = scope.launch(ioDispatcher, CoroutineStart.LAZY) {
                if (delayMs > 0L) {
                    delay(delayMs)
                    trackCheck(currentCoroutineContext().job)
                }
                if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return@launch
                val seen = synchronized(stateLock) {
                    if (id != ordinaryConfirmId) return@launch
                    ordinaryConfirmWaits = false
                    ordinaryRefusals.also { ordinaryConfirmRefusals = it }
                }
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
                handleOrdinaryConfirmResult(sessionId, startAccessEpoch, account, confirmPath, status, seen, id)
            }.also {
                if (delayMs <= 0L) trackCheck(it)
                it.start()
            }
        }
    }

    private suspend fun handleOrdinaryConfirmResult(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        confirmPath: String,
        status: SessionCheckStatus,
        seen: Long,
        id: Long,
    ) {
        val latest = synchronized(stateLock) { (id == ordinaryConfirmId).also { if (it) ordinaryConfirmJob = null } }
        if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
        val live = sessionOwner.snapshot.value.account ?: return
        // The keyring lifecycle asks again for a session handed over to it, and removes it completely.
        if (!sameSession(live, account) || live.hostedKeyring) return
        if (status == SessionCheckStatus.REVOKED && confirmsRevocation(live, confirmPath)) {
            wipeRevokedOrdinaryAccount(sessionId, startAccessEpoch, live)
            return
        }
        if (!latest) return
        when (status) {
            SessionCheckStatus.REVOKED -> {
                val other = confirmPathFor(live.pendingRevocationEndpoint ?: confirmPath)
                scheduleNextOrdinaryConfirmation(sessionId, startAccessEpoch, live, other, id)
            }
            SessionCheckStatus.VALID -> {
                when (tryResumeOrdinaryFromMe(sessionId, startAccessEpoch, live, seen)) {
                    OrdinaryResumeOutcome.RESUMED,
                    OrdinaryResumeOutcome.TERMINATED,
                    -> Unit
                    OrdinaryResumeOutcome.RETRY_LATER -> {
                        if (sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) {
                            scheduleNextOrdinaryConfirmation(sessionId, startAccessEpoch, live, confirmPath, id)
                        }
                    }
                }
            }
            SessionCheckStatus.TRANSIENT_ERROR,
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.EXPIRED,
            SessionCheckStatus.ORG_NOT_ACTIVE, // the revocation that waits for its answer stays the reason
            -> {
                if (status != SessionCheckStatus.TRANSIENT_ERROR) noteOrdinaryRefusal(sessionId, startAccessEpoch)
                scheduleNextOrdinaryConfirmation(sessionId, startAccessEpoch, live, confirmPath, id)
            }
        }
    }

    private enum class OrdinaryResumeOutcome {
        RESUMED,
        TERMINATED,
        RETRY_LATER,
    }

    /** [refused]: why an earlier try did not work, null for the first one. */
    private fun handOverOrdinaryToKeyring(
        sessionId: String,
        startEpoch: Long,
        current: StoredAccount,
        refused: String? = null,
        attempt: Int = 0,
    ) {
        // Reject stale adoption if the session was signed out or replaced while `/api/settings` was in flight,
        // or if another try has handed it over already.
        val stillCurrent: () -> Boolean = {
            !retired && HandOverRefusal(sessionId, startEpoch, "").appliesTo(sessionOwner.snapshot.value)
        }
        if (!stillCurrent()) return
        // Fail closed (owner decision, 10 Dec 2026): hand over to the hosted lifecycle
        // and close any ordinary engine; ordinary stores stay locked on disk (not deleted).
        if (!cancelOrdinaryBackgroundIfCurrent(sessionId, startEpoch)) return
        onOrdinaryPaused(current)
        if (hosted != null) {
            // [publishHostedAccount] calls [onBeforeAccountChange] once the session is saved, not before.
            hosted.adopt(
                current.copy(hostedKeyring = true),
                canCommit = { stillCurrent() && (refused == null || hosted.canTakeOver()) },
                onRefused = { reason ->
                    // No reason: something else came first. A later try then only waits for its turn.
                    (reason ?: refused)?.let { keepHandOverOpen(HandOverRefusal(sessionId, startEpoch, it), attempt) }
                },
            )
        } else {
            if (stillCurrent()) {
                sessionOwner.setServerModeNotice(sessionId, noticed = true)
            }
        }
    }

    /** Says why the hand-over did not work and tries it again with the usual backoff, or when the app comes back. */
    private fun keepHandOverOpen(refusal: HandOverRefusal, attempt: Int) = persistUnlessRetired(Unit) {
        // A storage error took the session's place and says so itself.
        if (!refusal.appliesTo(sessionOwner.snapshot.value)) return@persistUnlessRetired
        _handOverRefusal.value = refusal
        if (sessionOwner.unsavedPauses().isNotEmpty()) schedulePausePersistRetry()
        synchronized(stateLock) {
            handOverRetryJob?.cancel()
            handOverRetryJob = scope.launch(ioDispatcher) {
                delay(jitteredDelay(confirmationBackoffMs.getOrElse(attempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }))
                retryHandOver(attempt + 1)
            }
        }
    }

    private fun retryHandOver(attempt: Int) {
        val refusal = _handOverRefusal.value ?: return
        val snap = sessionOwner.snapshot.value
        val account = snap.account ?: return
        if (!refusal.appliesTo(snap)) return
        handOverOrdinaryToKeyring(refusal.sessionId, refusal.accessEpoch, account, refusal.reason, attempt)
    }

    private fun clearDeniedOrdinarySession(
        sessionId: String,
        startEpoch: Long,
        account: StoredAccount,
    ) {
        if (!cancelOrdinaryBackgroundIfCurrent(sessionId, startEpoch)) return
        onBeforeAccountChange(account, null)
        onOrdinaryPaused(account)
        persistUnlessRetired(Unit) {
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startEpoch)) return
            val sealOutcome = SessionSeal.sealBeforeChange(
                intent = SealIntent.DENIED_ORIGIN,
                persistPrimary = { clearSessionIfMatches(sessionId) },
                clearFallbackMarker = { clearDeniedPersistPending(sessionId) },
                persistFallbackMarker = { markDeniedPersistPending(sessionId) },
                destroySessionKey = destroySessionKey,
            )
            if (sealOutcome is SealOutcome.Failed) sessionOwner.keepUnsavedDenial(sessionId) else sessionOwner.forgetUnsavedDenial(sessionId)
            val fullyCleared = sealOutcome is SealOutcome.SealedPrimary &&
                !sealOutcome.fallbackMarkerLeft &&
                clearPausePersistPending(sessionId) &&
                clearSigningOutPersistPending(sessionId)
            if (fullyCleared) {
                sessionOwner.finishToNone(sessionId)
                _account.value = null
            } else {
                sessionOwner.publishStorageError(
                    reason = DENIED_ORIGIN_CLEANUP_REASON,
                    sealedAccount = AccountNamespaceKey.of(account),
                    onlyIfSessionMatches = sessionId,
                )
                dropAccountOfEndedSession(sessionId)
            }
        }
    }

    /**
     * A session whose removal has begun has no account any more, also while its cleanup still fails: the
     * recovery screen finishes that, and the sign-in screen follows. Another session's account stays.
     */
    private fun dropAccountOfEndedSession(sessionId: String) = synchronized(sessionPersistenceLock) {
        if (sessionOwner.snapshot.value.sessionId != sessionId && _account.value?.sessionId == sessionId) {
            _account.value = null
        }
    }

    private suspend fun tryResumeOrdinaryFromMe(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        seen: Long,
    ): OrdinaryResumeOutcome {
        return try {
            val profile = authApi.fetchMe(account.origin, account.sessionToken, account.pin, notifyRejection = false)
            if (profile.id.isBlank() || (account.userId.isNotBlank() && profile.id != account.userId)) {
                return OrdinaryResumeOutcome.RETRY_LATER
            }
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) {
                return OrdinaryResumeOutcome.TERMINATED
            }
            // Re-classify before resuming so a restored PAUSED session only becomes ACTIVE with
            // keyringClassified = true once this start has confirmed ORDINARY (fail-closed rule).
            when (advertisesKeyring(account.origin, account.pin)) {
                ServerMode.KEYRING -> {
                    handOverOrdinaryToKeyring(sessionId, startAccessEpoch, account)
                    return OrdinaryResumeOutcome.TERMINATED
                }
                ServerMode.DENIED -> {
                    clearDeniedOrdinarySession(sessionId, startAccessEpoch, account)
                    return OrdinaryResumeOutcome.TERMINATED
                }
                ServerMode.UNKNOWN -> {
                    return OrdinaryResumeOutcome.RETRY_LATER
                }
                ServerMode.ORDINARY -> {
                    sessionOwner.setServerModeNotice(sessionId, noticed = false)
                }
            }
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) {
                return OrdinaryResumeOutcome.TERMINATED
            }
            beforeOrdinarySessionSaveLockForTest?.invoke()
            val published = commitOrdinarySessionUpdateIfCurrent(
                sessionId = sessionId,
                startAccessEpoch = startAccessEpoch,
                allowResumeFromPaused = true,
                clearPendingRevocation = true,
                promoteToActiveIfClassifying = false,
                requireSaveSuccess = true,
                refusalsSeen = seen,
            ) { cur ->
                cur.copy(
                    userId = profile.id,
                    username = profile.username,
                    displayName = profile.displayName,
                    role = profile.role,
                    orgId = profile.orgId,
                    keyringClassified = true,
                    reauthRequired = false,
                    pendingRevocationEndpoint = null,
                    sessionState = SavedSessionState.ACTIVE,
                    pauseReason = null,
                )
            } ?: return OrdinaryResumeOutcome.RETRY_LATER
            if (published.access == AccessState.ACTIVE) {
                ordinaryConfirmed = sessionId to elapsedMs()
                cancelOrdinaryBackgroundIfCurrent(sessionId, published.accessEpoch)
                OrdinaryResumeOutcome.RESUMED
            } else {
                OrdinaryResumeOutcome.RETRY_LATER
            }
        } catch (e: AuthApiException) {
            when (val refusal = e.classification) {
                is ClassifiedAuthResponse.Pause -> pauseOrdinaryAccount(
                    sessionId,
                    account,
                    pendingRevocationFrom = null,
                    pauseReason = refusal.code,
                    askedInEpoch = startAccessEpoch,
                )
                is ClassifiedAuthResponse.Revoked -> {
                    if (confirmsRevocation(account, PATH_ME)) {
                        noteOrdinaryRefusal(sessionId, startAccessEpoch)
                        wipeRevokedOrdinaryAccount(sessionId, startAccessEpoch, account)
                        return OrdinaryResumeOutcome.TERMINATED
                    }
                    val paused = pauseOrdinaryAccount(
                        sessionId,
                        account,
                        pendingRevocationFrom = PATH_ME,
                        askedInEpoch = startAccessEpoch,
                    )
                    // With one pending already, the caller asks again.
                    if (account.pendingRevocationEndpoint.isNullOrBlank()) {
                        paused?.account?.let {
                            launchOrdinaryConfirmation(
                                sessionId = sessionId,
                                startAccessEpoch = paused.accessEpoch,
                                account = it,
                                confirmPath = PATH_SUITE_APPS,
                                delayMs = 0L,
                                resetAttempt = true,
                            )
                        }
                    }
                }
                ClassifiedAuthResponse.NonSessionForbidden,
                ClassifiedAuthResponse.Outage,
                -> Unit
            }
            OrdinaryResumeOutcome.RETRY_LATER
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            OrdinaryResumeOutcome.RETRY_LATER
        }
    }

    /** Nothing if a later confirmation than [after] was started meanwhile. */
    private fun scheduleNextOrdinaryConfirmation(
        sessionId: String,
        startAccessEpoch: Long,
        account: StoredAccount,
        confirmPath: String,
        after: Long,
    ) {
        synchronized(stateLock) {
            if (after != ordinaryConfirmId) return
            if (!sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return
            val baseDelay = confirmationBackoffMs
                .getOrElse(ordinaryConfirmAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
            ordinaryConfirmAttempt++
            launchOrdinaryConfirmation(
                sessionId, startAccessEpoch, account, confirmPath, delayMs = jitteredDelay(baseDelay), resetAttempt = false,
            )
        }
    }

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    /**
     * Raises the access epoch of a session whose removal is confirmed, so an answer still under way can't
     * open it again. Returns the new epoch, or null if [startAccessEpoch] is no longer current.
     */
    private fun closeForRemoval(sessionId: String, startAccessEpoch: Long): Long? = persistUnlessRetired(null) {
        val snap = sessionOwner.snapshot.value
        val live = snap.account
        if (live == null || live.hostedKeyring || !sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) {
            return@persistUnlessRetired null
        }
        // Refused only in a state no answer opens again (signing out, wiping, a storage error).
        sessionOwner.publishPaused(sessionId, live, snap.pausePersistPending)?.accessEpoch ?: startAccessEpoch
    }

    /**
     * Goes on to its end once it is confirmed: [closeForRemoval] has raised the epoch by then, so
     * nothing else would finish it before the next start.
     */
    private suspend fun wipeRevokedOrdinaryAccount(
        sessionId: String,
        requestEpoch: Long,
        account: StoredAccount,
    ) = withContext(NonCancellable) { wipeRevokedOrdinaryAccountNow(sessionId, requestEpoch, account) }

    private suspend fun wipeRevokedOrdinaryAccountNow(
        sessionId: String,
        requestEpoch: Long,
        account: StoredAccount,
    ) {
        val startAccessEpoch = closeForRemoval(sessionId, requestEpoch) ?: return
        val journal = wipeJournal
        val teardown = {
            synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
            _awaitingSsoPair.value = false
            _pendingMfa.value = null
            dropPendingPairing()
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
                reason = WipeJournal.REASON_ACCESS_ENDED,
                createdAtMs = nowMs(),
                confirmed = true,
            )
            // What is not cleaned up yet stays in the journal; the account is gone either way.
            try {
                val erased = WipeJournalExecutor.executeJournaledWipe(
                    owner = sessionOwner,
                    journal = journal,
                    entry = entry,
                    teardownOutsideGate = teardown,
                    clearSessionIfMatches = { sid ->
                        val cleared = clearSessionIfMatches(sid)
                        cleared && clearPausePersistPending(sid) && clearSigningOutPersistPending(sid)
                    },
                    wipeStoresVerified = { wipeOrdinaryLocalStoresVerified(account) },
                    inspectStoredSession = inspectStoredSession,
                    markWipePersistPending = markWipePersistPending,
                    clearWipePersistPending = clearWipePersistPending,
                    destroySessionKey = destroySessionKey,
                    discardSessionWithoutKey = discardSessionWithoutKey,
                    stillWanted = {
                        // Handed over while this waited for the lock: the keyring lifecycle removes it then.
                        !retired && sessionOwner.snapshot.value.let { it.sessionId != sessionId || it.account?.hostedKeyring != true }
                    },
                )
                if (erased && sessionOwner.snapshot.value.account == null) onEndedAccountErased()
            } finally {
                dropAccountOfEndedSession(sessionId)
            }
        } else {
            sessionOwner.transitionMutex.withLock {
                if (retired || !sessionOwner.isRequestEpochCurrent(sessionId, startAccessEpoch)) return@withLock
                // Seal durably BEFORE teardown even when no WipeJournal is configured.
                val preSeal = SessionSeal.sealBeforeChange(
                    intent = SealIntent.WIPE,
                    persistPrimary = { clearSessionIfMatches(sessionId) },
                    clearFallbackMarker = { clearWipePersistPending(sessionId) },
                    persistFallbackMarker = {
                        markWipePersistPending(
                            WipeJournalEntry(
                                sessionId = sessionId,
                                origin = account.origin,
                                userId = account.userId,
                                storageNamespace = account.storageNamespace,
                                hostedKeyring = false,
                                stage = WipeStage.COMMITTED,
                                reason = WipeJournal.REASON_ACCESS_ENDED,
                                createdAtMs = nowMs(),
                                confirmed = true,
                            ),
                        )
                    },
                    destroySessionKey = destroySessionKey,
                )
                if (sessionOwner.beginWiping(sessionId) == null) return@withLock
                teardown()
                val sessionCleared = preSeal is SealOutcome.SealedPrimary ||
                    runCatching { clearSessionIfMatches(sessionId) }.getOrDefault(false)
                val storesWiped = runCatching { wipeOrdinaryLocalStoresVerified(account) }.getOrDefault(false)
                val markersCleared = if (sessionCleared && storesWiped) {
                    clearPausePersistPending(sessionId) && clearSigningOutPersistPending(sessionId)
                } else {
                    false
                }
                if (sessionCleared && storesWiped && markersCleared) {
                    sessionOwner.finishToNone(sessionId)
                    _account.value = null
                } else {
                    sessionOwner.publishStorageError(
                        reason = "Could not verify local data cleanup. Unlock your device and tap Retry.",
                        sealedAccount = AccountNamespaceKey.of(account),
                        onlyIfSessionMatches = sessionId,
                    )
                    dropAccountOfEndedSession(sessionId)
                }
            }
        }
    }

    /**
     * Stops the checks of [sessionId] if it is still in [accessEpoch]. A pause that came meanwhile raised
     * the epoch, and its own check goes on. False if so, or once [retire] was called.
     */
    private fun cancelOrdinaryBackgroundIfCurrent(sessionId: String, accessEpoch: Long): Boolean = persistUnlessRetired(false) {
        sessionOwner.isRequestEpochCurrent(sessionId, accessEpoch).also { current ->
            if (current) synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
        }
    }

    private fun cancelOrdinaryBackgroundLocked() {
        ordinaryConfirmId++
        ordinaryConfirmJob?.cancel()
        ordinaryConfirmJob = null
        ordinaryProbeJob?.cancel()
        ordinaryProbeJob = null
        orgRecheckJob?.cancel()
        orgRecheckJob = null
        validationJob?.cancel()
        validationJob = null
        pausePersistRetryJob?.cancel()
        pausePersistRetryJob = null
        handOverRetryJob?.cancel()
        handOverRetryJob = null
        ordinarySignOutJob?.cancel()
        ordinarySignOutJob = null
        ordinaryConfirmAttempt = 0
        ordinarySignOutAttempt = 0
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
        if (retired || _busy.value) return
        // The demo would replace the only sign of it, and leaving the demo would show "signed out".
        if (retryUnfinishedSignOut()) return
        _error.value = null
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        dropPendingPairing()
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
                        dropPendingPairing()
                        // A review code is exchanged anew for each try, so nothing is kept for a retry.
                        finishPairing(authApi.verifyPairing(payload, deviceName), retryWith = null)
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
                val held = takePendingPairing()
                val cached = held?.takeIf { it.first == payload }?.second
                if (held != null && cached == null) endSessionLater(held.second.origin, held.second.pin, held.second.sessionToken)
                finishPairing(cached ?: authApi.verifyPairing(payload, deviceName), retryWith = payload)
            } catch (e: Exception) {
                _error.value = e.message ?: "Device pairing failed."
            } finally {
                _busy.value = false
            }
        }
    }

    /**
     * Explicit sign-out. Hosted keyring accounts delegate to [HostedSessionOwner.signOut] (Tier 1
     * wipe). Ordinary accounts enter the one-way persisted [SavedSessionState.SIGNING_OUT] state,
     * block all local content immediately, and finish to [AccessState.NONE] ONLY when:
     * 1. Server logout is confirmed or the token is durably queued (or no queue is configured), AND
     * 2. The saved local session file is durably removed (`clearSessionIfMatches` returns `true`).
     */
    fun signOut() {
        if (retired) return
        val previous = synchronized(stateLock) {
            val prev = _account.value
            if (prev?.sessionState != SavedSessionState.SIGNING_OUT) {
                cancelOrdinaryBackgroundLocked()
            }
            prev
        }
        _awaitingSsoPair.value = false
        _pendingMfa.value = null
        dropPendingPairing()
        _error.value = null
        if (previous?.hostedKeyring == true && hosted != null) {
            hosted.signOut()
            return
        }
        if (previous == null) {
            // A sign-out that could not be saved hides its account but is still owed to the server.
            if (retryUnfinishedSignOut()) return
            hosted?.signOut()
            if (!completeOrdinarySignOutWithoutAccount()) retryUnfinishedSignOut()
            return
        }
        if (previous.authMode == AuthMode.DEMO) {
            onBeforeAccountChange(previous, null)
            clearDemoState()
            sessionOwner.finishToNone(previous.sessionId)
            _account.value = null
            return
        }
        val signingOutAcct = enterOrdinarySigningOut(previous) ?: return
        proceedOrdinarySignOutAfterSeal(signingOutAcct)
    }

    /**
     * Goes on with a sign-out that is not finished yet; false if there is none. Also true, doing nothing,
     * while the saved session could not be opened: the recovery screen decides about it.
     */
    private fun retryUnfinishedSignOut(): Boolean {
        _error.value = sessionOwner.newSessionRefusal() ?: return false
        if (!sessionOwner.hasUnfinishedSignOut()) return true // a saved session waits to be opened, not to be ended
        if (sessionOwner.pendingSignOutAccount() == null && sessionOwner.snapshot.value.account == null) {
            hosted?.signOut()
        } else {
            retryPendingSignOut()
        }
        return true
    }

    private fun proceedOrdinarySignOutAfterSeal(signingOutAcct: StoredAccount) {
        if (retired) return
        val enqueuer = enqueueServerLogout
        val alreadySettled = synchronized(stateLock) { signingOutAcct.sessionId in settledServerLogoutSessions }
        val serverSettledNow = when {
            signingOutAcct.sessionToken.isEmpty() -> true
            alreadySettled -> true
            enqueuer == null -> {
                scope.launch(ioDispatcher) {
                    val ended = runCatching { authApi.logout(signingOutAcct.origin, signingOutAcct.sessionToken, signingOutAcct.pin) }.getOrDefault(false)
                    if (!ended) {
                        // No durable queue configured (unit test fallback).
                    }
                }
                true
            }
            else -> enqueuer(signingOutAcct.origin, signingOutAcct.pin, signingOutAcct.sessionToken)
        }
        if (serverSettledNow) {
            synchronized(stateLock) { settledServerLogoutSessions.add(signingOutAcct.sessionId) }
            if (tryCompleteOrdinarySignOutLocalRemoval(signingOutAcct.sessionId)) {
                return
            }
            // Session file could not be deleted yet: stay in SIGNING_OUT and retry deletion.
            val delayMs = nextSignOutRetryDelayMs(resetAttempt = true)
            launchOrdinarySignOutRetry(signingOutAcct, delayMs = delayMs, resetAttempt = false)
            return
        }
        // Queue is full or unreadable: stay in SIGNING_OUT, immediately attempt direct server
        // logout, and retry with jittered backoff until settled AND local file is deleted.
        _error.value = SIGN_OUT_PENDING_REASON
        launchOrdinarySignOutRetry(signingOutAcct, delayMs = 0L, resetAttempt = true)
    }

    /**
     * Atomically transitions an ordinary session into the one-way [AccessState.SIGNING_OUT] state,
     * persisting `sessionState = "signing_out"` before publishing (with a tiny fallback marker or
     * Keystore key destruction if disk is full), and tears down all active runtime surfaces outside locks.
     *
     * If every durable seal operation fails ([SealOutcome.Failed]), stops before queueing server
     * logout or removing the file, publishes [AccessState.STORAGE_ERROR] with a visible error, and
     * retries the durable seal with backoff before continuing.
     */
    private fun enterOrdinarySigningOut(account: StoredAccount): StoredAccount? {
        var sealFailed = false
        val signingOutAcct = synchronized(sessionPersistenceLock) {
            if (retired) return null
            val snap = sessionOwner.snapshot.value
            val live = snap.account ?: return null
            if (snap.sessionId != account.sessionId) return null
            if (live.hostedKeyring && hosted != null) {
                // The keyring lifecycle took this session over just before: only it can end it.
                hosted.signOut()
                return null
            }
            val updated = live.copy(
                sessionState = SavedSessionState.SIGNING_OUT,
                reauthRequired = true,
            )
            val sealOutcome = SessionSeal.sealBeforeChange(
                intent = SealIntent.SIGNING_OUT,
                persistPrimary = { saveSessionChecked(updated) },
                clearFallbackMarker = { clearSigningOutPersistPending(updated.sessionId) },
                persistFallbackMarker = { markSigningOutPersistPending(updated.sessionId) },
                destroySessionKey = destroySessionKey,
            )
            if (sealOutcome is SealOutcome.Failed) {
                sealFailed = true
                sessionOwner.recordPendingSignOut(updated.sessionId, updated)
                sessionOwner.publishStorageError(
                    reason = SIGN_OUT_PENDING_REASON,
                    sealedAccount = AccountNamespaceKey.of(updated),
                    onlyIfSessionMatches = updated.sessionId,
                )
                _error.value = SIGN_OUT_PENDING_REASON
                _account.value = null
                updated
            } else {
                sessionOwner.clearPendingSignOut(updated.sessionId)
                val saved = sealOutcome is SealOutcome.SealedPrimary && !sealOutcome.fallbackMarkerLeft
                val published = sessionOwner.publishSigningOut(
                    sessionId = updated.sessionId,
                    updatedAccount = updated,
                    signingOutPersistPending = !saved,
                ) ?: return null
                _account.value = published.account
                published.account ?: updated
            }
        }
        onBeforeAccountChange(account, null)
        onOrdinaryPaused(signingOutAcct)
        if (sealFailed) {
            val delayMs = nextSignOutRetryDelayMs(resetAttempt = true)
            launchOrdinarySignOutSealRetry(signingOutAcct, delayMs = delayMs, resetAttempt = false)
            return null
        }
        return signingOutAcct
    }

    private fun launchOrdinarySignOutSealRetry(
        account: StoredAccount,
        delayMs: Long,
        resetAttempt: Boolean,
    ) {
        synchronized(stateLock) {
            ordinarySignOutJob?.cancel()
            if (resetAttempt) ordinarySignOutAttempt = 0
            ordinarySignOutJob = scope.launch(ioDispatcher) {
                if (delayMs > 0L) delay(delayMs)
                val sealedNow = persistUnlessRetired(null) {
                    val pending = sessionOwner.pendingSignOutAccount()
                    val snap = sessionOwner.snapshot.value
                    if (pending?.sessionId != account.sessionId || snap.access != AccessState.STORAGE_ERROR) {
                        return@persistUnlessRetired null
                    }
                    val sealOutcome = SessionSeal.sealBeforeChange(
                        intent = SealIntent.SIGNING_OUT,
                        persistPrimary = { saveSessionChecked(pending) },
                        clearFallbackMarker = { clearSigningOutPersistPending(pending.sessionId) },
                        persistFallbackMarker = { markSigningOutPersistPending(pending.sessionId) },
                        destroySessionKey = destroySessionKey,
                    )
                    if (sealOutcome is SealOutcome.Failed) {
                        _error.value = SIGN_OUT_PENDING_REASON
                        return@persistUnlessRetired false
                    }
                    sessionOwner.clearPendingSignOut(pending.sessionId)
                    val saved = sealOutcome is SealOutcome.SealedPrimary && !sealOutcome.fallbackMarkerLeft
                    val published = sessionOwner.publishSession(
                        account = pending,
                        access = AccessState.SIGNING_OUT,
                        signingOutPersistPending = !saved,
                    )
                    _account.value = published.account
                    true
                }
                when (sealedNow) {
                    true -> proceedOrdinarySignOutAfterSeal(account)
                    false -> {
                        val nextDelay = nextSignOutRetryDelayMs(resetAttempt = false)
                        launchOrdinarySignOutSealRetry(account, delayMs = nextDelay, resetAttempt = false)
                    }
                    null -> Unit
                }
            }
        }
    }

    private fun tryCompleteOrdinarySignOutLocalRemoval(sessionId: String): Boolean =
        persistUnlessRetired(false) {
            val snap = sessionOwner.snapshot.value
            if (snap.sessionId != sessionId || snap.access != AccessState.SIGNING_OUT) {
                return@persistUnlessRetired false
            }
            val cleared = runCatching { clearSessionIfMatches(sessionId) }.getOrDefault(false)
            val markersCleared = if (cleared) {
                clearPausePersistPending(sessionId) && clearSigningOutPersistPending(sessionId)
            } else {
                false
            }
            if (!cleared || !markersCleared) {
                _error.value = SIGN_OUT_PENDING_REASON
                return@persistUnlessRetired false
            }
            synchronized(stateLock) {
                settledServerLogoutSessions.remove(sessionId)
                ordinarySignOutJob?.cancel()
                ordinarySignOutJob = null
                ordinarySignOutAttempt = 0
            }
            sessionOwner.finishToNone(sessionId)
            _account.value = null
            _error.value = null
            true
        }

    /** False, with nothing cleared, if a sign-out has begun meanwhile and is not finished. */
    private fun completeOrdinarySignOutWithoutAccount(): Boolean {
        onBeforeAccountChange(null, null)
        return persistUnlessRetired(true) {
            if (sessionOwner.newSessionRefusal() != null) return@persistUnlessRetired false
            runCatching { clearSession() }
            sessionOwner.finishToNone(null)
            _account.value = null
            _error.value = null
            true
        }
    }

    private fun launchOrdinarySignOutRetry(
        account: StoredAccount,
        delayMs: Long,
        resetAttempt: Boolean,
    ) {
        synchronized(stateLock) {
            ordinarySignOutJob?.cancel()
            if (resetAttempt) ordinarySignOutAttempt = 0
            ordinarySignOutJob = scope.launch(ioDispatcher) {
                if (delayMs > 0L) delay(delayMs)
                if (!tryFinishPendingOrdinarySignOut(account)) {
                    val snap = sessionOwner.snapshot.value
                    if (snap.sessionId == account.sessionId && snap.access == AccessState.SIGNING_OUT) {
                        val nextDelay = nextSignOutRetryDelayMs(resetAttempt = false)
                        launchOrdinarySignOutRetry(account, delayMs = nextDelay, resetAttempt = false)
                    }
                }
            }
        }
    }

    private fun nextSignOutRetryDelayMs(resetAttempt: Boolean): Long = synchronized(stateLock) {
        if (resetAttempt) ordinarySignOutAttempt = 0
        val base = confirmationBackoffMs
            .getOrElse(ordinarySignOutAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
        ordinarySignOutAttempt++
        jitteredDelay(base)
    }

    /**
     * Attempts both required postconditions for `SIGNING_OUT -> NONE`:
     * 1. Server logout confirmed (`CONFIRMED`/`EXPLICITLY_ENDED`) or durably queued (`enqueue == true`), AND
     * 2. Local session file durably removed (`clearSessionIfMatches == true`).
     */
    private fun tryFinishPendingOrdinarySignOut(account: StoredAccount): Boolean {
        if (retired) return false
        val snap = sessionOwner.snapshot.value
        if (snap.sessionId != account.sessionId || snap.access != AccessState.SIGNING_OUT) {
            return true
        }
        // Nothing on disk says so yet: seal first, as in [enterOrdinarySigningOut], then go on.
        if (sessionOwner.isSignOutPending(account.sessionId) && !sealRestoredSignOut(account.sessionId)) {
            _error.value = SIGN_OUT_PENDING_REASON
            return false
        }
        // If persisting `signing_out` had previously failed (e.g. full disk), retry saving it too.
        if (snap.signingOutPersistPending) {
            persistUnlessRetired(Unit) {
                val live = sessionOwner.snapshot.value
                val liveAcct = live.account
                if (live.sessionId == account.sessionId && live.access == AccessState.SIGNING_OUT && liveAcct != null) {
                    if (saveSessionChecked(liveAcct) && clearSigningOutPersistPending(account.sessionId)) {
                        sessionOwner.markSigningOutPersisted(account.sessionId)
                    }
                }
            }
        }
        val alreadySettled = synchronized(stateLock) { account.sessionId in settledServerLogoutSessions }
        val serverSettled = if (alreadySettled || account.sessionToken.isEmpty()) {
            true
        } else {
            if (retired) return false
            val enqueuer = enqueueServerLogout
            val queuedFirst = enqueuer?.invoke(account.origin, account.pin, account.sessionToken) ?: false
            if (queuedFirst) {
                true
            } else {
                val outcome = runCatching {
                    authApi.logoutAttempt(account.origin, account.sessionToken, account.pin)
                }.getOrDefault(org.kysecurity.messages.core.LogoutAttemptOutcome.RETRY)
                val directEnded = outcome == org.kysecurity.messages.core.LogoutAttemptOutcome.CONFIRMED ||
                    outcome == org.kysecurity.messages.core.LogoutAttemptOutcome.EXPLICITLY_ENDED
                directEnded || (!retired && (enqueuer?.invoke(account.origin, account.pin, account.sessionToken) ?: false))
            }
        }
        if (!serverSettled) {
            _error.value = SIGN_OUT_PENDING_REASON
            return false
        }
        synchronized(stateLock) { settledServerLogoutSessions.add(account.sessionId) }
        return tryCompleteOrdinarySignOutLocalRemoval(account.sessionId)
    }

    private fun sealRestoredSignOut(sessionId: String): Boolean = persistUnlessRetired(true) {
        val live = sessionOwner.snapshot.value
        val signingOut = live.account
        if (live.sessionId != sessionId || live.access != AccessState.SIGNING_OUT || signingOut == null) return true
        val outcome = SessionSeal.sealBeforeChange(
            intent = SealIntent.SIGNING_OUT,
            persistPrimary = { saveSessionChecked(signingOut) },
            clearFallbackMarker = { clearSigningOutPersistPending(sessionId) },
            persistFallbackMarker = { markSigningOutPersistPending(sessionId) },
            destroySessionKey = destroySessionKey,
        )
        if (outcome is SealOutcome.Failed) return false
        sessionOwner.clearPendingSignOut(sessionId)
        if (outcome is SealOutcome.SealedPrimary && !outcome.fallbackMarkerLeft) sessionOwner.markSigningOutPersisted(sessionId)
        true
    }

    /**
     * The server issued [verified]. Until the profile is there, this attempt owns it; after that [commitSession] does.
     * If the profile can't be fetched, it is kept for a retry with the same code, [retryWith], or ended.
     */
    private suspend fun finishPairing(verified: VerifiedPairing, retryWith: PairPayload?) {
        val session = try {
            authApi.completePairing(verified)
        } catch (e: Exception) {
            val kept = retryWith != null && persistUnlessRetired(false) {
                synchronized(stateLock) { pendingPairing = retryWith to verified }
                true
            }
            if (!kept) endSession(verified.origin, verified.pin, verified.sessionToken)
            throw e
        }
        commitSession(session)
    }

    private fun takePendingPairing(): Pair<PairPayload, VerifiedPairing>? = synchronized(stateLock) {
        pendingPairing.also { pendingPairing = null }
    }

    /** Nobody will retry the pairing that was kept: its session ends. */
    private fun dropPendingPairing() {
        takePendingPairing()?.second?.let { endSessionLater(it.origin, it.pin, it.sessionToken) }
    }

    /**
     * The only way a new session goes on: it is saved, handed to the hosted lifecycle, which saves it or calls
     * back, or, however this ends otherwise, ended on the server here, outside every lock.
     */
    private suspend fun commitSession(session: SignedInSession) {
        var settled = false
        try {
            commitSessionUnlessRetired(session) { settled = true }
        } catch (e: Throwable) {
            if (!settled) endSession(session.origin, session.pin, session.sessionToken)
            throw e
        }
        dropPendingPairing()
    }

    private fun failIfRetired() {
        if (retired) throw CancellationException("Replaced by a newer controller.")
    }

    /** Calls [onSettled] once the session is saved or handed over. Before that, every way out is an exception. */
    private suspend fun commitSessionUnlessRetired(session: SignedInSession, onSettled: () -> Unit) {
        failIfRetired()
        // A new sign-in must NEVER overwrite an unfinished SIGNING_OUT session: run the exact same
        // sign-out end check first, and refuse the new sign-in if the old session cannot finish.
        if (sessionOwner.hasUnfinishedSignOut()) {
            val currentSnap = sessionOwner.snapshot.value
            val pendingSignOut = currentSnap.account
            val finished = if (currentSnap.access != AccessState.SIGNING_OUT) {
                retryPendingSignOut()
                false
            } else if (pendingSignOut != null && !pendingSignOut.hostedKeyring) {
                tryFinishPendingOrdinarySignOut(pendingSignOut)
            } else {
                hosted?.signOut()
                sessionOwner.snapshot.value.access == AccessState.NONE
            }
            if (!finished || sessionOwner.snapshot.value.access == AccessState.SIGNING_OUT) {
                refuseNewSession()
            }
        }
        val pinned = session.paired && isHostedKeyringOrigin(session.origin)
        val mode = if (pinned) ServerMode.KEYRING else advertisesKeyring(session.origin, session.pin)
        if (mode == ServerMode.DENIED) throw DeniedOriginException()
        val hostedKeyring = mode == ServerMode.KEYRING
        val unverifiedBuild = pinned && !isAppLinkVerified(session.origin)
        val namespace = if (hostedKeyring) SessionStore.HOSTED_STORAGE_NAMESPACE else ""
        val namespaceKey = AccountNamespaceKey.of(session.origin, session.user.id, namespace)
        var anotherAccount = false
        var notSaved: String? = null
        val committed = sessionOwner.transitionMutex.withLock {
            // [retire] runs under this lock, so this holds until the end of the block.
            failIfRetired()
            // A sign-out may have begun while the server was asked for its mode.
            if (sessionOwner.newSessionRefusal() != null) return@withLock false
            anotherAccount = isAnotherAccountOpen(session)
            if (anotherAccount) return@withLock false
            // If an earlier confirmed wipe for this exact namespace failed verification, finish & verify it
            // before opening stores for the same user; other accounts are never blocked.
            val journal = wipeJournal
            if (journal != null) {
                val clean = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                    journal = journal,
                    key = namespaceKey,
                    wipeStoresVerified = wipeJournalEntryStoresVerified,
                    inspectStoredSession = inspectStoredSession,
                    clearSessionIfMatches = clearSessionIfMatches,
                    loadFallbackPendingWipes = { loadFallbackPendingWipes() + sessionOwner.unrecordedWipes() },
                    clearFallbackPendingWipe = { sid ->
                        clearWipePersistPending(sid).also { if (it) sessionOwner.forgetUnrecordedWipe(sid) }
                    },
                    persistenceLock = sessionPersistenceLock,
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
            // Nothing of the account still held is touched before the new session is saved.
            if (hostedKeyring && hosted != null) {
                hosted.adopt(
                    account = stored,
                    canCommit = { sessionOwner.newSessionRefusal() == null },
                    onRefused = { reason ->
                        if (!retired) {
                            if (reason != null) reopenHeldAccount() else retryPendingSignOut()
                            _error.value = refusalText(reason)
                        }
                        endSessionLater(session.origin, session.pin, session.sessionToken)
                    },
                )
                onSettled()
                return@withLock true
            }
            // Persist BEFORE publishing to the owner/UI so observers never read stale disk state.
            synchronized(sessionPersistenceLock) {
                failIfRetired()
                // A sign-out takes this lock too: it comes wholly before or wholly after.
                if (sessionOwner.newSessionRefusal() != null) return@synchronized false
                if (!saveSessionChecked(stored)) {
                    notSaved = KeyringLifecycle.SESSION_NOT_SAVED_REASON
                    return@synchronized false
                }
                onSettled()
                synchronized(stateLock) { cancelOrdinaryBackgroundLocked() }
                onBeforeAccountChange(_account.value, stored)
                val nextAccess = if (stored.keyringClassified) AccessState.ACTIVE else AccessState.CLASSIFYING
                sessionOwner.publishSession(stored, nextAccess)
                _account.value = stored
                true
            }
        }
        if (anotherAccount) refuseNewSession(KeyringLifecycle.ANOTHER_ACCOUNT_REASON)
        if (!committed) {
            if (notSaved == null) retryPendingSignOut()
            refuseNewSession(notSaved)
        }
    }

    /** The account on this phone has to sign out first: a new sign-in never takes its place. */
    private fun isAnotherAccountOpen(next: SignedInSession): Boolean {
        val open = _account.value ?: return false
        return open.authMode != AuthMode.DEMO &&
            (open.userId != next.user.id || KeyringOriginPolicy.normalizeOrigin(open.origin) != KeyringOriginPolicy.normalizeOrigin(next.origin))
    }

    /** The new session never replaces the saved one; [commitSession] ends it. */
    private fun refuseNewSession(reason: String? = null): Nothing = throw IllegalStateException(refusalText(reason))

    private fun refusalText(reason: String?) = reason ?: sessionOwner.newSessionRefusal() ?: SIGN_OUT_PENDING_REASON

    /** The hosted lifecycle closed the engine of the account still held: a new access epoch opens it again. */
    private fun reopenHeldAccount() = persistUnlessRetired(Unit) {
        val held = sessionOwner.snapshot.value
        val account = held.account
        if (account != null && !account.hostedKeyring && held.access == AccessState.ACTIVE) {
            sessionOwner.publishSession(account, AccessState.ACTIVE)
        }
    }

    /**
     * Tells the server, now or later, that nobody will use this session. Asks over the network, so never under a
     * lock. After [retire] the queue comes first, because it outlives this controller. If the server doesn't answer
     * and the queue is full or can't be written, nothing on this device can end the session any more: it stays
     * until it expires or is removed on the server.
     */
    private fun endSession(origin: String, pin: String?, token: String) {
        val queue = { enqueueServerLogout?.invoke(origin, pin, token) ?: false }
        val queueFirst = retired
        if (queueFirst && queue()) return
        val ended = runCatching { authApi.logout(origin, token, pin) }.getOrDefault(false)
        if (!ended && !queueFirst && !queue()) {
            // As above: nothing more can be done here.
        }
    }

    /** [endSession] for callers that hold a lock or are on the main thread. Not in [scope]: [retire] cancels that. */
    private fun endSessionLater(origin: String, pin: String?, token: String) {
        CoroutineScope(ioDispatcher).launch { endSession(origin, pin, token) }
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

    /**
     * Whether a "revoked" from [path] confirms the one [account] has pending. Only `/api/v1/suite/apps`
     * and `/api/auth/me` can, each for any other path. An ordinary route only starts the check.
     */
    private fun confirmsRevocation(account: StoredAccount, path: String): Boolean {
        val pending = account.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }?.let(::normalizePath) ?: return false
        val second = normalizePath(path)
        return pending != second && (second == PATH_SUITE_APPS || second == PATH_ME)
    }

    private fun confirmPathFor(triggerPath: String): String =
        if (normalizePath(triggerPath) == PATH_SUITE_APPS) PATH_ME else PATH_SUITE_APPS

    private fun otherConfirmPath(path: String): String =
        if (normalizePath(path) == PATH_SUITE_APPS) PATH_ME else PATH_SUITE_APPS

    companion object {
        const val PAUSED_REAUTH_REASON = "Syncing is paused. Sign in again to continue."
        const val SIGN_OUT_PENDING_REASON = "Could not finish signing out with the server yet. Please try again when connected."
        const val DENIED_ORIGIN_CLEANUP_REASON = "Could not remove blocked session from storage. Unlock your device and tap Retry."
        const val PAUSE_SEAL_FAILED_REASON = "Could not save session lock state. Unlock your device and tap Retry."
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
