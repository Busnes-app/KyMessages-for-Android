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
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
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
) {
    // A restored ordinary session is unclassified until this start's check succeeds: a stored
    // "classified" flag is never trusted on its own, so no engine opens before the check.
    private val _account = MutableStateFlow(
        loadSession()?.let { if (!it.hostedKeyring && it.authMode != AuthMode.DEMO) it.copy(keyringClassified = false) else it },
    )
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
    private var sessionGeneration = 0L
    private var ordinaryConfirmJob: Job? = null
    private var ordinaryProbeJob: Job? = null
    private var ordinaryConfirmAttempt = 0

    init {
        authApi.onAuthenticatedRejection = { rejection ->
            hosted?.onRejection(rejection)
            onOrdinaryRejection(rejection)
        }
        val restored = _account.value
        if (restored != null) {
            onBeforeAccountChange(null, restored)
            if (!restored.hostedKeyring && restored.authMode != AuthMode.DEMO &&
                (restored.reauthRequired || !restored.pendingRevocationEndpoint.isNullOrBlank())
            ) {
                onOrdinaryPaused(restored)
            }
            validateRestoredSession()
        }
    }

    /** Called only by the keyring lifecycle, which owns hosted sessions. */
    fun publishHostedAccount(account: StoredAccount?) {
        val previous = synchronized(stateLock) {
            val prev = _account.value
            if (!sameAccountOwner(prev, account)) {
                sessionGeneration++
                cancelOrdinaryBackgroundLocked()
            }
            prev
        }
        onBeforeAccountChange(previous, account)
        if (account != null) {
            _pendingMfa.value = null
            _awaitingSsoPair.value = false
            _error.value = null
        }
        _account.value = account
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
                sessionGeneration++
                cancelOrdinaryBackgroundLocked()
            }
            onBeforeAccountChange(restored, null)
            runCatching { clearSession() }
            _account.value = null
            return
        }
        // One check at a time, each starting from the account the previous one left: overlapping
        // checks could publish "ordinary" while a later "keyring" answer missed the session.
        scope.launch(ioDispatcher) { validation.withLock { validateNow() } }
    }

    private fun validateNow() {
        val (restored, startGen) = synchronized(stateLock) {
            val cur = _account.value ?: return
            if (cur.authMode == AuthMode.DEMO || cur.hostedKeyring || cur.sessionToken.isBlank()) return
            cur to sessionGeneration
        }
        // Re-checked at every start: a server that now requires keyring takes the session to the
        // lifecycle, and once keyring, an origin never goes back (KeyringClassifier).
        var current = restored
        when (advertisesKeyring(current.origin, current.pin)) {
            ServerMode.KEYRING -> {
                val adopt = synchronized(stateLock) {
                    if (sessionGeneration != startGen || _account.value != restored) return
                    sessionGeneration++
                    cancelOrdinaryBackgroundLocked()
                    current.copy(hostedKeyring = true)
                }
                hosted?.adopt(adopt)
                return
            }
            ServerMode.DENIED -> {
                synchronized(stateLock) {
                    if (sessionGeneration != startGen || _account.value != restored) return
                    sessionGeneration++
                    cancelOrdinaryBackgroundLocked()
                }
                onBeforeAccountChange(restored, null)
                runCatching { clearSession() }
                _account.value = null
                return
            }
            ServerMode.ORDINARY -> current = current.copy(keyringClassified = true)
            ServerMode.UNKNOWN -> Unit
        }
        keepClassification(startGen, restored, current)

        val pendingFrom = current.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
        if (pendingFrom != null) {
            val paused = pauseOrdinaryAccount(startGen, current, pendingRevocationFrom = pendingFrom) ?: return
            launchOrdinaryConfirmation(
                gen = startGen,
                account = paused,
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
            val refreshed = current.copy(
                userId = profile.id,
                username = profile.username,
                displayName = profile.displayName,
                role = profile.role,
                orgId = profile.orgId,
                reauthRequired = false,
                pendingRevocationEndpoint = null,
            )
            synchronized(stateLock) {
                if (sessionGeneration != startGen || !sameSession(_account.value, current)) return
                if (_account.value != refreshed) {
                    runCatching { saveSession(refreshed) }
                    _account.value = refreshed
                }
                _error.value = null
            }
        } catch (e: AuthApiException) {
            if ((e.statusCode != 401 && e.statusCode != 403) || !e.isApiFormat) return
            val isExplicitRevocation = e.errorCode == "session_revoked" || e.errorCode == "device_revoked"
            if (isExplicitRevocation) {
                val paused = pauseOrdinaryAccount(startGen, current, pendingRevocationFrom = PATH_ME) ?: return
                launchOrdinaryConfirmation(
                    gen = startGen,
                    account = paused,
                    confirmPath = PATH_SUITE_APPS,
                    delayMs = 0L,
                    resetAttempt = true,
                )
            } else {
                pauseOrdinaryAccount(startGen, current, pendingRevocationFrom = null)
            }
        } catch (_: Exception) {
            // Preserve restored session on offline or transient server errors.
        }
    }

    /** Handles authenticated 401/403 (and `/api/auth/me` `authenticated: false`) for ordinary sessions. */
    private fun onOrdinaryRejection(rejection: AuthenticatedRejection) {
        if (rejection.statusCode != 401 && rejection.statusCode != 403) return
        if (rejection.statusCode == 403 && rejection.errorCode == "reauthentication_required") return
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(rejection.origin)
        val triggerPath = normalizePath(rejection.path)

        val (current, gen) = synchronized(stateLock) {
            val acct = _account.value ?: return
            if (acct.hostedKeyring || acct.authMode == AuthMode.DEMO) return
            if (KeyringOriginPolicy.normalizeOrigin(acct.origin) != normOrigin || acct.sessionToken != rejection.bearerToken) {
                return
            }
            acct to sessionGeneration
        }

        when (rejection.errorCode) {
            "session_revoked", "device_revoked" -> {
                val existingPending = current.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (existingPending != null && normalizePath(existingPending) != triggerPath) {
                    wipeRevokedOrdinaryAccount(gen, current)
                    return
                }
                val paused = pauseOrdinaryAccount(gen, current, pendingRevocationFrom = triggerPath) ?: return
                val confirmPath = confirmPathFor(triggerPath)
                val alreadyConfirming = synchronized(stateLock) { ordinaryConfirmJob?.isActive == true }
                if (!alreadyConfirming) {
                    launchOrdinaryConfirmation(gen, paused, confirmPath, delayMs = 0L, resetAttempt = true)
                }
            }
            "session_expired", "device_expired" -> {
                pauseOrdinaryAccount(gen, current, pendingRevocationFrom = null)
            }
            else -> {
                if (rejection.statusCode == 401 || triggerPath in sessionPaths) {
                    val paused = pauseOrdinaryAccount(gen, current, pendingRevocationFrom = null) ?: return
                    if (paused.pendingRevocationEndpoint.isNullOrBlank()) {
                        launchOrdinaryProbe(gen, paused, confirmPathFor(triggerPath), resourceOnly = false)
                    }
                } else {
                    if (!current.reauthRequired && current.pendingRevocationEndpoint.isNullOrBlank()) {
                        launchOrdinaryProbe(gen, current, PATH_SUITE_APPS, resourceOnly = true)
                    }
                }
            }
        }
    }

    private fun pauseOrdinaryAccount(
        gen: Long,
        account: StoredAccount,
        pendingRevocationFrom: String?,
    ): StoredAccount? {
        val paused = synchronized(stateLock) {
            val live = _account.value ?: return null
            if (sessionGeneration != gen || !sameSession(live, account)) return null
            val mergedPending = live.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                ?: pendingRevocationFrom?.let(::normalizePath)
            val updated = live.copy(
                reauthRequired = true,
                pendingRevocationEndpoint = mergedPending,
            )
            if (updated != live) {
                runCatching { saveSession(updated) }
                _account.value = updated
            }
            _error.value = PAUSED_REAUTH_REASON
            updated
        }
        onOrdinaryPaused(paused)
        return paused
    }

    private fun launchOrdinaryProbe(
        gen: Long,
        account: StoredAccount,
        probePath: String,
        resourceOnly: Boolean,
    ) {
        synchronized(stateLock) {
            if (sessionGeneration != gen || ordinaryProbeJob?.isActive == true) return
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
                handleOrdinaryProbeResult(gen, account, probePath, status, resourceOnly)
            }
        }
    }

    private fun handleOrdinaryProbeResult(
        gen: Long,
        account: StoredAccount,
        probePath: String,
        status: SessionCheckStatus,
        resourceOnly: Boolean,
    ) {
        val live = synchronized(stateLock) {
            ordinaryProbeJob = null
            val cur = _account.value ?: return
            if (sessionGeneration != gen || !sameSession(cur, account)) return
            cur
        }
        when (status) {
            SessionCheckStatus.REVOKED -> {
                val existingPending = live.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (existingPending != null && normalizePath(existingPending) != normalizePath(probePath)) {
                    wipeRevokedOrdinaryAccount(gen, live)
                    return
                }
                val paused = pauseOrdinaryAccount(gen, live, pendingRevocationFrom = probePath) ?: return
                launchOrdinaryConfirmation(gen, paused, otherConfirmPath(probePath), delayMs = 0L, resetAttempt = true)
            }
            SessionCheckStatus.VALID -> {
                if (!resourceOnly && live.reauthRequired && live.pendingRevocationEndpoint.isNullOrBlank()) {
                    tryResumeOrdinaryFromMe(gen, live)
                }
            }
            SessionCheckStatus.UNAUTHENTICATED, SessionCheckStatus.EXPIRED -> {
                if (resourceOnly) {
                    pauseOrdinaryAccount(gen, live, pendingRevocationFrom = null)
                }
            }
            SessionCheckStatus.TRANSIENT_ERROR -> Unit
        }
    }

    private fun launchOrdinaryConfirmation(
        gen: Long,
        account: StoredAccount,
        confirmPath: String,
        delayMs: Long,
        resetAttempt: Boolean = false,
    ) {
        synchronized(stateLock) {
            if (sessionGeneration != gen) return
            ordinaryConfirmJob?.cancel()
            if (resetAttempt) ordinaryConfirmAttempt = 0
            ordinaryConfirmJob = scope.launch(ioDispatcher) {
                if (delayMs > 0L) delay(delayMs)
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
                handleOrdinaryConfirmResult(gen, account, confirmPath, status)
            }
        }
    }

    private fun handleOrdinaryConfirmResult(
        gen: Long,
        account: StoredAccount,
        confirmPath: String,
        status: SessionCheckStatus,
    ) {
        val live = synchronized(stateLock) {
            ordinaryConfirmJob = null
            val cur = _account.value ?: return
            if (sessionGeneration != gen || !sameSession(cur, account)) return
            cur
        }
        when (status) {
            SessionCheckStatus.REVOKED -> {
                wipeRevokedOrdinaryAccount(gen, live)
            }
            SessionCheckStatus.VALID -> {
                // Only a valid /api/auth/me answer for the exact same user clears the revocation marker.
                if (!tryResumeOrdinaryFromMe(gen, live)) {
                    val stillLive = synchronized(stateLock) {
                        val cur = _account.value
                        if (sessionGeneration == gen && sameSession(cur, live)) cur else null
                    } ?: return
                    scheduleNextOrdinaryConfirmation(gen, stillLive, confirmPath)
                }
            }
            SessionCheckStatus.TRANSIENT_ERROR,
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.EXPIRED,
            -> {
                scheduleNextOrdinaryConfirmation(gen, live, confirmPath)
            }
        }
    }

    private fun tryResumeOrdinaryFromMe(gen: Long, account: StoredAccount): Boolean {
        return try {
            val profile = authApi.fetchMe(account.origin, account.sessionToken, account.pin, notifyRejection = false)
            if (profile.id.isBlank() || (account.userId.isNotBlank() && profile.id != account.userId)) {
                return false
            }
            synchronized(stateLock) {
                val cur = _account.value ?: return false
                if (sessionGeneration != gen || !sameSession(cur, account)) return false
                cancelOrdinaryBackgroundLocked()
                val resumed = cur.copy(
                    userId = profile.id,
                    username = profile.username,
                    displayName = profile.displayName,
                    role = profile.role,
                    orgId = profile.orgId,
                    reauthRequired = false,
                    pendingRevocationEndpoint = null,
                )
                runCatching { saveSession(resumed) }
                _account.value = resumed
                _error.value = null
            }
            true
        } catch (e: AuthApiException) {
            if ((e.statusCode == 401 || e.statusCode == 403) &&
                (e.errorCode == "session_revoked" || e.errorCode == "device_revoked")
            ) {
                val pending = account.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
                if (pending != null && normalizePath(pending) != PATH_ME) {
                    wipeRevokedOrdinaryAccount(gen, account)
                }
            }
            false
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            false
        }
    }

    private fun scheduleNextOrdinaryConfirmation(gen: Long, account: StoredAccount, confirmPath: String) {
        val nextDelay = synchronized(stateLock) {
            if (sessionGeneration != gen || !sameSession(_account.value, account)) return
            val baseDelay = confirmationBackoffMs
                .getOrElse(ordinaryConfirmAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
            ordinaryConfirmAttempt++
            jitteredDelay(baseDelay)
        }
        launchOrdinaryConfirmation(gen, account, confirmPath, delayMs = nextDelay, resetAttempt = false)
    }

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    private fun wipeRevokedOrdinaryAccount(gen: Long, account: StoredAccount) {
        val revoked = synchronized(stateLock) {
            val live = _account.value ?: return
            if (sessionGeneration != gen || !sameSession(live, account)) return
            sessionGeneration++
            cancelOrdinaryBackgroundLocked()
            _awaitingSsoPair.value = false
            _pendingMfa.value = null
            pendingPairing = null
            _error.value = null
            _account.value = null
            live
        }
        onBeforeAccountChange(revoked, null)
        // Close engine and stop all writers first, clear session store, then wipe chat/crypto files & Keystore aliases.
        runCatching { clearSession() }
        runCatching { wipeOrdinaryLocalStores(revoked) }
    }

    private fun cancelOrdinaryBackgroundLocked() {
        ordinaryConfirmJob?.cancel()
        ordinaryConfirmJob = null
        ordinaryProbeJob?.cancel()
        ordinaryProbeJob = null
        ordinaryConfirmAttempt = 0
    }

    /** A profile outage must not undo a classification that succeeded. */
    private fun keepClassification(startGen: Long, restored: StoredAccount, classified: StoredAccount) {
        if (classified == restored) return
        synchronized(stateLock) {
            if (sessionGeneration == startGen && _account.value == restored) {
                runCatching { saveSession(classified) }
                _account.value = classified
            }
        }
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
        )
        val previous = synchronized(stateLock) {
            val prev = _account.value
            sessionGeneration++
            cancelOrdinaryBackgroundLocked()
            prev
        }
        onBeforeAccountChange(previous, demo)
        clearDemoState()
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
            val prev = _account.value
            sessionGeneration++
            cancelOrdinaryBackgroundLocked()
            prev
        }
        _awaitingSsoPair.value = false
        _pendingMfa.value = null
        pendingPairing = null
        _error.value = null
        if (previous?.hostedKeyring == true && hosted != null) {
            hosted.signOut()
            return
        }
        // No live session: a hosted one may still have left a subkey or stores after Tier 2/3.
        if (previous == null) hosted?.signOut()
        onBeforeAccountChange(previous, null)
        _account.value = null
        if (previous?.authMode == AuthMode.DEMO) {
            clearDemoState()
            return
        }
        clearSession()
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
        // Pairing can reach any server: one advertising keyring mode is a keyring account too.
        val mode = if (pinned) ServerMode.KEYRING else advertisesKeyring(session.origin, session.pin)
        if (mode == ServerMode.DENIED) {
            // Denied only after the server minted a session: revoke it and drop the cached token.
            pendingPairing = null
            runCatching { authApi.logout(session.origin, session.sessionToken, session.pin) }
            throw DeniedOriginException()
        }
        val hostedKeyring = mode == ServerMode.KEYRING
        val unverifiedBuild = pinned && !isAppLinkVerified(session.origin)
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
        )
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        val previous = synchronized(stateLock) {
            val prev = _account.value
            sessionGeneration++
            cancelOrdinaryBackgroundLocked()
            prev
        }
        if (hostedKeyring && hosted != null) {
            onBeforeAccountChange(previous, stored)
            hosted.adopt(stored)
            return
        }
        // Clear any previous owner's in-memory drafts/reply targets before publishing the new account.
        onBeforeAccountChange(previous, stored)
        // Persist before publishing to the UI so activity recreation never drops the session.
        saveSession(stored)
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
