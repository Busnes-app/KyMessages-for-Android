package org.kysecurity.messages

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthenticatedRejection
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
import org.kysecurity.messages.core.keyring.KeyringSessionCommit
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

data class PendingMfa(
    val origin: String,
    val pin: String?,
    val mfaToken: String,
)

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
    private val onSessionRevoked: (StoredAccount) -> Unit = { clearSession() },
    private val onSessionUnauthenticated: (StoredAccount) -> Unit = { onSessionRevoked(it) },
    private val onSessionExpired: (StoredAccount) -> Unit = { clearSession() },
    private val isHostedKeyringOrigin: (String) -> Boolean = { false },
    private val isAppLinkVerified: (String) -> Boolean = { false },
    private val reviewPairUrl: String = BuildConfig.REVIEW_PAIR_URL,
    private val reviewAppOrigin: String = BuildConfig.REVIEW_APP_ORIGIN,
    private val allowLoopbackReviewHttp: Boolean = false,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
) {
    private val _account = MutableStateFlow(loadSession())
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

    private data class SessionIdentity(
        val normalizedOrigin: String,
        val sessionToken: String,
    )

    /**
     * Strictly ordered rejection severity for hosted keyring sessions (spec #422 §4):
     * `REVOKED (Tier 1) > UNAUTHENTICATED (Tier 2) > EXPIRED (Tier 3) > NONE (keep)`.
     * Severity is monotonically non-decreasing per [SessionIdentity] so a slower diagnostic for an
     * unknown 401/403 can never suppress or downgrade a concurrent `session_revoked`.
     */
    private enum class RejectionSeverity(val rank: Int) {
        NONE(0),
        EXPIRED(1),
        UNAUTHENTICATED(2),
        REVOKED(3),
    }

    private data class RejectionState(
        var account: StoredAccount,
        var maxSeverity: RejectionSeverity = RejectionSeverity.NONE,
        var appliedSeverity: RejectionSeverity = RejectionSeverity.NONE,
        var diagnosticInFlight: Boolean = false,
    )

    private fun StoredAccount.sessionIdentity(): SessionIdentity =
        SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), sessionToken)

    private val rejectionLock = Any()
    private val sessionPersistLock = Any()
    private val activeRejections = HashMap<SessionIdentity, RejectionState>()

    init {
        // Centralize 401/403 enforcement across every authenticated caller (startup validation,
        // chat, E2EE key server, calls REST/WebSocket, and background unread polling).
        authApi.onAuthenticatedRejection = ::handleAuthenticatedRejection
        if (_account.value != null) {
            validateRestoredSession()
        }
    }

    /**
     * Centralised, severity-ordered authenticated `401`/`403` rejection pipeline invoked by
     * [AuthApi] (and `CallSocket`) across every authenticated caller, keyed on stable
     * [SessionIdentity] (`normalizedOrigin + sessionToken`) rather than whole-account equality
     * so concurrent profile refreshes never discard an in-flight classification.
     *
     * Severity dominance:
     * - Tier 1 (`REVOKED`: `session_revoked` / `device_revoked`): wipe subkey, Keystore alias,
     *   session token, AND local E2EE/chat stores (`onSessionRevoked`). Always dominates Tier 2/3
     *   and cuts through immediately even while a slow diagnostic is in flight.
     * - Tier 2 (`UNAUTHENTICATED`: any other `401`, or session-route / unconfirmed `403`, even if
     *   the diagnostic returns `5xx` or `200`): wipe subkey, Keystore alias, and dead token while
     *   preserving local stores (`onSessionUnauthenticated`). Dominates Tier 3 / keep.
     * - Tier 3 (`EXPIRED`: explicit `session_expired` / `device_expired`): preserve cached subkey
     *   and local stores, clear session (`onSessionExpired`).
     */
    internal fun handleAuthenticatedRejection(rejection: AuthenticatedRejection) {
        if (rejection.statusCode != 401 && rejection.statusCode != 403) return
        if (rejection.statusCode == 403 && rejection.errorCode == "reauthentication_required") return
        val identity = SessionIdentity(
            normalizedOrigin = KeyringOriginPolicy.normalizeOrigin(rejection.origin),
            sessionToken = rejection.bearerToken,
        )
        val directSeverity: RejectionSeverity? = when (rejection.errorCode) {
            "session_revoked", "device_revoked" -> RejectionSeverity.REVOKED
            "session_expired", "device_expired" -> RejectionSeverity.EXPIRED
            else -> null
        }
        val isResourceOnly403 = rejection.statusCode == 403 &&
            directSeverity == null &&
            !isSessionAuthPath(rejection.path)

        var immediateToApply: Pair<RejectionSeverity, StoredAccount>? = null
        var nonHostedClear = false
        var diagnosticTarget: Pair<RejectionState, StoredAccount>? = null

        synchronized(rejectionLock) {
            val current = _account.value
            val currentMatches = current != null &&
                current.authMode != AuthMode.DEMO &&
                current.sessionIdentity() == identity
            val state = if (currentMatches) {
                activeRejections.getOrPut(identity) { RejectionState(account = current) }.also {
                    it.account = current
                }
            } else {
                // Allow a stronger direct rejection (e.g. session_revoked arriving right after
                // Tier 2 cleared _account) to upgrade the already-tracked dead session.
                val existing = activeRejections[identity]
                if (existing != null && directSeverity != null && directSeverity.rank > existing.appliedSeverity.rank) {
                    existing
                } else {
                    return
                }
            }

            if (!state.account.hostedKeyring) {
                val sessionDead = directSeverity != null ||
                    rejection.statusCode == 401 ||
                    isSessionAuthPath(rejection.path)
                if (sessionDead && state.appliedSeverity == RejectionSeverity.NONE) {
                    state.maxSeverity = RejectionSeverity.REVOKED
                    state.appliedSeverity = RejectionSeverity.REVOKED
                    if (_account.value?.sessionIdentity() == identity) {
                        _account.value = null
                    }
                    nonHostedClear = true
                }
                return@synchronized
            }

            if (directSeverity != null) {
                if (directSeverity.rank > state.maxSeverity.rank) {
                    state.maxSeverity = directSeverity
                }
                // REVOKED cuts through immediately even if a diagnostic is in flight; EXPIRED
                // applies immediately only when no diagnostic is currently classifying a potentially
                // stronger rejection.
                val canApplyNow = state.maxSeverity == RejectionSeverity.REVOKED || !state.diagnosticInFlight
                if (canApplyNow && state.maxSeverity.rank > state.appliedSeverity.rank) {
                    val severity = state.maxSeverity
                    state.appliedSeverity = severity
                    if (_account.value?.sessionIdentity() == identity) {
                        _account.value = null
                    }
                    immediateToApply = severity to state.account
                }
                return@synchronized
            }

            // Unknown 401 or bare 403: if already applied at Tier 2/1 or diagnostic is already
            // running for this session identity, coalesce without starting a duplicate probe.
            if (state.appliedSeverity.rank >= RejectionSeverity.UNAUTHENTICATED.rank || state.diagnosticInFlight) {
                return@synchronized
            }
            state.diagnosticInFlight = true
            diagnosticTarget = state to state.account
        }

        if (nonHostedClear) {
            synchronized(sessionPersistLock) {
                runCatching { clearSession() }
            }
            return
        }
        immediateToApply?.let { (severity, targetAccount) ->
            synchronized(sessionPersistLock) {
                applyHostedRejectionSeverity(severity, targetAccount)
            }
            return
        }

        val (state, diagAccount) = diagnosticTarget ?: return
        val check = authApi.checkSessionStatus(diagAccount.origin, diagAccount.sessionToken, diagAccount.pin)
        val diagSeverity = when (check) {
            SessionCheckStatus.REVOKED -> RejectionSeverity.REVOKED
            SessionCheckStatus.EXPIRED -> RejectionSeverity.EXPIRED
            SessionCheckStatus.VALID -> if (isResourceOnly403) RejectionSeverity.NONE else RejectionSeverity.UNAUTHENTICATED
            SessionCheckStatus.UNAUTHENTICATED,
            SessionCheckStatus.TRANSIENT_ERROR,
            -> RejectionSeverity.UNAUTHENTICATED
        }

        var postDiagToApply: Pair<RejectionSeverity, StoredAccount>? = null
        synchronized(rejectionLock) {
            state.diagnosticInFlight = false
            val latest = _account.value
            val latestMatches = latest != null &&
                latest.authMode != AuthMode.DEMO &&
                latest.sessionIdentity() == identity
            if (latestMatches) {
                state.account = latest
            }
            if (diagSeverity.rank > state.maxSeverity.rank) {
                state.maxSeverity = diagSeverity
            }
            // Apply if this session identity is still active (even after a profile refresh) OR
            // if a weaker tier was already applied and this diagnostic upgraded its severity.
            val stillRelevant = latestMatches || state.appliedSeverity != RejectionSeverity.NONE
            if (stillRelevant && state.maxSeverity.rank > state.appliedSeverity.rank) {
                val severity = state.maxSeverity
                state.appliedSeverity = severity
                if (severity != RejectionSeverity.NONE && latestMatches) {
                    _account.value = null
                }
                postDiagToApply = severity to state.account
            }
        }

        postDiagToApply?.let { (severity, targetAccount) ->
            synchronized(sessionPersistLock) {
                applyHostedRejectionSeverity(severity, targetAccount)
            }
        }
    }

    private fun applyHostedRejectionSeverity(severity: RejectionSeverity, account: StoredAccount) {
        when (severity) {
            RejectionSeverity.REVOKED -> runCatching { onSessionRevoked(account) }
            RejectionSeverity.UNAUTHENTICATED -> runCatching { onSessionUnauthenticated(account) }
            RejectionSeverity.EXPIRED -> runCatching { onSessionExpired(account) }
            RejectionSeverity.NONE -> Unit
        }
    }

    private fun isSessionAuthPath(path: String): Boolean =
        path == "/api/auth/me" ||
            path == "/api/v1/suite/apps" ||
            path == "/api/v1/bootstrap" ||
            path == "/api/v1/ws"

    /**
     * Validates a restored session asynchronously against `/api/auth/me`.
     * Authenticated 401/403 rejections (including `authenticated=false`) are classified centrally
     * via [AuthApi.onAuthenticatedRejection] -> [handleAuthenticatedRejection]; transient network
     * or 5xx failures on `/api/auth/me` preserve both the restored session and cached subkey.
     */
    fun validateRestoredSession() {
        val restored = _account.value ?: return
        if (restored.authMode == AuthMode.DEMO) return
        if (restored.sessionToken.isBlank()) {
            runCatching { clearSession() }
            _account.value = null
            return
        }
        val restoredId = restored.sessionIdentity()
        scope.launch(ioDispatcher) {
            try {
                val profile = authApi.fetchMe(restored.origin, restored.sessionToken, restored.pin)
                synchronized(sessionPersistLock) {
                    val updated = synchronized(rejectionLock) {
                        val current = _account.value ?: return@synchronized null
                        if (current.sessionIdentity() != restoredId) return@synchronized null
                        val rej = activeRejections[restoredId]
                        if (rej != null && rej.appliedSeverity != RejectionSeverity.NONE) return@synchronized null
                        val refreshed = current.copy(
                            userId = profile.id,
                            username = profile.username,
                            displayName = profile.displayName,
                            role = profile.role,
                            orgId = profile.orgId,
                            keyringState = profile.keyringState ?: current.keyringState,
                        )
                        if (refreshed != current) {
                            _account.value = refreshed
                            rej?.account = refreshed
                            if (rej?.diagnosticInFlight == true) null else refreshed
                        } else {
                            null
                        }
                    }
                    if (updated != null) {
                        runCatching { saveSession(updated) }
                    }
                }
            } catch (_: Exception) {
                // Authenticated 401/403 rejections were already processed centrally by
                // AuthApi.onAuthenticatedRejection -> handleAuthenticatedRejection.
                // Preserve restored session and cached subkey on offline or transient 5xx errors.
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
        clearDemoState()
        _account.value = StoredAccount(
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

    fun signOut() {
        val previous = synchronized(sessionPersistLock) {
            val prev = synchronized(rejectionLock) {
                activeRejections.clear()
                val cur = _account.value
                _account.value = null
                cur
            }
            _awaitingSsoPair.value = false
            _pendingMfa.value = null
            pendingPairing = null
            _error.value = null
            if (prev?.authMode == AuthMode.DEMO) {
                clearDemoState()
                return
            }
            if (prev != null) {
                onSessionRevoked(prev)
            } else {
                clearSession()
            }
            prev
        }
        if (previous != null && previous.sessionToken.isNotEmpty()) {
            scope.launch(ioDispatcher) {
                runCatching {
                    authApi.logout(previous.origin, previous.sessionToken, previous.pin)
                }
            }
        }
    }

    fun commitKeyringSession(commit: KeyringSessionCommit) {
        val scope = commit.scope
        require(
            scope.issuer.isNotBlank() &&
                scope.orgId.isNotBlank() &&
                scope.userId.isNotBlank() &&
                scope.clientId.isNotBlank(),
        ) {
            "Hosted keyring session requires a complete verified keyring scope."
        }
        val session = commit.session
        val stored = StoredAccount(
            origin = session.origin,
            pin = session.pin,
            authMode = AuthMode.SESSION,
            userId = session.user.id,
            username = session.user.username,
            displayName = session.user.displayName,
            role = session.user.role,
            orgId = session.user.orgId,
            sessionToken = session.sessionToken,
            deviceName = session.deviceName,
            hostedKeyring = true,
            keyringUnverifiedBuild = false,
            keyringIssuer = scope.issuer,
            keyringOrgId = scope.orgId,
            keyringSubject = scope.userId,
            keyringClientId = scope.clientId,
            keyringState = commit.keyringState.ifBlank { "ready" },
        )
        synchronized(sessionPersistLock) {
            saveSession(stored)
            _pendingMfa.value = null
            _awaitingSsoPair.value = false
            _error.value = null
            synchronized(rejectionLock) {
                activeRejections.clear()
                _account.value = stored
            }
        }
    }

    private fun commitSession(session: SignedInSession) {
        val hostedKeyring = session.paired && isHostedKeyringOrigin(session.origin)
        val unverifiedBuild = hostedKeyring && !isAppLinkVerified(session.origin)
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
        )
        // Persist before publishing to the UI so activity recreation never drops the session.
        synchronized(sessionPersistLock) {
            saveSession(stored)
            _pendingMfa.value = null
            _awaitingSsoPair.value = false
            synchronized(rejectionLock) {
                activeRejections.clear()
                _account.value = stored
            }
        }
    }
}
