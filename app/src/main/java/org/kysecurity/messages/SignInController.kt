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

    private val rejectionLock = Any()
    private val inFlightRejections = HashSet<String>()

    init {
        // Centralize 401/403 enforcement across every authenticated caller (startup validation,
        // chat, E2EE key server, calls REST/WebSocket, and background unread polling).
        authApi.onAuthenticatedRejection = ::handleAuthenticatedRejection
        if (_account.value != null) {
            validateRestoredSession()
        }
    }

    /**
     * Centralised authenticated `401`/`403` rejection handler invoked by [AuthApi] (and
     * `CallSocket`) on every authenticated caller, including startup validation, chat, key
     * server, calls, and background unread polling (spec #422 §4).
     *
     * Three-tier fail-closed policy for hosted keyring accounts:
     * - Tier 1 (`session_revoked` / `device_revoked`): wipe subkey, Keystore alias, session token,
     *   AND local E2EE/chat stores (`onSessionRevoked`).
     * - Tier 3 (explicit `session_expired` / `device_expired`): preserve cached subkey & local
     *   stores, clear session (`onSessionExpired`).
     * - Tier 2 (any other `401`, or `403` on session routes / unconfirmed): wipe subkey, Keystore
     *   alias, and dead token while preserving local stores (`onSessionUnauthenticated`).
     *   A diagnostic follow-up returning `5xx` (`TRANSIENT_ERROR`) or `200` (`VALID`) NEVER rescues
     *   a dead session. Only a transient failure on the *original* request leaves session & subkey intact.
     */
    internal fun handleAuthenticatedRejection(rejection: AuthenticatedRejection) {
        if (rejection.statusCode != 401 && rejection.statusCode != 403) return
        if (rejection.statusCode == 403 && rejection.errorCode == "reauthentication_required") return
        val active = synchronized(rejectionLock) {
            val current = _account.value ?: return
            if (current.authMode == AuthMode.DEMO) return
            if (KeyringOriginPolicy.normalizeOrigin(current.origin) != KeyringOriginPolicy.normalizeOrigin(rejection.origin)) {
                return
            }
            if (current.sessionToken != rejection.bearerToken) return
            val key = "${current.origin}\n${current.sessionToken}"
            if (!inFlightRejections.add(key)) return
            current
        }
        val key = "${active.origin}\n${active.sessionToken}"
        try {
            if (!active.hostedKeyring) {
                val sessionDead = rejection.statusCode == 401 ||
                    isSessionAuthPath(rejection.path) ||
                    rejection.errorCode == "session_revoked" ||
                    rejection.errorCode == "device_revoked" ||
                    rejection.errorCode == "session_expired" ||
                    rejection.errorCode == "device_expired"
                if (sessionDead && _account.value == active) {
                    runCatching { clearSession() }
                    _account.value = null
                }
                return
            }

            val tier = when (rejection.errorCode) {
                "session_revoked", "device_revoked" -> SessionCheckStatus.REVOKED
                "session_expired", "device_expired" -> SessionCheckStatus.EXPIRED
                else -> {
                    if (rejection.statusCode == 403 && !isSessionAuthPath(rejection.path)) {
                        // A bare 403 on a resource route (e.g. PUT /api/v1/to-device for an
                        // unverified device or non-member room) may be resource-scoped authz:
                        // keep the session only if /api/v1/suite/apps explicitly confirms VALID;
                        // otherwise apply the fail-closed tier.
                        val check = authApi.checkSessionStatus(active.origin, active.sessionToken, active.pin)
                        if (check == SessionCheckStatus.VALID) {
                            return
                        }
                        when (check) {
                            SessionCheckStatus.REVOKED -> SessionCheckStatus.REVOKED
                            SessionCheckStatus.EXPIRED -> SessionCheckStatus.EXPIRED
                            SessionCheckStatus.UNAUTHENTICATED,
                            SessionCheckStatus.TRANSIENT_ERROR,
                            SessionCheckStatus.VALID,
                            -> SessionCheckStatus.UNAUTHENTICATED
                        }
                    } else {
                        // Original response was 401 (any route) or 403 on a session/bootstrap route:
                        // the session is already rejected. Diagnostic check may ONLY upgrade to
                        // Tier 1 (REVOKED) or classify explicit EXPIRED (e.g. when /api/auth/me
                        // returned bare 401 / authenticated=false). TRANSIENT_ERROR or VALID on
                        // the diagnostic NEVER rescues the dead session -> Tier 2 (UNAUTHENTICATED).
                        val check = authApi.checkSessionStatus(active.origin, active.sessionToken, active.pin)
                        when (check) {
                            SessionCheckStatus.REVOKED -> SessionCheckStatus.REVOKED
                            SessionCheckStatus.EXPIRED -> SessionCheckStatus.EXPIRED
                            SessionCheckStatus.UNAUTHENTICATED,
                            SessionCheckStatus.TRANSIENT_ERROR,
                            SessionCheckStatus.VALID,
                            -> SessionCheckStatus.UNAUTHENTICATED
                        }
                    }
                }
            }

            if (_account.value != active) return
            when (tier) {
                SessionCheckStatus.REVOKED -> {
                    runCatching { onSessionRevoked(active) }
                    _account.value = null
                }
                SessionCheckStatus.EXPIRED -> {
                    runCatching { onSessionExpired(active) }
                    _account.value = null
                }
                SessionCheckStatus.UNAUTHENTICATED,
                SessionCheckStatus.TRANSIENT_ERROR,
                SessionCheckStatus.VALID,
                -> {
                    runCatching { onSessionUnauthenticated(active) }
                    _account.value = null
                }
            }
        } finally {
            synchronized(rejectionLock) {
                inFlightRejections.remove(key)
            }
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
        scope.launch(ioDispatcher) {
            try {
                val profile = authApi.fetchMe(restored.origin, restored.sessionToken, restored.pin)
                val refreshed = restored.copy(
                    userId = profile.id,
                    username = profile.username,
                    displayName = profile.displayName,
                    role = profile.role,
                    orgId = profile.orgId,
                    keyringState = profile.keyringState ?: restored.keyringState,
                )
                if (_account.value == restored && refreshed != restored) {
                    runCatching { saveSession(refreshed) }
                    _account.value = refreshed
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
        val previous = _account.value
        _account.value = null
        _awaitingSsoPair.value = false
        _pendingMfa.value = null
        pendingPairing = null
        _error.value = null
        if (previous?.authMode == AuthMode.DEMO) {
            clearDemoState()
            return
        }
        if (previous != null) {
            onSessionRevoked(previous)
        } else {
            clearSession()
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
        saveSession(stored)
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        _error.value = null
        _account.value = stored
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
        saveSession(stored)
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        _account.value = stored
    }
}
