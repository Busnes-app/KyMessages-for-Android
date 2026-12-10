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
import org.kysecurity.messages.core.AuthApiException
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

    init {
        if (_account.value != null) {
            validateRestoredSession()
        }
    }

    /**
     * Validates a restored session asynchronously against `/api/auth/me`.
     * Explicitly unauthenticated responses (401/403 or `authenticated=false`) clear the stale
     * session and return the UI to sign-in; transient network or 5xx failures preserve it.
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
            } catch (e: AuthApiException) {
                if ((e.statusCode == 401 || e.statusCode == 403) && _account.value == restored) {
                    if (restored.hostedKeyring) {
                        val status = when (e.errorCode) {
                            "session_revoked" -> SessionCheckStatus.REVOKED
                            "session_expired" -> SessionCheckStatus.EXPIRED
                            else -> authApi.checkSessionStatus(restored.origin, restored.sessionToken, restored.pin)
                        }
                        // Three-tier fail-closed 401 wipe rule (spec §4):
                        // - Tier 1 (explicit `session_revoked`): wipe subkey, Keystore alias, AND local E2EE/chat caches.
                        // - Tier 2 (confirmed bare `401` / `403`, e.g. purged 100-day tombstone): wipe subkey,
                        //   Keystore alias, and dead session token while preserving unsynced local stores.
                        // - Tier 3 (explicit `session_expired`): preserve cached subkey & local stores, clear session.
                        // - Transient / inconclusive (`TRANSIENT_ERROR` or `VALID`): leave subkey and session untouched.
                        when (status) {
                            SessionCheckStatus.REVOKED -> {
                                runCatching { onSessionRevoked(restored) }
                                _account.value = null
                            }
                            SessionCheckStatus.EXPIRED -> {
                                runCatching { onSessionExpired(restored) }
                                _account.value = null
                            }
                            SessionCheckStatus.UNAUTHENTICATED -> {
                                runCatching { onSessionUnauthenticated(restored) }
                                _account.value = null
                            }
                            SessionCheckStatus.TRANSIENT_ERROR, SessionCheckStatus.VALID -> {
                                // Leave cached subkey and restored session untouched (spec §4 tier 3).
                            }
                        }
                    } else {
                        runCatching { clearSession() }
                        _account.value = null
                    }
                }
            } catch (_: Exception) {
                // Preserve restored session on offline or transient server errors.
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
