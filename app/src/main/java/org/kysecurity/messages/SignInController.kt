package org.kysecurity.messages

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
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
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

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

    init {
        // Hosted sessions get the spec §4 tiers from the lifecycle; it ignores tokens it does not own.
        hosted?.let { owner -> authApi.onAuthenticatedRejection = owner::onRejection }
        if (_account.value != null) {
            validateRestoredSession()
        }
    }

    /** Called only by the keyring lifecycle, which owns hosted sessions. */
    fun publishHostedAccount(account: StoredAccount?) {
        if (account != null) {
            _pendingMfa.value = null
            _awaitingSsoPair.value = false
            _error.value = null
        }
        _account.value = account
    }

    /**
     * Validates a restored self-hosted session against `/api/auth/me`. Explicitly
     * unauthenticated responses (401/403 or `authenticated=false`) clear the stale session;
     * transient network or 5xx failures preserve it. Hosted sessions are the lifecycle's.
     */
    fun validateRestoredSession() {
        val restored = _account.value ?: return
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring) return
        if (restored.sessionToken.isBlank()) {
            runCatching { clearSession() }
            _account.value = null
            return
        }
        // One check at a time, each starting from the account the previous one left: overlapping
        // checks could publish "ordinary" while a later "keyring" answer missed the session.
        scope.launch(ioDispatcher) { validation.withLock { validateNow() } }
    }

    private fun validateNow() {
        val restored = _account.value ?: return
        if (restored.authMode == AuthMode.DEMO || restored.hostedKeyring || restored.sessionToken.isBlank()) return
        // Re-checked at every start: a server that now requires keyring takes the session to the
        // lifecycle, and once keyring, an origin never goes back (KeyringClassifier).
        var current = restored
        when (advertisesKeyring(current.origin, current.pin)) {
            ServerMode.KEYRING -> {
                if (_account.value == restored) hosted?.adopt(current.copy(hostedKeyring = true))
                return
            }
            ServerMode.DENIED -> {
                if (_account.value == restored) {
                    runCatching { clearSession() }
                    _account.value = null
                }
                return
            }
            ServerMode.ORDINARY -> current = current.copy(keyringClassified = true)
            ServerMode.UNKNOWN -> Unit
        }
        try {
            val profile = authApi.fetchMe(restored.origin, restored.sessionToken, restored.pin)
            if (profile.id.isBlank() || (restored.userId.isNotBlank() && profile.id != restored.userId)) {
                keepClassification(restored, current)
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
            if (_account.value == restored && refreshed != restored) {
                runCatching { saveSession(refreshed) }
                _account.value = refreshed
            }
        } catch (e: AuthApiException) {
            val isExplicitRevocation = (e.statusCode == 401 || e.statusCode == 403) &&
                (e.errorCode == "session_revoked" || e.errorCode == "device_revoked")
            if (isExplicitRevocation && _account.value == restored) {
                val confirmed = authApi.checkSessionStatus(
                    origin = restored.origin,
                    sessionToken = restored.sessionToken,
                    pin = restored.pin,
                    path = "/api/v1/suite/apps",
                )
                if (confirmed == SessionCheckStatus.REVOKED && _account.value == restored) {
                    runCatching { clearSession() }
                    _account.value = null
                    return
                }
            }
            if ((e.statusCode == 401 || e.statusCode == 403) && _account.value == restored) {
                // Keep local state and session intact on unconfirmed 401/403; ask user to sign in again.
                val paused = current.copy(reauthRequired = true)
                if (paused != restored) {
                    runCatching { saveSession(paused) }
                    _account.value = paused
                }
                _error.value = "Syncing is paused. Sign in again to continue."
            } else {
                keepClassification(restored, current)
            }
        } catch (_: Exception) {
            // Preserve restored session on offline or transient server errors.
            keepClassification(restored, current)
        }
    }

    /** A profile outage must not undo a classification that succeeded. */
    private fun keepClassification(restored: StoredAccount, classified: StoredAccount) {
        if (classified != restored && _account.value == restored) {
            runCatching { saveSession(classified) }
            _account.value = classified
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
        )
        _pendingMfa.value = null
        _awaitingSsoPair.value = false
        if (hostedKeyring && hosted != null) {
            hosted.adopt(stored)
            return
        }
        // Persist before publishing to the UI so activity recreation never drops the session.
        saveSession(stored)
        _account.value = stored
    }
}
