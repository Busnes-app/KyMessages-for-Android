package org.kysecurity.messages.core.keyring

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.core.AccountProfile
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignedInSession
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.IdentityState
import org.kysecurity.messages.core.crypto.KeyServerStepUpException

/**
 * UI-observable state for the Wave 3 native Android keyring handoff and unlock lifecycle.
 */
sealed class KeyringUiState {
    data object Idle : KeyringUiState()

    data object Starting : KeyringUiState()

    data class BrowserPicker(
        val origin: String,
        val authorizeUrl: String,
        val browsers: List<AllowedBrowser>,
    ) : KeyringUiState()

    data class BrowserInstallRequired(
        val candidates: List<InstallCandidate>,
    ) : KeyringUiState()

    data class LinkHandlingDisabled(
        val host: String,
        val packageName: String,
    ) : KeyringUiState()

    data class UnverifiedBuild(
        val host: String,
    ) : KeyringUiState()

    data class AwaitingBrowser(
        val origin: String,
        val authorizeUrl: String,
        val browserPackage: String,
        val fresh: Boolean,
    ) : KeyringUiState()

    /**
     * Shown when the user returns to the app from Custom Tabs without a matching callback arriving
     * (spec §2.3 step 6: "no callback, Try again"). Pending X-Wing seed has already been wiped.
     */
    data class NoCallback(
        val origin: String,
        val fresh: Boolean,
    ) : KeyringUiState()

    data object Exchanging : KeyringUiState()

    data class Ready(
        val restoredSessions: Int = 0,
    ) : KeyringUiState()

    data class Skipped(
        val reason: String,
    ) : KeyringUiState()

    /**
     * Triggered when `PUT /api/v1/keys/master` returns `403 reauthentication_required` (`e2eeFresh`)
     * on the first keyring provisioning attempt; callers re-run `/native/start` ONCE with `fresh=true`.
     */
    data class StepUpRequired(
        val origin: String,
    ) : KeyringUiState()

    /**
     * Fail-closed locked state: never regenerates an existing account key and never prompts for a
     * per-app passphrase on hosted keyring sessions.
     */
    data class Locked(
        val reason: String,
        val host: String? = null,
        val isUnverifiedBuild: Boolean = false,
        val allowRetry: Boolean = true,
    ) : KeyringUiState()
}

data class KeyringSessionCommit(
    val session: SignedInSession,
    val scope: KeyringSubkeyScope?,
    val keyringState: String,
)

/**
 * Pure-Kotlin Wave 3 native keyring handoff coordinator (zero Android imports).
 *
 * Security invariants:
 * - Never wipes a live pending X-Wing seed on an unsolicited / state-mismatched callback Intent.
 * - Unconditionally zeroes ephemeral X-Wing seeds, unwrapped 32-byte subkeys, and derived master /
 *   backup wrap secrets in `finally` blocks.
 * - Wipes the cached subkey on `session_revoked`, sign-out, scope mismatch, or Keystore
 *   invalidation; preserves the cached subkey on `session_expired` so re-auth stays seamless.
 * - Retries `403 reauthentication_required` (`e2eeFresh`) with `fresh=true` at most ONCE.
 */
class KeyringHandoffCoordinator(
    private val authApi: AuthApi,
    private val vault: KeyringVault,
    private val stagingEnabled: Boolean = false,
    private val allowLoopbackHttp: Boolean = false,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + ioDispatcher),
    private val onCommitSession: (KeyringSessionCommit) -> Unit,
    private val onUnlockCrypto: suspend (SignedInSession, KeyringSubkeyScope, ByteArray) -> Int,
) {
    private val _state = MutableStateFlow<KeyringUiState>(KeyringUiState.Idle)
    val state: StateFlow<KeyringUiState> = _state.asStateFlow()

    @Volatile
    private var activeFlow: PendingNativeFlow? = null

    @Volatile
    private var activeDeviceName: String = "Android"

    private val lock = Any()

    fun resetToIdle() {
        clearPendingFlowLocked()
        _state.value = KeyringUiState.Idle
    }

    /**
     * Begins a hosted native keyring sign-in flow when [KeyringOriginPolicy.shouldUseKeyring] is
     * true for [origin]. Returns `true` if the keyring coordinator handled the action (either
     * launching Custom Tabs or surfacing a pre-flight / browser state), or `false` if this server
     * is non-keyring and the caller should use standard SSO.
     */
    fun beginSignIn(
        origin: String,
        settings: ServerSettings?,
        preflightResult: AppLinkPreflightResult,
        browserSelection: BrowserSelection,
        deviceName: String = "Android",
        pin: String? = null,
        fresh: Boolean = false,
        onLaunchBrowser: (browserPackage: String, authorizeUrl: String) -> Boolean,
    ): Boolean {
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(origin)
        if (!KeyringOriginPolicy.shouldUseKeyring(normOrigin, settings, stagingEnabled)) {
            return false
        }
        val host = KeyringOriginPolicy.hostOf(normOrigin)
        if (host.isNullOrBlank()) {
            _state.value = KeyringUiState.Locked(
                reason = "Invalid server origin.",
                allowRetry = true,
            )
            return true
        }
        when (preflightResult) {
            is AppLinkPreflightResult.LinkHandlingDisabled -> {
                clearPendingFlowLocked()
                _state.value = KeyringUiState.LinkHandlingDisabled(
                    host = preflightResult.host,
                    packageName = preflightResult.packageName,
                )
                return true
            }
            is AppLinkPreflightResult.UnverifiedBuild -> {
                clearPendingFlowLocked()
                _state.value = KeyringUiState.UnverifiedBuild(host = preflightResult.host)
                return true
            }
            AppLinkPreflightResult.Verified -> Unit
        }
        if (browserSelection is BrowserSelection.InstallRequired) {
            clearPendingFlowLocked()
            _state.value = KeyringUiState.BrowserInstallRequired(browserSelection.candidates)
            return true
        }

        val expectedIssuer = KeyringOriginPolicy.expectedIssuer(normOrigin, settings, stagingEnabled)
        if (expectedIssuer.isNullOrBlank()) {
            _state.value = KeyringUiState.Locked(
                reason = "Server did not advertise a keyring issuer.",
                host = host,
                allowRetry = true,
            )
            return true
        }
        val expectedClientId = KeyringOriginPolicy.expectedClientId(settings)
        val redirectUri = "$normOrigin${KeyringProtocol.CALLBACK_PATH}"

        activeDeviceName = deviceName.ifBlank { "Android" }
        clearPendingFlowLocked()
        _state.value = KeyringUiState.Starting

        scope.launch(ioDispatcher) {
            val creds = KeyringProtocol.generateEphemeralCredentials()
            var handedOffToPending = false
            try {
                val startResp = authApi.startNativeKeyringSignIn(
                    origin = normOrigin,
                    keyringPk = creds.keyringPk,
                    codeChallenge = creds.codeChallenge,
                    fresh = fresh,
                    pin = pin,
                )
                val validatedUrl = KeyringProtocol.assertNativeAuthorizeUrl(
                    rawUrl = startResp.authorizeUrl,
                    expectedIssuerOrigin = expectedIssuer,
                    expectedRedirectUri = redirectUri,
                    expectedKeyringPk = creds.keyringPk,
                    expectedCodeChallenge = creds.codeChallenge,
                    expectedState = startResp.state,
                    allowLoopbackHttp = allowLoopbackHttp,
                )
                val flow = PendingNativeFlow(
                    origin = normOrigin,
                    pin = pin,
                    expectedIssuer = expectedIssuer,
                    expectedClientId = expectedClientId,
                    redirectUri = redirectUri,
                    state = startResp.state,
                    keyringPk = creds.keyringPk,
                    seed = creds.seed,
                    codeVerifier = creds.codeVerifier,
                    codeChallenge = creds.codeChallenge,
                    expiresAtMs = clockMs() + KeyringProtocol.SEED_TTL_MS,
                    fresh = fresh,
                )
                synchronized(lock) {
                    activeFlow?.wipe()
                    activeFlow = flow
                    vault.savePendingFlow(flow)
                }
                handedOffToPending = true

                when (browserSelection) {
                    is BrowserSelection.Direct -> {
                        _state.value = KeyringUiState.AwaitingBrowser(
                            origin = normOrigin,
                            authorizeUrl = validatedUrl,
                            browserPackage = browserSelection.browser.packageName,
                            fresh = fresh,
                        )
                        val launched = runCatching {
                            onLaunchBrowser(browserSelection.browser.packageName, validatedUrl)
                        }.getOrDefault(false)
                        if (!launched) {
                            clearPendingFlowLocked()
                            _state.value = KeyringUiState.Locked(
                                reason = "Could not open ${browserSelection.browser.displayName}.",
                                host = host,
                                allowRetry = true,
                            )
                        }
                    }
                    is BrowserSelection.Picker -> {
                        _state.value = KeyringUiState.BrowserPicker(
                            origin = normOrigin,
                            authorizeUrl = validatedUrl,
                            browsers = browserSelection.browsers,
                        )
                    }
                    is BrowserSelection.InstallRequired -> {
                        clearPendingFlowLocked()
                        _state.value = KeyringUiState.BrowserInstallRequired(browserSelection.candidates)
                    }
                }
            } catch (e: Exception) {
                if (!handedOffToPending) {
                    creds.wipe()
                } else {
                    clearPendingFlowLocked()
                }
                _state.value = KeyringUiState.Locked(
                    reason = e.message ?: "Could not start sign-in.",
                    host = host,
                    allowRetry = true,
                )
            }
        }
        return true
    }

    /**
     * Completes launch after the user picks an allow-listed browser from [KeyringUiState.BrowserPicker].
     */
    fun launchPickedBrowser(
        browser: AllowedBrowser,
        onLaunchBrowser: (browserPackage: String, authorizeUrl: String) -> Boolean,
    ) {
        val current = _state.value as? KeyringUiState.BrowserPicker ?: return
        val flow = loadActiveFlowLocked()
        if (flow == null) {
            _state.value = KeyringUiState.NoCallback(origin = current.origin, fresh = false)
            return
        }
        _state.value = KeyringUiState.AwaitingBrowser(
            origin = current.origin,
            authorizeUrl = current.authorizeUrl,
            browserPackage = browser.packageName,
            fresh = flow.fresh,
        )
        val launched = runCatching { onLaunchBrowser(browser.packageName, current.authorizeUrl) }
            .getOrDefault(false)
        if (!launched) {
            clearPendingFlowLocked()
            _state.value = KeyringUiState.Locked(
                reason = "Could not open ${browser.displayName}.",
                host = KeyringOriginPolicy.hostOf(current.origin),
                allowRetry = true,
            )
        }
    }

    /**
     * Checks whether [rawUri] matches the active pending flow's host, path, and constant-time
     * `state` WITHOUT wiping or mutating the pending flow. Called by `KeyringCallbackActivity`
     * before touching the Intent or the live seed.
     */
    fun matchesActiveState(rawUri: String?): Boolean {
        val flow = loadActiveFlowLocked() ?: return false
        val host = KeyringOriginPolicy.hostOf(flow.origin) ?: return false
        val parsed = KeyringProtocol.parseCallbackUri(
            rawUri = rawUri,
            expectedHost = host,
            expectedState = flow.state,
            allowLoopbackHttp = allowLoopbackHttp,
        )
        // Wipe any decoded fragment copy from this probe call; real delivery parses again.
        if (parsed is CallbackParseResult.Success) {
            parsed.fragment?.wipe()
        }
        return parsed !is CallbackParseResult.Ignored
    }

    /**
     * Delivers a callback URI from `KeyringCallbackActivity` (which has already stripped
     * `intent.data = null`).
     *
     * Security invariant: if [rawUri] has a missing/mismatched `state` or wrong host/path,
     * returns immediately WITHOUT touching or wiping the live pending X-Wing seed.
     */
    fun deliverCallback(rawUri: String?) {
        val taken = synchronized(lock) {
            val flow = loadActiveFlowLocked() ?: return
            val host = KeyringOriginPolicy.hostOf(flow.origin) ?: return
            val parsed = KeyringProtocol.parseCallbackUri(
                rawUri = rawUri,
                expectedHost = host,
                expectedState = flow.state,
                allowLoopbackHttp = allowLoopbackHttp,
            )
            if (parsed is CallbackParseResult.Ignored) {
                return
            }
            activeFlow = null
            vault.clearPendingFlow()
            _state.value = KeyringUiState.Exchanging
            Triple(flow, host, parsed)
        }
        val (flow, host, parsed) = taken
        scope.launch(ioDispatcher) {
            val fragment = (parsed as? CallbackParseResult.Success)?.fragment
            try {
                if (clockMs() > flow.expiresAtMs) {
                    _state.value = KeyringUiState.Locked(
                        reason = "Sign-in expired before completing. Please try again.",
                        host = host,
                        allowRetry = true,
                    )
                    return@launch
                }
                when (parsed) {
                    CallbackParseResult.Ignored -> return@launch
                    is CallbackParseResult.OAuthError -> {
                        val msg = parsed.errorDescription.ifBlank { "Sign-in cancelled (${parsed.error})." }
                        _state.value = KeyringUiState.Locked(reason = msg, host = host, allowRetry = true)
                        return@launch
                    }
                    is CallbackParseResult.FragmentRejected -> {
                        _state.value = KeyringUiState.Locked(reason = parsed.message, host = host, allowRetry = true)
                        return@launch
                    }
                    is CallbackParseResult.Success -> {
                        completeExchange(flow, host, parsed.code, fragment)
                    }
                }
            } finally {
                flow.wipe()
                fragment?.wipe()
            }
        }
    }

    /**
     * Called from `MainActivity.onResume()`. If we were waiting on Custom Tabs and no matching
     * callback arrived, wipes the pending seed and shows the explicit "no callback, Try again" state.
     */
    fun onHostActivityResumed() {
        val awaiting = _state.value as? KeyringUiState.AwaitingBrowser ?: return
        clearPendingFlowLocked()
        _state.value = KeyringUiState.NoCallback(origin = awaiting.origin, fresh = awaiting.fresh)
    }

    /**
     * Unlocks (or provisions) a hosted keyring session from the cached Keystore subkey on app
     * relaunch. Zeroes the unwrapped subkey in `finally`. Never regenerates an existing account
     * identity and never falls back to a passphrase prompt on invalidation.
     */
    suspend fun unlockFromCache(
        session: SignedInSession,
        issuer: String,
        orgId: String,
        subject: String,
        clientId: String,
        unverifiedBuild: Boolean,
    ): KeyringUiState {
        if (unverifiedBuild) {
            val locked = KeyringUiState.Locked(
                reason = "Automatic encryption-key unlock is unavailable for this build signature.",
                host = KeyringOriginPolicy.hostOf(session.origin),
                isUnverifiedBuild = true,
                allowRetry = false,
            )
            _state.value = locked
            return locked
        }
        val host = KeyringOriginPolicy.hostOf(session.origin)
        return when (val loaded = vault.loadSubkey(issuer, orgId, subject, clientId)) {
            is SubkeyLoadResult.Loaded -> {
                try {
                    val restored = onUnlockCrypto(session, loaded.scope, loaded.subkey)
                    val ready = KeyringUiState.Ready(restored)
                    _state.value = ready
                    ready
                } catch (_: KeyServerStepUpException) {
                    val stepUp = KeyringUiState.StepUpRequired(session.origin)
                    _state.value = stepUp
                    stepUp
                } catch (e: Exception) {
                    val locked = KeyringUiState.Locked(
                        reason = e.message ?: "Could not unlock encryption keys.",
                        host = host,
                        allowRetry = true,
                    )
                    _state.value = locked
                    locked
                } finally {
                    loaded.subkey.fill(0)
                }
            }
            SubkeyLoadResult.Invalidated -> {
                vault.wipeSubkey()
                val locked = KeyringUiState.Locked(
                    reason = "Device security key was invalidated. Sign in again to restore encryption keys.",
                    host = host,
                    allowRetry = true,
                )
                _state.value = locked
                locked
            }
            SubkeyLoadResult.ScopeMismatch -> {
                vault.wipeSubkey()
                val locked = KeyringUiState.Locked(
                    reason = "Cached encryption key does not match this account. Sign in again.",
                    host = host,
                    allowRetry = true,
                )
                _state.value = locked
                locked
            }
            SubkeyLoadResult.Missing -> {
                val locked = KeyringUiState.Locked(
                    reason = "Encryption keys are locked on this device. Sign in again to unlock.",
                    host = host,
                    allowRetry = true,
                )
                _state.value = locked
                locked
            }
        }
    }

    /**
     * Explicit sign-out or `401 session_revoked` (device revocation / back-channel logout):
     * MUST wipe both the Keystore-backed subkey and any pending seed.
     */
    fun onSessionRevoked() {
        clearPendingFlowLocked()
        vault.wipeSubkey()
        _state.value = KeyringUiState.Idle
    }

    /**
     * Normal idle expiry (`401 session_expired`): clears any pending sign-in flow, but KEEPS the
     * Keystore-backed subkey intact so re-authentication stays seamless (spec §2.3 step 8).
     */
    fun onSessionExpired() {
        clearPendingFlowLocked()
        _state.value = KeyringUiState.Idle
    }

    private suspend fun completeExchange(
        flow: PendingNativeFlow,
        host: String,
        code: String,
        fragment: HandoffFragment?,
    ) {
        val exchange = try {
            authApi.exchangeNativeKeyringCode(
                origin = flow.origin,
                code = code,
                state = flow.state,
                codeVerifier = flow.codeVerifier,
                keyringPk = flow.keyringPk,
                pin = flow.pin,
            )
        } catch (e: AuthApiException) {
            val msg = if (e.errorCode == "code_expired") {
                "Sign-in code expired before completing. Tap Try again to restart."
            } else {
                e.message ?: "Could not complete sign-in."
            }
            _state.value = KeyringUiState.Locked(reason = msg, host = host, allowRetry = true)
            return
        } catch (e: Exception) {
            _state.value = KeyringUiState.Locked(
                reason = e.message ?: "Could not complete sign-in.",
                host = host,
                allowRetry = true,
            )
            return
        }

        val profile: AccountProfile = try {
            authApi.fetchMe(flow.origin, exchange.token, flow.pin)
        } catch (_: Exception) {
            AccountProfile(
                id = exchange.userId,
                username = exchange.userId,
                displayName = exchange.userId,
                role = "user",
                orgId = exchange.orgId,
                keyringState = null,
            )
        }
        val session = SignedInSession(
            origin = flow.origin,
            pin = flow.pin,
            sessionToken = exchange.token,
            user = profile,
            deviceName = activeDeviceName,
            paired = false,
        )

        if (!exchange.handoffExpected) {
            onCommitSession(
                KeyringSessionCommit(
                    session = session,
                    scope = null,
                    keyringState = profile.keyringState ?: "skipped",
                ),
            )
            _state.value = KeyringUiState.Skipped("Keyring handoff was not requested for this sign-in.")
            return
        }

        val binding = try {
            authApi.claimKeyringBinding(flow.origin, exchange.token, flow.pin)
        } catch (e: Exception) {
            _state.value = KeyringUiState.Locked(
                reason = e.message ?: "Could not verify keyring binding.",
                host = host,
                allowRetry = true,
            )
            return
        }

        if (binding == null) {
            _state.value = KeyringUiState.Locked(
                reason = "Keyring handoff expired before binding could be claimed. Sign in again.",
                host = host,
                allowRetry = true,
            )
            return
        }

        if (!binding.handoffExpected) {
            onCommitSession(
                KeyringSessionCommit(
                    session = session,
                    scope = null,
                    keyringState = profile.keyringState ?: "skipped",
                ),
            )
            _state.value = KeyringUiState.Skipped("Keyring handoff was declined.")
            return
        }

        if (fragment == null) {
            _state.value = KeyringUiState.Locked(
                reason = "Keyring handoff packet was missing from the callback. Sign in again.",
                host = host,
                allowRetry = true,
            )
            return
        }

        val subkey = try {
            KeyringProtocol.openHandoffPacket(
                seed = flow.seed,
                binding = binding,
                fragment = fragment,
                expectedIssuer = flow.expectedIssuer,
                expectedClientId = flow.expectedClientId,
                expectedRedirectUri = flow.redirectUri,
                expectedKeyringPk = flow.keyringPk,
            )
        } catch (e: Exception) {
            _state.value = KeyringUiState.Locked(
                reason = e.message ?: "Could not decrypt keyring handoff packet.",
                host = host,
                allowRetry = true,
            )
            return
        }

        try {
            val keyScope = KeyringSubkeyScope(
                issuer = binding.issuer,
                orgId = binding.orgId,
                userId = binding.userId,
                clientId = binding.clientId,
                keyringVersion = fragment.keyringVersion,
                keyVersion = fragment.keyVersion,
            )
            vault.saveSubkey(keyScope, subkey)
            onCommitSession(
                KeyringSessionCommit(
                    session = session,
                    scope = keyScope,
                    keyringState = profile.keyringState ?: "ready",
                ),
            )
            try {
                val restored = onUnlockCrypto(session, keyScope, subkey)
                _state.value = KeyringUiState.Ready(restored)
            } catch (_: KeyServerStepUpException) {
                if (!flow.fresh) {
                    _state.value = KeyringUiState.StepUpRequired(flow.origin)
                } else {
                    _state.value = KeyringUiState.Locked(
                        reason = "Fresh re-authentication is required to set up your encryption key.",
                        host = host,
                        allowRetry = true,
                    )
                }
            } catch (e: Exception) {
                _state.value = KeyringUiState.Locked(
                    reason = e.message ?: "Could not unlock encryption keys.",
                    host = host,
                    allowRetry = true,
                )
            }
        } finally {
            subkey.fill(0)
        }
    }

    private fun loadActiveFlowLocked(): PendingNativeFlow? = synchronized(lock) {
        val now = clockMs()
        val mem = activeFlow
        if (mem != null) {
            if (now <= mem.expiresAtMs) return@synchronized mem
            mem.wipe()
            activeFlow = null
            vault.clearPendingFlow()
            return@synchronized null
        }
        val restored = vault.loadPendingFlow(now)
        if (restored != null) {
            activeFlow = restored
        }
        restored
    }

    private fun clearPendingFlowLocked() = synchronized(lock) {
        activeFlow?.wipe()
        activeFlow = null
        vault.clearPendingFlow()
    }

    companion object {
        /**
         * Shared helper that derives Chat's `master` and `backup` wrap secrets from [subkey] and
         * either restores an existing server-backed identity or provisions a new one, zeroing both
         * derived wrap secrets in `finally`.
         */
        fun unlockOrProvisionChatCrypto(
            crypto: CryptoEngine,
            scope: KeyringSubkeyScope,
            subkey: ByteArray,
        ): Int {
            val secrets = KeyringProtocol.deriveChatWrapSecrets(
                subkey = subkey,
                orgId = scope.orgId,
                userId = scope.userId,
                keyVersion = scope.keyVersion,
            )
            try {
                val status = crypto.identityStatus()
                return when (status.state) {
                    IdentityState.VERIFIED -> 0
                    IdentityState.NO_IDENTITY -> {
                        crypto.setupIdentityWithKeyring(
                            masterSecret = secrets.master,
                            backupSecret = secrets.backup,
                            reset = false,
                        )
                        0
                    }
                    IdentityState.UNVERIFIED, IdentityState.IDENTITY_MOVED -> {
                        val restored = crypto.restoreWithKeyring(
                            masterSecret = secrets.master,
                            backupSecret = secrets.backup,
                        )
                        restored.restoredSessions
                    }
                }
            } finally {
                secrets.wipe()
            }
        }
    }
}
