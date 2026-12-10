package org.kysecurity.messages.core.keyring

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AccountProfile
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.KeyringServerConfig
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.SignedInSession
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.crypto.KeyServerStepUpException
import org.kysecurity.messages.core.crypto.LegacyKeyIdentityException
import org.kysecurity.messages.core.crypto.XWing
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class KeyringHandoffCoordinatorTest {
    private class InMemoryVault : KeyringVault {
        var savedScope: KeyringSubkeyScope? = null
        var savedSubkey: ByteArray? = null
        var pending: PendingNativeFlow? = null
        var simulateInvalidated = false
        var simulateAuthRequiredOnLoad = false
        var remainingSaveAuthFailures = 0
        var saveFailure: Throwable? = null
        var wipeCount = 0

        override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
            saveFailure?.let { throw it }
            if (remainingSaveAuthFailures > 0) {
                remainingSaveAuthFailures -= 1
                throw KeyringUserAuthRequiredException("Device unlock required")
            }
            savedScope = scope
            savedSubkey = subkey.copyOf()
        }

        override suspend fun loadSubkey(
            expectedIssuer: String,
            expectedOrgId: String,
            expectedUserId: String,
            expectedClientId: String,
        ): SubkeyLoadResult {
            if (simulateInvalidated) return SubkeyLoadResult.Invalidated
            if (simulateAuthRequiredOnLoad) return SubkeyLoadResult.AuthenticationRequired
            val scope = savedScope ?: return SubkeyLoadResult.Missing
            val bytes = savedSubkey ?: return SubkeyLoadResult.Missing
            if (!scope.matchesAccount(expectedIssuer, expectedOrgId, expectedUserId, expectedClientId)) {
                return SubkeyLoadResult.ScopeMismatch
            }
            return SubkeyLoadResult.Loaded(scope, bytes.copyOf())
        }

        override fun hasCachedSubkey(): Boolean = savedScope != null && savedSubkey != null

        override fun wipeSubkey() {
            wipeCount += 1
            savedSubkey?.fill(0)
            savedSubkey = null
            savedScope = null
        }

        override fun savePendingFlow(flow: PendingNativeFlow) {
            pending?.wipe()
            pending = flow.copy(seed = flow.seed.copyOf())
        }

        override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? {
            val cur = pending ?: return null
            if (nowMs > cur.expiresAtMs) {
                clearPendingFlow()
                return null
            }
            return cur.copy(seed = cur.seed.copyOf())
        }

        override fun clearPendingFlow() {
            pending?.wipe()
            pending = null
        }
    }

    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var issuerOrigin: String
    private lateinit var api: AuthApi
    private lateinit var vault: InMemoryVault

    private var nowMs = 1_700_000_000_000L
    private var lastStartFresh = AtomicBoolean(false)
    private var startCount = AtomicInteger(0)
    private var lastKeyringPk = ""
    private var lastState = ""
    private var returnCodeExpired = false
    private var returnHandoffExpected = true
    private var returnBindingHandoffExpected = true
    private val nonce = "nonce-test-123"
    private val keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
    private val subkey = ByteArray(32) { (0x20 + it).toByte() }
    private val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!

    private fun hostedSettings(): ServerSettings = ServerSettings(
        origin = origin,
        appName = "Chat Test",
        ssoEnabled = true,
        captchaProvider = "none",
        signInMode = SignInMode.HOSTED,
        keyring = KeyringServerConfig(
            issuer = issuerOrigin,
            clientId = "kymessages",
            redirectUri = "$origin/auth/android/callback",
        ),
    )

    @Before
    fun setUp() {
        vault = InMemoryVault()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        origin = "http://127.0.0.1:${server.address.port}"
        issuerOrigin = origin
        api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)

        server.createContext("/api/settings") { ex ->
            val body = JSONObject()
                .put("app_name", "Chat Test")
                .put("sso_enabled", true)
                .put("captcha_provider", "none")
                .put("sign_in_mode", "hosted")
                .put(
                    "keyring",
                    JSONObject()
                        .put("issuer", issuerOrigin)
                        .put("client_id", "kymessages")
                        .put("redirect_uri", "$origin/auth/android/callback"),
                )
                .toString()
            respond(ex, 200, body)
        }

        server.createContext("/api/sso/kyidentity/native/start") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            val n = startCount.incrementAndGet()
            lastStartFresh.set(req.optBoolean("fresh", false))
            lastKeyringPk = req.getString("keyring_pk")
            lastState = "state-native-$n"
            val redirectUri = "$origin/auth/android/callback"
            val authUrl = "$issuerOrigin/oauth/authorize?response_type=code&client_id=kymessages" +
                "&keyring_pk=$lastKeyringPk" +
                "&code_challenge=${req.getString("code_challenge")}" +
                "&code_challenge_method=${req.getString("code_challenge_method")}" +
                "&redirect_uri=${URLEncoder.encode(redirectUri, "UTF-8")}" +
                "&state=$lastState"
            respond(ex, 200, JSONObject().put("authorize_url", authUrl).put("state", lastState).toString())
        }
        server.createContext("/api/sso/kyidentity/native/exchange") { ex ->
            if (returnCodeExpired) {
                respond(ex, 400, """{"code":"code_expired","error":"authorization code expired"}""")
                return@createContext
            }
            respond(
                ex,
                200,
                JSONObject()
                    .put("token", "bearer-native-tok")
                    .put("user_id", "chat-u1")
                    .put("org_id", "chat-org1")
                    .put("handoff_expected", returnHandoffExpected)
                    .toString(),
            )
        }
        server.createContext("/api/auth/me") { ex ->
            respond(
                ex,
                200,
                JSONObject()
                    .put("authenticated", true)
                    .put("keyring", "ready")
                    .put(
                        "user",
                        JSONObject()
                            .put("id", "chat-u1")
                            .put("username", "alice")
                            .put("display_name", "Alice")
                            .put("role", "user")
                            .put("org_id", "chat-org1"),
                    )
                    .toString(),
            )
        }
        server.createContext("/api/auth/sso/keyring-binding") { ex ->
            respond(
                ex,
                200,
                JSONObject()
                    .put("handoff_expected", returnBindingHandoffExpected)
                    .put("issuer", issuerOrigin)
                    .put("org_id", "kyid-org-9")
                    .put("user_id", "kyid-sub-42")
                    .put("client_id", "kymessages")
                    .put("redirect_uri", "$origin/auth/android/callback")
                    .put("code", "auth-code-77")
                    .put("nonce", nonce)
                    .put("keyring_pk", lastKeyringPk)
                    .toString(),
            )
        }
        server.start()
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    private fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun sealPacketForCurrentStart(code: String = "auth-code-77"): String {
        val binding = KeyringBinding(
            handoffExpected = true,
            issuer = issuerOrigin,
            orgId = "kyid-org-9",
            userId = "kyid-sub-42",
            clientId = "kymessages",
            redirectUri = "$origin/auth/android/callback",
            code = code,
            nonce = nonce,
            keyringPk = lastKeyringPk,
        )
        val (info, aad) = CanonicalTranscript.handoffTranscript(binding, 1, keyringVersion)
        val pkBytes = KeyringProtocol.decodeStrictBase64UrlNoPad(lastKeyringPk)!!
        val sealed = XWing.seal(XWing.parsePublicKey(pkBytes), info, aad, subkey)
        val kh = KeyringProtocol.encodeBase64UrlNoPad(sealed)
        return "$origin/auth/android/callback?code=$code&state=$lastState#kh=$kh&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
    }

    private suspend fun awaitState(
        coord: KeyringHandoffCoordinator,
        pred: (KeyringUiState) -> Boolean,
    ): KeyringUiState = withTimeout(5_000) {
        while (!pred(coord.state.value)) {
            kotlinx.coroutines.delay(10)
        }
        coord.state.value
    }

    @Test
    fun fullEndToEndFlowIgnoresForgedStateMismatchAndUnlocksSubkey() = runBlocking {
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        var unlockedSubkey: ByteArray? = null
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            ioDispatcher = Dispatchers.IO,
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, key ->
                unlockedSubkey = key.copyOf()
                3
            },
        )
        var launchedPkg: String? = null
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { pkg, _ ->
                    launchedPkg = pkg
                    true
                },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        assertEquals("com.android.chrome", launchedPkg)

        // Forged callback with wrong state MUST be ignored and MUST NOT wipe live seed!
        val forged = "$origin/auth/android/callback?code=evil&state=wrong-state#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
        assertFalse(coord.matchesActiveState(forged))
        coord.deliverCallback(forged)
        assertTrue(coord.state.value is KeyringUiState.AwaitingBrowser)
        assertNotNull(vault.pending)

        // Now deliver the real callback -> decrypts X-Wing packet, saves subkey, commits session, unlocks crypto!
        val realCallback = sealPacketForCurrentStart()
        assertTrue(coord.matchesActiveState(realCallback))
        coord.deliverCallback(realCallback)

        val finalState = awaitState(coord) { it is KeyringUiState.Ready }
        assertEquals(KeyringUiState.Ready(3), finalState)
        assertEquals(1, commits.size)
        assertEquals("kyid-sub-42", commits[0].scope.userId)
        assertArrayEquals(subkey, unlockedSubkey)
        assertTrue(vault.hasCachedSubkey())
        assertNull(vault.pending)
    }

    @Test
    fun onHostActivityResumedWithoutCallbackWipesSeedAndShowsTryAgain() = runBlocking {
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        coord.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        assertNotNull(vault.pending)

        coord.onHostActivityResumed()
        assertTrue(coord.state.value is KeyringUiState.NoCallback)
        assertNull(vault.pending)
    }

    @Test
    fun stepUpReauthenticationTriggersFreshOnceAndNeverLoops() = runBlocking {
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ ->
                throw KeyServerStepUpException("fresh auth required")
            },
        )
        // First attempt (fresh=false) -> transitions to StepUpRequired.
        coord.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            fresh = false,
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        assertFalse(lastStartFresh.get())
        coord.deliverCallback(sealPacketForCurrentStart())
        assertTrue(awaitState(coord) { it is KeyringUiState.StepUpRequired } is KeyringUiState.StepUpRequired)

        // Second attempt (fresh=true) -> sends fresh=true, and if still rejected fails closed to Locked (no loop).
        coord.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            fresh = true,
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        assertTrue(lastStartFresh.get())
        coord.deliverCallback(sealPacketForCurrentStart())
        val finalState = awaitState(coord) { it is KeyringUiState.Locked }
        assertTrue(finalState is KeyringUiState.Locked)
    }

    @Test
    fun sessionRevokedWipesSubkeyWhileSessionExpiredPreservesIt() = runBlocking {
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        val scope = KeyringSubkeyScope(issuerOrigin, "kyid-org-9", "kyid-sub-42", "kymessages", keyringVersion, 1)
        vault.saveSubkey(scope, subkey)

        // Normal expiry keeps cached subkey intact.
        coord.onSessionExpired()
        assertTrue(vault.hasCachedSubkey())

        // Explicit sign-out / session_revoked wipes cached subkey.
        coord.onSessionRevoked()
        assertFalse(vault.hasCachedSubkey())
    }

    @Test
    fun preflightFailuresNeverCallNativeStart() = runBlocking {
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.LinkHandlingDisabled("127.0.0.1", "org.kysecurity.messages"),
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> error("must not launch browser") },
            ),
        )
        assertTrue(coord.state.value is KeyringUiState.LinkHandlingDisabled)
        assertEquals(0, startCount.get())

        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.UnverifiedBuild("127.0.0.1"),
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> error("must not launch browser") },
            ),
        )
        assertTrue(coord.state.value is KeyringUiState.UnverifiedBuild)
        assertEquals(0, startCount.get())
    }

    @Test
    fun codeExpiredAndInvalidatedKeystoreFailClosedWithoutRegenerating() = runBlocking {
        returnCodeExpired = true
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        coord.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        val locked = awaitState(coord) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked.reason.contains("expired", ignoreCase = true))
        assertTrue(locked.allowRetry)

        // Keystore invalidation -> Locked, wipes key, does not regenerate.
        val session = SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok",
            user = AccountProfile("u1", "alice", "Alice", "user", "org1"),
            deviceName = "Android",
            paired = false,
        )
        vault.simulateInvalidated = true
        val invState = coord.unlockFromCache(session, issuerOrigin, "kyid-org-9", "kyid-sub-42", "kymessages", false)
        assertTrue(invState is KeyringUiState.Locked)
        assertFalse(vault.hasCachedSubkey())

        // Unverified build -> Locked with isUnverifiedBuild=true and allowRetry=false.
        val unvState = coord.unlockFromCache(session, "", "", "", "", unverifiedBuild = true)
        assertTrue(unvState is KeyringUiState.Locked)
        assertTrue((unvState as KeyringUiState.Locked).isUnverifiedBuild)
        assertFalse(unvState.allowRetry)
    }

    @Test
    fun deviceLockAuthPromptTransitionsToLockedWithoutCrashOrWipeAndRetriesCleanly() = runBlocking {
        // 1) saveSubkey throws KeyringUserAuthRequiredException (CryptoObject prompt declined/unavailable)
        //    -> transitions cleanly to Locked(requiresDeviceAuth=true), never crashes or sticks on Exchanging.
        vault.remainingSaveAuthFailures = 1
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 1 },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        val authLocked = awaitState(coord) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(authLocked.requiresDeviceAuth)
        assertEquals(origin, authLocked.origin)
        assertTrue(authLocked.allowRetry)

        // 2) Retry sign-in when CryptoObject auth succeeds -> reaches Ready and caches subkey.
        assertTrue(
            coord.beginSignIn(
                origin = authLocked.origin!!,
                settings = null,
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                isRetry = true,
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        assertEquals(KeyringUiState.Ready(1), awaitState(coord) { it is KeyringUiState.Ready })
        assertTrue(vault.hasCachedSubkey())

        // 3) loadSubkey returns AuthenticationRequired (CryptoObject prompt declined/unavailable)
        //    -> Locked(requiresDeviceAuth=true) WITHOUT wiping the cached subkey!
        val session = SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok",
            user = AccountProfile("u1", "alice", "Alice", "user", "org1"),
            deviceName = "Android",
            paired = false,
        )
        vault.simulateAuthRequiredOnLoad = true
        val wipeBefore = vault.wipeCount
        val locked = coord.unlockFromCache(
            session,
            issuerOrigin,
            "kyid-org-9",
            "kyid-sub-42",
            "kymessages",
            unverifiedBuild = false,
        )
        assertTrue(locked is KeyringUiState.Locked)
        assertTrue((locked as KeyringUiState.Locked).requiresDeviceAuth)
        assertEquals(origin, locked.origin)
        assertEquals("AuthenticationRequired must NOT wipe cached subkey", wipeBefore, vault.wipeCount)
        assertTrue(vault.hasCachedSubkey())

        // 4) Subsequent unlockFromCache retry when CryptoObject prompt succeeds -> Ready.
        vault.simulateAuthRequiredOnLoad = false
        val unlocked = coord.unlockFromCache(
            session,
            issuerOrigin,
            "kyid-org-9",
            "kyid-sub-42",
            "kymessages",
            unverifiedBuild = false,
        )
        assertEquals(KeyringUiState.Ready(1), unlocked)
    }

    @Test
    fun storageAndCommitFailuresTransitionToLockedInsteadOfCrashingOrStickingInExchanging() = runBlocking {
        // saveSubkey throws generic exception -> Locked (never crashes, never stuck on Exchanging).
        vault.saveFailure = IllegalStateException("Keystore unavailable")
        val coord1 = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        coord1.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord1) { it is KeyringUiState.AwaitingBrowser }
        coord1.deliverCallback(sealPacketForCurrentStart())
        val locked1 = awaitState(coord1) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked1.reason.contains("Keystore unavailable"))
        assertEquals(origin, locked1.origin)

        // onCommitSession throws -> Locked.
        vault.saveFailure = null
        val coord2 = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { throw IllegalStateException("SessionStore write failed") },
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        coord2.beginSignIn(
            origin = origin,
            settings = hostedSettings(),
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> true },
        )
        awaitState(coord2) { it is KeyringUiState.AwaitingBrowser }
        coord2.deliverCallback(sealPacketForCurrentStart())
        val locked2 = awaitState(coord2) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked2.reason.contains("SessionStore write failed"))
        assertEquals(origin, locked2.origin)
    }

    @Test
    fun retryPathsPreservePortAndRefetchSettingsOnNonPinnedOrigins() = runBlocking {
        // 1) LinkHandlingDisabled preserves full origin (including non-default port) and retry with
        //    settings=null reuses cached ServerSettings.
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.LinkHandlingDisabled("127.0.0.1", "org.kysecurity.messages"),
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        val disabled = coord.state.value as KeyringUiState.LinkHandlingDisabled
        assertEquals(origin, disabled.origin)

        assertTrue(
            coord.beginSignIn(
                origin = disabled.origin,
                settings = null,
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                isRetry = true,
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        val awaiting = awaitState(coord) { it is KeyringUiState.AwaitingBrowser } as KeyringUiState.AwaitingBrowser
        assertEquals(origin, awaiting.origin)

        // 2) Cold retry on a fresh coordinator (no rememberedSettings, settings=null, isRetry=true)
        //    against a non-compiled-in origin with port re-fetches /api/settings and starts /native/start!
        val coldCoord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        assertTrue(
            coldCoord.beginSignIn(
                origin = origin,
                settings = null,
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                fresh = true,
                isRetry = true,
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        val coldAwaiting = awaitState(coldCoord) { it is KeyringUiState.AwaitingBrowser } as KeyringUiState.AwaitingBrowser
        assertEquals(origin, coldAwaiting.origin)
        assertTrue(coldAwaiting.fresh)
        assertTrue(lastStartFresh.get())
    }

    @Test
    fun malformedPercentEncodedCallbackDoesNotCrashAndLeavesSeedUntouched() = runBlocking {
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        val originalSeed = vault.pending!!.seed.copyOf()

        // 1) Malformed %zz in query -> Ignored, no crash, live seed untouched.
        val badQuery = "$origin/auth/android/callback?code=c&state=$lastState&bad=%zz#kh=abc"
        assertFalse(coord.matchesActiveState(badQuery))
        coord.deliverCallback(badQuery)
        assertTrue(coord.state.value is KeyringUiState.AwaitingBrowser)
        assertArrayEquals(originalSeed, vault.pending!!.seed)

        // 2) Malformed %zz in fragment with wrong state -> Ignored, no crash, live seed untouched.
        val badFragWrongState = "$origin/auth/android/callback?code=c&state=wrong#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
        assertFalse(coord.matchesActiveState(badFragWrongState))
        coord.deliverCallback(badFragWrongState)
        assertTrue(coord.state.value is KeyringUiState.AwaitingBrowser)
        assertArrayEquals(originalSeed, vault.pending!!.seed)

        // 3) Malformed %zz in fragment with matching state -> FragmentRejected -> Locked, no crash.
        val badFragMatching = "$origin/auth/android/callback?code=c&state=$lastState#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
        assertTrue(coord.matchesActiveState(badFragMatching))
        coord.deliverCallback(badFragMatching)
        val locked = awaitState(coord) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked.reason.contains("Malformed", ignoreCase = true))
    }

    @Test
    fun cancelledUnlockFromCacheRethrowsWithoutWipingSubkey() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        val blockingVault = object : KeyringVault {
            var wiped = false
            override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {}
            override suspend fun loadSubkey(
                expectedIssuer: String,
                expectedOrgId: String,
                expectedUserId: String,
                expectedClientId: String,
            ): SubkeyLoadResult {
                entered.complete(Unit)
                gate.await()
                return SubkeyLoadResult.Missing
            }
            override fun hasCachedSubkey(): Boolean = !wiped
            override fun wipeSubkey() { wiped = true }
            override fun savePendingFlow(flow: PendingNativeFlow) {}
            override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = null
            override fun clearPendingFlow() {}
        }
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = blockingVault,
            allowLoopbackHttp = true,
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        val session = SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok",
            user = AccountProfile("u1", "alice", "Alice", "user", "org1"),
            deviceName = "Android",
            paired = false,
        )
        val job = launch(Dispatchers.Default) {
            coord.unlockFromCache(session, issuerOrigin, "org1", "u1", "kymessages", unverifiedBuild = false)
        }
        entered.await()
        job.cancel()
        job.join()
        assertTrue(job.isCancelled)
        assertFalse("Cancellation must NOT wipe cached subkey", blockingVault.wiped)
        assertTrue(blockingVault.hasCachedSubkey())
    }

    @Test
    fun exchangeHandoffExpectedFalseFailsClosedWithoutCommittingSession() = runBlocking {
        returnHandoffExpected = false
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> error("must not unlock crypto on handoff_expected=false") },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        val locked = awaitState(coord) { it is KeyringUiState.Locked }
        assertTrue("handoff_expected=false on exchange must fail closed to Locked; got $locked", locked is KeyringUiState.Locked)
        assertEquals("handoff_expected=false on exchange must never commit a session", 0, commits.size)
        assertFalse("handoff_expected=false on exchange must never cache a subkey", vault.hasCachedSubkey())
    }

    @Test
    fun bindingHandoffExpectedFalseFailsClosedWithoutCommittingSession() = runBlocking {
        returnHandoffExpected = true
        returnBindingHandoffExpected = false
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> error("must not unlock crypto on binding handoff_expected=false") },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        val locked = awaitState(coord) { it is KeyringUiState.Locked }
        assertTrue("handoff_expected=false on binding must fail closed to Locked; got $locked", locked is KeyringUiState.Locked)
        assertEquals("handoff_expected=false on binding must never commit a session", 0, commits.size)
        assertFalse("handoff_expected=false on binding must never cache a subkey", vault.hasCachedSubkey())
    }

    @Test
    fun selfHostedServerNeverEntersKeyringCoordinator() = runBlocking {
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> error("self-hosted server must never enter keyring coordinator") },
        )
        val selfHostedSettings = ServerSettings(
            origin = origin,
            appName = "Self-Hosted Chat",
            ssoEnabled = true,
            captchaProvider = "none",
            signInMode = SignInMode.PASSWORD,
            keyring = null,
        )
        val handled = coord.beginSignIn(
            origin = origin,
            settings = selfHostedSettings,
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> error("self-hosted server must never launch keyring Custom Tab") },
        )
        assertFalse("Self-hosted server must not be handled by keyring coordinator", handled)
        assertEquals(KeyringUiState.Idle, coord.state.value)
        assertEquals(0, startCount.get())
        assertEquals(0, commits.size)
        assertNull(vault.pending)
    }

    @Test
    fun legacyIdentityFailsClosedWithLegacyKeyErrorOnSignInAndCacheUnlock() = runBlocking {
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> throw LegacyKeyIdentityException() },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())
        val signInLocked = awaitState(coord) { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertEquals(KeyringHandoffCoordinator.LEGACY_KEY_ERROR_CODE, signInLocked.errorCode)
        assertFalse(signInLocked.allowRetry)
        assertEquals("Legacy identity must never commit a hosted keyring session", 0, commits.size)
        assertFalse("Legacy identity must not cache a subkey on failed sign-in", vault.hasCachedSubkey())

        // Cached relaunch path (e.g. upgraded device with locally verified legacy identity) also
        // fails closed to Locked(errorCode="legacy_key", allowRetry=false).
        val scope = KeyringSubkeyScope(issuerOrigin, "kyid-org-9", "kyid-sub-42", "kymessages", keyringVersion, 1)
        vault.saveSubkey(scope, subkey)
        val session = SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok-legacy",
            user = AccountProfile("u1", "alice", "Alice", "user", "org1"),
            deviceName = "Android",
            paired = false,
        )
        val cacheLocked = coord.unlockFromCache(
            session = session,
            issuer = issuerOrigin,
            orgId = "kyid-org-9",
            subject = "kyid-sub-42",
            clientId = "kymessages",
            unverifiedBuild = false,
        ) as KeyringUiState.Locked
        assertEquals(KeyringHandoffCoordinator.LEGACY_KEY_ERROR_CODE, cacheLocked.errorCode)
        assertFalse(cacheLocked.allowRetry)
    }

    @Test
    fun stagingCoordinatorRejectsProductionOriginAndNeverCallsStart() = runBlocking {
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            stagingEnabled = true,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> 0 },
        )
        val prodSettings = ServerSettings(
            origin = KeyringOriginPolicy.PROD_CHAT_ORIGIN,
            appName = "Krotri Chat",
            ssoEnabled = true,
            captchaProvider = "none",
            signInMode = SignInMode.HOSTED,
            keyring = KeyringServerConfig(
                issuer = KeyringOriginPolicy.PROD_ISSUER_ORIGIN,
                clientId = "kymessages",
                redirectUri = "${KeyringOriginPolicy.PROD_CHAT_ORIGIN}/auth/android/callback",
            ),
        )
        val handled = coord.beginSignIn(
            origin = KeyringOriginPolicy.PROD_CHAT_ORIGIN,
            settings = prodSettings,
            preflightResult = AppLinkPreflightResult.Verified,
            browserSelection = BrowserSelection.Direct(chrome),
            onLaunchBrowser = { _, _ -> error("staging build must never open production sign-in") },
        )
        assertTrue(handled)
        val locked = coord.state.value as KeyringUiState.Locked
        assertFalse(locked.allowRetry)
        assertTrue(locked.reason.contains("Staging", ignoreCase = true))
        assertEquals(0, startCount.get())
        assertEquals(0, commits.size)
        assertNull(vault.pending)
    }

    @Test
    fun rejectionDuringSubkeyLoadFencesStaleUnlockFromReachingReadyOrUnlockingCrypto() = runBlocking {
        val loadStarted = kotlinx.coroutines.CompletableDeferred<Unit>()
        val releaseLoad = kotlinx.coroutines.CompletableDeferred<Unit>()
        val scope = KeyringSubkeyScope(issuerOrigin, "kyid-org-9", "kyid-sub-42", "kymessages", keyringVersion, 1)
        val unlockCryptoCalls = AtomicInteger(0)

        val racingVault = object : KeyringVault {
            @Volatile
            var stored = true
            override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
                stored = true
            }
            override suspend fun loadSubkey(
                expectedIssuer: String,
                expectedOrgId: String,
                expectedUserId: String,
                expectedClientId: String,
            ): SubkeyLoadResult {
                loadStarted.complete(Unit)
                releaseLoad.await()
                // Simulate a vault returning decrypted bytes from a prompt that started before wipe.
                return SubkeyLoadResult.Loaded(scope, subkey.copyOf())
            }
            override fun hasCachedSubkey(): Boolean = stored
            override fun wipeSubkey() {
                stored = false
            }
            override fun savePendingFlow(flow: PendingNativeFlow) = Unit
            override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = null
            override fun clearPendingFlow() = Unit
        }

        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = racingVault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ ->
                unlockCryptoCalls.incrementAndGet()
                1
            },
        )
        val session = SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok-race-load",
            user = AccountProfile("u1", "alice", "Alice", "user", "org1"),
            deviceName = "Android",
            paired = false,
        )

        val unlockJob = launch(Dispatchers.Default) {
            coord.unlockFromCache(session, issuerOrigin, "kyid-org-9", "kyid-sub-42", "kymessages", unverifiedBuild = false)
        }
        loadStarted.await()

        // Background 401 session_revoked fires while loadSubkey is suspended on the prompt.
        coord.onSessionRevoked()
        assertFalse(racingVault.hasCachedSubkey())
        assertEquals(KeyringUiState.Idle, coord.state.value)

        // Prompt completes with stale bytes: generation fence must prevent unlockCrypto and Ready.
        releaseLoad.complete(Unit)
        unlockJob.join()

        assertEquals("Stale unlock after rejection must never reach Ready", KeyringUiState.Idle, coord.state.value)
        assertEquals("Stale unlock after rejection must never call onUnlockCrypto", 0, unlockCryptoCalls.get())
        assertFalse("Cached subkey must stay wiped", racingVault.hasCachedSubkey())
    }

    @Test
    fun rejectionDuringSubkeySaveFencesHandoffFromCommittingOrLeavingCacheArtifacts() = runBlocking {
        val saveStarted = kotlinx.coroutines.CompletableDeferred<Unit>()
        val releaseSave = kotlinx.coroutines.CompletableDeferred<Unit>()
        val commits = CopyOnWriteArrayList<KeyringSessionCommit>()

        val racingVault = object : KeyringVault {
            @Volatile
            var pendingFlow: PendingNativeFlow? = null
            @Volatile
            var savedSubkey: ByteArray? = null

            override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
                saveStarted.complete(Unit)
                releaseSave.await()
                // Simulate a stale save finishing right after rejection; coordinator fence must wipe it.
                savedSubkey = subkey.copyOf()
            }
            override suspend fun loadSubkey(
                expectedIssuer: String,
                expectedOrgId: String,
                expectedUserId: String,
                expectedClientId: String,
            ): SubkeyLoadResult = SubkeyLoadResult.Missing
            override fun hasCachedSubkey(): Boolean = savedSubkey != null
            override fun wipeSubkey() {
                savedSubkey?.fill(0)
                savedSubkey = null
            }
            override fun savePendingFlow(flow: PendingNativeFlow) {
                pendingFlow = flow
            }
            override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = pendingFlow
            override fun clearPendingFlow() {
                pendingFlow = null
            }
        }

        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = racingVault,
            allowLoopbackHttp = true,
            clockMs = { nowMs },
            onCommitSession = { commits.add(it) },
            onUnlockCrypto = { _, _, _ -> 1 },
        )
        assertTrue(
            coord.beginSignIn(
                origin = origin,
                settings = hostedSettings(),
                preflightResult = AppLinkPreflightResult.Verified,
                browserSelection = BrowserSelection.Direct(chrome),
                onLaunchBrowser = { _, _ -> true },
            ),
        )
        awaitState(coord) { it is KeyringUiState.AwaitingBrowser }
        coord.deliverCallback(sealPacketForCurrentStart())

        // Wait deterministically until completeExchange is suspended inside saveSubkey.
        saveStarted.await()

        // Background rejection fires mid-save.
        coord.onSessionRevoked()
        assertEquals(KeyringUiState.Idle, coord.state.value)

        // Release saveSubkey and let completeExchange finish.
        releaseSave.complete(Unit)
        val deadline = System.currentTimeMillis() + 3_000L
        while (racingVault.hasCachedSubkey() && System.currentTimeMillis() < deadline) {
            kotlinx.coroutines.delay(15)
        }
        // Small settle window to confirm state never flips to Ready after release.
        kotlinx.coroutines.delay(100)

        assertEquals("Stale handoff after rejection must never reach Ready", KeyringUiState.Idle, coord.state.value)
        assertEquals("Stale handoff after rejection must never commit session", 0, commits.size)
        assertFalse("Coordinator must wipe any cache artifact left by a stale save", racingVault.hasCachedSubkey())
    }
}
