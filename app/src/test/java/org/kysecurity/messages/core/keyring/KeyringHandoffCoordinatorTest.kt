package org.kysecurity.messages.core.keyring

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.Dispatchers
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

        override fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
            savedScope = scope
            savedSubkey = subkey.copyOf()
        }

        override fun loadSubkey(
            expectedIssuer: String,
            expectedOrgId: String,
            expectedUserId: String,
            expectedClientId: String,
        ): SubkeyLoadResult {
            if (simulateInvalidated) return SubkeyLoadResult.Invalidated
            val scope = savedScope ?: return SubkeyLoadResult.Missing
            val bytes = savedSubkey ?: return SubkeyLoadResult.Missing
            if (!scope.matchesAccount(expectedIssuer, expectedOrgId, expectedUserId, expectedClientId)) {
                return SubkeyLoadResult.ScopeMismatch
            }
            return SubkeyLoadResult.Loaded(scope, bytes.copyOf())
        }

        override fun hasCachedSubkey(): Boolean = savedScope != null && savedSubkey != null

        override fun wipeSubkey() {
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
                    .put("handoff_expected", returnHandoffExpected)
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
        assertEquals("kyid-sub-42", commits[0].scope?.userId)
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
}
