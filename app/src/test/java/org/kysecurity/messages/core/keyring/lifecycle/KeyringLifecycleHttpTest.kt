package org.kysecurity.messages.core.keyring.lifecycle

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.KeyringServerConfig
import org.kysecurity.messages.core.LogoutAttemptOutcome
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SessionCheckStatus
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.XWing
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.CanonicalTranscript
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.toAdvert
import org.kysecurity.messages.keyring.AuthApiKeyringServer
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/** The lifecycle against Chat's real [AuthApi] over loopback HTTP, on real dispatchers. */
class KeyringLifecycleHttpTest {
    private lateinit var vault: FakeVault
    private lateinit var app: FakeApp
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var issuerOrigin: String
    private lateinit var api: AuthApi

    private var nowMs = 1_700_000_000_000L
    private var lastStartFresh = AtomicBoolean(false)
    private var startCount = AtomicInteger(0)
    private var lastKeyringPk = ""
    private var lastState = ""
    private var returnCodeExpired = false
    private var returnHandoffExpected = true
    private var returnBindingHandoffExpected = true
    private var meResponder: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    private var suiteAppsResponder: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    private var bootstrapResponder: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    private var roomsResponder: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    private var logoutResponder: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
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
        vault = FakeVault()
        app = FakeApp()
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
            meResponder?.invoke(ex) ?: respond(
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
        server.createContext("/api/v1/suite/apps") { ex ->
            suiteAppsResponder?.invoke(ex) ?: respond(ex, 200, """{"apps":[]}""")
        }
        server.createContext("/api/v1/bootstrap") { ex ->
            bootstrapResponder?.invoke(ex) ?: respond(ex, 200, """{"rooms":[]}""")
        }
        server.createContext("/api/v1/rooms") { ex ->
            roomsResponder?.invoke(ex) ?: respond(ex, 200, """{"rooms":[]}""")
        }
        server.createContext("/api/auth/logout") { ex ->
            logoutResponder?.invoke(ex) ?: respond(ex, 200, """{"ok":true}""")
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
        scope.cancel()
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

    private fun lifecycle() = KeyringLifecycle(
        server = AuthApiKeyringServer { api },
        vault = vault,
        app = app,
        restored = null,
        scope = scope,
        actorDispatcher = Dispatchers.IO.limitedParallelism(1),
        workDispatcher = Dispatchers.IO,
        callbackHosts = setOf("127.0.0.1"),
        allowLoopbackHttp = true,
        clock = { Fx.at(nowMs) },
    )

    private fun request(advert: KeyringAdvert?, isRetry: Boolean = false) = SignInRequest(
        origin = origin,
        advert = advert,
        preflight = AppLinkPreflightResult.Verified,
        browsers = BrowserSelection.Direct(chrome),
        isRetry = isRetry,
        launcher = { _, _ -> true },
    )

    private suspend fun KeyringLifecycle.await(pred: (KeyringUiState) -> Boolean): KeyringUiState = withTimeout(5_000) {
        while (!pred(state.value)) delay(10)
        state.value
    }

    @Test
    fun endToEndOverHttpIgnoresAForgedCallbackAndReachesReady() = runBlocking {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(hostedSettings().toAdvert())))
        lc.await { it is KeyringUiState.AwaitingBrowser }

        lc.deliverCallback("$origin/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion")
        delay(100)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

        lc.deliverCallback(sealPacketForCurrentStart())
        assertEquals(KeyringUiState.Ready(2), lc.await { it is KeyringUiState.Ready || it is KeyringUiState.Locked })
        assertEquals("bearer-native-tok", app.persisted!!.token)
        assertEquals("kyid-sub-42", app.persisted!!.account!!.subject)
        assertArrayEquals(subkey, vault.activeSubkey())
        assertNull(vault.pending)
    }

    @Test
    fun codeExpiredOverHttpLocksWithRetry() = runBlocking {
        returnCodeExpired = true
        val lc = lifecycle()
        lc.beginSignIn(request(hostedSettings().toAdvert()))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        lc.deliverCallback(sealPacketForCurrentStart())
        val locked = lc.await { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertTrue(locked.reason.contains("expired", ignoreCase = true))
        assertTrue(locked.allowRetry)
        assertNull(app.persisted)
    }

    @Test
    fun coldRetryRefetchesSettingsOverHttp() = runBlocking {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(advert = null, isRetry = true)))
        val awaiting = lc.await { it is KeyringUiState.AwaitingBrowser } as KeyringUiState.AwaitingBrowser
        assertEquals(origin, awaiting.origin)
        assertEquals(1, startCount.get())
    }

    @Test
    fun allEightHttpConditionsPreserveLocalStateUnlessTwoEndpointsConfirmRevocation() = runBlocking {
        val lc = lifecycle()
        api.onAuthenticatedRejection = { r ->
            lc.onRejection(r.origin, r.bearerToken, r.verified, r.path)
        }
        assertTrue(lc.beginSignIn(request(hostedSettings().toAdvert())))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        lc.deliverCallback(sealPacketForCurrentStart())
        assertEquals(KeyringUiState.Ready(2), lc.await { it is KeyringUiState.Ready })
        app.store += "local-messages"
        val token = app.persisted!!.token

        // 1. 5xx & proxy JSON 401 -> no pause, no wipe
        roomsResponder = { ex -> respond(ex, 503, """{"code":"unavailable","error":"db unavailable"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        roomsResponder = { ex -> respond(ex, 401, """{"error":"proxy denied"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // 2. Captive portal 302 redirect & 200 HTML -> no pause, no wipe, checkSessionStatus -> TRANSIENT_ERROR
        suiteAppsResponder = { ex ->
            ex.responseHeaders.add("Location", "https://captive.portal.invalid/login")
            respond(ex, 302, "<html>redirect</html>")
        }
        assertEquals(SessionCheckStatus.TRANSIENT_ERROR, api.checkSessionStatus(origin, token, path = "/api/v1/suite/apps"))
        suiteAppsResponder = { ex -> respond(ex, 200, "<html><body>captive portal</body></html>") }
        assertEquals(SessionCheckStatus.TRANSIENT_ERROR, api.checkSessionStatus(origin, token, path = "/api/v1/suite/apps"))
        meResponder = { ex -> respond(ex, 200, "<html><body>captive portal</body></html>") }
        assertEquals(SessionCheckStatus.TRANSIENT_ERROR, api.checkSessionStatus(origin, token, path = "/api/auth/me"))
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // 3. Wrong/changed certificate (TLS failure) -> checkSessionStatus -> TRANSIENT_ERROR, no wipe
        val strictTlsApi = AuthApi(
            tls = Tls { _, _ -> throw javax.net.ssl.SSLHandshakeException("cert mismatch") },
            allowLoopbackHttp = false,
        )
        assertEquals(
            SessionCheckStatus.TRANSIENT_ERROR,
            strictTlsApi.checkSessionStatus("https://127.0.0.1:1", token, path = "/api/v1/suite/apps"),
        )
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)

        // 4. Timeout / unreachable host -> TRANSIENT_ERROR, no wipe
        assertEquals(
            SessionCheckStatus.TRANSIENT_ERROR,
            api.checkSessionStatus("http://127.0.0.1:1", token, path = "/api/v1/suite/apps"),
        )
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        // 5. Non-session 403 -> stays Ready, no wipe
        suiteAppsResponder = { ex -> respond(ex, 200, """{"apps":[]}""") }
        roomsResponder = { ex -> respond(ex, 403, """{"code":"no_shared_room","error":"forbidden"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // 6. Definite server 401 -> pauses (persisting BEFORE publishing Locked), keeps keys and stores.
        suiteAppsResponder = { ex -> respond(ex, 401, """{"error":"Authentication required"}""") }
        roomsResponder = { ex -> respond(ex, 401, """{"error":"Authentication required"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        lc.await { it is KeyringUiState.Locked }
        assertNotNull("definite 401 keeps subkey", vault.active)
        assertTrue("definite 401 keeps stores", app.wipedStores.isEmpty())
        assertTrue("pause persisted before Locked published", app.persisted?.reauthRequired == true)

        // 7. authenticated:false on /api/auth/me -> stays paused, never resumes, never wipes
        val meUnauthCalled = java.util.concurrent.CountDownLatch(1)
        meResponder = { ex ->
            respond(ex, 200, """{"authenticated":false}""")
            meUnauthCalled.countDown()
        }
        lc.refreshProfile()
        assertTrue(meUnauthCalled.await(5, java.util.concurrent.TimeUnit.SECONDS))
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // Outage recovers -> /api/auth/me returns 200 authenticated:true for same user -> auto-resumes!
        meResponder = null
        // A tap while the refused request is still being read shares that request, so tap until it is done.
        val tapping = launch { while (true) { lc.refreshProfile(); kotlinx.coroutines.delay(50) } }
        assertEquals(KeyringUiState.Ready(2), lc.await { it is KeyringUiState.Ready })
        tapping.cancelAndJoin()
        assertFalse(app.persisted!!.reauthRequired)

        // 8a. First endpoint says session_revoked, second says 401 Authentication required -> NOT wiped!
        val suiteCheckedOnce = java.util.concurrent.CountDownLatch(1)
        suiteAppsResponder = { ex ->
            respond(ex, 401, """{"error":"Authentication required"}""")
            suiteCheckedOnce.countDown()
        }
        roomsResponder = { ex -> respond(ex, 401, """{"error":"revoked","code":"session_revoked"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        lc.await { it is KeyringUiState.Locked }
        assertTrue(suiteCheckedOnce.await(5, java.util.concurrent.TimeUnit.SECONDS))
        assertNotNull("unconfirmed revocation keeps subkey", vault.active)
        assertTrue("unconfirmed revocation keeps stores", app.wipedStores.isEmpty())

        // 8b. Both distinct endpoints return session_revoked -> confirmed full wipe BEFORE Idle!
        suiteAppsResponder = { ex -> respond(ex, 401, """{"error":"revoked","code":"session_revoked"}""") }
        runCatching { api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token) }
        lc.await { it is KeyringUiState.Idle }
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun bootstrapMissingRoomsOrEmptyBodyThrowsAndNeverReturnsEmptyList() {
        val chatClient = HttpChatServerClient(api, origin, "tok-1")
        bootstrapResponder = { ex -> respond(ex, 200, "") }
        assertThrows(AuthApiException::class.java) { chatClient.bootstrap() }

        bootstrapResponder = { ex -> respond(ex, 200, """{"authenticated":false}""") }
        assertThrows(AuthApiException::class.java) { chatClient.bootstrap() }

        bootstrapResponder = { ex -> respond(ex, 200, """{"rooms":"not-an-array"}""") }
        assertThrows(AuthApiException::class.java) { chatClient.bootstrap() }

        bootstrapResponder = { ex -> respond(ex, 200, """{"rooms":[]}""") }
        assertTrue(chatClient.bootstrap().rooms.isEmpty())
    }

    @Test
    fun logoutAttemptDistinguishesConfirmedExplicitEndedPlain401AndCaptivePortalHtml() {
        logoutResponder = { ex -> respond(ex, 200, """{"ok":true}""") }
        assertEquals(LogoutAttemptOutcome.CONFIRMED, api.logoutAttempt(origin, "tok-1"))
        assertTrue(api.logout(origin, "tok-1"))

        logoutResponder = { ex -> respond(ex, 204, "") }
        assertEquals(LogoutAttemptOutcome.CONFIRMED, api.logoutAttempt(origin, "tok-1"))

        logoutResponder = { ex -> respond(ex, 200, "<html><body>Wi-Fi Portal</body></html>") }
        assertEquals(LogoutAttemptOutcome.RETRY, api.logoutAttempt(origin, "tok-1"))
        assertFalse(api.logout(origin, "tok-1"))

        logoutResponder = { ex -> respond(ex, 401, """{"code":"session_revoked"}""") }
        assertEquals(LogoutAttemptOutcome.EXPLICITLY_ENDED, api.logoutAttempt(origin, "tok-1"))
        assertTrue(api.logout(origin, "tok-1"))

        logoutResponder = { ex -> respond(ex, 401, """{"error":"unauthorized"}""") }
        assertEquals(LogoutAttemptOutcome.PLAIN_AUTH_REJECTED, api.logoutAttempt(origin, "tok-1"))
        assertFalse(api.logout(origin, "tok-1"))

        logoutResponder = { ex -> respond(ex, 503, """{"error":"unavailable"}""") }
        assertEquals(LogoutAttemptOutcome.RETRY, api.logoutAttempt(origin, "tok-1"))
        assertFalse(api.logout(origin, "tok-1"))
    }

    @Test
    fun suiteAppsOnlyCountsAsValidWithAppsArrayAndNeverAuthenticatedFalse() {
        suiteAppsResponder = { ex -> respond(ex, 200, """{"authenticated":false}""") }
        assertEquals(
            SessionCheckStatus.TRANSIENT_ERROR,
            api.checkSessionStatus(origin, "tok-1", path = "/api/v1/suite/apps"),
        )
        meResponder = { ex -> respond(ex, 200, """{"authenticated":false}""") }
        assertEquals(
            SessionCheckStatus.UNAUTHENTICATED,
            api.checkSessionStatus(origin, "tok-1", path = "/api/auth/me"),
        )

        suiteAppsResponder = { ex -> respond(ex, 200, """{"ok":true}""") }
        assertEquals(
            SessionCheckStatus.TRANSIENT_ERROR,
            api.checkSessionStatus(origin, "tok-1", path = "/api/v1/suite/apps"),
        )

        suiteAppsResponder = { ex -> respond(ex, 200, """{"apps":[]}""") }
        assertEquals(
            SessionCheckStatus.VALID,
            api.checkSessionStatus(origin, "tok-1", path = "/api/v1/suite/apps"),
        )
    }

    @Test
    fun oversizedHtml401DoesNotCrashOrPauseWhileApiJson401PausesLifecycle() = runBlocking {
        val lc = lifecycle()
        api.onAuthenticatedRejection = { r ->
            lc.onRejection(r.origin, r.bearerToken, r.verified, r.path)
        }
        lc.beginSignIn(request(hostedSettings().toAdvert()))
        lc.await { it is KeyringUiState.AwaitingBrowser }
        lc.deliverCallback(sealPacketForCurrentStart())
        assertEquals(KeyringUiState.Ready(2), lc.await { it is KeyringUiState.Ready })

        val token = app.persisted!!.token
        suiteAppsResponder = { ex -> respond(ex, 401, """{"error":"unauthorized"}""") }
        // Exceed MAX_RESPONSE_BYTES (1 MiB) with a captive-portal / proxy HTML 401 error page:
        // handled fault-tolerantly without crashing, and treated as an outage (does not pause).
        val oversizedHtml = "<html><body>" + "x".repeat(1_200_000) + "</body></html>"
        roomsResponder = { ex -> respond(ex, 401, oversizedHtml) }

        val htmlResp = api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token)
        assertEquals(401, htmlResp.first)
        delay(100)
        assertEquals("non-API HTML 401 is treated as outage and does not pause", KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // Our own API's JSON 401 pauses immediately without wiping subkey or stores.
        roomsResponder = { ex -> respond(ex, 401, """{"error":"Authentication required"}""") }
        val apiResp = api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", token)
        assertEquals(401, apiResp.first)
        val locked = lc.await { it is KeyringUiState.Locked } as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.REAUTH_REQUIRED_ERROR_CODE, locked.errorCode)
        assertTrue(app.persisted?.reauthRequired == true)
        assertNotNull("API JSON 401 pauses without deleting subkey", vault.active)
        assertTrue("API JSON 401 pauses without deleting stores", app.wipedStores.isEmpty())
    }
}
