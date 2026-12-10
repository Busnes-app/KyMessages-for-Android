package org.kysecurity.messages.core.keyring.lifecycle

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.KeyringServerConfig
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.Tls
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
        clockMs = { nowMs },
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
}
