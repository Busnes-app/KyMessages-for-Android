package org.kysecurity.messages.core

import com.sun.net.httpserver.HttpServer
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

class AuthApiTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var api: AuthApi

    private var signInMode = "email"
    private var ssoEnabled = true
    private var signInRoute404 = false
    private var captchaProvider = "pow"
    private var requireMfa = false
    private var ssoRedirectUrl = "https://id.example.com/authorize?state=abc"
    private var logoutBearerSeen: String? = null
    private var suiteAppsCode = 200
    private var suiteAppsBody = """{"apps":[]}"""

    private val powSalt = "00112233445566778899aabbccddeeff"
    private val powNumber = 23
    private val powChallengeHex = MessageDigest.getInstance("SHA-256")
        .digest((powSalt + powNumber).toByteArray(StandardCharsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/settings") { ex ->
            val body = JSONObject()
                .put("app_name", "KyMessages Test")
                .put("sso_enabled", ssoEnabled)
                .put("captcha_provider", captchaProvider)
                .apply {
                    if (signInMode.isNotEmpty()) put("sign_in_mode", signInMode)
                    if (signInMode == "hosted") {
                        put(
                            "keyring",
                            JSONObject()
                                .put("enabled", true)
                                .put("issuer", "https://id.krotri.app")
                                .put("client_id", "kymessages")
                                .put("native_callback_path", "/auth/android/callback"),
                        )
                    }
                }
                .toString()
            respond(ex, 200, body)
        }
        server.createContext("/api/auth/sign-in-route") { ex ->
            if (signInRoute404) {
                respond(ex, 404, """{"error":"not found"}""")
                return@createContext
            }
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            val email = req.getString("email")
            val method = if (email.endsWith("@corp.example")) "sso" else "password"
            respond(ex, 200, JSONObject().put("method", method).toString())
        }
        server.createContext("/api/v1/suite/apps") { ex ->
            respond(ex, suiteAppsCode, suiteAppsBody)
        }
        server.createContext("/api/sso/kyidentity/login") { ex ->
            respond(ex, 200, JSONObject().put("authorization_url", ssoRedirectUrl).toString())
        }
        server.createContext("/api/devices/pair/verify") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            if (req.getString("secret") == VALID_SECRET && req.getString("platform") == "android") {
                respond(
                    ex,
                    200,
                    JSONObject()
                        .put("paired", true)
                        .put("session_token", "paired-token-123")
                        .put("device_name", req.getString("device_name"))
                        .toString(),
                )
            } else {
                respond(ex, 400, """{"error":"pairing not found or expired"}""")
            }
        }
        server.createContext("/api/auth/me") { ex ->
            val auth = ex.requestHeaders.getFirst("Authorization")
            if (auth == "Bearer paired-token-123" || auth == "Bearer cookie-session-456") {
                respond(
                    ex,
                    200,
                    JSONObject()
                        .put("authenticated", true)
                        .put(
                            "user",
                            JSONObject()
                                .put("id", "u-1")
                                .put("username", "alice")
                                .put("display_name", "Alice")
                                .put("role", "user")
                                .put("org_id", "org-1"),
                        )
                        .toString(),
                )
            } else {
                respond(ex, 200, """{"authenticated":false}""")
            }
        }
        server.createContext("/api/auth/pow-challenge") { ex ->
            respond(
                ex,
                200,
                JSONObject()
                    .put("algorithm", "SHA-256")
                    .put("salt", powSalt)
                    .put("challenge", powChallengeHex)
                    .put("maxnumber", 100)
                    .put("expires_at", 1900000000L)
                    .put("signature", "test-sig")
                    .toString(),
            )
        }
        server.createContext("/api/auth/login") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            if (captchaProvider == "pow") {
                val sol = JSONObject(String(Base64.getDecoder().decode(req.getString("captcha_token")), StandardCharsets.UTF_8))
                if (sol.getInt("number") != powNumber) {
                    respond(ex, 403, """{"error":"Security check failed"}""")
                    return@createContext
                }
            }
            if (requireMfa) {
                respond(ex, 200, """{"mfa_required":true,"mfa_token":"mfa-tok-9","methods":["totp","recovery_code"]}""")
                return@createContext
            }
            ex.responseHeaders.add("Set-Cookie", "__Host-ky_session=cookie-session-456; Path=/; HttpOnly; Secure")
            respond(
                ex,
                200,
                JSONObject()
                    .put("authenticated", true)
                    .put("user", JSONObject().put("id", "u-1").put("username", "alice").put("display_name", "Alice").put("role", "user"))
                    .toString(),
            )
        }
        server.createContext("/api/auth/mfa/totp") { ex ->
            val req = JSONObject(ex.requestBody.readBytes().toString(StandardCharsets.UTF_8))
            if (req.getString("mfa_token") == "mfa-tok-9" && req.getString("code") == "123456") {
                ex.responseHeaders.add("Set-Cookie", "ky_session=cookie-session-456; Path=/; HttpOnly")
                respond(
                    ex,
                    200,
                    JSONObject()
                        .put("authenticated", true)
                        .put("user", JSONObject().put("id", "u-1").put("username", "alice").put("role", "user"))
                        .toString(),
                )
            } else {
                respond(ex, 401, """{"error":"Invalid TOTP verification code"}""")
            }
        }
        server.createContext("/api/auth/logout") { ex ->
            logoutBearerSeen = ex.requestHeaders.getFirst("Authorization")
            respond(ex, 200, """{"logged_out":true}""")
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
        api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    @Test
    fun discoversSettingsAndRoutesEmailSsoSafely() {
        val settings = api.fetchSettings(origin)
        assertEquals(SignInMode.EMAIL, settings.signInMode)
        assertEquals("pow", settings.captchaProvider)
        assertEquals(SignInRouteKind.SSO, api.resolveSignInRoute(origin, "alice@corp.example"))
        assertEquals(SignInRouteKind.PASSWORD, api.resolveSignInRoute(origin, "bob@local.example"))
        assertEquals(ssoRedirectUrl, api.startEmailSso(origin, "alice@corp.example"))

        ssoRedirectUrl = "javascript:alert(1)"
        assertThrows(AuthApiException::class.java) {
            api.startEmailSso(origin, "alice@corp.example")
        }
    }

    @Test
    fun redeemsPairingPayloadAndFetchesProfileWithBearerToken() {
        val payload = PairPayload(origin = origin, secret = VALID_SECRET)
        val session = api.completePairing(api.verifyPairing(payload, deviceName = "Pixel 9"))
        assertTrue(session.paired)
        assertEquals("paired-token-123", session.sessionToken)
        assertEquals("Pixel 9", session.deviceName)
        assertEquals("alice", session.user.username)
        assertEquals("org-1", session.user.orgId)

        api.logout(origin, session.sessionToken)
        assertEquals("Bearer paired-token-123", logoutBearerSeen)
    }

    @Test
    fun signsInWithPowAndSupportsMfaAndRefusesHostedPassword() {
        val pw = "secret-pass".toCharArray()
        val outcome = api.loginWithPassword(origin, "alice", pw)
        assertTrue(pw.all { it == '\u0000' })
        val auth = outcome as LoginOutcome.Authenticated
        assertEquals("cookie-session-456", auth.session.sessionToken)

        requireMfa = true
        val mfaOutcome = api.loginWithPassword(origin, "alice", "secret-pass".toCharArray()) as LoginOutcome.MfaRequired
        assertEquals("mfa-tok-9", mfaOutcome.mfaToken)
        val verified = api.verifyMfa(origin, mfaOutcome.mfaToken, "123456", isRecoveryCode = false)
        assertEquals("cookie-session-456", verified.sessionToken)

        signInMode = "hosted"
        assertThrows(AuthApiException::class.java) {
            api.loginWithPassword(origin, "alice", "secret-pass".toCharArray())
        }
    }

    @Test
    fun signInRoute404FallsBackToSettingsSsoOnHostedAndPasswordOnLocalOnly() {
        signInRoute404 = true

        // Hosted cell returns 404 on /api/auth/sign-in-route -> MUST fall back to SSO (Ky-flavour bug fix).
        signInMode = "hosted"
        ssoEnabled = true
        assertEquals(SignInRouteKind.SSO, api.resolveSignInRoute(origin, "alice@krotri.example"))

        // Also parse keyring block from /api/settings.
        val settings = api.fetchSettings(origin)
        assertEquals("https://id.krotri.app", settings.keyring?.issuer)
        assertEquals("kymessages", settings.keyring?.clientId)

        // Password-only self-hosted server with 404 and sso_enabled=false -> PASSWORD.
        signInMode = "password"
        ssoEnabled = false
        assertEquals(SignInRouteKind.PASSWORD, api.resolveSignInRoute(origin, "bob@local.example"))
    }

    @Test
    fun checkSessionStatusDistinguishesRevokedExpiredAndGeneric401() {
        suiteAppsCode = 200
        assertEquals(SessionCheckStatus.VALID, api.checkSessionStatus(origin, "tok"))

        suiteAppsCode = 401
        suiteAppsBody = """{"code":"session_revoked","error":"revoked"}"""
        assertEquals(SessionCheckStatus.REVOKED, api.checkSessionStatus(origin, "tok"))

        suiteAppsBody = """{"code":"session_expired","error":"expired"}"""
        assertEquals(SessionCheckStatus.EXPIRED, api.checkSessionStatus(origin, "tok"))

        suiteAppsBody = """{"error":"Authentication required"}"""
        assertEquals(SessionCheckStatus.UNAUTHENTICATED, api.checkSessionStatus(origin, "tok"))

        // Proxy/unknown 401 JSON is treated as transient outage, never as a definite pause.
        suiteAppsBody = """{"error":"unauthorized"}"""
        assertEquals(SessionCheckStatus.TRANSIENT_ERROR, api.checkSessionStatus(origin, "tok"))
    }

    private fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.set("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    companion object {
        private const val VALID_SECRET = "0123456789abcdef0123456789abcdef0123456789abcdef"
    }
}
