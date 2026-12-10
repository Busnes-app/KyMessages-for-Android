package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class SignInControllerTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var scope: CoroutineScope
    private val verifyCalls = AtomicInteger(0)
    private val failMeCallsRemaining = AtomicInteger(0)
    private val unauthMeCallsRemaining = AtomicInteger(0)
    @Volatile
    private var suiteAppsStatus = 200
    @Volatile
    private var suiteAppsBody = """{"apps":[]}"""

    @Before
    fun setUp() {
        verifyCalls.set(0)
        failMeCallsRemaining.set(0)
        unauthMeCallsRemaining.set(0)
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/devices/pair/verify") { ex ->
            val call = verifyCalls.incrementAndGet()
            val (code, text) = if (call == 1) {
                200 to """{"paired":true,"session_token":"tok-pair-1","device_name":"TestPhone"}"""
            } else {
                400 to """{"error":"pairing secret already consumed"}"""
            }
            val body = text.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(code, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/me") { ex ->
            if (unauthMeCallsRemaining.getAndDecrement() > 0) {
                val err = """{"authenticated":false,"error":"session expired"}""".toByteArray(StandardCharsets.UTF_8)
                ex.sendResponseHeaders(401, err.size.toLong())
                ex.responseBody.use { it.write(err) }
                return@createContext
            }
            if (failMeCallsRemaining.getAndDecrement() > 0) {
                val err = """{"error":"temporary outage"}""".toByteArray(StandardCharsets.UTF_8)
                ex.sendResponseHeaders(503, err.size.toLong())
                ex.responseBody.use { it.write(err) }
                return@createContext
            }
            val body = JSONObject()
                .put("authenticated", true)
                .put("user", JSONObject().put("id", "u-1").put("username", "alice").put("display_name", "Alice").put("role", "user"))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/logout") { ex ->
            val body = """{"logged_out":true}""".toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/suite/apps") { ex ->
            val body = suiteAppsBody.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(suiteAppsStatus, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.stop(0)
    }

    @Test
    fun persistsPairedSessionBeforePublishingToUiAndClearsOnSignOut() {
        val events = CopyOnWriteArrayList<String>()
        var persisted: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = {
                persisted = it
                events.add("saved")
            },
            clearSession = {
                persisted = null
                events.add("cleared")
            },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        val secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
        controller.pairDevice(PairPayload(origin = origin, secret = secret), deviceName = "TestPhone")

        assertEquals(listOf("saved"), events)
        val active = controller.account.value
        assertNotNull(active)
        assertEquals(AuthMode.PAIRED_DEVICE, active!!.authMode)
        assertEquals("tok-pair-1", active.sessionToken)
        assertEquals("Alice", active.displayName)
        assertEquals(active, persisted)

        controller.signOut()
        assertNull(controller.account.value)
        assertNull(persisted)
        assertTrue(events.contains("cleared"))
    }

    @Test
    fun retainsVerifiedPairingTokenWhenProfileFetchFailsSoRetryDoesNotReRedeemSecret() {
        failMeCallsRemaining.set(1)
        var persisted: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        val payload = PairPayload(
            origin = origin,
            secret = "0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        // First attempt consumes the single-use secret, then fails on /api/auth/me.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertNull(controller.account.value)
        assertNotNull(controller.error.value)
        assertEquals(1, verifyCalls.get())

        // Retry completes profile fetch using the retained token without calling /verify again.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertEquals(1, verifyCalls.get())
        assertNull(controller.error.value)
        assertNotNull(controller.account.value)
        assertEquals("tok-pair-1", controller.account.value!!.sessionToken)
        assertEquals("Alice", controller.account.value!!.displayName)
    }

    @Test
    fun retainsVerifiedPairingTokenWhenSessionPersistenceFailsSoRetryDoesNotReRedeemSecret() {
        val failSaveRemaining = AtomicInteger(1)
        var persisted: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = {
                if (failSaveRemaining.getAndDecrement() > 0) {
                    throw IllegalStateException("storage full")
                }
                persisted = it
            },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        val payload = PairPayload(
            origin = origin,
            secret = "0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        // First attempt consumes the secret and fetches /api/auth/me, then fails during saveSession.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertNull(controller.account.value)
        assertEquals("storage full", controller.error.value)
        assertEquals(1, verifyCalls.get())

        // Retry reuses the retained verified pairing token without re-redeeming the single-use secret.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertEquals(1, verifyCalls.get())
        assertNull(controller.error.value)
        assertNotNull(controller.account.value)
        assertEquals("tok-pair-1", controller.account.value!!.sessionToken)
        assertEquals(controller.account.value, persisted)
    }

    @Test
    fun clearsRestoredSessionWhenServerReportsUnauthenticated() {
        unauthMeCallsRemaining.set(1)
        var persisted: StoredAccount? = StoredAccount(
            origin = origin,
            pin = null,
            authMode = AuthMode.PAIRED_DEVICE,
            userId = "u-1",
            username = "alice",
            displayName = "Alice",
            role = "user",
            orgId = "",
            sessionToken = "expired-tok",
            deviceName = "TestPhone",
        )
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        assertNull(controller.account.value)
        assertNull(persisted)
    }

    @Test
    fun preservesRestoredSessionOnTransientServerFailure() {
        failMeCallsRemaining.set(1)
        val stored = StoredAccount(
            origin = origin,
            pin = null,
            authMode = AuthMode.PAIRED_DEVICE,
            userId = "u-1",
            username = "alice",
            displayName = "Alice",
            role = "user",
            orgId = "",
            sessionToken = "valid-tok",
            deviceName = "TestPhone",
        )
        var persisted: StoredAccount? = stored
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        assertEquals(stored, controller.account.value)
        assertEquals(stored, persisted)
    }

    @Test
    fun hostedKeyringFailClosedWipesOnRevokedAndGeneric401ButKeepsSubkeyOnSessionExpired() {
        fun runValidation(status: Int, body: String, expectCleared: Boolean = true): Triple<Int, Int, Int> {
            unauthMeCallsRemaining.set(1)
            suiteAppsStatus = status
            suiteAppsBody = body
            var revoked = 0
            var unauthSubkeyWipe = 0
            var expired = 0
            val stored = StoredAccount(
                origin = origin,
                pin = null,
                authMode = AuthMode.SESSION,
                userId = "u-1",
                username = "alice",
                displayName = "Alice",
                role = "user",
                orgId = "org-1",
                sessionToken = "tok-hosted",
                deviceName = "TestPhone",
                hostedKeyring = true,
            )
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { stored },
                saveSession = {},
                clearSession = {},
                onSessionRevoked = { revoked++ },
                onSessionUnauthenticated = { unauthSubkeyWipe++ },
                onSessionExpired = { expired++ },
                ioDispatcher = Dispatchers.Unconfined,
                scope = scope,
            )
            if (expectCleared) {
                assertNull(controller.account.value)
            } else {
                assertEquals(stored, controller.account.value)
            }
            return Triple(revoked, unauthSubkeyWipe, expired)
        }

        // Tier 1: explicit session_revoked -> wipes subkey + local E2EE/chat caches.
        assertEquals(Triple(1, 0, 0), runValidation(401, """{"code":"session_revoked","error":"revoked"}"""))
        assertEquals(Triple(1, 0, 0), runValidation(403, """{"code":"session_revoked","error":"revoked"}"""))

        // Tier 2: generic 401 (e.g. offline past 100-day tombstone purge) AND bare 403 -> wipes
        // subkey + dead token, preserves local E2EE/chat stores (NEVER triggers Tier 1 wipe).
        assertEquals(Triple(0, 1, 0), runValidation(401, """{"error":"unauthorized"}"""))
        assertEquals(Triple(0, 1, 0), runValidation(403, """{"error":"forbidden"}"""))

        // Tier 3: ONLY explicit session_expired keeps the cached subkey intact while clearing session.
        assertEquals(Triple(0, 0, 1), runValidation(401, """{"code":"session_expired","error":"expired"}"""))

        // Transient / non-401 follow-up (5xx or 200 VALID): keep BOTH subkey AND restored session untouched!
        assertEquals(Triple(0, 0, 0), runValidation(503, """{"error":"upstream"}""", expectCleared = false))
        assertEquals(Triple(0, 0, 0), runValidation(200, """{"apps":[]}""", expectCleared = false))
    }

    @Test
    fun commitKeyringSessionRequiresCompleteVerifiedScope() {
        var saved: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { null },
            saveSession = { saved = it },
            clearSession = { saved = null },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        val session = org.kysecurity.messages.core.SignedInSession(
            origin = origin,
            pin = null,
            sessionToken = "tok-hosted",
            user = org.kysecurity.messages.core.AccountProfile(
                id = "u-1",
                username = "alice",
                displayName = "Alice",
                role = "user",
                orgId = "org-1",
                keyringState = "ready",
            ),
            deviceName = "TestPhone",
            paired = false,
        )

        var rejected = false
        try {
            controller.commitKeyringSession(
                org.kysecurity.messages.core.keyring.KeyringSessionCommit(
                    session = session,
                    scope = org.kysecurity.messages.core.keyring.KeyringSubkeyScope(
                        issuer = "",
                        orgId = "org-1",
                        userId = "u-1",
                        clientId = "kymessages",
                        keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
                        keyVersion = 1,
                    ),
                    keyringState = "ready",
                ),
            )
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue("commitKeyringSession must reject incomplete scope", rejected)
        assertNull(saved)

        val validScope = org.kysecurity.messages.core.keyring.KeyringSubkeyScope(
            issuer = "https://id.krotri.app",
            orgId = "org-1",
            userId = "u-1",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        controller.commitKeyringSession(
            org.kysecurity.messages.core.keyring.KeyringSessionCommit(
                session = session,
                scope = validScope,
                keyringState = "ready",
            ),
        )
        assertNotNull(saved)
        assertTrue(saved!!.hostedKeyring)
        assertEquals("https://id.krotri.app", saved!!.keyringIssuer)
        assertEquals("org-1", saved!!.keyringOrgId)
        assertEquals("u-1", saved!!.keyringSubject)
        assertEquals("kymessages", saved!!.keyringClientId)
        assertEquals("ready", saved!!.keyringState)
    }
}
