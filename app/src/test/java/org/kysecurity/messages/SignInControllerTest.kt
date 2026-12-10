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
import org.kysecurity.messages.core.calls.HttpCallServerClient
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

class SignInControllerTest {
    private lateinit var server: HttpServer
    private lateinit var httpExecutor: java.util.concurrent.ExecutorService
    private lateinit var origin: String
    private lateinit var scope: CoroutineScope
    private val verifyCalls = AtomicInteger(0)
    private val failMeCallsRemaining = AtomicInteger(0)
    private val unauthMeCallsRemaining = AtomicInteger(0)
    @Volatile
    private var suiteAppsStatus = 200
    @Volatile
    private var suiteAppsBody = """{"apps":[]}"""
    @Volatile
    private var suiteAppsEntered: CountDownLatch? = null
    @Volatile
    private var suiteAppsRelease: CountDownLatch? = null
    @Volatile
    private var meDisplayName = "Alice"
    @Volatile
    private var roomsStatus = 200
    @Volatile
    private var roomsBody = """{"rooms":[]}"""
    @Volatile
    private var masterStatus = 200
    @Volatile
    private var masterBody = """{"tenant_id":"t-1","master":null}"""
    @Volatile
    private var callStateStatus = 200
    @Volatile
    private var callStateBody = """{"call":null,"sfu_available":false,"ice_servers":[]}"""

    @Before
    fun setUp() {
        verifyCalls.set(0)
        failMeCallsRemaining.set(0)
        unauthMeCallsRemaining.set(0)
        suiteAppsEntered = null
        suiteAppsRelease = null
        meDisplayName = "Alice"
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        httpExecutor = java.util.concurrent.Executors.newCachedThreadPool()
        server.executor = httpExecutor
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
                .put("user", JSONObject().put("id", "u-1").put("username", "alice").put("display_name", meDisplayName).put("role", "user"))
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
            suiteAppsEntered?.countDown()
            suiteAppsRelease?.await(5, TimeUnit.SECONDS)
            val body = suiteAppsBody.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(suiteAppsStatus, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/rooms") { ex ->
            val path = ex.requestURI.path
            val (code, text) = if (path.contains("/calls/")) {
                callStateStatus to callStateBody
            } else {
                roomsStatus to roomsBody
            }
            val body = text.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(code, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/keys/master") { ex ->
            val body = masterBody.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(masterStatus, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.stop(0)
        httpExecutor.shutdownNow()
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

        // High 3: after an original 401, a diagnostic follow-up returning 503 (TRANSIENT_ERROR)
        // or 200 (VALID) MUST NOT rescue the dead session — still executes Tier 2 subkey wipe!
        assertEquals(Triple(0, 1, 0), runValidation(503, """{"error":"upstream"}""", expectCleared = true))
        assertEquals(Triple(0, 1, 0), runValidation(200, """{"apps":[]}""", expectCleared = true))

        // Tier 3: ONLY explicit session_expired keeps the cached subkey intact while clearing session.
        assertEquals(Triple(0, 0, 1), runValidation(401, """{"code":"session_expired","error":"expired"}"""))

        // Transient failure (503) on the ORIGINAL /api/auth/me request keeps BOTH subkey AND session untouched.
        failMeCallsRemaining.set(1)
        var origTransientRevoked = 0
        var origTransientUnauth = 0
        var origTransientExpired = 0
        val hostedStored = StoredAccount(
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
        val transientController = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { hostedStored },
            saveSession = {},
            clearSession = {},
            onSessionRevoked = { origTransientRevoked++ },
            onSessionUnauthenticated = { origTransientUnauth++ },
            onSessionExpired = { origTransientExpired++ },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertEquals(hostedStored, transientController.account.value)
        assertEquals(Triple(0, 0, 0), Triple(origTransientRevoked, origTransientUnauth, origTransientExpired))
    }

    @Test
    fun midSessionChatKeyCallAndWebSocketRequestsEnforceThreeTierPolicyCentrally() {
        fun startHostedSession(): Pair<AuthApi, Pair<SignInController, () -> Triple<Int, Int, Int>>> {
            roomsStatus = 200
            roomsBody = """{"rooms":[]}"""
            masterStatus = 200
            masterBody = """{"tenant_id":"t-1","master":null}"""
            callStateStatus = 200
            callStateBody = """{"call":null,"sfu_available":false,"ice_servers":[]}"""
            suiteAppsStatus = 200
            suiteAppsBody = """{"apps":[]}"""

            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var revoked = 0
            var unauth = 0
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
                sessionToken = "tok-live",
                deviceName = "TestPhone",
                hostedKeyring = true,
            )
            val controller = SignInController(
                authApi = api,
                loadSession = { stored },
                saveSession = {},
                clearSession = {},
                onSessionRevoked = { revoked++ },
                onSessionUnauthenticated = { unauth++ },
                onSessionExpired = { expired++ },
                ioDispatcher = Dispatchers.Unconfined,
                scope = scope,
            )
            // Startup /api/auth/me succeeded -> active hosted session is live.
            assertNotNull(controller.account.value)
            return api to (controller to { Triple(revoked, unauth, expired) })
        }

        // 1) Mid-session chat / background unread poll (`GET /api/v1/rooms`) gets 401 session_revoked -> Tier 1!
        run {
            val (api, pair) = startHostedSession()
            val (controller, counts) = pair
            roomsStatus = 401
            roomsBody = """{"code":"session_revoked","error":"revoked"}"""
            val chatClient = HttpChatServerClient(api, origin, "tok-live")
            runCatching { chatClient.listRooms() }
            assertNull(controller.account.value)
            assertEquals(Triple(1, 0, 0), counts())
        }

        // 2) Mid-session E2EE key-server request (`GET /api/v1/keys/master`) gets generic 401 while
        //    diagnostic returns 503 -> Tier 2 (wipes subkey, never rescued)!
        run {
            val (api, pair) = startHostedSession()
            val (controller, counts) = pair
            masterStatus = 401
            masterBody = """{"error":"unauthorized"}"""
            suiteAppsStatus = 503
            suiteAppsBody = """{"error":"upstream"}"""
            val keyClient = HttpKeyServerClient(api, origin, "tok-live")
            runCatching { keyClient.getMaster() }
            assertNull(controller.account.value)
            assertEquals(Triple(0, 1, 0), counts())
        }

        // 3) Mid-session call API (`GET /api/v1/rooms/r1/calls/state`) gets 401 session_expired -> Tier 3!
        run {
            val (api, pair) = startHostedSession()
            val (controller, counts) = pair
            callStateStatus = 401
            callStateBody = """{"code":"session_expired","error":"expired"}"""
            val callClient = HttpCallServerClient(api, origin, "tok-live")
            runCatching { callClient.getCallState("r1") }
            assertNull(controller.account.value)
            assertEquals(Triple(0, 0, 1), counts())
        }

        // 4) Mid-session `PUT /api/v1/keys/master` returning `403 reauthentication_required` (e2eeFresh
        //    step-up) MUST NOT wipe subkey or clear session!
        run {
            val (api, pair) = startHostedSession()
            val (controller, counts) = pair
            masterStatus = 403
            masterBody = """{"code":"reauthentication_required","error":"step up"}"""
            val keyClient = HttpKeyServerClient(api, origin, "tok-live")
            runCatching { keyClient.getMaster() }
            assertNotNull(controller.account.value)
            assertEquals(Triple(0, 0, 0), counts())
        }

        // 5) Mid-session `CallSocket` rejection (`/api/v1/ws` `auth.revoked` / 401 session_revoked) -> Tier 1!
        run {
            val (api, pair) = startHostedSession()
            val (controller, counts) = pair
            api.notifyAuthenticatedRejection(origin, "tok-live", 401, "session_revoked", "/api/v1/ws")
            assertNull(controller.account.value)
            assertEquals(Triple(1, 0, 0), counts())
        }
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

    @Test
    fun concurrentSessionRevokedDuringSlowDiagnosticDominatesAndNeverDowngrades() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        suiteAppsEntered = entered
        suiteAppsRelease = release
        suiteAppsStatus = 401
        suiteAppsBody = """{"code":"session_expired","error":"expired"}"""
        roomsStatus = 401
        roomsBody = """{"error":"unauthorized"}"""

        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val revoked = AtomicInteger(0)
        val unauth = AtomicInteger(0)
        val expired = AtomicInteger(0)
        val persisted = AtomicReference<StoredAccount?>(
            StoredAccount(
                origin = origin,
                pin = null,
                authMode = AuthMode.SESSION,
                userId = "u-1",
                username = "alice",
                displayName = "Alice",
                role = "user",
                orgId = "org-1",
                sessionToken = "tok-race-revoked",
                deviceName = "TestPhone",
                hostedKeyring = true,
            ),
        )
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { persisted.set(it) },
            clearSession = { persisted.set(null) },
            onSessionRevoked = {
                revoked.incrementAndGet()
                persisted.set(null)
            },
            onSessionUnauthenticated = {
                unauth.incrementAndGet()
                persisted.set(null)
            },
            onSessionExpired = {
                expired.incrementAndGet()
                persisted.set(null)
            },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertNotNull(controller.account.value)

        // Thread 1 triggers an unknown 401 whose diagnostic blocks in /api/v1/suite/apps.
        val slowDiagThread = Thread {
            val chatClient = HttpChatServerClient(api, origin, "tok-race-revoked")
            runCatching { chatClient.listRooms() }
        }.apply { start() }

        assertTrue("Expected slow diagnostic to enter /api/v1/suite/apps", entered.await(5, TimeUnit.SECONDS))

        // While diagnostic is in flight, a concurrent explicit session_revoked MUST cut through immediately.
        masterStatus = 401
        masterBody = """{"code":"session_revoked","error":"revoked"}"""
        val keyClient = HttpKeyServerClient(api, origin, "tok-race-revoked")
        runCatching { keyClient.getMaster() }

        assertEquals(1, revoked.get())
        assertEquals(0, unauth.get())
        assertEquals(0, expired.get())
        assertNull(controller.account.value)

        // Release slow diagnostic returning a weaker session_expired: MUST NOT downgrade or double-fire.
        release.countDown()
        slowDiagThread.join(5_000)

        assertEquals(Triple(1, 0, 0), Triple(revoked.get(), unauth.get(), expired.get()))
        assertNull(controller.account.value)
        assertNull(persisted.get())
    }

    @Test
    fun profileRefreshDuringSlowDiagnosticDoesNotDiscardClassification() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        suiteAppsEntered = entered
        suiteAppsRelease = release
        suiteAppsStatus = 401
        suiteAppsBody = """{"error":"unauthorized"}"""
        roomsStatus = 401
        roomsBody = """{"error":"unauthorized"}"""

        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val revoked = AtomicInteger(0)
        val unauth = AtomicInteger(0)
        val expired = AtomicInteger(0)
        val persisted = AtomicReference<StoredAccount?>(
            StoredAccount(
                origin = origin,
                pin = null,
                authMode = AuthMode.SESSION,
                userId = "u-1",
                username = "alice",
                displayName = "Alice",
                role = "user",
                orgId = "org-1",
                sessionToken = "tok-race-refresh",
                deviceName = "TestPhone",
                hostedKeyring = true,
            ),
        )
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted.get() },
            saveSession = { persisted.set(it) },
            clearSession = { persisted.set(null) },
            onSessionRevoked = {
                revoked.incrementAndGet()
                persisted.set(null)
            },
            onSessionUnauthenticated = {
                unauth.incrementAndGet()
                persisted.set(null)
            },
            onSessionExpired = {
                expired.incrementAndGet()
                persisted.set(null)
            },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertEquals("Alice", controller.account.value?.displayName)

        // Start a slow unknown-401 diagnostic on a background thread.
        val slowDiagThread = Thread {
            val chatClient = HttpChatServerClient(api, origin, "tok-race-refresh")
            runCatching { chatClient.listRooms() }
        }.apply { start() }

        assertTrue("Expected slow diagnostic to enter /api/v1/suite/apps", entered.await(5, TimeUnit.SECONDS))

        // While the diagnostic is in flight, refresh the profile so StoredAccount changes
        // (same origin + sessionToken, different displayName).
        meDisplayName = "Alice Refreshed"
        controller.validateRestoredSession()
        assertEquals(
            "Profile refresh should update displayName on the active account",
            "Alice Refreshed",
            controller.account.value?.displayName,
        )

        // Release the diagnostic returning generic 401: classification MUST still apply Tier 2 wipe!
        release.countDown()
        slowDiagThread.join(5_000)

        assertEquals(Triple(0, 1, 0), Triple(revoked.get(), unauth.get(), expired.get()))
        assertNull("Account must be cleared even after in-flight profile refresh", controller.account.value)
        assertNull("Persisted session must be cleared and not resurrected by refresh", persisted.get())
    }
}
