package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthenticatedRejection
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.calls.HttpCallServerClient
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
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
    /** When set, `/api/auth/me` refuses with this status and body. */
    @Volatile
    private var meRefusal: Pair<Int, String>? = null
    @Volatile
    private var meGate: (() -> Unit)? = null

    /** Called with the token on each `/api/auth/me`; a status and body refuse it. */
    @Volatile
    private var meFor: ((String) -> Pair<Int, String>?)? = null
    @Volatile
    private var holdSecond = false
    private val meCalls = AtomicInteger(0)
    private val meTokens = CopyOnWriteArrayList<String>()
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
    private var settingsKeyring = false
    @Volatile
    private var settingsAppUrl: String? = null
    @Volatile
    private var settingsDown = false
    @Volatile
    private var settingsEntered: CountDownLatch? = null
    @Volatile
    private var settingsRelease: CountDownLatch? = null
    /** Per-call hooks for /api/settings: [settingsGate] runs first, [settingsModeFor] picks the answer. */
    private val settingsCalls = AtomicInteger(0)
    private val logoutCalls = AtomicInteger(0)
    @Volatile
    private var settingsGate: ((Int) -> Unit)? = null
    @Volatile
    private var settingsModeFor: ((Int) -> Boolean)? = null

    /** The device's memory of keyring origins, shared across "restarts" within one test. */
    private val keyringOrigins = object : org.kysecurity.messages.keyring.KeyringOriginMemory {
        val seen = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
        override fun isKeyring(origin: String) = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin) in seen
        override fun remember(origin: String) {
            seen += org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin)
        }
    }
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
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(code, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/me") { ex ->
            ex.responseHeaders.set("Content-Type", "application/json")
            meCalls.incrementAndGet()
            meTokens += ex.requestHeaders.getFirst("Authorization").orEmpty()
            meGate?.invoke()
            (meFor?.invoke(ex.requestHeaders.getFirst("Authorization").orEmpty()) ?: meRefusal)?.let { (status, text) ->
                val err = text.toByteArray(StandardCharsets.UTF_8)
                ex.sendResponseHeaders(status, err.size.toLong())
                ex.responseBody.use { it.write(err) }
                return@createContext
            }
            if (unauthMeCallsRemaining.getAndDecrement() > 0) {
                val err = """{"code":"session_expired","error":"Session expired"}""".toByteArray(StandardCharsets.UTF_8)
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
        server.createContext("/api/settings") { ex ->
            settingsEntered?.countDown()
            settingsRelease?.await(5, TimeUnit.SECONDS)
            val call = settingsCalls.incrementAndGet()
            settingsGate?.invoke(call)
            val settingsKeyring = settingsModeFor?.invoke(call) ?: settingsKeyring
            ex.responseHeaders.set("Content-Type", "application/json")
            if (settingsDown) {
                val err = """{"error":"down"}""".toByteArray(StandardCharsets.UTF_8)
                ex.sendResponseHeaders(503, err.size.toLong())
                ex.responseBody.use { it.write(err) }
                return@createContext
            }
            val body = (
                if (settingsKeyring) {
                    """{"app_name":"Custom","app_url":"${settingsAppUrl ?: origin}","sign_in_mode":"hosted","sso_enabled":true,"keyring":{"issuer":"https://id.custom.example","client_id":"kymessages","redirect_uri":"x"}}"""
                } else {
                    """{"app_name":"Self","app_url":"${settingsAppUrl ?: origin}","sign_in_mode":"password","sso_enabled":false}"""
                }
                ).toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/logout") { ex ->
            logoutCalls.incrementAndGet()
            val body = """{"logged_out":true}""".toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/suite/apps") { ex ->
            suiteAppsEntered?.countDown()
            suiteAppsRelease?.await(5, TimeUnit.SECONDS)
            val body = suiteAppsBody.toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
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
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(code, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/v1/keys/master") { ex ->
            val body = masterBody.toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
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
    fun aPairingThatCannotBeSavedEndsItsSessionAndNeedsANewCode() {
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
        assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, controller.error.value)
        assertEquals(1, verifyCalls.get())
        assertEquals(1, logoutCalls.get())

        // The first token is dead, so the retry must not use it.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertEquals(2, verifyCalls.get())
        assertEquals("pairing secret already consumed", controller.error.value)
        assertNull(controller.account.value)
        assertNull(persisted)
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

        // Plain unauthenticated /api/auth/me pauses instead of clearing local state.
        assertEquals(true, controller.account.value?.reauthRequired)
        assertEquals(true, persisted?.reauthRequired)
        assertEquals("Syncing is paused. Sign in again to continue.", controller.error.value)
    }

    @Test
    fun aSuspendedOrganizationKeepsTheAccountAndOpensAgainByItself() {
        fun until(what: String, met: () -> Boolean) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!met()) {
                assertTrue(what, System.nanoTime() < end)
                Thread.sleep(5)
            }
        }
        meRefusal = 403 to """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""
        var persisted: StoredAccount? = account("tok-live", hosted = false).copy(sessionId = "sid-org-1", keyringClassified = true)
        val clears = AtomicInteger(0)
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = {
                clears.incrementAndGet()
                persisted = null
            },
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
            orgRecheckBackoffMs = listOf(20L),
        )
        until("pauses for the organization") { persisted?.pauseReason == "org_not_active" }
        until("says why") { controller.error.value == org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle.ORG_INACTIVE_REASON }
        val asked = meCalls.get()
        until("keeps asking") { meCalls.get() > asked + 2 }
        assertEquals(true, controller.account.value?.reauthRequired)
        assertEquals("tok-live", persisted?.sessionToken)

        // The session ended while suspended: signing in again is the way back, so say that.
        meRefusal = 401 to """{"code":"session_expired","error":"Session expired"}"""
        until("drops the suspension") { persisted?.pauseReason == "session_expired" }
        until("says to sign in") { controller.error.value == SignInController.PAUSED_REAUTH_REASON }
        Thread.sleep(100)
        val settled = meCalls.get()
        Thread.sleep(200)
        assertEquals("an ended session is not asked about again", settled, meCalls.get())

        meRefusal = 403 to """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""
        controller.validateRestoredSession()
        until("suspended again") { persisted?.pauseReason == "org_not_active" }
        meRefusal = null
        until("opens by itself") { persisted?.reauthRequired == false }
        assertNull(persisted?.pauseReason)
        assertEquals(0, clears.get())
    }

    @Test
    fun aBackgroundCheckErasesAPausedAccountOnceItsEndIsConfirmed() {
        var persisted: StoredAccount? = account("tok-live", hosted = false).copy(
            sessionId = "sid-bg-1",
            keyringClassified = true,
            reauthRequired = true,
            pauseReason = "session_expired",
        )
        val expired = 401 to """{"code":"session_expired","error":"Session expired"}"""
        meRefusal = expired
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
        )
        fun check() = runBlocking { withTimeout(10_000) { controller.checkAccess() } }
        check()
        val asked = meCalls.get()
        check()
        assertEquals("asks once each time", asked + 1, meCalls.get())
        assertEquals("tok-live", persisted?.sessionToken)

        val revoked = 401 to """{"code":"device_revoked","error":"Revoked"}"""
        meRefusal = revoked
        check()
        assertEquals("one endpoint is no confirmation", "tok-live", persisted?.sessionToken)
        suiteAppsStatus = revoked.first
        suiteAppsBody = revoked.second
        check()
        assertNull("nothing left when the check returns", persisted)
        assertNull(controller.account.value)
    }

    /** The check may be the older of the two answers, so it doesn't end the pause. */
    @Test
    fun aRefusalDuringACheckOutlivesItsValidAnswer() {
        fun until(what: String, met: () -> Boolean) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!met()) {
                assertTrue(what, System.nanoTime() < end)
                Thread.sleep(5)
            }
        }
        for (pending in listOf("/api/v1/rooms", null)) {
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            // With a pending revocation the check asks /suite/apps and then /me, otherwise only /me.
            if (pending != null) {
                suiteAppsEntered = entered
                suiteAppsRelease = release
            } else {
                meGate = {
                    entered.countDown()
                    release.await(5, TimeUnit.SECONDS)
                }
            }
            var persisted: StoredAccount? = account("tok-live", hosted = false).copy(
                sessionId = "sid-1",
                keyringClassified = true,
                reauthRequired = true,
                sessionState = org.kysecurity.messages.core.keyring.SavedSessionState.PAUSED,
                pendingRevocationEndpoint = pending,
            )
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                ioDispatcher = Dispatchers.IO,
                scope = scope,
                jitterFactor = { 1.0 },
                confirmationBackoffMs = listOf(3_600_000L),
            )
            assertTrue("the check is asking", entered.await(5, TimeUnit.SECONDS))
            val refused = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_expired","error":"Session expired"}""",
            )!!
            api.onAuthenticatedRejection!!(org.kysecurity.messages.core.AuthenticatedRejection(origin, "tok-live", refused, "/api/v1/rooms/r1"))
            val asked = meCalls.get()
            release.countDown()
            if (pending != null) until("goes on to ask who this is") { meCalls.get() > asked }
            runBlocking { controller.awaitChecks() }
            Thread.sleep(300)
            assertEquals("pending: $pending", true, persisted?.reauthRequired)
            meGate = null

            controller.validateRestoredSession()
            until("a check sent after the refusal ends the pause") { persisted?.reauthRequired == false }
        }
    }

    /** A plain 401 on another route pauses and probes; each later answer must leave a way back in. */
    @Test
    fun aRefusalThatFollowsAProbeIsNeverLeftWithoutAnotherCheck() {
        fun until(what: String, met: () -> Boolean) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!met()) {
                assertTrue(what, System.nanoTime() < end)
                Thread.sleep(5)
            }
        }
        val suspended = 403 to """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""
        val revoked = 401 to """{"code":"session_revoked","error":"Session revoked"}"""
        // What /suite/apps and then /me answer.
        for ((apps, me) in listOf(null to suspended, suspended to suspended, null to revoked)) {
            val case = "$apps, $me"
            suiteAppsStatus = 200
            suiteAppsBody = """{"apps":[]}"""
            meRefusal = null
            var persisted: StoredAccount? = account("tok-live", hosted = false).copy(sessionId = "sid-1", keyringClassified = true)
            val clears = AtomicInteger(0)
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = {
                    clears.incrementAndGet()
                    persisted = null
                },
                ioDispatcher = Dispatchers.IO,
                scope = scope,
                jitterFactor = { 1.0 },
                confirmationBackoffMs = listOf(20L),
                orgRecheckBackoffMs = listOf(20L),
            )
            runBlocking { controller.awaitChecks() }
            meRefusal = me
            if (apps != null) {
                suiteAppsStatus = apps.first
                suiteAppsBody = apps.second
            }
            val plain = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"error":"Authentication required"}""",
            )!!
            api.onAuthenticatedRejection!!(org.kysecurity.messages.core.AuthenticatedRejection(origin, "tok-live", plain, "/api/v1/rooms/r1"))
            if (me == suspended) {
                until("$case: the reason is kept") { persisted?.pauseReason == "org_not_active" }
            } else {
                until("$case: the revocation waits for its second answer") { persisted?.pendingRevocationEndpoint == "/api/auth/me" }
            }
            assertEquals(case, true, persisted?.reauthRequired)
            suiteAppsStatus = 200
            suiteAppsBody = """{"apps":[]}"""
            meRefusal = null
            until("$case: opens by itself") { persisted?.reauthRequired == false }
            assertEquals(case, 0, clears.get())
        }
    }

    @Test
    fun aLateRefusalOfTheFirstAccountLeavesTheSecondOnesCheckValid() {
        fun until(what: String, met: () -> Boolean) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (!met()) {
                assertTrue(what, System.nanoTime() < end)
                Thread.sleep(5)
            }
        }
        val firstAsks = CountDownLatch(1)
        val firstRefused = CountDownLatch(1)
        val secondAsks = CountDownLatch(1)
        val secondAnswered = CountDownLatch(1)
        fun refusal(code: String) = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            401,
            "application/json",
            """{"code":"$code","error":"Refused"}""",
        )!!
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        meFor = { token ->
            if (token.endsWith("tok-live")) {
                firstAsks.countDown()
                firstRefused.await(5, TimeUnit.SECONDS)
                401 to """{"code":"session_expired","error":"Session expired"}"""
            } else {
                if (holdSecond) {
                    secondAsks.countDown()
                    secondAnswered.await(5, TimeUnit.SECONDS)
                }
                null
            }
        }
        val controller = SignInController(
            authApi = api,
            loadSession = {
                account("tok-live", hosted = false).copy(
                    sessionId = "sid-1",
                    keyringClassified = true,
                    reauthRequired = true,
                    sessionState = org.kysecurity.messages.core.keyring.SavedSessionState.PAUSED,
                    pendingRevocationEndpoint = "/api/v1/rooms",
                )
            },
            saveSession = {},
            clearSession = {},
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
            confirmationBackoffMs = listOf(3_600_000L),
        )
        assertTrue("the first account's /me is asking", firstAsks.await(5, TimeUnit.SECONDS))
        controller.signOut()
        until("signed out") { controller.account.value == null }
        controller.pairDevice(PairPayload(origin, "0123456789abcdef0123456789abcdef0123456789abcdef"), deviceName = "TestPhone")
        until("the second account is in") { controller.account.value?.sessionToken == "tok-pair-1" }
        runBlocking { controller.awaitChecks() }

        api.onAuthenticatedRejection!!(org.kysecurity.messages.core.AuthenticatedRejection(origin, "tok-pair-1", refusal("session_expired"), "/api/v1/rooms/r1"))
        until("the second account is paused") { controller.account.value?.reauthRequired == true }
        holdSecond = true
        controller.validateRestoredSession()
        assertTrue("its check is asking", secondAsks.await(5, TimeUnit.SECONDS))
        firstRefused.countDown()
        Thread.sleep(300)
        secondAnswered.countDown()
        until("its good answer counts") { controller.account.value?.reauthRequired == false }
    }

    @Test
    fun aRefusalFromBeforeTheSessionOpenedAgainDoesNotPauseItAnew() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        var persisted: StoredAccount? = account("tok-live", hosted = false).copy(sessionId = "sid-1", keyringClassified = true)
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
        )
        runBlocking { controller.awaitChecks() }
        val first = AtomicInteger(0)
        meFor = {
            if (first.getAndIncrement() == 0) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
                403 to """{"code":"org_not_active","error":"Organization is suspended or inactive"}"""
            } else {
                null
            }
        }
        val plain = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            401,
            "application/json",
            """{"error":"Authentication required"}""",
        )!!
        api.onAuthenticatedRejection!!(org.kysecurity.messages.core.AuthenticatedRejection(origin, "tok-live", plain, "/api/v1/rooms/r1"))
        assertTrue("the check after the pause is asking", entered.await(5, TimeUnit.SECONDS))
        assertEquals(true, persisted?.reauthRequired)

        controller.validateRestoredSession() // a later question, answered first
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (persisted?.reauthRequired != false && System.nanoTime() < end) Thread.sleep(5)
        assertEquals("open again", false, persisted?.reauthRequired)
        release.countDown()
        runBlocking { withTimeout(10_000) { controller.awaitChecks() } }
        assertEquals(false, persisted?.reauthRequired)
        assertEquals(false, controller.account.value?.reauthRequired)
    }

    @Test
    fun tapsDuringACheckSendNoOtherRequestInAnOutage() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        failMeCallsRemaining.set(100) // a good answer would end the waiting checks by itself
        meGate = {
            entered.countDown()
            release.await(5, TimeUnit.SECONDS)
        }
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val controller = SignInController(
            authApi = api,
            loadSession = { account("tok-live", hosted = false).copy(sessionId = "sid-1") },
            saveSession = {},
            clearSession = {},
            hosted = RecordingOwner(),
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
        )
        assertTrue("the startup check is asking", entered.await(5, TimeUnit.SECONDS))
        repeat(10) { controller.validateRestoredSession() }
        release.countDown()
        runBlocking { withTimeout(10_000) { controller.awaitChecks() } }
        assertEquals(1, meCalls.get())
    }

    @Test
    fun tapsOnTryAgainShareOneCheckAndNeverReachTheNextAccount() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        settingsGate = { n ->
            if (n == 1) {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val controller = SignInController(
            authApi = api,
            loadSession = { account("tok-live", hosted = false).copy(sessionId = "sid-1") },
            saveSession = {},
            clearSession = {},
            hosted = RecordingOwner(),
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            jitterFactor = { 1.0 },
        )
        assertTrue("the startup check is asking", entered.await(5, TimeUnit.SECONDS))
        repeat(10) { controller.validateRestoredSession() }
        controller.signOut()
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (controller.account.value != null && System.nanoTime() < end) Thread.sleep(5)
        assertNull(controller.account.value)
        controller.pairDevice(PairPayload(origin, "0123456789abcdef0123456789abcdef0123456789abcdef"), deviceName = "TestPhone")
        while (controller.account.value == null && System.nanoTime() < end) Thread.sleep(5)
        assertEquals("tok-pair-1", controller.account.value?.sessionToken)
        val (settingsBefore, meBefore) = settingsCalls.get() to meTokens.toList()

        release.countDown()
        runBlocking { controller.awaitChecks() }
        Thread.sleep(300)
        assertEquals("the first account's checks go on with the second", meBefore, meTokens.toList())
        assertEquals(settingsBefore, settingsCalls.get())

        // The new account's own check works, and ten taps at once are one request or two.
        repeat(10) { controller.validateRestoredSession() }
        runBlocking { controller.awaitChecks() }
        assertTrue("${settingsCalls.get() - settingsBefore}", settingsCalls.get() - settingsBefore in 1..2)
        assertTrue(meTokens.last().endsWith("tok-pair-1"))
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
            keyringClassified = true,
            sessionId = "sid-stable-1",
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

    private class RecordingOwner : HostedSessionOwner {
        val rejections = CopyOnWriteArrayList<AuthenticatedRejection>()
        val signOuts = AtomicInteger(0)
        val adopted = CopyOnWriteArrayList<StoredAccount>()
        override fun onRejection(rejection: AuthenticatedRejection) {
            rejections += rejection
        }
        override fun signOut() {
            signOuts.incrementAndGet()
        }
        override fun adopt(account: StoredAccount) {
            adopted += account
        }
    }

    private fun account(token: String, hosted: Boolean) = StoredAccount(
        origin = origin,
        pin = null,
        authMode = AuthMode.SESSION,
        userId = "u-1",
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "org-1",
        sessionToken = token,
        deviceName = "TestPhone",
        hostedKeyring = hosted,
    )

    @Test
    fun everyAuthenticatedCallerReportsRejectionsToTheLifecycleAndNeverTouchesAHostedSession() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        val hosted = account("tok-live", hosted = true)
        val controller = SignInController(
            authApi = api,
            loadSession = { hosted },
            saveSession = { writes.incrementAndGet() },
            clearSession = { writes.incrementAndGet() },
            hosted = owner,
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        roomsStatus = 401
        roomsBody = """{"code":"session_revoked","error":"revoked"}"""
        runCatching { HttpChatServerClient(api, origin, "tok-live").listRooms() }
        masterStatus = 401
        masterBody = """{"error":"Authentication required"}"""
        runCatching { HttpKeyServerClient(api, origin, "tok-live").getMaster() }
        callStateStatus = 401
        callStateBody = """{"code":"session_expired","error":"expired"}"""
        runCatching { HttpCallServerClient(api, origin, "tok-live").getCallState("r1") }
        masterStatus = 403
        masterBody = """{"code":"reauthentication_required","error":"step up"}"""
        runCatching { HttpKeyServerClient(api, origin, "tok-live").getMaster() }
        val wsRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            401,
            "application/json",
            """{"code":"session_revoked","error":"revoked"}""",
        )!!
        api.notifyAuthenticatedRejection(origin, "tok-live", wsRevoked, "/api/v1/ws")

        val seen = owner.rejections.map { Triple(it.statusCode, it.errorCode, it.path) }
        assertEquals(
            listOf(
                Triple(401, "session_revoked", "/api/v1/rooms"),
                Triple(401, null, "/api/v1/keys/master"),
                Triple(401, "session_expired", "/api/v1/rooms/r1/calls/state"),
                Triple(401, "session_revoked", "/api/v1/ws"),
            ),
            seen,
        )
        assertTrue(owner.rejections.all { it.bearerToken == "tok-live" })
        assertEquals("the controller never writes a hosted session", 0, writes.get())
        assertEquals("only the lifecycle clears a hosted session", hosted.sessionToken, controller.account.value?.sessionToken)
        assertEquals(hosted.hostedKeyring, controller.account.value?.hostedKeyring)
    }

    @Test
    fun hostedSignOutAndHostedPairingGoThroughTheLifecycle() {
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { account("tok-live", hosted = true) },
            saveSession = { writes.incrementAndGet() },
            clearSession = { writes.incrementAndGet() },
            hosted = owner,
            isHostedKeyringOrigin = { true },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        controller.signOut()
        assertEquals(1, owner.signOuts.get())
        assertEquals(0, writes.get())
        controller.publishHostedAccount(null) // what the lifecycle does next
        assertNull(controller.account.value)

        controller.pairDevice(PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"), deviceName = "TestPhone")
        assertEquals(1, owner.adopted.size)
        assertTrue(owner.adopted.single().hostedKeyring)
        assertTrue("unverified test build stays locked", owner.adopted.single().keyringUnverifiedBuild)
        assertEquals(0, writes.get())
    }

    @Test
    fun selfHostedSessionKeepsMainBehaviourOnAMidSession401() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val owner = RecordingOwner()
        val clears = AtomicInteger(0)
        val selfHosted = account("tok-self", hosted = false)
        val controller = SignInController(
            authApi = api,
            loadSession = { selfHosted },
            saveSession = {},
            clearSession = { clears.incrementAndGet() },
            hosted = owner,
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        roomsStatus = 401
        roomsBody = """{"code":"session_revoked","error":"revoked"}"""
        runCatching { HttpChatServerClient(api, origin, "tok-self").listRooms() }
        assertEquals("tok-self", controller.account.value?.sessionToken)
        assertEquals(0, clears.get())
    }

    /** The classifier the app wires in, over the real settings route and a persistent memory. */
    private fun classifier(api: AuthApi): (String, String?) -> org.kysecurity.messages.keyring.ServerMode =
        org.kysecurity.messages.keyring.KeyringClassifier({ o, p -> api.fetchSettings(o, p) }, keyringOrigins, stagingEnabled = false)::classify

    /** One app start: a controller restoring [restored]; returns what the lifecycle was handed. */
    private fun start(api: AuthApi, restored: StoredAccount): Pair<SignInController, RecordingOwner> {
        val owner = RecordingOwner()
        val controller = SignInController(
            authApi = api,
            loadSession = { restored },
            saveSession = {},
            clearSession = {},
            hosted = owner,
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        return controller to owner
    }

    @Test
    fun keyringOnceSeenNeverDowngrades() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        settingsKeyring = true
        assertEquals(1, start(api, account("tok-a", hosted = false)).second.adopted.size)

        // The server now says "not keyring": the remembered origin wins even for a previously
        // classified ordinary session (once keyring, always keyring).
        settingsKeyring = false
        val (_, owner) = start(api, account("tok-b", hosted = false).copy(keyringClassified = true))
        assertEquals("a downgrade is ignored: still keyring", 1, owner.adopted.size)
    }

    @Test
    fun anOrdinarySessionIsRelockedWhenTheServerLaterRequiresKeyring() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        settingsKeyring = false
        val (first, firstOwner) = start(api, account("tok-a", hosted = false))
        assertTrue(first.account.value!!.keyringClassified)
        assertTrue(firstOwner.adopted.isEmpty())

        // Next start: the same classified session, but the server now advertises keyring mode.
        settingsKeyring = true
        val (_, owner) = start(api, first.account.value!!)
        assertTrue("re-checked at start and handed to the lifecycle", owner.adopted.single().hostedKeyring)
    }

    @Test
    fun aRestoredClassifiedSessionOpensNothingUntilThisStartsCheckSucceeds() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        settingsKeyring = false
        settingsEntered = CountDownLatch(1)
        settingsRelease = CountDownLatch(1)
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val controller = SignInController(
                authApi = api,
                loadSession = { account("tok-a", hosted = false).copy(keyringClassified = true) },
                saveSession = {},
                clearSession = {},
                hosted = RecordingOwner(),
                advertisesKeyring = classifier(api),
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
            )
            assertFalse("the stored flag is not trusted before this start's check", controller.account.value!!.keyringClassified)
            assertFalse("sessionOwner stays closed in CLASSIFYING until checked", controller.sessionOwner.snapshot.value.isActive)
            assertTrue(settingsEntered!!.await(5, TimeUnit.SECONDS))
            assertFalse("still closed while the check is slow", controller.account.value!!.keyringClassified)
            settingsRelease!!.countDown()
            val deadline = System.currentTimeMillis() + 5_000
            while (controller.account.value?.keyringClassified != true && System.currentTimeMillis() < deadline) Thread.sleep(20)
            assertTrue("open once the check succeeds", controller.account.value!!.keyringClassified)
            assertTrue(controller.sessionOwner.snapshot.value.isActive)
        } finally {
            ioScope.cancel()
        }
    }

    @Test
    fun aRestoredClassifiedSessionStaysClosedWhenSettingsAreDown() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        settingsDown = true
        val (controller, owner) = start(api, account("tok-a", hosted = false).copy(keyringClassified = true))
        assertFalse(controller.account.value!!.keyringClassified)
        assertFalse(controller.sessionOwner.snapshot.value.isActive)
        assertTrue(owner.adopted.isEmpty())
    }

    @Test
    fun aSettingsAnswerForAnotherOriginIsIgnored() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        settingsKeyring = false
        settingsAppUrl = "https://elsewhere.example"
        val (controller, owner) = start(api, account("tok-a", hosted = false))
        assertFalse("not classified from a foreign answer", controller.account.value!!.keyringClassified)
        assertTrue(owner.adopted.isEmpty())
    }

    @Test
    fun qrPairedCustomServerAdvertisingKeyringIsHandedToTheLifecycle() {
        settingsKeyring = true
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        val controller = SignInController(
            authApi = api,
            loadSession = { null },
            saveSession = { writes.incrementAndGet() },
            clearSession = {},
            hosted = owner,
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        controller.pairDevice(PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"), deviceName = "TestPhone")
        assertEquals("never saved as an ordinary session", 0, writes.get())
        assertNull(controller.account.value)
        assertTrue(owner.adopted.single().hostedKeyring)
    }

    /**
     * A staging build's classifier, fresh memory, seeing the session's server as production. The
     * loopback test server stands in for production and would answer "ordinary".
     */
    private fun stagingClassifierSeeingProduction(api: AuthApi, fetches: AtomicInteger): (String, String?) -> org.kysecurity.messages.keyring.ServerMode {
        val staging = org.kysecurity.messages.keyring.KeyringClassifier(
            { o, p -> fetches.incrementAndGet(); api.fetchSettings(o, p) }, keyringOrigins, stagingEnabled = true,
        )
        return { _, pin -> staging.classify(org.kysecurity.messages.core.keyring.KeyringOriginPolicy.PROD_CHAT_ORIGIN, pin) }
    }

    @Test
    fun stagingQrPairingToProductionIsRejected() {
        settingsKeyring = false
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        val fetches = AtomicInteger(0)
        val controller = SignInController(
            authApi = api,
            loadSession = { null },
            saveSession = { writes.incrementAndGet() },
            clearSession = {},
            hosted = owner,
            advertisesKeyring = stagingClassifierSeeingProduction(api, fetches),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        val payload = PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef")
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertEquals("nothing saved", 0, writes.get())
        assertNull("nothing published, so no ordinary engine can open", controller.account.value)
        assertTrue("nothing handed to the lifecycle", owner.adopted.isEmpty())
        assertEquals("This build can't sign in to that server.", controller.error.value)
        assertEquals("production's settings are never fetched", 0, fetches.get())
        assertTrue(keyringOrigins.seen.isEmpty())
        assertEquals("the session minted before the denial is revoked", 1, logoutCalls.get())

        // The minted token is not cached for a retry: retrying asks the server again.
        controller.pairDevice(payload, deviceName = "TestPhone")
        assertEquals(2, verifyCalls.get())
        assertEquals(0, writes.get())
    }

    @Test
    fun aDeniedOriginIsNeverContactedOnAnySignInPath() {
        val denied = "http://localhost:${server.address.port}"
        val secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
        val loginCalls = AtomicInteger(0)
        val mfaCalls = AtomicInteger(0)
        val reviewCalls = AtomicInteger(0)
        fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, text: String) {
            val body = text.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(code, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/auth/login") { ex ->
            loginCalls.incrementAndGet()
            respond(ex, 200, """{"mfa_required":true,"mfa_token":"m-1"}""")
        }
        server.createContext("/api/auth/mfa/totp") { ex ->
            mfaCalls.incrementAndGet()
            respond(ex, 401, """{"error":"no"}""")
        }
        // The review service is allowed; the server it pairs with is denied.
        server.createContext("/review/pair") { ex ->
            reviewCalls.incrementAndGet()
            val qr = JSONObject().put("action", "ky_pair").put("app_url", denied).put("secret", secret)
            respond(ex, 200, JSONObject().put("origin", denied).put("payload", qr.toString()).toString())
        }
        val denyMfaServer = java.util.concurrent.atomic.AtomicBoolean(false)
        val api = AuthApi(
            tls = Tls { _, _ -> },
            allowLoopbackHttp = true,
            deniesOrigin = { o ->
                val n = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(o)
                n == denied || (denyMfaServer.get() && n == origin)
            },
        )
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        val controller = SignInController(
            authApi = api,
            loadSession = { null },
            saveSession = { writes.incrementAndGet() },
            clearSession = {},
            hosted = owner,
            reviewPairUrl = "$origin/review/pair",
            reviewAppOrigin = denied,
            allowLoopbackReviewHttp = true,
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        val deniedMessage = "This build can't sign in to that server."
        val reached = linkedMapOf<String, Int>()
        val errors = linkedMapOf<String, String?>()

        controller.pairDevice(PairPayload(origin = denied, secret = secret), deviceName = "TestPhone")
        reached["QR pair verify"] = verifyCalls.get()
        errors["QR"] = controller.error.value

        controller.signInWithPassword(denied, "alice", "pw".toCharArray())
        reached["password settings+login"] = settingsCalls.get() + loginCalls.get()
        errors["password"] = controller.error.value

        val verifiesBefore = verifyCalls.get()
        controller.submitManualPairing("KR-7F3A9-2K4M8-5N6P7-8Q9R2", "TestPhone")
        assertEquals("review: the (allowed) review service answered", 1, reviewCalls.get())
        reached["review-code pair verify"] = verifyCalls.get() - verifiesBefore
        errors["review-code"] = controller.error.value

        // MFA: the challenge came from a server that is denied by the time the code is sent.
        controller.signOut()
        controller.signInWithPassword(origin, "alice", "pw".toCharArray())
        assertNotNull(controller.pendingMfa.value)
        denyMfaServer.set(true)
        controller.submitMfa("123456", isRecoveryCode = false)
        reached["MFA verify"] = mfaCalls.get()
        errors["MFA"] = controller.error.value

        assertEquals("no denied endpoint is reached", reached.mapValues { 0 }, reached)
        assertEquals(errors.mapValues { deniedMessage }, errors)
        assertEquals(0, writes.get())
        assertNull(controller.account.value)
        assertTrue(owner.adopted.isEmpty())
    }

    @Test
    fun aTrailingDotProductionOriginIsNeverContactedFromStaging() {
        val prodDot = "https://chat.krotri.app."
        val secret = "0123456789abcdef0123456789abcdef0123456789abcdef"
        server.createContext("/review/pair") { ex ->
            val qr = JSONObject().put("action", "ky_pair").put("app_url", prodDot).put("secret", secret)
            val body = JSONObject().put("origin", prodDot).put("payload", qr.toString()).toString().toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        // Every HTTPS connection passes TLS setup first: count attempts and refuse them, so
        // production is never really contacted even when the guard fails.
        val tlsAttempts = AtomicInteger(0)
        val api = AuthApi(
            tls = Tls { _, _ ->
                tlsAttempts.incrementAndGet()
                throw java.io.IOException("test: production would have been contacted")
            },
            allowLoopbackHttp = true,
            deniesOrigin = { org.kysecurity.messages.core.keyring.KeyringOriginPolicy.isProductionOriginBlockedInStaging(it, true) },
        )
        val writes = AtomicInteger(0)
        val controller = SignInController(
            authApi = api,
            loadSession = { null },
            saveSession = { writes.incrementAndGet() },
            clearSession = {},
            hosted = RecordingOwner(),
            reviewPairUrl = "$origin/review/pair",
            reviewAppOrigin = prodDot,
            allowLoopbackReviewHttp = true,
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        val errors = linkedMapOf<String, String?>()
        controller.pairDevice(PairPayload(origin = prodDot, secret = secret), deviceName = "TestPhone")
        errors["QR"] = controller.error.value
        controller.signInWithPassword(prodDot, "alice", "pw".toCharArray())
        errors["password"] = controller.error.value
        controller.submitManualPairing("KR-7F3A9-2K4M8-5N6P7-8Q9R2", "TestPhone")
        errors["review-code"] = controller.error.value
        // MFA carries only the origin a login returned, which went through the same check.

        assertEquals("production never contacted", 0, tlsAttempts.get())
        assertEquals(errors.mapValues { "This build can't sign in to that server." }, errors)
        assertEquals(0, writes.get())
    }

    @Test
    fun aStagingBuildNeverOpensAProductionUrlAServerReturns() {
        val prod = "https://id.krotri.app./authorize?client_id=x"
        fun respond(ex: com.sun.net.httpserver.HttpExchange, text: String) {
            val body = text.toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.createContext("/api/sso/kyidentity/login") { ex -> respond(ex, JSONObject().put("authorization_url", prod).toString()) }
        server.createContext("/api/sso/kyidentity/native/start") { ex ->
            respond(ex, JSONObject().put("authorize_url", prod).put("state", "s").toString())
        }
        val policy = org.kysecurity.messages.core.keyring.KeyringOriginPolicy
        val staging = AuthApi(
            tls = Tls { _, _ -> },
            allowLoopbackHttp = true,
            deniesOrigin = { policy.isProductionOriginBlockedInStaging(it, true) },
        )
        // A custom server hands a staging build a production sign-in URL (trailing-dot spelling).
        val sso = runCatching { staging.startEmailSso(origin, "a@example.test") }.exceptionOrNull()
        assertTrue("SSO: $sso", sso is org.kysecurity.messages.core.DeniedOriginException)
        val pk = "A".repeat(org.kysecurity.messages.core.keyring.KeyringProtocol.XWING_PK_B64_LEN)
        val native = runCatching { staging.startNativeKeyringSignIn(origin, pk, "challenge") }.exceptionOrNull()
        assertTrue("native: $native", native is org.kysecurity.messages.core.DeniedOriginException)

        // The gate every browser and Custom Tabs launch goes through.
        assertNull(policy.browserUrlFor(prod, stagingEnabled = true))
        assertNull(policy.browserUrlFor("https://CHAT.KROTRI.APP:443/x", stagingEnabled = true))
        assertNull(policy.browserUrlFor("http://chat.example.test/", stagingEnabled = true))
        assertEquals("https://id.krotri.app/authorize?client_id=x", policy.browserUrlFor(prod, stagingEnabled = false))
        assertEquals("https://chat.example.test/p?q=1#f", policy.browserUrlFor("https://Chat.Example.Test./p?q=1#f", stagingEnabled = true))
    }

    @Test
    fun aDeniedRestoredSessionIsClearedNotOpened() {
        settingsKeyring = false
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val owner = RecordingOwner()
        val clears = AtomicInteger(0)
        val controller = SignInController(
            authApi = api,
            loadSession = { account("tok-a", hosted = false).copy(keyringClassified = true) },
            saveSession = {},
            clearSession = { clears.incrementAndGet() },
            hosted = owner,
            advertisesKeyring = stagingClassifierSeeingProduction(api, AtomicInteger(0)),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        controller.validateRestoredSession()
        assertNull(controller.account.value)
        assertEquals(1, clears.get())
        assertTrue(owner.adopted.isEmpty())
    }

    @Test
    fun overlappingChecksNeverLeaveAKeyringSessionOrdinary() {
        val entered = List(2) { CountDownLatch(1) }
        val release = List(2) { CountDownLatch(1) }
        settingsGate = { n ->
            entered.getOrNull(n - 1)?.countDown()
            release.getOrNull(n - 1)?.await(5, TimeUnit.SECONDS)
        }
        // The server's answers alternate: "ordinary", then "keyring".
        settingsModeFor = { n -> n % 2 == 0 }
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val owner = RecordingOwner()
        try {
            val controller = SignInController(
                authApi = api,
                loadSession = { account("tok-a", hosted = false) },
                saveSession = {},
                clearSession = {},
                hosted = owner,
                advertisesKeyring = classifier(api),
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
            )
            assertTrue("the startup check is asking", entered[0].await(5, TimeUnit.SECONDS))
            controller.validateRestoredSession() // the UI asks too, and shares the startup check

            release[0].countDown() // startup check: "ordinary", so an engine may open
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (controller.account.value?.keyringClassified != true && System.nanoTime() < deadline) Thread.sleep(10)
            assertTrue(controller.account.value!!.keyringClassified)

            release[1].countDown() // the next answer: "keyring"
            while (owner.adopted.isEmpty() && System.nanoTime() < deadline + TimeUnit.SECONDS.toNanos(5)) {
                controller.validateRestoredSession()
                Thread.sleep(10)
            }
            assertEquals("the keyring answer takes the session to the lifecycle", 1, owner.adopted.size)
            assertTrue(owner.adopted.single().hostedKeyring)
        } finally {
            ioScope.cancel()
        }
    }

    @Test
    fun restoredUnclassifiedSessionsAreClassifiedByTheServersSettings() {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)

        // A keyring server: the lifecycle takes it, the controller never saves it as ordinary.
        settingsKeyring = true
        val owner = RecordingOwner()
        val writes = AtomicInteger(0)
        SignInController(
            authApi = api,
            loadSession = { account("tok-old", hosted = false) },
            saveSession = { writes.incrementAndGet() },
            clearSession = {},
            hosted = owner,
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertTrue(owner.adopted.single().hostedKeyring)
        assertEquals(0, writes.get())

        // A self-hosted server, on a device that has never seen this origin in keyring mode:
        // marked classified, so it may open an engine from now on.
        keyringOrigins.seen.clear()
        settingsKeyring = false
        var saved: StoredAccount? = null
        val selfHosted = SignInController(
            authApi = api,
            loadSession = { account("tok-self", hosted = false) },
            saveSession = { saved = it },
            clearSession = {},
            hosted = RecordingOwner(),
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertTrue(selfHosted.account.value!!.keyringClassified)
        assertTrue(saved!!.keyringClassified)
    }

    @Test
    fun classificationSurvivesAProfileOutage() {
        // Settings say self-hosted, but /api/auth/me answers 503: keep the classification anyway.
        settingsKeyring = false
        failMeCallsRemaining.set(1)
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        var saved: StoredAccount? = null
        val controller = SignInController(
            authApi = api,
            loadSession = { account("tok-self", hosted = false) },
            saveSession = { saved = it },
            clearSession = {},
            hosted = RecordingOwner(),
            advertisesKeyring = classifier(api),
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )
        assertTrue("classified despite the profile outage", controller.account.value!!.keyringClassified)
        assertTrue(saved!!.keyringClassified)
        assertEquals("tok-self", controller.account.value!!.sessionToken)
    }
}
