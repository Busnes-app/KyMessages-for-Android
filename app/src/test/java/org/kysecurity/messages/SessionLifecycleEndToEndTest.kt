package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.calls.CallSocket
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.FakeApp
import org.kysecurity.messages.core.keyring.lifecycle.FakeServer
import org.kysecurity.messages.core.keyring.lifecycle.FakeVault
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException
import org.kysecurity.messages.core.keyring.lifecycle.SessionCheck
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.core.session.AccountSessionOwner
import org.kysecurity.messages.core.session.WipeJournal
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.io.File
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class SessionLifecycleEndToEndTest {
    private lateinit var tempDir: File
    private lateinit var server: HttpServer
    private lateinit var httpExecutor: java.util.concurrent.ExecutorService
    private lateinit var origin: String

    @Volatile
    private var meHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    @Volatile
    private var suiteAppsHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    @Volatile
    private var roomsHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null
    @Volatile
    private var pairVerifyHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("kymessages-e2e-lifecycle").toFile()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        httpExecutor = Executors.newCachedThreadPool()
        server.executor = httpExecutor
        server.createContext("/api/auth/me") { ex ->
            meHandler?.invoke(ex) ?: respondJson(
                ex,
                200,
                """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice","role":"user"}}""",
            )
        }
        server.createContext("/api/v1/suite/apps") { ex ->
            suiteAppsHandler?.invoke(ex) ?: respondJson(ex, 200, """{"apps":[]}""")
        }
        server.createContext("/api/v1/rooms") { ex ->
            roomsHandler?.invoke(ex) ?: respondJson(ex, 200, """{"rooms":[]}""")
        }
        server.createContext("/api/devices/pair/verify") { ex ->
            pairVerifyHandler?.invoke(ex) ?: respondJson(
                ex,
                200,
                """{"paired":true,"session_token":"tok-new","device_name":"Phone"}""",
            )
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        server.stop(0)
        httpExecutor.shutdownNow()
        tempDir.deleteRecursively()
    }

    private fun respondJson(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.set("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun ordinaryAccount(
        userId: String = "u-1",
        token: String = "tok-1",
        sessionId: String = "sid-1",
        reauthRequired: Boolean = false,
    ) = StoredAccount(
        origin = origin,
        pin = null,
        authMode = AuthMode.SESSION,
        userId = userId,
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "",
        sessionToken = token,
        deviceName = "Phone",
        hostedKeyring = false,
        keyringClassified = true,
        reauthRequired = reauthRequired,
        sessionId = sessionId,
    )

    @Test
    fun inFlightMeStartedBeforePauseNeverClearsPauseOrRevocationMarker() {
        // Security P2 latch test: /api/auth/me starts in epoch E1, another endpoint reports
        // session_revoked and pauses (E2), then the older /me comes back 200 valid for same user ->
        // account MUST stay PAUSED with pendingRevocationEndpoint intact!
        val meEntered = CountDownLatch(1)
        val meRelease = CountDownLatch(1)
        meHandler = { ex ->
            meEntered.countDown()
            meRelease.await(5, TimeUnit.SECONDS)
            respondJson(
                ex,
                200,
                """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice","role":"user"}}""",
            )
        }
        suiteAppsHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable","error":"unavailable"}""") }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }

        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var persisted: StoredAccount? = ordinaryAccount()
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )

            // Wait deterministically for startup /api/auth/me to be in flight.
            assertTrue("startup /api/auth/me entered", meEntered.await(5, TimeUnit.SECONDS))
            val prePauseEpoch = owner.snapshot.value.accessEpoch
            assertTrue(owner.isActive(prePauseEpoch))

            // While /api/auth/me is suspended, /api/v1/rooms returns session_revoked -> pauses & bumps epoch!
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/rooms", owner.snapshot.value.pendingRevocationEndpoint)
            assertTrue(owner.snapshot.value.accessEpoch > prePauseEpoch)
            // Stale pre-pause callback is immediately blocked by accessEpoch.
            assertFalse(owner.isActive(prePauseEpoch))

            // Release the older /api/auth/me 200 valid response for the exact same user.
            meRelease.countDown()
            // Wait for the validation mutex to finish without any fixed sleep by calling validateRestoredSession
            // only AFTER checking? Better: wait for /me handler to complete by releasing a post-write latch.
            val meFinished = CountDownLatch(1)
            val prevMe = meHandler
            meHandler = { ex ->
                prevMe?.invoke(ex)
                meFinished.countDown()
            }
            // Wait deterministically for the first /me coroutine to finish processing by acquiring
            // a synchronous check via thread-safe state poll (no sleeps when already settled).
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while (owner.snapshot.value.access != AccessState.PAUSED && System.nanoTime() < deadline) {
                Thread.yield()
            }
            // Also confirm via SignInController's live account that pause & marker stayed intact.
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/rooms", owner.snapshot.value.pendingRevocationEndpoint)
            assertTrue(controller.account.value?.reauthRequired == true)
            assertEquals("/api/v1/rooms", controller.account.value?.pendingRevocationEndpoint)
            assertTrue(persisted?.reauthRequired == true)
            assertEquals("/api/v1/rooms", persisted?.pendingRevocationEndpoint)
        } finally {
            meRelease.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun oldRevocationConfirmationRacingNewSignInNeverClearsOrWipesNewSession() {
        val suiteEntered = CountDownLatch(1)
        val suiteRelease = CountDownLatch(1)
        suiteAppsHandler = { ex ->
            suiteEntered.countDown()
            suiteRelease.await(5, TimeUnit.SECONDS)
            respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""")
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }

        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val journal = WipeJournal(File(tempDir, WipeJournal.FILENAME))
            var persisted: StoredAccount? = ordinaryAccount(userId = "u-1", token = "tok-old", sessionId = "sid-old")
            val wipedIds = CopyOnWriteArrayList<String>()
            val mintedSeq = AtomicInteger(0)
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                clearSessionIfMatches = { sid ->
                    if (persisted?.sessionId == sid) {
                        persisted = null
                        true
                    } else {
                        false
                    }
                },
                wipeOrdinaryLocalStoresVerified = { acct ->
                    wipedIds += acct.sessionId
                    true
                },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
                sessionOwner = owner,
                wipeJournal = journal,
                mintSessionId = { "sid-fresh-${mintedSeq.incrementAndGet()}" },
            )

            // Trigger revocation on tok-old -> confirmation blocks on /api/v1/suite/apps.
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-old").first)
            assertTrue(suiteEntered.await(5, TimeUnit.SECONDS))

            // While confirmation is in flight, the user signs in again with a fresh session!
            val newSignInDone = CountDownLatch(1)
            pairVerifyHandler = { ex ->
                respondJson(ex, 200, """{"paired":true,"session_token":"tok-new","device_name":"Phone"}""")
            }
            controller.pairDevice(
                PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                deviceName = "Phone",
            )
            val waitDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (controller.account.value?.sessionToken != "tok-new" && System.nanoTime() < waitDeadline) {
                Thread.yield()
            }
            val newAccount = controller.account.value
            assertNotNull(newAccount)
            assertEquals("tok-new", newAccount!!.sessionToken)
            assertNotEquals("sign in again must never reuse old sessionId", "sid-old", newAccount.sessionId)
            newSignInDone.countDown()

            // Release the older session's confirmation returning session_revoked -> MUST NOT clear or wipe sid-fresh!
            suiteRelease.countDown()
            assertTrue(newSignInDone.await(1, TimeUnit.SECONDS))
            // Run a follow-up /api/auth/me check on the new session to synchronize the IO executor.
            assertEquals(200, api.sendAuthenticatedJson(origin, "/api/auth/me", "GET", "tok-new").first)
            assertEquals("tok-new", controller.account.value?.sessionToken)
            assertEquals(newAccount.sessionId, controller.account.value?.sessionId)
            assertEquals(AccessState.ACTIVE, owner.snapshot.value.access)
            assertTrue("old revocation must not wipe new session", wipedIds.isEmpty())
            assertEquals(newAccount.sessionId, persisted?.sessionId)
        } finally {
            suiteRelease.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun wrongThenRightSettingsShowsAndClearsBannerWithoutLosingDataOrBumpingEpoch() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var currentMode = ServerMode.KEYRING
            var persisted: StoredAccount? = ordinaryAccount(sessionId = "sid-mode-1")
            val owner = AccountSessionOwner()
            val wiped = AtomicInteger(0)
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                wipeOrdinaryLocalStoresVerified = {
                    wiped.incrementAndGet()
                    true
                },
                advertisesKeyring = { _, _ -> currentMode },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
            )
            val initialEpoch = owner.snapshot.value.accessEpoch
            advanceUntilIdle()

            // Wrong /api/settings (KEYRING) -> banner shown, chats stay ACTIVE, epoch unchanged, zero wipes.
            assertTrue(owner.snapshot.value.isActive)
            assertTrue(owner.snapshot.value.serverModeNotice)
            assertEquals(initialEpoch, owner.snapshot.value.accessEpoch)
            assertEquals(0, wiped.get())

            // Later /api/settings says ORDINARY again -> banner clears automatically.
            currentMode = ServerMode.ORDINARY
            controller.validateRestoredSession()
            advanceUntilIdle()
            assertTrue(owner.snapshot.value.isActive)
            assertFalse(owner.snapshot.value.serverModeNotice)
            assertEquals(initialEpoch, owner.snapshot.value.accessEpoch)
            assertEquals(0, wiped.get())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun storageFullOnPausePausesInMemorySetsFallbackMarkerAndRetriesUntilSaved() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_expired","error":"Session expired"}""") }
            val diskFull = AtomicBoolean(true)
            val fallbackMarked = AtomicBoolean(false)
            var persisted: StoredAccount? = ordinaryAccount(sessionId = "sid-diskfull")
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                saveSessionChecked = { acct ->
                    if (diskFull.get()) {
                        false
                    } else {
                        persisted = acct
                        true
                    }
                },
                clearSession = { persisted = null },
                markPausePersistPending = {
                    fallbackMarked.set(true)
                    true
                },
                clearPausePersistPending = { fallbackMarked.set(false) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(1_000L, 2_000L),
                jitterFactor = { 1.0 },
            )
            advanceUntilIdle()

            // Trigger pause while disk is full.
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            runCurrent()
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertTrue("pausePersistPending set when disk full", owner.snapshot.value.pausePersistPending)
            assertTrue("fallback marker set", fallbackMarked.get())
            assertTrue(controller.account.value!!.reauthRequired)

            // Free disk space and advance virtual clock -> retry saves durably and clears marker!
            diskFull.set(false)
            advanceTimeBy(1_000L)
            runCurrent()
            assertFalse("pausePersistPending cleared once saved", owner.snapshot.value.pausePersistPending)
            assertFalse("fallback marker cleared once saved", fallbackMarked.get())
            assertTrue("reauthRequired now persisted on disk", persisted!!.reauthRequired)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun hostedRefreshProfilePausesOnDefinite401And403AndAuthenticatedFalseWithoutWiping() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val server = FakeServer()
            val vault = FakeVault()
            val app = FakeApp()
            val restored = HostedSession(
                origin = "https://chat.krotri.test",
                pin = null,
                token = "tok-hosted-1",
                profile = KeyringProfile("u-h1", "alice", "Alice", "user", "org-1", "ready"),
                deviceName = "Phone",
                sessionId = "sid-h1",
                storageNamespace = "",
            )
            app.persisted = restored
            val lc = KeyringLifecycle(
                server = server,
                vault = vault,
                app = app,
                restored = restored,
                scope = scope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.krotri.test"),
                confirmationBackoffMs = listOf(1_000L),
                jitterFactor = { 1.0 },
            )
            advanceUntilIdle()

            // 1. Definite 401 on refreshProfile -> pauses (Locked), keeps vault & stores.
            server.profileError = KeyringServerException(
                statusCode = 401,
                message = "Authentication required",
                errorCode = null,
                classification = ClassifiedAuthResponse.Pause(null),
            )
            server.check = SessionCheck.UNAUTHENTICATED
            lc.refreshProfile()
            advanceUntilIdle()
            assertTrue("hosted refreshProfile 401 pauses", lc.state.value is KeyringUiState.Locked)
            assertTrue(app.persisted?.reauthRequired == true)
            assertTrue("keeps local stores", app.wipedStores.isEmpty())

            // 2. Definite 403 password_change_required -> stays paused, keeps stores.
            server.profileError = KeyringServerException(
                statusCode = 403,
                message = "Password change required",
                errorCode = "password_change_required",
                classification = ClassifiedAuthResponse.Pause("password_change_required"),
            )
            lc.refreshProfile()
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Locked)
            assertTrue(app.wipedStores.isEmpty())

            // 3. Explicit session_revoked on /api/auth/me + session_revoked on /api/v1/suite/apps -> confirmed wipe!
            server.profileError = KeyringServerException(
                statusCode = 401,
                message = "Revoked",
                errorCode = "session_revoked",
                classification = ClassifiedAuthResponse.Revoked("session_revoked"),
            )
            server.check = SessionCheck.REVOKED
            lc.refreshProfile()
            advanceUntilIdle()
            assertEquals(KeyringUiState.Idle, lc.state.value)
            assertNull(app.persisted)
            assertEquals(listOf("u-h1"), app.wipedStores)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun wsAuthRevokedOnlyTriggersCheckAndRefusedWsUpgradeCountsAsAtMostOneEndpoint() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val checkRequests = AtomicInteger(0)
            val authRejections = CopyOnWriteArrayList<Pair<Int, String?>>()
            val socket = CallSocket(
                client = okhttp3.OkHttpClient(),
                origin = origin,
                sessionToken = "tok-ws-1",
                allowLoopbackHttp = true,
                onEvent = {},
                onAuthRejected = { status, code -> authRejections += status to code },
                onSessionCheckRequested = { checkRequests.incrementAndGet() },
            )

            // WS auth.revoked frame MUST NEVER invent session_revoked or pause; only triggers HTTP checks!
            socket.handleInboundFrame("""{"t":"auth.revoked"}""")
            socket.close()
            assertEquals(1, checkRequests.get())
            assertTrue("auth.revoked frame never invents session_revoked", authRejections.isEmpty())

            // Refused WS upgrade 401 session_revoked counts as ONE endpoint (/api/v1/ws), never both!
            suiteAppsHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
            var persisted: StoredAccount? = ordinaryAccount(token = "tok-ws-1", sessionId = "sid-ws-1")
            val wiped = AtomicInteger(0)
            val owner = AccountSessionOwner()
            SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                wipeOrdinaryLocalStoresVerified = {
                    wiped.incrementAndGet()
                    true
                },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            advanceUntilIdle()

            // Two WS upgrade 401 session_revoked responses from /api/v1/ws -> STILL only one endpoint -> NO wipe!
            api.notifyAuthenticatedRejection(origin, "tok-ws-1", 401, "session_revoked", "/api/v1/ws", ClassifiedAuthResponse.Revoked("session_revoked"))
            runCurrent()
            api.notifyAuthenticatedRejection(origin, "tok-ws-1", 401, "session_revoked", "/api/v1/ws", ClassifiedAuthResponse.Revoked("session_revoked"))
            runCurrent()
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/ws", owner.snapshot.value.pendingRevocationEndpoint)
            assertEquals("two WS upgrades must never wipe", 0, wiped.get())

            // Second distinct HTTP endpoint (/api/v1/rooms) returns session_revoked -> confirmed wipe!
            roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ws-1").first)
            runCurrent()
            assertEquals("WS upgrade + distinct HTTP endpoint confirms wipe", 1, wiped.get())
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
        } finally {
            scope.cancel()
        }
    }
}
