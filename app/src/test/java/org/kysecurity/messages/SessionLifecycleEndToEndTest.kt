package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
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
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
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
import org.kysecurity.messages.core.keyring.lifecycle.Fx
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException
import org.kysecurity.messages.core.keyring.lifecycle.SessionCheck
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.core.session.AccountSessionOwner
import org.kysecurity.messages.core.session.WipeJournal
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.keyring.toHostedSession
import org.kysecurity.messages.keyring.toStoredAccount
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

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
    @Volatile
    private var logoutHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null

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
        server.createContext("/api/auth/logout") { ex ->
            logoutHandler?.invoke(ex) ?: respondJson(ex, 200, """{"ok":true}""")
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
            assertEquals(AccessState.CLASSIFYING, owner.snapshot.value.access)

            // While /api/auth/me is suspended, /api/v1/rooms returns session_revoked -> pauses & bumps epoch!
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/rooms", owner.snapshot.value.pendingRevocationEndpoint)
            assertTrue(owner.snapshot.value.accessEpoch > prePauseEpoch)
            // Stale pre-pause callback is immediately blocked by accessEpoch.
            assertFalse(owner.isActive(prePauseEpoch))

            // Release the older /api/auth/me 200 valid response for the exact same user and
            // explicitly JOIN the background validation job so assertions run strictly AFTER
            // validateNow() finishes processing the late response.
            meRelease.countDown()
            kotlinx.coroutines.runBlocking { controller.awaitChecks() }

            // Confirm pause & revocation marker stayed intact after the late /me completed.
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

    /** Starts the app with a saved self-hosted session on a server that says "ordinary". */
    private fun startSelfHosted(
        owner: AccountSessionOwner,
        scope: CoroutineScope,
        canSave: Boolean = true,
    ) = SignInController(
        authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
        loadSession = { ordinaryAccount() },
        saveSession = {},
        clearSession = {},
        advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
        ioDispatcher = Dispatchers.IO,
        scope = scope,
        sessionOwner = owner,
        saveSessionChecked = { canSave },
        confirmationBackoffMs = listOf(60_000L),
        jitterFactor = { 1.0 },
    )

    @Test
    fun aSavedSessionStaysClosedUntilTheServerAnswersAndNeverOpensWhenItIsRefused() {
        for ((code, body, pendingFrom) in listOf(
            Triple(401, """{"code":"session_revoked","error":"revoked"}""", "/api/auth/me"),
            Triple(401, """{"code":"session_expired","error":"expired"}""", null),
            Triple(200, """{"authenticated":true,"user":{"id":"u-other","username":"bob","role":"user"}}""", null),
        )) {
            val entered = CountDownLatch(1)
            val release = CountDownLatch(1)
            meHandler = { ex ->
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
                respondJson(ex, code, body)
            }
            suiteAppsHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable","error":"unavailable"}""") }
            val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            try {
                val owner = AccountSessionOwner()
                val seen = CopyOnWriteArrayList<AccessState>()
                ioScope.launch(Dispatchers.Unconfined) { owner.snapshot.collect { seen += it.access } }
                val controller = startSelfHosted(owner, ioScope)

                assertTrue(entered.await(5, TimeUnit.SECONDS))
                assertEquals(AccessState.CLASSIFYING, owner.snapshot.value.access)
                assertFalse("no store opens before the answer", controller.account.value!!.keyringClassified)

                release.countDown()
                runBlocking { controller.awaitChecks() }
                assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
                assertEquals(pendingFrom, owner.snapshot.value.pendingRevocationEndpoint)
                assertEquals("u-1", controller.account.value!!.userId)
                assertFalse("never active: $seen", AccessState.ACTIVE in seen)
            } finally {
                release.countDown()
                ioScope.cancel()
            }
        }
    }

    @Test
    fun aSavedSessionOpensOnAGoodAnswerAndWhenTheServerIsDown() {
        val ok: (com.sun.net.httpserver.HttpExchange) -> Unit = { ex ->
            respondJson(ex, 200, """{"authenticated":true,"user":{"id":"u-1","username":"alice","role":"user"}}""")
        }
        val empty: (com.sun.net.httpserver.HttpExchange) -> Unit = { ex -> respondJson(ex, 200, "{}") }
        val down: (com.sun.net.httpserver.HttpExchange) -> Unit = { ex ->
            respondJson(ex, 503, """{"code":"unavailable","error":"unavailable"}""")
        }
        val silent: (com.sun.net.httpserver.HttpExchange) -> Unit = { ex -> ex.close() }
        for ((name, handler, canSave) in listOf(
            Triple("good answer", ok, true),
            Triple("good answer, full disk", ok, false),
            Triple("answer without a profile", empty, true),
            Triple("503", down, true),
            Triple("no answer", silent, true),
        )) {
            meHandler = handler
            val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
            try {
                val owner = AccountSessionOwner()
                val controller = startSelfHosted(owner, ioScope, canSave)
                runBlocking { controller.awaitChecks() }
                assertEquals(name, AccessState.ACTIVE, owner.snapshot.value.access)
                assertTrue(name, controller.account.value!!.keyringClassified)
            } finally {
                ioScope.cancel()
            }
        }
    }

    @Test
    fun anotherAccountIsRefusedAndItsSessionEndedWhileOneIsSignedIn() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        // Which account the pairing gives, and whether the open one is paused.
        for ((user, paused) in listOf("u-2" to false, "u-2" to true, "u-1" to true)) {
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val ended = CopyOnWriteArrayList<String?>()
                logoutHandler = { ex -> ended += ex.requestHeaders.getFirst("Authorization"); respondJson(ex, 200, "{}") }
                meHandler = { ex ->
                    val id = if (ex.requestHeaders.getFirst("Authorization") == "Bearer tok-new") user else "u-1"
                    respondJson(ex, 200, """{"authenticated":true,"user":{"id":"$id","username":"a","display_name":"A","role":"user"}}""")
                }
                val mine = ordinaryAccount(token = "tok-mine", sessionId = "sid-mine", reauthRequired = paused)
                var persisted: StoredAccount? = mine
                val changes = mutableListOf<String?>()
                val controller = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { persisted },
                    saveSession = { persisted = it },
                    clearSession = { persisted = null },
                    onBeforeAccountChange = { _, next -> changes += next?.userId },
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                )
                changes.clear()
                controller.pairDevice(PairPayload(origin = origin, secret = "0123456789abcdef".repeat(3)), deviceName = "Phone")
                advanceUntilIdle()

                if (user == "u-1") {
                    assertEquals("the same person signs in again", "tok-new", persisted?.sessionToken)
                    assertEquals(emptyList<String?>(), ended)
                } else {
                    assertEquals("paused=$paused", "tok-mine", persisted?.sessionToken)
                    assertEquals("u-1", controller.account.value?.userId)
                    assertFalse("drafts stay: $changes", user in changes)
                    assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT_REASON, controller.error.value)
                    assertEquals(listOf<String?>("Bearer tok-new"), ended)
                }
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun anEndedAccountIsCalledDeletedOnlyOnceEverythingIsVerifiedGone() = runTest {
        for (erased in listOf(true, false)) {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                roomsHandler = { ex -> respondJson(ex, 401, """{"code":"device_revoked","error":"revoked"}""") }
                suiteAppsHandler = { ex -> respondJson(ex, 401, """{"code":"device_revoked","error":"revoked"}""") }
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                var persisted: StoredAccount? = ordinaryAccount(token = "tok-end", sessionId = "sid-end")
                val journal = WipeJournal(File(tempDir, "ended-$erased"))
                val owner = AccountSessionOwner()
                val notices = AtomicInteger(0)
                SignInController(
                    authApi = api,
                    loadSession = { persisted },
                    saveSession = { persisted = it },
                    clearSession = { persisted = null },
                    clearSessionIfMatches = { persisted = null; true },
                    wipeOrdinaryLocalStoresVerified = { erased },
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    wipeJournal = journal,
                    onEndedAccountErased = { notices.incrementAndGet() },
                )
                advanceUntilIdle()
                assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-end").first)
                advanceUntilIdle()

                assertEquals("erased=$erased", if (erased) 1 else 0, notices.get())
                assertEquals(if (erased) AccessState.NONE else AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                // What is left over is tried again at the next start, and can still say why.
                assertEquals(
                    if (erased) emptyList() else listOf(WipeJournal.REASON_ACCESS_ENDED),
                    journal.committedEntries().map { it.reason },
                )
            } finally {
                scope.cancel()
            }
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

    private fun joinJobs(scope: CoroutineScope) = kotlinx.coroutines.runBlocking {
        kotlinx.coroutines.withTimeout(5_000) {
            scope.coroutineContext[kotlinx.coroutines.Job]!!.children.forEach { it.join() }
        }
    }

    private fun pausedByTheRooms(
        scope: CoroutineScope,
        retryAfterMs: Long,
        owner: AccountSessionOwner = AccountSessionOwner(),
        journal: WipeJournal? = null,
        onWipe: () -> Unit = {},
    ): Pair<AuthApi, SignInController> {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        var persisted: StoredAccount? = ordinaryAccount()
        val controller = SignInController(
            authApi = api,
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            wipeOrdinaryLocalStoresVerified = { onWipe(); true },
            wipeJournal = journal,
            advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(retryAfterMs),
            jitterFactor = { 1.0 },
        )
        kotlinx.coroutines.runBlocking { controller.awaitChecks() }
        assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
        assertTrue(controller.account.value!!.reauthRequired)
        return api to controller
    }

    private fun waitFor(what: String, done: () -> Boolean) {
        repeat(500) { if (done()) return else Thread.sleep(10) }
        error("$what: never happened")
    }

    /** After another refusal the answer under way no longer counts, so the next look asks again. Its request goes on. */
    private fun replaceConfirmation(api: AuthApi, controller: SignInController) {
        assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
        controller.validateRestoredSession()
    }

    /** Two confirmations at the second endpoint, the first one replaced; each answers once it is released. */
    private fun withReplacedConfirmation(
        first: Pair<Int, String>,
        second: Pair<Int, String>,
        then: (controller: SignInController, owner: AccountSessionOwner, answers: List<CountDownLatch>, asked: AtomicInteger) -> Unit,
    ) {
        val asked = AtomicInteger(0)
        val answers = List(2) { CountDownLatch(1) }
        suiteAppsHandler = { ex ->
            val n = asked.getAndIncrement()
            answers.getOrNull(n)?.await(20, TimeUnit.SECONDS)
            val (code, body) = if (n == 0) first else second
            respondJson(ex, code, body)
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val owner = AccountSessionOwner()
            val (api, controller) = pausedByTheRooms(ioScope, retryAfterMs = 60_000L, owner = owner)
            waitFor("the first check") { asked.get() == 1 }
            replaceConfirmation(api, controller)
            waitFor("the second check") { asked.get() == 2 }
            then(controller, owner, answers, asked)
        } finally {
            answers.forEach { it.countDown() }
            ioScope.cancel()
        }
    }

    @Test
    fun aReplacedConfirmationsRefusalDoesNotSpoilTheLaterAnswer() = withReplacedConfirmation(
        first = 401 to """{"code":"session_expired","error":"expired"}""",
        second = 200 to """{"apps":[]}""",
    ) { controller, _, answers, asked ->
        answers[0].countDown()
        Thread.sleep(300)
        answers[1].countDown()
        waitFor("the later answer opens the session") { controller.account.value?.reauthRequired == false }
        assertEquals(2, asked.get())
    }

    @Test
    fun aReplacedConfirmationThatSaysRevokedErasesTheAccountAlsoAfterAWait() = withReplacedConfirmation(
        first = 401 to """{"code":"session_revoked","error":"revoked"}""",
        second = 503 to """{"error":"down"}""",
    ) { controller, owner, answers, _ ->
        kotlinx.coroutines.runBlocking { owner.transitionMutex.lock() }
        val epoch = owner.snapshot.value.accessEpoch
        answers[0].countDown()
        waitFor("the removal is confirmed") { owner.snapshot.value.accessEpoch > epoch }
        Thread.sleep(200)
        assertNotNull("it waits for the other change", controller.account.value)
        owner.transitionMutex.unlock()
        waitFor("the account is gone") { controller.account.value == null }
    }

    @Test
    fun waitingForTheChecksIncludesOneThatWasReplaced() = withReplacedConfirmation(
        first = 503 to """{"error":"down"}""",
        second = 200 to """{"apps":[]}""",
    ) { controller, _, answers, _ ->
        answers[1].countDown()
        waitFor("the later answer opens the session") { controller.account.value?.reauthRequired == false }
        kotlinx.coroutines.runBlocking {
            assertNull(
                "the first request still runs",
                kotlinx.coroutines.withTimeoutOrNull(500) { controller.awaitChecks(); true },
            )
            answers[0].countDown()
            kotlinx.coroutines.withTimeout(5_000) { controller.awaitChecks() }
        }
    }

    /**
     * The second endpoint says revoked for an ordinary session that the keyring lifecycle has taken over: before the
     * answer, or while the confirmed removal waits for another change. Only the lifecycle may remove it now.
     */
    private fun handedOverBeforeTheRemoval(whileItWaits: Boolean) {
        val answer = CountDownLatch(1)
        val asked = AtomicInteger(0)
        suiteAppsHandler = { ex ->
            asked.incrementAndGet()
            answer.await(20, TimeUnit.SECONDS)
            respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""")
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val owner = AccountSessionOwner()
            val journal = WipeJournal(File(tempDir, "wipes-handed-over-$whileItWaits"))
            val wipes = AtomicInteger(0)
            val (_, controller) = pausedByTheRooms(ioScope, 60_000L, owner, journal) { wipes.incrementAndGet() }
            waitFor("the check") { asked.get() == 1 }
            val asking = owner.snapshot.value.accessEpoch
            if (whileItWaits) {
                kotlinx.coroutines.runBlocking { owner.transitionMutex.lock() }
                answer.countDown()
                waitFor("the removal is confirmed") { owner.snapshot.value.accessEpoch > asking }
            }
            val before = owner.snapshot.value.accessEpoch
            controller.publishHostedAccount(controller.account.value!!.copy(hostedKeyring = true))
            assertTrue("the hand-over starts anew", owner.snapshot.value.accessEpoch > before)
            if (whileItWaits) owner.transitionMutex.unlock() else answer.countDown()
            kotlinx.coroutines.runBlocking { kotlinx.coroutines.withTimeout(5_000) { controller.awaitChecks() } }

            assertEquals("nothing is removed behind the lifecycle's back", 0, wipes.get())
            assertTrue(controller.account.value!!.hostedKeyring)
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/rooms", owner.snapshot.value.account!!.pendingRevocationEndpoint)
            assertEquals("nothing is recorded", emptyList<Any>(), (journal.loadResult() as org.kysecurity.messages.core.session.WipeJournalLoadResult.Loaded).entries)

            // Its own updates leave the epoch as it is.
            val hosted = owner.snapshot.value.accessEpoch
            controller.publishHostedAccount(controller.account.value!!.copy(displayName = "Alice B."))
            assertEquals(hosted, owner.snapshot.value.accessEpoch)
        } finally {
            answer.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun aRevocationThatArrivesAfterTheHandOverIsLeftToTheKeyringLifecycle() = handedOverBeforeTheRemoval(whileItWaits = false)

    @Test
    fun aRemovalThatWaitsDuringTheHandOverIsLeftToTheKeyringLifecycle() = handedOverBeforeTheRemoval(whileItWaits = true)

    @Test
    fun aReplacedConfirmationLeavesOnlyOneCheckGoingOn() {
        val asked = AtomicInteger(0)
        val answered = AtomicInteger(0)
        val answers = List(2) { CountDownLatch(1) }
        val end = CountDownLatch(1)
        suiteAppsHandler = { ex ->
            // The first two answer one after the other; every later one stays under way.
            answers.getOrElse(asked.getAndIncrement()) { end }.await(20, TimeUnit.SECONDS)
            respondJson(ex, 503, """{"error":"down"}""")
            answered.incrementAndGet()
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val (api, controller) = pausedByTheRooms(ioScope, retryAfterMs = 2_000L)
            waitFor("the first check") { asked.get() == 1 }
            controller.validateRestoredSession()
            Thread.sleep(300)
            assertEquals("one that is asking is left to finish", 1, asked.get())
            replaceConfirmation(api, controller)
            waitFor("the second check") { asked.get() == 2 }

            answers[0].countDown()
            waitFor("the first answer") { answered.get() == 1 }
            Thread.sleep(300)
            answers[1].countDown()
            waitFor("the next check") { asked.get() >= 3 }
            Thread.sleep(1_000)
            assertEquals("one check goes on, not two", 3, asked.get())
        } finally {
            answers.forEach { it.countDown() }
            end.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun aProbeOfAnEarlierPauseLeavesTheNewerOneInPlace() {
        val asked = AtomicInteger(0)
        val answered = AtomicInteger(0)
        val first = CountDownLatch(1)
        val end = CountDownLatch(1)
        suiteAppsHandler = { ex ->
            (if (asked.incrementAndGet() == 1) first else end).await(20, TimeUnit.SECONDS)
            respondJson(ex, 503, """{"error":"down"}""")
            answered.incrementAndGet()
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"error":"Authentication required"}""") }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val (api, controller) = pausedByTheRooms(ioScope, retryAfterMs = 60_000L)
            waitFor("the first probe") { asked.get() == 1 }
            controller.validateRestoredSession() // a good answer ends the pause
            waitFor("the session is open again") { controller.account.value?.reauthRequired == false }
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            waitFor("the second probe") { asked.get() == 2 }

            first.countDown()
            waitFor("the first answer") { answered.get() == 1 }
            Thread.sleep(300)
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            Thread.sleep(300)
            assertEquals("the second probe is still under way", 2, asked.get())
        } finally {
            first.countDown()
            end.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun aRetiredControllersLateRevocationAnswerWritesNothing() {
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
            var persisted: StoredAccount? = ordinaryAccount()
            val writes = CopyOnWriteArrayList<String>()
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { writes += "save"; persisted = it },
                clearSession = { writes += "clear"; persisted = null },
                clearSessionIfMatches = { writes += "clear"; persisted = null; true },
                wipeOrdinaryLocalStoresVerified = { writes += "wipe"; true },
                markWipePersistPending = { writes += "mark"; true },
                destroySessionKey = { writes += "key"; true },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
                sessionOwner = owner,
                wipeJournal = WipeJournal(File(tempDir, WipeJournal.FILENAME)),
            )
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            assertTrue(suiteEntered.await(5, TimeUnit.SECONDS))
            kotlinx.coroutines.runBlocking { controller.awaitChecks() }

            controller.retire()
            writes.clear()
            val before = owner.snapshot.value
            val saved = persisted
            suiteRelease.countDown()
            joinJobs(ioScope)
            // A second rejection still reaches the old callback until the next controller replaces it.
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)

            assertEquals(emptyList<String>(), writes.toList())
            assertEquals(before, owner.snapshot.value)
            assertEquals(saved, persisted)
            assertTrue("the caller's scope goes on", ioScope.coroutineContext[kotlinx.coroutines.Job]!!.isActive)
        } finally {
            suiteRelease.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun aSignInThatEndsAfterItsControllerWasRetiredIsNotSavedAndEndsOnTheServer() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        pairVerifyHandler = { ex ->
            entered.countDown()
            release.await(5, TimeUnit.SECONDS)
            respondJson(ex, 200, """{"paired":true,"session_token":"tok-new","device_name":"Phone"}""")
        }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            var persisted: StoredAccount? = null
            val queued = CopyOnWriteArrayList<String>()
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { null },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                enqueueServerLogout = { _, _, token -> queued += token; true },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
                sessionOwner = owner,
            )
            controller.pairDevice(
                PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                deviceName = "Phone",
            )
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            controller.retire()
            release.countDown()
            joinJobs(ioScope)

            assertNull(persisted)
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
            assertEquals(listOf("tok-new"), queued.toList())
        } finally {
            release.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun wrongThenRightSettingsShowsAndClearsBannerWithoutLosingDataOrBumpingEpoch() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var currentMode = ServerMode.UNKNOWN
            var persisted: StoredAccount? = ordinaryAccount(sessionId = "sid-mode-1")
            val owner = AccountSessionOwner()
            val wiped = AtomicInteger(0)
            val adopted = CopyOnWriteArrayList<StoredAccount>()
            val hostedOwner = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adopted += account
                }
            }
            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                hosted = hostedOwner,
                wipeOrdinaryLocalStoresVerified = {
                    wiped.incrementAndGet()
                    true
                },
                advertisesKeyring = { _, _ -> currentMode },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
            )
            // Fail closed on startup outage: stays CLASSIFYING (closed), deletes nothing, does not sign out.
            advanceUntilIdle()
            assertEquals(AccessState.CLASSIFYING, owner.snapshot.value.access)
            assertEquals(0, wiped.get())
            assertTrue(adopted.isEmpty())
            assertNotNull(persisted)

            // Once /api/settings returns ORDINARY, session classifies and opens ACTIVE.
            currentMode = ServerMode.ORDINARY
            controller.validateRestoredSession()
            advanceUntilIdle()
            assertEquals(AccessState.ACTIVE, owner.snapshot.value.access)
            assertEquals(0, wiped.get())

            // If /api/settings later returns KEYRING, hand over to hosted lifecycle without wiping ordinary stores.
            currentMode = ServerMode.KEYRING
            controller.validateRestoredSession()
            advanceUntilIdle()
            assertEquals(1, adopted.size)
            assertTrue(adopted.single().hostedKeyring)
            assertEquals("ordinary stores stay locked, not deleted", 0, wiped.get())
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
                clearPausePersistPending = { fallbackMarked.set(false); true },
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
                verified = Fx.at(Fx.START_MS),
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
                clock = { Fx.at(Fx.START_MS) },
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
            val unauth401 = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"error":"Authentication required"}""",
            )!!
            server.profileError = KeyringServerException(
                statusCode = 401,
                message = "Authentication required",
                errorCode = null,
                classification = unauth401.classification,
                verifiedRejection = unauth401,
            )
            server.check = SessionCheck.UNAUTHENTICATED
            lc.refreshProfile()
            advanceUntilIdle()
            assertTrue("hosted refreshProfile 401 pauses", lc.state.value is KeyringUiState.Locked)
            assertTrue(app.persisted?.reauthRequired == true)
            assertTrue("keeps local stores", app.wipedStores.isEmpty())

            // 2. Definite 403 password_change_required -> stays paused, keeps stores.
            val pwChange403 = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                403,
                "application/json",
                """{"code":"password_change_required","error":"Password change required"}""",
            )!!
            server.profileError = KeyringServerException(
                statusCode = 403,
                message = "Password change required",
                errorCode = "password_change_required",
                classification = pwChange403.classification,
                verifiedRejection = pwChange403,
            )
            lc.refreshProfile()
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Locked)
            assertTrue(app.wipedStores.isEmpty())

            // 3. Explicit session_revoked on /api/auth/me + session_revoked on /api/v1/suite/apps -> confirmed wipe!
            val revoked401 = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_revoked","error":"Revoked"}""",
            )!!
            server.profileError = KeyringServerException(
                statusCode = 401,
                message = "Revoked",
                errorCode = "session_revoked",
                classification = revoked401.classification,
                verifiedRejection = revoked401,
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
                onAuthRejected = { rejection -> authRejections += rejection.statusCode to rejection.errorCode },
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
            val wsRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_revoked","error":"revoked"}""",
            )!!
            api.notifyAuthenticatedRejection(origin, "tok-ws-1", wsRevoked, "/api/v1/ws")
            runCurrent()
            api.notifyAuthenticatedRejection(origin, "tok-ws-1", wsRevoked, "/api/v1/ws")
            runCurrent()
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/ws", owner.snapshot.value.pendingRevocationEndpoint)
            assertEquals("two WS upgrades must never wipe", 0, wiped.get())

            // Another ordinary route is no second word either: the independent check decides.
            roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ws-1").first)
            runCurrent()
            assertEquals("two ordinary routes must never wipe", 0, wiped.get())
            assertEquals("/api/v1/ws", owner.snapshot.value.pendingRevocationEndpoint)
            suiteAppsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
            advanceTimeBy(60_001L)
            runCurrent()
            assertEquals("WS upgrade + the independent check confirms wipe", 1, wiped.get())
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun anOrdinaryRouteNeverConfirmsARevocationOfASelfHostedSessionWhateverCameFirst() {
        val revoked: (com.sun.net.httpserver.HttpExchange) -> Unit =
            { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val away: (com.sun.net.httpserver.HttpExchange) -> Unit =
            { ex -> respondJson(ex, 503, """{"code":"unavailable","error":"unavailable"}""") }
        for (first in listOf("/api/v1/rooms", "/api/v1/suite/apps", "/api/auth/me")) runTest {
            meHandler = null
            suiteAppsHandler = null
            roomsHandler = revoked
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                var persisted: StoredAccount? = ordinaryAccount()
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
                assertEquals(first, AccessState.ACTIVE, owner.snapshot.value.access)

                // The endpoint that speaks first keeps saying so; the other one can't be reached.
                meHandler = if (first == "/api/auth/me") revoked else away
                suiteAppsHandler = if (first == "/api/v1/suite/apps") revoked else away
                for (path in listOf(first, first, "/api/v1/rooms", "/api/v1/rooms/r-1/messages", "/api/v1/rooms")) {
                    assertEquals(401, api.sendAuthenticatedJson(origin, path, "GET", "tok-1").first)
                    runCurrent()
                }
                advanceTimeBy(130_000L)
                runCurrent()
                assertEquals("$first: nothing erased", 0, wiped.get())
                assertEquals(first, owner.snapshot.value.pendingRevocationEndpoint)

                meHandler = revoked
                suiteAppsHandler = revoked
                advanceTimeBy(60_001L)
                runCurrent()
                assertEquals("$first: confirmed", 1, wiped.get())
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun aRefusalBeforeTheCheckAtTheStartAsksTheOtherEndpointAndNotTheSameAgain() = runTest {
        val suiteAsked = AtomicInteger(0)
        suiteAppsHandler = { ex ->
            suiteAsked.incrementAndGet()
            respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""")
        }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var persisted: StoredAccount? =
                ordinaryAccount(reauthRequired = true).copy(pendingRevocationEndpoint = "/api/v1/suite/apps")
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
                advertisesKeyring = { _, _ -> ServerMode.UNKNOWN },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            // The check at the start hasn't run yet.
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            runCurrent()
            assertEquals("the endpoint that spoke first isn't asked again", 0, suiteAsked.get())
            assertEquals("the other one accepts the session: nothing erased", 0, wiped.get())
            assertNotNull(persisted)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun hostedProfileRefreshWithPendingRevocationMarkerTriggersSecondProbeBeforeResumingOrWiping() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        fun createReadyHostedLifecycle(lcScope: CoroutineScope): Triple<FakeServer, FakeVault, Pair<FakeApp, KeyringLifecycle>> {
            val server = FakeServer()
            val vault = FakeVault()
            val app = FakeApp()
            val restored = HostedSession(
                verified = Fx.at(Fx.START_MS),
                origin = "https://chat.krotri.test",
                pin = null,
                token = "tok-hosted-pending",
                profile = KeyringProfile("u-h1", "alice", "Alice", "user", "org-1", "ready"),
                deviceName = "Phone",
                account = org.kysecurity.messages.core.keyring.lifecycle.Fx.account,
                keyringState = "ready",
                sessionId = "sid-h-pending",
                storageNamespace = "",
            )
            server.profileResult = restored.profile
            vault.seed(
                org.kysecurity.messages.core.keyring.lifecycle.Fx.scope,
                org.kysecurity.messages.core.keyring.lifecycle.Fx.subkey,
            )
            app.persisted = restored
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = restored,
                scope = lcScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.krotri.test"),
                confirmationBackoffMs = listOf(5_000L),
                jitterFactor = { 1.0 },
            )
            lc.unlock()
            return Triple(server, vault, app to lc)
        }

        // Case 1: /rooms says revoked -> refresh gets 200 /me -> second endpoint doesn't answer
        // (TRANSIENT_ERROR) -> MUST stay paused with pendingRevocationEndpoint intact & retry.
        run {
            val lcScope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val (server, vault, pair) = createReadyHostedLifecycle(lcScope)
                val (app, lc) = pair
                runCurrent()
                assertTrue(lc.state.value is KeyringUiState.Ready)

                server.check = SessionCheck.TRANSIENT_ERROR
                val roomsRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                    401,
                    "application/json",
                    """{"code":"session_revoked","error":"revoked"}""",
                )!!
                lc.onRejection("https://chat.krotri.test", "tok-hosted-pending", roomsRevoked, "/api/v1/rooms")
                runCurrent()
                assertTrue(lc.state.value is KeyringUiState.Locked)
                assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
                val checksBeforeRefresh = server.checkCalls

                // refreshProfile gets 200 from /me -> triggers second probe (/api/v1/suite/apps), still TRANSIENT_ERROR.
                lc.refreshProfile()
                runCurrent()
                assertTrue("must trigger second probe", server.checkCalls > checksBeforeRefresh)
                assertTrue("must stay Locked when second endpoint doesn't answer", lc.state.value is KeyringUiState.Locked)
                assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
                assertNotNull(vault.active)
                assertTrue(app.wipedStores.isEmpty())
            } finally {
                lcScope.cancel()
            }
        }

        // Case 2: /rooms says revoked -> refresh gets 200 /me -> second endpoint says REVOKED -> full wipe!
        run {
            val lcScope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val (server, vault, pair) = createReadyHostedLifecycle(lcScope)
                val (app, lc) = pair
                runCurrent()

                server.check = SessionCheck.TRANSIENT_ERROR
                val roomsRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                    401,
                    "application/json",
                    """{"code":"session_revoked","error":"revoked"}""",
                )!!
                lc.onRejection("https://chat.krotri.test", "tok-hosted-pending", roomsRevoked, "/api/v1/rooms")
                runCurrent()
                assertTrue(lc.state.value is KeyringUiState.Locked)
                assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)

                // Now second endpoint confirms REVOKED when triggered by /me refresh -> full wipe!
                server.check = SessionCheck.REVOKED
                lc.refreshProfile()
                runCurrent()
                assertEquals(KeyringUiState.Idle, lc.state.value)
                assertNull(app.persisted)
                assertNull(vault.active)
                assertEquals(listOf("u-h1"), app.wipedStores)
            } finally {
                lcScope.cancel()
            }
        }

        // Case 3: /rooms says revoked -> refresh gets 200 /me -> second endpoint says VALID -> resumes & clears marker!
        run {
            val lcScope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val (server, vault, pair) = createReadyHostedLifecycle(lcScope)
                val (app, lc) = pair
                runCurrent()

                server.check = SessionCheck.TRANSIENT_ERROR
                val roomsRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                    401,
                    "application/json",
                    """{"code":"session_revoked","error":"revoked"}""",
                )!!
                lc.onRejection("https://chat.krotri.test", "tok-hosted-pending", roomsRevoked, "/api/v1/rooms")
                runCurrent()
                assertTrue(lc.state.value is KeyringUiState.Locked)
                assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)

                server.check = SessionCheck.VALID
                lc.refreshProfile()
                runCurrent()
                assertTrue("resumes to Ready only after second endpoint confirms VALID", lc.state.value is KeyringUiState.Ready)
                assertNull("marker cleared after second endpoint confirms VALID", app.persisted?.pendingRevocationEndpoint)
                assertFalse(app.persisted!!.reauthRequired)
                assertNotNull(vault.active)
                assertTrue(app.wipedStores.isEmpty())
            } finally {
                lcScope.cancel()
            }
        }
    }

    @Test
    fun signInWithUnknownServerModeStaysUnclassifiedOfflineAndAdoptsKeyringWhenSettingsReturn() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
            val store = org.kysecurity.messages.storage.SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var currentMode = ServerMode.UNKNOWN
            val adopted = CopyOnWriteArrayList<StoredAccount>()
            val hostedOwner = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) {}
                override fun signOut() {}
                override fun adopt(account: StoredAccount) {
                    adopted += account
                }
            }

            // 1. Sign in while /api/settings is unreachable (ServerMode.UNKNOWN).
            val firstController = SignInController(
                authApi = api,
                loadSession = { null },
                saveSession = { store.save(it) },
                clearSession = { store.clear() },
                hosted = hostedOwner,
                advertisesKeyring = { _, _ -> currentMode },
                ioDispatcher = dispatcher,
                scope = scope,
            )
            firstController.pairDevice(
                PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                deviceName = "Phone",
            )
            advanceUntilIdle()
            val signedIn = firstController.account.value
            assertNotNull(signedIn)
            assertFalse("unknown mode must stay unclassified at sign-in", signedIn!!.keyringClassified)
            assertEquals(AccessState.CLASSIFYING, firstController.sessionOwner.snapshot.value.access)

            // 2. Restart offline -> loadResult MUST NOT backfill unknown mode into confirmed ordinary!
            val reloaded = store.loadResult(deriveLegacyOrdinaryConfirmed = { true }) as org.kysecurity.messages.storage.SessionLoadResult.Loaded
            assertFalse("unknown mode must NOT be promoted to confirmed ordinary on restart", reloaded.account.keyringClassified)
            assertFalse(reloaded.migrated)

            val restartedController = SignInController(
                authApi = api,
                loadSession = { reloaded.account },
                saveSession = { store.save(it) },
                clearSession = { store.clear() },
                hosted = hostedOwner,
                advertisesKeyring = { _, _ -> currentMode },
                ioDispatcher = dispatcher,
                scope = scope,
            )
            advanceUntilIdle()
            assertFalse(restartedController.account.value!!.keyringClassified)
            assertEquals("stays CLASSIFYING offline, never opening ordinary stores", AccessState.CLASSIFYING, restartedController.sessionOwner.snapshot.value.access)
            assertTrue(adopted.isEmpty())

            // 3. Server settings recover and advertise KEYRING -> hands off to hosted lifecycle!
            currentMode = ServerMode.KEYRING
            restartedController.validateRestoredSession()
            advanceUntilIdle()
            assertEquals(1, adopted.size)
            assertTrue(adopted.single().hostedKeyring)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun staleValidMeHeldBetweenEpochCheckAndSaveNeverOverwritesPauseOnDisk() {
        // Security P2 latch test: hold /api/auth/me right after passing the outer epoch check and
        // before acquiring sessionPersistenceLock, pause the session (saving reauthRequired=true),
        // release the latch, and confirm reloading from SessionStore on disk stays paused!
        val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
        val store = org.kysecurity.messages.storage.SessionStore(
            file = sessionFile,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ -> s },
        )
        val initial = ordinaryAccount(userId = "u-1", token = "tok-race", sessionId = "sid-race-1")
        assertTrue(store.saveChecked(initial))

        val heldBeforeSaveLock = CountDownLatch(1)
        val releaseHeldThread = CountDownLatch(1)
        val staleAttemptFinished = CountDownLatch(1)
        val meCallCount = AtomicInteger(0)

        meHandler = { ex ->
            meCallCount.incrementAndGet()
            respondJson(
                ex,
                200,
                """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice Updated","role":"user"}}""",
            )
        }
        suiteAppsHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }

        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { initial },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { store.clear() },
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = Dispatchers.IO,
                scope = ioScope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            // The check from the start first: while it runs, the call below would share it.
            runBlocking { withTimeout(5_000) { controller.awaitChecks() } }
            // Arm the latch so the next /me validation blocks right between outer epoch check and lock/save.
            controller.beforeOrdinarySessionSaveLockForTest = {
                heldBeforeSaveLock.countDown()
                releaseHeldThread.await(5, TimeUnit.SECONDS)
                staleAttemptFinished.countDown()
            }
            controller.validateRestoredSession()
            assertTrue("validation thread reached pre-save-lock latch", heldBeforeSaveLock.await(5, TimeUnit.SECONDS))

            // While /me is held between outer epoch check and save, /rooms reports session_revoked -> pauses & persists!
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-race").first)
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals("/api/v1/rooms", owner.snapshot.value.pendingRevocationEndpoint)

            // Release the stale /me thread and JOIN the validation job so commitOrdinarySessionUpdateIfCurrent
            // has completely executed (and refused the stale save) before asserting disk state!
            releaseHeldThread.countDown()
            assertTrue(staleAttemptFinished.await(5, TimeUnit.SECONDS))
            kotlinx.coroutines.runBlocking { controller.awaitChecks() }
            val reloaded = store.peekResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded
            assertTrue("reloaded session on disk MUST still have reauthRequired=true", reloaded.account.reauthRequired)
            assertEquals("/api/v1/rooms", reloaded.account.pendingRevocationEndpoint)
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
        } finally {
            releaseHeldThread.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun anAnswerStillUnderWayDoesNotOpenASessionWhoseRemovalIsConfirmed() {
        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
        val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        // Runs everything at once until told to hold: the removal then starts after the late answer is done.
        val running = AtomicInteger(0)
        val held = CopyOnWriteArrayList<Runnable>()
        val holding = AtomicBoolean(false)
        val io = object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                if (holding.get()) {
                    held += block
                    return
                }
                running.incrementAndGet()
                Dispatchers.IO.dispatch(context) { try { block.run() } finally { running.decrementAndGet() } }
            }
        }
        fun waitUntil(what: String, done: () -> Boolean) {
            repeat(500) { if (done()) return else Thread.sleep(10) }
            error("$what: never happened")
        }
        val beforeSave = CountDownLatch(1)
        val release = CountDownLatch(1)
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val owner = AccountSessionOwner()
            val cleared = AtomicInteger(0)
            val controller = SignInController(
                authApi = api,
                loadSession = { ordinaryAccount(userId = "u-1", token = "tok-race", sessionId = "sid-race-2") },
                saveSession = { },
                clearSession = { cleared.incrementAndGet() },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = io,
                scope = ioScope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            waitUntil("the session is open") { owner.snapshot.value.access == AccessState.ACTIVE && running.get() == 0 }
            controller.beforeOrdinarySessionSaveLockForTest = {
                beforeSave.countDown()
                assertTrue(release.await(5, TimeUnit.SECONDS))
            }

            // One endpoint refuses, the confirmation at the other says the session is fine and is about to be saved.
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-race").first)
            assertTrue(beforeSave.await(5, TimeUnit.SECONDS))
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)

            // Now that one refuses as well.
            suiteAppsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
            holding.set(true)
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/suite/apps", "GET", "tok-race").first)
            release.countDown()
            waitUntil("the late answer is done") { running.get() == 0 }
            assertEquals("it stays closed", AccessState.PAUSED, owner.snapshot.value.access)

            holding.set(false)
            held.forEach { io.dispatch(EmptyCoroutineContext, it) }
            waitUntil("the account is removed") { owner.snapshot.value.access == AccessState.NONE }
            assertTrue(cleared.get() > 0)
            assertNull(controller.account.value)
        } finally {
            release.countDown()
            ioScope.cancel()
        }
    }

    @Test
    fun fullLogoutQueueLimitTwoKeepsThirdSessionSignOutPendingUntilServerLogoutSucceeds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
            val store = org.kysecurity.messages.storage.SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val queueStorage = object : org.kysecurity.messages.storage.PendingLogoutStorage {
                private var entries: List<org.kysecurity.messages.storage.PendingLogoutEntry> = emptyList()
                override fun loadResult(): org.kysecurity.messages.storage.PendingLogoutLoadResult =
                    if (entries.isEmpty()) {
                        org.kysecurity.messages.storage.PendingLogoutLoadResult.Empty
                    } else {
                        org.kysecurity.messages.storage.PendingLogoutLoadResult.Entries(entries)
                    }
                override fun saveAllChecked(entries: List<org.kysecurity.messages.storage.PendingLogoutEntry>): Boolean {
                    this.entries = entries.toList()
                    return true
                }
            }
            var serverLogoutAvailable = false
            logoutHandler = { ex ->
                if (serverLogoutAvailable) {
                    respondJson(ex, 200, """{"ok":true}""")
                } else {
                    respondJson(ex, 503, """{"code":"unavailable"}""")
                }
            }
            val queue = org.kysecurity.messages.core.PendingLogoutQueue(
                storage = queueStorage,
                sendLogout = { org.kysecurity.messages.core.LogoutAttemptOutcome.RETRY },
                scope = scope,
                dispatcher = dispatcher,
                backoffMs = listOf(60_000L),
                maxEntries = 2,
                jitterFactor = { 1.0 },
            )
            // Fill queue to limit 2 with failing logouts.
            assertTrue(queue.enqueue(origin, null, "tok-queued-1"))
            assertTrue(queue.enqueue(origin, null, "tok-queued-2"))
            runCurrent()
            assertEquals(listOf("tok-queued-1", "tok-queued-2"), queueStorage.loadAll().map { it.token })

            // Third session is live; user signs out while queue is full AND server logout fails (503).
            val third = ordinaryAccount(userId = "u-3", token = "tok-third-3", sessionId = "sid-third-3")
            assertTrue(store.saveChecked(third))
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { third },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { store.clear() },
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                enqueueServerLogout = { o, p, t -> queue.enqueue(o, p, t) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
            )
            runCurrent()

            controller.signOut()
            runCurrent()
            // Queue did NOT evict tok-queued-1 or tok-queued-2, AND third session entered one-way SIGNING_OUT!
            assertEquals(listOf("tok-queued-1", "tok-queued-2"), queueStorage.loadAll().map { it.token })
            assertEquals(AccessState.SIGNING_OUT, owner.snapshot.value.access)
            assertEquals("tok-third-3", controller.account.value?.sessionToken)
            assertEquals(
                org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT,
                controller.account.value?.sessionState,
            )
            assertEquals(SignInController.SIGN_OUT_PENDING_REASON, controller.error.value)
            val diskWhilePending = store.peekResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded
            assertEquals("tok-third-3", diskWhilePending.account.sessionToken)
            assertEquals(
                org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT,
                diskWhilePending.account.sessionState,
            )

            // Valid 200 /api/auth/me MUST NEVER lift SIGNING_OUT (neither live nor after simulated restart)!
            meHandler = { ex ->
                respondJson(
                    ex,
                    200,
                    """{"authenticated":true,"user":{"id":"u-3","username":"alice","display_name":"Alice","role":"user"}}""",
                )
            }
            controller.validateRestoredSession()
            runCurrent()
            assertEquals("valid /me must never lift SIGNING_OUT live", AccessState.SIGNING_OUT, owner.snapshot.value.access)

            // Simulated restart while queue is still full & server logout still fails -> stays SIGNING_OUT!
            val reloadedOnRestart = (store.loadResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded).account
            assertEquals(
                org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT,
                reloadedOnRestart.sessionState,
            )
            val restartedOwner = AccountSessionOwner()
            val restartedController = SignInController(
                authApi = api,
                loadSession = { reloadedOnRestart },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { store.clear() },
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                enqueueServerLogout = { o, p, t -> queue.enqueue(o, p, t) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = restartedOwner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            runCurrent()
            restartedController.validateRestoredSession()
            runCurrent()
            assertEquals("valid /me after restart must never lift SIGNING_OUT", AccessState.SIGNING_OUT, restartedOwner.snapshot.value.access)
            assertFalse("chats remain blocked", restartedOwner.snapshot.value.isActive)

            // Once server logout recovers (200), retrying signOut succeeds directly and deletes the local session!
            serverLogoutAvailable = true
            restartedController.retryPendingSignOut()
            runCurrent()
            assertNull("third session cleared once server logout succeeded", restartedController.account.value)
            assertEquals(AccessState.NONE, restartedOwner.snapshot.value.access)
            assertTrue(store.peekResult() is org.kysecurity.messages.storage.SessionLoadResult.Empty)
            assertEquals("existing queued tokens still intact", listOf("tok-queued-1", "tok-queued-2"), queueStorage.loadAll().map { it.token })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun signOutWhereSessionFileDeletionFailsOnceStaysSigningOutAcrossRestartThenFinishesOnceDeletionWorks() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
            val store = org.kysecurity.messages.storage.SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val acct = ordinaryAccount(token = "tok-del-1", sessionId = "sid-del-1")
            assertTrue(store.saveChecked(acct))

            var allowSessionDelete = false
            val owner1 = AccountSessionOwner()
            val controller1 = SignInController(
                authApi = api,
                loadSession = { acct },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { if (allowSessionDelete) store.clear() },
                clearSessionIfMatches = { sid -> if (allowSessionDelete) store.clearIfSessionMatches(sid) else false },
                enqueueServerLogout = { _, _, _ -> true },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner1,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            runCurrent()
            assertEquals(AccessState.ACTIVE, owner1.snapshot.value.access)

            // User taps Sign Out: logout is queued, but clearSessionIfMatches fails once!
            controller1.signOut()
            runCurrent()
            assertEquals("must stay SIGNING_OUT when clearSessionIfMatches returns false", AccessState.SIGNING_OUT, owner1.snapshot.value.access)
            assertNotNull("must NOT pretend to be signed out while session file survives", controller1.account.value)
            assertFalse(owner1.snapshot.value.isActive)
            val disk = store.peekResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded
            assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT, disk.account.sessionState)

            // Simulated restart: session reloads in SIGNING_OUT (access still blocked!), NOT ACTIVE!
            val owner2 = AccountSessionOwner()
            val restarted = SignInController(
                authApi = api,
                loadSession = { (store.loadResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded).account },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { if (allowSessionDelete) store.clear() },
                clearSessionIfMatches = { sid -> if (allowSessionDelete) store.clearIfSessionMatches(sid) else false },
                enqueueServerLogout = { _, _, _ -> true },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner2,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            runCurrent()
            assertEquals(AccessState.SIGNING_OUT, owner2.snapshot.value.access)
            assertFalse(owner2.snapshot.value.isActive)

            // Deletion now works -> retry completes SIGNING_OUT -> NONE and removes the file!
            allowSessionDelete = true
            restarted.retryPendingSignOut()
            runCurrent()
            assertEquals(AccessState.NONE, owner2.snapshot.value.access)
            assertNull(restarted.account.value)
            assertTrue(store.peekResult() is org.kysecurity.messages.storage.SessionLoadResult.Empty)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun hostedFullQueueAndFailedDeletionStaySigningOutAcrossValidMeAndRestart() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val vault = FakeVault()
            val app = FakeApp()
            val restored = HostedSession(
                verified = Fx.at(Fx.START_MS),
                origin = "https://chat.krotri.test",
                pin = null,
                token = "tok-hosted-so",
                profile = KeyringProfile("u-hso", "alice", "Alice", "user", "org-1", "ready"),
                deviceName = "Phone",
                account = org.kysecurity.messages.core.keyring.lifecycle.Fx.account,
                keyringState = "ready",
                sessionId = "sid-hso-1",
                storageNamespace = "",
            )
            val baseServer = FakeServer().apply {
                profileResult = restored.profile
            }
            val server = object : org.kysecurity.messages.core.keyring.lifecycle.KeyringServer by baseServer {
                override suspend fun logout(origin: String, token: String, pin: String?): Boolean {
                    throw java.io.IOException("server down")
                }
            }
            vault.seed(
                org.kysecurity.messages.core.keyring.lifecycle.Fx.scope,
                org.kysecurity.messages.core.keyring.lifecycle.Fx.subkey,
            )
            app.persisted = restored
            var queueFull = true
            var allowDelete = false
            val customApp = object : org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort by app {
                override fun enqueueServerLogoutResult(
                    origin: String,
                    pin: String?,
                    token: String,
                ): org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort.LogoutEnqueueResult =
                    if (queueFull) {
                        org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort.LogoutEnqueueResult.QUEUE_FULL
                    } else {
                        org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort.LogoutEnqueueResult.QUEUED
                    }

                override fun clearSessionIfMatches(sessionId: String): Boolean =
                    if (allowDelete) app.clearSessionIfMatches(sessionId) else false
            }

            val lc1 = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = customApp,
                restored = restored,
                scope = scope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.krotri.test"),
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            lc1.unlock()
            runCurrent()
            assertTrue(lc1.state.value is KeyringUiState.Ready)

            // Sign out while queue is full & server logout fails -> persists SIGNING_OUT.
            lc1.signOut()
            runCurrent()
            assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT, app.persisted?.sessionState)
            assertTrue(lc1.state.value is KeyringUiState.Locked)

            // Valid /me refresh and HostResumed MUST NEVER reopen Ready!
            lc1.refreshProfile()
            lc1.onHostActivityResumed()
            lc1.unlock()
            runCurrent()
            assertTrue("valid /me never lifts hosted SIGNING_OUT", lc1.state.value is KeyringUiState.Locked)
            assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT, app.persisted?.sessionState)

            // Simulated restart from persisted SIGNING_OUT session -> stays locked, never unlocks!
            val lc2 = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = customApp,
                restored = app.persisted,
                scope = scope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.krotri.test"),
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            runCurrent()
            lc2.refreshProfile()
            runCurrent()
            assertTrue(lc2.state.value is KeyringUiState.Locked)

            // Queue now has space, but clearSessionIfMatches still fails -> MUST STILL stay SIGNING_OUT!
            queueFull = false
            lc2.signOut()
            runCurrent()
            assertTrue("failed deletion keeps hosted SIGNING_OUT", lc2.state.value is KeyringUiState.Locked)
            assertNotNull(app.persisted)

            // Once deletion works -> finishes cleanly to Idle and wipes stores!
            allowDelete = true
            lc2.signOut()
            runCurrent()
            assertEquals(KeyringUiState.Idle, lc2.state.value)
            assertNull(app.persisted)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun ringAndCallPathsNeverPauseOnStepUp403Route403OrHtml401And403AcrossRestart() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        // Dedicated HTTP server serving both ring endpoints and call WS/REST endpoints with
        // non-qualifying 403/HTML responses.
        val testServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        var nextStatus = 403
        var nextContentType = "application/json"
        var nextBody = """{"code":"reauthentication_required","error":"step up"}"""
        testServer.createContext("/") { ex ->
            if (ex.requestURI.path == "/api/auth/me") {
                val meBytes = """{"authenticated":true,"user":{"id":"u-rc","username":"alice","display_name":"Alice","role":"user"}}"""
                    .toByteArray(StandardCharsets.UTF_8)
                ex.responseHeaders.add("Content-Type", "application/json")
                ex.sendResponseHeaders(200, meBytes.size.toLong())
                ex.responseBody.use { it.write(meBytes) }
                return@createContext
            }
            val bytes = nextBody.toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", nextContentType)
            ex.sendResponseHeaders(nextStatus, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        testServer.start()
        val localOrigin = "http://127.0.0.1:${testServer.address.port}"
        try {
            val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
            val store = org.kysecurity.messages.storage.SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val acct = ordinaryAccount(userId = "u-rc", token = "tok-rc-1", sessionId = "sid-rc-1").copy(origin = localOrigin)
            assertTrue(store.saveChecked(acct))
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { acct },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { store.clear() },
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
            )
            assertEquals(AccessState.CLASSIFYING, owner.snapshot.value.access)
            advanceUntilIdle()
            assertEquals(AccessState.ACTIVE, owner.snapshot.value.access)

            val ringApi = org.kysecurity.messages.core.ring.HttpRingApiClient(api)
            val callApi = org.kysecurity.messages.core.calls.HttpCallServerClient(api, localOrigin, "tok-rc-1")

            val cases = listOf(
                Triple(403, "application/json", """{"code":"reauthentication_required","error":"step up"}"""),
                Triple(403, "application/json", """{"code":"no_shared_room","error":"Forbidden"}"""),
                Triple(401, "text/html; charset=utf-8", "<html><body>Captive Portal Login</body></html>"),
                Triple(403, "text/html; charset=utf-8", "<html><body>WAF Blocked</body></html>"),
            )
            for ((status, ct, body) in cases) {
                nextStatus = status
                nextContentType = ct
                nextBody = body

                // Ring claim & decline paths: must NEVER return Unauthorized or pause the session.
                val claim = ringApi.claimWake(localOrigin, "tok-rc-1", "A".repeat(43))
                assertFalse("ring claim must not classify ($status $ct) as Unauthorized", claim is org.kysecurity.messages.core.ring.RingClaimResult.Unauthorized)
                val decline = ringApi.declineRing(localOrigin, "tok-rc-1", "ring-1")
                assertFalse("ring decline must not classify ($status $ct) as Unauthorized", decline is org.kysecurity.messages.core.ring.RingDeclineResult.Unauthorized)

                // Call REST path:
                runCatching { callApi.getCallState("room-1") }

                // Call WebSocket upgrade path:
                val wsRejections = CopyOnWriteArrayList<org.kysecurity.messages.core.keyring.VerifiedAuthRejection>()
                val wsDone = CountDownLatch(1)
                val ws = CallSocket(
                    client = okhttp3.OkHttpClient(),
                    origin = localOrigin,
                    sessionToken = "tok-rc-1",
                    wsPath = "/api/v1/ws",
                    allowLoopbackHttp = true,
                    onStatus = { st -> if (st == org.kysecurity.messages.core.calls.CallSocketStatus.RECONNECTING || st == org.kysecurity.messages.core.calls.CallSocketStatus.REVOKED) wsDone.countDown() },
                    onEvent = {},
                    onAuthRejected = { rej ->
                        wsRejections += rej
                        api.notifyAuthenticatedRejection(localOrigin, "tok-rc-1", rej, "/api/v1/ws")
                    },
                )
                ws.connect()
                assertTrue("WS failure observed for $status $ct", wsDone.await(5, TimeUnit.SECONDS))
                ws.close()
                assertTrue("CallSocket must not reject on $status $ct", wsRejections.isEmpty())

                runCurrent()
                assertEquals("session stays ACTIVE after $status $ct", AccessState.ACTIVE, owner.snapshot.value.access)
                assertFalse(controller.account.value!!.reauthRequired)
            }

            // Simulated restart: saved session on disk is STILL ACTIVE (never paused)!
            val reloaded = (store.loadResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded).account
            assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.ACTIVE, reloaded.sessionState)
            assertFalse(reloaded.reauthRequired)
        } finally {
            testServer.stop(0)
            scope.cancel()
        }
    }

    @Test
    fun failedMoveInPendingLogoutStoreKeepsSignOutInSigningOutUntilMoveSucceeds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val sessionFile = File(tempDir, org.kysecurity.messages.storage.SessionStore.FILENAME)
            val sessionStore = org.kysecurity.messages.storage.SessionStore(
                file = sessionFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            val queueFile = File(tempDir, org.kysecurity.messages.storage.PendingLogoutStore.FILENAME)
            var failMove = true
            val logoutStore = org.kysecurity.messages.storage.PendingLogoutStore(
                file = queueFile,
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
                moveFile = { src, dst ->
                    if (failMove) throw java.io.IOException("move failed")
                    org.kysecurity.messages.core.session.AtomicFileOps.moveReplacing(src, dst)
                },
            )
            logoutHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val queue = org.kysecurity.messages.core.PendingLogoutQueue(
                storage = logoutStore,
                sendLogout = { org.kysecurity.messages.core.LogoutAttemptOutcome.RETRY },
                scope = scope,
                dispatcher = dispatcher,
                backoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            val acct = ordinaryAccount(userId = "u-mv", token = "tok-mv-1", sessionId = "sid-mv-1")
            assertTrue(sessionStore.saveChecked(acct))
            val owner = AccountSessionOwner()
            val controller = SignInController(
                authApi = api,
                loadSession = { acct },
                saveSession = { sessionStore.save(it) },
                saveSessionChecked = { sessionStore.saveChecked(it) },
                clearSession = { sessionStore.clear() },
                clearSessionIfMatches = { sessionStore.clearIfSessionMatches(it) },
                enqueueServerLogout = { o, p, t -> queue.enqueue(o, p, t) },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            runCurrent()

            // Move fails once + server logout 503 -> enqueue returns false and sign-out stays SIGNING_OUT!
            controller.signOut()
            runCurrent()
            assertEquals(AccessState.SIGNING_OUT, owner.snapshot.value.access)
            assertNotNull(controller.account.value)
            assertFalse(queueFile.exists())

            // Move now works -> retryPendingSignOut durably queues the token and finishes SIGNING_OUT -> NONE!
            failMove = false
            controller.retryPendingSignOut()
            runCurrent()
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
            assertNull(controller.account.value)
            assertEquals(
                listOf("tok-mv-1"),
                (logoutStore.loadResult() as org.kysecurity.messages.storage.PendingLogoutLoadResult.Entries).entries.map { it.token },
            )
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aRemovalKnownOnlyInMemoryIsFinishedBeforeTheSameAccountSignsIn() = runTest {
        for (works in listOf(false, true)) {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val old = ordinaryAccount(sessionId = "sid-old")
                val store = org.kysecurity.messages.storage.SessionStore(File(tempDir, "session-kept-$works"), { p, _ -> p }, { s, _ -> s })
                val owner = AccountSessionOwner()
                owner.keepUnrecordedWipe(
                    org.kysecurity.messages.core.session.WipeJournalEntry(
                        sessionId = old.sessionId,
                        origin = old.origin,
                        userId = old.userId,
                        storageNamespace = old.storageNamespace,
                        hostedKeyring = false,
                        stage = org.kysecurity.messages.core.session.WipeStage.INTENDED,
                        reason = "confirmed_revocation",
                        createdAtMs = 1_000L,
                    ),
                )
                val wiped = CopyOnWriteArrayList<String>()
                val controller = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { null },
                    saveSession = { store.save(it) },
                    saveSessionChecked = {
                        assertEquals("deleted before the new session is saved", listOf("sid-old"), wiped.toList())
                        store.saveChecked(it)
                    },
                    clearSession = { store.clear() },
                    clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                    wipeJournal = WipeJournal(File(tempDir, "wipes-kept-$works")),
                    wipeJournalEntryStoresVerified = { e -> wiped += e.sessionId; works },
                    clearWipePersistPending = { true },
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                controller.pairDevice(
                    PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                    deviceName = "Phone",
                )
                runCurrent()

                assertEquals("works: $works", listOf("sid-old"), wiped.toList())
                assertEquals("works: $works", if (works) AccessState.ACTIVE else AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                assertEquals("works: $works", works, owner.unrecordedWipes().isEmpty())
                assertEquals("works: $works", works, store.peekResult() is org.kysecurity.messages.storage.SessionLoadResult.Loaded)
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun aSignOutThatBeginsDuringASignInIsNeverReplacedByTheNewSession() = runTest {
        data class Case(val name: String, val mode: ServerMode, val at: String)
        val cases = listOf(
            Case("during discovery", ServerMode.ORDINARY, at = "discovery"),
            Case("during discovery, hosted", ServerMode.KEYRING, at = "discovery"),
            Case("just before saving", ServerMode.ORDINARY, at = "save"),
            Case("while earlier wipes are finished", ServerMode.ORDINARY, at = "wipes"),
            Case("just before adopting", ServerMode.KEYRING, at = "save"),
        )
        for ((index, case) in cases.withIndex()) {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val loggedOut = CopyOnWriteArrayList<String>()
                logoutHandler = { ex ->
                    loggedOut += ex.requestHeaders.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
                    respondJson(ex, 503, """{"code":"unavailable"}""")
                }
                val old = ordinaryAccount(sessionId = "sid-old")
                val store = org.kysecurity.messages.storage.SessionStore(File(tempDir, "session-$index"), { p, _ -> p }, { s, _ -> s })
                assertTrue(store.saveChecked(old))
                val owner = AccountSessionOwner()
                val adopted = CopyOnWriteArrayList<StoredAccount>()
                var isSigningIn = false
                var shown: String? = null
                var wasShown = false
                lateinit var controller: SignInController
                controller = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { old },
                    saveSession = { store.save(it) },
                    saveSessionChecked = { store.saveChecked(it) },
                    clearSession = { store.clear() },
                    clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                    enqueueServerLogout = { _, _, _ -> false },
                    wipeJournal = WipeJournal(File(tempDir, "wipes-$index")),
                    loadFallbackPendingWipes = {
                        if (isSigningIn && case.at == "wipes") controller.signOut()
                        emptyList()
                    },
                    hosted = object : HostedSessionOwner {
                        override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                        override fun signOut() = Unit
                        override fun adopt(account: StoredAccount) {
                            adopted += account
                        }
                    },
                    onBeforeAccountChange = { _, next ->
                        if (isSigningIn) shown = next?.sessionId
                        wasShown = wasShown || shown != null
                    },
                    mintSessionId = {
                        if (isSigningIn && case.at == "save") controller.signOut()
                        "sid-new"
                    },
                    advertisesKeyring = { _, _ ->
                        if (isSigningIn && case.at == "discovery") controller.signOut()
                        if (isSigningIn) case.mode else ServerMode.ORDINARY
                    },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                runCurrent()
                assertEquals(case.name, AccessState.ACTIVE, owner.snapshot.value.access)

                isSigningIn = true
                controller.pairDevice(
                    PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                    deviceName = "Phone",
                )
                runCurrent()

                assertEquals(case.name, AccessState.SIGNING_OUT, owner.snapshot.value.access)
                assertEquals(case.name, "sid-old", owner.snapshot.value.sessionId)
                assertEquals(case.name, "sid-old", controller.account.value?.sessionId)
                val saved = (store.peekResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded).account
                assertEquals(case.name, "sid-old", saved.sessionId)
                assertEquals(
                    case.name,
                    org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT,
                    saved.sessionState,
                )
                assertTrue("${case.name}: nothing adopted", adopted.isEmpty())
                assertNull("${case.name}: the refused account is not left on screen", shown)
                assertFalse("${case.name}: shown at all", wasShown)
                assertTrue("${case.name}: the new session is ended: $loggedOut", "tok-new" in loggedOut)
                assertEquals(case.name, SignInController.SIGN_OUT_PENDING_REASON, controller.error.value)

                // The sign-out goes on by itself and ends once the server answers.
                logoutHandler = null
                testScheduler.advanceTimeBy(60_001)
                runCurrent()
                assertEquals(case.name, AccessState.NONE, owner.snapshot.value.access)
                assertEquals(case.name, org.kysecurity.messages.storage.SessionLoadResult.Empty, store.peekResult())
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun aSignInThatCannotBeSavedChangesNothingForTheAccountStillHeld() = runTest {
        for (mode in listOf(ServerMode.ORDINARY, ServerMode.KEYRING)) for (access in listOf(AccessState.ACTIVE, AccessState.PAUSED, AccessState.NONE)) {
            val name = "$mode, $access"
            val isHeld = access != AccessState.NONE
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val loggedOut = CopyOnWriteArrayList<String>()
                logoutHandler = { ex ->
                    loggedOut += ex.requestHeaders.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
                    respondJson(ex, 200, "{}")
                }
                val old = ordinaryAccount(sessionId = "sid-old").takeIf { isHeld }
                var isFull = false
                val file = File(tempDir, "full-$mode-$access")
                val store = org.kysecurity.messages.storage.SessionStore(
                    file,
                    { p, _ -> if (isFull) throw java.io.IOException("No space left") else p },
                    { s, _ -> s },
                )
                if (old != null) assertTrue(store.saveChecked(old))
                val owner = AccountSessionOwner()
                val changes = CopyOnWriteArrayList<String?>()
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                val controller = SignInController(
                    authApi = api,
                    loadSession = { old },
                    saveSession = { store.save(it) },
                    saveSessionChecked = { store.saveChecked(it) },
                    clearSession = { store.clear() },
                    clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                    enqueueServerLogout = { _, _, _ -> false },
                    hosted = object : HostedSessionOwner {
                        override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                        override fun signOut() = Unit
                        override fun adopt(account: StoredAccount) = Unit
                        override fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit) {
                            assertTrue(canCommit())
                            assertFalse(store.saveChecked(account))
                            onRefused(org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle.SESSION_NOT_SAVED_REASON)
                        }
                    },
                    onBeforeAccountChange = { _, next -> if (isFull) changes += next?.sessionId },
                    advertisesKeyring = { _, _ -> if (isFull) mode else ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                runCurrent()
                var checks = 0
                if (access == AccessState.PAUSED) {
                    // Its second check got no answer and is waiting for the next try.
                    suiteAppsHandler = { ex -> checks++; respondJson(ex, 503, """{"code":"unavailable"}""") }
                    roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
                    assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
                    runCurrent()
                    assertEquals(name, 1, checks)
                }
                val before = if (isHeld) file.readBytes() else null
                val epoch = owner.snapshot.value.accessEpoch

                isFull = true
                controller.pairDevice(
                    PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
                    deviceName = "Phone",
                )
                runCurrent()

                assertEquals(name, org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle.SESSION_NOT_SAVED_REASON, controller.error.value)
                assertEquals("$name: the new session is ended", listOf("tok-new"), loggedOut.toList())
                assertTrue("$name: its drafts stay: $changes", changes.isEmpty())
                assertEquals(name, old?.sessionId, controller.account.value?.sessionId)
                assertEquals(name, old?.sessionId, owner.snapshot.value.sessionId)
                assertEquals(name, access, owner.snapshot.value.access)
                if (before != null) assertTrue(name, before.contentEquals(file.readBytes())) else assertFalse(name, file.exists())
                val reopened = access == AccessState.ACTIVE && mode == ServerMode.KEYRING
                assertEquals("$name: its engine opens again", epoch + if (reopened) 1 else 0, owner.snapshot.value.accessEpoch)
                if (access == AccessState.PAUSED) {
                    testScheduler.advanceTimeBy(60_001)
                    runCurrent()
                    assertEquals("$name: its check goes on", 2, checks)
                }
            } finally {
                logoutHandler = null
                suiteAppsHandler = null
                roomsHandler = null
                scope.cancel()
            }
        }
    }

    /** A controller whose sign-ins this server answers, and what became of each session it got. */
    private inner class NewSessions(scope: CoroutineScope, name: String) {
        val loggedOut = CopyOnWriteArrayList<String>()
        val queued = CopyOnWriteArrayList<String>()
        val owner = AccountSessionOwner()
        val journal = WipeJournal(File(tempDir, "wipes-$name"))
        var saved: StoredAccount? = null
        var serverEnds = true
        var mode: () -> ServerMode = { ServerMode.ORDINARY }
        var beforeAdopt: () -> Unit = {}
        var beforeAccountChange: () -> Unit = {}
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { null },
            saveSession = { saved = it },
            clearSession = { saved = null },
            enqueueServerLogout = { _, _, token -> queued += token; true },
            wipeJournal = journal,
            wipeJournalEntryStoresVerified = { false },
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) = beforeAdopt()
            },
            onBeforeAccountChange = { _, _ -> beforeAccountChange() },
            advertisesKeyring = { _, _ -> mode() },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
            sessionOwner = owner,
        )

        init {
            logoutHandler = { ex ->
                loggedOut += ex.requestHeaders.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
                if (serverEnds) respondJson(ex, 200, "{}") else respondJson(ex, 503, """{"code":"unavailable"}""")
            }
        }

        fun pairing(secret: String = "0123456789abcdef0123456789abcdef0123456789abcdef") = PairPayload(origin = origin, secret = secret)

        fun signIn(way: String) = when (way) {
            "password" -> controller.signInWithPassword(origin, "alice", "secret".toCharArray())
            "second factor" -> {
                controller.signInWithPassword(origin, "needs-code", "secret".toCharArray())
                controller.submitMfa("123456", isRecoveryCode = false)
            }
            else -> controller.pairDevice(pairing(), deviceName = "Phone")
        }
    }

    private var signInUser = """{"id":"u-1","username":"alice"}"""

    private fun servePasswordSignIn() {
        server.createContext("/api/settings") { ex -> respondJson(ex, 200, """{"sign_in_mode":"password"}""") }
        val answer = { ex: com.sun.net.httpserver.HttpExchange ->
            ex.responseHeaders.add("Set-Cookie", "ky_session=tok-new; Path=/; HttpOnly")
            respondJson(ex, 200, """{"authenticated":true,"user":$signInUser}""")
        }
        server.createContext("/api/auth/login") { ex ->
            if ("needs-code" in ex.requestBody.readBytes().decodeToString()) {
                respondJson(ex, 200, """{"mfa_required":true,"mfa_token":"mfa-1","methods":["totp"]}""")
            } else {
                answer(ex)
            }
        }
        server.createContext("/api/auth/mfa/totp") { ex -> answer(ex) }
    }

    private fun withNewSessions(name: String, block: NewSessions.() -> Unit) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        try {
            NewSessions(scope, name).block()
        } finally {
            logoutHandler = null
            meHandler = null
            pairVerifyHandler = null
            scope.cancel()
        }
    }

    @Test
    fun everyNewSessionThatIsNotSavedIsEndedOrQueuedOnce() {
        servePasswordSignIn()
        for (way in listOf("password", "second factor", "pairing")) {
            for (fault in listOf("cleanup", "discovery", "denied", "adoption")) for (serverEnds in listOf(true, false)) {
                val name = "$way, $fault, server ends it: $serverEnds"
                withNewSessions(name.filter { it.isLetter() }) {
                    this.serverEnds = serverEnds
                    when (fault) {
                        "cleanup" -> {
                            val left = org.kysecurity.messages.core.session.WipeJournalEntry(
                                sessionId = "sid-before",
                                origin = origin,
                                userId = "u-1",
                                storageNamespace = "",
                                hostedKeyring = false,
                                stage = org.kysecurity.messages.core.session.WipeStage.INTENDED,
                                reason = "test",
                                createdAtMs = 1L,
                            )
                            assertTrue(journal.recordIntended(left))
                            assertTrue(journal.promoteToCommitted("sid-before"))
                        }
                        "discovery" -> mode = { throw IllegalStateException("broken") }
                        "denied" -> mode = { ServerMode.DENIED }
                        "adoption" -> {
                            mode = { ServerMode.KEYRING }
                            beforeAdopt = { throw IllegalStateException("broken") }
                        }
                    }
                    signIn(way)
                    assertNull(name, saved)
                    assertNull(name, controller.account.value)
                    assertNotNull(name, controller.error.value)
                    assertEquals(name, listOf("tok-new"), loggedOut.toList())
                    assertEquals(name, if (serverEnds) emptyList() else listOf("tok-new"), queued.toList())
                    if (fault == "cleanup") assertEquals(name, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                }
            }
            withNewSessions("saved$way") {
                signIn(way)
                assertEquals(way, "tok-new", saved?.sessionToken)
                controller.retire()
                assertTrue("$way: a saved session is never ended", loggedOut.isEmpty() && queued.isEmpty())
            }
            withNewSessions("savedthenfailed$way") {
                beforeAccountChange = { throw IllegalStateException("broken") }
                signIn(way)
                beforeAccountChange = {}
                assertEquals(way, "tok-new", saved?.sessionToken)
                assertNotNull(way, controller.error.value)
                controller.retire()
                assertTrue("$way: saved, so not ended by a later error", loggedOut.isEmpty() && queued.isEmpty())
            }
        }
    }

    @Test
    fun aSessionInAnAnswerTheAppCannotUseIsEnded() {
        servePasswordSignIn()
        signInUser = """{"id":"","username":""}"""
        for (way in listOf("password", "second factor")) {
            withNewSessions("unusable$way") {
                signIn(way)
                assertNull(saved)
                assertNotNull(controller.error.value)
                assertEquals(way, listOf("tok-new"), loggedOut.toList())
            }
        }
    }

    @Test
    fun aPairingKeptForARetryIsEndedOnceNobodyCanRetryIt() {
        servePasswordSignIn()
        val ways = mapOf<String, NewSessions.() -> Unit>(
            "retire" to { controller.retire() },
            "sign-out" to { controller.signOut() },
            "demo" to { controller.enterDemo() },
            "another code" to {
                pairVerifyHandler = { ex -> respondJson(ex, 400, """{"error":"used"}""") }
                controller.pairDevice(pairing("fedcba9876543210fedcba9876543210fedcba9876543210"), deviceName = "Phone")
            },
            "browser sign-in" to { controller.publishHostedAccount(ordinaryAccount(token = "tok-b", sessionId = "sid-b").copy(hostedKeyring = true)) },
            "password sign-in" to {
                server.removeContext("/api/auth/login")
                server.createContext("/api/auth/login") { ex ->
                    ex.responseHeaders.add("Set-Cookie", "ky_session=tok-pw; Path=/; HttpOnly")
                    respondJson(ex, 200, """{"authenticated":true,"user":$signInUser}""")
                }
                controller.signInWithPassword(origin, "alice", "secret".toCharArray())
                assertEquals("tok-pw", saved?.sessionToken)
            },
        )
        for ((way, end) in ways) {
            withNewSessions("kept${way.filter { it.isLetter() }}") {
                meHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
                signIn("pairing")
                assertNotNull(way, controller.error.value)
                assertTrue("$way: kept for a retry", loggedOut.isEmpty() && queued.isEmpty())
                end()
                assertEquals(way, listOf("tok-new"), loggedOut + queued)
            }
        }
        withNewSessions("replacedmeanwhile") {
            meHandler = { ex ->
                controller.retire()
                respondJson(ex, 503, """{"code":"unavailable"}""")
            }
            signIn("pairing")
            assertEquals("nothing is kept by a controller that was replaced", listOf("tok-new"), loggedOut + queued)
        }
        // The retry with the same code uses it, and it is the saved session from then on.
        withNewSessions("retried") {
            meHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
            signIn("pairing")
            meHandler = null
            signIn("pairing")
            assertEquals("tok-new", saved?.sessionToken)
            controller.retire()
            assertTrue(loggedOut.isEmpty() && queued.isEmpty())
        }
    }

    @Test
    fun aRefusedAdoptionEndsTheNewSessionAlsoAfterItsControllerWasReplaced() {
        for (retiredFirst in listOf(false, true)) {
            val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
            try {
                val loggedOut = CopyOnWriteArrayList<String>()
                logoutHandler = { ex ->
                    loggedOut += ex.requestHeaders.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
                    respondJson(ex, 200, "{}")
                }
                val queued = CopyOnWriteArrayList<String>()
                var refuse: ((String?) -> Unit)? = null
                val owner = AccountSessionOwner()
                val controller = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { null },
                    saveSession = { throw AssertionError("saved") },
                    clearSession = {},
                    enqueueServerLogout = { _, _, token -> queued += token; true },
                    hosted = object : HostedSessionOwner {
                        override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                        override fun signOut() = Unit
                        override fun adopt(account: StoredAccount) = Unit
                        override fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit) {
                            refuse = onRefused
                        }
                    },
                    advertisesKeyring = { _, _ -> ServerMode.KEYRING },
                    ioDispatcher = Dispatchers.Unconfined,
                    scope = scope,
                    sessionOwner = owner,
                )
                controller.pairDevice(PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"), deviceName = "Phone")
                assertTrue("still with the hosted lifecycle", loggedOut.isEmpty() && queued.isEmpty())
                if (retiredFirst) controller.retire()
                val before = owner.snapshot.value
                refuse!!(if (retiredFirst) null else "not cleaned up")
                assertEquals(if (retiredFirst) emptyList() else listOf("tok-new"), loggedOut.toList())
                assertEquals(if (retiredFirst) listOf("tok-new") else emptyList(), queued.toList())
                assertEquals(if (retiredFirst) null else "not cleaned up", controller.error.value)
                assertEquals(before, owner.snapshot.value)
            } finally {
                logoutHandler = null
                scope.cancel()
            }
        }
    }

    /** An ordinary session whose server wants keyring sign-in now, with the real lifecycle and a storage that can be full. */
    private inner class HandOver(name: String, val afterPause: Boolean, dispatcher: kotlinx.coroutines.CoroutineDispatcher, val scope: CoroutineScope) {
        val file = File(tempDir, "hand-over-$name")
        var isFull = false
        var fillsUp = true
        var isSigningIn = false
        var mode = if (afterPause) ServerMode.ORDINARY else ServerMode.KEYRING
        var saves = 0
        var engineCloses = 0
        val changes = mutableListOf<String?>()
        val store = org.kysecurity.messages.storage.SessionStore(
            file,
            { p, _ -> if (isFull) throw java.io.IOException("No space left") else p },
            { s, _ -> s },
        )
        val old = ordinaryAccount(sessionId = "sid-old").also { assertTrue(store.saveChecked(it)) }
        val owner = AccountSessionOwner()
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        private val port = org.kysecurity.messages.core.keyring.lifecycle.FakeApp()
        val lifecycle: KeyringLifecycle = KeyringLifecycle(
            server = org.kysecurity.messages.core.keyring.lifecycle.FakeServer(),
            vault = org.kysecurity.messages.core.keyring.lifecycle.FakeVault(),
            app = object : org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort by port {
                override fun <T> withPersistenceLock(block: () -> T): T = synchronized(owner.persistenceLock) { block() }
                override fun persistSession(session: org.kysecurity.messages.core.keyring.lifecycle.HostedSession) {
                    store.save(session.toStoredAccount())
                    saves++
                    controller.publishHostedAccount(session.toStoredAccount())
                }
            },
            restored = null,
            scope = scope,
            actorDispatcher = dispatcher,
            workDispatcher = dispatcher,
            callbackHosts = setOf("chat.example.test"),
            clock = { Fx.at(Fx.START_MS) },
        )
        val controller: SignInController = SignInController(
            authApi = api,
            loadSession = { old },
            saveSession = { store.save(it) },
            saveSessionChecked = { store.saveChecked(it) },
            clearSession = { store.clear() },
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            enqueueServerLogout = { _, _, _ -> true },
            onOrdinaryPaused = { engineCloses++ },
            onBeforeAccountChange = { previous, next -> if (previous != null) changes += next?.sessionId },
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                override fun signOut() = lifecycle.signOut()
                override fun canTakeOver() = !isSigningIn
                override fun adopt(account: StoredAccount) = lifecycle.adoptSession(account.toHostedSession())
                override fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit) {
                    if (!canCommit()) return onRefused(null)
                    lifecycle.adoptSession(account.toHostedSession(), onRefused, canCommit)
                }
            },
            advertisesKeyring = { _, _ ->
                // The storage fills up just before the first hand-over.
                if (mode == ServerMode.KEYRING && fillsUp) isFull = true.also { fillsUp = false }
                mode
            },
            ioDispatcher = dispatcher,
            scope = scope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(10_000L, 60_000L),
            jitterFactor = { 1.0 },
        )

        fun saved() = (store.peekResult() as org.kysecurity.messages.storage.SessionLoadResult.Loaded).account
        fun isRefused() = controller.handOverRefusal.value?.appliesTo(owner.snapshot.value) == true
    }

    private fun handOverRefused(name: String, afterPause: Boolean, then: HandOver.(kotlinx.coroutines.test.TestCoroutineScheduler) -> Unit) = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            suiteAppsHandler = { ex -> respondJson(ex, 200, """{"apps":[]}""") }
            roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
            with(HandOver("$name-$afterPause", afterPause, dispatcher, scope)) {
                runCurrent()
                if (afterPause) {
                    // The pause is on disk; its second check is valid, but the server wants keyring sign-in by then.
                    assertEquals(AccessState.ACTIVE, owner.snapshot.value.access)
                    mode = ServerMode.KEYRING
                    assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
                    runCurrent()
                    assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
                }
                assertTrue("$name: the hand-over was tried", isFull)
                assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, controller.handOverRefusal.value?.reason)
                assertTrue(isRefused())
                assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, (lifecycle.state.value as KeyringUiState.Locked).reason)
                assertTrue("the ordinary engine is closed", engineCloses > 0)
                assertTrue("nothing changed hands: $changes", changes.isEmpty())
                assertFalse(controller.account.value!!.hostedKeyring)
                assertFalse("the session on disk stays", saved().hostedKeyring)
                assertEquals("sid-old", saved().sessionId)
                assertEquals(afterPause, saved().pendingRevocationEndpoint != null)
                then(testScheduler)
            }
        } finally {
            suiteAppsHandler = null
            roomsHandler = null
            scope.cancel()
        }
    }

    private fun HandOver.assertHandedOverOnce(scheduler: kotlinx.coroutines.test.TestCoroutineScheduler) {
        scheduler.advanceTimeBy(300_000)
        scheduler.runCurrent()
        assertEquals("handed over once", 1, saves)
        assertEquals("told once", listOf<String?>("sid-old"), changes)
        assertTrue(saved().hostedKeyring)
        assertTrue(controller.account.value!!.hostedKeyring)
        assertFalse(isRefused())
    }

    @Test
    fun aHandOverThatCannotBeSavedSaysWhyAndWorksWhenTheAppComesBack() {
        for (afterPause in listOf(false, true)) {
            handOverRefused("comes-back", afterPause) { scheduler ->
                isFull = false
                // The app comes back and "Try again" is tapped before either has an answer.
                controller.validateRestoredSession()
                controller.validateRestoredSession()
                scheduler.runCurrent()
                assertEquals(1, saves)
                assertHandedOverOnce(scheduler)
            }
        }
    }

    @Test
    fun aHandOverThatCannotBeSavedIsTriedAgainByItself() {
        for (afterPause in listOf(false, true)) {
            handOverRefused("by-itself", afterPause) { scheduler ->
                scheduler.advanceTimeBy(10_001)
                scheduler.runCurrent()
                assertTrue("still full", isRefused())
                isFull = false
                scheduler.advanceTimeBy(59_000)
                scheduler.runCurrent()
                assertEquals("the second wait is longer", 0, saves)
                scheduler.advanceTimeBy(1_001)
                scheduler.runCurrent()
                assertEquals(1, saves)
                assertHandedOverOnce(scheduler)
            }
        }
    }

    @Test
    fun aHandOverIsNotTriedAgainAfterASignOut() {
        for (afterPause in listOf(false, true)) {
            handOverRefused("signed-out", afterPause) { scheduler ->
                isFull = false
                controller.signOut()
                scheduler.runCurrent()
                controller.validateRestoredSession()
                scheduler.advanceTimeBy(300_000)
                scheduler.runCurrent()
                assertEquals(0, saves)
                assertFalse(isRefused())
                assertEquals(AccessState.NONE, owner.snapshot.value.access)
                assertEquals(org.kysecurity.messages.storage.SessionLoadResult.Empty, store.peekResult())
            }
        }
    }

    @Test
    fun aPauseBetweenTwoTriesIsSettledBeforeTheHandOver() {
        handOverRefused("paused-between", afterPause = false) { scheduler ->
            isFull = false
            suiteAppsHandler = { ex -> respondJson(ex, 503, """{"code":"unavailable"}""") }
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1").first)
            scheduler.advanceTimeBy(5_000)
            scheduler.runCurrent()
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertFalse(isRefused())
            scheduler.advanceTimeBy(65_000)
            scheduler.runCurrent()
            assertEquals("the pause is not settled", 0, saves)
            assertEquals("/api/v1/rooms", saved().pendingRevocationEndpoint)
            suiteAppsHandler = null
            scheduler.advanceTimeBy(60_000)
            scheduler.runCurrent()
            assertHandedOverOnce(scheduler)
        }
    }

    @Test
    fun aHandOverWaitsWhileThePersonSignsIn() {
        handOverRefused("signing-in", afterPause = false) { scheduler ->
            isFull = false
            isSigningIn = true
            controller.validateRestoredSession()
            scheduler.advanceTimeBy(300_000)
            scheduler.runCurrent()
            assertEquals("the sign-in is not disturbed", 0, saves)
            assertTrue("the reason stays", isRefused())
            isSigningIn = false
            scheduler.advanceTimeBy(60_001)
            scheduler.runCurrent()
            assertHandedOverOnce(scheduler)
        }
    }

    /** The key storage failed at the start, for a moment or for good. */
    private inner class UnopenedSession(name: String, val scope: CoroutineScope, val dispatcher: kotlinx.coroutines.CoroutineDispatcher) {
        val dir = File(tempDir, name).apply { mkdirs() }
        val file = File(dir, "session")
        var keyFails = false
        val store = org.kysecurity.messages.storage.SessionStore(
            file,
            { p, _ -> p },
            { s, _ -> if (keyFails) throw java.security.ProviderException("Keystore is busy") else s },
        )
        val journal = WipeJournal(File(dir, "wipes"))
        val owner = AccountSessionOwner()
        val old = ordinaryAccount(sessionId = "sid-old")
        val queued = CopyOnWriteArrayList<String>()
        val adopted = CopyOnWriteArrayList<StoredAccount>()
        var restored: StoredAccount? = null
        var mode = ServerMode.ORDINARY
        var usable: (StoredAccount) -> StoredAccount? = { it }
        var beforeChange: () -> Unit = {}

        init {
            assertTrue(store.saveChecked(old))
        }

        val before: ByteArray = file.readBytes()

        fun start() = org.kysecurity.messages.core.session.StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = owner,
            wipeJournal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = { true },
            inspectStoredSession = { org.kysecurity.messages.core.session.StoredSessionCheck.Unreadable },
            loadSessionResult = { store.loadResult() },
            restorableForBuild = usable,
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
            finishRemoval = removal::finish,
        )

        val messages = File(dir, "messages").apply { writeText("sealed") }
        var stuck = false
        var recordFails = false
        val removal = org.kysecurity.messages.core.session.LocalRemoval(
            marker = File(dir, "remove"),
            eraseVerified = {
                assertTrue("recorded before anything is deleted", File(dir, "remove").exists())
                file.delete()
                File(dir, "wipes").delete()
                !stuck && messages.delete()
            },
            write = { !recordFails && it.createNewFile() },
        )

        fun retry(paused: Boolean = false) = org.kysecurity.messages.core.session.StartupSessionLoader.retryRecovery(
            sessionOwner = owner,
            wipeJournal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = { true },
            inspectStoredSession = { org.kysecurity.messages.core.session.StoredSessionCheck.Unreadable },
            loadSessionResult = { store.loadResult() },
            restorableForBuild = usable,
            isPausePersistPending = { paused },
            isSigningOutPersistPending = { false },
            finishRemoval = removal::finish,
            onSignedOut = {},
            onRestored = { restored = it },
        )

        fun remove() = org.kysecurity.messages.core.session.StartupSessionLoader.removeEverything(owner, removal::record) { retry() }

        fun signInAgain() = org.kysecurity.messages.core.session.StartupSessionLoader.recoverForSignIn(
            sessionOwner = owner,
            wipeJournal = journal,
            setSessionAside = { store.setAsideCorrupt() != null },
            onSignedOut = {},
        ) { paused -> retry(paused) }

        fun controller() = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { null },
            saveSession = { store.save(it) },
            saveSessionChecked = { store.saveChecked(it) },
            clearSession = { store.clear() },
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            enqueueServerLogout = { _, _, token -> queued += token; true },
            wipeJournal = journal,
            hosted = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adopted += account
                }
            },
            onBeforeAccountChange = { _, _ -> beforeChange() },
            advertisesKeyring = { _, _ -> mode },
            ioDispatcher = dispatcher,
            scope = scope,
            sessionOwner = owner,
        )

        fun signIn(controller: SignInController) = controller.pairDevice(
            PairPayload(origin = origin, secret = "0123456789abcdef0123456789abcdef0123456789abcdef"),
            deviceName = "Phone",
        )

        fun savedSessionId() =
            (store.peekResult() as? org.kysecurity.messages.storage.SessionLoadResult.Loaded)?.account?.sessionId
    }

    @Test
    fun noSignInReplacesASessionThatThisStartCouldNotOpen() = runTest {
        for (mode in listOf(ServerMode.ORDINARY, ServerMode.KEYRING)) {
            for (logoutWorks in listOf(true, false)) {
                val case = "$mode, logout works: $logoutWorks"
                val dispatcher = StandardTestDispatcher(testScheduler)
                val scope = CoroutineScope(dispatcher + SupervisorJob())
                try {
                    val loggedOut = CopyOnWriteArrayList<String>()
                    logoutHandler = { ex ->
                        loggedOut += ex.requestHeaders.getFirst("Authorization").orEmpty().removePrefix("Bearer ")
                        respondJson(ex, if (logoutWorks) 200 else 503, """{"ok":true}""")
                    }
                    val env = UnopenedSession("unopened-$mode-$logoutWorks", scope, dispatcher)
                    env.mode = mode
                    env.keyFails = true
                    env.start()
                    val controller = env.controller()

                    env.keyFails = false // it works again, but nobody opened the session yet
                    env.signIn(controller)
                    runCurrent()
                    val reason = org.kysecurity.messages.core.session.StartupSessionLoader.SESSION_UNREADABLE_REASON
                    assertEquals(case, reason, controller.error.value)
                    assertTrue("$case: the new session is ended: $loggedOut", "tok-new" in loggedOut)
                    assertEquals("$case: now or later", !logoutWorks, "tok-new" in env.queued)
                    assertTrue(case, env.adopted.isEmpty())
                    controller.signOut()
                    controller.enterDemo()
                    controller.publishHostedAccount(null)
                    runCurrent()
                    assertNull(case, controller.account.value)
                    assertEquals(case, AccessState.STORAGE_ERROR, env.owner.snapshot.value.access)
                    assertTrue(case, env.before.contentEquals(env.file.readBytes()))

                    env.signInAgain()
                    assertEquals("$case: the first account is back", "sid-old", env.restored?.sessionId)
                    assertTrue(case, env.before.contentEquals(env.file.readBytes()))
                    assertNull("$case: and nothing blocks any more", env.owner.newSessionRefusal())
                } finally {
                    logoutHandler = null
                    scope.cancel()
                }
            }
        }
    }

    @Test
    fun aSignOutThatBeginsMeanwhileIsNotTakenForNoAccount() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob())
        val env = UnopenedSession("begins-meanwhile", scope, StandardTestDispatcher(testScheduler))
        env.beforeChange = { env.owner.recordPendingSignOut(env.old.sessionId, env.old) }
        env.controller().signOut()
        assertTrue(env.before.contentEquals(env.file.readBytes()))
        assertTrue(env.owner.isSignOutPending("sid-old"))
        scope.cancel()
    }

    @Test
    fun signingInAgainSetsASessionAsideThatStillDoesNotOpen() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val env = UnopenedSession("still-unopened", scope, dispatcher)
            env.keyFails = true
            env.start()
            val controller = env.controller()
            env.signInAgain()
            assertEquals(AccessState.NONE, env.owner.snapshot.value.access)
            assertNull(env.restored)
            val aside = env.dir.listFiles().orEmpty().filter { it.name.startsWith("session.") }
            assertEquals("kept, not deleted", 1, aside.count { env.before.contentEquals(it.readBytes()) })

            env.signIn(controller)
            runCurrent()
            env.keyFails = false
            assertEquals("tok-new", controller.account.value?.sessionToken)
            assertEquals(controller.account.value?.sessionId, env.savedSessionId())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aRemovalIsRecordedFirstAndGoesOnUntilNothingIsLeft() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val env = UnopenedSession("removed", scope, dispatcher)
            env.keyFails = true
            env.start()
            val controller = env.controller()
            env.recordFails = true
            env.remove()
            assertArrayEquals("not recorded, so nothing is deleted", env.before, env.file.readBytes())
            assertTrue(env.messages.exists())
            assertEquals(
                org.kysecurity.messages.core.session.StartupSessionLoader.REMOVAL_NOT_SAVED_REASON,
                env.owner.snapshot.value.storageErrorReason,
            )

            env.recordFails = false
            env.stuck = true
            env.remove()
            val unfinished = org.kysecurity.messages.core.session.StartupSessionLoader.REMOVAL_UNFINISHED_REASON
            assertEquals(unfinished, env.owner.snapshot.value.storageErrorReason)
            assertEquals(unfinished, env.owner.newSessionRefusal())
            env.signIn(controller)
            runCurrent()
            assertNull("no sign-in while it is unfinished", controller.account.value)
            assertFalse(env.file.exists())

            // The next start finds the session file gone, but not that all is done.
            env.owner.savedSessionUnread = false
            env.start()
            assertEquals(unfinished, env.owner.newSessionRefusal())
            env.stuck = false
            env.retry()
            assertEquals(AccessState.NONE, env.owner.snapshot.value.access)
            assertFalse(env.messages.exists())
            assertFalse(env.removal.recorded)
            env.keyFails = false
            env.signIn(controller)
            runCurrent()
            assertEquals("tok-new", controller.account.value?.sessionToken)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aRemovalDeletesNothingIfTheSessionOpensOrIsSigningOut() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob())
        val opens = UnopenedSession("opens-after-all", scope, StandardTestDispatcher(testScheduler))
        opens.keyFails = true
        opens.start()
        opens.keyFails = false
        opens.remove()
        assertEquals("sid-old", opens.restored?.sessionId)
        assertTrue(opens.messages.exists())
        assertFalse(opens.removal.recorded)

        val leaving = UnopenedSession("signing-out", scope, StandardTestDispatcher(testScheduler))
        leaving.keyFails = true
        leaving.start()
        leaving.owner.recordPendingSignOut("sid-old", leaving.old)
        leaving.remove()
        assertTrue(leaving.messages.exists())
        assertFalse(leaving.removal.recorded)
        scope.cancel()
    }

    @Test
    fun aRemovalAlsoTakesADamagedListOfRemovals() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob())
        val env = UnopenedSession("removed-damaged-list", scope, StandardTestDispatcher(testScheduler))
        File(env.dir, "wipes").writeText("damaged")
        env.start()
        env.remove()
        assertEquals(AccessState.NONE, env.owner.snapshot.value.access)
        assertFalse(env.messages.exists())
        assertFalse(env.file.exists())
        assertNull(env.owner.newSessionRefusal())
        scope.cancel()
    }

    @Test
    fun aSessionComesBackOnlyPausedIfTheListOfRemovalsIsDamaged() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob())
        val env = UnopenedSession("damaged-list", scope, StandardTestDispatcher(testScheduler))
        File(env.dir, "wipes").writeText("damaged")
        env.start()
        assertTrue("the session was not even looked at", env.owner.newSessionRefusal() != null)
        env.signInAgain()
        assertEquals("sid-old", env.restored?.sessionId)
        assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.PAUSED, env.restored?.sessionState)
        assertNull(env.owner.newSessionRefusal())
        scope.cancel()
    }

    @Test
    fun aSessionForAnotherBuildLeavesTheChoiceToThePerson() = runTest {
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob())
        val env = UnopenedSession("other-build", scope, StandardTestDispatcher(testScheduler))
        env.usable = { null }
        env.start()
        env.owner.publishStorageError("another environment")
        env.signInAgain()
        assertNull(env.restored)
        assertEquals(AccessState.NONE, env.owner.snapshot.value.access)
        scope.cancel()
    }

    @Test
    fun aRevocationStillToBeConfirmedComesBeforeTheChangeToKeyring() = runTest {
        for (revoked in listOf(true, false)) {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            val store = org.kysecurity.messages.storage.SessionStore(
                file = File(tempDir, "marker-$revoked.sealed"),
                sealBytes = { p, _ -> p },
                openBytes = { s, _ -> s },
            )
            assertTrue(store.saveChecked(ordinaryAccount(reauthRequired = true).copy(pendingRevocationEndpoint = "/api/auth/me")))
            val asked = AtomicInteger(0)
            suiteAppsHandler = { ex -> asked.incrementAndGet(); respondJson(ex, 503, """{"code":"unavailable","error":"unavailable"}""") }
            val adopted = CopyOnWriteArrayList<StoredAccount>()
            val wiped = AtomicInteger(0)
            val hostedOwner = object : HostedSessionOwner {
                override fun onRejection(rejection: org.kysecurity.messages.core.AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adopted += account
                }
            }
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { store.load() },
                saveSession = { store.save(it) },
                saveSessionChecked = { store.saveChecked(it) },
                clearSession = { store.clear() },
                clearSessionIfMatches = { store.clearIfSessionMatches(it) },
                hosted = hostedOwner,
                wipeOrdinaryLocalStoresVerified = { wiped.incrementAndGet(); true },
                advertisesKeyring = { _, _ -> ServerMode.KEYRING },
                ioDispatcher = dispatcher,
                scope = scope,
                confirmationBackoffMs = listOf(1_000L),
                jitterFactor = { 1.0 },
            )
            try {
                runCurrent()
                advanceTimeBy(2_500L)
                runCurrent()
                assertTrue("the second endpoint is asked again and again", asked.get() >= 2)
                // Another check meanwhile changes nothing either.
                controller.validateRestoredSession()
                runCurrent()
                assertTrue(adopted.isEmpty())
                assertEquals("/api/auth/me", store.load()?.pendingRevocationEndpoint)
                assertEquals(org.kysecurity.messages.core.keyring.SavedSessionState.PAUSED, store.load()?.sessionState)
                assertEquals(0, wiped.get())

                suiteAppsHandler = if (revoked) {
                    { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"Session revoked"}""") }
                } else {
                    null
                }
                advanceUntilIdle()
                if (revoked) {
                    assertTrue(adopted.isEmpty())
                    assertEquals(1, wiped.get())
                    assertNull(store.load())
                } else {
                    assertEquals(1, adopted.size)
                    assertEquals(0, wiped.get())
                    assertTrue("only the hosted side ends the pause", adopted.single().reauthRequired)
                    assertEquals("/api/auth/me", adopted.single().pendingRevocationEndpoint)
                }
            } finally {
                scope.cancel()
                suiteAppsHandler = null
            }
        }
    }

    @Test
    fun aRefusalThatComesWhileAPauseEndsIsAskedAboutToo() = runTest {
        // The answer that ends a pause stops the checks of that pause, but not those of a new one.
        for (marker in listOf("/api/auth/me", null)) {
            val name = "marker: $marker"
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            var saved: StoredAccount? = ordinaryAccount(reauthRequired = true).copy(pendingRevocationEndpoint = marker)
            val wiped = AtomicInteger(0)
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val controller = SignInController(
                authApi = api,
                loadSession = { saved },
                saveSession = { saved = it },
                saveSessionChecked = { saved = it; true },
                clearSession = { saved = null },
                clearSessionIfMatches = { saved = null; true },
                wipeOrdinaryLocalStoresVerified = { wiped.incrementAndGet(); true },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                confirmationBackoffMs = listOf(1_000L),
                jitterFactor = { 1.0 },
            )
            // In the very step that opens the session again, another request is refused.
            var refusals = 0
            val watch = launch(Dispatchers.Unconfined) {
                controller.account.collect { account ->
                    if (account?.reauthRequired == false && refusals++ == 0) {
                        suiteAppsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
                        roomsHandler = { ex -> respondJson(ex, 401, """{"code":"session_revoked","error":"revoked"}""") }
                        api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-1")
                    }
                }
            }
            try {
                advanceUntilIdle()
                assertEquals(name, 1, refusals)
                assertEquals("$name: the second endpoint was asked, and both say so", 1, wiped.get())
                assertNull(name, saved)
            } finally {
                watch.cancel()
                scope.cancel()
                suiteAppsHandler = null
                roomsHandler = null
            }
        }
    }
}
