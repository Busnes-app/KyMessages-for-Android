package org.kysecurity.messages

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeoutOrNull
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.lifecycle.FakeApp
import org.kysecurity.messages.core.keyring.lifecycle.FakeVault
import org.kysecurity.messages.core.keyring.lifecycle.Fx
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.core.ring.HttpRingApiClient
import org.kysecurity.messages.core.ring.InMemoryRingStore
import org.kysecurity.messages.core.ring.PendingDeclineRow
import org.kysecurity.messages.core.ring.RingAuthContext
import org.kysecurity.messages.core.ring.RingController
import org.kysecurity.messages.core.ring.RingPlatformPort
import org.kysecurity.messages.core.ring.RingProtocol
import org.kysecurity.messages.core.ring.RingWakePort
import org.kysecurity.messages.core.ring.WakeSealer
import org.kysecurity.messages.core.session.AccountSessionOwner
import org.kysecurity.messages.keyring.AuthApiKeyringServer
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

/** What a refused ring request does to the account: the real API client, ring controller and session code against a local server. */
class RefusedRingTest {
    private lateinit var server: HttpServer
    private lateinit var threads: ExecutorService
    private lateinit var origin: String
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile private var ringAnswer: (HttpExchange) -> Unit = { respond(it, 401, REVOKED) }
    @Volatile private var suiteAnswer: (HttpExchange) -> Unit = { respond(it, 200, VALID_SUITE) }
    @Volatile private var meExtra = ""
    private val suiteAsked = AtomicInteger(0)
    private val reported = CopyOnWriteArrayList<String>()

    /** One signed-in account and its ring controller. */
    private class Phone(
        val ring: RingController,
        val store: InMemoryRingStore,
        val open: () -> Boolean,
        val pending: () -> String?,
        val erased: () -> Boolean,
    )

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        threads = Executors.newCachedThreadPool()
        server.executor = threads
        server.createContext("/api/v1/wakes") { ringAnswer(it) }
        server.createContext("/api/v1/rings") { ringAnswer(it) }
        server.createContext("/api/v1/suite/apps") {
            suiteAsked.incrementAndGet()
            suiteAnswer(it)
        }
        server.createContext("/api/auth/me") {
            respond(it, 200, """{"authenticated":true$meExtra,"user":{"id":"chat-u1","username":"alice","display_name":"Alice","role":"user"}}""")
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.stop(0)
        threads.shutdownNow()
    }

    private fun respond(ex: HttpExchange, code: Int, body: String) {
        ex.requestBody.readBytes()
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.set("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private suspend fun await(what: String, condition: () -> Boolean) {
        val met = withTimeoutOrNull(5_000) {
            while (!condition()) delay(5)
            true
        }
        assertTrue(what, met == true)
    }

    private fun ring(api: AuthApi, store: InMemoryRingStore, current: () -> Pair<SessionIdentity, Long>?): RingController {
        val client = HttpRingApiClient(api)
        return RingController(
            store = store,
            sealer = object : WakeSealer {
                override fun seal(rawWakeId: String, wakeHash: String) = rawWakeId.toByteArray()
                override fun open(sealed: ByteArray, wakeHash: String) = String(sealed)
                override fun deleteKey() = Unit
            },
            platform = object : RingPlatformPort {
                override suspend fun startRinging(record: ActiveRingRecord, localHandle: String) = true
                override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) = Unit
                override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) = Unit
                override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) = Unit
                override fun cancelMissedCalls() = Unit
                override fun schedulePendingDeclineJob() = Unit
                override fun cancelPendingDeclineJob() = Unit
            },
            resolveAuth = {
                current()?.let { (identity, epoch) ->
                    RingAuthContext.Authorized(
                        identity, epoch, null, false,
                        object : RingWakePort {
                            override suspend fun claim(wakeId: String) = client.claimWake(origin, TOKEN, wakeId, null)
                            override suspend fun decline(ringId: String) = client.declineRing(origin, TOKEN, ringId, null)
                        },
                    )
                } ?: RingAuthContext.Refused
            },
            currentSessionAndEpoch = current,
            scope = scope,
            workDispatcher = Dispatchers.IO,
        )
    }

    private fun AuthApi.noteReports() {
        val handler = checkNotNull(onAuthenticatedRejection)
        onAuthenticatedRejection = {
            reported += it.path
            handler(it)
        }
    }

    private suspend fun hosted(): Phone {
        meExtra = ""","keyring":"ready""""
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val vault = FakeVault().apply { seed() }
        val session = Fx.session(TOKEN).copy(origin = origin, sessionId = "sid-1")
        val app = FakeApp().apply { persisted = session }
        val lifecycle = KeyringLifecycle(
            server = AuthApiKeyringServer { api },
            vault = vault,
            app = app,
            restored = session,
            scope = scope,
            actorDispatcher = Dispatchers.IO.limitedParallelism(1),
            workDispatcher = Dispatchers.IO,
            callbackHosts = setOf("127.0.0.1"),
            allowLoopbackHttp = true,
            clock = { Fx.at(Fx.START_MS) },
            confirmationBackoffMs = listOf(20L),
            jitterFactor = { 1.0 },
        )
        api.onAuthenticatedRejection = { lifecycle.onRejection(it.origin, it.bearerToken, it.verified, it.path) }
        api.noteReports()
        val store = InMemoryRingStore()
        val current = {
            val (live, epoch) = lifecycle.currentRingSession()
            live?.takeIf { !it.reauthRequired }?.let { it.identity to epoch }
        }
        return Phone(
            ring(api, store, current),
            store,
            open = { current() != null && app.persisted?.reauthRequired == false },
            pending = { app.persisted?.pendingRevocationEndpoint },
            erased = { app.wipedStores.isNotEmpty() || app.persisted == null || vault.active == null },
        )
    }

    private suspend fun selfHosted(): Phone {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val saved = java.util.concurrent.atomic.AtomicReference<StoredAccount?>(
            StoredAccount(
                origin = origin, pin = null, authMode = AuthMode.SESSION, userId = "chat-u1", username = "alice",
                displayName = "Alice", role = "user", orgId = "", sessionToken = TOKEN, deviceName = "Phone",
                hostedKeyring = false, keyringClassified = true, sessionId = "sid-1",
            ),
        )
        val wiped = AtomicInteger(0)
        val owner = AccountSessionOwner()
        SignInController(
            authApi = api,
            loadSession = { saved.get() },
            saveSession = { saved.set(it) },
            clearSession = { saved.set(null) },
            wipeOrdinaryLocalStoresVerified = {
                wiped.incrementAndGet()
                true
            },
            advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
            ioDispatcher = Dispatchers.IO,
            scope = scope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(20L),
            jitterFactor = { 1.0 },
        )
        api.noteReports()
        val store = InMemoryRingStore()
        val current = {
            owner.snapshot.value.takeIf { it.isActive }?.let { snap ->
                snap.account?.let { SessionIdentity(KeyringOriginPolicy.normalizeOrigin(it.origin), it.sessionToken) to snap.accessEpoch }
            }
        }
        return Phone(
            ring(api, store, current),
            store,
            open = { current() != null },
            pending = { saved.get()?.pendingRevocationEndpoint },
            erased = { wiped.get() > 0 || saved.get() == null },
        )
    }

    private fun onBothKinds(check: suspend (String, Phone) -> Unit) = runBlocking {
        for ((kind, start) in listOf<Pair<String, suspend () -> Phone>>("hosted" to ::hosted, "self-hosted" to ::selfHosted)) {
            meExtra = ""
            ringAnswer = { respond(it, 401, REVOKED) }
            suiteAnswer = { respond(it, 200, VALID_SUITE) }
            val phone = start()
            await("$kind: starts open") { phone.open() }
            reported.clear()
            suiteAsked.set(0)
            check(kind, phone)
        }
    }

    private fun Phone.decline() {
        val now = System.currentTimeMillis()
        store.insertPendingDeclineAndEndSlot(
            PendingDeclineRow(
                ringId = "ring-1",
                sessionOrigin = KeyringOriginPolicy.normalizeOrigin(origin),
                sessionTokenHash = RingProtocol.sha256Hex(TOKEN),
                owner = ring.ownerId,
                epoch = 0L,
                taskGen = null,
                leaseUntilMs = null,
                deadlineAtMs = now + 30_000,
                retryAfterMs = now,
                attempts = 0,
            ),
            now,
        )
        ring.scanAndSchedule()
    }

    @Test
    fun oneRefusedRingRequestIsOneReportAndTheSessionGoesOnWhenTheServerStillAcceptsIt() {
        for ((path, send) in listOf<Pair<String, Phone.() -> Unit>>(
            CLAIM_1 to { ring.onWakeReceived(WAKE_1) },
            "/api/v1/rings/ring-1/decline" to { decline() },
        )) {
            onBothKinds { kind, phone ->
                phone.send()
                await("$kind $path: the independent check was made") { suiteAsked.get() > 0 }
                await("$kind $path: the session goes on") { phone.open() && phone.pending() == null }
                delay(100) // a second report would have come right after the first
                assertEquals("$kind: one answer, one report", listOf(path), reported.toList())
                assertTrue("$kind $path: nothing erased", !phone.erased() && phone.open())
            }
        }
    }

    @Test
    fun twoRefusedWakesStillWaitForTheIndependentCheck() {
        for (reallyRevoked in listOf(false, true)) {
            onBothKinds { kind, phone ->
                val both = CountDownLatch(2)
                ringAnswer = {
                    both.countDown()
                    both.await(5, TimeUnit.SECONDS)
                    respond(it, 401, REVOKED)
                }
                suiteAnswer = { respond(it, 503, """{"error":"unavailable"}""") }
                phone.ring.onWakeReceived(WAKE_1)
                phone.ring.onWakeReceived(WAKE_2)
                await("$kind: both refused") { reported.size == 2 }
                await("$kind: asked more than once") { suiteAsked.get() > 2 }
                assertEquals(setOf(CLAIM_1, "/api/v1/wakes/$WAKE_2/claim"), reported.toSet())
                assertTrue("$kind: paused, nothing erased", !phone.erased() && !phone.open() && phone.pending() in reported)

                suiteAnswer = { if (reallyRevoked) respond(it, 401, REVOKED) else respond(it, 200, VALID_SUITE) }
                if (reallyRevoked) {
                    await("$kind: confirmed, erased") { phone.erased() }
                } else {
                    await("$kind: the session goes on") { phone.open() && phone.pending() == null }
                    assertTrue("$kind: nothing erased", !phone.erased())
                }
            }
        }
    }

    @Test
    fun aRefusedWakeOfARevokedSessionErasesOnceTheIndependentCheckSaysSoToo() = onBothKinds { kind, phone ->
        suiteAnswer = { respond(it, 401, REVOKED) }
        phone.ring.onWakeReceived(WAKE_1)
        await("$kind: erased") { phone.erased() }
        assertEquals(1, suiteAsked.get())
    }

    private companion object {
        const val TOKEN = "tok-ring"
        const val REVOKED = """{"code":"session_revoked","error":"revoked"}"""
        const val VALID_SUITE = """{"apps":[]}"""
        val WAKE_1 = "A".repeat(43)
        val WAKE_2 = "B".repeat(43)
        val CLAIM_1 = "/api/v1/wakes/$WAKE_1/claim"
    }
}
