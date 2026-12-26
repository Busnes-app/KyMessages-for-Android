package org.kysecurity.messages

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.chat.DraftAccountScope
import org.kysecurity.messages.core.chat.ScopedRoomDraftStore
import org.kysecurity.messages.core.keyring.HostedKeyringAccessGate
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

@OptIn(ExperimentalCoroutinesApi::class)
class OrdinaryAccountLifecycleAndDraftScopeTest {
    private lateinit var server: HttpServer
    private lateinit var origin: String
    private lateinit var tempFilesDir: File

    @Volatile
    private var roomsStatus = 200
    @Volatile
    private var roomsBody = """{"rooms":[]}"""
    @Volatile
    private var suiteAppsStatus = 200
    @Volatile
    private var suiteAppsBody = """{"apps":[]}"""
    @Volatile
    private var meStatus = 200
    @Volatile
    private var meBody = ""
    @Volatile
    private var suiteAppsHandler: ((com.sun.net.httpserver.HttpExchange) -> Unit)? = null

    @Before
    fun setUp() {
        tempFilesDir = Files.createTempDirectory("kymessages-ordinary-test").toFile()
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/api/v1/rooms") { ex ->
            respond(ex, roomsStatus, roomsBody)
        }
        server.createContext("/api/v1/suite/apps") { ex ->
            suiteAppsHandler?.invoke(ex) ?: respond(ex, suiteAppsStatus, suiteAppsBody)
        }
        server.createContext("/api/auth/me") { ex ->
            val body = meBody.ifBlank {
                JSONObject()
                    .put("authenticated", true)
                    .put(
                        "user",
                        JSONObject()
                            .put("id", "u-ord-1")
                            .put("username", "alice")
                            .put("display_name", "Alice")
                            .put("role", "user"),
                    )
                    .toString()
            }
            respond(ex, meStatus, body)
        }
        server.start()
        origin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        server.stop(0)
        tempFilesDir.deleteRecursively()
    }

    private fun respond(ex: com.sun.net.httpserver.HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun seedAccountStoreFiles(accountOrigin: String, userId: String): List<File> {
        val e2eeHash = AndroidCryptoStorage.accountHash(accountOrigin, userId)
        val e2eeDir = File(tempFilesDir, "e2ee").apply { mkdirs() }
        val chatHash = AndroidChatStorage.accountHash(accountOrigin, userId)
        val chatRoot = File(tempFilesDir, "chat").apply { mkdirs() }
        val chatAccountDir = File(chatRoot, chatHash).apply { mkdirs() }
        val files = listOf(
            File(e2eeDir, "$e2eeHash.state.sealed"),
            File(e2eeDir, "$e2eeHash.state.sealed.bak"),
            File(e2eeDir, "$e2eeHash.picklekey.sealed"),
            File(e2eeDir, "$e2eeHash.seen.log"),
            File(chatAccountDir, "meta.sealed"),
            File(chatAccountDir, "room_abc.sealed"),
            File(chatRoot, "$chatHash.chat.sealed"),
        )
        files.forEach { it.writeText("sealed-bytes") }
        return files
    }

    private fun ordinaryAccount(
        userId: String = "u-ord-1",
        token: String = "tok-ord-1",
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
        deviceName = "Android",
        hostedKeyring = false,
        keyringClassified = true,
        reauthRequired = reauthRequired,
    )

    private fun gateFor(account: StoredAccount?): SessionShellGate {
        if (account == null) return SessionShellGate.SESSION_PAUSED
        return HostedKeyringAccessGate.evaluate(
            hostedKeyring = account.hostedKeyring,
            unverifiedBuild = account.keyringUnverifiedBuild,
            keyringState = KeyringUiState.Idle,
            reauthRequired = account.reauthRequired || !account.pendingRevocationEndpoint.isNullOrBlank(),
        )
    }

    @Test
    fun ordinaryAccountApi401PausesAndClosesEngineWhileOutage503AndCaptivePortalDoNotPause() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val seededFiles = seedAccountStoreFiles(origin, "u-ord-1")
            val deletedAliases = CopyOnWriteArrayList<String>()
            val engineClosedOnPause = AtomicInteger(0)
            var persisted: StoredAccount? = ordinaryAccount()

            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                onOrdinaryPaused = { engineClosedOnPause.incrementAndGet() },
                wipeOrdinaryLocalStores = { acct ->
                    AndroidCryptoStorage.wipeAt(tempFilesDir, acct.origin, acct.userId) { deletedAliases += it }
                    AndroidChatStorage.wipeAt(tempFilesDir, acct.origin, acct.userId) { deletedAliases += it }
                },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                confirmationBackoffMs = listOf(1_000L, 2_000L),
                jitterFactor = { 1.0 },
            )
            advanceUntilIdle()
            assertEquals(SessionShellGate.ALLOW_APP_SHELL, gateFor(controller.account.value))

            // 503 outage -> must NOT pause, engine stays open.
            roomsStatus = 503
            roomsBody = """{"error":"service unavailable"}"""
            assertEquals(503, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ord-1").first)
            advanceUntilIdle()
            assertFalse("503 must not pause ordinary session", controller.account.value!!.reauthRequired)
            assertEquals(SessionShellGate.ALLOW_APP_SHELL, gateFor(controller.account.value))
            assertEquals(0, engineClosedOnPause.get())

            // Captive portal HTML 401 -> NOT our API's JSON error format -> must NOT pause.
            roomsStatus = 401
            roomsBody = "<html><body><h1>Hotel Wi-Fi Sign In</h1></body></html>"
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ord-1").first)
            advanceUntilIdle()
            assertFalse("captive portal HTML 401 must not pause", controller.account.value!!.reauthRequired)
            assertEquals(SessionShellGate.ALLOW_APP_SHELL, gateFor(controller.account.value))
            assertEquals(0, engineClosedOnPause.get())

            // Captive portal HTML 200 -> must NOT pause.
            roomsStatus = 200
            roomsBody = "<html><body>Sign in to Wi-Fi</body></html>"
            assertEquals(200, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ord-1").first)
            advanceUntilIdle()
            assertFalse("captive portal HTML 200 must not pause", controller.account.value!!.reauthRequired)
            assertEquals(0, engineClosedOnPause.get())

            // API-format JSON 401 -> MUST pause, close running engine, block shell/notifications/deep-links,
            // while keeping encrypted files and Keystore aliases intact on disk.
            suiteAppsStatus = 401
            suiteAppsBody = """{"error":"Authentication required"}"""
            roomsStatus = 401
            roomsBody = """{"error":"Authentication required"}"""
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ord-1").first)
            advanceUntilIdle()
            assertTrue("API 401 pauses ordinary account", controller.account.value!!.reauthRequired)
            assertTrue("reauthRequired persisted across restart", persisted!!.reauthRequired)
            assertEquals("shared gate blocks shell, deep links, notifications", SessionShellGate.SESSION_PAUSED, gateFor(controller.account.value))
            assertFalse(
                "shared gate blocks background sync worker",
                HostedKeyringAccessGate.allowBackgroundSync(
                    hostedKeyring = false,
                    unverifiedBuild = false,
                    keyringState = KeyringUiState.Idle,
                    reauthRequired = controller.account.value!!.reauthRequired,
                ),
            )
            assertEquals("running engine closed on pause", 1, engineClosedOnPause.get())
            assertTrue("local files preserved on disk", seededFiles.all { it.exists() })
            assertTrue("keystore aliases preserved on disk", deletedAliases.isEmpty())

            // Simulate process death / reboot while paused and server still answering 401 -> stays paused.
            meStatus = 401
            meBody = """{"error":"Authentication required"}"""
            val restartedScope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val restarted = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { persisted },
                    saveSession = { persisted = it },
                    clearSession = { persisted = null },
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = restartedScope,
                )
                advanceUntilIdle()
                assertTrue("restarted process stays paused", restarted.account.value!!.reauthRequired)
                assertEquals(SessionShellGate.SESSION_PAUSED, gateFor(restarted.account.value))

                // Different user answering on /api/auth/me must NOT unlock u-ord-1's paused session.
                meStatus = 200
                meBody = JSONObject()
                    .put("authenticated", true)
                    .put("user", JSONObject().put("id", "u-other-2").put("username", "bob").put("display_name", "Bob").put("role", "user"))
                    .toString()
                restarted.validateRestoredSession()
                advanceUntilIdle()
                assertTrue("different user must not unpause u-ord-1", restarted.account.value!!.reauthRequired)
                assertEquals(SessionShellGate.SESSION_PAUSED, gateFor(restarted.account.value))

                // Different user has completely separate storage hash & Keystore alias (cannot open u-ord-1's stores).
                assertNotEquals(
                    AndroidChatStorage.accountHash(origin, "u-ord-1"),
                    AndroidChatStorage.accountHash(origin, "u-other-2"),
                )
                assertNotEquals(
                    AndroidCryptoStorage.keyAlias(origin, "u-ord-1"),
                    AndroidCryptoStorage.keyAlias(origin, "u-other-2"),
                )

                // Session check succeeding for the EXACT SAME user (u-ord-1) re-opens access!
                meStatus = 200
                meBody = ""
                restarted.validateRestoredSession()
                advanceUntilIdle()
                assertFalse("same user re-opens paused session", restarted.account.value!!.reauthRequired)
                assertEquals(SessionShellGate.ALLOW_APP_SHELL, gateFor(restarted.account.value))
                assertTrue("same user's encrypted files remain intact", seededFiles.all { it.exists() })
            } finally {
                restartedScope.cancel()
            }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aReturnAfterAWhileAsksTheServerFirst() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            var now = 0L
            var persisted: StoredAccount? = ordinaryAccount()
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                elapsedMs = { now },
            )
            controller.checkAccess()
            assertFalse("confirmed a moment ago", controller.isCheckDue())

            now += KeyringLifecycle.CONFIRM_EVERY_MS
            assertTrue(controller.isCheckDue())
            meStatus = 503
            controller.awaitDueCheck()
            assertTrue("an outage confirms nothing", controller.isCheckDue())
            assertEquals("and closes nothing", SessionShellGate.ALLOW_APP_SHELL, gateFor(controller.account.value))

            meStatus = 200
            controller.awaitDueCheck()
            assertFalse(controller.isCheckDue())

            now += KeyringLifecycle.CONFIRM_EVERY_MS
            meStatus = 401
            meBody = """{"error":"Authentication required"}"""
            suiteAppsStatus = 401
            suiteAppsBody = meBody
            controller.awaitDueCheck()
            assertEquals("paused before the wait ends", SessionShellGate.SESSION_PAUSED, gateFor(controller.account.value))
            assertFalse("a paused account has its own screen", controller.isCheckDue())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun ordinaryConfirmedTwoEndpointRevocationClosesWritersAndDeletesFilesAndKeystoreAliases() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val seededFiles = seedAccountStoreFiles(origin, "u-ord-1")
            val deletedAliases = CopyOnWriteArrayList<String>()
            val events = CopyOnWriteArrayList<String>()
            val engineClosed = AtomicBoolean(false)
            var persisted: StoredAccount? = ordinaryAccount()

            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = {
                    engineClosed.set(true)
                    events += "engine_closed_and_session_cleared"
                    persisted = null
                },
                onOrdinaryPaused = { events += "paused:${it.pendingRevocationEndpoint.orEmpty()}" },
                wipeOrdinaryLocalStores = { acct ->
                    assertTrue("all writers/engine must be closed before wiping local stores", engineClosed.get())
                    events += "wiped_stores"
                    AndroidCryptoStorage.wipeAt(tempFilesDir, acct.origin, acct.userId) { deletedAliases += it }
                    AndroidChatStorage.wipeAt(tempFilesDir, acct.origin, acct.userId) { deletedAliases += it }
                },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                confirmationBackoffMs = listOf(1_000L, 2_000L),
                jitterFactor = { 1.0 },
            )
            advanceUntilIdle()

            // First endpoint returns explicit session_revoked while second route is initially blocked
            // with an ambiguous 401, then unblocks later with session_revoked -> wipes files & aliases!
            val suiteCalls = AtomicInteger(0)
            suiteAppsHandler = { ex ->
                if (suiteCalls.incrementAndGet() == 1) {
                    respond(ex, 401, """{"error":"temporary outage"}""")
                } else {
                    respond(ex, 401, """{"code":"session_revoked","error":"revoked"}""")
                }
            }
            roomsStatus = 401
            roomsBody = """{"code":"session_revoked","error":"revoked"}"""
            assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", "tok-ord-1").first)
            runCurrent()
            assertEquals(1, suiteCalls.get())
            assertEquals("/api/v1/rooms", persisted?.pendingRevocationEndpoint)
            assertTrue("files kept until second endpoint confirms", seededFiles.all { it.exists() })
            assertTrue("aliases kept until second endpoint confirms", deletedAliases.isEmpty())

            advanceTimeBy(1_000L)
            runCurrent()
            assertEquals(2, suiteCalls.get())
            assertNull("session cleared after confirmed revocation", controller.account.value)
            assertNull(persisted)
            assertTrue("engine closed before wipe", engineClosed.get())
            assertTrue("every e2ee & chat file deleted", seededFiles.none { it.exists() })
            assertEquals(
                setOf(
                    AndroidCryptoStorage.keyAlias(origin, "u-ord-1"),
                    AndroidChatStorage.keyAlias(origin, "u-ord-1"),
                ),
                deletedAliases.toSet(),
            )
            val closeIdx = events.indexOf("engine_closed_and_session_cleared")
            val wipeIdx = events.indexOf("wiped_stores")
            assertTrue("engine close precedes file/alias wipe", closeIdx in 0 until wipeIdx)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun ordinaryOwnSignOutKeepsEncryptedStoresAndQueuesServerLogout() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val seededFiles = seedAccountStoreFiles(origin, "u-ord-1")
            val queuedLogouts = mutableListOf<String>()
            val wipeCalls = AtomicInteger(0)
            var persisted: StoredAccount? = ordinaryAccount()

            val controller = SignInController(
                authApi = api,
                loadSession = { persisted },
                saveSession = { persisted = it },
                clearSession = { persisted = null },
                enqueueServerLogout = { _, _, tok ->
                    queuedLogouts += tok
                    true
                },
                wipeOrdinaryLocalStores = { wipeCalls.incrementAndGet() },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
            )
            advanceUntilIdle()

            controller.signOut()
            assertNull(controller.account.value)
            assertNull(persisted)
            assertEquals(listOf("tok-ord-1"), queuedLogouts)
            assertEquals("ordinary user sign-out keeps encrypted local stores", 0, wipeCalls.get())
            assertTrue("encrypted files preserved on ordinary sign-out", seededFiles.all { it.exists() })
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun draftsReplyTargetsAndPendingAttachmentsNeverCrossAccountsSharingSameRoomId() {
        val store = ScopedRoomDraftStore<RoomComposerDraft> { it.isEmpty }
        val scopeA = DraftAccountScope.of("https://chat.example.test/", "user-a")
        val scopeB = DraftAccountScope.of("https://chat.example.test", "user-b")
        val sharedRoomId = "room-shared-1"

        store.switchOwner(scopeA)
        val draftA = RoomComposerDraft(
            text = "Secret note from A",
            replyToId = "msg-a-42",
            replyToSenderName = "Alice",
            pendingRef = "ref-a-1",
            pendingAttachment = PendingRoomAttachment(
                uriString = "content://docs/a.pdf",
                displayName = "a.pdf",
                replyToId = "msg-a-42",
                idempotencyKey = "att-ref-a-1",
            ),
        )
        assertTrue(store.update(scopeA, sharedRoomId) { draftA })
        assertEquals(draftA, store.draftsFor(scopeA)[sharedRoomId])
        assertTrue("account B cannot read account A's draft", store.draftsFor(scopeB).isEmpty())

        // Switch active owner to account B before publishing B.
        store.switchOwner(scopeB)
        assertTrue("switching to B clears A's drafts before B opens room", store.draftsFor(scopeB).isEmpty())
        assertTrue("A's old drafts are gone", store.draftsFor(scopeA).isEmpty())

        // Stale write from A while B is active is refused.
        assertFalse(store.update(scopeA, sharedRoomId) { draftA })
        assertTrue(store.draftsFor(scopeB).isEmpty())

        // Account B can independently save its own draft for the exact same room ID.
        val draftB = RoomComposerDraft(text = "Hello from B")
        assertTrue(store.update(scopeB, sharedRoomId) { draftB })
        assertEquals(draftB, store.draftsFor(scopeB)[sharedRoomId])
    }
}
